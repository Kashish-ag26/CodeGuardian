"""GitHub repository retrieval via the GitHub REST API (no git clone, no hooks, no code execution).

SSRF protections:
* Only https://github.com/<owner>/<repo> URLs are accepted (strict regex; no userinfo, ports or other hosts).
* The backend only ever contacts a fixed allow-list of GitHub hosts – the host is never taken from user input.
* Redirects are followed manually and only to allow-listed hosts.
* Every host is DNS-resolved and rejected if it maps to a loopback/private/link-local/reserved address.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import socket
import tarfile
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx

from app.config import get_settings
from app.utils.files import ARCHIVE_EXTENSIONS, SKIP_DIRS, is_allowed_file, is_safe_relative_path, safe_join
from app.utils.redaction import redact_text

log = logging.getLogger(__name__)

API_BASE = "https://api.github.com"
ALLOWED_HOSTS = frozenset({"api.github.com", "codeload.github.com", "github.com"})
_URL_RE = re.compile(
    r"^https://(?:www\.)?github\.com/"
    r"(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)"
    r"(?:\.git)?"
    r"(?:/tree/(?P<branch>[A-Za-z0-9._/\-]{1,255}))?/?$"
)
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,255}$")


class GitHubError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass
class RepoRef:
    owner: str
    repo: str
    branch: str | None = None

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}"


def parse_github_url(url: str) -> RepoRef:
    url = (url or "").strip()
    if len(url) > 400:
        raise GitHubError("URL is too long")
    if url.startswith(("https://github.com/", "https://www.github.com/")) and "@" not in url:
        url = url.split("#", 1)[0].split("?", 1)[0]
    m = _URL_RE.match(url)
    if not m:
        raise GitHubError("Enter a valid public GitHub repository URL, e.g. https://github.com/owner/repo")
    repo = m.group("repo")
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not repo or repo in (".", ".."):
        raise GitHubError("Invalid repository name")
    return RepoRef(m.group("owner"), repo, m.group("branch"))


def validate_branch(branch: str | None) -> str | None:
    if branch is None or branch == "":
        return None
    if not _BRANCH_RE.match(branch) or ".." in branch or branch.startswith(("/", "-")):
        raise GitHubError("Invalid branch name")
    return branch


_NAT64_PREFIX = ipaddress.IPv6Network("64:ff9b::/96")


def _effective_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped and RFC 6052 NAT64 addresses so public/private checks inspect the real destination."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64_PREFIX:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def assert_public_host(host: str) -> None:
    if host not in ALLOWED_HOSTS:
        raise GitHubError("Redirect to an untrusted host was blocked", 502)
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise GitHubError("Could not reach GitHub (DNS resolution failed). Check network connectivity.", 502) from e
    for info in infos:
        ip = _effective_ip(ipaddress.ip_address(info[4][0]))
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise GitHubError("GitHub host resolved to a non-public address; request blocked", 502)


_RETRYABLE_STATUS_CODES = frozenset({500, 502, 503, 504})
_MAX_ATTEMPTS = 3
_RETRY_BACKOFF_SECONDS = (0.5, 1.0)
_REPO_INFO_CACHE_TTL_SECONDS = 60.0
_REPO_INFO_CACHE_MAX_ENTRIES = 64

_token_lock = threading.Lock()
# Store only the SHA-256 digest of a rejected optional token (never the raw credential).
_rejected_token_hash: str | None = None
_cache_lock = threading.Lock()
_repo_info_cache: dict[tuple[str, str, str], tuple[float, bool, dict]] = {}


def reset_github_cache() -> None:
    """Clear cached repo metadata and remembered rejected-token digest."""
    global _rejected_token_hash
    with _token_lock:
        _rejected_token_hash = None
    with _cache_lock:
        _repo_info_cache.clear()


def _token_digest(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _active_token() -> str | None:
    """Return a sanitized optional GITHUB_TOKEN if present and not previously rejected."""
    token = get_settings().github_token
    if token is None:
        return None
    raw = token.get_secret_value().strip().strip('"').strip("'").strip()
    if not raw or any(ch.isspace() for ch in raw):
        return None
    digest = _token_digest(raw)
    with _token_lock:
        if _rejected_token_hash == digest:
            return None
    return raw


def _mark_token_rejected(raw: str) -> None:
    global _rejected_token_hash
    digest = _token_digest(raw)
    with _token_lock:
        _rejected_token_hash = digest


def _base_headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "User-Agent": "CodeGuardian-Scanner",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _headers(use_token: bool = True) -> tuple[dict[str, str], str | None]:
    h = _base_headers()
    if not use_token:
        return h, None
    token = _active_token()
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h, token


def _parse_retry_after(resp: httpx.Response) -> int | None:
    raw = resp.headers.get("retry-after")
    if not raw:
        return None
    try:
        secs = int(raw.strip())
    except ValueError:
        return None
    return secs


def _extract_github_message(resp: httpx.Response) -> str:
    try:
        if resp.is_stream_consumed is False:
            resp.read()
        data = resp.json()
        if isinstance(data, dict) and isinstance(data.get("message"), str):
            return (redact_text(data["message"]) or "").strip()
    except Exception:
        pass
    return ""


def _is_rate_limit_response(resp: httpx.Response, message: str = "") -> bool:
    if resp.status_code == 429:
        return True
    if resp.status_code != 403:
        return False
    if resp.headers.get("x-ratelimit-remaining") == "0":
        return True
    if "retry-after" in resp.headers:
        return True
    lower = message.lower()
    return any(term in lower for term in ("rate limit", "secondary rate limit", "abuse"))


def _rate_limit_message(resp: httpx.Response) -> str:
    retry_after = _parse_retry_after(resp)
    if retry_after is not None and retry_after > 0:
        if retry_after >= 60:
            mins = max(1, round(retry_after / 60))
            return f"GitHub API rate limit exceeded. Please wait ~{mins} minute(s) and try again."
        return f"GitHub API rate limit exceeded. Please wait {retry_after} second(s) and try again."
    reset_raw = resp.headers.get("x-ratelimit-reset")
    if reset_raw:
        try:
            wait_secs = max(0, int(reset_raw.strip()) - int(time.time()))
            if wait_secs >= 60:
                mins = max(1, round(wait_secs / 60))
                return f"GitHub API rate limit exceeded. Please wait ~{mins} minute(s) and try again."
            if wait_secs > 0:
                return f"GitHub API rate limit exceeded. Please wait {wait_secs} second(s) and try again."
        except ValueError:
            pass
    return "GitHub API rate limit exceeded. Please wait a moment and try again."


def _sleep_backoff(attempt_idx: int, override_seconds: float | None = None) -> None:
    delay = override_seconds if override_seconds is not None else _RETRY_BACKOFF_SECONDS[min(attempt_idx, len(_RETRY_BACKOFF_SECONDS) - 1)]
    if delay > 0:
        time.sleep(delay)


def _request(
    client: httpx.Client,
    url: str,
    *,
    stream: bool = False,
    session_state: dict[str, bool] | None = None,
) -> httpx.Response:
    for _ in range(5):
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if parsed.scheme != "https":
            raise GitHubError("Only HTTPS requests to GitHub are allowed", 502)
        assert_public_host(host)

        resp: httpx.Response | None = None

        for attempt in range(_MAX_ATTEMPTS):
            sent_token: str | None = None
            force_anonymous = bool(session_state and session_state.get("anonymous_only"))
            if host == "api.github.com":
                headers, sent_token = _headers(use_token=not force_anonymous)
            else:
                headers = {"User-Agent": "CodeGuardian-Scanner"}

            req = client.build_request("GET", url, headers=headers)
            try:
                resp = client.send(req, stream=stream, follow_redirects=False)
            except (httpx.TimeoutException, httpx.TransportError):
                if attempt + 1 < _MAX_ATTEMPTS:
                    _sleep_backoff(attempt)
                    continue
                raise

            # If an optional GITHUB_TOKEN is rejected (401 expired/invalid) or lacks scope (non-rate-limit 403),
            # retry the public GitHub request immediately without authentication on the same client.
            if resp.status_code == 401 and sent_token is not None and host == "api.github.com":
                _mark_token_rejected(sent_token)
                if session_state is not None:
                    session_state["anonymous_only"] = True
                log.warning("Optional GITHUB_TOKEN returned HTTP 401; retrying public GitHub request without authentication.")
                resp.close()
                anon_req = client.build_request("GET", url, headers=_base_headers())
                try:
                    resp = client.send(anon_req, stream=stream, follow_redirects=False)
                except (httpx.TimeoutException, httpx.TransportError):
                    if attempt + 1 < _MAX_ATTEMPTS:
                        _sleep_backoff(attempt)
                        continue
                    raise
            elif (
                resp.status_code == 403
                and sent_token is not None
                and host == "api.github.com"
                and not _is_rate_limit_response(resp)
            ):
                if session_state is not None:
                    session_state["anonymous_only"] = True
                log.warning("Optional GITHUB_TOKEN returned HTTP 403; retrying public GitHub request without authentication.")
                resp.close()
                anon_req = client.build_request("GET", url, headers=_base_headers())
                try:
                    resp = client.send(anon_req, stream=stream, follow_redirects=False)
                except (httpx.TimeoutException, httpx.TransportError):
                    if attempt + 1 < _MAX_ATTEMPTS:
                        _sleep_backoff(attempt)
                        continue
                    raise

            # Retry only transient upstream 5xx or short Retry-After rate limits.
            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt + 1 < _MAX_ATTEMPTS:
                resp.close()
                _sleep_backoff(attempt)
                continue

            if resp.status_code in (403, 429) and attempt + 1 < _MAX_ATTEMPTS:
                retry_after = _parse_retry_after(resp)
                if retry_after is not None and 1 <= retry_after <= 3:
                    resp.close()
                    _sleep_backoff(attempt, override_seconds=float(retry_after))
                    continue

            break

        assert resp is not None
        if resp.is_redirect:
            location = resp.headers.get("location", "")
            resp.close()
            url = str(httpx.URL(url).join(location))
            continue
        return resp
    raise GitHubError("Too many redirects from GitHub", 502)


def _raise_for_api(resp: httpx.Response, what: str) -> None:
    if resp.status_code < 400:
        return
    message = _extract_github_message(resp)
    if _is_rate_limit_response(resp, message):
        raise GitHubError(_rate_limit_message(resp), 429)
    if resp.status_code == 401:
        # Never return HTTP 401 to the frontend (frontend treats 401 as an expired user login session).
        raise GitHubError(
            "GitHub rejected the unauthenticated request. Only public GitHub repositories are supported.",
            502,
        )
    if resp.status_code == 403:
        raise GitHubError(
            "GitHub denied access to this repository. Only public GitHub repositories are supported.",
            403,
        )
    if resp.status_code == 404:
        raise GitHubError(
            f"{what} not found. Verify the repository URL and branch — only public GitHub repositories are supported.",
            404,
        )
    if resp.status_code == 409:
        raise GitHubError("This GitHub repository is empty and has no source files to scan.", 422)
    if resp.status_code == 422:
        raise GitHubError(
            f"Invalid GitHub request for {what.lower()}. Verify the repository owner, name, and branch.",
            422,
        )
    if resp.status_code >= 500:
        raise GitHubError(
            f"GitHub service is temporarily unavailable (HTTP {resp.status_code}). Please try again shortly.",
            502,
        )
    raise GitHubError(f"GitHub API request failed (HTTP {resp.status_code}).", 502)


def _client() -> httpx.Client:
    return httpx.Client(timeout=get_settings().github_api_timeout, trust_env=True)


def _cache_key(ref: RepoRef) -> tuple[str, str, str]:
    token = _active_token()
    tok_key = _token_digest(token)[:16] if token else "public"
    return (ref.owner.lower(), ref.repo.lower(), tok_key)


def _get_cached_repo_info(key: tuple[str, str, str], *, require_branches: bool) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _repo_info_cache.get(key)
        if entry is None:
            return None
        expires_at, branches_loaded, payload = entry
        if now >= expires_at:
            _repo_info_cache.pop(key, None)
            return None
        if require_branches and not branches_loaded:
            return None
        return {**payload, "branches": list(payload.get("branches", []))}


def _set_cached_repo_info(key: tuple[str, str, str], branches_loaded: bool, payload: dict) -> None:
    now = time.monotonic()
    with _cache_lock:
        if len(_repo_info_cache) >= _REPO_INFO_CACHE_MAX_ENTRIES:
            expired = [k for k, (exp, _, _) in _repo_info_cache.items() if now >= exp]
            for k in expired:
                _repo_info_cache.pop(k, None)
            if len(_repo_info_cache) >= _REPO_INFO_CACHE_MAX_ENTRIES:
                oldest = min(_repo_info_cache.items(), key=lambda item: item[1][0])[0]
                _repo_info_cache.pop(oldest, None)
        _repo_info_cache[key] = (
            now + _REPO_INFO_CACHE_TTL_SECONDS,
            branches_loaded,
            {**payload, "branches": list(payload.get("branches", []))},
        )


def get_repo_info(ref: RepoRef, *, include_branches: bool = True) -> dict:
    key = _cache_key(ref)
    cached = _get_cached_repo_info(key, require_branches=include_branches)
    if cached is not None:
        return cached

    session_state = {"anonymous_only": False}
    with _client() as client:
        try:
            resp = _request(
                client,
                f"{API_BASE}/repos/{quote(ref.owner)}/{quote(ref.repo)}",
                session_state=session_state,
            )
            _raise_for_api(resp, "Repository")
            data = resp.json()
            if bool(data.get("private")):
                raise GitHubError(
                    "Private GitHub repositories are not supported. Please enter a public GitHub repository URL.",
                    403,
                )
            branches: list[str] = []
            branches_loaded = False
            if include_branches:
                bresp = _request(
                    client,
                    f"{API_BASE}/repos/{quote(ref.owner)}/{quote(ref.repo)}/branches?per_page=100",
                    session_state=session_state,
                )
                try:
                    if bresp.status_code == 200:
                        branches = [b.get("name") for b in bresp.json() if isinstance(b, dict) and b.get("name")]
                        branches_loaded = True
                finally:
                    bresp.close()
        except httpx.HTTPError as e:
            raise GitHubError("Could not connect to GitHub. Check network connectivity.", 502) from e
    default_branch = data.get("default_branch") or "main"
    if default_branch not in branches:
        branches.insert(0, default_branch)
    size_mb = round((data.get("size") or 0) / 1024, 2)
    result = {
        "owner": ref.owner,
        "name": data.get("name") or ref.repo,
        "full_name": data.get("full_name") or ref.full_name,
        "description": data.get("description"),
        "html_url": data.get("html_url") or ref.url,
        "default_branch": default_branch,
        "branches": branches,
        "stars": data.get("stargazers_count", 0),
        "forks": data.get("forks_count", 0),
        "language": data.get("language"),
        "size_mb": size_mb,
        "private": bool(data.get("private")),
        "updated_at": data.get("pushed_at") or data.get("updated_at"),
        "too_large": size_mb > get_settings().github_max_repo_size_mb,
        "max_size_mb": get_settings().github_max_repo_size_mb,
    }
    _set_cached_repo_info(_cache_key(ref), branches_loaded, result)
    return result


def download_repository(ref: RepoRef, branch: str, dest: Path) -> dict:
    """Download the repo tarball for `branch` and extract permitted source files into `dest`."""
    s = get_settings()
    max_download = s.github_max_repo_size_mb * 1024 * 1024
    max_total = s.max_extracted_size_mb * 1024 * 1024
    max_file = s.max_single_file_mb * 1024 * 1024
    tmp_fd, tmp_name = tempfile.mkstemp(prefix="cg_gh_", suffix=".tar.gz")
    tmp_path = Path(tmp_name)
    stats = {"files": 0, "skipped_disallowed": 0, "skipped_links": 0, "skipped_large": 0, "skipped_archives": 0}
    try:
        with os.fdopen(tmp_fd, "wb") as out, _client() as client:
            url = f"{API_BASE}/repos/{quote(ref.owner)}/{quote(ref.repo)}/tarball/{quote(branch, safe='')}"
            try:
                resp = _request(client, url, stream=True)
                try:
                    _raise_for_api(resp, "Repository or branch")
                    size = 0
                    for chunk in resp.iter_bytes(1024 * 1024):
                        size += len(chunk)
                        if size > max_download:
                            raise GitHubError(f"Repository archive exceeds {s.github_max_repo_size_mb} MB limit", 413)
                        out.write(chunk)
                finally:
                    resp.close()
            except httpx.HTTPError as e:
                raise GitHubError("Failed to download repository from GitHub", 502) from e

        try:
            tf = tarfile.open(tmp_path, mode="r:gz")
        except tarfile.TarError as e:
            raise GitHubError("GitHub returned an invalid archive", 502) from e
        total = 0
        count = 0
        with tf:
            for member in tf:
                count += 1
                if count > s.max_archive_files * 3:
                    raise GitHubError("Repository has too many files to scan", 413)
                parts = member.name.split("/", 1)  # strip "<owner>-<repo>-<sha>/" prefix
                if len(parts) < 2 or not parts[1]:
                    continue
                rel = parts[1]
                if member.isdir():
                    continue
                if member.issym() or member.islnk() or not member.isfile():
                    stats["skipped_links"] += 1
                    continue
                if not is_safe_relative_path(rel) or any(p in SKIP_DIRS for p in rel.split("/")):
                    continue
                if Path(rel).suffix.lower() in ARCHIVE_EXTENSIONS:
                    stats["skipped_archives"] += 1
                    continue
                if not is_allowed_file(rel):
                    stats["skipped_disallowed"] += 1
                    continue
                if member.size > max_file:
                    stats["skipped_large"] += 1
                    continue
                if stats["files"] >= s.max_archive_files:
                    raise GitHubError(f"Repository exceeds the {s.max_archive_files} scannable file limit", 413)
                total += member.size
                if total > max_total:
                    raise GitHubError(f"Repository source exceeds {s.max_extracted_size_mb} MB extracted limit", 413)
                target = safe_join(dest, rel)
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as fh:
                    fh.write(src.read(max_file + 1)[:max_file])
                os.chmod(target, 0o600)
                stats["files"] += 1
    finally:
        tmp_path.unlink(missing_ok=True)
    if stats["files"] == 0:
        raise GitHubError("No supported source files were found in this repository", 422)
    return stats
