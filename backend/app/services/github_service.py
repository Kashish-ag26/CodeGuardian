"""GitHub repository retrieval via the GitHub REST API (no git clone, no hooks, no code execution).

SSRF protections:
* Only https://github.com/<owner>/<repo> URLs are accepted (strict regex; no userinfo, ports or other hosts).
* The backend only ever contacts a fixed allow-list of GitHub hosts – the host is never taken from user input.
* Redirects are followed manually and only to allow-listed hosts.
* Every host is DNS-resolved and rejected if it maps to a loopback/private/link-local/reserved address.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx

from app.config import get_settings
from app.utils.files import ARCHIVE_EXTENSIONS, SKIP_DIRS, is_allowed_file, is_safe_relative_path, safe_join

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
    m = _URL_RE.match(url)
    if not m:
        raise GitHubError("Enter a valid public GitHub repository URL, e.g. https://github.com/owner/repo")
    repo = m.group("repo")
    if repo in (".", "..") or repo.endswith(".git"):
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


def _headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "CodeGuardian-Scanner", "X-GitHub-Api-Version": "2022-11-28"}
    token = get_settings().github_token
    if token:
        h["Authorization"] = f"Bearer {token.get_secret_value()}"
    return h


def _request(client: httpx.Client, url: str, stream: bool = False) -> httpx.Response:
    for _ in range(5):
        host = urlparse(url).hostname or ""
        if urlparse(url).scheme != "https":
            raise GitHubError("Only HTTPS requests to GitHub are allowed", 502)
        assert_public_host(host)
        headers = _headers() if host == "api.github.com" else {"User-Agent": "CodeGuardian-Scanner"}
        req = client.build_request("GET", url, headers=headers)
        resp = client.send(req, stream=stream, follow_redirects=False)
        if resp.is_redirect:
            location = resp.headers.get("location", "")
            resp.close()
            url = str(httpx.URL(url).join(location))
            continue
        return resp
    raise GitHubError("Too many redirects from GitHub", 502)


def _raise_for_api(resp: httpx.Response, what: str) -> None:
    if resp.status_code == 404:
        raise GitHubError(f"{what} not found, or it is private (configure GITHUB_TOKEN for private access)", 404)
    if resp.status_code in (401, 403):
        if resp.headers.get("x-ratelimit-remaining") == "0":
            raise GitHubError("GitHub API rate limit exceeded. Configure GITHUB_TOKEN or try again later.", 429)
        raise GitHubError("GitHub denied access to this repository", 403)
    if resp.status_code >= 400:
        raise GitHubError(f"GitHub API error ({resp.status_code})", 502)


def _client() -> httpx.Client:
    return httpx.Client(timeout=get_settings().github_api_timeout, trust_env=True)


def get_repo_info(ref: RepoRef) -> dict:
    with _client() as client:
        try:
            resp = _request(client, f"{API_BASE}/repos/{quote(ref.owner)}/{quote(ref.repo)}")
            _raise_for_api(resp, "Repository")
            data = resp.json()
            branches: list[str] = []
            bresp = _request(client, f"{API_BASE}/repos/{quote(ref.owner)}/{quote(ref.repo)}/branches?per_page=100")
            if bresp.status_code == 200:
                branches = [b.get("name") for b in bresp.json() if isinstance(b, dict) and b.get("name")]
        except httpx.HTTPError as e:
            raise GitHubError("Could not connect to GitHub. Check network connectivity.", 502) from e
    default_branch = data.get("default_branch") or "main"
    if default_branch not in branches:
        branches.insert(0, default_branch)
    size_mb = round((data.get("size") or 0) / 1024, 2)
    return {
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
