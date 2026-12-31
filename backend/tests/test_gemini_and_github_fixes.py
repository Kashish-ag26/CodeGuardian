"""Regression tests for Gemini API key rotation/error handling and GitHub retrieval fixes."""
from __future__ import annotations

import io
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx
import pytest
from google.genai import errors as genai_errors

from app.agents import security_agent
from app.agents.security_agent import (
    AIAnalysisError,
    AIUnavailableError,
    call_gemini_structured,
    extract_error_message,
    get_genai_client,
)
from app.config import get_settings
from app.models import Finding, Scan
from app.schemas import AIAnalysisPayload
from app.services import github_service
from app.services.github_service import (
    GitHubError,
    RepoRef,
    download_repository,
    get_repo_info,
    parse_github_url,
    reset_github_cache,
)


@pytest.fixture(autouse=True)
def _clean_github_state_and_settings():
    reset_github_cache()
    get_settings.cache_clear()
    yield
    reset_github_cache()
    get_settings.cache_clear()


def _make_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, data in files.items():
            info = tarfile.TarInfo(name=f"owner-repo-deadbeef/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _repo_payload(full_name: str = "octocat/Hello-World", default_branch: str = "main", private: bool = False) -> dict:
    owner, repo = full_name.split("/", 1)
    return {
        "name": repo,
        "full_name": full_name,
        "description": "Sample repository",
        "html_url": f"https://github.com/{full_name}",
        "default_branch": default_branch,
        "stargazers_count": 42,
        "forks_count": 7,
        "language": "Python",
        "size": 512,
        "private": private,
        "pushed_at": "2026-12-01T00:00:00Z",
    }


def _make_response(
    status_code: int,
    url: str,
    *,
    json_body=None,
    content: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    req = httpx.Request("GET", url)
    if json_body is not None:
        return httpx.Response(status_code, json=json_body, headers=headers or {}, request=req)
    return httpx.Response(status_code, content=content or b"", headers=headers or {}, request=req)


# ---------------------------------------------------------------------------
# Gemini key configuration & invalid/missing credential handling
# ---------------------------------------------------------------------------


def test_get_genai_client_reads_env_and_disables_hidden_sdk_retries(monkeypatch: pytest.MonkeyPatch):
    fake_key = "AQ.UnitTestPlaceholderKey_NotARealSecret0000000"
    monkeypatch.setenv("GEMINI_API_KEY", fake_key)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    get_settings.cache_clear()

    captured: dict = {}

    def _fake_client(*, api_key, http_options):
        captured["api_key"] = api_key
        captured["http_options"] = http_options
        return MagicMock()

    with patch.object(security_agent.genai, "Client", side_effect=_fake_client):
        client, model = get_genai_client()

    assert client is not None
    assert model == "gemini-2.5-flash"
    assert captured["api_key"] == fake_key
    assert captured["http_options"].retry_options.attempts == 1


def test_missing_gemini_key_returns_503_on_analyze_endpoint(test_client, monkeypatch: pytest.MonkeyPatch):
    from app.database import SessionLocal

    monkeypatch.setenv("GEMINI_API_KEY", "")
    get_settings.cache_clear()

    db = SessionLocal()
    try:
        scan = Scan(
            user_id=test_client.test_user_id,
            project_name="Missing Key Test",
            scan_type="code",
            status="COMPLETED",
            total_findings=1,
            high_count=1,
            security_score=85,
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        finding = Finding(
            scan_id=scan.id,
            title="SQL Injection",
            severity="HIGH",
            category="Injection",
            file_path="app.py",
            line_start=1,
            line_end=1,
            scanner="semgrep",
            rule_id="sql-inj",
            description="SQL concat",
            code_snippet="cur.execute(q)",
            status="OPEN",
            ai_status="NOT_REQUESTED",
        )
        db.add(finding)
        db.commit()
        db.refresh(finding)
        fid = finding.id
    finally:
        db.close()

    with pytest.raises(AIUnavailableError, match="GEMINI_API_KEY"):
        get_genai_client()

    resp = test_client.post(f"/api/findings/{fid}/analyze", json={"force": True})
    assert resp.status_code == 503
    assert "GEMINI_API_KEY" in resp.json()["detail"]


@pytest.mark.parametrize(
    "code,status,message",
    [
        (400, "INVALID_ARGUMENT", "API key not valid. Please pass a valid API key. (API_KEY_INVALID) key=FAKE_KEY_SECRET"),
        (401, "UNAUTHENTICATED", "Invalid authentication credentials for key=FAKE_KEY_SECRET"),
        (403, "PERMISSION_DENIED", "Caller does not have permission for key=FAKE_KEY_SECRET"),
    ],
)
def test_invalid_gemini_key_fails_fast_without_retry_or_leak(
    monkeypatch: pytest.MonkeyPatch, code: int, status: str, message: str
):
    monkeypatch.setenv("GEMINI_API_KEY", "FAKE_KEY_SECRET")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_FALLBACK_MODELS", "gemini-3.5-flash,gemini-3.5-flash-lite")
    monkeypatch.setenv("AI_MAX_RETRIES", "3")
    get_settings.cache_clear()

    api_err = genai_errors.APIError(code, {"error": {"code": code, "status": status, "message": message}})
    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = api_err

    with patch.object(security_agent, "get_genai_client", return_value=(fake_client, "gemini-2.5-flash")), \
         patch("app.agents.security_agent.time.sleep") as sleep_mock:
        with pytest.raises(AIAnalysisError) as exc_info:
            call_gemini_structured("prompt", "sys", AIAnalysisPayload)

    assert fake_client.models.generate_content.call_count == 1
    sleep_mock.assert_not_called()
    err_text = str(exc_info.value)
    assert "GEMINI_API_KEY" in err_text
    assert "FAKE_KEY_SECRET" not in err_text
    assert extract_error_message(api_err) == err_text


# ---------------------------------------------------------------------------
# GitHub repository retrieval fixes
# ---------------------------------------------------------------------------


def test_parse_github_url_strips_query_and_fragment_safely():
    ref = parse_github_url("https://github.com/octocat/Hello-World?tab=readme-ov-file#readme")
    assert ref.owner == "octocat"
    assert ref.repo == "Hello-World"
    ref_git = parse_github_url("https://github.com/octocat/Hello-World.git/")
    assert ref_git.owner == "octocat"
    assert ref_git.repo == "Hello-World"
    with pytest.raises(GitHubError):
        parse_github_url("https://user:pass@github.com/octocat/Hello-World?foo=bar")


def test_public_repo_succeeds_when_github_token_missing(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    get_settings.cache_clear()

    calls: list[tuple[str, str | None]] = []
    client_instances: list[object] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            client_instances.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            calls.append((str(req.url), req.headers.get("Authorization")))
            if str(req.url).endswith("/branches?per_page=100"):
                return _make_response(200, str(req.url), json_body=[{"name": "main"}, {"name": "dev"}])
            return _make_response(200, str(req.url), json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        info = get_repo_info(RepoRef("octocat", "Hello-World"))

    assert info["full_name"] == "octocat/Hello-World"
    assert info["branches"] == ["main", "dev"]
    assert len(client_instances) == 1
    assert len(calls) == 2
    assert all(auth is None for _, auth in calls)


def test_public_repo_succeeds_first_attempt_without_token(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    get_settings.cache_clear()

    calls: list[tuple[str, str | None]] = []
    client_instances: list[object] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            client_instances.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            calls.append((str(req.url), req.headers.get("Authorization")))
            if str(req.url).endswith("/branches?per_page=100"):
                return _make_response(200, str(req.url), json_body=[{"name": "main"}, {"name": "dev"}])
            return _make_response(200, str(req.url), json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        info = get_repo_info(RepoRef("octocat", "Hello-World"))

    assert info["full_name"] == "octocat/Hello-World"
    assert info["branches"] == ["main", "dev"]
    assert len(client_instances) == 1
    assert len(calls) == 2
    assert all(auth is None for _, auth in calls)


def test_public_repo_with_expired_token_falls_back_anonymously_on_first_attempt(
    test_client, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    expired_token = "ghp_ExpiredUnitTestToken0000000000000000"
    monkeypatch.setenv("GITHUB_TOKEN", expired_token)
    get_settings.cache_clear()

    calls: list[tuple[str, str | None]] = []
    tar_bytes = _make_tar_gz({"app.py": b"print('hello')\n"})

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            url = str(req.url)
            auth = req.headers.get("Authorization")
            calls.append((url, auth))
            if auth is not None:
                return _make_response(401, url, json_body={"message": "Bad credentials"})
            if url.endswith("/branches?per_page=100"):
                return _make_response(200, url, json_body=[{"name": "main"}])
            if "/tarball/" in url:
                return _make_response(200, url, content=tar_bytes)
            if url.endswith("/repos/octocat/does-not-exist"):
                return _make_response(404, url, json_body={"message": "Not Found"})
            return _make_response(200, url, json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        resp = test_client.post(
            "/api/scans/github/inspect",
            json={"repository_url": "https://github.com/octocat/Hello-World"},
        )
        assert resp.status_code == 200
        assert resp.json()["full_name"] == "octocat/Hello-World"

        # Subsequent download in same process skips the known-expired token (no repeat 401!).
        stats = download_repository(RepoRef("octocat", "Hello-World"), "main", tmp_path)
        assert stats["files"] == 1

        # Subsequent 404 on a nonexistent repo reports 404 Not Found — NEVER "token expired"!
        missing = test_client.post(
            "/api/scans/github/inspect",
            json={"repository_url": "https://github.com/octocat/does-not-exist"},
        )
        assert missing.status_code == 404
        assert "not found" in missing.json()["detail"].lower()
        assert "expired" not in missing.json()["detail"].lower()

    # Exactly ONE call ever sent the expired token (the very first metadata call).
    token_calls = [c for c in calls if c[1] is not None]
    assert len(token_calls) == 1
    assert token_calls[0][0].endswith("/repos/octocat/Hello-World")


def test_public_repo_with_scoped_403_token_retries_anonymously(monkeypatch: pytest.MonkeyPatch):
    scoped_token = "ghp_ScopedUnitTestToken00000000000000000"
    monkeypatch.setenv("GITHUB_TOKEN", scoped_token)
    get_settings.cache_clear()

    seen_auth: list[str | None] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            auth = req.headers.get("Authorization")
            seen_auth.append(auth)
            if auth is not None:
                return _make_response(
                    403,
                    str(req.url),
                    headers={"x-ratelimit-remaining": "4900"},
                    json_body={"message": "Resource not accessible by personal access token"},
                )
            if str(req.url).endswith("/branches?per_page=100"):
                return _make_response(200, str(req.url), json_body=[{"name": "main"}])
            return _make_response(200, str(req.url), json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        info = get_repo_info(RepoRef("octocat", "Hello-World"))

    assert info["full_name"] == "octocat/Hello-World"
    assert seen_auth[0] == f"Bearer {scoped_token}"
    assert seen_auth[1:] == [None, None]


def test_public_repo_with_valid_optional_token_uses_auth_only_on_api_host(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    valid_token = "ghp_ValidUnitTestToken000000000000000000"
    monkeypatch.setenv("GITHUB_TOKEN", valid_token)
    get_settings.cache_clear()

    seen: list[tuple[str, str | None]] = []
    tar_bytes = _make_tar_gz({"main.py": b"x = 1\n"})

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            url = str(req.url)
            auth = req.headers.get("Authorization")
            seen.append((url, auth))
            if url.endswith("/repos/octocat/public-repo"):
                assert auth == f"Bearer {valid_token}"
                return _make_response(200, url, json_body=_repo_payload("octocat/public-repo", private=False))
            if url.endswith("/branches?per_page=100"):
                assert auth == f"Bearer {valid_token}"
                return _make_response(200, url, json_body=[{"name": "main"}])
            if url.startswith("https://api.github.com/repos/octocat/public-repo/tarball/"):
                assert auth == f"Bearer {valid_token}"
                return _make_response(
                    302,
                    url,
                    headers={"Location": "https://codeload.github.com/octocat/public-repo/legacy.tar.gz/main"},
                )
            if url.startswith("https://codeload.github.com/"):
                # Authorization header must never leak to codeload redirect host.
                assert auth is None
                return _make_response(200, url, content=tar_bytes)
            raise AssertionError(f"Unexpected URL: {url}")

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        info = get_repo_info(RepoRef("octocat", "public-repo"))
        stats = download_repository(RepoRef("octocat", "public-repo"), "main", tmp_path)

    assert info["private"] is False
    assert stats["files"] == 1
    assert any(u.startswith("https://codeload.github.com/") for u, _ in seen)


def test_private_repo_rejected_as_unsupported(test_client, monkeypatch: pytest.MonkeyPatch):
    valid_token = "ghp_ValidPrivateToken000000000000000000"
    monkeypatch.setenv("GITHUB_TOKEN", valid_token)
    get_settings.cache_clear()

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            return _make_response(200, str(req.url), json_body=_repo_payload("org/private-secret", private=True))

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        resp = test_client.post(
            "/api/scans/github/inspect",
            json={"repository_url": "https://github.com/org/private-secret"},
        )

    assert resp.status_code == 403
    assert "private" in resp.json()["detail"].lower()
    assert "not supported" in resp.json()["detail"].lower()
    assert "expired" not in resp.json()["detail"].lower()


def test_nonexistent_repo_after_expired_token_reports_404_not_expired_token(
    test_client, monkeypatch: pytest.MonkeyPatch
):
    expired_token = "ghp_ExpiredPrivateToken00000000000000000"
    monkeypatch.setenv("GITHUB_TOKEN", expired_token)
    get_settings.cache_clear()

    attempts = 0

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            nonlocal attempts
            attempts += 1
            if req.headers.get("Authorization") is not None:
                return _make_response(401, str(req.url), json_body={"message": "Bad credentials"})
            return _make_response(404, str(req.url), json_body={"message": "Not Found"})

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        resp = test_client.post(
            "/api/scans/github/inspect",
            json={"repository_url": "https://github.com/org/nonexistent-repo"},
        )

    assert resp.status_code == 404
    assert "not found" in resp.json()["detail"].lower()
    assert "expired" not in resp.json()["detail"].lower()
    assert expired_token not in resp.json()["detail"]
    # 1 authenticated call + 1 anonymous fallback check (no retry loop!)
    assert attempts == 2


@pytest.mark.parametrize(
    "status_code,headers,body,expected_status,expected_substr",
    [
        (403, {"x-ratelimit-remaining": "0"}, {"message": "API rate limit exceeded"}, 429, "rate limit"),
        (403, {"retry-after": "60"}, {"message": "You have exceeded a secondary rate limit"}, 429, "rate limit"),
        (429, {}, {"message": "Too many requests"}, 429, "rate limit"),
        (403, {"x-ratelimit-remaining": "50"}, {"message": "Resource not accessible by integration"}, 403, "denied access"),
        (404, {}, {"message": "Not Found"}, 404, "not found"),
        (409, {}, {"message": "Git Repository is empty."}, 422, "empty"),
        (422, {}, {"message": "Validation Failed"}, 422, "invalid github request"),
        (500, {}, {"message": "Server Error"}, 502, "temporarily unavailable"),
        (503, {}, {"message": "Service Unavailable"}, 502, "temporarily unavailable"),
    ],
)
def test_github_error_classification(
    monkeypatch: pytest.MonkeyPatch,
    status_code: int,
    headers: dict[str, str],
    body: dict,
    expected_status: int,
    expected_substr: str,
):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    get_settings.cache_clear()

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            return _make_response(status_code, str(req.url), headers=headers, json_body=body)

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient), \
         patch.object(github_service.time, "sleep"):
        with pytest.raises(GitHubError) as exc_info:
            get_repo_info(RepoRef("octocat", "test-repo"))

    assert exc_info.value.status_code == expected_status
    assert expected_substr in exc_info.value.message.lower()


def test_github_500_retries_and_recovers(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    get_settings.cache_clear()

    attempts = 0
    sleeps: list[float] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return _make_response(500, str(req.url), json_body={"message": "Internal Error"})
            if str(req.url).endswith("/branches?per_page=100"):
                return _make_response(200, str(req.url), json_body=[{"name": "main"}])
            return _make_response(200, str(req.url), json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient), \
         patch.object(github_service.time, "sleep", side_effect=sleeps.append):
        info = get_repo_info(RepoRef("octocat", "Hello-World"))

    assert info["full_name"] == "octocat/Hello-World"
    assert attempts == 3
    assert sleeps == [0.5]


def test_end_to_end_public_github_scan_with_real_scanners(test_client, monkeypatch: pytest.MonkeyPatch):
    """Retrieve a public tarball without GITHUB_TOKEN and execute all real scanners via _execute_pipeline."""
    from app.database import SessionLocal
    from app.services.scan_orchestrator import _execute_pipeline

    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    get_settings.cache_clear()

    sample_py = (
        b"import subprocess\n"
        b"def run(cmd):\n"
        b"    return subprocess.check_output(cmd, shell=True)\n"
    )
    tar_bytes = _make_tar_gz({"app.py": sample_py})

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            assert req.headers.get("Authorization") is None
            url = str(req.url)
            if "/tarball/" in url:
                return _make_response(200, url, content=tar_bytes)
            if url.endswith("/branches?per_page=100"):
                return _make_response(200, url, json_body=[{"name": "main"}])
            return _make_response(200, url, json_body=_repo_payload("octocat/sample-vuln"))

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient):
        db = SessionLocal()
        try:
            scan = Scan(
                user_id=test_client.test_user_id,
                project_name="octocat/sample-vuln",
                repository_url="https://github.com/octocat/sample-vuln",
                branch="main",
                scan_type="github",
                status="QUEUED",
                current_stage="QUEUED",
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            scan_id = scan.id
        finally:
            db.close()

        _execute_pipeline(scan_id, None, RepoRef("octocat", "sample-vuln"), "main", auto_analyze=False)

    res = test_client.get(f"/api/scans/{scan_id}")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "COMPLETED"
    assert data["total_findings"] >= 1
    assert set(data["scanner_summary"].keys()) >= {"semgrep", "bandit", "gitleaks", "pip-audit"}


def test_transient_network_error_retries_and_succeeds(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    get_settings.cache_clear()

    attempts = 0
    sleeps: list[float] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise httpx.ConnectError("transient network blip", request=req)
            if str(req.url).endswith("/branches?per_page=100"):
                return _make_response(200, str(req.url), json_body=[{"name": "main"}])
            return _make_response(200, str(req.url), json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient), \
         patch.object(github_service.time, "sleep", side_effect=sleeps.append):
        info = get_repo_info(RepoRef("octocat", "Hello-World"))

    assert info["full_name"] == "octocat/Hello-World"
    assert attempts == 3  # 1 failed + 1 recovered metadata + 1 branches
    assert sleeps == [0.5]


def test_inspect_then_create_scan_reuses_cache_and_skips_branches_when_uncached(
    test_client, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("GITHUB_TOKEN", "")
    get_settings.cache_clear()

    seen_urls: list[str] = []

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def build_request(self, method: str, url: str, headers: dict[str, str]):
            return httpx.Request(method, url, headers=headers)

        def send(self, req: httpx.Request, stream: bool = False, follow_redirects: bool = False):
            url = str(req.url)
            seen_urls.append(url)
            if url.endswith("/branches?per_page=100"):
                return _make_response(200, url, json_body=[{"name": "main"}])
            return _make_response(200, url, json_body=_repo_payload())

    with patch.object(github_service, "assert_public_host"), \
         patch.object(github_service.httpx, "Client", _FakeClient), \
         patch("app.api.scans.submit_github_scan"):
        # 1. Inspect -> 2 requests (/repos + /branches)
        r1 = test_client.post(
            "/api/scans/github/inspect",
            json={"repository_url": "https://github.com/octocat/Hello-World"},
        )
        assert r1.status_code == 200
        assert len(seen_urls) == 2

        # 2. Immediate create scan -> 0 extra GitHub API calls (served from 60s cache)
        r2 = test_client.post(
            "/api/scans/github",
            json={"repository_url": "https://github.com/octocat/Hello-World", "branch": "main"},
        )
        assert r2.status_code == 202
        assert len(seen_urls) == 2

        # 3. Uncached create scan -> 1 request only (skips /branches)
        reset_github_cache()
        seen_urls.clear()
        r3 = test_client.post(
            "/api/scans/github",
            json={"repository_url": "https://github.com/octocat/Hello-World", "branch": "main"},
        )
        assert r3.status_code == 202
        assert seen_urls == ["https://api.github.com/repos/octocat/Hello-World"]
