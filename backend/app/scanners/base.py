"""Shared scanner primitives: normalized finding type, result container and a hardened subprocess runner."""
from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.config import BACKEND_DIR, PROJECT_ROOT, get_settings

log = logging.getLogger(__name__)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = more severe

SCANNER_HOME = Path(os.environ.get("SCANNER_HOME") or (BACKEND_DIR / ".scanner_home"))


@dataclass
class NormalizedFinding:
    title: str
    severity: str
    scanner: str
    rule_id: str
    file_path: str
    line_start: int | None
    line_end: int | None
    description: str
    category: str = "Other"
    vuln_type: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    confidence: str | None = None
    status: str = "OPEN"
    extra: dict = field(default_factory=dict)
    code_snippet: str | None = None
    code_context: str | None = None
    context_start_line: int | None = None
    # Transient: raw secret value (gitleaks only). NEVER persisted or returned.
    secret: str | None = field(default=None, repr=False)


@dataclass
class ScannerResult:
    scanner: str
    status: str  # COMPLETED | FAILED | SKIPPED
    findings: list[NormalizedFinding] = field(default_factory=list)
    message: str = ""
    duration: float = 0.0
    version: str | None = None

    def summary(self) -> dict:
        return {
            "status": self.status,
            "findings": len(self.findings),
            "message": self.message,
            "duration": round(self.duration, 2),
        }


class ToolNotFound(RuntimeError):
    pass


class ToolTimeout(RuntimeError):
    pass


def find_tool(name: str) -> str:
    candidates = [
        Path(sys.executable).parent / name,
        BACKEND_DIR / ".venv" / "bin" / name,
        PROJECT_ROOT / ".tools" / "bin" / name,
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return str(c)
    found = shutil.which(name)
    if found:
        return found
    raise ToolNotFound(f"'{name}' executable not found. See README 'Scanner installation'.")


def _resolve_scanner_home() -> Path:
    configured = Path(os.environ.get("SCANNER_HOME") or SCANNER_HOME)
    try:
        configured.mkdir(parents=True, exist_ok=True)
        return configured
    except OSError:
        fallback = Path(tempfile.gettempdir()) / "codeguardian_scanner_home"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


def _scanner_env() -> dict[str, str]:
    """Minimal environment: no API keys/tokens are inherited by scanner processes."""
    home = _resolve_scanner_home()
    tool_dirs = [str(Path(sys.executable).parent), str(PROJECT_ROOT / ".tools" / "bin")]
    env = {
        "PATH": os.pathsep.join(tool_dirs + [os.environ.get("PATH", "/usr/bin:/bin")]),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "XDG_CACHE_HOME": str(home / "cache"),
    }
    for proxy in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
                  "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        if proxy in os.environ:
            env[proxy] = os.environ[proxy]
    return env


def _limit_resources() -> None:  # pragma: no cover - runs in child process
    try:
        import resource

        settings = get_settings()
        cpu = settings.scanner_timeout_seconds + 30
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        if settings.enforce_rlimit_as:
            mem = settings.scanner_memory_limit_mb * 1024 * 1024
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
            except (ValueError, OSError):
                pass  # not enforceable on macOS
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass


def run_tool(args: list[str], cwd: Path, timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    """Run a scanner with an argument array (never shell=True), a timeout and resource limits."""
    timeout = timeout or get_settings().scanner_timeout_seconds
    start = time.monotonic()
    proc = subprocess.Popen(  # noqa: S603 - args is a fixed list, no shell
        args,
        cwd=str(cwd),
        env=_scanner_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        start_new_session=True,
        preexec_fn=_limit_resources if os.name == "posix" else None,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            proc.kill()
        proc.communicate()
        raise ToolTimeout(f"{Path(args[0]).name} exceeded the {timeout}s timeout")
    log.info("%s finished rc=%s in %.1fs", Path(args[0]).name, proc.returncode, time.monotonic() - start)
    return subprocess.CompletedProcess(args, proc.returncode, out, err)


def tool_version(name: str, args: list[str] | None = None) -> str | None:
    try:
        exe = find_tool(name)
        res = run_tool([exe, *(args or ["--version"])], cwd=SCANNER_HOME if SCANNER_HOME.exists() else Path.cwd(), timeout=60)
        text = (res.stdout or res.stderr).strip().splitlines()
        return text[0][:80] if text else None
    except Exception:
        return None


def rel_path(path: str) -> str:
    p = path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def short_error(stderr: str, limit: int = 400) -> str:
    from app.utils.redaction import redact_text

    lines = [ln for ln in (stderr or "").strip().splitlines() if ln.strip()]
    return (redact_text("\n".join(lines[-5:])) or "")[:limit]
