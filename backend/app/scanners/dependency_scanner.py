"""pip-audit integration – Python dependency vulnerability auditing.

Security note: pip-audit is always invoked with ``--no-deps --disable-pip`` against pinned requirements
so that no package is downloaded/installed and no third-party build scripts are executed.
Unpinned requirements cannot be audited safely in this mode and are reported as skipped.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path

from packaging.version import InvalidVersion, Version

from app.scanners.base import SCANNER_HOME, NormalizedFinding, ScannerResult, ToolNotFound, ToolTimeout, find_tool, run_tool, short_error
from app.scanners.taxonomy import A06
from app.utils.files import SKIP_DIRS, secure_rmtree

NAME = "pip-audit"
_REQ_NAME = re.compile(r"^requirements[\w.\-]*\.txt$", re.IGNORECASE)
_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)(\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+*\-_]+)\s*(;.*)?$")
_NETWORK_HINTS = ("connection", "network", "resolve", "timed out", "max retries", "nodename", "temporary failure", "ssl")


def find_requirement_files(workspace: Path) -> list[Path]:
    out = []
    for p in workspace.rglob("*.txt"):
        if any(part in SKIP_DIRS for part in p.relative_to(workspace).parts):
            continue
        if _REQ_NAME.match(p.name) and p.is_file() and not p.is_symlink():
            out.append(p)
    return sorted(out)[:20]


def parse_requirements(text: str) -> tuple[dict[str, tuple[str, int]], list[str]]:
    """Return ({normalized_name: (version, line_no)}, [unpinned requirement names])."""
    pinned: dict[str, tuple[str, int]] = {}
    unpinned: list[str] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        m = _PIN.match(line)
        if m and "*" not in m.group(3):
            pinned[m.group(1).lower().replace("_", "-")] = (m.group(3), i)
        else:
            unpinned.append(re.split(r"[<>=!~;\[ ]", line, maxsplit=1)[0])
    return pinned, unpinned


def _best_fix(vulns: list[dict]) -> str | None:
    versions = []
    for v in vulns:
        for fv in v.get("fix_versions") or []:
            try:
                versions.append(Version(fv))
            except InvalidVersion:
                continue
    return str(max(versions)) if versions else None


def parse_output(data: dict, req_rel: str, pinned: dict[str, tuple[str, int]]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for dep in data.get("dependencies", []):
        raw_vulns = dep.get("vulns") or []
        seen: dict[str, dict] = {}
        for v in raw_vulns:
            seen.setdefault(v.get("id"), v)
        vulns = list(seen.values())
        if not vulns:
            continue
        name = dep.get("name", "unknown")
        version = dep.get("version", "?")
        line = pinned.get(name.lower().replace("_", "-"), (None, None))[1]
        cves = sorted({a for v in vulns for a in (v.get("aliases") or []) if a.startswith("CVE-")})
        fix = _best_fix(vulns)
        advisory_ids = [v.get("id") for v in vulns]
        desc = (f"{name}=={version} matches {len(vulns)} known advisor{'y' if len(vulns) == 1 else 'ies'} "
                f"({', '.join(advisory_ids[:6])}{'…' if len(advisory_ids) > 6 else ''}).")
        if cves:
            desc += f" CVEs: {', '.join(cves[:8])}{'…' if len(cves) > 8 else ''}."
        desc += f" Upgrade to {fix} or later." if fix else " No fixed version is listed in the advisory data."
        findings.append(
            NormalizedFinding(
                title=f"Vulnerable dependency: {name} {version}",
                severity="HIGH" if len(vulns) >= 3 else "MEDIUM",
                scanner=NAME,
                rule_id=f"{name}@{version}",
                file_path=req_rel,
                line_start=line,
                line_end=line,
                description=desc,
                category="Vulnerable Dependencies",
                vuln_type=f"Vulnerable Dependency ({name})",
                cwe="CWE-1395",
                owasp=A06,
                confidence="HIGH",
                extra={
                    "package": name,
                    "installed_version": version,
                    "recommended_version": fix,
                    "cves": cves,
                    "advisories": [
                        {"id": v.get("id"), "aliases": v.get("aliases") or [], "fix_versions": v.get("fix_versions") or [],
                         "description": (v.get("description") or "")[:600]}
                        for v in vulns[:25]
                    ],
                    "severity_note": "pip-audit does not report CVSS scores. CodeGuardian assigns HIGH when 3+ advisories "
                                     "match, otherwise MEDIUM. Review each advisory for actual severity.",
                    "references": [f"https://osv.dev/vulnerability/{v.get('id')}" for v in vulns[:5]],
                },
            )
        )
    return findings


def scan(workspace: Path) -> ScannerResult:
    start = time.monotonic()
    req_files = find_requirement_files(workspace)
    if not req_files:
        return ScannerResult(NAME, "SKIPPED", message="No requirements*.txt files found.")
    try:
        exe = find_tool("pip-audit")
    except ToolNotFound as e:
        return ScannerResult(NAME, "FAILED", message=str(e))

    findings: list[NormalizedFinding] = []
    notes: list[str] = []
    failures: list[str] = []
    tmpdir = Path(tempfile.mkdtemp(prefix="cg_pa_"))
    try:
        for req in req_files:
            rel = req.relative_to(workspace).as_posix()
            pinned, unpinned = parse_requirements(req.read_text(encoding="utf-8", errors="replace"))
            if unpinned:
                notes.append(f"{rel}: {len(unpinned)} unpinned requirement(s) skipped ({', '.join(unpinned[:5])})")
            if not pinned:
                continue
            tmp_req = tmpdir / "requirements.txt"
            tmp_req.write_text("\n".join(f"{n}=={v}" for n, (v, _) in pinned.items()) + "\n")
            args = [exe, "-r", str(tmp_req), "--no-deps", "--disable-pip", "-f", "json",
                    "--progress-spinner", "off", "--cache-dir", str(SCANNER_HOME / "pip-audit-cache"), "--timeout", "30"]
            try:
                res = run_tool(args, cwd=tmpdir)
            except ToolTimeout as e:
                failures.append(f"{rel}: {e}")
                continue
            try:
                data = json.loads(res.stdout or "")
            except json.JSONDecodeError:
                err = short_error(res.stderr)
                if any(h in err.lower() for h in _NETWORK_HINTS):
                    failures.append(f"{rel}: dependency check could not be completed – vulnerability database unreachable (network unavailable?)")
                else:
                    failures.append(f"{rel}: {err or 'pip-audit failed'}")
                continue
            findings.extend(parse_output(data, rel, pinned))
            skipped = [d.get("name") for d in data.get("dependencies", []) if d.get("skip_reason")]
            if skipped:
                notes.append(f"{rel}: {len(skipped)} package(s) could not be audited ({', '.join(skipped[:5])})")
    finally:
        secure_rmtree(tmpdir)

    duration = time.monotonic() - start
    if failures and not findings and len(failures) >= len(req_files):
        return ScannerResult(NAME, "FAILED", message=" | ".join(failures + notes), duration=duration)
    msg = " | ".join(failures + notes) or f"Audited {len(req_files)} requirements file(s) against the PyPI/OSV advisory database"
    return ScannerResult(NAME, "COMPLETED", findings, msg, duration)
