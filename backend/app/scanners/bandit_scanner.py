"""Bandit integration – Python-specific security linting."""
from __future__ import annotations

import json
import time
from pathlib import Path

from app.scanners.base import NormalizedFinding, ScannerResult, ToolNotFound, ToolTimeout, find_tool, rel_path, run_tool, short_error
from app.scanners.taxonomy import classify, pretty_rule_name
from app.utils.redaction import redact_scanner_message

NAME = "bandit"

# Bandit's CWE metadata is coarse for some tests; use more precise CWEs for classification/dedup.
CWE_OVERRIDES = {
    "B102": 95, "B307": 95, "B201": 489, "B506": 502, "B608": 89,
    "B105": 259, "B106": 259, "B107": 259, "B301": 502, "B403": 502,
}


def parse_output(data: dict) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for r in data.get("results", []):
        test_id = r.get("test_id", "B000")
        cwe_num = CWE_OVERRIDES.get(test_id) or (r.get("issue_cwe") or {}).get("id")
        rule_id = f"{test_id}:{r.get('test_name', '')}"
        category, vtype, owasp, eff = classify(cwe_num, r.get("test_name", ""), r.get("issue_text", ""))
        lines = r.get("line_range") or [r.get("line_number")]
        findings.append(
            NormalizedFinding(
                title=vtype or pretty_rule_name(r.get("test_name", test_id)),
                severity=(r.get("issue_severity") or "MEDIUM").upper(),
                scanner=NAME,
                rule_id=rule_id,
                file_path=rel_path(r.get("filename", "")),
                line_start=r.get("line_number"),
                line_end=max([ln for ln in lines if ln] or [r.get("line_number")]),
                description=redact_scanner_message(r.get("issue_text", "")),
                category=category,
                vuln_type=vtype,
                cwe=f"CWE-{eff}" if eff else None,
                owasp=owasp,
                confidence=(r.get("issue_confidence") or "").upper() or None,
                extra={
                    "test_id": test_id,
                    "references": [u for u in [r.get("more_info"), (r.get("issue_cwe") or {}).get("link")] if u],
                    "bandit_cwe": (r.get("issue_cwe") or {}).get("id"),
                },
            )
        )
    return findings


def scan(workspace: Path, has_python: bool) -> ScannerResult:
    start = time.monotonic()
    if not has_python:
        return ScannerResult(NAME, "SKIPPED", message="No Python files found – Bandit only analyses Python.")
    try:
        exe = find_tool("bandit")
    except ToolNotFound as e:
        return ScannerResult(NAME, "FAILED", message=str(e))
    args = [exe, "-r", ".", "-f", "json", "-q", "-x", "./node_modules,./.git,./.venv,./venv"]
    try:
        res = run_tool(args, cwd=workspace)
    except ToolTimeout as e:
        return ScannerResult(NAME, "FAILED", message=str(e), duration=time.monotonic() - start)
    try:
        data = json.loads(res.stdout or "")
    except json.JSONDecodeError:
        return ScannerResult(NAME, "FAILED", message=f"Bandit failed: {short_error(res.stderr) or 'invalid JSON output'}",
                             duration=time.monotonic() - start)
    findings = parse_output(data)
    errors = data.get("errors") or []
    msg = f"{len(errors)} file(s) could not be parsed by Bandit" if errors else "Python security checks completed"
    return ScannerResult(NAME, "COMPLETED", findings, msg, time.monotonic() - start)
