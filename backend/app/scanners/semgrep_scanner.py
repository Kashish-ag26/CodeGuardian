"""Semgrep integration – multi-language static analysis (SAST)."""
from __future__ import annotations

import json
import logging
import time
from pathlib import Path

from app.config import get_settings
from app.scanners.base import (
    NormalizedFinding,
    ScannerResult,
    ToolNotFound,
    ToolTimeout,
    find_tool,
    rel_path,
    run_tool,
    short_error,
)
from app.scanners.taxonomy import classify, pretty_rule_name

log = logging.getLogger(__name__)

NAME = "semgrep"
LOCAL_RULES = Path(__file__).parent / "rules" / "codeguardian-rules.yml"

_SEV = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW", "INVENTORY": "INFO", "EXPERIMENT": "INFO"}


def _first(value) -> str | None:
    if isinstance(value, list):
        return str(value[0]) if value else None
    return str(value) if value else None


def map_severity(raw: str, metadata: dict) -> str:
    sev = _SEV.get((raw or "").upper(), "MEDIUM")
    # Escalate only when the rule itself declares both high impact and high likelihood.
    if sev == "HIGH" and str(metadata.get("impact", "")).upper() == "HIGH" and str(metadata.get("likelihood", "")).upper() == "HIGH":
        return "CRITICAL"
    return sev


def parse_output(data: dict) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        rule_id = r.get("check_id", "semgrep-rule")
        cwe_label = _first(meta.get("cwe"))
        owasp_list = meta.get("owasp") or []
        if isinstance(owasp_list, str):
            owasp_list = [owasp_list]
        owasp_2021 = next((o for o in owasp_list if "2021" in o), None)
        category, vtype, mapped_owasp, _ = classify(cwe_label, rule_id, extra.get("message", ""))
        findings.append(
            NormalizedFinding(
                title=vtype or pretty_rule_name(rule_id),
                severity=map_severity(extra.get("severity", ""), meta),
                scanner=NAME,
                rule_id=rule_id,
                file_path=rel_path(r.get("path", "")),
                line_start=(r.get("start") or {}).get("line"),
                line_end=(r.get("end") or {}).get("line"),
                description=(extra.get("message") or "").strip(),
                category=category,
                vuln_type=vtype,
                cwe=cwe_label.split(":")[0] if cwe_label else None,
                owasp=owasp_2021 or mapped_owasp,
                confidence=(str(meta.get("confidence")).upper() if meta.get("confidence") else None),
                extra={
                    "cwe_full": cwe_label,
                    "owasp_all": owasp_list,
                    "references": [u for u in (meta.get("references") or []) if isinstance(u, str)][:5],
                    "impact": meta.get("impact"),
                    "likelihood": meta.get("likelihood"),
                    "semgrep_severity": extra.get("severity"),
                    "source_rule_url": meta.get("source"),
                },
            )
        )
    return findings


def _build_args(exe: str, configs: list[str]) -> list[str]:
    settings = get_settings()
    args = [
        exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
        "--timeout", "30", "--max-target-bytes", "5000000", "--jobs", str(settings.semgrep_jobs),
        "--exclude", "node_modules", "--exclude", ".git",
    ]
    if settings.semgrep_max_memory_mb > 0:
        args += ["--max-memory", str(settings.semgrep_max_memory_mb)]
    for c in configs:
        args += ["--config", c]
    args.append(".")
    return args


def scan(workspace: Path) -> ScannerResult:
    settings = get_settings()
    start = time.monotonic()
    try:
        exe = find_tool("semgrep")
    except ToolNotFound as e:
        return ScannerResult(NAME, "FAILED", message=str(e))

    registry = [c.strip() for c in settings.semgrep_configs.split(",") if c.strip()] if settings.semgrep_use_registry else []
    attempts = ([registry + [str(LOCAL_RULES)]] if registry else []) + [[str(LOCAL_RULES)]]
    notes: list[str] = []
    for configs in attempts:
        try:
            res = run_tool(_build_args(exe, configs), cwd=workspace)
        except ToolTimeout as e:
            return ScannerResult(NAME, "FAILED", message=str(e), duration=time.monotonic() - start)
        try:
            data = json.loads(res.stdout or "{}")
        except json.JSONDecodeError:
            data = None
        if data is None or (res.returncode not in (0, 1) and not data.get("results")):
            err = short_error(res.stderr) or f"exit code {res.returncode}"
            if configs is not attempts[-1]:
                notes.append("Semgrep registry rulesets unavailable (offline?); fell back to bundled CodeGuardian rules.")
                log.warning("Semgrep registry run failed: %s", err)
                continue
            return ScannerResult(NAME, "FAILED", message=f"Semgrep failed: {err}", duration=time.monotonic() - start)
        findings = parse_output(data)
        errs = data.get("errors") or []
        msg_parts = notes + [f"Rulesets: {', '.join(Path(c).name if c.endswith('.yml') else c for c in configs)}"]
        if errs:
            msg_parts.append(f"{len(errs)} non-fatal parse/rule error(s) reported by Semgrep")
        return ScannerResult(NAME, "COMPLETED", findings, " | ".join(msg_parts), time.monotonic() - start)
    return ScannerResult(NAME, "FAILED", message="Semgrep did not run", duration=time.monotonic() - start)
