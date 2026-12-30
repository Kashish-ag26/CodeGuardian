"""Finding normalization: snippet extraction, secret redaction and cross-scanner de-duplication."""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

from app.scanners.base import SEVERITY_RANK, NormalizedFinding
from app.utils.files import read_lines, safe_join
from app.utils.redaction import redact_text

SCANNER_PRIORITY = {"semgrep": 0, "bandit": 1, "gitleaks": 2, "pip-audit": 3}
CONF_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, None: 3}
MAX_SNIPPET_LINES = 15
CONTEXT_LINES = 5


def attach_code(findings: list[NormalizedFinding], workspace: Path, known_secrets: set[str]) -> None:
    cache: dict[str, list[str]] = {}
    for f in findings:
        if not f.file_path or not f.line_start:
            continue
        try:
            path = safe_join(workspace, f.file_path)
        except ValueError:
            continue
        lines = cache.setdefault(f.file_path, read_lines(path))
        if not lines:
            continue
        start = max(1, f.line_start)
        end = min(len(lines), max(start, f.line_end or start), start + MAX_SNIPPET_LINES - 1)
        snippet = "\n".join(lines[start - 1:end])
        ctx_start = max(1, start - CONTEXT_LINES)
        ctx_end = min(len(lines), end + CONTEXT_LINES)
        context = "\n".join(lines[ctx_start - 1:ctx_end])
        f.code_snippet = redact_text(snippet, known_secrets)
        f.code_context = redact_text(context, known_secrets)
        f.context_start_line = ctx_start


def _dedup_key(f: NormalizedFinding) -> tuple:
    if f.vuln_type:
        return (f.file_path, f.line_start, f.vuln_type)
    return (f.file_path, f.line_start, f.scanner, f.rule_id)


def _rank(f: NormalizedFinding) -> tuple:
    return (SEVERITY_RANK.get(f.severity, 9), CONF_RANK.get(f.confidence, 3), SCANNER_PRIORITY.get(f.scanner, 9))


def deduplicate(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Merge findings that describe the same weakness class at the same file+line.

    The highest-severity detection becomes the primary record; every other detection is preserved in
    ``extra.related_detections`` so scanner provenance and original rule IDs are never lost.
    Findings with an unknown vulnerability class are only merged if they share scanner+rule.
    """
    groups: "OrderedDict[tuple, list[NormalizedFinding]]" = OrderedDict()
    for f in findings:
        groups.setdefault(_dedup_key(f), []).append(f)
    merged: list[NormalizedFinding] = []
    for group in groups.values():
        group.sort(key=_rank)
        primary = group[0]
        related = []
        seen = {(primary.scanner, primary.rule_id)}
        for other in group[1:]:
            if (other.scanner, other.rule_id) in seen:
                continue
            seen.add((other.scanner, other.rule_id))
            related.append({
                "scanner": other.scanner, "rule_id": other.rule_id, "severity": other.severity,
                "title": other.title, "cwe": other.cwe, "description": other.description[:500],
                "confidence": other.confidence,
            })
            for ref in other.extra.get("references", []) or []:
                refs = primary.extra.setdefault("references", [])
                if ref not in refs and len(refs) < 8:
                    refs.append(ref)
            if not primary.cwe and other.cwe:
                primary.cwe = other.cwe
            if not primary.owasp and other.owasp:
                primary.owasp = other.owasp
            if other.scanner == "gitleaks" and other.extra.get("secret_classification"):
                for meta_key in (
                    "secret_classification",
                    "classification_reasoning",
                    "original_scanner_severity",
                    "original_gitleaks_evidence",
                ):
                    if meta_key not in primary.extra and meta_key in other.extra:
                        primary.extra[meta_key] = other.extra[meta_key]
        primary.extra["related_detections"] = related
        primary.extra["detected_by"] = sorted({primary.scanner, *(r["scanner"] for r in related)})
        merged.append(primary)
    merged.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_start or 0))
    return merged


def redact_all(findings: list[NormalizedFinding], known_secrets: set[str]) -> None:
    for f in findings:
        f.description = redact_text(f.description, known_secrets) or ""
        for rel in f.extra.get("related_detections", []) or []:
            rel["description"] = redact_text(rel.get("description"), known_secrets)
        f.secret = None  # drop raw value once redaction is complete
