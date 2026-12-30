"""Gitleaks integration – secret and credential detection with contextual false-positive triage.

The raw report is written to a private (0700) temp directory, parsed, and deleted immediately.
Raw secret values are held only in memory long enough to run contextual classification, build
masked previews, and redact code snippets; they are never persisted, logged, returned by the API,
or sent to the AI model.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path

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
from app.scanners.taxonomy import A07
from app.utils.files import read_lines, safe_join, secure_rmtree
from app.utils.redaction import mask_secret

NAME = "gitleaks"

CLASS_CONFIRMED = "Confirmed"
CLASS_POTENTIAL = "Potential"
CLASS_FALSE_POSITIVE = "False Positive"
CLASS_NEEDS_REVIEW = "Needs Review"

_CONTEXT_RADIUS = 5

# Ordinary human-readable identifier slugs (e.g. medium_priority_15, high-achiever-20, focusSessions5)
_SNAKE_OR_KEBAB_SLUG = re.compile(r"^[a-z][a-z0-9]*(?:[_-][a-z0-9]+){1,6}$")
_CAMEL_SLUG = re.compile(r"^[a-z]+(?:[A-Z][a-z0-9]+){1,5}[0-9]*$")

# Explicit placeholder / template values
_PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?:your|my|insert|enter|replace)[-_a-z0-9]*(?:key|token|secret|password)[-_a-z0-9]*$", re.IGNORECASE),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^(?:changeme|placeholder|todo|none|null|undefined|redacted|xxx+|x{8,}|\*{8,}|0{12,})$", re.IGNORECASE),
)

# Synthetic test markers inside provider-shaped tokens (kept as Potential so test suites still catch them)
_SYNTHETIC_MARKERS = re.compile(r"(?:example|faketest|fake_test|testkey|testtoken|dummy|sample|mock)", re.IGNORECASE)

# Non-credential UI / seed / metadata record fields
_RECORD_SCHEMA_FIELD = re.compile(
    r"""(?ix)
    (?:^|[,{\s])
    (?:title|description|label|icon|badge|category|points|slug|displayName|display_name|subtitle|tooltip|color|emoji)
    \s*:\s*
    """
)
_SIBLING_KEY_SLUG = re.compile(r"""(?i)\bkey\s*:\s*['"][a-z][a-z0-9_-]{3,40}['"]""")

# Explicit auth / credential usage indicators in surrounding code
_AUTH_USAGE_RE = re.compile(
    r"""(?ix)
    \b(?:
        authorization|bearer|api[_\-]?key|apikey|secret[_\-]?key|secretkey|
        access[_\-]?token|accesstoken|auth[_\-]?token|client[_\-]?secret|
        private[_\-]?key|x-api-key|x-auth-token|webhook[_\-]?secret|
        aws_access_key_id|aws_secret_access_key|stripe_secret_key|stripe_api_key|
        github_token|gh_token|headers|credentials?|authenticate|os\.environ|process\.env
    )\b
    """
)


def _severity(rule_id: str) -> str:
    r = rule_id.lower()
    if "private-key" in r or "aws" in r or "gcp" in r or "azure" in r:
        return "CRITICAL"
    if "generic" in r:
        return "MEDIUM"
    return "HIGH"


def _is_generic_rule(rule_id: str) -> bool:
    return rule_id.lower().startswith("generic")


def _char_class_diversity(value: str) -> int:
    classes = 0
    if any(c.islower() for c in value):
        classes += 1
    if any(c.isupper() for c in value):
        classes += 1
    if any(c.isdigit() for c in value):
        classes += 1
    if any(not c.isalnum() for c in value):
        classes += 1
    return classes


def _is_identifier_slug(value: str) -> bool:
    if not value or len(value) > 48:
        return False
    return bool(_SNAKE_OR_KEBAB_SLUG.match(value) or _CAMEL_SLUG.match(value))


def _is_obvious_placeholder(value: str) -> bool:
    s = (value or "").strip()
    if not s:
        return False
    return any(pat.match(s) for pat in _PLACEHOLDER_PATTERNS)


def _has_synthetic_test_marker(value: str) -> bool:
    return bool(_SYNTHETIC_MARKERS.search(value or ""))


def _has_ui_or_seed_record_schema(line_text: str, surrounding_text: str) -> bool:
    combined = f"{line_text}\n{surrounding_text}"
    if len(_RECORD_SCHEMA_FIELD.findall(combined)) >= 1:
        return True
    if len(_SIBLING_KEY_SLUG.findall(combined)) >= 2:
        return True
    return False


def _has_auth_usage_context(line_text: str, surrounding_text: str) -> bool:
    return bool(_AUTH_USAGE_RE.search(f"{line_text}\n{surrounding_text}"))


def classify_secret_finding(
    rule_id: str,
    secret: str,
    entropy: float,
    line_text: str = "",
    surrounding_text: str = "",
) -> tuple[str, str, str, str, str]:
    """Contextually classify a Gitleaks match using multi-signal checks.

    Returns (classification, effective_severity, effective_status, confidence, reasoning).
    Never includes the raw secret value in `reasoning`.
    Never dismisses a finding based solely on variable name or file path.
    """
    orig_sev = _severity(rule_id)
    is_generic = _is_generic_rule(rule_id)
    has_secret = bool(secret and secret != "REDACTED")
    has_context = bool(line_text.strip() or surrounding_text.strip())
    seed_schema = _has_ui_or_seed_record_schema(line_text, surrounding_text) if has_context else False
    auth_usage = _has_auth_usage_context(line_text, surrounding_text) if has_context else False
    diversity = _char_class_diversity(secret) if has_secret else 0

    if has_secret and _is_obvious_placeholder(secret):
        return (
            CLASS_FALSE_POSITIVE,
            "INFO",
            "FALSE_POSITIVE",
            "LOW",
            f"Rule '{rule_id}' matched a template/placeholder pattern rather than a live credential value. Original scanner evidence is preserved for inspection.",
        )

    if is_generic and has_secret and _is_identifier_slug(secret):
        if seed_schema:
            return (
                CLASS_FALSE_POSITIVE,
                "INFO",
                "FALSE_POSITIVE",
                "LOW",
                f"Generic rule '{rule_id}' matched a human-readable identifier slug inside a structured data/UI record (alongside descriptive fields or sibling 'key' slugs), not a credential. Original Gitleaks evidence is preserved.",
            )
        if has_context and not auth_usage:
            return (
                CLASS_FALSE_POSITIVE,
                "INFO",
                "FALSE_POSITIVE",
                "LOW",
                f"Generic rule '{rule_id}' matched a human-readable identifier slug without credential or authentication usage in the surrounding code. Original Gitleaks evidence is preserved.",
            )
        return (
            CLASS_NEEDS_REVIEW,
            "LOW",
            "OPEN",
            "LOW",
            f"Generic rule '{rule_id}' matched a human-readable identifier slug near authentication-related code or without surrounding context. Verify manually whether this is an identifier or a credential.",
        )

    if is_generic and seed_schema and not auth_usage and (entropy < 3.3 or diversity <= 2):
        return (
            CLASS_NEEDS_REVIEW,
            "LOW",
            "OPEN",
            "LOW",
            f"Generic rule '{rule_id}' matched a low-complexity value inside a structured data/UI record without authentication usage. Verify whether this is ordinary data.",
        )

    if not is_generic:
        if has_secret and _has_synthetic_test_marker(secret):
            return (
                CLASS_POTENTIAL,
                orig_sev,
                "OPEN",
                "MEDIUM",
                f"Provider-specific rule '{rule_id}' matched a credential-formatted string containing test/example markers. Kept active so test or sample credentials are still reviewed and rotated if real.",
            )
        return (
            CLASS_CONFIRMED,
            orig_sev,
            "OPEN",
            "HIGH",
            f"Specific credential rule '{rule_id}' matched a structured secret format with no placeholder or test-marker indicators.",
        )

    # Generic rule with non-slug value
    if has_secret and diversity >= 3 and len(secret) >= 20 and entropy >= 3.8 and auth_usage:
        return (
            CLASS_CONFIRMED,
            orig_sev,
            "OPEN",
            "HIGH",
            f"Generic rule '{rule_id}' matched a high-entropy, mixed-character value in an authentication/credential usage context.",
        )

    return (
        CLASS_POTENTIAL,
        orig_sev,
        "OPEN",
        "MEDIUM",
        f"Generic rule '{rule_id}' flagged a potential secret (entropy {entropy:.2f}). Manual verification is recommended to confirm whether it grants access to a real service.",
    )


def _read_finding_context(workspace: Path | None, file_path: str, line_start: int | None, line_end: int | None, cache: dict[str, list[str]]) -> tuple[str, str]:
    if workspace is None or not file_path or not line_start:
        return "", ""
    try:
        target = safe_join(workspace, file_path)
    except ValueError:
        return "", ""
    lines = cache.setdefault(file_path, read_lines(target))
    if not lines:
        return "", ""
    start = max(1, line_start)
    end = min(len(lines), max(start, line_end or start))
    line_text = "\n".join(lines[start - 1:end])
    ctx_start = max(1, start - _CONTEXT_RADIUS)
    ctx_end = min(len(lines), end + _CONTEXT_RADIUS)
    surrounding_lines = lines[ctx_start - 1:start - 1] + lines[end:ctx_end]
    return line_text, "\n".join(surrounding_lines)


def parse_output(items: list[dict], workspace: Path | None = None) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    line_cache: dict[str, list[str]] = {}
    for it in items or []:
        secret = it.get("Secret") or ""
        rule_id = it.get("RuleID", "secret")
        file_path = rel_path(it.get("File", ""))
        line_start = it.get("StartLine")
        line_end = it.get("EndLine") or line_start
        entropy = round(float(it.get("Entropy") or 0), 2)
        orig_sev = _severity(rule_id)
        masked = mask_secret(secret) if secret and secret != "REDACTED" else "[redacted]"
        raw_desc = (it.get("Description") or "Potential secret detected").strip()

        line_text, surrounding_text = _read_finding_context(workspace, file_path, line_start, line_end, line_cache)
        classification, eff_sev, eff_status, confidence, reasoning = classify_secret_finding(
            rule_id=rule_id,
            secret=secret,
            entropy=entropy,
            line_text=line_text,
            surrounding_text=surrounding_text,
        )

        findings.append(
            NormalizedFinding(
                title="Hardcoded Credentials",
                severity=eff_sev,
                scanner=NAME,
                rule_id=rule_id,
                file_path=file_path,
                line_start=line_start,
                line_end=line_end,
                description=f"{raw_desc} Detected secret: {masked}",
                category="Secrets",
                vuln_type="Hardcoded Credentials",
                cwe="CWE-798",
                owasp=A07,
                confidence=confidence,
                status=eff_status,
                extra={
                    "masked_secret": masked,
                    "entropy": entropy,
                    "secret_type": rule_id,
                    "secret_classification": classification,
                    "classification_reasoning": reasoning,
                    "original_scanner_severity": orig_sev,
                    "original_gitleaks_evidence": {
                        "rule_id": rule_id,
                        "original_severity": orig_sev,
                        "entropy": entropy,
                        "masked_secret": masked,
                        "description": raw_desc,
                    },
                    "references": [
                        "https://cwe.mitre.org/data/definitions/798.html",
                        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                    ],
                },
                secret=secret if secret and secret != "REDACTED" else None,
            )
        )
    return findings


def scan(workspace: Path) -> ScannerResult:
    start = time.monotonic()
    try:
        exe = find_tool("gitleaks")
    except ToolNotFound as e:
        return ScannerResult(NAME, "FAILED", message=str(e))
    report_dir = Path(tempfile.mkdtemp(prefix="cg_gl_"))
    os.chmod(report_dir, 0o700)
    report = report_dir / "report.json"
    try:
        args = [
            exe, "dir", ".", "--report-format", "json", "--report-path", str(report),
            "--no-banner", "--no-color", "--exit-code", "0", "--log-level", "error",
            "--max-target-megabytes", "5",
        ]
        try:
            res = run_tool(args, cwd=workspace)
        except ToolTimeout as e:
            return ScannerResult(NAME, "FAILED", message=str(e), duration=time.monotonic() - start)
        if res.returncode != 0 or not report.exists():
            return ScannerResult(
                NAME, "FAILED",
                message=f"Gitleaks failed: {short_error(res.stderr) or res.returncode}",
                duration=time.monotonic() - start,
            )
        try:
            items = json.loads(report.read_text() or "[]")
        except json.JSONDecodeError:
            return ScannerResult(NAME, "FAILED", message="Gitleaks produced invalid JSON", duration=time.monotonic() - start)
        findings = parse_output(items, workspace=workspace)
        return ScannerResult(
            NAME, "COMPLETED", findings,
            "Secret detection completed with contextual triage (values redacted)",
            time.monotonic() - start,
        )
    finally:
        secure_rmtree(report_dir)
