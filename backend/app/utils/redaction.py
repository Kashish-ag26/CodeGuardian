"""Secret redaction helpers.

Used to ensure detected credentials never reach API responses, AI prompts, logs or reports.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

# Generic patterns for common credential formats (defence in depth – gitleaks is the primary detector).
_GENERIC_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    re.compile(r"\bAQ\.[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bnpg_[A-Za-z0-9]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
]

# key = "value" style assignments where the key name suggests a credential
_ASSIGNMENT = re.compile(
    r"""(?ix)
    (\b[\w\-]*(?:password|passwd|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|credential|auth)[\w\-]*\b
      \s*[:=]\s*)
    (['"])([^'"\n]{4,})(\2)
    """
)


def mask_secret(secret: str) -> str:
    """Return a masked preview, e.g. ghp_********************abcd."""
    s = secret.strip()
    if len(s) <= 8:
        return "*" * len(s)
    keep = 4
    return s[:keep] + "*" * min(len(s) - 2 * keep, 24) + s[-keep:]


def redact_text(text: str | None, known_secrets: Iterable[str] = ()) -> str | None:
    if not text:
        return text
    out = text
    for secret in sorted({s for s in known_secrets if s and len(s) >= 4}, key=len, reverse=True):
        out = out.replace(secret, mask_secret(secret))
    for pat in _GENERIC_PATTERNS:
        out = pat.sub(lambda m: mask_secret(m.group(0)) if "PRIVATE KEY" not in m.group(0) else "[REDACTED PRIVATE KEY]", out)
    out = _ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}{mask_secret(m.group(3))}{m.group(4)}", out)
    return out


_BANDIT_SECRET_MSG = re.compile(r"(Possible hardcoded password:\s*)'(.*)'", re.IGNORECASE)


def redact_scanner_message(message: str, known_secrets: Iterable[str] = ()) -> str:
    message = _BANDIT_SECRET_MSG.sub(lambda m: f"{m.group(1)}'{mask_secret(m.group(2))}'", message)
    return redact_text(message, known_secrets) or ""
