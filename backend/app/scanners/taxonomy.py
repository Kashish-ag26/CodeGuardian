"""Maps scanner rule metadata onto a common vulnerability taxonomy (category, type, CWE, OWASP 2021)."""
from __future__ import annotations

import re

A01 = "A01:2021 - Broken Access Control"
A02 = "A02:2021 - Cryptographic Failures"
A03 = "A03:2021 - Injection"
A05 = "A05:2021 - Security Misconfiguration"
A06 = "A06:2021 - Vulnerable and Outdated Components"
A07 = "A07:2021 - Identification and Authentication Failures"
A08 = "A08:2021 - Software and Data Integrity Failures"
A10 = "A10:2021 - Server-Side Request Forgery"

# CWE number -> (category, vulnerability type, OWASP 2021)
CWE_MAP: dict[int, tuple[str, str, str]] = {
    89: ("Injection", "SQL Injection", A03),
    78: ("Injection", "Command Injection", A03),
    77: ("Injection", "Command Injection", A03),
    94: ("Injection", "Code Injection", A03),
    95: ("Injection", "Code Injection", A03),
    79: ("Cross-Site Scripting", "Cross-Site Scripting", A03),
    80: ("Cross-Site Scripting", "Cross-Site Scripting", A03),
    90: ("Injection", "LDAP Injection", A03),
    643: ("Injection", "XPath Injection", A03),
    1336: ("Injection", "Template Injection", A03),
    22: ("Path Traversal", "Path Traversal", A01),
    23: ("Path Traversal", "Path Traversal", A01),
    73: ("Path Traversal", "Path Traversal", A01),
    601: ("Broken Access Control", "Open Redirect", A01),
    352: ("Broken Access Control", "Cross-Site Request Forgery", A01),
    502: ("Insecure Deserialization", "Insecure Deserialization", A08),
    918: ("SSRF", "Server-Side Request Forgery", A10),
    326: ("Cryptographic Failures", "Weak Cryptography", A02),
    327: ("Cryptographic Failures", "Weak Cryptography", A02),
    328: ("Cryptographic Failures", "Weak Cryptography", A02),
    916: ("Cryptographic Failures", "Weak Cryptography", A02),
    330: ("Cryptographic Failures", "Insecure Randomness", A02),
    338: ("Cryptographic Failures", "Insecure Randomness", A02),
    319: ("Cryptographic Failures", "Cleartext Transmission", A02),
    295: ("Insecure Transport", "Improper Certificate Validation", A07),
    259: ("Secrets", "Hardcoded Credentials", A07),
    798: ("Secrets", "Hardcoded Credentials", A07),
    321: ("Secrets", "Hardcoded Credentials", A07),
    522: ("Secrets", "Hardcoded Credentials", A07),
    287: ("Authentication", "Authentication Weakness", A07),
    306: ("Authentication", "Missing Authentication", A07),
    377: ("Insecure File Handling", "Insecure Temporary File", A01),
    379: ("Insecure File Handling", "Insecure Temporary File", A01),
    732: ("Insecure File Handling", "Insecure File Permissions", A01),
    434: ("Insecure File Handling", "Unrestricted File Upload", A01),
    611: ("Security Misconfiguration", "XML External Entity", A05),
    489: ("Security Misconfiguration", "Debug Mode Enabled", A05),
    215: ("Security Misconfiguration", "Debug Mode Enabled", A05),
    605: ("Security Misconfiguration", "Binding to All Interfaces", A05),
    668: ("Security Misconfiguration", "Exposure to Wrong Sphere", A05),
    614: ("Security Misconfiguration", "Insecure Cookie", A05),
    1004: ("Security Misconfiguration", "Insecure Cookie", A05),
    20: ("Input Validation", "Improper Input Validation", A03),
    1104: ("Vulnerable Dependencies", "Vulnerable Dependency", A06),
    1395: ("Vulnerable Dependencies", "Vulnerable Dependency", A06),
    937: ("Vulnerable Dependencies", "Vulnerable Dependency", A06),
}

# Ordered keyword heuristics on rule identifiers (used when the CWE is missing or unmapped)
_KEYWORDS: list[tuple[re.Pattern[str], int]] = [
    (re.compile(r"sql"), 89),
    (re.compile(r"xss|raw-html|innerhtml|html-format|direct-response|mark-safe|autoescape"), 79),
    (re.compile(r"ssrf"), 918),
    (re.compile(r"path-traversal|path_traversal|directory-traversal"), 22),
    (re.compile(r"pickle|deserial|marshal|yaml.?load|shelve"), 502),
    (re.compile(r"eval|exec-detected|exec_used|code-injection"), 95),
    (re.compile(r"subprocess|shell|child-process|os-system|command|popen|spawn"), 78),
    (re.compile(r"md5|sha1|weak-hash|hashlib|insecure-hash|des|rc4|cipher|crypto"), 327),
    (re.compile(r"random"), 330),
    (re.compile(r"cert|verify|ssl|tls"), 295),
    (re.compile(r"debug"), 489),
    (re.compile(r"tempfile|mktemp"), 377),
    (re.compile(r"secret|password|token|api.?key|private.?key|credential"), 798),
]

_CWE_NUM = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def cwe_number(cwe: str | int | None) -> int | None:
    if cwe is None:
        return None
    if isinstance(cwe, int):
        return cwe
    m = _CWE_NUM.search(str(cwe))
    return int(m.group(1)) if m else None


def classify(cwe: str | int | None, rule_id: str, title_hint: str = "") -> tuple[str, str | None, str | None, int | None]:
    """Return (category, vuln_type, owasp, effective_cwe_number)."""
    num = cwe_number(cwe)
    if num in CWE_MAP:
        cat, vtype, owasp = CWE_MAP[num]
        return cat, vtype, owasp, num
    hay = f"{rule_id} {title_hint}".lower()
    for pat, kw_cwe in _KEYWORDS:
        if pat.search(hay):
            cat, vtype, owasp = CWE_MAP[kw_cwe]
            return cat, vtype, owasp, kw_cwe
    return "Other", None, None, num


def pretty_rule_name(rule: str) -> str:
    last = rule.split(".")[-1]
    words = re.split(r"[-_]+", last)
    acronyms = {"sql", "xss", "ssrf", "md5", "sha1", "tls", "ssl", "jwt", "csrf", "xml", "yaml", "http", "url", "api", "aws"}
    return " ".join(w.upper() if w.lower() in acronyms else w.capitalize() for w in words if w)


def format_cwe(num: int | None, label: str | None = None) -> str | None:
    if num is None:
        return None
    return label if label else f"CWE-{num}"
