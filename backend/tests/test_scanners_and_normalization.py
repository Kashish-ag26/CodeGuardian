"""Tests for scanner output parsers, deduplication provenance, scoring, and live sample scans."""
from __future__ import annotations

from pathlib import Path

from app.scanners import bandit_scanner, dependency_scanner, gitleaks_scanner, semgrep_scanner
from app.scanners.base import NormalizedFinding
from app.services.normalizer import deduplicate
from app.services.scoring import compute_score, score_status, severity_counts

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_vulnerable_code" / "vulnerable_app"


def test_scoring_formula():
    counts = severity_counts(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    # 100 - (25 + 15 + 7 + 3 + 0) = 50
    assert compute_score(counts) == 50
    assert score_status(50) == "Poor"
    # Floor at 0
    assert compute_score({"CRITICAL": 10}) == 0
    assert score_status(95) == "Good"


def test_semgrep_parser():
    raw = {
        "results": [
            {
                "check_id": "python.flask.sql-injection",
                "path": "./app.py",
                "start": {"line": 28},
                "end": {"line": 28},
                "extra": {
                    "severity": "ERROR",
                    "message": "SQL injection risk",
                    "metadata": {
                        "cwe": ["CWE-89: SQL Injection"],
                        "owasp": ["A03:2021 - Injection"],
                        "confidence": "HIGH",
                        "impact": "HIGH",
                        "likelihood": "HIGH",
                    },
                },
            }
        ]
    }
    findings = semgrep_scanner.parse_output(raw)
    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"
    assert findings[0].cwe == "CWE-89"
    assert findings[0].file_path == "app.py"


def test_bandit_parser_redacts_password():
    raw = {
        "results": [
            {
                "test_id": "B105",
                "test_name": "hardcoded_password_string",
                "filename": "./app.py",
                "line_number": 17,
                "line_range": [17],
                "issue_severity": "LOW",
                "issue_confidence": "MEDIUM",
                "issue_text": "Possible hardcoded password: 'SuperSecret_Test_Password_123'",
                "issue_cwe": {"id": 259, "link": "https://cwe.mitre.org/data/definitions/259.html"},
            }
        ]
    }
    findings = bandit_scanner.parse_output(raw)
    assert len(findings) == 1
    assert "SuperSecret_Test_Password_123" not in findings[0].description


def test_gitleaks_parser_masks_secret():
    raw_secret = "ghp_" + "FakeTestToken0000000000000000000abcd"
    findings = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "github-pat",
                "Description": "GitHub PAT",
                "File": "config.js",
                "StartLine": 8,
                "EndLine": 8,
                "Secret": raw_secret,
                "Entropy": 3.8,
            }
        ]
    )
    assert len(findings) == 1
    assert raw_secret not in findings[0].description
    assert raw_secret not in str(findings[0].extra)
    assert findings[0].secret == raw_secret  # transient only


def test_pip_audit_parser():
    pinned, unpinned = dependency_scanner.parse_requirements("flask==0.12.2\nrequests>=2.0\n")
    assert "flask" in pinned and pinned["flask"] == ("0.12.2", 1)
    assert "requests" in unpinned
    data = {
        "dependencies": [
            {
                "name": "flask",
                "version": "0.12.2",
                "vulns": [
                    {"id": "PYSEC-2019-179", "aliases": ["CVE-2019-1010083"], "fix_versions": ["1.0"], "description": "DoS"},
                ],
            }
        ]
    }
    findings = dependency_scanner.parse_output(data, "requirements.txt", pinned)
    assert len(findings) == 1
    assert findings[0].extra["recommended_version"] == "1.0"
    assert "CVE-2019-1010083" in findings[0].extra["cves"]


def test_deduplication_preserves_provenance():
    f1 = NormalizedFinding(
        title="SQL Injection", severity="MEDIUM", scanner="bandit", rule_id="B608",
        file_path="app.py", line_start=28, line_end=28, description="bandit desc",
        vuln_type="SQL Injection", cwe="CWE-89",
    )
    f2 = NormalizedFinding(
        title="SQL Injection", severity="HIGH", scanner="semgrep", rule_id="cg-sql",
        file_path="app.py", line_start=28, line_end=28, description="semgrep desc",
        vuln_type="SQL Injection", cwe="CWE-89",
    )
    out = deduplicate([f1, f2])
    assert len(out) == 1
    assert out[0].scanner == "semgrep"
    assert out[0].extra["detected_by"] == ["bandit", "semgrep"]
    assert len(out[0].extra["related_detections"]) == 1


def test_live_local_scanners_on_sample_app(monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("SEMGREP_USE_REGISTRY", "false")
    get_settings.cache_clear()
    try:
        sg = semgrep_scanner.scan(SAMPLE_DIR)
        assert sg.status == "COMPLETED"
        assert len(sg.findings) >= 10
        assert any(f.file_path == "app.py" and f.line_start == 28 for f in sg.findings)

        bd = bandit_scanner.scan(SAMPLE_DIR, has_python=True)
        assert bd.status == "COMPLETED"
        assert len(bd.findings) >= 10

        gl = gitleaks_scanner.scan(SAMPLE_DIR)
        assert gl.status == "COMPLETED"
        assert len(gl.findings) >= 3
    finally:
        get_settings.cache_clear()
