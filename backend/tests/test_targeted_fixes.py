"""Regression tests for Fix 1 (Gemini reliability/fallback), Fix 2 (Gitleaks false positives), and Fix 3 (AI explanation structure)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from google.genai import errors as genai_errors

from app.agents import security_agent
from app.agents.security_agent import AIAnalysisError, build_finding_context, call_gemini_structured, extract_error_message
from app.agents.workflow import analyze_finding
from app.config import get_settings
from app.models import Finding, Scan
from app.scanners import gitleaks_scanner
from app.schemas import AIAnalysisPayload, AIReference
from app.services.normalizer import deduplicate


def _sample_ai_json(summary: str = "SQL query built via concatenation.", suggested_severity: str = "HIGH") -> str:
    return json.dumps(
        {
            "summary": summary,
            "root_cause": "Untrusted user input concatenated directly into SQL statement.",
            "exploit_scenario": "An attacker could alter query logic via crafted input.",
            "potential_impact": "Unauthorized database reads or modification.",
            "severity_reasoning": "Matches scanner HIGH severity due to direct SQL concatenation.",
            "suggested_severity": suggested_severity,
            "remediation": "Use parameterized SQL queries.",
            "fixed_code": 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
            "why_fix_works": "Separates SQL syntax from bound parameter values.",
            "verification_steps": ["Test with input containing a single quote."],
            "references": [{"title": "OWASP SQLi", "url": "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"}],
        }
    )


def _api_error(code: int, status: str, message: str = "error") -> genai_errors.APIError:
    return genai_errors.APIError(code, {"error": {"code": code, "status": status, "message": message}})


def _configure_ai(monkeypatch: pytest.MonkeyPatch, fallbacks: str = "gemini-3.5-flash,gemini-3.5-flash-lite", retries: int = 3):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key-not-real")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("GEMINI_FALLBACK_MODELS", fallbacks)
    monkeypatch.setenv("AI_MAX_RETRIES", str(retries))
    monkeypatch.setenv("AI_RETRY_INITIAL_DELAY", "0.5")
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# FIX 1 & FIX 3: Gemini reliability, backoff, fallback & explanation fields
# ---------------------------------------------------------------------------

def test_gemini_success_returns_structured_payload(monkeypatch: pytest.MonkeyPatch):
    _configure_ai(monkeypatch)
    fake_client = MagicMock()
    fake_client.models.generate_content.return_value = SimpleNamespace(text=_sample_ai_json())
    with patch.object(security_agent, "get_genai_client", return_value=(fake_client, "gemini-2.5-flash")):
        parsed, model = call_gemini_structured("prompt", "sys", AIAnalysisPayload)
    assert model == "gemini-2.5-flash"
    assert isinstance(parsed, AIAnalysisPayload)
    assert parsed.suggested_severity == "HIGH"
    assert parsed.root_cause
    assert parsed.potential_impact
    assert parsed.why_fix_works
    assert parsed.verification_steps
    get_settings.cache_clear()


def test_gemini_503_retries_with_exponential_backoff(monkeypatch: pytest.MonkeyPatch):
    _configure_ai(monkeypatch, fallbacks="", retries=3)
    sleeps: list[float] = []
    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = [
        _api_error(503, "UNAVAILABLE", "high demand"),
        _api_error(503, "UNAVAILABLE", "high demand"),
        SimpleNamespace(text=_sample_ai_json("Recovered after 503")),
    ]
    with patch.object(security_agent, "get_genai_client", return_value=(fake_client, "gemini-2.5-flash")), \
         patch("app.agents.security_agent.time.sleep", side_effect=sleeps.append):
        parsed, model = call_gemini_structured("prompt", "sys", AIAnalysisPayload)
    assert model == "gemini-2.5-flash"
    assert parsed.summary == "Recovered after 503"
    assert fake_client.models.generate_content.call_count == 3
    assert sleeps == [0.5, 1.0]
    get_settings.cache_clear()


@pytest.mark.parametrize(
    "code,status",
    [(429, "RESOURCE_EXHAUSTED"), (500, "INTERNAL"), (502, "BAD_GATEWAY"), (503, "UNAVAILABLE"), (504, "DEADLINE_EXCEEDED")],
)
def test_gemini_retryable_errors_exhaust_and_return_clean_message(monkeypatch: pytest.MonkeyPatch, code: int, status: str):
    _configure_ai(monkeypatch, fallbacks="", retries=3)
    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = _api_error(code, status, "temp failure")
    with patch.object(security_agent, "get_genai_client", return_value=(fake_client, "gemini-2.5-flash")), \
         patch("app.agents.security_agent.time.sleep"):
        with pytest.raises(AIAnalysisError) as exc_info:
            call_gemini_structured("prompt", "sys", AIAnalysisPayload)
    assert fake_client.models.generate_content.call_count == 3
    assert str(code) in str(exc_info.value)
    assert "{'error':" not in str(exc_info.value)
    get_settings.cache_clear()


def test_gemini_fallback_model_used_when_primary_503(monkeypatch: pytest.MonkeyPatch):
    _configure_ai(monkeypatch, fallbacks="gemini-3.5-flash,gemini-3.5-flash-lite", retries=3)
    called_models: list[str] = []

    def _side_effect(model: str, contents: str, config):
        called_models.append(model)
        if model == "gemini-2.5-flash":
            raise _api_error(503, "UNAVAILABLE", "overloaded")
        return SimpleNamespace(text=_sample_ai_json("Fallback succeeded"))

    fake_client = MagicMock()
    fake_client.models.generate_content.side_effect = _side_effect
    with patch.object(security_agent, "get_genai_client", return_value=(fake_client, "gemini-2.5-flash")), \
         patch("app.agents.security_agent.time.sleep"):
        parsed, used_model = call_gemini_structured("prompt", "sys", AIAnalysisPayload)

    assert used_model == "gemini-3.5-flash"
    assert parsed.summary == "Fallback succeeded"
    assert called_models == ["gemini-2.5-flash"] * 3 + ["gemini-3.5-flash"]
    get_settings.cache_clear()


def test_ai_failure_preserves_findings_and_previous_analysis(test_client, monkeypatch: pytest.MonkeyPatch):
    from app.database import SessionLocal

    db = SessionLocal()
    try:
        scan = Scan(
            user_id=test_client.test_user_id,
            project_name="Preserve Test",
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
            line_start=10,
            line_end=10,
            scanner="semgrep",
            rule_id="cg-sql",
            description="SQL concat",
            code_snippet="cur.execute('SELECT * FROM t WHERE id=' + uid)",
            status="OPEN",
            ai_status="NOT_REQUESTED",
        )
        db.add(finding)
        db.commit()
        db.refresh(finding)
        fid, sid = finding.id, scan.id
    finally:
        db.close()

    # 1. Failed analysis returns 502 with clear error and preserves finding + no fake AI output
    with patch("app.agents.workflow.analyze_vulnerability", side_effect=AIAnalysisError(extract_error_message(_api_error(503, "UNAVAILABLE")))):
        r1 = test_client.post(f"/api/findings/{fid}/analyze", json={"force": True})
    assert r1.status_code == 502
    assert "503" in r1.json()["detail"]

    stored = test_client.get(f"/api/findings/{fid}").json()
    assert stored["ai_status"] == "FAILED"
    assert stored["ai_analysis"] is None
    assert stored["severity"] == "HIGH"
    assert test_client.get(f"/api/scans/{sid}").json()["total_findings"] == 1

    # 2. Individual finding can be re-analyzed without re-running scan
    good_ai = AIAnalysisPayload(
        summary="Real retry analysis",
        root_cause="Concatenation",
        exploit_scenario="Alters query",
        potential_impact="Data leak",
        severity_reasoning="Matches HIGH",
        suggested_severity="CRITICAL",
        remediation="Parameterize query",
        fixed_code='cur.execute("SELECT * FROM t WHERE id=?", (uid,))',
        why_fix_works="Bound parameters",
        verification_steps=["Test quote input"],
        references=[AIReference(title="OWASP", url="https://owasp.org")],
    )
    with patch("app.agents.workflow.analyze_vulnerability", return_value=(good_ai, "gemini-3.5-flash")):
        r2 = test_client.post(f"/api/findings/{fid}/analyze", json={"force": True})
    assert r2.status_code == 200
    body = r2.json()
    assert body["ai_status"] == "COMPLETED"
    assert body["ai_model"] == "gemini-3.5-flash"
    # Scanner severity stays separate from AI-assessed severity
    assert body["severity"] == "HIGH"
    assert body["ai_analysis"]["suggested_severity"] == "CRITICAL"

    # 3. Failed forced re-analysis preserves existing ai_analysis while surfacing ai_error
    with patch("app.agents.workflow.analyze_vulnerability", side_effect=AIAnalysisError("Temporary 503")):
        r3 = test_client.post(f"/api/findings/{fid}/analyze", json={"force": True})
    assert r3.status_code == 502
    after = test_client.get(f"/api/findings/{fid}").json()
    assert after["ai_status"] == "COMPLETED"
    assert after["ai_analysis"]["summary"] == "Real retry analysis"
    assert after["ai_error"] == "Temporary 503"


def test_build_finding_context_includes_secret_classification():
    f = Finding(
        id="f1", scan_id="s1", title="Hardcoded Credentials", severity="INFO", category="Secrets",
        file_path="prisma/seed.ts", line_start=5, line_end=5, scanner="gitleaks", rule_id="generic-api-key",
        description="Detected secret: medi**********y_15", status="FALSE_POSITIVE",
        code_snippet='{ key: "medi**********y_15", title: "Balanced Worker" }',
        extra={
            "secret_classification": "False Positive",
            "classification_reasoning": "Human-readable slug inside UI seed record.",
            "original_scanner_severity": "MEDIUM",
        },
    )
    ctx = build_finding_context(f, 2000)
    assert "Contextual Secret Classification: False Positive" in ctx
    assert "Original Scanner Severity (before contextual triage): MEDIUM" in ctx


# ---------------------------------------------------------------------------
# FIX 2: Gitleaks contextual false-positive handling
# ---------------------------------------------------------------------------

def test_gitleaks_seed_data_identifier_classified_false_positive_and_preserved(tmp_path: Path):
    seed = tmp_path / "prisma" / "seed.ts"
    seed.parent.mkdir(parents=True)
    seed.write_text(
        "\n".join(
            [
                "export const ACHIEVEMENTS = [",
                '  { key: "high_priority_20", title: "High Achiever", description: "Complete 20 high priority tasks", icon: "🎯" },',
                '  { key: "medium_priority_15", title: "Balanced Worker", description: "Complete 15 medium priority tasks", icon: "📊" },',
                '  { key: "low_priority_20", title: "No Task Left Behind", description: "Complete 20 low priority tasks", icon: "📋" },',
                "];",
            ]
        ),
        encoding="utf-8",
    )
    findings = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Detected a Generic API Key",
                "File": "prisma/seed.ts",
                "StartLine": 3,
                "EndLine": 3,
                "Secret": "medium_priority_15",
                "Entropy": 3.57,
            }
        ],
        workspace=tmp_path,
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.extra["secret_classification"] == "False Positive"
    assert f.status == "FALSE_POSITIVE"
    assert f.severity == "INFO"
    assert f.extra["original_scanner_severity"] == "MEDIUM"
    assert f.extra["original_gitleaks_evidence"]["rule_id"] == "generic-api-key"
    assert "medium_priority_15" not in f.description
    assert "medium_priority_15" not in f.extra["classification_reasoning"]


def test_gitleaks_real_format_secret_in_seed_file_not_dismissed(tmp_path: Path):
    # Ensures file path ("seed.ts") or variable name alone NEVER suppresses a real credential.
    fake_stripe = "sk_live_" + "98AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    seed = tmp_path / "prisma" / "seed.ts"
    seed.parent.mkdir(parents=True)
    seed.write_text(f'const helper = "{fake_stripe}";\n', encoding="utf-8")
    findings = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "stripe-access-token",
                "Description": "Found a Stripe Access Token",
                "File": "prisma/seed.ts",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": fake_stripe,
                "Entropy": 4.4,
            }
        ],
        workspace=tmp_path,
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.extra["secret_classification"] == "Confirmed"
    assert f.status == "OPEN"
    assert f.severity == "HIGH"
    assert fake_stripe not in f.description
    assert fake_stripe not in str(f.extra)


def test_gitleaks_synthetic_test_credential_kept_as_potential(tmp_path: Path):
    fake_aws = "AKIA" + "Z7EXAMPLE4TESTQX"
    app = tmp_path / "app.py"
    app.write_text(f'AWS_ACCESS_KEY_ID = "{fake_aws}"\n', encoding="utf-8")
    findings = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Token",
                "File": "app.py",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": fake_aws,
                "Entropy": 3.65,
            }
        ],
        workspace=tmp_path,
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.extra["secret_classification"] == "Potential"
    assert f.status == "OPEN"
    assert f.severity == "CRITICAL"
    assert fake_aws not in f.description


def test_gitleaks_placeholder_and_needs_review(tmp_path: Path):
    cfg = tmp_path / "config.py"
    cfg.write_text('API_KEY = "YOUR_API_KEY_HERE"\n', encoding="utf-8")
    placeholder = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "config.py",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": "YOUR_API_KEY_HERE",
                "Entropy": 3.4,
            }
        ],
        workspace=tmp_path,
    )[0]
    assert placeholder.extra["secret_classification"] == "False Positive"
    assert placeholder.status == "FALSE_POSITIVE"

    auth_file = tmp_path / "auth.py"
    auth_file.write_text('headers = {"X-API-Key": "internal_service_key"}\n', encoding="utf-8")
    needs_review = gitleaks_scanner.parse_output(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": "auth.py",
                "StartLine": 1,
                "EndLine": 1,
                "Secret": "internal_service_key",
                "Entropy": 3.6,
            }
        ],
        workspace=tmp_path,
    )[0]
    assert needs_review.extra["secret_classification"] == "Needs Review"
    assert needs_review.status == "OPEN"
    assert needs_review.severity == "LOW"


def test_deduplication_preserves_gitleaks_classification():
    from app.scanners.base import NormalizedFinding

    bandit = NormalizedFinding(
        title="Hardcoded Credentials", severity="LOW", scanner="bandit", rule_id="B105",
        file_path="app.py", line_start=19, line_end=19, description="bandit",
        vuln_type="Hardcoded Credentials", cwe="CWE-259", confidence="MEDIUM",
    )
    gitleaks = NormalizedFinding(
        title="Hardcoded Credentials", severity="HIGH", scanner="gitleaks", rule_id="stripe-access-token",
        file_path="app.py", line_start=19, line_end=19, description="gitleaks",
        vuln_type="Hardcoded Credentials", cwe="CWE-798", confidence="HIGH",
        extra={
            "secret_classification": "Confirmed",
            "classification_reasoning": "Specific provider pattern",
            "original_scanner_severity": "HIGH",
            "original_gitleaks_evidence": {"rule_id": "stripe-access-token", "original_severity": "HIGH", "entropy": 4.2, "masked_secret": "sk_l****1234", "description": "Stripe"},
        },
    )
    out = deduplicate([bandit, gitleaks])
    assert len(out) == 1
    assert out[0].extra["secret_classification"] == "Confirmed"
    assert out[0].extra["original_gitleaks_evidence"]["rule_id"] == "stripe-access-token"
