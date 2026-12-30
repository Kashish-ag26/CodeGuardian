"""API endpoint, persistence, mocked AI, and PDF report integration tests."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path
from unittest.mock import patch

from app.schemas import AIAnalysisPayload, AIReference, SuggestedFixPayload

SAMPLE_DIR = Path(__file__).resolve().parent.parent.parent / "sample_vulnerable_code" / "vulnerable_app"


def _zip_sample_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("app.py", "utils.py", "config.js"):
            zf.write(SAMPLE_DIR / name, arcname=f"vulnerable_app/{name}")
    return buf.getvalue()


def test_health_and_empty_dashboard(test_client):
    h = test_client.get("/api/health")
    assert h.status_code == 200
    body = h.json()
    assert body["status"] == "ok"
    assert body["ai_enabled"] is False
    assert body["scanners"]["semgrep"]["available"] is True
    assert body["scanners"]["bandit"]["available"] is True
    assert body["scanners"]["gitleaks"]["available"] is True

    dash = test_client.get("/api/dashboard/stats")
    assert dash.status_code == 200
    assert dash.json()["total_scans"] == 0
    assert dash.json()["average_security_score"] is None

    act = test_client.get("/api/dashboard/activity?days=7")
    assert act.status_code == 200
    assert len(act.json()["points"]) == 7


def test_upload_rejects_disallowed_extension(test_client):
    resp = test_client.post(
        "/api/scans/upload",
        files=[("files", ("malware.exe", b"MZ...", "application/octet-stream"))],
    )
    assert resp.status_code == 400


def test_github_inspect_rejects_invalid_url(test_client):
    resp = test_client.post("/api/scans/github/inspect", json={"repository_url": "http://127.0.0.1/secret"})
    assert resp.status_code == 400


def test_full_upload_scan_findings_ai_and_pdf(test_client):
    # Upload ZIP and wait briefly for background executor (local scanners are fast)
    import time

    zip_bytes = _zip_sample_bytes()
    resp = test_client.post(
        "/api/scans/upload",
        files=[("files", ("vulnerable_app.zip", zip_bytes, "application/zip"))],
        data={"project_name": "Sample Vuln App", "auto_analyze": "false"},
    )
    assert resp.status_code == 202
    scan_id = resp.json()["id"]

    for _ in range(90):
        detail = test_client.get(f"/api/scans/{scan_id}").json()
        if detail["status"] in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.5)

    assert detail["status"] == "COMPLETED", detail
    assert detail["total_findings"] >= 10
    assert detail["security_score"] is not None
    assert 0 <= detail["security_score"] <= 100

    # Ensure raw fake secrets never leaked into findings response
    raw_findings_text = test_client.get(f"/api/scans/{scan_id}/findings").text
    assert "AKIAZ7EXAMPLE4TESTQX" not in raw_findings_text
    assert "ghp_FakeTestToken0000000000000000000abcd" not in raw_findings_text
    assert "sk_test_51FakeTestKey0000000000000000aBcDeFgHiJkLmNoPq" not in raw_findings_text

    findings_resp = test_client.get(f"/api/scans/{scan_id}/findings?sort_by=severity&order=asc").json()
    assert findings_resp["total"] == detail["total_findings"]
    finding_id = findings_resp["items"][0]["id"]

    # Update review status & verify persistence
    upd = test_client.patch(f"/api/findings/{finding_id}/status", json={"status": "REVIEWED"})
    assert upd.status_code == 200
    assert upd.json()["status"] == "REVIEWED"
    assert test_client.get(f"/api/findings/{finding_id}").json()["status"] == "REVIEWED"

    # Without GEMINI_API_KEY, /analyze returns 503 clearly
    unavail = test_client.post(f"/api/findings/{finding_id}/analyze")
    assert unavail.status_code == 503

    # With mocked Gemini structured output, /analyze and /suggest-fix succeed and persist
    fake_ai = AIAnalysisPayload(
        summary="Test SQL injection explanation",
        root_cause="String concatenation in SQL query",
        exploit_scenario="Attacker alters query predicate",
        potential_impact="Unauthorized data read",
        severity_reasoning="Matches HIGH severity",
        suggested_severity=None,
        remediation="Use parameterized query placeholders",
        fixed_code='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        why_fix_works="Separates query syntax from user data",
        verification_steps=["Run unit tests with quotes in user_id"],
        references=[AIReference(title="OWASP SQLi", url="https://owasp.org")],
    )
    fake_fix = SuggestedFixPayload(
        remediation="Parameterized query",
        fixed_code='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        why_fix_works="Prevents syntax injection",
        verification_steps=["Verify quotes are treated as literals"],
        references=[],
    )
    with patch("app.agents.workflow.analyze_vulnerability", return_value=(fake_ai, "gemini-2.5-flash")):
        ai_resp = test_client.post(f"/api/findings/{finding_id}/analyze", json={"force": True})
        assert ai_resp.status_code == 200
        assert ai_resp.json()["ai_status"] == "COMPLETED"
        assert ai_resp.json()["ai_analysis"]["summary"] == "Test SQL injection explanation"

    with patch("app.agents.workflow.suggest_remediation", return_value=(fake_fix, "gemini-2.5-flash")):
        fix_resp = test_client.post(f"/api/findings/{finding_id}/suggest-fix", json={"force": True})
        assert fix_resp.status_code == 200
        assert "SELECT * FROM users WHERE id = ?" in fix_resp.json()["suggested_fix"]["fixed_code"]

    # PDF Report generation
    pdf_resp = test_client.get(f"/api/scans/{scan_id}/report")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")
    assert len(pdf_resp.content) > 2000

    # Dashboard stats reflect real scan
    stats = test_client.get("/api/dashboard/stats").json()
    assert stats["total_scans"] == 1
    assert stats["total_vulnerabilities"] == detail["total_findings"]

    # Delete scan cleans up cleanly
    del_resp = test_client.delete(f"/api/scans/{scan_id}")
    assert del_resp.status_code == 200
    assert test_client.get(f"/api/scans/{scan_id}").status_code == 404
