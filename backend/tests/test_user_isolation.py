"""Comprehensive security tests for authentication, multi-user data isolation, IDOR protection, logout revocation, and legacy migration."""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import jwt
from fastapi.testclient import TestClient

from app.config import get_settings
from app.database import SessionLocal, configure_engine, init_db
from app.models import Finding, Scan


def _register_and_headers(client: TestClient, email: str, password: str = "StrongPass123!") -> tuple[str, dict[str, str], str]:
    r = client.post("/api/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    data = r.json()
    return data["user"]["id"], {"Authorization": f"Bearer {data['access_token']}"}, data["access_token"]


def _wait_for_scan(client: TestClient, headers: dict[str, str], scan_id: str) -> dict:
    for _ in range(90):
        detail = client.get(f"/api/scans/{scan_id}", headers=headers).json()
        if detail["status"] in ("COMPLETED", "FAILED"):
            return detail
        time.sleep(0.3)
    raise AssertionError(f"Scan {scan_id} did not finish in time")


def test_unauthenticated_requests_return_401(anon_client: TestClient):
    assert anon_client.get("/api/health").status_code == 200
    assert anon_client.get("/api/auth/me").status_code == 401
    assert anon_client.post("/api/auth/logout").status_code == 401
    assert anon_client.get("/api/dashboard/stats").status_code == 401
    assert anon_client.get("/api/dashboard/activity").status_code == 401
    assert anon_client.get("/api/scans").status_code == 401
    assert anon_client.get("/api/scans/nonexistent").status_code == 401
    assert anon_client.delete("/api/scans/nonexistent").status_code == 401
    assert anon_client.get("/api/scans/nonexistent/findings").status_code == 401
    assert anon_client.get("/api/scans/nonexistent/report").status_code == 401
    assert anon_client.post("/api/scans/code", json={"code": "x = 1", "language": "python"}).status_code == 401
    assert anon_client.post("/api/scans/github/inspect", json={"repository_url": "https://github.com/octocat/Hello-World"}).status_code == 401
    assert anon_client.post("/api/scans/github", json={"repository_url": "https://github.com/octocat/Hello-World"}).status_code == 401
    assert anon_client.post("/api/scans/upload", files=[("files", ("a.py", b"x=1", "text/plain"))]).status_code == 401
    assert anon_client.get("/api/findings/nonexistent").status_code == 401
    assert anon_client.patch("/api/findings/nonexistent/status", json={"status": "REVIEWED"}).status_code == 401
    assert anon_client.post("/api/findings/nonexistent/analyze").status_code == 401
    assert anon_client.post("/api/findings/nonexistent/suggest-fix").status_code == 401


def test_tampered_and_expired_tokens_rejected(anon_client: TestClient):
    uid, _, _ = _register_and_headers(anon_client, "tok@example.com")
    # Wrong signing secret
    bad_sig = jwt.encode({"sub": uid, "iat": 1, "exp": int(time.time()) + 3600, "iss": "codeguardian"}, "wrong-secret", algorithm="HS256")
    assert anon_client.get("/api/scans", headers={"Authorization": f"Bearer {bad_sig}"}).status_code == 401
    # Expired token signed with real secret
    expired = jwt.encode(
        {"sub": uid, "tv": 0, "iat": 1, "exp": int(time.time()) - 10, "iss": "codeguardian"},
        get_settings().jwt_secret.get_secret_value(),
        algorithm="HS256",
    )
    assert anon_client.get("/api/scans", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
    # Garbage token
    assert anon_client.get("/api/scans", headers={"Authorization": "Bearer not-a-jwt"}).status_code == 401


def test_full_two_user_isolation_and_idor_blocking(anon_client: TestClient):
    uid_a, hdr_a, _ = _register_and_headers(anon_client, "alice@example.com")
    uid_b, hdr_b, _ = _register_and_headers(anon_client, "bob@example.com")

    # Duplicate email registration rejected
    dup = anon_client.post("/api/auth/register", json={"email": "ALICE@example.com", "password": "StrongPass123!"})
    assert dup.status_code == 409

    # Wrong password rejected
    bad_pw = anon_client.post("/api/auth/login", json={"email": "alice@example.com", "password": "WrongPassword!"})
    assert bad_pw.status_code == 401

    # User A creates a scan (also attempt spoofing user_id=uid_b — must be ignored)
    ra = anon_client.post(
        "/api/scans/code",
        headers=hdr_a,
        json={"code": "import hashlib\nhashlib.md5(b'x').hexdigest()\n", "language": "python", "project_name": "Alice Secret App", "auto_analyze": False, "user_id": uid_b},
    )
    assert ra.status_code == 202, ra.text
    scan_a_id = ra.json()["id"]

    # User B creates a separate scan simultaneously
    rb = anon_client.post(
        "/api/scans/code",
        headers=hdr_b,
        json={"code": "import subprocess\nsubprocess.run('ls', shell=True)\n", "language": "python", "project_name": "Bob Private App", "auto_analyze": False},
    )
    assert rb.status_code == 202, rb.text
    scan_b_id = rb.json()["id"]

    detail_a = _wait_for_scan(anon_client, hdr_a, scan_a_id)
    detail_b = _wait_for_scan(anon_client, hdr_b, scan_b_id)
    assert detail_a["status"] == "COMPLETED" and detail_a["total_findings"] >= 1
    assert detail_b["status"] == "COMPLETED" and detail_b["total_findings"] >= 1

    # Verify DB ownership directly
    with SessionLocal() as db:
        assert db.get(Scan, scan_a_id).user_id == uid_a
        assert db.get(Scan, scan_b_id).user_id == uid_b

    # List isolation
    list_a = anon_client.get("/api/scans", headers=hdr_a).json()
    list_b = anon_client.get("/api/scans", headers=hdr_b).json()
    assert [s["id"] for s in list_a["items"]] == [scan_a_id]
    assert [s["id"] for s in list_b["items"]] == [scan_b_id]

    # Dashboard stats & activity isolation
    stats_a = anon_client.get("/api/dashboard/stats", headers=hdr_a).json()
    stats_b = anon_client.get("/api/dashboard/stats", headers=hdr_b).json()
    assert stats_a["total_scans"] == 1 and stats_a["total_vulnerabilities"] == detail_a["total_findings"]
    assert stats_b["total_scans"] == 1 and stats_b["total_vulnerabilities"] == detail_b["total_findings"]
    assert stats_a["recent_scans"][0]["project_name"] == "Alice Secret App"
    assert stats_b["recent_scans"][0]["project_name"] == "Bob Private App"

    act_a = anon_client.get("/api/dashboard/activity?days=7", headers=hdr_a).json()
    act_b = anon_client.get("/api/dashboard/activity?days=7", headers=hdr_b).json()
    assert sum(p["scans"] for p in act_a["points"]) == 1
    assert sum(p["scans"] for p in act_b["points"]) == 1

    finding_a_id = anon_client.get(f"/api/scans/{scan_a_id}/findings", headers=hdr_a).json()["items"][0]["id"]
    finding_b_id = anon_client.get(f"/api/scans/{scan_b_id}/findings", headers=hdr_b).json()["items"][0]["id"]

    # Cross-user IDOR attempts (all denied with 404 so existence is never leaked)
    assert anon_client.get(f"/api/scans/{scan_b_id}", headers=hdr_a).status_code == 404
    assert anon_client.get(f"/api/scans/{scan_a_id}", headers=hdr_b).status_code == 404
    assert anon_client.get(f"/api/scans/{scan_b_id}/findings", headers=hdr_a).status_code == 404
    assert anon_client.get(f"/api/scans/{scan_a_id}/report", headers=hdr_b).status_code == 404
    assert anon_client.get(f"/api/findings/{finding_b_id}", headers=hdr_a).status_code == 404
    assert anon_client.patch(f"/api/findings/{finding_a_id}/status", headers=hdr_b, json={"status": "FALSE_POSITIVE"}).status_code == 404
    assert anon_client.post(f"/api/findings/{finding_a_id}/analyze", headers=hdr_b).status_code == 404
    assert anon_client.post(f"/api/findings/{finding_a_id}/suggest-fix", headers=hdr_b).status_code == 404
    assert anon_client.delete(f"/api/scans/{scan_a_id}", headers=hdr_b).status_code == 404

    # Verify A's scan & finding were NOT modified or deleted by B
    assert anon_client.get(f"/api/scans/{scan_a_id}", headers=hdr_a).status_code == 200
    assert anon_client.get(f"/api/findings/{finding_a_id}", headers=hdr_a).json()["status"] == "OPEN"

    # Owner CAN download own PDF report
    pdf_a = anon_client.get(f"/api/scans/{scan_a_id}/report", headers=hdr_a)
    assert pdf_a.status_code == 200 and pdf_a.content.startswith(b"%PDF-")

    # Server-side logout immediately revokes A's token
    lo = anon_client.post("/api/auth/logout", headers=hdr_a)
    assert lo.status_code == 200
    assert anon_client.get("/api/scans", headers=hdr_a).status_code == 401
    assert anon_client.get("/api/auth/me", headers=hdr_a).status_code == 401

    # Bob is still logged in and unaffected
    assert anon_client.get("/api/scans", headers=hdr_b).status_code == 200

    # User C sees completely empty private dashboard
    _, hdr_c, _ = _register_and_headers(anon_client, "charlie@example.com")
    assert anon_client.get("/api/scans", headers=hdr_c).json()["total"] == 0
    stats_c = anon_client.get("/api/dashboard/stats", headers=hdr_c).json()
    assert stats_c["total_scans"] == 0 and stats_c["total_vulnerabilities"] == 0


def test_legacy_unowned_scan_migration_preserves_data_and_hides_from_users(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "legacy.db"
    # Create an old-schema SQLite DB WITHOUT `users` table and WITHOUT `scans.user_id`
    conn = sqlite3.connect(db_file)
    conn.execute(
        """CREATE TABLE scans (
            id VARCHAR(32) PRIMARY KEY,
            project_name VARCHAR(255) NOT NULL,
            repository_url VARCHAR(500),
            branch VARCHAR(255),
            scan_type VARCHAR(20) NOT NULL,
            status VARCHAR(20) NOT NULL,
            security_score INTEGER,
            total_findings INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            info_count INTEGER NOT NULL DEFAULT 0,
            file_count INTEGER NOT NULL DEFAULT 0,
            languages JSON,
            scanner_summary JSON,
            current_stage VARCHAR(50),
            error_message TEXT,
            duration_seconds FLOAT,
            started_at DATETIME NOT NULL,
            completed_at DATETIME
        )"""
    )
    conn.execute(
        "INSERT INTO scans (id, project_name, scan_type, status, started_at) VALUES (?, ?, ?, ?, ?)",
        ("legacyscan0000000000000000000001", "Legacy Pre-Auth Project", "upload", "COMPLETED", "2026-12-01 00:00:00"),
    )
    conn.commit()
    conn.close()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("JWT_SECRET", "migration-test-secret-0123456789abcdef")
    get_settings.cache_clear()
    configure_engine(f"sqlite:///{db_file}")

    # Run migration TWICE to confirm idempotency
    init_db()
    init_db()

    # Legacy row is preserved with user_id IS NULL
    with SessionLocal() as db:
        legacy = db.get(Scan, "legacyscan0000000000000000000001")
        assert legacy is not None
        assert legacy.project_name == "Legacy Pre-Auth Project"
        assert legacy.user_id is None

    # New user CANNOT see or access legacy unowned row
    from app.api.limiter import limiter
    from app.main import app

    limiter.enabled = False
    try:
        with TestClient(app) as client:
            _, hdr, _ = _register_and_headers(client, "newuser@example.com")
            assert client.get("/api/scans", headers=hdr).json()["total"] == 0
            assert client.get("/api/scans/legacyscan0000000000000000000001", headers=hdr).status_code == 404
            assert client.get("/api/scans/legacyscan0000000000000000000001/report", headers=hdr).status_code == 404
            assert client.delete("/api/scans/legacyscan0000000000000000000001", headers=hdr).status_code == 404
    finally:
        limiter.enabled = True
        get_settings.cache_clear()
