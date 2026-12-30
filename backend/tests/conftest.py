"""Pytest fixtures providing an isolated SQLite database, unauthenticated client, and authenticated test client."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def _isolated_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_codeguardian.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("JWT_SECRET", "test-jwt-secret-key-for-pytest-only-0123456789")
    monkeypatch.setenv("SEMGREP_USE_REGISTRY", "false")

    from app.api.limiter import limiter
    from app.config import get_settings
    from app.database import Base, configure_engine, init_db

    get_settings.cache_clear()
    configure_engine(f"sqlite:///{db_file}")
    from app import models  # noqa: F401
    from app.database import engine

    Base.metadata.drop_all(bind=engine)
    init_db()

    limiter.enabled = False
    from app.main import app

    yield app

    limiter.enabled = True
    get_settings.cache_clear()


@pytest.fixture()
def anon_client(_isolated_app):
    with TestClient(_isolated_app) as client:
        yield client


@pytest.fixture()
def test_client(_isolated_app):
    with TestClient(_isolated_app) as client:
        reg = client.post(
            "/api/auth/register",
            json={"email": "tester@codeguardian.example", "password": "TestPassword123!"},
        )
        assert reg.status_code == 201, reg.text
        body = reg.json()
        client.headers["Authorization"] = f"Bearer {body['access_token']}"
        client.test_user_id = body["user"]["id"]  # type: ignore[attr-defined]
        yield client
