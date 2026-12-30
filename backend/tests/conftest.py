"""Pytest fixtures providing an isolated SQLite database and TestClient."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


@pytest.fixture()
def test_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_codeguardian.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("SEMGREP_USE_REGISTRY", "false")

    from app.config import get_settings
    from app.database import Base, configure_engine, engine as _old
    from app.api.limiter import limiter

    get_settings.cache_clear()
    configure_engine(f"sqlite:///{db_file}")
    from app import models  # noqa: F401
    from app.database import engine

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    limiter.enabled = False
    from app.main import app

    with TestClient(app) as client:
        yield client

    limiter.enabled = True
    get_settings.cache_clear()
