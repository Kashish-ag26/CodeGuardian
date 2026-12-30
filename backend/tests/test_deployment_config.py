"""Unit tests for production deployment config (PostgreSQL URL normalization, CORS, SCANNER_HOME)."""
from __future__ import annotations

from pathlib import Path

from app.config import get_settings
from app.scanners import base as scanner_base


def test_database_url_normalization(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@db.example.com:5432/cg")
    get_settings.cache_clear()
    assert get_settings().resolved_database_url == "postgresql+psycopg://user:pass@db.example.com:5432/cg"

    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db.example.com:5432/cg?sslmode=require")
    get_settings.cache_clear()
    assert (
        get_settings().resolved_database_url
        == "postgresql+psycopg://user:pass@db.example.com:5432/cg?sslmode=require"
    )

    monkeypatch.setenv("DATABASE_URL", "sqlite:///./codeguardian.db")
    get_settings.cache_clear()
    assert get_settings().resolved_database_url.startswith("sqlite:////")
    get_settings.cache_clear()


def test_allowed_origins_supports_comma_separated_urls(monkeypatch):
    monkeypatch.setenv("FRONTEND_URL", "https://codeguardian.vercel.app, https://www.codeguardian.dev/")
    monkeypatch.setenv("CORS_ORIGINS", "https://staging.codeguardian.dev/")
    monkeypatch.setenv("CORS_ORIGIN_REGEX", r"https://codeguardian-.*\.vercel\.app")
    get_settings.cache_clear()
    s = get_settings()
    assert "https://codeguardian.vercel.app" in s.allowed_origins
    assert "https://www.codeguardian.dev" in s.allowed_origins
    assert "https://staging.codeguardian.dev" in s.allowed_origins
    assert s.cors_origin_regex == r"https://codeguardian-.*\.vercel\.app"
    get_settings.cache_clear()


def test_scanner_home_respects_env_override(tmp_path: Path, monkeypatch):
    custom_home = tmp_path / "custom_scanner_home"
    monkeypatch.setenv("SCANNER_HOME", str(custom_home))
    resolved = scanner_base._resolve_scanner_home()
    assert resolved == custom_home
    assert custom_home.is_dir()
