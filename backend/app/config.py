"""Application configuration loaded from environment variables / .env."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Secrets (never logged, never returned by the API)
    gemini_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    # Signing key for session tokens. Set a long random value in production (openssl rand -hex 32).
    jwt_secret: SecretStr | None = None
    jwt_expire_minutes: int = Field(default=720, ge=5, le=10080)

    database_url: str = "sqlite:///./codeguardian.db"
    backend_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:3000"
    cors_origins: str = ""  # optional extra comma-separated origins
    cors_origin_regex: str | None = None  # optional regex (e.g., Vercel preview URLs)

    # Upload / archive limits
    max_upload_size_mb: int = Field(default=25, ge=1, le=500)
    max_extracted_size_mb: int = Field(default=150, ge=1, le=2000)
    max_archive_files: int = Field(default=3000, ge=1, le=50000)
    max_single_file_mb: int = Field(default=5, ge=1, le=100)
    max_compression_ratio: int = Field(default=150, ge=10)
    max_paste_chars: int = Field(default=200_000, ge=100)

    # GitHub limits
    github_max_repo_size_mb: int = Field(default=200, ge=1)
    github_api_timeout: int = 20

    # Scanner execution
    scanner_timeout_seconds: int = Field(default=300, ge=10)
    scanner_memory_limit_mb: int = Field(default=2048, ge=256)
    semgrep_configs: str = "p/python,p/javascript,p/security-audit,p/owasp-top-ten"
    semgrep_use_registry: bool = True
    semgrep_jobs: int = Field(default=2, ge=1, le=8)
    semgrep_max_memory_mb: int = Field(default=0, ge=0, le=8192)
    enforce_rlimit_as: bool = False
    max_concurrent_scans: int = Field(default=2, ge=1, le=8)

    # AI
    gemini_model: str = "gemini-2.5-flash"
    gemini_fallback_models: str = "gemini-3.5-flash,gemini-3.5-flash-lite"
    ai_max_retries: int = Field(default=3, ge=1, le=5)
    ai_retry_initial_delay: float = Field(default=1.0, ge=0.0, le=30.0)
    ai_timeout_seconds: int = 60
    ai_auto_analyze_limit: int = Field(default=5, ge=0, le=50)
    ai_max_context_chars: int = 4000

    # Scoring (configurable deductions)
    score_critical: int = 25
    score_high: int = 15
    score_medium: int = 7
    score_low: int = 3
    score_info: int = 0

    # Rate limits (slowapi syntax)
    rate_limit_scans: str = "10/minute"
    rate_limit_ai: str = "20/minute"
    rate_limit_default: str = "300/minute"
    rate_limit_auth: str = "10/minute"

    @field_validator("gemini_api_key", "github_token", "jwt_secret", "cors_origin_regex", mode="before")
    @classmethod
    def _empty_to_none(cls, v):
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        return v

    @property
    def allowed_origins(self) -> list[str]:
        origins = {"http://localhost:3000", "http://127.0.0.1:3000"}
        origins.update(o.strip().rstrip("/") for o in self.frontend_url.split(",") if o.strip())
        origins.update(o.strip().rstrip("/") for o in self.cors_origins.split(",") if o.strip())
        return sorted(origins)

    @property
    def ai_enabled(self) -> bool:
        return self.gemini_api_key is not None

    @property
    def fallback_model_list(self) -> list[str]:
        seen: set[str] = {self.gemini_model.strip()}
        models: list[str] = []
        for raw in (self.gemini_fallback_models or "").split(","):
            name = raw.strip()
            if name and name not in seen:
                seen.add(name)
                models.append(name)
        return models

    @property
    def resolved_database_url(self) -> str:
        """Resolve relative sqlite paths and normalize postgres URLs for SQLAlchemy + psycopg3."""
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://"):]
        if url.startswith("postgresql://"):
            return "postgresql+psycopg://" + url[len("postgresql://"):]
        prefix = "sqlite:///"
        if url.startswith(prefix) and not url.startswith("sqlite:////"):
            rel = url[len(prefix):]
            if rel != ":memory:":
                return prefix + str((BACKEND_DIR / rel).resolve())
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()
