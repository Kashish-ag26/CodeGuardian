"""CodeGuardian FastAPI application entrypoint."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware

from app.api import auth as auth_api
from app.api import dashboard, findings, scans
from app.api.limiter import limiter
from app.config import get_settings
from app.database import init_db
from app.scanners.base import ToolNotFound, find_tool
from app.schemas import HealthOut, ScannerHealthItem
from app.utils.logging_config import configure_logging

log = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    secrets: list[str] = []
    if settings.gemini_api_key:
        secrets.append(settings.gemini_api_key.get_secret_value())
    if settings.github_token:
        secrets.append(settings.github_token.get_secret_value())
    if settings.jwt_secret:
        secrets.append(settings.jwt_secret.get_secret_value())
    try:
        db_password = urlsplit(settings.database_url).password
        if db_password:
            secrets.append(db_password)
    except ValueError:
        pass
    configure_logging(secrets)
    init_db()
    log.info("CodeGuardian API started (ai_enabled=%s, model=%s)", settings.ai_enabled, settings.gemini_model)
    yield


app = FastAPI(
    title="CodeGuardian API",
    description="AI-powered autonomous code security analysis and vulnerability detection platform.",
    version="1.0.0",
    lifespan=lifespan,
)

settings = get_settings()
app.state.limiter = limiter

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_origin_regex=settings.cors_origin_regex,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)
app.add_middleware(SlowAPIMiddleware)


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    max_bytes = (get_settings().max_upload_size_mb + 2) * 1024 * 1024
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request body exceeds the {get_settings().max_upload_size_mb} MB upload limit."},
                )
        except ValueError:
            pass
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(_: Request, __: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Please wait and try again."})


@app.exception_handler(HTTPException)
async def http_exception_handler(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.exception_handler(Exception)
async def unhandled_exception_handler(_: Request, exc: Exception):
    log.exception("Unhandled exception: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "An internal server error occurred."})


app.include_router(auth_api.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(dashboard.router)


@app.get("/api/health", response_model=HealthOut, tags=["System"])
def health():
    s = get_settings()
    scanners: dict[str, ScannerHealthItem] = {}
    for name in ("semgrep", "bandit", "gitleaks", "pip-audit"):
        try:
            find_tool(name)
            scanners[name] = ScannerHealthItem(available=True, path_found=True)
        except ToolNotFound:
            scanners[name] = ScannerHealthItem(available=False, path_found=False)
    return HealthOut(
        status="ok",
        ai_enabled=s.ai_enabled,
        ai_model=s.gemini_model if s.ai_enabled else None,
        scanners=scanners,
    )
