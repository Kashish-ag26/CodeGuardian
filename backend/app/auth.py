"""Authentication: scrypt password hashing, signed JWT sessions, server-side logout revocation, and `get_current_user`.

The user identity ALWAYS comes from a server-verified token. No endpoint ever accepts a user id
from the client as proof of ownership.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import time

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User

log = logging.getLogger(__name__)

_ISSUER = "codeguardian"
_ALGO = "HS256"
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1
_SESSION_COOKIE = "cg_session"
_bearer = HTTPBearer(auto_error=False)
_EPHEMERAL_KEY = secrets.token_hex(32)


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(
        _SCRYPT_N, _SCRYPT_R, _SCRYPT_P,
        base64.b64encode(salt).decode(), base64.b64encode(digest).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, hash_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(hash_b64)
        digest = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt_b64), n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(digest, expected)
    except Exception:
        return False


# Used to keep login timing similar for unknown e-mail addresses.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


# ---------------------------------------------------------------------------
# Tokens
# ---------------------------------------------------------------------------

def _signing_key() -> str:
    settings = get_settings()
    if settings.jwt_secret is not None:
        return settings.jwt_secret.get_secret_value()
    # Fallback so deployments keep working before JWT_SECRET is configured: derive a server-only key
    # from the database credential. Setting JWT_SECRET explicitly is strongly recommended.
    if "@" in settings.database_url:
        return hmac.new(b"codeguardian-jwt-v1", settings.database_url.encode(), hashlib.sha256).hexdigest()
    return _EPHEMERAL_KEY


def create_access_token(user_id: str, token_version: int = 0) -> tuple[str, int]:
    ttl = get_settings().jwt_expire_minutes * 60
    now = int(time.time())
    token = jwt.encode(
        {"sub": user_id, "tv": int(token_version), "iat": now, "exp": now + ttl, "iss": _ISSUER},
        _signing_key(),
        algorithm=_ALGO,
    )
    return token, ttl


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"}
    )


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    raw_token: str | None = None
    if creds is not None and creds.scheme.lower() == "bearer":
        raw_token = creds.credentials
    else:
        raw_token = request.cookies.get(_SESSION_COOKIE)
    if not raw_token:
        raise _unauthorized()
    try:
        payload = jwt.decode(
            raw_token, _signing_key(), algorithms=[_ALGO], issuer=_ISSUER,
            options={"require": ["exp", "sub", "iss"]},
        )
    except jwt.PyJWTError:
        raise _unauthorized()
    user = db.get(User, str(payload.get("sub")))
    if user is None:
        raise _unauthorized()
    if int(payload.get("tv", 0)) != int(user.token_version or 0):
        raise _unauthorized()
    return user
