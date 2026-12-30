"""Account registration, login, logout (server-side revocation) and current-user endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.limiter import limiter
from app.auth import DUMMY_HASH, create_access_token, get_current_user, hash_password, verify_password
from app.config import get_settings
from app.database import get_db
from app.models import User
from app.schemas import AuthResponse, LoginRequest, RegisterRequest, UserOut

router = APIRouter(prefix="/api/auth", tags=["Auth"])


def _auth_response(user: User) -> AuthResponse:
    token, ttl = create_access_token(user.id, user.token_version or 0)
    return AuthResponse(access_token=token, expires_in=ttl, user=UserOut.model_validate(user))


@router.post("/register", response_model=AuthResponse, status_code=201)
@limiter.limit(lambda: get_settings().rate_limit_auth)
def register(request: Request, body: RegisterRequest, db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.email == body.email)) is not None:
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    user = User(email=body.email, password_hash=hash_password(body.password), token_version=0)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    db.refresh(user)
    return _auth_response(user)


@router.post("/login", response_model=AuthResponse)
@limiter.limit(lambda: get_settings().rate_limit_auth)
def login(request: Request, body: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not ok:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return _auth_response(user)


@router.post("/logout")
def logout(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.token_version = int(user.token_version or 0) + 1
    db.commit()
    return {"logged_out": True}


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return UserOut.model_validate(user)
