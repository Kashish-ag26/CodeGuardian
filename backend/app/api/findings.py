"""Finding detail, review status, and Gemini AI analysis/remediation endpoints (owner-verified)."""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.security_agent import AIAnalysisError, AIUnavailableError
from app.agents.workflow import analyze_finding, suggest_fix_for_finding
from app.api.limiter import limiter
from app.auth import get_current_user
from app.config import get_settings
from app.database import get_db
from app.models import Finding, Scan, User
from app.schemas import AIActionRequest, FindingOut, FindingStatusUpdate

router = APIRouter(prefix="/api/findings", tags=["Findings"])


def _get_owned_finding(db: Session, finding_id: str, user_id: str) -> Finding:
    finding = db.scalar(
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Finding.id == finding_id, Scan.user_id == user_id)
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(
    finding_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    finding = _get_owned_finding(db, finding_id, current_user.id)
    return FindingOut.model_validate(finding)


@router.patch("/{finding_id}/status", response_model=FindingOut)
def update_finding_status(
    finding_id: str,
    body: FindingStatusUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    finding = _get_owned_finding(db, finding_id, current_user.id)
    finding.status = body.status
    db.commit()
    db.refresh(finding)
    return FindingOut.model_validate(finding)


@router.post("/{finding_id}/analyze", response_model=FindingOut)
@limiter.limit(lambda: get_settings().rate_limit_ai)
def trigger_ai_analysis(
    request: Request,
    finding_id: str,
    body: AIActionRequest | None = Body(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _get_owned_finding(db, finding_id, current_user.id)
    force = body.force if body else False
    try:
        finding = analyze_finding(db, finding_id, force=force)
        return FindingOut.model_validate(finding)
    except LookupError:
        raise HTTPException(status_code=404, detail="Finding not found")
    except AIUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except AIAnalysisError as e:
        raise HTTPException(status_code=502, detail=str(e))


@router.post("/{finding_id}/suggest-fix", response_model=FindingOut)
@limiter.limit(lambda: get_settings().rate_limit_ai)
def trigger_suggest_fix(
    request: Request,
    finding_id: str,
    body: AIActionRequest | None = Body(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    _get_owned_finding(db, finding_id, current_user.id)
    force = body.force if body else False
    try:
        finding = suggest_fix_for_finding(db, finding_id, force=force)
        return FindingOut.model_validate(finding)
    except LookupError:
        raise HTTPException(status_code=404, detail="Finding not found")
    except AIUnavailableError as e:
        raise HTTPException(status_code=503, detail=str(e))
    except AIAnalysisError as e:
        raise HTTPException(status_code=502, detail=str(e))
