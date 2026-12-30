"""Finding detail, review status, and Gemini AI analysis/remediation endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.agents.security_agent import AIAnalysisError, AIUnavailableError
from app.agents.workflow import analyze_finding, suggest_fix_for_finding
from app.api.limiter import limiter
from app.config import get_settings
from app.database import get_db
from app.models import Finding
from app.schemas import AIActionRequest, FindingOut, FindingStatusUpdate

router = APIRouter(prefix="/api/findings", tags=["Findings"])


@router.get("/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return FindingOut.model_validate(finding)


@router.patch("/{finding_id}/status", response_model=FindingOut)
def update_finding_status(
    finding_id: str,
    body: FindingStatusUpdate,
    db: Session = Depends(get_db),
):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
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
    db: Session = Depends(get_db),
):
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
    db: Session = Depends(get_db),
):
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
