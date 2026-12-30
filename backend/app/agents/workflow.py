"""Persistence workflow connecting scanner findings with the Gemini AI agents."""
from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents.remediation_agent import suggest_remediation
from app.agents.security_agent import AIAnalysisError, AIUnavailableError, analyze_vulnerability
from app.models import Finding, utcnow
from app.scanners.base import SEVERITY_RANK

log = logging.getLogger(__name__)


def analyze_finding(db: Session, finding_id: str, force: bool = False) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise LookupError("Finding not found")

    if finding.ai_status == "COMPLETED" and finding.ai_analysis and not force:
        return finding

    had_analysis = bool(finding.ai_analysis)
    if not had_analysis:
        finding.ai_status = "RUNNING"
    finding.ai_error = None
    db.commit()

    try:
        payload, model_name = analyze_vulnerability(finding)
        data = payload.model_dump()
        finding.ai_analysis = data
        finding.ai_status = "COMPLETED"
        finding.ai_model = model_name
        finding.ai_error = None
        finding.ai_analyzed_at = utcnow()
        if force or not finding.suggested_fix:
            finding.suggested_fix = {
                "remediation": data["remediation"],
                "fixed_code": data["fixed_code"],
                "why_fix_works": data["why_fix_works"],
                "verification_steps": data["verification_steps"],
                "references": data["references"],
                "disclaimer": data["disclaimer"],
            }
        db.commit()
        db.refresh(finding)
        return finding
    except AIUnavailableError as e:
        if not had_analysis:
            finding.ai_status = "UNAVAILABLE"
        else:
            finding.ai_status = "COMPLETED"
        finding.ai_error = str(e)
        db.commit()
        db.refresh(finding)
        raise
    except AIAnalysisError as e:
        if not had_analysis:
            finding.ai_status = "FAILED"
        else:
            finding.ai_status = "COMPLETED"
        finding.ai_error = str(e)
        db.commit()
        db.refresh(finding)
        raise


def suggest_fix_for_finding(db: Session, finding_id: str, force: bool = False) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise LookupError("Finding not found")

    if finding.suggested_fix and not force:
        return finding

    try:
        payload, model_name = suggest_remediation(finding)
        finding.suggested_fix = payload.model_dump()
        if not finding.ai_model:
            finding.ai_model = model_name
        finding.ai_error = None
        db.commit()
        db.refresh(finding)
        return finding
    except AIUnavailableError as e:
        if finding.ai_analysis is None:
            finding.ai_status = "UNAVAILABLE"
        finding.ai_error = str(e)
        db.commit()
        db.refresh(finding)
        raise
    except AIAnalysisError as e:
        if finding.ai_analysis is None:
            finding.ai_status = "FAILED"
        finding.ai_error = str(e)
        db.commit()
        db.refresh(finding)
        raise


def auto_analyze_scan_findings(db: Session, scan_id: str, limit: int) -> tuple[int, int]:
    """Analyze up to `limit` highest-severity actionable findings for a completed scan.

    Returns (succeeded, failed). Never raises so deterministic scan results always complete.
    """
    if limit <= 0:
        return (0, 0)
    rows = db.scalars(
        select(Finding).where(
            Finding.scan_id == scan_id,
            Finding.severity.in_(["CRITICAL", "HIGH", "MEDIUM"]),
            Finding.status != "FALSE_POSITIVE",
        )
    ).all()
    rows.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_start or 0))
    targets = rows[:limit]
    succeeded = 0
    failed = 0
    for f in targets:
        try:
            analyze_finding(db, f.id, force=False)
            succeeded += 1
        except AIUnavailableError:
            log.info("Auto AI analysis aborted: Gemini API unavailable.")
            break
        except AIAnalysisError as e:
            failed += 1
            log.warning("Auto AI analysis failed for finding %s: %s", f.id, e)
            if "rejected the configured key" in str(e).lower():
                break
    return (succeeded, failed)
