"""Dashboard aggregate statistics and scan activity endpoints (100% database-backed)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.config import get_settings
from app.database import get_db
from app.models import Finding, Scan, User
from app.schemas import (
    ActivityPoint,
    CategoryCount,
    DashboardActivityResponse,
    DashboardStatsOut,
    ScanSummaryOut,
    SeverityDistributionItem,
)
from app.services.scoring import score_status

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsOut)
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    scans = db.scalars(
        select(Scan)
        .where(Scan.user_id == current_user.id)
        .order_by(Scan.started_at.desc())
    ).all()
    completed = [s for s in scans if s.status == "COMPLETED"]
    distinct_repos = {s.repository_url or s.project_name for s in completed}

    critical = sum(s.critical_count or 0 for s in completed)
    high = sum(s.high_count or 0 for s in completed)
    medium = sum(s.medium_count or 0 for s in completed)
    low = sum(s.low_count or 0 for s in completed)
    info = sum(s.info_count or 0 for s in completed)
    total_vulns = critical + high + medium + low + info

    scores = [s.security_score for s in completed if s.security_score is not None]
    avg_score = round(sum(scores) / len(scores), 1) if scores else None

    cat_rows = db.execute(
        select(Finding.category, func.count(Finding.id))
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.status == "COMPLETED", Scan.user_id == current_user.id)
        .group_by(Finding.category)
        .order_by(func.count(Finding.id).desc())
        .limit(8)
    ).all()

    return DashboardStatsOut(
        total_scans=len(scans),
        completed_scans=len(completed),
        total_repositories=len(distinct_repos),
        total_vulnerabilities=total_vulns,
        critical_count=critical,
        high_count=high,
        medium_count=medium,
        low_count=low,
        info_count=info,
        average_security_score=avg_score,
        score_status=score_status(int(round(avg_score))) if avg_score is not None else "No Data",
        severity_distribution=[
            SeverityDistributionItem(severity="CRITICAL", count=critical),
            SeverityDistributionItem(severity="HIGH", count=high),
            SeverityDistributionItem(severity="MEDIUM", count=medium),
            SeverityDistributionItem(severity="LOW", count=low),
            SeverityDistributionItem(severity="INFO", count=info),
        ],
        top_categories=[CategoryCount(category=c, count=int(n)) for c, n in cat_rows],
        recent_scans=[ScanSummaryOut.model_validate(s) for s in scans[:6]],
        ai_enabled=settings.ai_enabled,
    )


@router.get("/activity", response_model=DashboardActivityResponse)
def get_dashboard_activity(
    days: int = Query(default=14, ge=7, le=90),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc).date()
    start_date = now - timedelta(days=days - 1)
    cutoff = datetime(start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc)

    scans = db.scalars(
        select(Scan).where(Scan.user_id == current_user.id, Scan.started_at >= cutoff)
    ).all()
    buckets: dict[str, dict[str, int]] = {}
    for offset in range(days):
        d = (start_date + timedelta(days=offset)).isoformat()
        buckets[d] = {"scans": 0, "findings": 0, "critical": 0, "high": 0}

    for s in scans:
        if s.started_at is None:
            continue
        key = s.started_at.astimezone(timezone.utc).date().isoformat()
        if key not in buckets:
            continue
        buckets[key]["scans"] += 1
        if s.status == "COMPLETED":
            buckets[key]["findings"] += s.total_findings or 0
            buckets[key]["critical"] += s.critical_count or 0
            buckets[key]["high"] += s.high_count or 0

    points = [ActivityPoint(date=d, **vals) for d, vals in sorted(buckets.items())]
    return DashboardActivityResponse(days=days, points=points)
