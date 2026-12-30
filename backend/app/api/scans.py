"""Scan management, findings listing, GitHub inspection, and PDF report endpoints."""
from __future__ import annotations

import re
from collections import Counter

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.limiter import limiter
from app.auth import get_current_user
from app.config import get_settings
from app.database import get_db
from app.models import Finding, Scan, User
from app.scanners.base import SEVERITY_RANK
from app.schemas import (
    CategoryCount,
    CodeScanRequest,
    FileHotspot,
    FindingListResponse,
    FindingOut,
    GitHubInspectRequest,
    GitHubRepoInfo,
    GitHubScanRequest,
    ScanDetailOut,
    ScanListResponse,
    ScanSummaryOut,
)
from app.services.github_service import GitHubError, get_repo_info, parse_github_url, validate_branch
from app.services.report_service import generate_scan_pdf
from app.services.scan_orchestrator import submit_github_scan, submit_workspace_scan
from app.services.scoring import score_status
from app.services.upload_service import UploadValidationError, ingest_uploads, write_pasted_code
from app.utils.files import make_workspace, secure_rmtree

router = APIRouter(prefix="/api/scans", tags=["Scans"])

_SAFE_DOWNLOAD_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _build_scan_detail(scan: Scan, db: Session) -> ScanDetailOut:
    settings = get_settings()
    rows = db.execute(
        select(Finding.file_path, Finding.severity, Finding.category).where(Finding.scan_id == scan.id)
    ).all()
    file_stats: dict[str, dict[str, int]] = {}
    cat_counts: Counter[str] = Counter()
    for fp, sev, cat in rows:
        entry = file_stats.setdefault(fp, {"count": 0, "critical": 0, "high": 0})
        entry["count"] += 1
        if sev == "CRITICAL":
            entry["critical"] += 1
        elif sev == "HIGH":
            entry["high"] += 1
        cat_counts[cat] += 1

    hotspots = [
        FileHotspot(file_path=fp, count=v["count"], critical=v["critical"], high=v["high"])
        for fp, v in sorted(file_stats.items(), key=lambda kv: (-kv[1]["critical"], -kv[1]["high"], -kv[1]["count"]))[:8]
    ]
    top_cats = [CategoryCount(category=c, count=n) for c, n in cat_counts.most_common(8)]
    base = ScanSummaryOut.model_validate(scan).model_dump()
    return ScanDetailOut(
        **base,
        logs=scan.logs,
        score_status=score_status(scan.security_score),
        most_vulnerable_files=hotspots,
        top_categories=top_cats,
        ai_enabled=settings.ai_enabled,
    )


@router.post("/upload", response_model=ScanDetailOut, status_code=202)
@limiter.limit(lambda: get_settings().rate_limit_scans)
async def create_upload_scan(
    request: Request,
    files: list[UploadFile] = File(...),
    project_name: str | None = Form(default=None),
    auto_analyze: bool = Form(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    workspace = make_workspace(prefix="cg_up_")
    try:
        stats = await ingest_uploads(files, workspace)
    except UploadValidationError as e:
        secure_rmtree(workspace)
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        secure_rmtree(workspace)
        raise HTTPException(status_code=500, detail="Failed to process uploaded files")

    derived_name = project_name.strip()[:200] if project_name and project_name.strip() else None
    if not derived_name:
        first = (files[0].filename or "Uploaded Project").replace("\\", "/").split("/")[-1]
        derived_name = re.sub(r"\.zip$", "", first, flags=re.IGNORECASE)[:200] or "Uploaded Project"

    scan = Scan(
        user_id=current_user.id,
        project_name=derived_name,
        scan_type="upload",
        status="QUEUED",
        file_count=stats.files_written,
        current_stage="QUEUED",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    submit_workspace_scan(scan.id, workspace, auto_analyze=auto_analyze)
    return _build_scan_detail(scan, db)


@router.post("/github/inspect", response_model=GitHubRepoInfo)
@limiter.limit(lambda: get_settings().rate_limit_scans)
def inspect_github_repo(
    request: Request,
    body: GitHubInspectRequest,
    current_user: User = Depends(get_current_user),
):
    try:
        ref = parse_github_url(body.repository_url)
        info = get_repo_info(ref)
        return GitHubRepoInfo(**info)
    except GitHubError as e:
        raise HTTPException(status_code=e.status_code, detail=e.message)


@router.post("/github", response_model=ScanDetailOut, status_code=202)
@limiter.limit(lambda: get_settings().rate_limit_scans)
def create_github_scan(
    request: Request,
    body: GitHubScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        ref = parse_github_url(body.repository_url)
        branch = validate_branch(body.branch) or ref.branch
        info = get_repo_info(ref, include_branches=False)
        if info.get("too_large"):
            raise GitHubError(
                f"Repository size ({info['size_mb']} MB) exceeds the {info['max_size_mb']} MB limit.",
                413,
            )
        chosen_branch = branch or info["default_branch"]
    except GitHubError as e:
        raise HTTPException(status_code=e.status_code, detail=e.message)

    scan = Scan(
        user_id=current_user.id,
        project_name=info["full_name"],
        repository_url=info["html_url"],
        branch=chosen_branch,
        scan_type="github",
        status="QUEUED",
        current_stage="QUEUED",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    submit_github_scan(scan.id, ref, chosen_branch, auto_analyze=body.auto_analyze)
    return _build_scan_detail(scan, db)


@router.post("/code", response_model=ScanDetailOut, status_code=202)
@limiter.limit(lambda: get_settings().rate_limit_scans)
def create_code_scan(
    request: Request,
    body: CodeScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    workspace = make_workspace(prefix="cg_code_")
    try:
        write_pasted_code(body.code, body.language, workspace)
    except UploadValidationError as e:
        secure_rmtree(workspace)
        raise HTTPException(status_code=400, detail=str(e))

    scan = Scan(
        user_id=current_user.id,
        project_name=body.project_name.strip() or f"{body.language.title()} Snippet",
        scan_type="code",
        status="QUEUED",
        file_count=1,
        languages=[body.language.title()],
        current_stage="QUEUED",
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    submit_workspace_scan(scan.id, workspace, auto_analyze=body.auto_analyze)
    return _build_scan_detail(scan, db)


@router.get("", response_model=ScanListResponse)
def list_scans(
    search: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None, max_length=30),
    scan_type: str | None = Query(default=None, max_length=30),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(Scan).where(Scan.user_id == current_user.id)
    count_stmt = select(func.count(Scan.id)).where(Scan.user_id == current_user.id)
    if search and search.strip():
        pat = f"%{search.strip()}%"
        cond = or_(Scan.project_name.ilike(pat), Scan.repository_url.ilike(pat))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if status and status.upper() != "ALL":
        stmt = stmt.where(Scan.status == status.upper())
        count_stmt = count_stmt.where(Scan.status == status.upper())
    if scan_type and scan_type.lower() != "all":
        stmt = stmt.where(Scan.scan_type == scan_type.lower())
        count_stmt = count_stmt.where(Scan.scan_type == scan_type.lower())

    total = db.scalar(count_stmt) or 0
    items = db.scalars(stmt.order_by(Scan.started_at.desc()).offset(offset).limit(limit)).all()
    return ScanListResponse(items=[ScanSummaryOut.model_validate(s) for s in items], total=total)


@router.get("/{scan_id}", response_model=ScanDetailOut)
def get_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.scalar(
        select(Scan)
        .options(selectinload(Scan.logs))
        .where(Scan.id == scan_id, Scan.user_id == current_user.id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _build_scan_detail(scan, db)


@router.delete("/{scan_id}")
def delete_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    db.delete(scan)
    db.commit()
    return {"deleted": True, "id": scan_id}


@router.get("/{scan_id}/findings", response_model=FindingListResponse)
def list_scan_findings(
    scan_id: str,
    severity: str | None = Query(default=None, max_length=20),
    category: str | None = Query(default=None, max_length=100),
    file: str | None = Query(default=None, max_length=500),
    scanner: str | None = Query(default=None, max_length=40),
    status: str | None = Query(default=None, max_length=30),
    search: str | None = Query(default=None, max_length=200),
    sort_by: str = Query(default="severity", pattern="^(severity|file|scanner|title)$"),
    order: str = Query(default="asc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if db.scalar(select(Scan.id).where(Scan.id == scan_id, Scan.user_id == current_user.id)) is None:
        raise HTTPException(status_code=404, detail="Scan not found")

    all_rows = db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
    facets = {
        "files": sorted({f.file_path for f in all_rows}),
        "scanners": sorted({f.scanner for f in all_rows}),
        "categories": sorted({f.category for f in all_rows}),
        "statuses": sorted({f.status for f in all_rows}),
        "severities": [s for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") if any(f.severity == s for f in all_rows)],
    }

    filtered = list(all_rows)
    if severity and severity.upper() != "ALL":
        filtered = [f for f in filtered if f.severity == severity.upper()]
    if category and category != "ALL":
        filtered = [f for f in filtered if f.category.lower() == category.lower()]
    if file and file != "ALL":
        filtered = [f for f in filtered if f.file_path == file]
    if scanner and scanner.lower() != "all":
        filtered = [f for f in filtered if f.scanner.lower() == scanner.lower()]
    if status and status.upper() != "ALL":
        filtered = [f for f in filtered if f.status == status.upper()]
    if search and search.strip():
        q = search.strip().lower()
        filtered = [
            f for f in filtered
            if q in f.title.lower()
            or q in f.description.lower()
            or q in f.file_path.lower()
            or q in (f.cwe or "").lower()
            or q in f.rule_id.lower()
        ]

    reverse = order == "desc"
    if sort_by == "severity":
        filtered.sort(key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.file_path, f.line_start or 0), reverse=reverse)
    elif sort_by == "file":
        filtered.sort(key=lambda f: (f.file_path.lower(), f.line_start or 0), reverse=reverse)
    elif sort_by == "scanner":
        filtered.sort(key=lambda f: (f.scanner.lower(), SEVERITY_RANK.get(f.severity, 9)), reverse=reverse)
    else:
        filtered.sort(key=lambda f: f.title.lower(), reverse=reverse)

    return FindingListResponse(
        items=[FindingOut.model_validate(f) for f in filtered],
        total=len(filtered),
        facets=facets,
    )


@router.get("/{scan_id}/report")
def download_scan_report(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id))
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status not in ("COMPLETED", "FAILED"):
        raise HTTPException(status_code=409, detail="Scan is still in progress; report is not ready yet.")
    findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
    pdf_bytes = generate_scan_pdf(scan, list(findings))
    safe_name = _SAFE_DOWNLOAD_NAME.sub("_", scan.project_name).strip("_")[:60] or "scan"
    filename = f"CodeGuardian_Report_{safe_name}_{scan.id[:8]}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
