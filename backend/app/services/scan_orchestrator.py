"""Background scan orchestration pipeline.

Coordinates repository fetching (for GitHub scans), all four real scanning engines, secret
redaction, deduplication, heuristic scoring, optional Gemini AI analysis, and secure workspace
cleanup.
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy.orm import Session

from app.agents.workflow import auto_analyze_scan_findings
from app.config import get_settings
from app.database import SessionLocal
from app.models import Finding, Scan, ScanLog, utcnow
from app.scanners import bandit_scanner, dependency_scanner, gitleaks_scanner, semgrep_scanner
from app.scanners.base import NormalizedFinding, ScannerResult
from app.services.github_service import GitHubError, RepoRef, download_repository
from app.services.normalizer import attach_code, deduplicate, redact_all
from app.services.scoring import compute_score, severity_counts
from app.utils.files import collect_source_files, detect_languages, make_workspace, secure_rmtree
from app.utils.redaction import redact_text

log = logging.getLogger(__name__)

_executor: ThreadPoolExecutor | None = None


def get_executor() -> ThreadPoolExecutor:
    global _executor
    if _executor is None:
        _executor = ThreadPoolExecutor(
            max_workers=get_settings().max_concurrent_scans,
            thread_name_prefix="cg-scan",
        )
    return _executor


def _add_log(db: Session, scan: Scan, stage: str, status: str, message: str) -> None:
    safe_msg = redact_text(message) or ""
    scan.current_stage = stage
    db.add(ScanLog(scan_id=scan.id, stage=stage, status=status, message=safe_msg[:2000]))
    db.commit()


def _record_scanner(
    db: Session,
    scan: Scan,
    stage: str,
    fn,
    summary: dict,
    all_findings: list[NormalizedFinding],
) -> None:
    _add_log(db, scan, stage, "STARTED", f"Running {stage.lower()} scanner…")
    result: ScannerResult = fn()
    summary[result.scanner] = result.summary()
    if result.status == "COMPLETED":
        all_findings.extend(result.findings)
        _add_log(
            db,
            scan,
            stage,
            "COMPLETED",
            f"{result.scanner} found {len(result.findings)} raw finding(s) in {result.duration:.1f}s. {result.message}".strip(),
        )
    elif result.status == "SKIPPED":
        _add_log(db, scan, stage, "SKIPPED", result.message or f"{result.scanner} skipped.")
    else:
        _add_log(db, scan, stage, "FAILED", result.message or f"{result.scanner} failed.")


def _execute_pipeline(
    scan_id: str,
    workspace: Path | None,
    github_ref: RepoRef | None,
    branch: str | None,
    auto_analyze: bool,
) -> None:
    settings = get_settings()
    db = SessionLocal()
    started = time.monotonic()
    owns_workspace = workspace is None
    scan: Scan | None = None
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "RUNNING"
        db.commit()

        if github_ref is not None:
            workspace = make_workspace(prefix="cg_gh_scan_")
            _add_log(db, scan, "FETCH_GITHUB", "STARTED", f"Downloading {github_ref.full_name} ({branch})…")
            gh_stats = download_repository(github_ref, branch or "main", workspace)
            notes = [f"Downloaded {gh_stats['files']} permitted source file(s)"]
            if gh_stats.get("skipped_links"):
                notes.append(f"skipped {gh_stats['skipped_links']} symlink/special file(s)")
            if gh_stats.get("skipped_large"):
                notes.append(f"skipped {gh_stats['skipped_large']} oversized file(s)")
            if gh_stats.get("skipped_disallowed"):
                notes.append(f"ignored {gh_stats['skipped_disallowed']} unsupported file(s)")
            _add_log(db, scan, "FETCH_GITHUB", "COMPLETED", "; ".join(notes))

        assert workspace is not None
        _add_log(db, scan, "DISCOVER", "STARTED", "Indexing source files and detecting languages…")
        files = collect_source_files(workspace)
        languages = detect_languages(files)
        has_python = any(f.suffix.lower() in {".py", ".pyi"} for f in files)
        scan.file_count = len(files)
        scan.languages = languages
        db.commit()
        _add_log(
            db,
            scan,
            "DISCOVER",
            "COMPLETED",
            f"Indexed {len(files)} file(s). Languages: {', '.join(languages) if languages else 'None detected'}.",
        )

        all_findings: list[NormalizedFinding] = []
        summary: dict[str, dict] = {}

        _record_scanner(db, scan, "SEMGREP", lambda: semgrep_scanner.scan(workspace), summary, all_findings)
        _record_scanner(db, scan, "BANDIT", lambda: bandit_scanner.scan(workspace, has_python), summary, all_findings)
        _record_scanner(db, scan, "GITLEAKS", lambda: gitleaks_scanner.scan(workspace), summary, all_findings)
        _record_scanner(db, scan, "PIP_AUDIT", lambda: dependency_scanner.scan(workspace), summary, all_findings)

        _add_log(db, scan, "NORMALIZE", "STARTED", "Redacting secrets, attaching snippets, and deduplicating findings…")
        known_secrets: set[str] = {f.secret for f in all_findings if f.secret}
        attach_code(all_findings, workspace, known_secrets)
        deduped = deduplicate(all_findings)
        redact_all(deduped, known_secrets)
        known_secrets.clear()

        for nf in deduped:
            db.add(
                Finding(
                    scan_id=scan.id,
                    title=nf.title[:300],
                    severity=nf.severity,
                    category=nf.category[:100],
                    cwe=nf.cwe[:50] if nf.cwe else None,
                    owasp=nf.owasp[:100] if nf.owasp else None,
                    file_path=nf.file_path[:1000],
                    line_start=nf.line_start,
                    line_end=nf.line_end,
                    scanner=nf.scanner[:30],
                    rule_id=nf.rule_id[:300],
                    description=nf.description,
                    code_snippet=nf.code_snippet,
                    code_context=nf.code_context,
                    context_start_line=nf.context_start_line,
                    confidence=nf.confidence,
                    status=nf.status,
                    extra=nf.extra,
                    ai_status="NOT_REQUESTED",
                )
            )

        counts = severity_counts([f.severity for f in deduped])
        score = compute_score(counts)
        scan.total_findings = len(deduped)
        scan.critical_count = counts["CRITICAL"]
        scan.high_count = counts["HIGH"]
        scan.medium_count = counts["MEDIUM"]
        scan.low_count = counts["LOW"]
        scan.info_count = counts["INFO"]
        scan.security_score = score
        scan.scanner_summary = summary
        db.commit()

        _add_log(
            db,
            scan,
            "NORMALIZE",
            "COMPLETED",
            f"Normalized {len(all_findings)} raw finding(s) into {len(deduped)} unique finding(s). Heuristic score: {score}/100.",
        )

        # Fail gracefully if all scanners failed (and no findings produced)
        all_failed = all(s.get("status") == "FAILED" for s in summary.values()) if summary else False
        if all_failed and not deduped:
            scan.status = "FAILED"
            scan.error_message = "All security scanners failed to execute. Check scanner logs for details."
            scan.completed_at = utcnow()
            scan.duration_seconds = round(time.monotonic() - started, 2)
            _add_log(db, scan, "COMPLETE", "FAILED", scan.error_message)
            return

        if auto_analyze and deduped:
            if settings.ai_enabled:
                _add_log(
                    db,
                    scan,
                    "AI_ANALYSIS",
                    "STARTED",
                    f"Analyzing up to {settings.ai_auto_analyze_limit} highest-severity finding(s) with Gemini ({settings.gemini_model})…",
                )
                ok, fail = auto_analyze_scan_findings(db, scan.id, settings.ai_auto_analyze_limit)
                status = "COMPLETED" if ok or not fail else "WARNING"
                _add_log(
                    db,
                    scan,
                    "AI_ANALYSIS",
                    status,
                    f"Gemini analysis finished: {ok} succeeded, {fail} failed.",
                )
            else:
                _add_log(
                    db,
                    scan,
                    "AI_ANALYSIS",
                    "SKIPPED",
                    "GEMINI_API_KEY is not configured; deterministic scan results are complete and AI analysis is unavailable.",
                )
        elif not deduped:
            _add_log(db, scan, "AI_ANALYSIS", "SKIPPED", "No findings detected; AI analysis not needed.")

        scan.status = "COMPLETED"
        scan.completed_at = utcnow()
        scan.duration_seconds = round(time.monotonic() - started, 2)
        _add_log(db, scan, "COMPLETE", "COMPLETED", f"Scan completed in {scan.duration_seconds:.1f}s.")
    except GitHubError as e:
        log.warning("GitHub scan %s failed: %s", scan_id, e.message)
        if scan is not None:
            db.rollback()
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status = "FAILED"
                scan.error_message = e.message
                scan.completed_at = utcnow()
                scan.duration_seconds = round(time.monotonic() - started, 2)
                _add_log(db, scan, "COMPLETE", "FAILED", e.message)
    except Exception as e:
        log.exception("Unexpected error in scan %s", scan_id)
        if scan is not None:
            db.rollback()
            scan = db.get(Scan, scan_id)
            if scan is not None:
                scan.status = "FAILED"
                scan.error_message = "An internal error occurred during scanning. Check server logs for details."
                scan.completed_at = utcnow()
                scan.duration_seconds = round(time.monotonic() - started, 2)
                _add_log(db, scan, "COMPLETE", "FAILED", f"Scan failed ({type(e).__name__}).")
    finally:
        db.close()
        if workspace is not None and (owns_workspace or True):
            secure_rmtree(workspace)


def submit_workspace_scan(scan_id: str, workspace: Path, auto_analyze: bool = True) -> None:
    get_executor().submit(_execute_pipeline, scan_id, workspace, None, None, auto_analyze)


def submit_github_scan(scan_id: str, ref: RepoRef, branch: str, auto_analyze: bool = True) -> None:
    get_executor().submit(_execute_pipeline, scan_id, None, ref, branch, auto_analyze)


def run_workspace_scan_sync(scan_id: str, workspace: Path, auto_analyze: bool = True) -> None:
    """Synchronous entrypoint used by tests."""
    _execute_pipeline(scan_id, workspace, None, None, auto_analyze)
