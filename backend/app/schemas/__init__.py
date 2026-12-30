"""Pydantic v2 request and response schemas for CodeGuardian."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

import re

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
FindingStatus = Literal["OPEN", "REVIEWED", "RESOLVED", "FALSE_POSITIVE"]
ScanLanguage = Literal["python", "javascript", "typescript"]


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class CodeScanRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=200_000)
    language: ScanLanguage
    project_name: str = Field(default="Code Snippet", min_length=1, max_length=200)
    auto_analyze: bool = True


class GitHubInspectRequest(BaseModel):
    repository_url: str = Field(..., min_length=1, max_length=400)


class GitHubScanRequest(BaseModel):
    repository_url: str = Field(..., min_length=1, max_length=400)
    branch: str | None = Field(default=None, max_length=255)
    auto_analyze: bool = True


class FindingStatusUpdate(BaseModel):
    status: FindingStatus


class AIActionRequest(BaseModel):
    force: bool = False


_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")


class RegisterRequest(BaseModel):
    email: str = Field(..., max_length=254)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def _valid_email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL_RE.match(v):
            raise ValueError("Enter a valid email address")
        return v


class LoginRequest(BaseModel):
    email: str = Field(..., max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


# ---------------------------------------------------------------------------
# AI structured output schemas (validated via Pydantic & Gemini schema mode)
# ---------------------------------------------------------------------------

class AIReference(BaseModel):
    title: str
    url: str


class AIAnalysisPayload(BaseModel):
    summary: str = Field(..., description="Clear explanation of what the vulnerability is.")
    root_cause: str = Field(..., description="Why the existing code is vulnerable.")
    exploit_scenario: str = Field(
        ...,
        description="Defensive, high-level explanation of how an attacker could potentially exploit this issue.",
    )
    potential_impact: str = Field(..., description="Potential security and business impact if exploited.")
    severity_reasoning: str = Field(
        ...,
        description="Explanation of why the scanner-assigned severity is appropriate or may differ.",
    )
    suggested_severity: Severity | None = Field(
        default=None,
        description="Optional alternative severity if the scanner severity seems inaccurate; otherwise null.",
    )
    remediation: str = Field(..., description="Recommended secure coding practice and fix approach.")
    fixed_code: str = Field(..., description="Suggested secure replacement code snippet.")
    why_fix_works: str = Field(..., description="Why the suggested replacement code mitigates the vulnerability.")
    verification_steps: list[str] = Field(
        default_factory=list,
        description="Concrete steps to verify that the fix resolves the issue.",
    )
    references: list[AIReference] = Field(
        default_factory=list,
        description="Official documentation or OWASP/CWE references.",
    )
    disclaimer: str = Field(
        default="AI-generated guidance based on scanner evidence. Review and test before applying."
    )


class SuggestedFixPayload(BaseModel):
    remediation: str = Field(..., description="Concise summary of the recommended fix.")
    fixed_code: str = Field(..., description="Suggested secure replacement code snippet.")
    why_fix_works: str = Field(..., description="Why the suggested replacement is safer.")
    verification_steps: list[str] = Field(default_factory=list)
    references: list[AIReference] = Field(default_factory=list)
    disclaimer: str = Field(
        default="AI-generated remediation suggestion. Verify before applying to production code."
    )


# ---------------------------------------------------------------------------
# Response schemas
# ---------------------------------------------------------------------------

class GitHubRepoInfo(BaseModel):
    owner: str
    name: str
    full_name: str
    description: str | None = None
    html_url: str
    default_branch: str
    branches: list[str] = Field(default_factory=list)
    stars: int = 0
    forks: int = 0
    language: str | None = None
    size_mb: float = 0.0
    private: bool = False
    updated_at: str | None = None
    too_large: bool = False
    max_size_mb: int = 200


class ScanLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    stage: str
    status: str
    message: str
    created_at: datetime


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    title: str
    severity: str
    category: str
    cwe: str | None = None
    owasp: str | None = None
    file_path: str
    line_start: int | None = None
    line_end: int | None = None
    scanner: str
    rule_id: str
    description: str
    code_snippet: str | None = None
    code_context: str | None = None
    context_start_line: int | None = None
    confidence: str | None = None
    status: str
    extra: dict[str, Any] | None = None
    ai_status: str
    ai_analysis: dict[str, Any] | None = None
    ai_model: str | None = None
    ai_error: str | None = None
    ai_analyzed_at: datetime | None = None
    suggested_fix: dict[str, Any] | None = None
    created_at: datetime


class FileHotspot(BaseModel):
    file_path: str
    count: int
    critical: int = 0
    high: int = 0


class CategoryCount(BaseModel):
    category: str
    count: int


class ScanSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_name: str
    repository_url: str | None = None
    branch: str | None = None
    scan_type: str
    status: str
    security_score: int | None = None
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    file_count: int = 0
    languages: list[str] | None = None
    scanner_summary: dict[str, Any] | None = None
    current_stage: str | None = None
    error_message: str | None = None
    duration_seconds: float | None = None
    started_at: datetime
    completed_at: datetime | None = None


class ScanDetailOut(ScanSummaryOut):
    logs: list[ScanLogOut] = Field(default_factory=list)
    score_status: str = "Unknown"
    score_disclaimer: str = (
        "Heuristic score (100 minus severity deductions: Critical -25, High -15, Medium -7, "
        "Low -3, Info -0, floored at 0). Not a security certification; 100 does not guarantee secure code."
    )
    most_vulnerable_files: list[FileHotspot] = Field(default_factory=list)
    top_categories: list[CategoryCount] = Field(default_factory=list)
    ai_enabled: bool = False


class FindingListResponse(BaseModel):
    items: list[FindingOut]
    total: int
    facets: dict[str, list[str]]


class ScanListResponse(BaseModel):
    items: list[ScanSummaryOut]
    total: int


class SeverityDistributionItem(BaseModel):
    severity: str
    count: int


class DashboardStatsOut(BaseModel):
    total_scans: int
    completed_scans: int
    total_repositories: int
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    average_security_score: float | None = None
    score_status: str = "No Data"
    score_disclaimer: str = (
        "Average of project-level heuristic scores across completed scans. Not a security certification."
    )
    severity_distribution: list[SeverityDistributionItem] = Field(default_factory=list)
    top_categories: list[CategoryCount] = Field(default_factory=list)
    recent_scans: list[ScanSummaryOut] = Field(default_factory=list)
    ai_enabled: bool = False


class ActivityPoint(BaseModel):
    date: str
    scans: int
    findings: int
    critical: int
    high: int


class DashboardActivityResponse(BaseModel):
    days: int
    points: list[ActivityPoint]


class ScannerHealthItem(BaseModel):
    available: bool
    version: str | None = None
    path_found: bool = False


class HealthOut(BaseModel):
    status: str
    ai_enabled: bool
    ai_model: str | None = None
    scanners: dict[str, ScannerHealthItem]
