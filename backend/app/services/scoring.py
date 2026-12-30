"""Transparent, configurable project-level security score.

This is a simplified heuristic (100 minus per-severity deductions, floored at 0). It is NOT an
industry-standard certification and a score of 100 does not mean the software is secure.
"""
from __future__ import annotations

from collections import Counter

from app.config import get_settings


def deductions() -> dict[str, int]:
    s = get_settings()
    return {"CRITICAL": s.score_critical, "HIGH": s.score_high, "MEDIUM": s.score_medium, "LOW": s.score_low, "INFO": s.score_info}


def severity_counts(severities: list[str]) -> dict[str, int]:
    c = Counter(severities)
    return {k: c.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}


def compute_score(counts: dict[str, int]) -> int:
    d = deductions()
    total = sum(counts.get(sev, 0) * pts for sev, pts in d.items())
    return max(0, 100 - total)


def score_status(score: int | None) -> str:
    if score is None:
        return "Unknown"
    if score >= 90:
        return "Good"
    if score >= 70:
        return "Fair"
    if score >= 40:
        return "Poor"
    return "Critical"
