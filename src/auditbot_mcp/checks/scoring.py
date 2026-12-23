"""Deterministic 0-100 readiness scoring for audit findings."""

from typing import Dict, List, Tuple

from .models import (
    CATEGORIES,
    CategoryScore,
    Finding,
    MAX_DEDUCTION_PER_CATEGORY,
    SEVERITY_WEIGHTS,
)


def compute_scores(findings: List[Finding]) -> Tuple[int, str, List[CategoryScore], Dict[str, object]]:
    """Compute deterministic 0-100 readiness score and category subscores.

    Each of the 4 core audit categories has a 25-point budget (4 x 25 = 100).
    Deductions: CRITICAL = 12, HIGH = 7, MEDIUM = 3, capped at 25 per category.
    """
    by_cat: Dict[str, List[Finding]] = {cat: [] for cat in CATEGORIES}
    for f in findings:
        if f.category in by_cat:
            by_cat[f.category].append(f)

    category_scores: List[CategoryScore] = []
    total_score = 0
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    cat_counts: Dict[str, int] = {}

    for cat, label in CATEGORIES.items():
        cat_findings = by_cat[cat]
        cat_counts[cat] = len(cat_findings)
        raw_deduction = 0
        c_crit = c_high = c_med = 0
        for f in cat_findings:
            sev = f.severity.upper()
            raw_deduction += SEVERITY_WEIGHTS.get(sev, 0)
            if sev == "CRITICAL":
                c_crit += 1
                sev_counts["CRITICAL"] += 1
            elif sev == "HIGH":
                c_high += 1
                sev_counts["HIGH"] += 1
            elif sev == "MEDIUM":
                c_med += 1
                sev_counts["MEDIUM"] += 1

        capped_deduction = min(MAX_DEDUCTION_PER_CATEGORY, raw_deduction)
        cat_score = MAX_DEDUCTION_PER_CATEGORY - capped_deduction
        total_score += cat_score
        category_scores.append(
            CategoryScore(
                category=cat,
                label=label,
                max_points=MAX_DEDUCTION_PER_CATEGORY,
                deductions=capped_deduction,
                score=cat_score,
                critical_count=c_crit,
                high_count=c_high,
                medium_count=c_med,
            )
        )

    if total_score >= 85 and sev_counts["CRITICAL"] == 0:
        risk_band = "LAUNCH READY"
    elif total_score >= 60 and sev_counts["CRITICAL"] == 0:
        risk_band = "NEEDS HARDENING"
    elif total_score >= 35:
        risk_band = "HIGH RISK — HOLD LAUNCH"
    else:
        risk_band = "CRITICAL BLOCK — DO NOT SHIP"

    summary = {
        "total_findings": len(findings),
        "by_severity": sev_counts,
        "by_category": cat_counts,
    }
    return total_score, risk_band, category_scores, summary
