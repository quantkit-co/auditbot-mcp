"""Data models for the AI-App Money & Concurrency Audit harness."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List

CATEGORIES: Dict[str, str] = {
    "db_locking": "DB Transaction Locking & Concurrency Races",
    "webhook_idempotency": "Stripe / Webhook Idempotency & Replay",
    "money_rounding": "Integer-Cent Money & Tax/GST Rounding",
    "auth_rbac_tenant": "Auth / RBAC & Tenant Isolation",
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 12,
    "HIGH": 7,
    "MEDIUM": 3,
}

MAX_DEDUCTION_PER_CATEGORY = 25


@dataclass
class Finding:
    id: str
    rule_id: str
    category: str
    category_label: str
    severity: str
    title: str
    file: str
    line: int
    location: str
    evidence: str
    repro_scenario: str
    fix_prompt: str
    claude_md_rule: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CategoryScore:
    category: str
    label: str
    max_points: int
    deductions: int
    score: int
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    target: str
    files_scanned: int
    loc_scanned: int
    languages: List[str]
    readiness_score: int
    risk_band: str
    summary: Dict[str, Any]
    category_scores: List[CategoryScore]
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "loc_scanned": self.loc_scanned,
            "languages": self.languages,
            "readiness_score": self.readiness_score,
            "risk_band": self.risk_band,
            "summary": self.summary,
            "category_scores": [c.to_dict() for c in self.category_scores],
            "findings": [f.to_dict() for f in self.findings],
        }
