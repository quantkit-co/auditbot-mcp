"""Directory walker and audit orchestrator."""

import tempfile
from pathlib import Path
from typing import List, Set, Tuple

from .models import AuditReport, SEVERITY_ORDER
from .rules import scan_app_file, scan_sql_files
from .safe_io import (
    DEFAULT_LIMITS,
    Limits,
    UnsafeInputError,
    extract_zip,
    read_text,
    walk_files,
)
from .scoring import compute_scores

SUPPORTED_EXTS: Set[str] = {".sql", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py"}


def _detect_languages(exts: Set[str]) -> List[str]:
    langs: List[str] = []
    if exts & {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
        langs.append("Node/TypeScript")
    if ".py" in exts:
        langs.append("Python/FastAPI")
    if ".sql" in exts:
        langs.append("SQL/Postgres")
    return langs


def scan_zip(archive: str | Path, limits: Limits = DEFAULT_LIMITS) -> AuditReport:
    """Extract an untrusted zip into a fresh temporary directory and scan it."""
    with tempfile.TemporaryDirectory(prefix="audit-zip-") as scratch:
        report = scan_target(extract_zip(archive, Path(scratch) / "repo", limits), limits)
    report.target = str(Path(archive).resolve())
    return report


def scan_target(target_dir: str | Path, limits: Limits = DEFAULT_LIMITS) -> AuditReport:
    """Scan a target directory and return a deterministic AuditReport.

    Raises UnsafeInputError for symlinks, path escapes and size/count limits.
    """
    root = Path(target_dir).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target directory does not exist: {root}")

    sql_files: List[Tuple[str, str]] = []
    app_files: List[Tuple[str, str, str]] = []
    seen_exts: Set[str] = set()
    files_scanned = 0
    loc_scanned = 0

    total_bytes = 0

    for rel, fpath in walk_files(root, limits):
        ext = fpath.suffix.lower()
        if ext not in SUPPORTED_EXTS:
            continue
        content, size = read_text(root, fpath, limits)
        total_bytes += size
        if total_bytes > limits.max_total_bytes:
            raise UnsafeInputError(
                f"Source files exceed {limits.max_total_bytes} bytes in total"
            )
        files_scanned += 1
        loc_scanned += sum(1 for ln in content.splitlines() if ln.strip())
        seen_exts.add(ext)
        if ext == ".sql":
            sql_files.append((rel, content))
        else:
            app_files.append((rel, content, ext))

    findings = []
    findings.extend(scan_sql_files(sql_files))
    for rel, content, ext in app_files:
        findings.extend(scan_app_file(rel, content, ext))

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 99),
            f.category,
            f.file,
            f.line,
            f.rule_id,
        )
    )

    prefix_map = {
        "db_locking": "LOCK",
        "webhook_idempotency": "HOOK",
        "money_rounding": "MONEY",
        "auth_rbac_tenant": "AUTH",
    }
    cat_counters = {cat: 0 for cat in prefix_map}
    for f in findings:
        cat_counters[f.category] = cat_counters.get(f.category, 0) + 1
        f.id = f"AUD-{prefix_map[f.category]}-{cat_counters[f.category]:03d}"

    score, risk_band, category_scores, summary = compute_scores(findings)

    return AuditReport(
        target=str(root),
        files_scanned=files_scanned,
        loc_scanned=loc_scanned,
        languages=_detect_languages(seen_exts),
        readiness_score=score,
        risk_band=risk_band,
        summary=summary,
        category_scores=category_scores,
        findings=findings,
    )
