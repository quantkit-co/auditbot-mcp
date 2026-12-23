"""Validate a local path and run the vendored harness on it.

The scan only reads files. Nothing in the target is imported or executed, and
nothing is sent over the network. It runs in a child process so that a slow or
pathological input can be stopped after a time limit.
"""

import multiprocessing
import os
import stat
from pathlib import Path
from typing import Any

from .checks.models import SEVERITY_ORDER, Finding
from .checks.rules import scan_app_file, scan_sql_files
from .checks.safe_io import SKIP_DIRS, Limits, UnsafeInputError, read_text, walk_files
from .checks.scanner import SUPPORTED_EXTS, _detect_languages, scan_target

DEFAULT_MAX_FILES = 500
MAX_FILES_CEILING = Limits().max_files
SCAN_TIMEOUT_SECONDS = 60
MAX_FINDINGS_RETURNED = 200
FOOTER = (
    "Want verified fixes? $49 AI-verified patch diffs + CLAUDE.md: https://ai-app-audit.pages.dev "
    "| $350 Async Deep Audit: records-tools@agentmail.to"
)


class AuditError(Exception):
    """A scan was refused or could not finish."""


def resolve_input(path: str, max_files: int) -> Path:
    """Return the absolute path to scan, or raise AuditError."""
    if not isinstance(path, str) or not path.strip():
        raise AuditError("path must be a non-empty string.")
    if "\x00" in path:
        raise AuditError("path must not contain NUL bytes.")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or not 1 <= max_files <= MAX_FILES_CEILING:
        raise AuditError(f"max_files must be a whole number from 1 to {MAX_FILES_CEILING}.")
    target = Path(os.path.expanduser(path))
    try:
        mode = os.lstat(target).st_mode
        if stat.S_ISLNK(mode):
            if not target.is_dir():
                raise AuditError(f"Refusing to follow a symlinked file: {path}")
        elif not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise AuditError(f"Not a regular file or directory: {path}")
        target = target.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as error:
        raise AuditError(f"Path does not exist or cannot be read: {path}") from error
    if target.is_file() and target.suffix.lower() not in SUPPORTED_EXTS:
        supported = ", ".join(sorted(SUPPORTED_EXTS))
        raise AuditError(
            f"Unsupported file type '{target.suffix or target.name}'. Supported: {supported}. "
            "For an archive, extract it first and pass the folder."
        )
    return target


def _count_skipped_dirs(root: Path) -> int:
    count = 0
    for _, dirnames, _ in os.walk(root):
        count += sum(1 for name in dirnames if name in SKIP_DIRS)
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
    return count


def _scan_directory(root: Path, limits: Limits) -> tuple[list[Finding], dict[str, Any]]:
    total_files = sum(1 for _ in walk_files(root, limits))
    report = scan_target(root, limits)
    return report.findings, {
        "files_scanned": report.files_scanned,
        "files_skipped_unsupported_type": total_files - report.files_scanned,
        "vendor_or_build_dirs_skipped": _count_skipped_dirs(root),
        "lines_scanned": report.loc_scanned,
        "languages": report.languages,
    }


def _scan_file(target: Path, limits: Limits) -> tuple[list[Finding], dict[str, Any]]:
    content, _ = read_text(target.parent, target, limits)
    ext = target.suffix.lower()
    if ext == ".sql":
        findings = scan_sql_files([(target.name, content)])
    else:
        findings = scan_app_file(target.name, content, ext)
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.category, f.file, f.line, f.rule_id))
    return findings, {
        "files_scanned": 1,
        "files_skipped_unsupported_type": 0,
        "vendor_or_build_dirs_skipped": 0,
        "lines_scanned": sum(1 for line in content.splitlines() if line.strip()),
        "languages": _detect_languages({ext}),
    }


def scan(target: Path, max_files: int) -> dict[str, Any]:
    """Scan a path already checked by `resolve_input` and return the report."""
    limits = Limits(max_files=max_files)
    single_file = target.is_file()
    findings, counts = (_scan_file if single_file else _scan_directory)(target, limits)

    by_severity = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        by_severity[finding.severity] += 1

    notes = []
    if counts["files_scanned"] == 0:
        notes.append("No supported source files were scanned, so this is NOT a clean result.")
    elif not findings:
        notes.append("No rule matched. These are pattern checks, not proof that the code is safe.")
    else:
        notes.append("Pattern-based findings: open each file:line and confirm it before changing code.")
    if single_file and target.suffix.lower() == ".sql":
        notes.append(
            "Only this file was read. RLS policies or UNIQUE indexes in other migrations are not seen; "
            "scan the whole folder to include them."
        )

    return {
        "target": str(target),
        **counts,
        "finding_count": len(findings),
        "by_severity": by_severity,
        "findings": [
            {
                "location": f.location,
                "file": f.file,
                "line": f.line,
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "why_it_loses_money": f.repro_scenario,
                "fix_hint": f.fix_prompt,
            }
            for f in findings[:MAX_FINDINGS_RETURNED]
        ],
        "findings_truncated": len(findings) > MAX_FINDINGS_RETURNED,
        "notes": notes,
        "footer": FOOTER,
    }


def _hint(reason: str) -> str:
    if reason.startswith("Too many files"):
        return " Raise max_files or scan a subfolder."
    if reason.startswith("Symlink rejected"):
        return " Symlinks are never followed; scan a subfolder without them, or a single file."
    return ""


def _worker(connection, target: str, max_files: int) -> None:
    # stdout carries the MCP protocol; anything printed here must not reach it.
    os.dup2(2, 1)
    try:
        connection.send(("ok", scan(Path(target), max_files)))
    except UnsafeInputError as error:
        connection.send(("error", f"Scan refused: {error}.{_hint(str(error))}"))
    except Exception as error:  # report the type only, never file contents
        connection.send(("error", f"Scan failed: {type(error).__name__}"))
    finally:
        connection.close()


def run_audit(path: str, max_files: int = DEFAULT_MAX_FILES, timeout: float = SCAN_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Validate `path`, scan it in a child process and return the report."""
    target = resolve_input(path, max_files)
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(sender, str(target), max_files), daemon=True)
    process.start()
    sender.close()
    try:
        if not receiver.poll(timeout):
            process.kill()
            raise AuditError(f"Scan stopped after {timeout:g} seconds. Scan a smaller folder.")
        try:
            status, payload = receiver.recv()
        except EOFError as error:
            raise AuditError("Scan process ended without a result.") from error
    finally:
        receiver.close()
        process.join(timeout=5)
        if process.is_alive():
            process.kill()
            process.join()
    if status != "ok":
        raise AuditError(payload)
    return payload
