#!/usr/bin/env python3
"""Vendor the 12-rule harness and CLAUDE.md guardrails into the package.

Usage:
    python scripts/sync_harness.py            # copy from the sibling ai-app-audit folder
    python scripts/sync_harness.py --check    # report drift, exit 1 if any
    python scripts/sync_harness.py --source /path/to/ai-app-audit

Only `harness/checks/` is vendored: it holds the rules, the scanner and the
safe input reader. `harness/audit.py` is the harness's own command line and is
not needed by the MCP server.
"""

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = REPO.parents[1] / "ai-app-audit"
PACKAGE = REPO / "src" / "auditbot_mcp"


def vendored_pairs(source: Path) -> list[tuple[Path, Path]]:
    """Return (source file, vendored file) pairs."""
    checks = source / "harness" / "checks"
    guardrails = source / "github-checklist" / "CLAUDE.md"
    if not checks.is_dir() or not guardrails.is_file():
        raise FileNotFoundError(f"ai-app-audit sources not found under {source}")
    pairs = [(f, PACKAGE / "checks" / f.name) for f in sorted(checks.glob("*.py"))]
    pairs.append((guardrails, PACKAGE / "data" / "CLAUDE.md"))
    return pairs


def drift(source: Path) -> list[str]:
    """Return the names of vendored files that differ from, or no longer match, the source."""
    pairs = vendored_pairs(source)
    changed = [dst.name for src, dst in pairs if not dst.is_file() or dst.read_bytes() != src.read_bytes()]
    expected = {dst.name for _, dst in pairs}
    changed += [f.name for f in (PACKAGE / "checks").glob("*.py") if f.name not in expected]
    return sorted(changed)


def sync(source: Path) -> list[str]:
    changed = drift(source)
    pairs = vendored_pairs(source)
    for src, dst in pairs:
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(src.read_bytes())
    expected = {dst.name for _, dst in pairs}
    for stale in (PACKAGE / "checks").glob("*.py"):
        if stale.name not in expected:
            stale.unlink()
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="path to the ai-app-audit folder")
    parser.add_argument("--check", action="store_true", help="only report drift")
    args = parser.parse_args()
    if args.check:
        changed = drift(args.source.resolve())
        print("drift: " + ", ".join(changed) if changed else "no drift")
        return 1 if changed else 0
    changed = sync(args.source.resolve())
    print("updated: " + ", ".join(changed) if changed else "already in sync")
    return 0


if __name__ == "__main__":
    sys.exit(main())
