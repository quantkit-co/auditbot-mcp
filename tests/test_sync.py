"""The vendored rules and guardrails must match their source exactly."""

import re
import subprocess
import sys

import pytest

from auditbot_mcp.checks.models import CATEGORIES
from auditbot_mcp.rules_catalog import rules

from conftest import HARNESS_SOURCE, REPO

PACKAGE = REPO / "src" / "auditbot_mcp"
needs_source = pytest.mark.skipif(not HARNESS_SOURCE.is_dir(), reason="ai-app-audit source not available")


@needs_source
def test_no_drift_from_harness_and_guardrails():
    checks = HARNESS_SOURCE / "harness" / "checks"
    names = sorted(f.name for f in checks.glob("*.py"))
    assert names == sorted(f.name for f in (PACKAGE / "checks").glob("*.py"))
    for name in names:
        assert (PACKAGE / "checks" / name).read_bytes() == (checks / name).read_bytes(), name
    assert (PACKAGE / "data" / "CLAUDE.md").read_bytes() == (
        HARNESS_SOURCE / "github-checklist" / "CLAUDE.md"
    ).read_bytes()


@needs_source
def test_sync_script_check_mode():
    result = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts" / "sync_harness.py"), "--check", "--source", str(HARNESS_SOURCE)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no drift" in result.stdout


def test_catalog_matches_rules():
    source = (PACKAGE / "checks" / "rules.py").read_text(encoding="utf-8")
    emitted = set(
        re.findall(r'"((?:LOCK|HOOK|MONEY|AUTH)-(?:SQL|APP)-\d{3})",\s*"(\w+)",\s*"(CRITICAL|HIGH|MEDIUM)"', source)
    )
    catalog = {(r["rule_id"], r["category"], r["severity"]) for r in rules(CATEGORIES)}
    assert len(catalog) == 12
    assert emitted == catalog
    assert set(re.findall(r"\b(?:LOCK|HOOK|MONEY|AUTH)-(?:SQL|APP)-\d{3}\b", source)) == {c[0] for c in catalog}


def test_guardrails_name_every_rule():
    text = (PACKAGE / "data" / "CLAUDE.md").read_text(encoding="utf-8")
    for rule in rules(CATEGORIES):
        assert rule["rule_id"] in text
