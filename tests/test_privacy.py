"""No personal data or secrets may ship in this package.

Names to forbid are never written into the repository. Pass them at run time:
    AUDITBOT_BANNED_WORDS="word1,word2" pytest
"""

import os
import re

from conftest import REPO

BRAND_EMAIL = "records-tools@agentmail.to"
IGNORED = {".git", "__pycache__", ".pytest_cache", ".venv", "dist", "build"}
PATTERNS = {
    "home directory path": re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+"),
    "Windows user path": re.compile(r"[A-Za-z]:\\Users\\"),
    "private key": re.compile("-----BEGIN [A-Z ]*PRIVATE " + "KEY-----"),
    "API key or token": re.compile(
        r"\b(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}"
        r"|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9_-]{24,}|whsec_[A-Za-z0-9]{24,}"
        r"|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|pypi-[A-Za-z0-9_-]{30,})\b"
    ),
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def shipped_files():
    for path in REPO.rglob("*"):
        if path.is_file() and not IGNORED & set(path.relative_to(REPO).parts):
            yield path


def test_no_personal_data_or_secrets():
    banned = [w.strip().lower() for w in os.environ.get("AUDITBOT_BANNED_WORDS", "").split(",") if w.strip()]
    problems = []
    files = list(shipped_files())
    assert len(files) > 10
    for path in files:
        rel = path.relative_to(REPO).as_posix()
        text = path.read_text(encoding="utf-8")
        problems += [f"{rel}: {label}" for label, pattern in PATTERNS.items() if pattern.search(text)]
        problems += [f"{rel}: unexpected email" for email in EMAIL.findall(text) if email != BRAND_EMAIL]
        problems += [f"{rel}: banned word #{i}" for i, word in enumerate(banned) if word in (rel + "\n" + text).lower()]
    assert not problems, problems
