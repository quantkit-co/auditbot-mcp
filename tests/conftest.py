import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from auditbot_mcp.checks.safe_io import extract_zip  # noqa: E402

PROJECTS = REPO.parents[1]
HARNESS_SOURCE = Path(os.environ.get("AUDITBOT_SOURCE", PROJECTS / "ai-app-audit"))
QA_ZIPS = Path(os.environ.get("AUDITBOT_QA_ZIPS", REPO.parent / "auditbot-web" / "data" / "qa-files"))


@pytest.fixture
def qa_repo(tmp_path):
    """Extract a QA zip with the harness's own safe extractor into a fresh folder."""

    def extract(name: str) -> Path:
        archive = QA_ZIPS / name
        if not archive.is_file():
            pytest.skip(f"QA zip not available: {name}")
        return extract_zip(archive, tmp_path / archive.stem)

    return extract


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path
