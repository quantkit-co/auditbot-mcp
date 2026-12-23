"""Input validation, limits and result shape."""

import os

import pytest

from auditbot_mcp.audit import AuditError, resolve_input, run_audit
from auditbot_mcp.checks.safe_io import Limits

from conftest import write

FLOAT_MONEY = "CREATE TABLE orders (\n  id uuid primary key,\n  total_price float\n);\n"


@pytest.mark.parametrize("bad", ["", "   ", "a\x00b", None, 7])
def test_invalid_path_values(bad):
    with pytest.raises(AuditError):
        resolve_input(bad, 500)


def test_missing_path(tmp_path):
    with pytest.raises(AuditError, match="does not exist"):
        run_audit(str(tmp_path / "missing"))


@pytest.mark.parametrize("bad", [0, -1, Limits().max_files + 1, True, 1.5])
def test_invalid_max_files(tmp_path, bad):
    with pytest.raises(AuditError, match="max_files"):
        resolve_input(str(tmp_path), bad)


def test_file_count_cap(tmp_path):
    for index in range(3):
        write(tmp_path, f"f{index}.ts", "export const x = 1;\n")
    with pytest.raises(AuditError, match="Too many files.*Raise max_files"):
        run_audit(str(tmp_path), max_files=2)
    assert run_audit(str(tmp_path), max_files=3)["files_scanned"] == 3


def test_file_size_cap(tmp_path):
    big = write(tmp_path, "big.ts", "x" * (Limits().max_file_bytes + 1))
    for target in (tmp_path, big):
        with pytest.raises(AuditError, match="File too large"):
            run_audit(str(target))


def test_total_size_cap(tmp_path):
    chunk = "x" * (Limits().max_file_bytes - 1)
    for index in range(Limits().max_total_bytes // len(chunk) + 1):
        write(tmp_path, f"f{index}.ts", chunk)
    with pytest.raises(AuditError, match="Scan refused"):
        run_audit(str(tmp_path))


def test_time_limit(tmp_path):
    write(tmp_path, "a.sql", FLOAT_MONEY)
    with pytest.raises(AuditError, match="Scan stopped after"):
        run_audit(str(tmp_path), timeout=0)


def test_unsupported_single_file(tmp_path):
    archive = write(tmp_path, "repo.zip", "PK")
    with pytest.raises(AuditError, match="extract it first"):
        run_audit(str(archive))


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_symlinks_are_not_followed(tmp_path):
    outside = write(tmp_path, "outside/secret.sql", FLOAT_MONEY)
    repo = tmp_path / "repo"
    write(repo, "ok.ts", "export const x = 1;\n")
    (repo / "link.sql").symlink_to(outside)
    with pytest.raises(AuditError, match="Symlink rejected"):
        run_audit(str(repo))
    with pytest.raises(AuditError, match="symlinked file"):
        run_audit(str(repo / "link.sql"))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_special_file_is_refused(tmp_path):
    os.mkfifo(tmp_path / "pipe.sql")
    with pytest.raises(AuditError, match="Not a regular file"):
        run_audit(str(tmp_path / "pipe.sql"))


def test_single_file(tmp_path):
    report = run_audit(str(write(tmp_path, "001.sql", FLOAT_MONEY)))
    assert report["files_scanned"] == 1
    assert report["languages"] == ["SQL/Postgres"]
    assert "001.sql:3" in {f["location"] for f in report["findings"]}
    assert "MONEY-SQL-001" in {f["rule_id"] for f in report["findings"]}
    assert any("Only this file" in note for note in report["notes"])


def test_nothing_scanned_is_not_reported_as_clean(tmp_path):
    write(tmp_path, "main.go", "package main\n")
    report = run_audit(str(tmp_path))
    assert report["files_scanned"] == 0
    assert report["files_skipped_unsupported_type"] == 1
    assert any("NOT a clean result" in note for note in report["notes"])


def test_skipped_counts_and_vendor_dirs(tmp_path):
    write(tmp_path, "db/001.sql", FLOAT_MONEY)
    write(tmp_path, "README.md", "hi\n")
    write(tmp_path, "node_modules/dep/bad.sql", FLOAT_MONEY)
    report = run_audit(str(tmp_path))
    assert report["files_scanned"] == 1
    assert report["files_skipped_unsupported_type"] == 1
    assert report["vendor_or_build_dirs_skipped"] == 1
    assert all(f["file"] == "db/001.sql" for f in report["findings"])


def test_target_code_is_never_executed(tmp_path):
    marker = tmp_path / "ran"
    write(tmp_path, "repo/app.py", f"open({str(marker)!r}, 'w').write('x')\n")
    write(tmp_path, "repo/conftest.py", f"open({str(marker)!r}, 'w').write('x')\n")
    run_audit(str(tmp_path / "repo"))
    assert not marker.exists()


def test_scan_writes_nothing(tmp_path):
    write(tmp_path, "a.sql", FLOAT_MONEY)
    before = sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in tmp_path.rglob("*"))
    run_audit(str(tmp_path))
    assert sorted((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in tmp_path.rglob("*")) == before
