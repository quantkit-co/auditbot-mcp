"""The only module in `checks/` allowed to read or extract untrusted files.

Every limit fails closed: a repository or archive that breaks one is rejected
with `UnsafeInputError`; nothing is silently skipped or truncated.
`tests/test_safe_io.py` enforces that no other module here opens files.
"""

import os
import re
import shutil
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Set, Tuple

SKIP_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
}

MiB = 1024 * 1024
_CHUNK = 64 * 1024


class UnsafeInputError(Exception):
    """The input is rejected as unsafe to scan."""


@dataclass(frozen=True)
class Limits:
    # Directory scan
    max_files: int = 5000
    max_file_bytes: int = 2 * MiB
    max_total_bytes: int = 20 * MiB
    # Zip extraction
    max_archive_bytes: int = 50 * MiB
    max_entries: int = 10_000
    max_entry_bytes: int = 10 * MiB
    max_uncompressed_bytes: int = 100 * MiB


DEFAULT_LIMITS = Limits()


def _raise_walk_error(error: OSError) -> None:
    raise UnsafeInputError(f"Cannot list directory: {error.filename}")


def walk_files(root: Path, limits: Limits = DEFAULT_LIMITS) -> Iterator[Tuple[str, Path]]:
    """Yield (relative posix path, path) for every file under `root`, sorted.

    Rejects symlinks and special files anywhere outside SKIP_DIRS, and more than
    `limits.max_files` files. `root` must already be resolved.
    """
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in dirnames + sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            mode = os.lstat(path).st_mode
            if stat.S_ISLNK(mode):
                raise UnsafeInputError(f"Symlink rejected: {rel}")
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise UnsafeInputError(f"Special file rejected: {rel}")
            count += 1
            if count > limits.max_files:
                raise UnsafeInputError(f"Too many files (limit {limits.max_files})")
            yield rel, path


def read_text(root: Path, path: Path, limits: Limits = DEFAULT_LIMITS) -> Tuple[str, int]:
    """Read one regular file inside `root`; return (text, size in bytes)."""
    if not Path(os.path.realpath(path)).is_relative_to(root):
        raise UnsafeInputError(f"Path escapes the target directory: {path.name}")
    # O_NOFOLLOW: a symlink swapped in after the walk is refused.
    # O_NONBLOCK: a FIFO swapped in cannot hang the scan.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise UnsafeInputError(f"Cannot open file safely: {path.name}") from error
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise UnsafeInputError(f"Special file rejected: {path.name}")
        data = handle.read(limits.max_file_bytes + 1)
    if len(data) > limits.max_file_bytes:
        raise UnsafeInputError(f"File too large (limit {limits.max_file_bytes} bytes): {path.name}")
    # Same newline handling as Path.read_text, so line numbers do not change.
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return text, len(data)


def _entry_parts(info: zipfile.ZipInfo) -> List[str]:
    """Validate one zip entry and return its path components."""
    name = info.orig_filename  # `filename` is already cut at the first NUL
    if "\x00" in name or "\\" in name or name.startswith("/") or re.match(r"[A-Za-z]:", name):
        raise UnsafeInputError(f"Unsafe path in archive: {name!r}")
    parts = name[:-1].split("/") if name.endswith("/") else name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise UnsafeInputError(f"Unsafe path in archive: {name!r}")
    kind = stat.S_IFMT(info.external_attr >> 16)
    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise UnsafeInputError(f"Symlink or special entry in archive: {name!r}")
    if info.flag_bits & 0x1:
        raise UnsafeInputError(f"Encrypted entry in archive: {name!r}")
    return parts


def extract_zip(archive: str | Path, dest: str | Path, limits: Limits = DEFAULT_LIMITS) -> Path:
    """Extract an untrusted zip into `dest`, which must not exist yet.

    Entries under SKIP_DIRS are validated but never decompressed. On any error
    `dest` is removed again.
    """
    archive = Path(archive)
    dest = Path(dest)
    if archive.stat().st_size > limits.max_archive_bytes:
        raise UnsafeInputError(f"Archive too large (limit {limits.max_archive_bytes} bytes)")
    dest.mkdir()  # FileExistsError if not fresh; nothing is removed in that case
    try:
        _extract_into(archive, dest, limits)
    except UnsafeInputError:
        shutil.rmtree(dest)
        raise
    except Exception as error:  # corrupt data, bad CRC, file/dir name clash, ...
        shutil.rmtree(dest)
        raise UnsafeInputError(f"Invalid archive: {type(error).__name__}") from error
    return dest


def _extract_into(archive: Path, dest: Path, limits: Limits) -> None:
    with zipfile.ZipFile(archive) as bundle:
        infos = bundle.infolist()
        if len(infos) > limits.max_entries:
            raise UnsafeInputError(f"Too many archive entries (limit {limits.max_entries})")

        wanted: List[Tuple[zipfile.ZipInfo, List[str]]] = []
        seen: Set[str] = set()
        for info in infos:  # validate everything before writing anything
            parts = _entry_parts(info)
            key = "/".join(parts)
            if key in seen:
                raise UnsafeInputError(f"Duplicate archive entry: {key!r}")
            seen.add(key)
            if SKIP_DIRS.intersection(parts if info.is_dir() else parts[:-1]):
                continue
            wanted.append((info, parts))

        files = [info for info, _ in wanted if not info.is_dir()]
        if len(files) > limits.max_files:
            raise UnsafeInputError(f"Too many files (limit {limits.max_files})")
        if any(info.file_size > limits.max_entry_bytes for info in files):
            raise UnsafeInputError(f"Archive entry too large (limit {limits.max_entry_bytes} bytes)")
        if sum(info.file_size for info in files) > limits.max_uncompressed_bytes:
            raise UnsafeInputError(
                f"Archive expands beyond {limits.max_uncompressed_bytes} bytes (zip bomb?)"
            )

        total = 0
        for info, parts in wanted:
            target = dest.joinpath(*parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            size = 0
            with bundle.open(info) as source, open(target, "xb") as sink:
                while chunk := source.read(_CHUNK):
                    size += len(chunk)
                    total += len(chunk)
                    # Headers can lie, so the limits also apply to real bytes.
                    if size > limits.max_entry_bytes or total > limits.max_uncompressed_bytes:
                        raise UnsafeInputError("Archive expands beyond the size limit (zip bomb?)")
                    sink.write(chunk)
