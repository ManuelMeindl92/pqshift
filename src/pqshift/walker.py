"""File discovery: fast, predictable, and conservative about what it reads."""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path
from typing import Iterable, Iterator, List, Sequence

DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", ".venv", "venv",
    "env", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".nox", "dist",
    "build", "target", ".gradle", ".idea", ".vscode", "bower_components", ".next",
    ".terraform", "site-packages", "dist-packages",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


def _excluded(rel: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(os.path.basename(rel), p)
               for p in patterns)


def iter_files(roots: Iterable[str], exclude: Sequence[str] = (),
               include_vendored: bool = False) -> Iterator[Path]:
    skip_dirs = set() if include_vendored else DEFAULT_EXCLUDED_DIRS
    for root in roots:
        p = Path(root)
        if p.is_file():
            yield p
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            rel_dir = os.path.relpath(dirpath, p)
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in skip_dirs and not _excluded(os.path.join(rel_dir, d), exclude)
            )
            for name in sorted(filenames):
                rel = os.path.normpath(os.path.join(rel_dir, name))
                if exclude and _excluded(rel, exclude):
                    continue
                yield Path(dirpath) / name


def read_text(path: Path) -> str:
    """Return file text, or '' for binaries / huge files / unreadable files."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    if b"\x00" in raw[:8192]:
        return ""
    return raw.decode("utf-8", "replace")


def read_bytes(path: Path) -> bytes:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return b""
        return path.read_bytes()
    except OSError:
        return b""


def display_path(path: Path, roots: List[str]) -> str:
    for root in roots:
        rp = Path(root)
        if rp.is_dir():
            try:
                return path.relative_to(rp).as_posix()
            except ValueError:
                continue
    return path.as_posix()
