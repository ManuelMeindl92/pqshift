"""File discovery: fast, predictable, and conservative about what it reads."""

from __future__ import annotations

import fnmatch
import os
import stat
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Sequence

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


def _inside(link: Path, real_root: str) -> bool:
    """Does the link's first hop land inside the tree? Then the walk reaches that file
    (or link) on its own; /etc/ssl/certs links hash names to names that link onward."""
    try:
        hop = os.path.join(os.path.dirname(link), os.readlink(link))
        hop = os.path.join(os.path.realpath(os.path.dirname(hop)), os.path.basename(hop))
        return os.path.commonpath([hop, real_root]) == real_root
    except (OSError, ValueError):  # unreadable link, or different drives on Windows
        return False


def iter_files(roots: Iterable[str], exclude: Sequence[str] = (),
               include_vendored: bool = False, follow_symlinks: bool = False,
               skipped_links: Optional[List[Path]] = None) -> Iterator[Path]:
    skip_dirs = set() if include_vendored else DEFAULT_EXCLUDED_DIRS
    for root in roots:
        p = Path(root)
        if p.is_file():
            yield p
            continue
        real_root = os.path.realpath(p)
        # os.walk does not follow directory symlinks, so link loops cannot recurse.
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
                path = Path(dirpath) / name
                if path.is_symlink():
                    # A link to a file inside the tree is skipped: that file is scanned where
                    # it lives. A link that leaves the tree is only followed on request, so
                    # an untrusted repository (a pull request in CI) cannot make pqshift read
                    # ~/.ssh or other files elsewhere on the machine. ripgrep and Semgrep
                    # behave the same way. _read_regular refuses FIFOs and devices.
                    if not os.path.exists(path) or _inside(path, real_root):
                        continue
                    if not follow_symlinks:
                        if skipped_links is not None:
                            skipped_links.append(path)
                        continue
                yield path


def _read_regular(path: Path) -> bytes:
    """Read at most MAX_FILE_BYTES from a regular file. FIFOs, sockets and devices
    (e.g. a symlink to /dev/zero) would block forever or never end, so they are
    skipped, and the read is bounded even if the file grows while we read it."""
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
            return b""
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return b""
    return b"" if len(data) > MAX_FILE_BYTES else data


def _decode(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # UTF-16 with BOM (Windows editors)
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return ""
    if b"\x00" in raw[:8192]:
        return ""  # binary
    if raw[:3] == b"\xef\xbb\xbf":
        raw = raw[3:]
    return raw.decode("utf-8", "replace")


def read_text(path: Path) -> str:
    """Return file text, or '' for binaries / huge / special / unreadable files."""
    raw = _read_regular(path)
    return _decode(raw) if raw else ""


def read_bytes(path: Path) -> bytes:
    return _read_regular(path)


def display_path(path: Path, roots: List[str]) -> str:
    for root in roots:
        rp = Path(root)
        if rp.is_dir():
            try:
                return path.relative_to(rp).as_posix()
            except ValueError:
                continue
    return path.as_posix()
