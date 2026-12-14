"""Orchestrates the scanners over a set of paths."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Sequence

from . import __version__
from .models import Finding, ScanResult, Severity
from .rules import CODE, CONFIG
from .scanners.config import scan_config
from .scanners.deps import is_manifest, scan_deps
from .scanners.keys import is_key_candidate, scan_keys
from .scanners.source import scan_source
from .walker import display_path, iter_files, read_bytes, read_text

CONFIG_NAMES = ("nginx", "apache", "httpd", "haproxy", "openssl", "ssh_config", "sshd_config",
                "ssl", "tls")


# Test code and fixtures legitimately contain throwaway keys and every algorithm
# under the sun. Real-world scans showed ~60% of findings there, drowning the
# production findings, so they are tagged and capped at LOW severity.
TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|testdata|testing|test-?fixtures?|fixtures?|__tests__|__mocks__|spec|specs|"
    r"selftest|e2e|examples?|samples?)(/|$)"
    r"|(^|/)(tests?\.rs|test_[^/]+\.py|[^/]+_test\.(go|py)|[^/]+Tests?\.(java|kt|cs)|[^/]+\.(test|spec)\."
    r"[cm]?[jt]sx?|conftest\.py)$",
    re.IGNORECASE,
)


def is_test_path(display: str) -> bool:
    return bool(TEST_PATH_RE.search(display))


def _mark_test(f: Finding) -> Finding:
    f.details["context"] = "test"
    if f.severity.rank > Severity.LOW.rank:
        f.details["original_severity"] = f.severity.value
        f.severity = Severity.LOW
    if f.rule_id == "PQS611":
        f.message = "Private key in test fixtures. Fine for tests, but never reuse it."
    return f


@dataclass
class ScanOptions:
    exclude: Sequence[str] = ()
    include_vendored: bool = False
    include_tests: bool = True
    min_severity: Severity = Severity.INFO
    disabled_rules: Sequence[str] = field(default_factory=list)


def _looks_like_config(path: Path) -> bool:
    name = path.name.lower()
    return (path.suffix.lower() in CODE | CONFIG
            or any(k in name for k in CONFIG_NAMES)
            or path.suffix.lower() in (".cnf", ".conf", ".cfg", ""))


def scan_file(path: Path, display: str) -> List[Finding]:
    text = read_text(path)
    findings: List[Finding] = []
    if is_key_candidate(path) or (text and ("-----BEGIN " in text or "ssh-" in text)):
        raw = b"" if text else read_bytes(path)
        findings += scan_keys(path, display, text, raw)
    if not text:
        return findings
    findings += scan_source(path, display, text)
    if _looks_like_config(path):
        findings += scan_config(path, display, text)
    if is_manifest(path):
        findings += scan_deps(path, display, text)
    return findings


def scan(paths: Sequence[str], options: ScanOptions = ScanOptions()) -> ScanResult:
    start = time.monotonic()
    roots = list(paths) or ["."]
    result = ScanResult(targets=roots, tool_version=__version__)
    seen = set()
    for path in iter_files(roots, options.exclude, options.include_vendored):
        result.files_scanned += 1
        display = display_path(path, roots)
        in_tests = is_test_path(display)
        if in_tests and not options.include_tests:
            continue
        try:
            found = scan_file(path, display)
        except Exception as exc:  # never let one odd file kill a CI run
            result.errors.append(f"{display}: {exc.__class__.__name__}: {exc}")
            continue
        for f in found:
            if in_tests:
                _mark_test(f)
            key = (f.rule_id, f.file, f.line, f.algorithm)
            if key in seen or f.rule_id in options.disabled_rules:
                continue
            if f.severity.rank < options.min_severity.rank:
                continue
            seen.add(key)
            result.findings.append(f)
    result.duration_ms = int((time.monotonic() - start) * 1000)
    return result
