"""Orchestrates the scanners over a set of paths."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Sequence

from . import __version__, profiles
from .models import Finding, ScanResult, Severity, Threat
from .rules import CODE, CONFIG
from .rust_tests import in_ranges, rust_test_ranges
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
_TEST_DIR = (
    r"tests?|testdata|testing|test-?fixtures?|fixtures?|__tests__|__mocks__|spec|specs|"
    r"selftest|e2e|examples?|samples?|demos?|benches|benchmarks?|fuzz|fuzzing|fuzzers?|"
    # test helpers and data: testutil, test_utils, test-data, testvectors, ...
    r"tests?[-_]?(?:utils?|helpers?|support|data|resources|vectors|certs|keys|files)|"
    # folders ending in "test(s)": caddytest, integration_tests, go-tests. The
    # lookbehinds skip ordinary words: latest, contest, attest, protest, greatest.
    r"[a-z0-9_-]*(?<!la)(?<!con)(?<!at)(?<!pro)(?<!de)(?<!grea)(?<!fas)(?<!shor)(?<!smar)"
    r"(?<!lar)(?<!wes)(?<!ear)tests?"
)
_TEST_FILE = (
    r"tests?\.rs|test_[^/]+\.py|[^/]+_test\.(?:go|py)|[^/]+Tests?\.(?:java|kt|cs)|"
    r"[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|conftest\.py|[^/]+\.t|"
    # documentation: keys and snippets there are examples
    r"[^/]+\.(?:md|rst|adoc|pod)|"
    # benchmark scripts
    r"[^/]*(?:speedtest|benchmark)[^/]*"
)
TEST_PATH_RE = re.compile(
    rf"(?:^|/)(?:{_TEST_DIR})(?:/|$)|(?:^|/)(?:{_TEST_FILE})$", re.IGNORECASE
)


def is_test_path(display: str) -> bool:
    return bool(TEST_PATH_RE.search(display))


def _mark_test(f: Finding) -> Finding:
    f.details["context"] = "test"
    if f.severity.rank > Severity.LOW.rank:
        f.details["original_severity"] = f.severity.value
        f.severity = Severity.LOW
    if f.rule_id == "PQS611":
        f.message = ("Private key in test fixtures or documentation. Fine as an example, "
                     "but never reuse it.")
    return f


# Files dedicated to a post-quantum or hybrid scheme, e.g. x/crypto's ssh/mldsa.go,
# paramiko's kex_mlkem.py or PyCryptodome's Hybrid.py. Checking the file name is
# deliberately narrow: files that merely list many algorithms are not matched.
HYBRID_FILE_RE = re.compile(
    r"(?:^|/)[^/]*(?:hybrid|composite|ml-?kem|ml-?dsa|slh-?dsa|kyber|dilithium|sphincs)[^/]*$",
    re.IGNORECASE,
)


def _mark_hybrid(findings: List[Finding], display: str) -> None:
    """Classical algorithms inside a hybrid implementation (X25519 + ML-KEM,
    Ed25519 + ML-DSA) are the recommended migration path, not a gap. Keep them
    visible, but cap them at MEDIUM and say why."""
    if not HYBRID_FILE_RE.search(display) or not any(f.rule_id == "PQS901" for f in findings):
        return
    for f in findings:
        if f.threat == Threat.SHOR and f.severity.rank > Severity.MEDIUM.rank:
            f.details["context"] = "hybrid"
            f.details["original_severity"] = f.severity.value
            f.severity = Severity.MEDIUM
            f.message += (" This file implements a post-quantum hybrid, so this is probably its "
                          "classical half. Check that it is never used alone.")


@dataclass
class ScanOptions:
    exclude: Sequence[str] = ()
    include_vendored: bool = False
    follow_symlinks: bool = False
    include_tests: bool = True
    min_severity: Severity = Severity.INFO
    disabled_rules: Sequence[str] = field(default_factory=list)
    profile: str = "default"  # "bsi": BSI TR-02102 recommendations (profiles.py)


def _looks_like_config(path: Path) -> bool:
    name = path.name.lower()
    return (path.suffix.lower() in CODE | CONFIG
            or any(k in name for k in CONFIG_NAMES)
            or path.suffix.lower() in (".cnf", ".conf", ".cfg", ""))


# pqshift's own reports and baselines quote the flagged code lines. Scanning them
# again (e.g. a committed baseline, or the GitHub Action's report files) would
# report every finding a second time.
OWN_OUTPUT_RE = re.compile(
    r'"format":\s*"pqshift-baseline/|"(?:tool|driver)":\s*\{\s*"name":\s*"pqshift"'
    r'|"tools":\s*\{\s*"components":\s*\[\s*\{[^{}]*"name":\s*"pqshift"'
)


def is_own_output(path: Path, text: str) -> bool:
    return path.suffix.lower() in (".json", ".sarif") and bool(OWN_OUTPUT_RE.search(text[:4096]))


def scan_file(path: Path, display: str) -> List[Finding]:
    text = read_text(path)
    findings: List[Finding] = []
    if text and is_own_output(path, text):
        return findings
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
    _mark_hybrid(findings, display)
    if findings and path.suffix.lower() == ".rs":
        ranges = rust_test_ranges(text)
        for f in findings:
            if in_ranges(f.line, ranges):
                f.details["context"] = "test"
    return findings


def scan(paths: Sequence[str], options: ScanOptions = ScanOptions()) -> ScanResult:
    if options.profile not in profiles.PROFILES:
        raise ValueError(f"unknown profile {options.profile!r}")
    start = time.monotonic()
    roots = list(paths) or ["."]
    result = ScanResult(targets=roots, tool_version=__version__)
    seen = set()
    skipped_links: list = []
    for path in iter_files(roots, options.exclude, options.include_vendored,
                           options.follow_symlinks, skipped_links):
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
            if in_tests or f.details.get("context") == "test":
                if not options.include_tests:
                    continue
                _mark_test(f)
            key = (f.rule_id, f.file, f.line, f.algorithm)
            if key in seen or f.rule_id in options.disabled_rules:
                continue
            if f.severity.rank < options.min_severity.rank:
                continue
            seen.add(key)
            result.findings.append(f)
    result.symlinks_skipped = len(skipped_links)
    profiles.apply(result, options.profile)
    result.duration_ms = int((time.monotonic() - start) * 1000)
    return result
