"""Core data model shared by scanners and reporters."""

from __future__ import annotations

import hashlib
import math
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from .textutil import clean


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.lower())
        except ValueError as exc:
            choices = ", ".join(s.value for s in cls)
            raise ValueError(f"unknown severity {value!r} (choose from {choices})") from exc


_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Threat(str, Enum):
    """Why an algorithm is a problem."""

    SHOR = "shor"  # broken by a cryptographically relevant quantum computer
    GROVER = "grover"  # security margin halved; usually fixed by larger keys
    CLASSICAL = "classical"  # already broken today, quantum or not
    NONE = "none"  # quantum-safe / informational


class Primitive(str, Enum):
    """Mirrors CycloneDX 1.6 cryptoProperties.algorithmProperties.primitive."""

    PKE = "pke"
    SIGNATURE = "signature"
    KEY_AGREE = "key-agree"
    KEM = "kem"
    HASH = "hash"
    BLOCK_CIPHER = "block-cipher"
    STREAM_CIPHER = "stream-cipher"
    MAC = "mac"
    PROTOCOL = "protocol"
    CERTIFICATE = "certificate"
    KEY = "key"
    LIBRARY = "library"
    OTHER = "other"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    threat: Threat
    primitive: Primitive
    algorithm: str
    file: str
    line: int = 0
    column: int = 0
    snippet: str = ""
    message: str = ""
    remediation: str = ""
    replacement: str = ""
    references: List[str] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)
    confidence: str = "high"

    def __post_init__(self) -> None:
        # Everything below can come from the scanned files (code lines, file names,
        # certificate subjects): strip terminal escapes before any reporter sees it.
        self.file = clean(self.file)
        self.snippet = clean(self.snippet)
        self.message = clean(self.message)
        self.algorithm = clean(self.algorithm)
        for k, v in self.details.items():
            if isinstance(v, str):
                self.details[k] = clean(v)

    @property
    def fingerprint(self) -> str:
        """Stable id for baselines and SARIF: rule + file + normalised line, no line number."""
        norm = " ".join(self.snippet.split())
        return hashlib.sha256(f"{self.rule_id}|{self.file}|{norm}".encode()).hexdigest()[:32]

    @property
    def quantum_safe(self) -> bool:
        return self.threat == Threat.NONE

    @property
    def priority(self) -> int:
        """Migration priority: 1 (do first) .. 4 (backlog).

        Key exchange / encryption is first because of harvest-now-decrypt-later:
        traffic recorded today can be decrypted once a quantum computer exists.
        """
        if self.threat == Threat.NONE:
            return 4
        if self.primitive == Primitive.LIBRARY and self.severity == Severity.INFO:
            return 4
        if self.threat == Threat.CLASSICAL or self.severity == Severity.CRITICAL:
            return 1
        if self.threat == Threat.SHOR:
            return 2
        return 3

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["threat"] = self.threat.value
        data["primitive"] = self.primitive.value
        data["priority"] = self.priority
        return data


@dataclass
class ScanResult:
    targets: List[str]
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: List[str] = field(default_factory=list)
    duration_ms: int = 0
    tool_version: str = ""
    profile: str = "default"  # recommendation profile, see profiles.py
    hosts: List[dict] = field(default_factory=list)  # pqshift tls: one summary per endpoint

    @property
    def unit(self) -> str:
        """What files_scanned counts: files for scan, endpoints for tls."""
        return "host" if self.hosts else "file"
    baselined: int = 0  # findings hidden because they are in the baseline
    symlinks_skipped: int = 0  # links leaving the scanned tree (see --follow-symlinks)

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, f.priority, f.file, f.line, f.rule_id),
        )

    def counts(self) -> Dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def readiness_score(self) -> int:
        """0..100, higher is better.

        Each distinct rule costs its severity weight, scaled logarithmically by
        how many files it appears in: breadth matters, but a large codebase that
        uses RSA in 200 files should not look 200x worse than one using it once.
        """
        weights = {
            Severity.CRITICAL: 15,
            Severity.HIGH: 7,
            Severity.MEDIUM: 3,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }
        files: Dict[str, set] = {}
        worst: Dict[str, int] = {}
        for f in self.findings:
            files.setdefault(f.rule_id, set()).add(f.file)
            worst[f.rule_id] = max(worst.get(f.rule_id, 0), weights[f.severity])
        penalty = sum(worst[r] * (1 + math.log10(len(files[r]))) for r in worst)
        return max(0, round(100 - penalty))

    def max_severity(self) -> Optional[Severity]:
        relevant = [f.severity for f in self.findings if f.severity != Severity.INFO]
        return max(relevant, key=lambda s: s.rank) if relevant else None
