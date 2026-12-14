"""Baseline files: accept today's findings, report only new ones.

A baseline stores one fingerprint per finding: rule id, file and the
normalised source line. Line numbers are left out on purpose, so findings
survive code moving up or down. The same fingerprint can occur several times
in one file; the baseline keeps a count, and only that many are suppressed.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

from . import __version__
from .models import ScanResult

FORMAT = "pqshift-baseline/v1"


def write(result: ScanResult, path: str) -> int:
    entries = [
        {"fingerprint": f.fingerprint, "rule": f.rule_id, "file": f.file, "line": f.line,
         "snippet": f.snippet}
        for f in result.sorted_findings()
    ]
    doc = {
        "format": FORMAT,
        "tool_version": __version__,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "targets": result.targets,
        "findings": entries,
    }
    Path(path).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def load(path: str) -> Dict[str, int]:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != FORMAT:
        raise ValueError(f"{path} is not a pqshift baseline (expected format {FORMAT})")
    return dict(Counter(e["fingerprint"] for e in doc.get("findings", []) if "fingerprint" in e))


def apply(result: ScanResult, known: Dict[str, int]) -> None:
    """Drop findings already in the baseline; count them in result.baselined."""
    left = Counter(known)
    kept = []
    for f in result.sorted_findings():
        if left[f.fingerprint] > 0:
            left[f.fingerprint] -= 1
            result.baselined += 1
        else:
            kept.append(f)
    result.findings = kept
