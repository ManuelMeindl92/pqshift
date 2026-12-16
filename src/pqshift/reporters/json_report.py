from __future__ import annotations

import json

from ..models import ScanResult
from . import verdict


def render(result: ScanResult) -> str:
    doc = {
        "tool": {"name": "pqshift", "version": result.tool_version,
                 "profile": result.profile},
        "targets": result.targets,
        "files_scanned": result.files_scanned,
        "duration_ms": result.duration_ms,
        "summary": {
            "counts": result.counts(),
            "readiness_score": result.readiness_score(),
            "verdict": verdict(result),
            "baselined": result.baselined,
        },
        **({"hosts": result.hosts} if result.hosts else {}),
        "findings": [f.to_dict() for f in result.sorted_findings()],
        "errors": result.errors,
    }
    return json.dumps(doc, indent=2, default=str) + "\n"
