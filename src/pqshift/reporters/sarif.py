"""SARIF 2.1.0 output, compatible with GitHub Code Scanning."""

from __future__ import annotations

import hashlib
import json
from typing import Dict, List

from ..models import ScanResult, Severity
from ..rules import all_rule_ids, describe
from ..urls import HOMEPAGE, RULES_DOC

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
    Severity.INFO: "0.0",
}


def _rules() -> List[Dict]:
    out = []
    for rid in all_rule_ids():
        title, sev, remediation = describe(rid)
        out.append({
            "id": rid,
            "name": "".join(w.capitalize() for w in title.replace("/", " ").split()[:6]),
            "shortDescription": {"text": title},
            "fullDescription": {"text": remediation},
            "helpUri": f"{RULES_DOC}#{rid.lower()}",
            "help": {"text": remediation, "markdown": f"**{title}**\n\n{remediation}"},
            "defaultConfiguration": {"level": LEVEL[sev]},
            "properties": {
                "tags": ["security", "cryptography", "post-quantum"],
                "security-severity": SECURITY_SEVERITY[sev],
                "precision": "medium",
            },
        })
    return out


def render(result: ScanResult) -> str:
    results = []
    for f in result.sorted_findings():
        msg = f.message
        if f.replacement:
            msg += f" Suggested replacement: {f.replacement}."
        fp = hashlib.sha256(f"{f.rule_id}|{f.file}|{f.snippet}".encode()).hexdigest()[:32]
        region = {"startLine": max(f.line, 1)}
        if f.column:
            region["startColumn"] = f.column
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                    "region": region,
                }
            }],
            "partialFingerprints": {"pqshift/v1": fp},
            "properties": {
                "algorithm": f.algorithm,
                "threat": f.threat.value,
                "priority": f.priority,
                "security-severity": SECURITY_SEVERITY[f.severity],
            },
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "pqshift",
                "version": result.tool_version,
                "semanticVersion": result.tool_version,
                "informationUri": HOMEPAGE,
                "rules": _rules(),
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"
