"""Pattern-based source scanner driven by the rule catalog in ``rules.py``."""

from __future__ import annotations

import re
from bisect import bisect_right
from pathlib import Path
from typing import List

from ..models import Finding
from ..rules import RULES, Rule

IGNORE_MARKER = "pqshift: ignore"
SPECIAL_NAMES = {"Dockerfile": ".conf", ".env": ".env"}
COMMENT_PREFIXES = ("#", "//", "/*", "* ", "--", ";", "<!--", ":param", ":var", ":type",
                    ":return", ":rtype", "@param", "@return", ">>>")
# Explicit "not for security" markers: honour them for hash rules.
NON_SECURITY_MARKERS = ("usedforsecurity=False", "usedforsecurity = False")
HASH_RULES = {"PQS401", "PQS402"}


def _extension(path: Path) -> str:
    return SPECIAL_NAMES.get(path.name, path.suffix.lower())


def applicable_rules(path: Path) -> List[Rule]:
    ext = _extension(path)
    return [r for r in RULES if ext in r.extensions]


def scan_source(path: Path, display: str, text: str) -> List[Finding]:
    rules = applicable_rules(path)
    if not rules or not text:
        return []
    line_starts: List[int] = []
    lines: List[str] = []
    findings: List[Finding] = []
    lowered = text.lower()
    for rule in rules:
        if not rule.may_match(lowered):
            continue
        seen_lines = set()
        for m in rule.combined.finditer(text):
            if not line_starts:  # computed lazily: most files match nothing
                line_starts = [0] + [nl.end() for nl in re.finditer("\n", text)]
                lines = text.split("\n")
            idx = bisect_right(line_starts, m.start()) - 1
            if idx in seen_lines:
                continue  # one hit per rule per line
            seen_lines.add(idx)
            line = lines[idx]
            if rule.id in HASH_RULES and any(mk in line for mk in NON_SECURITY_MARKERS):
                continue
            if len(line) > 2000 or IGNORE_MARKER in line:
                continue  # minified bundles / explicit suppression
            stripped = line.lstrip()
            if stripped.startswith(COMMENT_PREFIXES) or stripped == "*":
                continue  # comments mention algorithms without using them
            findings.append(
                Finding(
                    rule_id=rule.id,
                    title=rule.title,
                    severity=rule.severity,
                    threat=rule.threat,
                    primitive=rule.primitive,
                    algorithm=rule.algorithm,
                    file=display,
                    line=idx + 1,
                    column=m.start() - line_starts[idx] + 1,
                    snippet=stripped.strip()[:200],
                    message=rule.message,
                    remediation=rule.remediation,
                    replacement=rule.replacement,
                    references=list(rule.references),
                )
            )
    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings
