"""Pattern-based source scanner driven by the rule catalog in ``rules.py``."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter
from pathlib import Path
from typing import List

from ..models import Finding
from ..rules import RULES, RULES_BY_ID, Rule
from . import pyast

IGNORE_MARKER = "pqshift: ignore"
MAX_HITS_PER_RULE = 200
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


def _finding(rule: Rule, display: str, line: int, column: int, snippet: str) -> Finding:
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        severity=rule.severity,
        threat=rule.threat,
        primitive=rule.primitive,
        algorithm=rule.algorithm,
        file=display,
        line=line,
        column=column,
        snippet=snippet.strip()[:200],
        message=rule.message,
        remediation=rule.remediation,
        replacement=rule.replacement,
        references=list(rule.references),
    )


def _apply_python_ast(findings: List[Finding], display: str, text: str,
                      lowered: str) -> List[Finding]:
    """Refine pattern findings for a .py file with what the AST knows."""
    if not findings and not any(r in lowered for r in pyast.ROOTS):
        return findings
    if len(text) > pyast.MAX_AST_CHARS:
        return findings  # generated / data file: an AST would cost hundreds of MB
    facts = pyast.analyse(text, lowered, need_comments=bool(findings))
    if facts is None:
        return findings  # unparsable: keep the pattern results
    kept = []
    for f in findings:
        if f.line in facts.string_only_lines or f.line in facts.non_security_lines:
            continue
        comment = facts.comment_cols.get(f.line)
        if comment is not None and f.column - 1 >= comment:
            continue
        kept.append(f)
    have = {(f.line, f.rule_id) for f in kept}
    lines = None
    per_rule = Counter(f.rule_id for f in kept)
    for line, col, rid in facts.hits:
        if (line, rid) in have or rid not in RULES_BY_ID or per_rule[rid] >= MAX_HITS_PER_RULE:
            continue
        per_rule[rid] += 1
        have.add((line, rid))
        if lines is None:
            lines = text.split("\n")
        src = lines[line - 1] if 0 < line <= len(lines) else ""
        if IGNORE_MARKER in src:
            continue
        f = _finding(RULES_BY_ID[rid], display, line, col, src)
        f.details["analysis"] = "ast"
        kept.append(f)
    return kept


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
        hits = 0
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
            if hits == MAX_HITS_PER_RULE:
                # Generated files can hold 100k+ identical hits: keep the report and
                # memory bounded, and say so on the last finding kept.
                findings[-1].details["more_in_file"] = True
                break
            findings.append(_finding(rule, display, idx + 1, m.start() - line_starts[idx] + 1,
                                     stripped))
            hits += 1
    if _extension(path) in (".py",):
        findings = _apply_python_ast(findings, display, text, lowered)
    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings
