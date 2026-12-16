from __future__ import annotations

import os
import sys
from typing import List

from ..models import ScanResult, Severity
from ..profiles import PROFILE_NAMES
from . import DEADLINES, INSPECTION_NOTE, PRIORITY_LABELS, host_lines, plan, verdict

COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[32m",
}
BOLD, DIM, RESET = "\033[1m", "\033[2m", "\033[0m"


def _use_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def render(result: ScanResult, color: bool = False) -> str:
    color = color or _use_color()

    def c(code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if color else s

    out: List[str] = []
    profile = "" if result.profile == "default" else f"  profile: {PROFILE_NAMES[result.profile]}"
    what = (f"checked {result.files_scanned} host(s)" if result.unit == "host"
            else f"scanned {result.files_scanned} files")
    out.append(c(BOLD, f"pqshift {result.tool_version}") + f"  {what}"
               f" in {result.duration_ms} ms" + profile)
    out.append("")
    for h in result.hosts:
        out += host_lines(h)
        for f in result.findings:
            if f.file == h["host"] and f.rule_id == "PQS624" and f.replacement:
                out.append(f"  -> {f.replacement}")
        out.append("")
    findings = [f for f in result.sorted_findings() if f.severity != Severity.INFO]
    for f in findings:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        sev = c(COLORS[f.severity], f"{f.severity.value.upper():8}")
        out.append(f"{sev} {f.rule_id}  {loc}")
        out.append(f"         {f.title} [{f.algorithm}]")
        if f.snippet:
            out.append(c(DIM, f"         > {f.snippet}"))
        if f.replacement:
            out.append(f"         -> {f.replacement}")
    if findings:
        out.append("")

    counts = result.counts()
    score = result.readiness_score()
    out.append(c(BOLD, "Summary"))
    out.append("  " + "  ".join(f"{k}: {v}" for k, v in counts.items()))
    out.append(f"  Quantum readiness score: {c(BOLD, f'{score}/100')}")
    out.append(f"  {verdict(result)}")
    if result.baselined:
        out.append(c(DIM, f"  {result.baselined} known finding(s) hidden by the baseline; "
                          "the score counts only new ones."))
    out.append("")
    out.append(c(BOLD, "Migration plan"))
    for prio, groups in plan(result).items():
        total = sum(len(v) for v in groups.values())
        out.append(f"  P{prio} {PRIORITY_LABELS[prio]} ({total})")
        for alg, items in groups.items():
            files = len({f.file for f in items})
            repl = next((f.replacement for f in items if f.replacement), "")
            line = f"     - {alg}: {len(items)} occurrence(s) in {files} {result.unit}(s)"
            out.append(line + (f"  -> {repl}" if repl else ""))
    out.append("")
    out.append(c(BOLD, "Regulatory timeline"))
    for year, text in DEADLINES:
        out.append(f"  {year}  {text}")
    if result.hosts:
        out.append("")
        out.append(c(DIM, INSPECTION_NOTE))
    if result.errors:
        out.append("")
        n = len(result.errors)
        out.append(c(DIM, f"{n} item(s) could not be scanned (see --verbose / stderr)."))
    return "\n".join(out) + "\n"
