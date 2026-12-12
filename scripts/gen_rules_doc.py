"""Regenerate docs/RULES.md from the rule catalog: python scripts/gen_rules_doc.py"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pqshift.rules import RULES_BY_ID, all_rule_ids, describe  # noqa: E402

LANG_NAMES = {".py": "Python", ".java": "Java/Kotlin", ".go": "Go", ".js": "JS/TS", ".c": "C/C++",
              ".cs": ".NET", ".rs": "Rust", ".php": "PHP", ".rb": "Ruby", ".swift": "Swift",
              ".yaml": "config"}


def render() -> str:
    out = ["# pqshift rules", "",
           "Generated from `src/pqshift/rules.py` by `scripts/gen_rules_doc.py`. "
           "Do not edit by hand.",
           "", "| ID | Severity | Title |", "|---|---|---|"]
    for rid in all_rule_ids():
        title, sev, _ = describe(rid)
        out.append(f"| [{rid}](#{rid.lower()}) | {sev.value} | {title} |")
    out.append("")
    for rid in all_rule_ids():
        title, sev, remediation = describe(rid)
        out += [f"## {rid}", "", f"**{title}** · severity `{sev.value}`", "", remediation, ""]
        r = RULES_BY_ID.get(rid)
        if r:
            langs = sorted({v for k, v in LANG_NAMES.items() if k in r.extensions})
            out += [f"- Algorithm: {r.algorithm}", f"- Quantum threat: `{r.threat.value}`",
                    f"- Languages: {', '.join(langs)}"]
            if r.replacement:
                out.append(f"- Replace with: {r.replacement}")
            out += [f"- Reference: {ref}" for ref in r.references]
            out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "docs" / "RULES.md"
    target.write_text(render(), encoding="utf-8")
    print(f"wrote {target}")
