"""Recall and precision on a labelled corpus of real-world crypto API calls.

Each case in recall_cases.py is one line of code with the algorithm family it
must be reported as, or None if it must not be reported. To add a library or a
language, add cases there first; this test then tells you which rules to write.
"""

from collections import defaultdict

from pqshift.engine import scan

from .recall_cases import CASES, FAMILY_RULES


def test_recall_corpus(tmp_path):
    index = {}
    for n, (ext, preamble, cases) in enumerate(CASES):
        name = f"app{n}{ext}"
        lines = preamble.splitlines()
        for code, family in cases:
            lines.append(code)
            index[(name, len(lines))] = (code, family)
        (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    found = defaultdict(set)
    for f in scan([str(tmp_path)]).findings:
        if f.severity.value != "info" or f.rule_id == "PQS901":
            found[(f.file, f.line)].add(f.rule_id)
    missed = [(code, fam) for key, (code, fam) in index.items()
              if fam and not found[key] & FAMILY_RULES[fam]]
    false_pos = [(code, sorted(found[key])) for key, (code, fam) in index.items()
                 if fam is None and found[key]]
    assert not missed, f"missed: {missed}"
    assert not false_pos, f"false positives: {false_pos}"
