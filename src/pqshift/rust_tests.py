"""Find Rust test code that lives inside production files.

Rust keeps unit tests next to the code, in ``#[cfg(test)] mod tests { ... }``
blocks and ``#[test]`` functions; benchmarks use ``#[cfg(bench)]`` and ``#[bench]``.
Findings in those blocks are test material, like findings under ``tests/``.
This is a lexer-light brace matcher, not a parser: it skips comments, string,
raw-string and char literals, which is enough for real-world files.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import List, Tuple

TEST_ATTR_RE = re.compile(
    r"#\[\s*(?:cfg\s*\(\s*(?:all\s*\(\s*)?(?:test|bench)\b|(?:\w+::)*(?:test|bench)\s*[\](])"
)
RAW_STR_RE = re.compile(r'b?r(#*)"')
CHAR_LIT_RE = re.compile(r"b?'(?:\\.|[^\\'\n]){1,4}'")


def _skip_literal(text: str, i: int) -> int:
    """Return the index after a comment/string/char literal starting at i, or i."""
    c = text[i]
    if text.startswith("//", i):
        j = text.find("\n", i)
        return len(text) if j < 0 else j
    if text.startswith("/*", i):
        j = text.find("*/", i + 2)
        return len(text) if j < 0 else j + 2
    if c in "rb":
        m = RAW_STR_RE.match(text, i)
        if m and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            end = '"' + m.group(1)
            j = text.find(end, m.end())
            return len(text) if j < 0 else j + len(end)
    if c == '"' or (c == "b" and text.startswith('b"', i)):
        j = i + (2 if c == "b" else 1)
        while j < len(text):
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == '"':
                return j + 1
            j += 1
        return len(text)
    if c == "'":
        m = CHAR_LIT_RE.match(text, i)
        if m:
            return m.end()
    return i


def _item_end(text: str, i: int) -> int:
    """From i, find the end of the annotated item: its matching '}' or a ';'."""
    depth = 0
    n = len(text)
    while i < n:
        j = _skip_literal(text, i)
        if j != i:
            i = j
            continue
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth <= 0:
                return i
        elif c == ";" and depth == 0:
            return i
        i += 1
    return n


def rust_test_ranges(text: str) -> List[Tuple[int, int]]:
    """1-based inclusive line ranges of Rust test items."""
    if "#[" not in text or ("test" not in text and "bench" not in text):
        return []
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    ranges: List[Tuple[int, int]] = []
    for m in TEST_ATTR_RE.finditer(text):
        first = bisect_right(starts, m.start())
        if ranges and first <= ranges[-1][1]:
            continue  # nested inside a block we already have
        end = _item_end(text, m.end())
        ranges.append((first, bisect_right(starts, end)))
    return ranges


def in_ranges(line: int, ranges: List[Tuple[int, int]]) -> bool:
    return any(a <= line <= b for a, b in ranges)
