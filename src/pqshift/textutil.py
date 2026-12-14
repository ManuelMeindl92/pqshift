"""Small text helpers shared by the scanners."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import List, Optional

_NL = re.compile("\n")


class LineIndex:
    """Map character offsets to 1-based line numbers in O(log n).

    ``text.count("\\n", 0, pos)`` per match is quadratic when a file has many
    matches; this builds the newline table once, on first use.
    """

    __slots__ = ("_text", "_starts")

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts: Optional[List[int]] = None

    def line(self, pos: int) -> int:
        if self._starts is None:
            self._starts = [0] + [m.end() for m in _NL.finditer(self._text)]
        return bisect_right(self._starts, pos)


# C0/C1 control characters (terminal escape sequences) and the bidirectional
# controls used in "Trojan Source" attacks (CVE-2021-42574). Scanned files are untrusted input:
# their lines, file names and certificate fields end up in reports.
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def clean(value: str) -> str:
    """Make untrusted text safe to print: control and bidi characters become \\uXXXX."""
    if not value or not _UNSAFE.search(value):
        return value
    return _UNSAFE.sub(lambda m: f"\\u{ord(m.group()):04x}", value)


_MD_SPECIAL = str.maketrans({"|": "\\|", "<": "&lt;", ">": "&gt;", "`": "'", "[": "\\[",
                             "]": "\\]", "*": "\\*", "_": "\\_", "\n": " ", "\r": " "})


def md_cell(value: str) -> str:
    """Escape text for a Markdown table cell (GitHub job summary)."""
    return clean(value).translate(_MD_SPECIAL)
