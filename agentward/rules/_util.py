"""Shared helpers for rules."""
from __future__ import annotations

import re
from typing import Iterator


def line_of(text: str, index: int) -> int:
    """1-indexed line number of a character offset."""
    return text.count("\n", 0, index) + 1


def finditer_lines(pattern: re.Pattern, text: str) -> Iterator[tuple[int, re.Match]]:
    for m in pattern.finditer(text):
        yield line_of(text, m.start()), m


# Zero-width / bidi / invisible characters abused to hide instructions in text.
INVISIBLE = re.compile(
    "[​‌‍⁠﻿­‪‫‬‭‮"
    "⁦⁧⁨⁩᠎‎‏]"
)
