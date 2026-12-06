"""Finding and Severity types shared by every rule."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, name: str) -> "Severity":
        return cls[name.strip().upper()]


@dataclass
class Finding:
    id: str                 # stable rule id, e.g. "MCP_UNPINNED"
    severity: Severity
    title: str              # short headline
    detail: str             # what and why
    fix: str                # how to remediate
    file: str = ""          # path relative to scan root
    line: int = 0           # 1-indexed; 0 if not line-specific
    evidence: str = ""      # the offending snippet (truncated)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


def clip(text: str, n: int = 160) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"
