"""Findings: the unit of the risk and gaps report."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ("high", "medium", "low", "info").index(self.value)


class Kind(StrEnum):
    RISK = "risk"  # a known fact that is a problem
    GAP = "gap"  # something we could not establish


@dataclass(frozen=True)
class Finding:
    rule: str  # stable id, e.g. "backup.no-restore-test"
    kind: Kind
    severity: Severity
    title: str
    why: str
    fix: str
    subjects: tuple[str, ...] = ()  # entity ids or profile paths the finding is about
