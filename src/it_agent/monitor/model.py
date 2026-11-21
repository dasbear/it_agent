"""The monitor's data model: severities, evaluations, findings, transitions.

A check produces *evaluations*: one per (target, subject) it managed to
evaluate, carrying either a severity (the condition is present) or ``None``
(evaluated, condition absent). What a check could not evaluate is *coverage*,
never an evaluation — that distinction is what stops an unreachable host from
"resolving" its own findings (see store.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    INFO = "info"
    WARN = "warn"
    CRIT = "crit"

    @property
    def rank(self) -> int:
        """Higher is worse: info < warn < crit."""
        return ("info", "warn", "crit").index(self.value)


@dataclass(frozen=True)
class Evaluation:
    """One successfully evaluated (check, target, subject) from one run."""

    check: str
    target: str
    subject: str = ""
    severity: Severity | None = None  # None = evaluated, no problem found
    detail: dict[str, Any] = field(default_factory=dict)
    display: str = ""  # operator-facing name for the target


@dataclass(frozen=True)
class Coverage:
    """Something a run could not check, and why. Never a finding."""

    check: str
    target: str
    reason: str
    display: str = ""


@dataclass(frozen=True)
class FindingRecord:
    """A finding as stored: the dedupe unit, keyed by (check, target, subject)."""

    id: int
    check: str
    target: str
    subject: str
    severity: Severity
    status: str  # "active" | "resolved"
    first_seen: str
    last_seen: str
    resolved_ts: str | None
    occurrences: int
    detail: dict[str, Any]
    display: str
    last_run_id: int


@dataclass(frozen=True)
class Transition:
    """One alertable (or quietly recorded) change to a finding during a run."""

    kind: str  # activated | escalated | deescalated | resolved | reactivated
    check: str
    target: str
    subject: str
    display: str
    from_severity: Severity | None
    to_severity: Severity | None
    detail: dict[str, Any]
    occurrences: int = 1

    @property
    def alertable(self) -> bool:
        """Run output shows activations, escalations, resolutions, reactivations.

        A severity *decrease* is recorded (and the digest may note it) but
        never printed as a run alert: good news at lower volume.
        """
        return self.kind != "deescalated"


@dataclass(frozen=True)
class RunRecord:
    id: int
    ts: str
    actor: str
    reason: str
    checks: tuple[str, ...]
