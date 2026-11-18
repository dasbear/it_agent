"""Assemble the report: rule findings plus gaps from the interview."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import date

from it_agent.interview import Interview, InterviewState
from it_agent.profile import Profile
from it_agent.report.model import Finding, Kind, Severity
from it_agent.report.rules import RULES

# Unknowns that matter more than the rest. Anything not listed is LOW.
_GAP_WEIGHT: dict[str, Severity] = {
    "backup.exists": Severity.HIGH,
    "backup.last_restore_test": Severity.MEDIUM,
    "backup.offsite": Severity.MEDIUM,
    "host.internet_exposed": Severity.HIGH,
    "service.internet_exposed": Severity.MEDIUM,
    "host.patch_cadence": Severity.MEDIUM,
    "host.backup_covered": Severity.MEDIUM,
    "id.mfa": Severity.HIGH,
    "id.offboarding": Severity.MEDIUM,
    "domain.mail_auth": Severity.MEDIUM,
    "domain.dns_provider": Severity.LOW,
    "ops.on_call_process": Severity.MEDIUM,
    "ops.monitoring": Severity.MEDIUM,
    "ops.windows": Severity.MEDIUM,
    "compliance.frameworks": Severity.MEDIUM,
}


@dataclass(frozen=True)
class Report:
    generated: date
    profile_name: str
    facts_known: int
    facts_total: int
    risks: tuple[Finding, ...]
    gaps: tuple[Finding, ...]
    not_yet_asked: int

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in (*self.risks, *self.gaps):
            out[f.severity.value] += 1
        return out

    def to_dict(self) -> dict:
        return {**asdict(self), "counts": self.counts()}


def _sorted(findings: list[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(findings, key=lambda f: (f.severity.rank, f.rule, f.subjects)))


def build_report(
    profile: Profile,
    state: InterviewState | None = None,
    today: date | None = None,
    extra_risks: Sequence[Finding] = (),
) -> Report:
    """``extra_risks`` carries findings from outside the profile rules, e.g. discovery."""
    today = today or date.today()
    risks = [f for rule in RULES for f in rule(profile, today)] + list(extra_risks)

    iv = Interview(profile, state, today=today)
    by_q: dict[str, list] = {}
    for ask in iv.gaps():
        by_q.setdefault(ask.question.id, []).append(ask)
    gaps = []
    for qid, asks in by_q.items():
        q = asks[0].question
        gaps.append(
            Finding(
                rule=f"gap.{qid}",
                kind=Kind.GAP,
                severity=_GAP_WEIGHT.get(qid, Severity.LOW),
                title=f"Unknown: {_field_label(q.field)}",
                why=q.why or "Without this the agent has to guess.",
                fix="Find out and re-run the interview, or let discovery establish it.",
                subjects=tuple(a.entity_id for a in asks if a.entity_id),
            )
        )
    known, total = profile.completeness()
    return Report(
        generated=today,
        profile_name=str(profile.org.name.value) if profile.org.name.known else profile.meta.name,
        facts_known=known,
        facts_total=total,
        risks=_sorted(risks),
        gaps=_sorted(gaps),
        not_yet_asked=len(iv.pending()),
    )


def _field_label(path: str) -> str:
    """'network.devices[].address' -> 'devices: address'; 'backup.exists' -> 'backup: exists'."""
    head, sep, attr = path.partition("[].")
    if sep:
        return f"{head.split('.')[-1]}: {attr}".replace("_", " ")
    *parent, last = path.split(".")
    return (f"{parent[-1]}: {last}" if parent else last).replace("_", " ")
