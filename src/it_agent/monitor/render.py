"""Plain-English rendering: run output, the findings list, the weekly digest.

Explanations are generated here, at render time, from the structured detail
stored with each finding — never stored as prose — so the wording can
improve without touching history, and a finding recorded months ago still
renders in today's words. Rendering never raises on missing detail: an
unknown check or a partial record degrades to a generic sentence, because a
digest that crashes helps nobody.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from it_agent.monitor.engine import SSH_CHECKS, RunReport
from it_agent.monitor.explain import explain_record
from it_agent.monitor.model import Coverage, FindingRecord, Severity, Transition
from it_agent.monitor.store import MonitorStore
from it_agent.report.render import clean

_SEV_LABEL = {Severity.CRIT: "Critical", Severity.WARN: "Warning", Severity.INFO: "Info"}

_SSH_CHECK_LABELS: dict[str, str] = {
    "disk": "disk space",
    "patches": "updates",
    "uptime": "uptime",
}

# Coverage reasons emitted by SSH-backed checks *after* a login succeeded (or
# by the engine itself); these stay as specific per-item notes rather than
# being folded into the SSH login summary.
_POST_LOGIN_PREFIXES: tuple[str, ...] = (
    "df failed (",
    "df returned no parseable output",
    "apt is not available",
    "the uptime command failed",
)
_ENGINE_COVERAGE_PREFIXES: tuple[str, ...] = (
    "unknown check ",
    "check failed unexpectedly:",
)


@dataclass(frozen=True)
class SshCoverageSummary:
    """Per-host SSH coverage counts grouped by outcome class."""

    checks: tuple[str, ...]
    not_attempted_reason: str | None = None
    ok: int = 0
    key_rejected: int = 0
    unreachable: int = 0
    timed_out: int = 0
    other: int = 0

    @property
    def failed(self) -> int:
        return self.key_rejected + self.unreachable + self.timed_out + self.other

    @property
    def total(self) -> int:
        return self.ok + self.failed


def _classify_ssh_reason(reason: str) -> str:
    low = reason.lower()
    if "rejected the identity key" in low or "not in known_hosts" in low:
        return "key_rejected"
    if "timed out" in low or "did not finish within" in low:
        return "timed_out"
    if "cannot reach " in low or "unreachable" in low:
        return "unreachable"
    return "other"


def partition_coverage(
    checks: tuple[str, ...],
    coverage: list[Coverage],
    ssh_ok_hosts: set[str],
) -> tuple[SshCoverageSummary | None, list[Coverage]]:
    """Split coverage into a grouped SSH summary and remaining non-SSH items.

    Per-host SSH connection/auth failures across disk, patches and uptime are
    deduplicated by host so a host that failed three checks counts once.
    Proxmox storage notes on ``disk`` and post-login command failures stay in
    the remaining list untouched.
    """
    other_coverage: list[Coverage] = []
    not_attempted_reason: str | None = None
    failed_by_host: dict[str, str] = {}
    ssh_checks_seen: set[str] = set()

    for c in coverage:
        if c.check not in SSH_CHECKS:
            other_coverage.append(c)
            continue
        if c.check == "disk" and c.reason.startswith("Proxmox storage usage "):
            other_coverage.append(c)
            continue
        if c.target == "-":
            if c.reason.startswith(_ENGINE_COVERAGE_PREFIXES):
                other_coverage.append(c)
                continue
            ssh_checks_seen.add(c.check)
            if not_attempted_reason is None:
                not_attempted_reason = c.reason
            continue
        if c.reason.startswith(_POST_LOGIN_PREFIXES):
            other_coverage.append(c)
            continue
        ssh_checks_seen.add(c.check)
        failed_by_host.setdefault(c.target, _classify_ssh_reason(c.reason))

    ssh_checks = tuple(c for c in SSH_CHECKS if c in checks or c in ssh_checks_seen)
    if not ssh_checks:
        return None, other_coverage

    if not_attempted_reason is not None and not ssh_ok_hosts and not failed_by_host:
        return (
            SshCoverageSummary(checks=ssh_checks, not_attempted_reason=not_attempted_reason),
            other_coverage,
        )

    ok_only = set(ssh_ok_hosts) - set(failed_by_host)
    counts = {"key_rejected": 0, "unreachable": 0, "timed_out": 0, "other": 0}
    for outcome in failed_by_host.values():
        counts[outcome] += 1
    return (
        SshCoverageSummary(
            checks=ssh_checks,
            ok=len(ok_only),
            key_rejected=counts["key_rejected"],
            unreachable=counts["unreachable"],
            timed_out=counts["timed_out"],
            other=counts["other"],
        ),
        other_coverage,
    )


def _computers(n: int) -> str:
    return "1 computer" if n == 1 else f"{n} computers"


def format_ssh_summary(summary: SshCoverageSummary) -> str | None:
    """One plain-English summary line for the login-based (SSH) checks."""
    if not summary.checks:
        return None
    names = ", ".join(_SSH_CHECK_LABELS.get(c, c) for c in summary.checks)
    if len(summary.checks) == 1:
        lead = f"The login-based check ({names})"
        not_run = "was not run"
    else:
        lead = f"The login-based checks ({names})"
        not_run = "were not run"

    if summary.not_attempted_reason is not None:
        if "SSH is not configured" in summary.not_attempted_reason:
            return (
                f"{lead} {not_run}: login access was not set up for this run "
                "(pass --ssh-user and --ssh-identity)."
            )
        reason = summary.not_attempted_reason.rstrip(".")
        return f"{lead} {not_run}: {reason}."

    if summary.total == 0:
        return None

    if summary.failed == 0:
        if summary.ok == 1:
            return f"{lead} reached 1 computer."
        return f"{lead} reached all {summary.ok} computers."

    first = f"{lead} reached {summary.ok} of {_computers(summary.total)}."
    failed = summary.failed
    buckets = [
        ("key_rejected", summary.key_rejected),
        ("unreachable", summary.unreachable),
        ("timed_out", summary.timed_out),
        ("other", summary.other),
    ]
    non_zero = [(k, n) for k, n in buckets if n > 0]
    if len(non_zero) == 1:
        kind, n = non_zero[0]
        if summary.ok > 0:
            if kind == "key_rejected":
                second = (
                    "The other computer has not been set up for access yet."
                    if n == 1
                    else f"The other {n} have not been set up for access yet."
                )
            elif kind == "unreachable":
                second = (
                    "The other computer could not be reached."
                    if n == 1
                    else f"The other {n} could not be reached."
                )
            elif kind == "timed_out":
                second = "The other computer timed out." if n == 1 else f"The other {n} timed out."
            else:
                second = (
                    "The other computer could not be checked for another reason."
                    if n == 1
                    else f"The other {n} could not be checked for other reasons."
                )
        else:
            if kind == "key_rejected":
                second = (
                    "It has not been set up for access yet."
                    if n == 1
                    else "None of them have been set up for access yet."
                )
            elif kind == "unreachable":
                second = "It could not be reached." if n == 1 else "None of them could be reached."
            elif kind == "timed_out":
                second = "It timed out." if n == 1 else "All of them timed out."
            else:
                second = (
                    "It could not be checked due to a login error."
                    if n == 1
                    else "None of them could be checked due to login errors."
                )
        return f"{first} {second}"

    clauses: list[str] = []
    if summary.key_rejected:
        clauses.append(f"{summary.key_rejected} not set up for access yet")
    if summary.unreachable:
        clauses.append(f"{summary.unreachable} unreachable")
    if summary.timed_out:
        clauses.append(f"{summary.timed_out} timed out")
    if summary.other:
        clauses.append(
            f"{summary.other} failed for another reason"
            if summary.other == 1
            else f"{summary.other} failed for other reasons"
        )
    prefix = f"Of the other {failed}" if summary.ok > 0 else f"Of those {failed}"
    return f"{first} {prefix}: {', '.join(clauses)}."


def _date(iso: str | None) -> str:
    if not iso:
        return "-"
    return iso[:10]


def _duration(seconds: object) -> str:
    try:
        total = int(seconds)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "an unknown time"
    d, rem = divmod(total, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m"
    return f"{total}s"


def _name(display: str, target: str) -> str:
    return display if display and display != target else target


def explain(check: str, detail: dict, display: str, target: str) -> str:
    """One plain-English sentence for a finding, from its structured detail."""
    name = _name(display, target)
    try:
        text = _explain_known(check, detail, name, target)
    except Exception:  # noqa: BLE001 - rendering must never crash on odd detail
        text = None
    return text or f"{check} check flagged {name} ({target})."


def _explain_known(check: str, detail: dict, name: str, target: str) -> str | None:
    if check == "cert":
        server = detail.get("server_name") or name
        ip = detail.get("ip") or target
        days = detail.get("days_remaining")
        if detail.get("expired"):
            return (
                f"The certificate for {server} ({ip}) expired on {_date(detail.get('not_after'))}."
            )
        if detail.get("not_yet_valid"):
            return (
                f"The certificate for {server} ({ip}) is not valid yet; it "
                f"becomes valid on {_date(detail.get('not_before'))}."
            )
        return (
            f"The certificate for {server} ({ip}) expires in {days} days, "
            f"on {_date(detail.get('not_after'))}."
        )
    if check == "disk":
        if detail.get("kind") == "proxmox-storage":
            if detail.get("shared"):
                where = f"on {name} ({target})" if name != target else f"({target})"
                return (
                    f"The shared storage '{detail.get('storage')}' {where} "
                    f"is {detail.get('percent')}% full."
                )
            return (
                f"Proxmox storage {detail.get('storage')} on node {detail.get('node')} "
                f"({target}) is {detail.get('percent')}% full."
            )
        return f"Disk {detail.get('mount')} on {name} ({target}) is {detail.get('percent')}% full."
    if check == "backup":
        return _explain_backup(detail, name, target)
    if check == "patches":
        return (
            f"{name} ({target}) has {detail.get('security')} security "
            f"update(s) waiting to be installed."
        )
    if check == "dns":
        if detail.get("error"):
            return f"{detail.get('name') or name} does not resolve."
        return (
            f"{detail.get('name') or name} resolves to "
            f"{', '.join(detail.get('resolved') or [])}, but "
            f"{', '.join(detail.get('expected') or [])} was expected."
        )
    if check == "dhcp":
        if detail.get("kind") == "mac-conflict":
            return (
                f"{target} was seen with two different hardware (MAC) "
                f"addresses, {detail.get('mac_a')} and {detail.get('mac_b')}, "
                f"in the last two sweeps — a possible address conflict."
            )
        return (
            f"The latest sweep found {detail.get('up')} of {detail.get('probed')} "
            f"addresses in use ({detail.get('percent')}%) on {target}; "
            f"the address pool is nearly full."
        )
    if check == "uptime":
        if detail.get("previous_uptime_seconds") is not None:
            return (
                f"{name} ({target}) rebooted: its uptime dropped from "
                f"{_duration(detail.get('previous_uptime_seconds'))} to "
                f"{_duration(detail.get('uptime_seconds'))}."
            )
        return (
            f"{name} ({target}) restarted recently: it has been up for "
            f"{_duration(detail.get('uptime_seconds'))}."
        )
    return None


def _explain_backup(detail: dict, name: str, target: str) -> str | None:
    kind = detail.get("kind")
    guest = detail.get("guest") or name
    vmid = detail.get("vmid")
    who = f"{guest} (VMID {vmid})" if vmid is not None else guest
    if kind == "no-scheduled-jobs":
        if detail.get("jobs_defined"):
            return (
                f"Every backup job on the Proxmox cluster at {target} is disabled, "
                "so nothing is being backed up on schedule."
            )
        return (
            f"No backup jobs are scheduled on the Proxmox cluster at {target}, "
            f"but it has {detail.get('guests')} guest(s) that need backups."
        )
    if kind == "clock-skew":
        skew = detail.get("clock_skew") or {}
        return (
            f"The only backup archives for {who} at {target} are dated in the "
            f"future (newest {skew.get('newest_future_archive') or 'unknown'}), so "
            "the clock that stamped them cannot be trusted and backup freshness "
            "cannot be verified."
        )
    if kind == "no-backup":
        text = f"No backup archive exists for {who} at {target}."
        if detail.get("covered_by_job"):
            text += " A backup job covers this guest, so a backup should exist."
        return text
    if kind == "freshness":
        text = (
            f"The last backup of {who} at {target} was on "
            f"{_date(detail.get('last_backup'))}, {_duration(detail.get('age_seconds'))} ago."
        )
        skew = detail.get("clock_skew")
        if skew:
            text += (
                f" {skew.get('future_archives')} archive(s) dated in the future "
                "were ignored (clock skew)."
            )
        return text
    return None


def _transition_line(t: Transition) -> str:
    sev = t.to_severity or t.from_severity
    label = {
        "activated": "NEW",
        "reactivated": "REACTIVATED",
        "escalated": "ESCALATED",
        "deescalated": "IMPROVED",
        "resolved": "RESOLVED",
    }.get(t.kind, t.kind.upper())
    arrow = ""
    if t.kind in ("escalated", "deescalated") and t.from_severity and t.to_severity:
        arrow = f" [{t.from_severity.value.upper()} -> {t.to_severity.value.upper()}]"
    elif sev:
        arrow = f" [{sev.value.upper()}]"
    extra = ""
    if t.kind == "reactivated" and t.occurrences > 1:
        extra = f" (occurrence {t.occurrences})"
    elif t.kind == "resolved" and t.detail.get("superseded"):
        by = t.detail.get("superseded_by")
        if by == "shared":
            extra = " (replaced by the single shared-storage check)"
        elif by == "per-node":
            extra = " (replaced by per-node storage checks)"
        else:
            extra = " (superseded)"
    return f"{label}{arrow}  {explain(t.check, t.detail, t.display, t.target)}{extra}"


def render_run(report: RunReport) -> str:
    kinds: dict[str, int] = {}
    for t in report.transitions:
        kinds[t.kind] = kinds.get(t.kind, 0) + 1
    parts = []
    if kinds.get("activated"):
        parts.append(f"{kinds['activated']} new")
    if kinds.get("reactivated"):
        parts.append(f"{kinds['reactivated']} reactivated")
    if kinds.get("escalated"):
        parts.append(f"{kinds['escalated']} escalated")
    if kinds.get("resolved"):
        parts.append(f"{kinds['resolved']} resolved")
    summary = ", ".join(parts) if parts else "no changes"
    active = ", ".join(
        f"{report.active_counts.get(s, 0)} {s.value}"
        for s in (Severity.CRIT, Severity.WARN, Severity.INFO)
        if report.active_counts.get(s, 0)
    )
    lines = [
        f"monitor run {report.run_id} ({report.ts}): {summary}; "
        f"{report.evaluated} evaluated; active: {active or 'none'}"
    ]
    shown = [t for t in report.transitions if t.alertable]
    shown.sort(
        key=lambda t: (
            t.kind == "resolved",
            -(t.to_severity or t.from_severity or Severity.INFO).rank,
        )
    )
    for t in shown:
        lines.append(clean(_transition_line(t)))
    if report.stale:
        lines.append("")
        lines.append("STALE (still active, but not re-checked this run):")
        for f in report.stale:
            text = explain(f.check, f.detail, f.display, f.target)
            lines.append(clean(f"- [{f.severity.value.upper()}] {text}"))
    ssh_summary, other_coverage = partition_coverage(
        report.checks, report.coverage, set(report.ssh_ok_hosts)
    )
    ssh_line = (
        format_ssh_summary(ssh_summary)
        if ssh_summary is not None
        and (ssh_summary.not_attempted_reason is not None or ssh_summary.failed > 0)
        else None
    )
    if ssh_line or other_coverage:
        lines.append("")
        lines.append("COVERAGE (could not be checked):")
        if ssh_line:
            lines.append(clean(f"- {ssh_line}"))
        for c in other_coverage:
            who = f"{c.display} ({c.target})" if c.display and c.display != c.target else c.target
            lines.append(clean(f"- {c.check} {who}: {c.reason}"))
    return "\n".join(lines)


def render_findings(findings: list[FindingRecord], stale_ids: set[int]) -> str:
    if not findings:
        return "no active findings"
    lines: list[str] = []
    for sev in (Severity.CRIT, Severity.WARN, Severity.INFO):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        lines.append(f"{_SEV_LABEL[sev].upper()} ({len(group)})")
        for f in group:
            stale = (
                " (stale: not checked in the latest run for this check)"
                if f.id in stale_ids
                else ""
            )
            times = f"occurrence {f.occurrences}, " if f.occurrences > 1 else ""
            lines.append(
                clean(
                    f"- {explain(f.check, f.detail, f.display, f.target)} "
                    f"[{times}first seen {f.first_seen[:10]}, last seen {f.last_seen[:10]}{stale}]"
                )
            )
            guidance = explain_record(f)
            lines.append(clean(f"  Why it matters: {guidance.why}"))
            lines.append(clean(f"  What to do: {guidance.action}"))
    return "\n".join(lines)


def render_digest(store: MonitorStore, *, days: int, now: datetime, title: str) -> str:
    latest = store.latest_run()
    if latest is None:
        return (
            f"# Monitoring digest: {clean(title)}\n\n"
            "No monitoring data yet — run `it-agent monitor run --reason ...` first."
        )
    since = (now - timedelta(days=days)).isoformat(timespec="seconds")
    active = store.active_findings()
    window = store.transitions_since(since)
    transitions = [t for t in window if t.kind != "deescalated"]
    improved = [t for t in window if t.kind == "deescalated"]
    stale_ids = {f.id for f in active if store.is_stale(f)}
    lines = [
        f"# Monitoring digest: {clean(title)}",
        "",
        f"Last {days} day(s); latest run {latest.id} at {latest.ts}.",
        "",
        "## Active findings",
        "",
    ]
    if not active:
        lines.append("All clear: no active findings.")
    else:
        for sev in (Severity.CRIT, Severity.WARN, Severity.INFO):
            group = [f for f in active if f.severity == sev]
            if not group:
                continue
            lines.append(f"### {_SEV_LABEL[sev]} ({len(group)})")
            lines.append("")
            for f in group:
                stale = (
                    " (stale: not re-checked by the latest run for this check)"
                    if f.id in stale_ids
                    else ""
                )
                lines.append(clean(f"- {explain(f.check, f.detail, f.display, f.target)}{stale}"))
                guidance = explain_record(f)
                lines.append(clean(f"  Why it matters: {guidance.why}"))
                lines.append(clean(f"  What to do: {guidance.action}"))
            lines.append("")
    lines += ["## Changes in the period", ""]
    if not transitions and not improved:
        lines.append("No changes: nothing new, escalated, reactivated or resolved.")
    else:
        for t in transitions:
            lines.append(clean(f"- {_transition_line(t)}"))
        for t in improved:
            lines.append(clean(f"- {_transition_line(t)}"))
    coverage = store.coverage_for_run(latest.id)
    ssh_ok_hosts = store.ssh_evaluated_hosts(latest.id)
    ssh_summary, other_coverage = partition_coverage(latest.checks, coverage, ssh_ok_hosts)
    ssh_line = format_ssh_summary(ssh_summary) if ssh_summary is not None else None
    lines += ["", "## Coverage (latest run)", ""]
    if not other_coverage and (
        ssh_summary is None
        or (ssh_summary.not_attempted_reason is None and ssh_summary.failed == 0)
    ):
        lines.append("Everything the latest run set out to check was checked.")
        if ssh_line:
            lines.append("")
            lines.append(clean(ssh_line))
    else:
        if ssh_line:
            lines.append(clean(f"- {ssh_line}"))
        for c in other_coverage:
            who = f"{c.display} ({c.target})" if c.display and c.display != c.target else c.target
            lines.append(clean(f"- {c.check} {who}: {c.reason}"))
    return "\n".join(lines)
