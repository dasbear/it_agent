"""Plain-English rendering: run output, the findings list, the weekly digest.

Explanations are generated here, at render time, from the structured detail
stored with each finding — never stored as prose — so the wording can
improve without touching history, and a finding recorded months ago still
renders in today's words. Rendering never raises on missing detail: an
unknown check or a partial record degrades to a generic sentence, because a
digest that crashes helps nobody.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from it_agent.monitor.engine import RunReport
from it_agent.monitor.model import FindingRecord, Severity, Transition
from it_agent.monitor.store import MonitorStore
from it_agent.report.render import clean

_SEV_LABEL = {Severity.CRIT: "Critical", Severity.WARN: "Warning", Severity.INFO: "Info"}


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
    if report.coverage:
        lines.append("")
        lines.append("COVERAGE (could not be checked):")
        for c in report.coverage:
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
            lines.append("")
    lines += ["## Changes in the period", ""]
    if not transitions and not improved:
        lines.append("No changes: nothing new, escalated, reactivated or resolved.")
    else:
        for t in transitions:
            lines.append(clean(f"- {_transition_line(t)}"))
        for t in improved:
            lines.append(clean(f"- {_transition_line(t)}"))
    coverage = store.latest_coverage()
    lines += ["", "## Coverage (latest run)", ""]
    if not coverage:
        lines.append("Everything the latest run set out to check was checked.")
    else:
        for c in coverage:
            who = f"{c.display} ({c.target})" if c.display and c.display != c.target else c.target
            lines.append(clean(f"- {c.check} {who}: {c.reason}"))
    return "\n".join(lines)
