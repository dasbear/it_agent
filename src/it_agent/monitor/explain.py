"""Plain-language "Why it matters" and "What to do" guidance for monitor findings.

Every active finding shown by ``it-agent monitor findings`` and
``it-agent monitor digest`` carries two short, deterministic lines written for
a non-technical small-business owner. Templates are keyed by check type and the
finding's stored structured ``detail`` — no model calls, no network, no
randomness, and no wall-clock dependency.

Unknown/future check types and findings missing required detail fields always
degrade to ``GENERIC_GUIDANCE``; rendering never raises and never emits blanks.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass

from it_agent.monitor.model import FindingRecord, Severity

_ISO_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:$|[T\s])")


@dataclass(frozen=True)
class FindingGuidance:
    """Two plain-language lines explaining a finding to a non-technical owner."""

    why: str
    action: str


GENERIC_GUIDANCE = FindingGuidance(
    why="Something on this computer needs attention.",
    action=(
        "Ask whoever looks after your computers to check this item and "
        "confirm whether anything needs fixing."
    ),
)


def explain_record(finding: FindingRecord) -> FindingGuidance:
    """Plain-language guidance for a stored ``FindingRecord``."""
    return explain_finding(
        finding.check,
        finding.detail,
        finding.display,
        finding.target,
        severity=finding.severity,
    )


def explain_finding(
    check: str,
    detail: Mapping[str, object] | None,
    display: str = "",
    target: str = "",
    *,
    severity: Severity | None = None,
) -> FindingGuidance:
    """Deterministic "Why it matters" + "What to do" lines for one finding."""
    if not isinstance(check, str) or not isinstance(detail, Mapping):
        return GENERIC_GUIDANCE
    name = _display_label(display, target)
    try:
        guidance = _dispatch(check, detail, name, display, target, severity)
    except Exception:  # noqa: BLE001 - rendering must never crash on odd detail
        return GENERIC_GUIDANCE
    if guidance is None or not guidance.why.strip() or not guidance.action.strip():
        return GENERIC_GUIDANCE
    return guidance


def _dispatch(
    check: str,
    detail: Mapping[str, object],
    name: str,
    display: str,
    target: str,
    severity: Severity | None,
) -> FindingGuidance | None:
    if check == "cert":
        return _explain_cert(detail, name, severity)
    if check == "disk":
        return _explain_disk(detail, name, severity)
    if check == "patches":
        return _explain_patches(detail, name)
    if check == "backup":
        return _explain_backup(detail, name)
    if check == "dns":
        return _explain_dns(detail, name)
    if check == "dhcp":
        return _explain_dhcp(detail, name, display, target)
    if check == "uptime":
        return _explain_uptime(detail, name)
    return None


# --- helpers ------------------------------------------------------------------


def _display_label(display: str, target: str) -> str:
    d = display.strip() if isinstance(display, str) else ""
    t = target.strip() if isinstance(target, str) else ""
    return d if d and d != t else t


def _non_empty_str(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _as_int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _as_number(value: object) -> int | float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return value
    return None


def _str_list(value: object) -> list[str] | None:
    if not isinstance(value, (list, tuple)) or not value:
        return None
    out: list[str] = []
    for item in value:
        s = _non_empty_str(item)
        if s is None:
            return None
        out.append(s)
    return out


def _clean_date(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    m = _ISO_DATE_RE.match(value.strip())
    return m.group(1) if m else None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _computer(label: str) -> str:
    if _is_ip(label):
        return f"the computer at {label}"
    return f"the {label} computer"


def _computer_cap(label: str) -> str:
    if _is_ip(label):
        return f"The computer at {label}"
    return f"The {label} computer"


def _guest_phrases(guest: str) -> tuple[str, str]:
    """Return ``(article_phrase, short_name)`` without repeating ``VMID``."""
    if guest.upper().startswith("VMID ") and guest[5:].strip():
        num = guest[5:].strip()
        return f"computer {num}", f"computer {num}"
    if _is_ip(guest):
        return f"the computer at {guest}", guest
    return f"the {guest} computer", guest


def _human_duration(seconds: int) -> str:
    if seconds < 60:
        return "under a minute"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        d_unit = "day" if days == 1 else "days"
        if hours:
            h_unit = "hour" if hours == 1 else "hours"
            return f"{days} {d_unit} {hours} {h_unit}"
        return f"{days} {d_unit}"
    if hours:
        h_unit = "hour" if hours == 1 else "hours"
        if minutes:
            m_unit = "minute" if minutes == 1 else "minutes"
            return f"{hours} {h_unit} {minutes} {m_unit}"
        return f"{hours} {h_unit}"
    m_unit = "minute" if minutes == 1 else "minutes"
    return f"{minutes} {m_unit}"


# --- per-check templates ------------------------------------------------------


def _explain_cert(
    detail: Mapping[str, object], name: str, severity: Severity | None
) -> FindingGuidance | None:
    service = _non_empty_str(detail.get("server_name")) or name
    if not service:
        return None
    if detail.get("expired") is True:
        not_after = _clean_date(detail.get("not_after"))
        if not not_after:
            return None
        return FindingGuidance(
            why=(
                f"Since the certificate for {service} expired on {not_after}, "
                "visitors see security warnings and some apps will refuse to connect."
            ),
            action=(
                f"Ask whoever set up {service} to renew its certificate right away — "
                "it is usually a 10-minute job."
            ),
        )
    if detail.get("not_yet_valid") is True:
        not_before = _clean_date(detail.get("not_before"))
        if not not_before:
            return None
        return FindingGuidance(
            why=(
                f"Until {not_before}, browsers and apps will reject the certificate "
                f"for {service}, showing warnings or refusing to connect."
            ),
            action=(
                f"Ask whoever set up {service} to check its certificate dates and "
                "the computer's clock."
            ),
        )
    days = _as_int(detail.get("days_remaining"))
    not_after = _clean_date(detail.get("not_after"))
    if days is None or not not_after:
        return None
    if days < 0:
        return FindingGuidance(
            why=(
                f"Since the certificate for {service} expired on {not_after}, "
                "visitors see security warnings and some apps will refuse to connect."
            ),
            action=(
                f"Ask whoever set up {service} to renew its certificate right away — "
                "it is usually a 10-minute job."
            ),
        )
    why = (
        f"Once the certificate for {service} expires on {not_after}, visitors "
        "will see browser warnings and some things will stop connecting."
    )
    if days == 0:
        action = (
            f"Ask whoever set up {service} to renew its certificate today — "
            "it is usually a 10-minute job."
        )
    elif severity == Severity.CRIT or days <= 14:
        left = "1 day left" if days == 1 else f"{days} days left"
        action = (
            f"Ask whoever set up {service} to renew it this week ({left}) — "
            "it is usually a 10-minute job."
        )
    else:
        action = (
            f"Plan for whoever set up {service} to renew it before {not_after} "
            f"({days} days left) — it is usually a 10-minute job."
        )
    return FindingGuidance(why=why, action=action)


def _explain_disk(
    detail: Mapping[str, object], name: str, severity: Severity | None
) -> FindingGuidance | None:
    percent = _as_number(detail.get("percent"))
    if percent is None or percent < 0:
        return None
    pct = f"{percent}%"
    urgent = severity == Severity.CRIT or percent >= 95
    fullness = "almost out of room" if urgent else "running out of room"

    kind = detail.get("kind")
    if kind == "proxmox-storage":
        storage = _non_empty_str(detail.get("storage"))
        if not storage:
            return None
        if detail.get("shared") is True:
            why = (
                f"At {pct} full, '{storage}' is {fullness} — when shared storage "
                "fills up, backups fail and the computers using it can stall."
            )
            action = (
                f"Ask whoever looks after your computers to free up space on "
                f"'{storage}' right away or expand its capacity."
                if urgent
                else f"Ask whoever looks after your computers to clear old files from "
                f"'{storage}' or plan for more space soon."
            )
            return FindingGuidance(why=why, action=action)
        node = _non_empty_str(detail.get("node"))
        if not node:
            return None
        why = (
            f"At {pct} full, storage '{storage}' on {node} is {fullness}, which "
            "can slow down computers stored there and cause updates or backups to fail."
        )
        action = (
            f"Ask whoever looks after your computers to free up space on '{storage}' "
            f"on {node} right away or add a bigger drive."
            if urgent
            else f"Ask whoever looks after your computers to clear old files from "
            f"'{storage}' on {node} or plan for a bigger drive soon."
        )
        return FindingGuidance(why=why, action=action)

    if kind is not None:
        return None

    mount = _non_empty_str(detail.get("mount"))
    if not mount or not name:
        return None
    drive = (
        f"the main drive on {_computer(name)}"
        if mount == "/"
        else f"the {mount} drive on {_computer(name)}"
    )
    why = (
        f"At {pct} full, {drive} is {fullness}, which slows things down and "
        "causes updates and backups to fail."
    )
    action = (
        f"Ask whoever looks after your computers to free up space on {name} "
        "right away or plan for a bigger drive."
        if urgent
        else f"Ask whoever looks after your computers to clear old files on {name} "
        "or plan for a bigger drive soon."
    )
    return FindingGuidance(why=why, action=action)


def _explain_patches(detail: Mapping[str, object], name: str) -> FindingGuidance | None:
    security = _as_int(detail.get("security"))
    if security is None or security <= 0 or not name:
        return None
    updates = "1 security update" if security == 1 else f"{security} security updates"
    verb = "fixes" if security == 1 else "fix"
    return FindingGuidance(
        why=(
            f"{_computer_cap(name)} is missing {updates} that {verb} known "
            "security holes attackers look for."
        ),
        action=(
            f"Let {name} install its updates and restart at a convenient time, "
            "or ask whoever looks after your computers to run them."
        ),
    )


def _explain_backup(detail: Mapping[str, object], name: str) -> FindingGuidance | None:
    kind = detail.get("kind")
    if kind == "freshness":
        guest = _non_empty_str(detail.get("guest"))
        last_backup = _clean_date(detail.get("last_backup"))
        if not guest or not last_backup:
            return None
        phrase, short = _guest_phrases(guest)
        return FindingGuidance(
            why=f"If {phrase} died today, any work or changes since {last_backup} would be gone.",
            action=(
                "Check that the backup drive or storage is plugged in and not full, "
                f"or ask whoever looks after your computers to see why backups for {short} stopped."
            ),
        )
    if kind == "no-backup":
        guest = _non_empty_str(detail.get("guest"))
        if not guest:
            return None
        phrase, short = _guest_phrases(guest)
        if detail.get("covered_by_job") is True:
            return FindingGuidance(
                why=(
                    f"A backup schedule is supposed to include {phrase}, yet no backup "
                    "copy exists — if it died today, everything on it would be lost."
                ),
                action=(
                    "Check that the backup drive or storage is plugged in and not full, "
                    "or ask whoever looks after your computers to see why backups for "
                    f"{short} are not saving."
                ),
            )
        return FindingGuidance(
            why=(
                f"There is no backup copy of {phrase} at all, so if it failed or "
                "was erased, everything on it would be lost."
            ),
            action=(
                f"Ask whoever looks after your computers to add {short} to your "
                "backup schedule and run a first backup."
            ),
        )
    if kind == "no-scheduled-jobs":
        if not name:
            return None
        guests = _as_int(detail.get("guests"))
        jobs_defined = _as_int(detail.get("jobs_defined"))
        if jobs_defined is not None and jobs_defined > 0:
            if guests == 1:
                impact = "the 1 computer there is not getting new backups"
            elif guests is not None and guests > 1:
                impact = f"none of the {guests} computers there are getting new backups"
            else:
                impact = "none of the computers there are getting new backups"
            return FindingGuidance(
                why=f"All automatic backup schedules on {name} are turned off, so {impact}.",
                action=(
                    f"Ask whoever looks after your computers to check why the backup "
                    f"schedules on {name} were turned off and re-enable them."
                ),
            )
        if guests == 1:
            target_phrase = "1 computer"
        elif guests is not None and guests > 1:
            target_phrase = f"{guests} computers"
        else:
            target_phrase = "the computers there"
        return FindingGuidance(
            why=(
                f"No automatic backup schedule is set up on {name}, leaving "
                f"{target_phrase} unprotected if anything breaks."
            ),
            action=(
                f"Ask whoever looks after your computers to set up a regular "
                f"backup schedule for {name}."
            ),
        )
    if kind == "clock-skew":
        guest = _non_empty_str(detail.get("guest"))
        if not guest:
            return None
        phrase, short = _guest_phrases(guest)
        skew = detail.get("clock_skew")
        future_date = (
            _clean_date(skew.get("newest_future_archive")) if isinstance(skew, Mapping) else None
        )
        date_clause = f" ({future_date})" if future_date else ""
        return FindingGuidance(
            why=(
                f"The only backups found for {phrase} are stamped with a future "
                f"date{date_clause}, so there is no way to be sure you have a recent "
                "copy if it fails."
            ),
            action=(
                "Ask whoever looks after your computers to fix the clock on the "
                f"backup server and run a fresh backup of {short}."
            ),
        )
    return None


def _explain_dns(detail: Mapping[str, object], name: str) -> FindingGuidance | None:
    dns_name = _non_empty_str(detail.get("name")) or name
    if not dns_name:
        return None
    error = _non_empty_str(detail.get("error"))
    if error is not None:
        return FindingGuidance(
            why=(
                f"Computers on your network cannot look up the address for {dns_name}, "
                "so apps or bookmarks using that name will fail to connect."
            ),
            action=(
                f"If you still use {dns_name}, ask whoever looks after your network "
                "to check its name setup; if it was retired, you don't need to do anything today."
            ),
        )
    resolved = _str_list(detail.get("resolved"))
    expected = _str_list(detail.get("expected"))
    if not resolved or not expected:
        return None
    return FindingGuidance(
        why=(
            f"The name {dns_name} currently points to {', '.join(resolved)} instead of "
            f"{', '.join(expected)}, so people or apps could connect to the wrong computer."
        ),
        action=(
            f"Ask whoever looks after your network to check whether {dns_name} "
            "moved to a new address or its name setup needs fixing."
        ),
    )


def _explain_dhcp(
    detail: Mapping[str, object], name: str, display: str, target: str
) -> FindingGuidance | None:
    kind = detail.get("kind")
    if kind == "mac-conflict":
        d = _non_empty_str(display)
        t = _non_empty_str(target)
        if d and t and d != t:
            addr_label = f"{d} ({t})"
        else:
            addr_label = d or t or ""
        if not addr_label:
            return None
        return FindingGuidance(
            why=(
                f"Two different devices appeared at {addr_label}, which can make them "
                "fight over one address and randomly lose network access."
            ),
            action=(
                f"If you recently swapped out the hardware at {addr_label}, you don't "
                "need to do anything today; otherwise ask whoever looks after your "
                "network to check for an address clash."
            ),
        )
    if kind == "pool-usage":
        percent = _as_number(detail.get("percent"))
        net = name or (_non_empty_str(target) or "")
        if percent is None or percent < 0 or not net:
            return None
        pct = f"{percent}%"
        return FindingGuidance(
            why=(
                f"The network {net} is using {pct} of its addresses, so new phones, "
                "laptops, or equipment may not be able to connect once it fills up."
            ),
            action=(
                "Ask whoever looks after your network to clear out unused addresses "
                f"or widen the pool on {net} before it runs out."
            ),
        )
    return None


def _explain_uptime(detail: Mapping[str, object], name: str) -> FindingGuidance | None:
    uptime_seconds = _as_number(detail.get("uptime_seconds"))
    if uptime_seconds is None or uptime_seconds < 0 or not name:
        return None
    dur = _human_duration(int(uptime_seconds))
    if detail.get("previous_uptime_seconds") is not None:
        return FindingGuidance(
            why=(
                f"{_computer_cap(name)} restarted since the last check (up for {dur} now), "
                "which could be a routine update or an unexpected crash or power cut."
            ),
            action=(
                f"If you expected a restart, you don't need to do anything today; if {name} "
                "keeps restarting on its own, ask whoever looks after your computers to check why."
            ),
        )
    return FindingGuidance(
        why=(
            f"{_computer_cap(name)} started up only {dur} ago, which may mean it "
            "restarted unexpectedly."
        ),
        action=(
            f"If you know why {name} restarted, you don't need to do anything today; "
            "otherwise keep an eye out in case it happens again and ask whoever looks "
            "after your computers to check it."
        ),
    )
