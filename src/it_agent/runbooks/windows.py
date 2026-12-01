"""Maintenance-window enforcement against ``profile.ops.maintenance_windows``.

Non-urgent changes must run inside a configured maintenance window. If no
windows are configured in the profile, changes are allowed with an explicit
note. Overnight windows (e.g. ``Sat 23:00-03:00``) wrap cleanly across
midnight into the next day.
"""

from __future__ import annotations

from datetime import UTC, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from it_agent.profile.models import MaintenanceWindow, Profile
from it_agent.runbooks.model import WindowCheck

_DAY_INDEX: dict[str, int] = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tues": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thur": 3,
    "thurs": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}


def _parse_clock(raw: str) -> time:
    hh, mm = raw.split(":")
    return time(int(hh), int(mm))


def _window_days(days: list[str]) -> set[int]:
    if not days:
        return set(range(7))
    out: set[int] = set()
    for d in days:
        low = d.strip().lower()
        if low in ("daily", "everyday", "all", "*"):
            return set(range(7))
        if low in ("weekday", "weekdays"):
            out.update(range(5))
        elif low in ("weekend", "weekends"):
            out.update({5, 6})
        elif low in _DAY_INDEX:
            out.add(_DAY_INDEX[low])
    return out


def _zone(name: str) -> ZoneInfo:
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        return ZoneInfo("UTC")


def _in_window(win: MaintenanceWindow, now: datetime) -> bool:
    tz = _zone(win.timezone)
    local = now.astimezone(tz)
    start_t = _parse_clock(win.start)
    end_t = _parse_clock(win.end)
    days = _window_days(win.days)
    if not days:
        return False

    cur_t = local.time().replace(tzinfo=None)
    today = local.weekday()
    if start_t < end_t:
        return today in days and start_t <= cur_t < end_t
    if start_t > end_t:
        # Overnight window: started today at/after start_t, or started yesterday and before end_t.
        yesterday = (today - 1) % 7
        return (today in days and cur_t >= start_t) or (yesterday in days and cur_t < end_t)
    # start == end -> whole 24h on listed days
    return today in days


def _next_opening(win: MaintenanceWindow, now: datetime) -> datetime | None:
    tz = _zone(win.timezone)
    local = now.astimezone(tz)
    start_t = _parse_clock(win.start)
    days = _window_days(win.days)
    if not days:
        return None
    for offset in range(8):
        cand_date = (local + timedelta(days=offset)).date()
        if cand_date.weekday() not in days:
            continue
        cand = datetime.combine(cand_date, start_t, tzinfo=tz)
        if cand > local:
            return cand
    return None


def _describe_window(win: MaintenanceWindow) -> str:
    days = ",".join(win.days) if win.days else "daily"
    return f"{win.id} ({days} {win.start}-{win.end} {win.timezone})"


def check_maintenance_window(
    profile: Profile,
    *,
    now: datetime | None = None,
    urgent: bool = False,
    respects_window: bool = True,
) -> WindowCheck:
    """Check whether a change is permitted right now under the profile's windows."""
    ts = now if now is not None else datetime.now(UTC)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)

    windows = profile.ops.maintenance_windows
    if not windows:
        return WindowCheck(
            allowed=True,
            in_window=True,
            has_windows=False,
            urgent=urgent,
            reason="no maintenance windows configured in profile",
        )

    for win in windows:
        if _in_window(win, ts):
            desc = _describe_window(win)
            return WindowCheck(
                allowed=True,
                in_window=True,
                has_windows=True,
                urgent=urgent,
                active_window=desc,
                reason=f"inside maintenance window {desc}",
            )

    next_candidates = []
    for win in windows:
        nxt = _next_opening(win, ts)
        if nxt is not None:
            next_candidates.append((nxt.astimezone(UTC), nxt, win))
    next_str: str | None = None
    if next_candidates:
        next_candidates.sort(key=lambda item: item[0])
        _, nxt_local, nxt_win = next_candidates[0]
        next_str = f"{nxt_local.strftime('%Y-%m-%d %H:%M %Z')} ({nxt_win.id})"

    if not respects_window:
        return WindowCheck(
            allowed=True,
            in_window=False,
            has_windows=True,
            urgent=urgent,
            next_window=next_str,
            reason="outside maintenance window, but this runbook does not require one",
        )

    if urgent:
        return WindowCheck(
            allowed=True,
            in_window=False,
            has_windows=True,
            urgent=True,
            next_window=next_str,
            reason="outside maintenance window — allowed via explicit --urgent override",
        )

    msg = "outside configured maintenance windows"
    if next_str:
        msg += f" (next window: {next_str})"
    msg += "; wait for a window or re-plan with --urgent"
    return WindowCheck(
        allowed=False,
        in_window=False,
        has_windows=True,
        urgent=False,
        next_window=next_str,
        reason=msg,
    )
