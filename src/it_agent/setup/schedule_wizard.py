"""Plain-language weekly summary scheduling: ``it-agent setup schedule digest``.

Walks a non-technical operator through turning on, changing, or turning off
an automatic weekly health summary, using everyday words throughout.

Safety invariants:
* Checks whether user scheduling is available before asking questions or
  writing anything. If unavailable, explains plainly and gives the one-line
  manual command (``it-agent monitor digest``).
* Always uses one fixed schedule pair so re-running never stacks duplicates.
* If a schedule already exists, displays it in plain words and offers
  keep / change / turn off. Choosing keep touches nothing.
* Any failure after writing files rolls back completely (removing new files
  or restoring prior files) before showing a plain error.
* If no health checks have ever run yet, says so honestly without blocking.
* Every session outcome is recorded in the audit log.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.setup.schedule_ops import (
    DAY_NAMES,
    SERVICE_UNIT,
    TIMER_UNIT,
    DigestSchedule,
    ScheduleOps,
    SystemScheduleOps,
    describe_schedule,
    describe_time,
    digests_dir_for,
    disable_timer,
    enable_timer,
    parse_timer_schedule,
    reload_units,
    render_service_unit,
    render_timer_unit,
    restart_timer,
    timer_is_enabled,
    timer_is_listed,
    user_manager_available,
)

_MAX_INVALID_ATTEMPTS = 2
_QUIT = {"q", "quit", "exit"}

PRESET_SCHEDULES: tuple[DigestSchedule, ...] = (
    DigestSchedule(day=0, hour=8),  # Monday 8:00 in the morning
    DigestSchedule(day=4, hour=8),  # Friday 8:00 in the morning
    DigestSchedule(day=6, hour=18),  # Sunday 6:00 in the evening
)

_CUSTOM_HOURS: tuple[int, ...] = (7, 8, 9, 12, 17, 18, 20)

_DAY_INPUT_MAP: dict[str, int] = {
    **{str(i + 1): i for i in range(7)},
    **{name.lower(): i for i, name in enumerate(DAY_NAMES)},
    **{name[:3].lower(): i for i, name in enumerate(DAY_NAMES)},
}

_AMPM_RE = re.compile(r"^(\d{1,2})(?::00)?\s*(am|pm)$", re.IGNORECASE)
_H24_RE = re.compile(r"^(\d{1,2}):00$")

# -- operator-facing wording (plain English only; scanned for jargon) --------

_OPENING = (
    "Once a week, I'll write a summary of what the health checks found across your network.",
    "Each summary lands in a file you can open and read whenever you like.",
)

_NO_RUNS_NOTE = (
    "Note: no health checks have run on this computer yet, so the summaries "
    "will only have something to say once the health checks have run at least once."
)

_UNAVAILABLE = (
    "Automatic scheduling isn't available in this login session on this computer, "
    "so I can't turn on a weekly schedule here.\n"
    "Whenever you want a summary, run `it-agent monitor digest` by hand."
)

_EXISTING_RUNNING = "Your weekly summary runs {schedule}."
_EXISTING_PAUSED = "A weekly summary schedule is saved for {schedule}, though it is paused."
_EXISTING_CUSTOM = "A weekly summary schedule is already set up on this computer."
_EXISTING_FOLDER = "Summaries are saved in: {folder}"
_EXISTING_MENU = (
    "What would you like to do?\n"
    "  1. Keep this schedule\n"
    "  2. Change the day or time\n"
    "  3. Turn off the weekly summary\n"
    "Enter 1, 2, or 3 (or 'q' to stop).\n> "
)
_EXISTING_BAD = "Please enter 1 to keep it, 2 to change it, or 3 to turn it off (or 'q' to stop)."
_KEPT_NAMED = "Okay — keeping your weekly summary schedule ({schedule}). Nothing was changed."
_KEPT_PLAIN = "Okay — keeping your current weekly summary schedule. Nothing was changed."

_WHEN_HEADER = "When would you like your weekly summary?"
_WHEN_OTHER = "  4. Pick a different day and time"
_WHEN_PROMPT = "Enter 1, 2, 3, or 4 (or 'q' to stop).\n> "
_WHEN_BAD = "Please enter 1, 2, 3, or 4 (or 'q' to stop)."

_DAY_HEADER = "Which day of the week?"
_DAY_PROMPT = "Enter 1 through 7, or type the day name (or 'q' to stop).\n> "
_DAY_BAD = "Please enter a number from 1 to 7, or a day like Monday or Friday (or 'q' to stop)."

_HOUR_HEADER = "What time of day on {day_name}?"
_HOUR_PROMPT = "Enter 1 through 7, or type an hour like '10am' or '3pm' (or 'q' to stop).\n> "
_HOUR_BAD = "Please enter 1 through 7, or an hour like '10am', '3pm', or '14:00' (or 'q' to stop)."

_TOO_MANY_INVALID = (
    "No problem — we can stop here for now. Nothing was changed, and you can "
    "run `it-agent setup schedule digest` again whenever you're ready."
)
_STOPPED = "Stopped — nothing was changed."

_ENABLE_FAILED = (
    "I couldn't turn on the weekly schedule on this computer, so I cleaned up "
    "everything I wrote and left nothing half-finished.\n"
    "Whenever you want a summary, you can run `it-agent monitor digest` by hand."
)
_CHANGE_FAILED = (
    "I couldn't apply the new schedule on this computer, so I put your previous "
    "schedule back the way it was.\n"
    "Whenever you want a summary, you can run `it-agent monitor digest` by hand."
)
_DISABLE_FAILED = (
    "I ran into a problem turning off the weekly schedule on this computer, "
    "so I couldn't confirm it was fully removed. Please check again shortly."
)

_SCHEDULED_OK = "All set! Your weekly summary will run {schedule}."
_CHANGED_OK = "Updated! Your weekly summary now runs {schedule}."
_LANDING_INFO = (
    "Each summary will appear in:\n"
    "  {folder}\n"
    "Files are named by date, like digest-2026-12-14.md.\n"
    "Run `it-agent setup schedule digest` again any time to change the time or turn it off."
)
_DISABLED_OK = (
    "Turned off! Your weekly summary schedule has been stopped and its schedule "
    "files have been removed.\n"
    "Any summaries already saved in {folder} were left untouched.\n"
    "You can run `it-agent monitor digest` by hand any time, or run "
    "`it-agent setup schedule digest` again to turn it back on."
)


@dataclass(frozen=True)
class ScheduleSetupResult:
    """Outcome of one ``setup schedule digest`` session."""

    active: bool
    status: str
    digests_dir: Path
    schedule: DigestSchedule | None = None


def parse_day_choice(raw: str) -> int | None:
    """Parse a guided day-of-week choice (1..7 or day name)."""
    return _DAY_INPUT_MAP.get(raw.strip().lower())


def parse_hour_choice(raw: str) -> int | None:
    """Parse a guided hour choice (menu 1..7, noon/midnight, am/pm, or HH:00)."""
    text = raw.strip().lower()
    if not text:
        return None
    if text in ("1", "2", "3", "4", "5", "6", "7"):
        return _CUSTOM_HOURS[int(text) - 1]
    if text == "noon":
        return 12
    if text == "midnight":
        return 0
    m = _AMPM_RE.match(text)
    if m:
        hour = int(m.group(1))
        period = m.group(2).lower()
        if not 1 <= hour <= 12:
            return None
        if period == "am":
            return 0 if hour == 12 else hour
        return 12 if hour == 12 else hour + 12
    m24 = _H24_RE.match(text)
    if m24:
        hour = int(m24.group(1))
        return hour if 0 <= hour <= 23 else None
    return None


class DigestScheduleWizard:
    """Interactive plain-language wizard for weekly digest scheduling."""

    def __init__(
        self,
        *,
        home: Path,
        audit: AuditLog,
        actor: str,
        reason: str = "scheduling weekly health summary",
        ops: ScheduleOps | None = None,
        ask: Callable[[str], str] | None = None,
        say: Callable[[str], None] = print,
    ):
        self._home = home
        self._digests_dir = digests_dir_for(home)
        self._audit_log = audit
        self._actor = actor
        self._reason = reason
        self._ops: ScheduleOps = ops or SystemScheduleOps()
        self._ask_fn = ask or input
        self._say = say

    # -- helpers -------------------------------------------------------------

    def _prompt(self, text: str) -> str | None:
        try:
            return self._ask_fn(text).strip()
        except (EOFError, KeyboardInterrupt):
            return None

    def _audit(self, result: str, *, schedule: DigestSchedule | None = None) -> None:
        details: dict[str, str] = {}
        if schedule is not None:
            details["schedule"] = describe_schedule(schedule)
        self._audit_log.append(
            actor=self._actor,
            action="setup_schedule_digest",
            tier=1,
            target="digest_schedule",
            reason=self._reason,
            result=result,
            details=details,
        )

    def _cancel(
        self, *, active: bool, schedule: DigestSchedule | None = None
    ) -> ScheduleSetupResult:
        self._say(_STOPPED)
        self._audit("cancelled", schedule=schedule)
        return ScheduleSetupResult(
            active=active,
            status="cancelled",
            digests_dir=self._digests_dir,
            schedule=schedule,
        )

    def _invalid_stop(
        self, *, active: bool, schedule: DigestSchedule | None = None
    ) -> ScheduleSetupResult:
        self._say(_TOO_MANY_INVALID)
        self._audit("stopped:invalid_input", schedule=schedule)
        return ScheduleSetupResult(
            active=active,
            status="invalid_input",
            digests_dir=self._digests_dir,
            schedule=schedule,
        )

    def _note_if_no_monitor_runs(self) -> None:
        if not self._ops.has_monitor_runs(self._home):
            self._say(_NO_RUNS_NOTE)

    # -- guided schedule selection ------------------------------------------

    def _ask_custom_schedule(
        self, *, active: bool, current: DigestSchedule | None
    ) -> tuple[DigestSchedule | None, ScheduleSetupResult | None]:
        day_lines = [_DAY_HEADER] + [f"  {i + 1}. {name}" for i, name in enumerate(DAY_NAMES)]
        self._say("\n".join(day_lines))
        bad_day = 0
        day: int | None = None
        while day is None:
            ans = self._prompt(_DAY_PROMPT)
            if ans is None or ans.lower() in _QUIT:
                return None, self._cancel(active=active, schedule=current)
            parsed_day = parse_day_choice(ans)
            if parsed_day is not None:
                day = parsed_day
                break
            bad_day += 1
            if bad_day >= _MAX_INVALID_ATTEMPTS:
                return None, self._invalid_stop(active=active, schedule=current)
            self._say(_DAY_BAD)

        hour_lines = [_HOUR_HEADER.format(day_name=DAY_NAMES[day])] + [
            f"  {i + 1}. {describe_time(h)}" for i, h in enumerate(_CUSTOM_HOURS)
        ]
        self._say("\n".join(hour_lines))
        bad_hour = 0
        while True:
            ans = self._prompt(_HOUR_PROMPT)
            if ans is None or ans.lower() in _QUIT:
                return None, self._cancel(active=active, schedule=current)
            parsed_hour = parse_hour_choice(ans)
            if parsed_hour is not None:
                return DigestSchedule(day=day, hour=parsed_hour), None
            bad_hour += 1
            if bad_hour >= _MAX_INVALID_ATTEMPTS:
                return None, self._invalid_stop(active=active, schedule=current)
            self._say(_HOUR_BAD)

    def _ask_schedule(
        self, *, active: bool = False, current: DigestSchedule | None = None
    ) -> tuple[DigestSchedule | None, ScheduleSetupResult | None]:
        menu_lines = [_WHEN_HEADER]
        for idx, preset in enumerate(PRESET_SCHEDULES, start=1):
            label = describe_schedule(preset)
            menu_lines.append(f"  {idx}. {label[0].upper()}{label[1:]}")
        menu_lines.append(_WHEN_OTHER)
        self._say("\n".join(menu_lines))

        bad = 0
        while True:
            ans = self._prompt(_WHEN_PROMPT)
            if ans is None or ans.lower() in _QUIT:
                return None, self._cancel(active=active, schedule=current)
            if ans in ("1", "2", "3"):
                return PRESET_SCHEDULES[int(ans) - 1], None
            if ans == "4":
                return self._ask_custom_schedule(active=active, current=current)
            bad += 1
            if bad >= _MAX_INVALID_ATTEMPTS:
                return None, self._invalid_stop(active=active, schedule=current)
            self._say(_WHEN_BAD)

    # -- apply / rollback / turn off ----------------------------------------

    def _rollback(
        self,
        *,
        replacing: bool,
        prev_service: str | None,
        prev_timer: str | None,
        was_enabled: bool,
        may_have_enabled: bool,
    ) -> None:
        if replacing:
            try:
                if prev_service is not None:
                    self._ops.write_unit(SERVICE_UNIT, prev_service)
                else:
                    self._ops.remove_unit(SERVICE_UNIT)
                if prev_timer is not None:
                    self._ops.write_unit(TIMER_UNIT, prev_timer)
                else:
                    self._ops.remove_unit(TIMER_UNIT)
            except OSError:
                pass
            reload_units(self._ops)
            if was_enabled:
                enable_timer(self._ops)
                restart_timer(self._ops)
            return

        if may_have_enabled:
            disable_timer(self._ops)
        try:
            self._ops.remove_unit(TIMER_UNIT)
        except OSError:
            pass
        try:
            self._ops.remove_unit(SERVICE_UNIT)
        except OSError:
            pass
        reload_units(self._ops)

    def _apply_schedule(
        self,
        schedule: DigestSchedule,
        *,
        replacing: bool,
        prev_service: str | None,
        prev_timer: str | None,
        was_enabled: bool,
        prev_schedule: DigestSchedule | None,
    ) -> ScheduleSetupResult:
        entrypoint = self._ops.resolve_entrypoint()
        service_text = render_service_unit(entrypoint, self._home)
        timer_text = render_timer_unit(schedule)

        try:
            self._ops.write_unit(SERVICE_UNIT, service_text)
            self._ops.write_unit(TIMER_UNIT, timer_text)
        except OSError:
            self._rollback(
                replacing=replacing,
                prev_service=prev_service,
                prev_timer=prev_timer,
                was_enabled=was_enabled,
                may_have_enabled=False,
            )
            self._say(_CHANGE_FAILED if replacing else _ENABLE_FAILED)
            self._audit("error:write_failed", schedule=schedule)
            return ScheduleSetupResult(
                active=was_enabled if replacing else False,
                status="write_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule if replacing else None,
            )

        if reload_units(self._ops).returncode != 0:
            self._rollback(
                replacing=replacing,
                prev_service=prev_service,
                prev_timer=prev_timer,
                was_enabled=was_enabled,
                may_have_enabled=False,
            )
            self._say(_CHANGE_FAILED if replacing else _ENABLE_FAILED)
            self._audit("error:enable_failed", schedule=schedule)
            return ScheduleSetupResult(
                active=was_enabled if replacing else False,
                status="enable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule if replacing else None,
            )

        if enable_timer(self._ops).returncode != 0:
            self._rollback(
                replacing=replacing,
                prev_service=prev_service,
                prev_timer=prev_timer,
                was_enabled=was_enabled,
                may_have_enabled=True,
            )
            self._say(_CHANGE_FAILED if replacing else _ENABLE_FAILED)
            self._audit("error:enable_failed", schedule=schedule)
            return ScheduleSetupResult(
                active=was_enabled if replacing else False,
                status="enable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule if replacing else None,
            )

        if replacing and was_enabled and restart_timer(self._ops).returncode != 0:
            self._rollback(
                replacing=True,
                prev_service=prev_service,
                prev_timer=prev_timer,
                was_enabled=was_enabled,
                may_have_enabled=True,
            )
            self._say(_CHANGE_FAILED)
            self._audit("error:enable_failed", schedule=schedule)
            return ScheduleSetupResult(
                active=was_enabled,
                status="enable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule,
            )

        if not (timer_is_enabled(self._ops) and timer_is_listed(self._ops)):
            self._rollback(
                replacing=replacing,
                prev_service=prev_service,
                prev_timer=prev_timer,
                was_enabled=was_enabled,
                may_have_enabled=True,
            )
            self._say(_CHANGE_FAILED if replacing else _ENABLE_FAILED)
            self._audit("error:verify_failed", schedule=schedule)
            return ScheduleSetupResult(
                active=was_enabled if replacing else False,
                status="verify_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule if replacing else None,
            )

        try:
            self._ops.ensure_dir(self._digests_dir)
        except OSError:
            pass

        status = "changed" if replacing else "scheduled"
        self._audit(f"ok:{status}", schedule=schedule)
        headline = _CHANGED_OK if replacing else _SCHEDULED_OK
        self._say(headline.format(schedule=describe_schedule(schedule)))
        self._say(_LANDING_INFO.format(folder=self._digests_dir))
        return ScheduleSetupResult(
            active=True,
            status=status,
            digests_dir=self._digests_dir,
            schedule=schedule,
        )

    def _turn_off(
        self, *, was_enabled: bool, prev_schedule: DigestSchedule | None
    ) -> ScheduleSetupResult:
        if disable_timer(self._ops).returncode != 0:
            self._say(_DISABLE_FAILED)
            self._audit("error:disable_failed", schedule=prev_schedule)
            return ScheduleSetupResult(
                active=was_enabled,
                status="disable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule,
            )

        try:
            self._ops.remove_unit(TIMER_UNIT)
            self._ops.remove_unit(SERVICE_UNIT)
        except OSError:
            self._say(_DISABLE_FAILED)
            self._audit("error:disable_failed", schedule=prev_schedule)
            return ScheduleSetupResult(
                active=was_enabled,
                status="disable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule,
            )

        if reload_units(self._ops).returncode != 0:
            self._say(_DISABLE_FAILED)
            self._audit("error:disable_failed", schedule=prev_schedule)
            return ScheduleSetupResult(
                active=False,
                status="disable_failed",
                digests_dir=self._digests_dir,
                schedule=None,
            )

        still_present = (
            self._ops.read_unit(TIMER_UNIT) is not None
            or self._ops.read_unit(SERVICE_UNIT) is not None
            or timer_is_enabled(self._ops)
            or timer_is_listed(self._ops)
        )
        if still_present:
            self._say(_DISABLE_FAILED)
            self._audit("error:disable_failed", schedule=prev_schedule)
            return ScheduleSetupResult(
                active=True,
                status="disable_failed",
                digests_dir=self._digests_dir,
                schedule=prev_schedule,
            )

        self._audit("ok:disabled", schedule=prev_schedule)
        self._say(_DISABLED_OK.format(folder=self._digests_dir))
        return ScheduleSetupResult(
            active=False,
            status="disabled",
            digests_dir=self._digests_dir,
            schedule=None,
        )

    # -- existing schedule handling -----------------------------------------

    def _handle_existing(
        self, existing_timer: str, existing_service: str | None
    ) -> ScheduleSetupResult:
        existing_schedule = parse_timer_schedule(existing_timer)
        was_enabled = timer_is_enabled(self._ops)

        if existing_schedule is not None:
            desc = describe_schedule(existing_schedule)
            if was_enabled:
                self._say(_EXISTING_RUNNING.format(schedule=desc))
            else:
                self._say(_EXISTING_PAUSED.format(schedule=desc))
        else:
            self._say(_EXISTING_CUSTOM)
        self._say(_EXISTING_FOLDER.format(folder=self._digests_dir))

        bad = 0
        while True:
            ans = self._prompt(_EXISTING_MENU)
            if ans is None or ans.lower() in _QUIT:
                return self._cancel(active=was_enabled, schedule=existing_schedule)
            low = ans.lower()
            if low in ("1", "keep"):
                if existing_schedule is not None:
                    self._say(_KEPT_NAMED.format(schedule=describe_schedule(existing_schedule)))
                else:
                    self._say(_KEPT_PLAIN)
                self._audit("ok:kept", schedule=existing_schedule)
                return ScheduleSetupResult(
                    active=was_enabled,
                    status="kept",
                    digests_dir=self._digests_dir,
                    schedule=existing_schedule,
                )
            if low in ("2", "change"):
                self._note_if_no_monitor_runs()
                new_schedule, early = self._ask_schedule(
                    active=was_enabled, current=existing_schedule
                )
                if early is not None or new_schedule is None:
                    return early or self._cancel(active=was_enabled, schedule=existing_schedule)
                return self._apply_schedule(
                    new_schedule,
                    replacing=True,
                    prev_service=existing_service,
                    prev_timer=existing_timer,
                    was_enabled=was_enabled,
                    prev_schedule=existing_schedule,
                )
            if low in ("3", "turn off", "off"):
                return self._turn_off(was_enabled=was_enabled, prev_schedule=existing_schedule)
            bad += 1
            if bad >= _MAX_INVALID_ATTEMPTS:
                return self._invalid_stop(active=was_enabled, schedule=existing_schedule)
            self._say(_EXISTING_BAD)

    # -- main entry point ----------------------------------------------------

    def run(self) -> ScheduleSetupResult:
        """Run one interactive weekly-summary scheduling session."""
        self._audit("started")

        if not user_manager_available(self._ops):
            self._say(_UNAVAILABLE)
            self._audit("error:unavailable")
            return ScheduleSetupResult(
                active=False,
                status="unavailable",
                digests_dir=self._digests_dir,
            )

        existing_timer = self._ops.read_unit(TIMER_UNIT)
        if existing_timer is not None:
            existing_service = self._ops.read_unit(SERVICE_UNIT)
            return self._handle_existing(existing_timer, existing_service)

        for line in _OPENING:
            self._say(line)

        self._note_if_no_monitor_runs()

        schedule, early = self._ask_schedule()
        if early is not None or schedule is None:
            return early or self._cancel(active=False)

        return self._apply_schedule(
            schedule,
            replacing=False,
            prev_service=None,
            prev_timer=None,
            was_enabled=False,
            prev_schedule=None,
        )
