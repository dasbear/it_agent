"""Unit, Rob-persona, unit-content, rollback, and jargon-scan tests for
``it-agent setup schedule digest``."""

from __future__ import annotations

import ast
import stat
from pathlib import Path

import pytest

from it_agent.audit import AuditLog
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import SweepResult
from it_agent.monitor.store import MonitorStore
from it_agent.setup import (
    SERVICE_UNIT,
    TIMER_UNIT,
    CommandOutcome,
    DigestSchedule,
    DigestScheduleWizard,
    SystemScheduleOps,
    describe_schedule,
    parse_timer_schedule,
    render_service_unit,
    render_timer_unit,
)
from it_agent.setup.schedule_ops import check_prior_monitor_runs


class FakeScheduleOps:
    """Fully faked ops seam backed by a temp unit directory — never touches real systemd."""

    def __init__(
        self,
        unit_dir: Path,
        *,
        entrypoint: tuple[str, ...] = ("/opt/it-agent/bin/it-agent",),
        systemctl_present: bool = True,
        manager_reachable: bool = True,
        fail_on: set[str] | None = None,
        write_fail_on: set[str] | None = None,
        verify_enabled_override: bool | None = None,
        verify_listed_override: bool | None = None,
        prior_runs: bool | None = None,
    ):
        self._unit_dir = unit_dir
        self._entrypoint = entrypoint
        self.systemctl_present = systemctl_present
        self.manager_reachable = manager_reachable
        self.fail_on: set[str] = set(fail_on or ())
        self.write_fail_on: set[str] = set(write_fail_on or ())
        self.verify_enabled_override = verify_enabled_override
        self.verify_listed_override = verify_listed_override
        self.prior_runs = prior_runs

        self.enabled_timers: set[str] = set()
        self.active_timers: set[str] = set()
        self.systemctl_calls: list[tuple[str, ...]] = []
        self.write_calls: list[str] = []
        self.remove_calls: list[str] = []
        self.ensure_dir_calls: list[Path] = []
        self._real = SystemScheduleOps(unit_dir=unit_dir)

    @property
    def unit_dir(self) -> Path:
        return self._unit_dir

    def has_systemctl(self) -> bool:
        return self.systemctl_present

    def run_systemctl(self, *args: str) -> CommandOutcome:
        self.systemctl_calls.append(args)
        if not self.systemctl_present:
            return CommandOutcome(returncode=127, stderr="not found")
        if not self.manager_reachable:
            return CommandOutcome(returncode=1, stderr="Failed to connect to bus")
        verb = args[0] if args else ""
        if verb in self.fail_on:
            return CommandOutcome(returncode=1, stderr=f"simulated {verb} failure")

        if verb == "daemon-reload":
            return CommandOutcome(returncode=0)

        if verb == "enable":
            unit = args[-1]
            if not (self._unit_dir / unit).is_file():
                return CommandOutcome(returncode=1, stderr="unit file missing")
            self.enabled_timers.add(unit)
            if "--now" in args:
                self.active_timers.add(unit)
            return CommandOutcome(returncode=0)

        if verb == "restart":
            unit = args[-1]
            if not (self._unit_dir / unit).is_file():
                return CommandOutcome(returncode=1, stderr="unit file missing")
            self.active_timers.add(unit)
            return CommandOutcome(returncode=0)

        if verb == "disable":
            unit = args[-1]
            self.enabled_timers.discard(unit)
            if "--now" in args:
                self.active_timers.discard(unit)
            return CommandOutcome(returncode=0)

        if verb == "is-enabled":
            unit = args[-1]
            if self.verify_enabled_override is not None:
                return (
                    CommandOutcome(returncode=0, stdout="enabled\n")
                    if self.verify_enabled_override
                    else CommandOutcome(returncode=1, stdout="disabled\n")
                )
            if unit in self.enabled_timers:
                return CommandOutcome(returncode=0, stdout="enabled\n")
            return CommandOutcome(returncode=1, stdout="disabled\n")

        if verb == "list-timers":
            if self.verify_listed_override is not None and len(args) > 2:
                if self.verify_listed_override:
                    return CommandOutcome(returncode=0, stdout=f"NEXT ... {TIMER_UNIT}\n")
                return CommandOutcome(returncode=0, stdout="0 timers listed.\n")
            if len(args) > 2:
                unit = args[-1]
                if unit in self.active_timers:
                    return CommandOutcome(returncode=0, stdout=f"NEXT ... {unit}\n")
                return CommandOutcome(returncode=0, stdout="0 timers listed.\n")
            lines = [f"NEXT ... {u}" for u in sorted(self.active_timers)]
            return CommandOutcome(returncode=0, stdout="\n".join(lines) + "\n")

        return CommandOutcome(returncode=1, stderr=f"unexpected verb: {verb}")

    def resolve_entrypoint(self) -> tuple[str, ...]:
        return self._entrypoint

    def read_unit(self, name: str) -> str | None:
        return self._real.read_unit(name)

    def write_unit(self, name: str, content: str) -> None:
        self.write_calls.append(name)
        if name in self.write_fail_on:
            raise OSError(f"simulated write failure on {name}")
        self._real.write_unit(name, content)

    def remove_unit(self, name: str) -> None:
        self.remove_calls.append(name)
        self._real.remove_unit(name)

    def ensure_dir(self, path: Path) -> None:
        self.ensure_dir_calls.append(path)
        self._real.ensure_dir(path)

    def has_monitor_runs(self, home: Path) -> bool:
        if self.prior_runs is not None:
            return self.prior_runs
        return check_prior_monitor_runs(home)


class RobSchedule:
    """Drives ``DigestScheduleWizard`` with scripted answers and keeps the full transcript."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        answers: list[str],
        ops: FakeScheduleOps | None = None,
        home: Path | None = None,
    ):
        self.home = home or (tmp_path / "agent-home")
        self.home.mkdir(parents=True, exist_ok=True)
        self.unit_dir = tmp_path / "systemd-user"
        self.audit_path = self.home / "audit.db"
        self.audit = AuditLog(self.audit_path)
        self.ops = ops if ops is not None else FakeScheduleOps(self.unit_dir)
        self.answers = list(answers)
        self.transcript: list[str] = []
        self.wizard = DigestScheduleWizard(
            home=self.home,
            audit=self.audit,
            actor="cli:rob",
            reason="scheduling weekly health summary",
            ops=self.ops,
            ask=self._ask,
            say=self.transcript.append,
        )

    def _ask(self, prompt: str) -> str:
        self.transcript.append(prompt)
        assert self.answers, f"Rob ran out of answers at: {prompt!r}"
        return self.answers.pop(0)

    def run(self):
        try:
            res = self.wizard.run()
        finally:
            self.audit.close()
        assert self.answers == [], f"unspent answers: {self.answers}"
        return res

    @property
    def text(self) -> str:
        return "\n".join(self.transcript)

    def audit_entries(self):
        with AuditLog(self.audit_path) as log:
            assert log.verify().ok
            return log.entries()


def seed_monitor_run(home: Path) -> None:
    with MonitorStore(home / "inventory.db") as mstore:
        mstore.start_run(
            ts="2026-12-10T08:00:00+00:00",
            actor="cli:rob",
            reason="initial check",
            checks=("cert",),
        )


# --- language / jargon contract ---------------------------------------------

JARGON_BLOCKLIST = [
    "systemd",
    "timer unit",
    "daemon",
    "systemctl",
    "oncalendar",
    "execstart",
    "unit file",
    "linger",
    "cron",
    "stdout",
    "stderr",
    "tty",
    "dbus",
    "oneshot",
    "service unit",
    "wantedby",
    "timers.target",
    "cidr",
    "subnet",
    "yaml",
    "chmod",
    "unlink",
]


def assert_no_jargon(text: str) -> None:
    low = text.lower()
    for word in JARGON_BLOCKLIST:
        assert word not in low, f"jargon in operator text: {word!r}\n---\n{text}"


# --- Rob persona transcript tests -------------------------------------------


def test_happy_path_preset_choice_writes_enables_verifies_and_explains(tmp_path):
    home = tmp_path / "agent-home"
    home.mkdir()
    seed_monitor_run(home)

    r = RobSchedule(tmp_path, home=home, answers=["1"])
    res = r.run()

    assert res.active is True
    assert res.status == "scheduled"
    assert res.schedule == DigestSchedule(day=0, hour=8)
    assert res.digests_dir == home / "digests"
    assert (home / "digests").is_dir()

    # Both unit files written with right content
    service_path = r.ops.unit_dir / SERVICE_UNIT
    timer_path = r.ops.unit_dir / TIMER_UNIT
    assert service_path.is_file()
    assert timer_path.is_file()
    service_text = service_path.read_text()
    timer_text = timer_path.read_text()

    assert "ExecStart=/opt/it-agent/bin/it-agent " in service_text
    assert f"--home {home} " in service_text
    assert f"--output {home / 'digests' / 'digest-{date}.md'}" in service_text
    assert "--days 7" in service_text
    assert "Type=oneshot" in service_text

    assert "OnCalendar=Mon *-*-* 08:00:00" in timer_text
    assert "Persistent=false" in timer_text
    assert f"Unit={SERVICE_UNIT}" in timer_text
    assert "WantedBy=timers.target" in timer_text

    # Expected systemctl sequence: probe, daemon-reload, enable --now, is-enabled, list-timers
    assert ("daemon-reload",) in r.ops.systemctl_calls
    assert ("enable", "--now", TIMER_UNIT) in r.ops.systemctl_calls
    assert ("is-enabled", TIMER_UNIT) in r.ops.systemctl_calls
    assert ("list-timers", "--all", "--no-pager", TIMER_UNIT) in r.ops.systemctl_calls
    assert r.ops.enabled_timers == {TIMER_UNIT}
    assert r.ops.active_timers == {TIMER_UNIT}

    # Plain-language summary incl. schedule and where digests land; no prior-runs warning
    assert "Once a week" in r.text
    assert "every Monday at 8:00 in the morning" in r.text
    assert str(home / "digests") in r.text
    assert "no health checks have run" not in r.text
    assert_no_jargon(r.text)

    # Audit log
    entries = r.audit_entries()
    assert [(e.action, e.result) for e in entries] == [
        ("setup_schedule_digest", "started"),
        ("setup_schedule_digest", "ok:scheduled"),
    ]
    assert entries[-1].details["schedule"] == "every Monday at 8:00 in the morning"


def test_happy_path_other_presets_friday_morning_and_sunday_evening(tmp_path):
    r_fri = RobSchedule(
        tmp_path / "fri",
        ops=FakeScheduleOps(tmp_path / "fri-units", prior_runs=True),
        answers=["2"],
    )
    res_fri = r_fri.run()
    assert res_fri.schedule == DigestSchedule(day=4, hour=8)
    assert "OnCalendar=Fri *-*-* 08:00:00" in (r_fri.ops.unit_dir / TIMER_UNIT).read_text()
    assert "every Friday at 8:00 in the morning" in r_fri.text
    assert_no_jargon(r_fri.text)

    r_sun = RobSchedule(
        tmp_path / "sun",
        ops=FakeScheduleOps(tmp_path / "sun-units", prior_runs=True),
        answers=["3"],
    )
    res_sun = r_sun.run()
    assert res_sun.schedule == DigestSchedule(day=6, hour=18)
    assert "OnCalendar=Sun *-*-* 18:00:00" in (r_sun.ops.unit_dir / TIMER_UNIT).read_text()
    assert "every Sunday at 6:00 in the evening" in r_sun.text
    assert_no_jargon(r_sun.text)


@pytest.mark.parametrize(
    ("day_ans", "hour_ans", "expected_day", "expected_hour", "expected_cal", "expected_phrase"),
    [
        ("3", "2", 2, 8, "Wed *-*-* 08:00:00", "every Wednesday at 8:00 in the morning"),
        ("Thursday", "10am", 3, 10, "Thu *-*-* 10:00:00", "every Thursday at 10:00 in the morning"),
        ("tue", "3pm", 1, 15, "Tue *-*-* 15:00:00", "every Tuesday at 3:00 in the afternoon"),
        ("6", "noon", 5, 12, "Sat *-*-* 12:00:00", "every Saturday at noon"),
        ("7", "19:00", 6, 19, "Sun *-*-* 19:00:00", "every Sunday at 7:00 in the evening"),
    ],
)
def test_happy_path_custom_day_and_hour_guided_choice(
    tmp_path, day_ans, hour_ans, expected_day, expected_hour, expected_cal, expected_phrase
):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["4", day_ans, hour_ans])
    res = r.run()

    assert res.active is True
    assert res.status == "scheduled"
    assert res.schedule == DigestSchedule(day=expected_day, hour=expected_hour)
    assert f"OnCalendar={expected_cal}" in (ops.unit_dir / TIMER_UNIT).read_text()
    assert expected_phrase in r.text
    assert_no_jargon(r.text)


def test_rerun_with_existing_schedule_keep_rewrites_nothing(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    # Initial setup: Monday 8:00
    first = RobSchedule(tmp_path, ops=ops, answers=["1"])
    assert first.run().status == "scheduled"

    orig_service = (ops.unit_dir / SERVICE_UNIT).read_bytes()
    orig_timer = (ops.unit_dir / TIMER_UNIT).read_bytes()
    ops.write_calls.clear()
    ops.remove_calls.clear()
    ops.systemctl_calls.clear()

    # Re-run and pick Keep (1)
    second = RobSchedule(tmp_path, ops=ops, answers=["1"])
    res = second.run()

    assert res.active is True
    assert res.status == "kept"
    assert res.schedule == DigestSchedule(day=0, hour=8)
    assert ops.write_calls == []
    assert ops.remove_calls == []
    assert (ops.unit_dir / SERVICE_UNIT).read_bytes() == orig_service
    assert (ops.unit_dir / TIMER_UNIT).read_bytes() == orig_timer
    # Only read-only systemctl queries happened
    mutating = [c for c in ops.systemctl_calls if c[0] in ("daemon-reload", "enable", "disable")]
    assert mutating == []

    assert "Your weekly summary runs every Monday at 8:00 in the morning." in second.text
    assert "Nothing was changed" in second.text
    assert_no_jargon(second.text)

    entries = second.audit_entries()
    assert entries[-1].result == "ok:kept"


def test_rerun_with_existing_schedule_change_replaces_cleanly_single_timer(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    assert RobSchedule(tmp_path, ops=ops, answers=["1"]).run().status == "scheduled"
    ops.systemctl_calls.clear()

    # Re-run: choose Change (2), then custom (4) -> Wednesday (3) -> 6:00 evening (6)
    second = RobSchedule(tmp_path, ops=ops, answers=["2", "4", "3", "6"])
    res = second.run()

    assert res.active is True
    assert res.status == "changed"
    assert res.schedule == DigestSchedule(day=2, hour=18)

    # Exactly one timer file and one service file exist — no duplicates stacked
    timer_files = sorted(ops.unit_dir.glob("*.timer"))
    service_files = sorted(ops.unit_dir.glob("*.service"))
    assert [p.name for p in timer_files] == [TIMER_UNIT]
    assert [p.name for p in service_files] == [SERVICE_UNIT]
    assert ops.enabled_timers == {TIMER_UNIT}
    assert ops.active_timers == {TIMER_UNIT}

    timer_text = timer_files[0].read_text()
    assert "OnCalendar=Wed *-*-* 18:00:00" in timer_text
    assert "Mon *-*-* 08:00:00" not in timer_text
    assert ("restart", TIMER_UNIT) in ops.systemctl_calls

    assert "every Monday at 8:00 in the morning" in second.text
    assert "every Wednesday at 6:00 in the evening" in second.text
    assert_no_jargon(second.text)
    assert second.audit_entries()[-1].result == "ok:changed"


def test_rerun_with_existing_schedule_turn_off_removes_and_verifies(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    assert RobSchedule(tmp_path, ops=ops, answers=["1"]).run().status == "scheduled"
    ops.systemctl_calls.clear()

    # Re-run: choose Turn off (3)
    second = RobSchedule(tmp_path, ops=ops, answers=["3"])
    res = second.run()

    assert res.active is False
    assert res.status == "disabled"
    assert res.schedule is None
    assert not (ops.unit_dir / TIMER_UNIT).exists()
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert ops.enabled_timers == set()
    assert ops.active_timers == set()

    assert ("disable", "--now", TIMER_UNIT) in ops.systemctl_calls
    assert ("daemon-reload",) in ops.systemctl_calls
    assert ("is-enabled", TIMER_UNIT) in ops.systemctl_calls
    assert ("list-timers", "--all", "--no-pager", TIMER_UNIT) in ops.systemctl_calls

    assert "turned off" in second.text.lower()
    assert "removed" in second.text.lower()
    assert "left untouched" in second.text
    assert "it-agent monitor digest" in second.text
    assert_no_jargon(second.text)
    assert second.audit_entries()[-1].result == "ok:disabled"


def test_systemctl_fails_at_enable_rolls_back_all_unit_files(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", fail_on={"enable"}, prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["1"])
    res = r.run()

    assert res.active is False
    assert res.status == "enable_failed"
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert not (ops.unit_dir / TIMER_UNIT).exists()
    assert list(ops.unit_dir.iterdir()) == []
    assert not (r.home / "digests").exists()
    assert "cleaned up" in r.text
    assert "it-agent monitor digest" in r.text
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "error:enable_failed"


def test_systemctl_fails_at_daemon_reload_rolls_back_unit_files(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", fail_on={"daemon-reload"}, prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["1"])
    res = r.run()

    assert res.active is False
    assert res.status == "enable_failed"
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert not (ops.unit_dir / TIMER_UNIT).exists()
    assert_no_jargon(r.text)


@pytest.mark.parametrize(
    ("enabled_ok", "listed_ok"),
    [(False, True), (True, False)],
)
def test_verification_failure_rolls_back_and_disables(tmp_path, enabled_ok, listed_ok):
    ops = FakeScheduleOps(
        tmp_path / "units",
        verify_enabled_override=enabled_ok,
        verify_listed_override=listed_ok,
        prior_runs=True,
    )
    r = RobSchedule(tmp_path, ops=ops, answers=["1"])
    res = r.run()

    assert res.active is False
    assert res.status == "verify_failed"
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert not (ops.unit_dir / TIMER_UNIT).exists()
    assert ("disable", "--now", TIMER_UNIT) in ops.systemctl_calls
    assert ops.enabled_timers == set()
    assert ops.active_timers == set()
    assert "it-agent monitor digest" in r.text
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "error:verify_failed"


def test_partial_write_failure_cleans_up_first_unit_file(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", write_fail_on={TIMER_UNIT}, prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["1"])
    res = r.run()

    assert res.active is False
    assert res.status == "write_failed"
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert not (ops.unit_dir / TIMER_UNIT).exists()
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "error:write_failed"


def test_change_failure_restores_previous_schedule_verbatim(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    assert RobSchedule(tmp_path, ops=ops, answers=["1"]).run().status == "scheduled"
    orig_service = (ops.unit_dir / SERVICE_UNIT).read_bytes()
    orig_timer = (ops.unit_dir / TIMER_UNIT).read_bytes()

    # Now make restart fail during Change to Friday 8:00
    ops.fail_on.add("restart")
    second = RobSchedule(tmp_path, ops=ops, answers=["2", "2"])
    res = second.run()

    assert res.status == "enable_failed"
    assert res.active is True
    assert res.schedule == DigestSchedule(day=0, hour=8)
    assert (ops.unit_dir / SERVICE_UNIT).read_bytes() == orig_service
    assert (ops.unit_dir / TIMER_UNIT).read_bytes() == orig_timer
    assert "put your previous schedule back" in second.text
    assert_no_jargon(second.text)


def test_systemctl_missing_refuses_plainly_and_writes_nothing(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", systemctl_present=False, prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=[])
    res = r.run()

    assert res.active is False
    assert res.status == "unavailable"
    assert not ops.unit_dir.exists()
    assert ops.write_calls == []
    assert ops.systemctl_calls == []
    assert "it-agent monitor digest" in r.text
    assert_no_jargon(r.text)
    assert [(e.action, e.result) for e in r.audit_entries()] == [
        ("setup_schedule_digest", "started"),
        ("setup_schedule_digest", "error:unavailable"),
    ]


def test_user_manager_unreachable_refuses_plainly_and_writes_nothing(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", manager_reachable=False, prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=[])
    res = r.run()

    assert res.active is False
    assert res.status == "unavailable"
    assert not ops.unit_dir.exists()
    assert ops.write_calls == []
    assert "it-agent monitor digest" in r.text
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "error:unavailable"


def test_no_prior_monitor_runs_shows_honest_note_without_blocking(tmp_path):
    home = tmp_path / "fresh-home"
    home.mkdir()
    ops = FakeScheduleOps(tmp_path / "units")  # uses real check_prior_monitor_runs(home)
    r = RobSchedule(tmp_path, home=home, ops=ops, answers=["1"])
    res = r.run()

    assert res.active is True
    assert res.status == "scheduled"
    # Checking for prior runs did NOT create inventory.db
    assert not (home / "inventory.db").exists()
    assert "only have something to say once the health checks have run at least once" in r.text
    assert_no_jargon(r.text)


def test_inventory_db_with_sweeps_only_still_shows_no_prior_runs_note(tmp_path):
    home = tmp_path / "sweep-only-home"
    home.mkdir()
    with Inventory(home / "inventory.db") as inv:
        inv.record(
            SweepResult(target="192.168.1.0/24", ports=(22,), probed=254, sightings=[]),
            "cli:rob",
        )

    ops = FakeScheduleOps(tmp_path / "units")
    r = RobSchedule(tmp_path, home=home, ops=ops, answers=["1"])
    res = r.run()

    assert res.status == "scheduled"
    assert "only have something to say once the health checks have run at least once" in r.text
    assert_no_jargon(r.text)


def test_menu_invalid_once_reasks_then_succeeds(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["bogus", "2"])
    res = r.run()

    assert res.active is True
    assert res.status == "scheduled"
    assert res.schedule == DigestSchedule(day=4, hour=8)
    assert "Please enter 1, 2, 3, or 4" in r.text
    assert_no_jargon(r.text)


@pytest.mark.parametrize(
    "answers",
    [
        ["bogus", "still-bad"],  # preset menu
        ["4", "funday", "99"],  # custom day menu
        ["4", "3", "99", "not-an-hour"],  # custom hour menu
    ],
)
def test_menu_invalid_twice_stops_politely_and_writes_nothing(tmp_path, answers):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=answers)
    res = r.run()

    assert res.active is False
    assert res.status == "invalid_input"
    assert ops.write_calls == []
    assert not ops.unit_dir.exists()
    assert "Nothing was changed" in r.text
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "stopped:invalid_input"


def test_existing_menu_invalid_twice_stops_politely_leaving_schedule_untouched(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    assert RobSchedule(tmp_path, ops=ops, answers=["1"]).run().status == "scheduled"
    ops.write_calls.clear()

    second = RobSchedule(tmp_path, ops=ops, answers=["wat", "9"])
    res = second.run()
    assert res.status == "invalid_input"
    assert res.active is True
    assert ops.write_calls == []
    assert "Nothing was changed" in second.text
    assert_no_jargon(second.text)


def test_quit_early_writes_nothing(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    r = RobSchedule(tmp_path, ops=ops, answers=["q"])
    res = r.run()

    assert res.active is False
    assert res.status == "cancelled"
    assert ops.write_calls == []
    assert "Stopped" in r.text
    assert_no_jargon(r.text)
    assert r.audit_entries()[-1].result == "cancelled"


def test_disable_failure_reports_plainly_and_audits(tmp_path):
    ops = FakeScheduleOps(tmp_path / "units", prior_runs=True)
    assert RobSchedule(tmp_path, ops=ops, answers=["1"]).run().status == "scheduled"
    ops.fail_on.add("disable")

    second = RobSchedule(tmp_path, ops=ops, answers=["3"])
    res = second.run()
    assert res.status == "disable_failed"
    assert (ops.unit_dir / TIMER_UNIT).exists()
    assert "problem turning off" in second.text
    assert_no_jargon(second.text)
    assert second.audit_entries()[-1].result == "error:disable_failed"


# --- Unit-file content & SystemScheduleOps tests ----------------------------


def test_render_service_unit_execstart_path_and_output_inside_agent_home(tmp_path):
    home = tmp_path / "my agent home"
    unit = render_service_unit(("/usr/local/bin/it-agent",), home)

    assert "[Unit]" in unit
    assert "[Service]" in unit
    assert "Type=oneshot" in unit
    expected_home = str(home.resolve())
    expected_out = str(home.resolve() / "digests" / "digest-{date}.md")
    assert "ExecStart=/usr/local/bin/it-agent " in unit
    assert f'--home "{expected_home}"' in unit
    assert "--days 7" in unit
    assert f'--output "{expected_out}"' in unit


def test_render_service_unit_rejects_relative_entrypoint(tmp_path):
    with pytest.raises(ValueError, match="absolute path"):
        render_service_unit(("it-agent",), tmp_path)


def test_render_and_parse_timer_unit_round_trip_every_day():
    for day in range(7):
        for hour in (0, 8, 12, 18, 23):
            sched = DigestSchedule(day=day, hour=hour)
            text = render_timer_unit(sched)
            assert f"OnCalendar={sched.on_calendar}" in text
            assert "Persistent=false" in text
            assert f"Unit={SERVICE_UNIT}" in text
            assert "WantedBy=timers.target" in text
            assert parse_timer_schedule(text) == sched


def test_describe_schedule_plain_english_variants():
    assert describe_schedule(DigestSchedule(0, 8)) == "every Monday at 8:00 in the morning"
    assert describe_schedule(DigestSchedule(4, 12)) == "every Friday at noon"
    assert describe_schedule(DigestSchedule(2, 14)) == "every Wednesday at 2:00 in the afternoon"
    assert describe_schedule(DigestSchedule(6, 18)) == "every Sunday at 6:00 in the evening"
    assert describe_schedule(DigestSchedule(1, 22)) == "every Tuesday at 10:00 at night"
    assert describe_schedule(DigestSchedule(5, 0)) == "every Saturday at midnight"


def test_real_write_unit_sets_0644_and_cleans_temp_on_replace_error(tmp_path, monkeypatch):
    ops = SystemScheduleOps(unit_dir=tmp_path / "systemd-user")
    ops.write_unit(TIMER_UNIT, "[Timer]\n")
    target = ops.unit_dir / TIMER_UNIT
    assert stat.S_IMODE(target.stat().st_mode) == 0o644

    def fail_replace(src, dst):
        raise OSError("rename boom")

    monkeypatch.setattr("os.replace", fail_replace)
    with pytest.raises(OSError, match="rename boom"):
        ops.write_unit(SERVICE_UNIT, "[Service]\n")
    assert not (ops.unit_dir / SERVICE_UNIT).exists()
    assert [p.name for p in ops.unit_dir.iterdir()] == [TIMER_UNIT]


def test_real_resolve_entrypoint_returns_absolute_path():
    ep = SystemScheduleOps().resolve_entrypoint()
    assert ep
    assert Path(ep[0]).is_absolute()


# --- AST jargon scan over schedule_wizard.py --------------------------------


def test_schedule_wizard_strings_have_no_jargon():
    """Every non-docstring string literal in ``schedule_wizard.py`` is jargon-free."""
    wizard_path = Path(__file__).parent.parent / "src" / "it_agent" / "setup" / "schedule_wizard.py"
    tree = ast.parse(wizard_path.read_text())
    docstrings: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node, clean=False)
            if doc:
                docstrings.add(doc)

    checked = 0
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            lit = node.value
            if lit in docstrings:
                continue
            checked += 1
            low = lit.lower()
            for word in JARGON_BLOCKLIST:
                assert word not in low, f"jargon {word!r} in schedule_wizard.py: {lit!r}"
    assert checked > 0
