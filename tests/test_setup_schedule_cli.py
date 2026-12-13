"""CLI end-to-end tests for ``it-agent setup schedule digest`` and ``monitor digest --output``."""

from __future__ import annotations

import re
import sys

import pytest

from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.setup import SERVICE_UNIT, TIMER_UNIT
from test_setup_schedule import FakeScheduleOps, assert_no_jargon, seed_monitor_run


class FakeStdin:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture
def home(tmp_path, monkeypatch):
    agent_home = tmp_path / "home"
    agent_home.mkdir()
    monkeypatch.setenv("IT_AGENT_HOME", str(agent_home))
    return agent_home


@pytest.fixture
def terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", FakeStdin(True))


def script_input(monkeypatch, answers):
    queue = list(answers)

    def fake_input(prompt=""):
        print(prompt, end="")
        assert queue, f"ran out of scripted answers at {prompt!r}"
        return queue.pop(0)

    monkeypatch.setattr("builtins.input", fake_input)
    return queue


def audit_entries(home):
    with AuditLog(home / "audit.db") as log:
        assert log.verify().ok
        return [(e.action, e.result, e.details) for e in log.entries()]


def test_cli_setup_schedule_digest_happy_path_keep_change_turn_off(
    home, tmp_path, terminal, monkeypatch, capsys
):
    seed_monitor_run(home)
    fake_ops = FakeScheduleOps(tmp_path / "systemd-user")
    monkeypatch.setattr("it_agent.cli.SystemScheduleOps", lambda: fake_ops)

    # 1. Initial schedule: Monday 8:00
    q = script_input(monkeypatch, ["1"])
    assert main(["setup", "schedule", "digest"]) == 0
    assert q == []
    out = capsys.readouterr().out
    assert "every Monday at 8:00 in the morning" in out
    assert str(home / "digests") in out
    assert_no_jargon(out)
    assert (fake_ops.unit_dir / SERVICE_UNIT).is_file()
    assert (fake_ops.unit_dir / TIMER_UNIT).is_file()

    # 2. Re-run -> keep
    q = script_input(monkeypatch, ["1"])
    assert main(["setup", "schedule", "digest"]) == 0
    assert q == []
    out = capsys.readouterr().out
    assert "Nothing was changed" in out
    assert_no_jargon(out)

    # 3. Re-run -> change to Friday 8:00
    q = script_input(monkeypatch, ["2", "2"])
    assert main(["setup", "schedule", "digest"]) == 0
    assert q == []
    out = capsys.readouterr().out
    assert "every Friday at 8:00 in the morning" in out
    assert_no_jargon(out)
    assert "OnCalendar=Fri *-*-* 08:00:00" in (fake_ops.unit_dir / TIMER_UNIT).read_text()

    # 4. Re-run -> turn off
    q = script_input(monkeypatch, ["3"])
    assert main(["setup", "schedule", "digest"]) == 0
    assert q == []
    out = capsys.readouterr().out
    assert "removed" in out.lower()
    assert_no_jargon(out)
    assert not (fake_ops.unit_dir / TIMER_UNIT).exists()
    assert not (fake_ops.unit_dir / SERVICE_UNIT).exists()

    results = [r for _a, r, _d in audit_entries(home)]
    assert results == [
        "started",
        "ok:scheduled",
        "started",
        "ok:kept",
        "started",
        "ok:changed",
        "started",
        "ok:disabled",
    ]


def test_cli_non_interactive_refused_and_audited(home, tmp_path, monkeypatch, capsys):
    fake_ops = FakeScheduleOps(tmp_path / "systemd-user")
    monkeypatch.setattr("it_agent.cli.SystemScheduleOps", lambda: fake_ops)
    monkeypatch.setattr(sys, "stdin", FakeStdin(False))

    assert main(["setup", "schedule", "digest"]) == 1
    err = capsys.readouterr().err
    assert "person at the keyboard" in err
    assert_no_jargon(err)
    assert fake_ops.systemctl_calls == []
    assert fake_ops.write_calls == []
    assert audit_entries(home) == [("setup_schedule_digest", "denied:non_interactive", {})]


def test_cli_kill_switch_refused_and_audited(home, tmp_path, terminal, monkeypatch, capsys):
    fake_ops = FakeScheduleOps(tmp_path / "systemd-user")
    monkeypatch.setattr("it_agent.cli.SystemScheduleOps", lambda: fake_ops)
    (home / "KILL").write_text("{}")
    script_input(monkeypatch, [])

    assert main(["setup", "schedule", "digest"]) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert fake_ops.systemctl_calls == []
    assert fake_ops.write_calls == []
    assert audit_entries(home) == [("setup_schedule_digest", "denied:kill_switch", {})]


def test_cli_unavailable_systemctl_exits_1_with_manual_alternative(
    home, tmp_path, terminal, monkeypatch, capsys
):
    fake_ops = FakeScheduleOps(tmp_path / "systemd-user", systemctl_present=False)
    monkeypatch.setattr("it_agent.cli.SystemScheduleOps", lambda: fake_ops)
    script_input(monkeypatch, [])

    assert main(["setup", "schedule", "digest"]) == 1
    out = capsys.readouterr().out
    assert "it-agent monitor digest" in out
    assert_no_jargon(out)
    assert audit_entries(home) == [
        ("setup_schedule_digest", "started", {}),
        ("setup_schedule_digest", "error:unavailable", {}),
    ]


def test_monitor_digest_output_creates_digests_folder_and_expands_date(home, capsys):
    seed_monitor_run(home)
    template = str(home / "digests" / "digest-{date}.md")

    assert main(["monitor", "digest", "--days", "7", "--output", template]) == 0
    assert capsys.readouterr().out == ""

    digests_dir = home / "digests"
    assert digests_dir.is_dir()
    files = list(digests_dir.iterdir())
    assert len(files) == 1
    assert re.match(r"^digest-\d{4}-\d{2}-\d{2}\.md$", files[0].name)
    content = files[0].read_text(encoding="utf-8")
    assert "# Monitoring digest" in content
    assert "## Active findings" in content


def test_monitor_digest_output_literal_path_and_error_handling(home, tmp_path, capsys):
    target = tmp_path / "nested" / "my-summary.md"
    assert main(["monitor", "digest", "--output", str(target)]) == 0
    assert target.is_file()
    assert "# Monitoring digest" in target.read_text(encoding="utf-8")

    # Pointing --output at an existing directory fails cleanly with exit 1
    assert main(["monitor", "digest", "--output", str(tmp_path)]) == 1
    assert "cannot write digest" in capsys.readouterr().err
