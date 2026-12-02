"""CLI end-to-end tests for ``it-agent enroll scope``."""

from __future__ import annotations

import getpass
import sys

import pytest

from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.scope import load_scope


class FakeStdin:
    def __init__(self, tty: bool):
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    return tmp_path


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
        return [(e.action, e.result, e.details) for e in log.entries()]


def test_enroll_scope_works_without_existing_scope_and_scope_check_passes(
    home, terminal, monkeypatch, capsys
):
    assert not (home / "scope.yaml").exists()
    queue = script_input(monkeypatch, ["Rob", "car-wash", "192.168.1.25", "1", "done", "yes"])
    assert main(["enroll", "scope"]) == 0
    assert queue == []

    loaded = load_scope(home / "scope.yaml")
    assert loaded.name == "car-wash"
    assert loaded.allows("192.168.1.100")

    # Follow-up `it-agent scope check` immediately uses the new scope.yaml
    assert main(["scope", "check", "192.168.1.100"]) == 0
    assert main(["scope", "check", "10.9.9.9"]) == 3

    entries = audit_entries(home)
    actions = [(a, r) for a, r, _ in entries]
    assert ("scope_enroll", "started") in actions
    assert ("scope_enroll", "ok") in actions
    ok_details = next(d for a, r, d in entries if a == "scope_enroll" and r == "ok")
    assert ok_details["approved_by"] == "Rob"
    assert ok_details["networks"] == ["192.168.1.0/24"]


def test_enroll_scope_kill_switch_denied_and_audited(home, terminal, monkeypatch):
    (home / "KILL").write_text("{}")
    script_input(monkeypatch, [])
    assert main(["enroll", "scope", "--approved-by", "Rob"]) == 3
    assert not (home / "scope.yaml").exists()
    actions = [(a, r) for a, r, _ in audit_entries(home)]
    assert ("scope_enroll", "denied:kill_switch") in actions


def test_enroll_scope_non_interactive_refused_and_audited(home, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", FakeStdin(False))
    assert main(["enroll", "scope", "--approved-by", "Rob"]) == 1
    assert "person at the keyboard" in capsys.readouterr().err
    assert not (home / "scope.yaml").exists()
    actions = [(a, r) for a, r, _ in audit_entries(home)]
    assert ("scope_enroll", "denied:non_interactive") in actions


def test_enroll_scope_rejects_self_approval(home, terminal, monkeypatch, capsys):
    me = f"cli:{getpass.getuser()}"
    assert main(["enroll", "scope", "--approved-by", me]) == 3
    assert "self_approval" in capsys.readouterr().err
    assert not (home / "scope.yaml").exists()
    actions = [(a, r) for a, r, _ in audit_entries(home)]
    assert ("scope_enroll", "denied:self_approval") in actions


def test_enroll_scope_blank_approver_stops(home, terminal, monkeypatch):
    script_input(monkeypatch, [""])
    assert main(["enroll", "scope"]) == 1
    assert not (home / "scope.yaml").exists()


def test_enroll_scope_rebuilds_corrupt_existing_file(home, terminal, monkeypatch, capsys):
    (home / "scope.yaml").write_text(":::not valid yaml:::\n\t[")
    queue = script_input(monkeypatch, ["recovered", "192.168.7.0/24", "done", "yes"])
    assert main(["enroll", "scope", "--approved-by", "Rob"]) == 0
    assert queue == []
    assert "couldn't be read" in capsys.readouterr().out
    assert load_scope(home / "scope.yaml").allows("192.168.7.42")
