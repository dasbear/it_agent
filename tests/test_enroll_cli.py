"""``it-agent enroll ssh`` end to end through the CLI: gate, audit, kill
switch, the interactive-only rule, and the hand-off to a monitor run.
Transports are fakes and stdin is scripted — no live network, no real
terminal.
"""

import sys

import pytest

from conftest import FakeEnrollOps
from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.connectors.ssh import AuthFailed
from it_agent.discovery import Inventory
from it_agent.discovery.sweep import Sighting, SweepResult

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"


class FakeStdin:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    with Inventory(tmp_path / "inventory.db") as inv:
        inv.record(
            SweepResult(
                target="192.168.1.0/24",
                ports=(22,),
                probed=254,
                sightings=[
                    Sighting("192.168.1.11", None, "till-computer", (22,), ("tcp",)),
                    Sighting("192.168.1.12", None, "camera-recorder", (22,), ("tcp",)),
                ],
            ),
            actor="test",
        )
    return tmp_path


@pytest.fixture
def ops(monkeypatch):
    fake = FakeEnrollOps()
    monkeypatch.setattr("it_agent.cli.SystemEnrollOps", lambda ssh_dir: fake)
    return fake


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


def enroll_args(*extra):
    return ["enroll", "ssh", "--approved-by", "Rob", *extra]


def test_enroll_runs_through_the_gate_and_audits_each_host(
    home, ops, terminal, monkeypatch, capsys
):
    queue = script_input(monkeypatch, ["all", "rob", "no"])
    assert main(enroll_args()) == 0
    assert queue == []
    out = capsys.readouterr().out
    assert "already set up" in out
    entries = audit_entries(home)
    actions = [(a, r) for a, r, _ in entries]
    assert ("ssh_enroll", "started") in actions
    assert ("ssh_enroll", "ok") in actions
    assert actions.count(("ssh_enroll.host", "ok:ready")) == 2
    # the approver is on the gate's record, and is not the actor
    gate_entry = next(d for a, r, d in entries if a == "ssh_enroll" and r == "started")
    assert gate_entry["approved_by"] == "Rob"


def test_enroll_asks_for_the_approvers_name_when_not_given(
    home, ops, terminal, monkeypatch, capsys
):
    queue = script_input(monkeypatch, ["Rob", "all", "rob", "no"])
    assert main(["enroll", "ssh"]) == 0
    assert queue == []
    assert "who is approving this setup" in capsys.readouterr().out


def test_enroll_without_a_name_stops_before_anything(home, ops, terminal, monkeypatch, capsys):
    script_input(monkeypatch, [""])
    assert main(["enroll", "ssh"]) == 1
    assert not (home / "keys").exists()
    assert ops.verify_calls == []


def test_enroll_kill_switch_is_an_audited_denial(home, ops, terminal, monkeypatch):
    (home / "KILL").write_text("{}")
    script_input(monkeypatch, [])  # the gate refuses before any question
    assert main(enroll_args()) == 3
    assert ops.verify_calls == [] and ops.generated == []
    actions = [(a, r) for a, r, _ in audit_entries(home)]
    assert ("ssh_enroll", "denied:kill_switch") in actions


def test_enroll_refuses_a_non_interactive_terminal(home, ops, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", FakeStdin(False))
    assert main(enroll_args()) == 1
    err = capsys.readouterr().err
    assert "person at the keyboard" in err
    assert not (home / "keys").exists()
    assert ops.verify_calls == []
    actions = [(a, r) for a, r, _ in audit_entries(home)]
    assert ("ssh_enroll", "denied:non_interactive") in actions


def test_enroll_shared_password_is_typed_once_through_the_hidden_prompt(
    home, ops, terminal, monkeypatch, capsys
):
    """Both computers need a password and it's the same one: the CLI's
    hidden-input binding is asked exactly once, both computers are fed
    from it, and the password never reaches the terminal output."""
    ops.verify_queues["192.168.1.11"] = [AuthFailed("no"), None]
    ops.verify_queues["192.168.1.12"] = [AuthFailed("no"), None]
    prompts = []

    def fake_hidden_input(prompt=""):
        prompts.append(prompt)
        return "canary-pw"

    monkeypatch.setattr("getpass.getpass", fake_hidden_input)
    queue = script_input(monkeypatch, ["all", "rob", "yes", "no"])
    assert main(enroll_args()) == 0
    assert queue == []
    assert len(prompts) == 1
    assert ops.shared_calls == ["192.168.1.11", "192.168.1.12"]
    assert ops.copy_calls == []
    out = capsys.readouterr().out
    assert "canary-pw" not in out
    assert all(not any(b) for b in ops.shared_buffers.values())


def test_enroll_monitor_offer_runs_the_checks_with_the_new_key(home, ops, terminal, monkeypatch):
    calls = []

    def fake_monitor_run(args, home_, scope, audit, ks):
        calls.append(args)
        return 0

    monkeypatch.setattr("it_agent.cli._monitor_run", fake_monitor_run)
    script_input(monkeypatch, ["all", "rob", "yes"])
    assert main(enroll_args()) == 0
    assert len(calls) == 1
    assert calls[0].ssh_user == "rob"
    assert calls[0].ssh_identity == "env:SSH_KEY"


def test_enroll_monitor_declined_never_runs_the_checks(home, ops, terminal, monkeypatch):
    calls = []
    monkeypatch.setattr("it_agent.cli._monitor_run", lambda *a: calls.append(a) or 0)
    script_input(monkeypatch, ["all", "rob", "no"])
    assert main(enroll_args()) == 0
    assert calls == []
