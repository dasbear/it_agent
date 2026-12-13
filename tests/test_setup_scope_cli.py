"""CLI end-to-end tests for ``it-agent setup scope``."""

from __future__ import annotations

import stat
import sys

import pytest

from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.scope import load_scope
from test_setup_scope import FakeScopeOps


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
        assert log.verify().ok
        return [(e.action, e.result, e.details) for e in log.entries()]


def test_setup_scope_cli_creates_scope_and_scope_check_works(home, terminal, monkeypatch, capsys):
    fake_ops = FakeScopeOps(local_ipv4="192.168.1.42")
    monkeypatch.setattr("it_agent.cli.SystemScopeOps", lambda: fake_ops)
    queue = script_input(monkeypatch, ["the shop", "yes", "yes"])

    assert main(["setup", "scope"]) == 0
    assert queue == []

    scope_path = home / "scope.yaml"
    assert stat.S_IMODE(scope_path.stat().st_mode) == 0o600
    loaded = load_scope(scope_path)
    assert loaded.name == "the shop"
    assert loaded.allows("192.168.1.50")

    # Follow-up scope check works immediately against the created scope
    assert main(["scope", "check", "192.168.1.50"]) == 0
    assert main(["scope", "check", "10.9.9.9"]) == 3

    entries = audit_entries(home)
    assert entries == [
        ("setup_scope", "started", {}),
        ("setup_scope", "confirmed", {"name": "the shop", "range": "192.168.1.0/24"}),
        ("setup_scope", "ok", {"name": "the shop", "range": "192.168.1.0/24"}),
    ]


def test_setup_scope_cli_non_interactive_refused_and_audited(home, monkeypatch, capsys):
    fake_ops = FakeScopeOps(local_ipv4="192.168.1.42")
    monkeypatch.setattr("it_agent.cli.SystemScopeOps", lambda: fake_ops)
    monkeypatch.setattr(sys, "stdin", FakeStdin(False))

    assert main(["setup", "scope"]) == 1
    err = capsys.readouterr().err
    assert "person at the keyboard" in err
    assert "tty" not in err.lower()
    assert not (home / "scope.yaml").exists()
    assert fake_ops.detect_calls == 0

    entries = audit_entries(home)
    assert entries == [("setup_scope", "denied:non_interactive", {})]


def test_setup_scope_cli_kill_switch_refused_and_audited(home, terminal, monkeypatch, capsys):
    fake_ops = FakeScopeOps(local_ipv4="192.168.1.42")
    monkeypatch.setattr("it_agent.cli.SystemScopeOps", lambda: fake_ops)
    (home / "KILL").write_text("{}")
    script_input(monkeypatch, [])

    assert main(["setup", "scope"]) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert not (home / "scope.yaml").exists()
    assert fake_ops.detect_calls == 0

    entries = audit_entries(home)
    assert entries == [("setup_scope", "denied:kill_switch", {})]


def test_setup_scope_cli_existing_scope_refused_and_byte_identical(
    home, terminal, monkeypatch, capsys
):
    raw = b"# existing\nversion: 1\nname: office\nnetworks:\n  - 10.0.1.0/24\nhosts: []\n"
    scope_path = home / "scope.yaml"
    scope_path.write_bytes(raw)
    script_input(monkeypatch, [])

    assert main(["setup", "scope"]) == 1
    assert scope_path.read_bytes() == raw
    out = capsys.readouterr().out
    assert "office" in out
    assert "10.0.1.0/24" in out


def test_setup_scope_cli_existing_malformed_scope_refused_and_untouched(
    home, terminal, monkeypatch, capsys
):
    raw = b":::bad yaml:::\n\t["
    scope_path = home / "scope.yaml"
    scope_path.write_bytes(raw)
    script_input(monkeypatch, [])

    assert main(["setup", "scope"]) == 1
    assert scope_path.read_bytes() == raw
    assert "left the file untouched" in capsys.readouterr().out


def test_setup_scope_cli_respects_custom_scope_path(home, terminal, monkeypatch):
    fake_ops = FakeScopeOps(local_ipv4="192.168.77.12")
    monkeypatch.setattr("it_agent.cli.SystemScopeOps", lambda: fake_ops)
    custom = home / "custom-scope.yaml"
    script_input(monkeypatch, ["", "yes", "yes"])

    assert main(["--scope", str(custom), "setup", "scope"]) == 0
    assert not (home / "scope.yaml").exists()
    loaded = load_scope(custom)
    assert loaded.name == "My network"
    assert loaded.allows("192.168.77.99")
