"""End-to-end CLI tests for ``it-agent runbook``."""

from __future__ import annotations

import json

import pytest

from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.connectors.ssh import SshOutput

SCOPE_YAML = "version: 1\nname: lab\nnetworks:\n  - 192.168.1.0/24\n"


class FakeCliSsh:
    def __init__(self, responses=None):
        self.responses = dict(responses or {})
        self.calls = []

    def run(self, *, host, user, port, identity_file, argv, timeout):
        self.calls.append((host, argv))
        return self.responses.get(argv, SshOutput(0, b"ok\n", b""))


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    key = tmp_path / "id_test"
    key.write_text("dummy")
    monkeypatch.setenv("IT_AGENT_SECRET_SSH_KEY", str(key))
    fake = FakeCliSsh()
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: fake)
    return tmp_path, fake


def test_cli_list_and_show(env, capsys):
    assert main(["runbook", "list"]) == 0
    out = capsys.readouterr().out
    assert "restart-service" in out
    assert "dhcp-reservation" in out

    assert main(["runbook", "show", "renew-cert"]) == 0
    out = capsys.readouterr().out
    assert "certbot renew" in out
    assert "Rollback:" in out


def test_cli_full_plan_dry_run_approve_apply_rollback_flow(env, capsys):
    home, fake = env
    # 1. Plan
    assert (
        main(
            [
                "runbook",
                "plan",
                "restart-service",
                "192.168.1.20",
                "--param",
                "service=nginx",
                "--reason",
                "nginx hung",
                "--format",
                "json",
            ]
        )
        == 0
    )
    plan_data = json.loads(capsys.readouterr().out)
    pid = plan_data["id"]
    assert plan_data["status"] == "proposed"

    # 2. List plans & inspect
    assert main(["runbook", "plans", "--status", "proposed"]) == 0
    assert "restart-service" in capsys.readouterr().out
    assert main(["runbook", "inspect", str(pid)]) == 0
    assert "Plan #1:" in capsys.readouterr().out

    # 3. Dry-run before approval succeeds
    assert (
        main(
            [
                "runbook",
                "apply",
                str(pid),
                "--ssh-user",
                "itagent",
                "--ssh-identity",
                "env:SSH_KEY",
                "--dry-run",
            ]
        )
        == 0
    )
    assert "[dry_run] OK" in capsys.readouterr().out

    # 4. Unapproved live apply denied (exit 3)
    assert (
        main(
            [
                "runbook",
                "apply",
                str(pid),
                "--ssh-user",
                "itagent",
                "--ssh-identity",
                "env:SSH_KEY",
            ]
        )
        == 3
    )
    assert "approval_required" in capsys.readouterr().err

    # 5. Approve
    assert main(["runbook", "approve", str(pid), "--approved-by", "Dylan"]) == 0
    assert "Status: approved" in capsys.readouterr().out

    # 6. Apply
    assert (
        main(
            [
                "runbook",
                "apply",
                str(pid),
                "--ssh-user",
                "itagent",
                "--ssh-identity",
                "env:SSH_KEY",
            ]
        )
        == 0
    )
    assert "status=applied" in capsys.readouterr().out

    # 7. Manual rollback
    assert (
        main(
            [
                "runbook",
                "rollback",
                str(pid),
                "--approved-by",
                "Dylan",
                "--reason",
                "verify rollback",
                "--ssh-user",
                "itagent",
                "--ssh-identity",
                "env:SSH_KEY",
            ]
        )
        == 0
    )
    assert "status=rolled_back" in capsys.readouterr().out

    # 8. Audit chain intact
    with AuditLog(home / "audit.db") as log:
        assert log.verify().ok


def test_cli_reject_and_kill_switch_denial(env, capsys):
    home, _ = env
    assert (
        main(
            [
                "runbook",
                "plan",
                "rotate-logs",
                "192.168.1.20",
                "--reason",
                "disk tidy",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Reject plan 1
    assert main(["runbook", "reject", "1", "--reason", "not needed"]) == 0
    assert "Status: rejected" in capsys.readouterr().out

    # Applying rejected plan is denied (exit 3)
    assert (
        main(
            [
                "runbook",
                "apply",
                "1",
                "--ssh-user",
                "itagent",
                "--ssh-identity",
                "env:SSH_KEY",
            ]
        )
        == 3
    )
    capsys.readouterr()

    # Plan 2 + kill switch blocks approve
    assert (
        main(
            [
                "runbook",
                "plan",
                "rotate-logs",
                "192.168.1.20",
                "--reason",
                "disk tidy 2",
            ]
        )
        == 0
    )
    capsys.readouterr()
    (home / "KILL").write_text("{}")
    assert main(["runbook", "approve", "2", "--approved-by", "Dylan"]) == 3
    assert "kill switch" in capsys.readouterr().err
