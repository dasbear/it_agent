"""``discover ssh`` end to end, with a fake transport — no live SSH."""

import json

import pytest

from conftest import FakeSshRunner, f, good_ssh_responses
from it_agent.cli import main
from it_agent.connectors.ssh import COMMANDS, FACT_COMMANDS, SshOutput
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.killswitch import KillSwitch
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
CANARY = "CANARY-SECRET-VALUE-12345"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    key = tmp_path / "it-agent-key"
    key.write_text("not a real key; the fake transport never reads it")
    monkeypatch.setenv("IT_AGENT_SECRET_SSH_TEST", str(key))
    return tmp_path


@pytest.fixture
def runner(monkeypatch):
    fake = FakeSshRunner()
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: fake)
    return fake


def ssh_args(*extra, target="192.168.1.10"):
    return [
        "discover",
        "ssh",
        target,
        "--user",
        "itagent",
        "--identity",
        "env:ssh-test",
        "--reason",
        "test",
        *extra,
    ]


def save_profile(home, **kw):
    ProfileStore(home / "profile").save(Profile.model_validate(kw), "t")


def audit_actions(home):
    from it_agent.audit import AuditLog

    with AuditLog(home / "audit.db") as a:
        return [(e.action, e.result) for e in a.entries()]


def test_ssh_collects_facts_and_records_them(home, runner, capsys):
    assert main(ssh_args()) == 0
    out = capsys.readouterr().out
    assert "hostname pve1" in out and "Debian GNU/Linux 12" in out
    assert "kernel 6.8.0-31-generic" in out and "uptime 1d 10h 17m" in out
    assert ("ssh_collect", "started") in audit_actions(home)
    assert ("ssh_collect", "ok") in audit_actions(home)
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_host_facts("192.168.1.10")
    assert stored is not None and stored.hostname == "pve1" and stored.uptime_seconds == 123456
    assert {c["argv"] for c in runner.calls} == {COMMANDS[n] for n in FACT_COMMANDS}


def test_ssh_json_format_is_structured(home, runner, capsys):
    assert main(ssh_args("--format", "json")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["hostname"] == "pve1"
    assert data["os"] == "Debian GNU/Linux 12 (bookworm)"
    assert data["kernel"] == "6.8.0-31-generic"
    assert data["uptime_seconds"] == 123456
    assert data["conflicts"] == []


def test_ssh_kill_switch_refuses_before_any_connection(home, runner, capsys):
    KillSwitch(home / "KILL").engage("cli:test", "drill")
    assert main(ssh_args()) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert runner.calls == []
    assert ("ssh_collect", "denied:kill_switch") in audit_actions(home)


def test_ssh_out_of_scope_never_connects(home, runner, capsys):
    assert main(ssh_args(target="10.0.0.10")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert runner.calls == []


@pytest.mark.parametrize("target", ["192.168.1.10;id", "-oProxyCommand=id", "itagent@192.168.1.10"])
def test_ssh_injection_targets_never_connect(home, runner, target):
    try:
        rc = main(ssh_args(target=target))
    except SystemExit as e:  # argparse itself refuses a leading-dash target
        rc = e.code
    assert rc != 0
    assert runner.calls == []


def test_ssh_off_limits_host_is_refused(home, runner, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.10")}]},
        ops={"off_limits": [{"id": "n", "target": f("nas")}]},
    )
    assert main(ssh_args()) == 1
    assert "off-limits" in capsys.readouterr().err
    assert runner.calls == []


def test_ssh_missing_secret_is_an_error_and_never_connects(home, runner, monkeypatch, capsys):
    monkeypatch.delenv("IT_AGENT_SECRET_SSH_TEST")
    assert main(ssh_args()) == 1
    assert "no secret for handle 'env:ssh-test'" in capsys.readouterr().err
    assert runner.calls == []


def test_ssh_bad_port_is_an_error(home, runner, capsys):
    assert main(ssh_args("--port", "70000")) == 1
    assert "bad ssh port" in capsys.readouterr().err
    assert runner.calls == []


def test_ssh_non_numeric_port_is_a_usage_error(home, runner):
    with pytest.raises(SystemExit) as e:
        main(ssh_args("--port", "abc"))
    assert e.value.code == 2
    assert runner.calls == []


def test_ssh_changed_host_key_fails_hard(home, monkeypatch, capsys):
    hostile = FakeSshRunner(
        {
            argv: SshOutput(255, b"", b"REMOTE HOST IDENTIFICATION HAS CHANGED!")
            for argv in COMMANDS.values()
        }
    )
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: hostile)
    assert main(ssh_args()) == 4
    assert "CHANGED" in capsys.readouterr().err


def test_ssh_auth_failure(home, monkeypatch, capsys):
    denied = FakeSshRunner(
        {argv: SshOutput(255, b"", b"Permission denied (publickey).") for argv in COMMANDS.values()}
    )
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: denied)
    assert main(ssh_args()) == 4
    assert "rejected the identity key" in capsys.readouterr().err


def test_ssh_hostname_conflict_with_the_latest_sweep_is_shown(home, runner, capsys):
    with Inventory(home / "inventory.db") as inv:
        from conftest import result_of

        inv.record(
            result_of(
                "192.168.1.0/24",
                Sighting("192.168.1.10", "aa:bb:cc:00:00:0a", "oldname", (22,), ("tcp",)),
            ),
            "cli:test",
        )
    assert main(ssh_args()) == 0
    out = capsys.readouterr().out
    assert "CONFLICT" in out and "oldname" in out and "pve1" in out
    # The conflict is surfaced, not applied: the profile is untouched and
    # the recorded facts keep both values in their own places.
    with Inventory(home / "inventory.db") as inv:
        assert inv.latest_host_facts("192.168.1.10").hostname == "pve1"
        assert inv.latest_sighting("192.168.1.10").hostname == "oldname"


def test_ssh_canary_secret_appears_nowhere(home, runner, monkeypatch, capsys):
    canary_key = home / CANARY / "key"
    canary_key.parent.mkdir()
    canary_key.write_text("x")
    monkeypatch.setenv("IT_AGENT_SECRET_SSH_TEST", str(canary_key))
    assert main(ssh_args()) == 0
    captured = capsys.readouterr()
    assert CANARY not in captured.out and CANARY not in captured.err
    assert CANARY.encode() not in (home / "audit.db").read_bytes()
    assert CANARY.encode() not in (home / "inventory.db").read_bytes()


def test_ssh_partial_failure_still_reports_facts(home, monkeypatch, capsys):
    responses = good_ssh_responses()
    responses[COMMANDS["uptime"]] = SshOutput(1, b"", b"gone")
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: FakeSshRunner(responses))
    assert main(ssh_args()) == 0
    out = capsys.readouterr().out
    assert "hostname pve1" in out and "commands failed: uptime" in out
