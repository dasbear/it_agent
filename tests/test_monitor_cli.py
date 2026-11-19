"""``monitor`` end to end through the CLI, with fake transports — no live
network, no live SSH, no live DNS."""

from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakeResolver, FakeSshRunner, FakeTlsProber, cert_info
from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting, SweepResult
from it_agent.killswitch import KillSwitch
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
HOST = "192.168.1.10"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    key = tmp_path / "it-agent-key"
    key.write_text("not a real key; the fake transport never reads it")
    monkeypatch.setenv("IT_AGENT_SECRET_SSH_TEST", str(key))
    ProfileStore(tmp_path / "profile").save(Profile.model_validate({}), "t")
    return tmp_path


@pytest.fixture
def prober(monkeypatch):
    fake = FakeTlsProber(
        {(HOST, 443, "web.example"): cert_info(datetime.now(UTC) + timedelta(days=5))}
    )
    monkeypatch.setattr("it_agent.cli.SystemTlsProber", lambda: fake)
    return fake


@pytest.fixture
def ssh_runner(monkeypatch):
    fake = FakeSshRunner()
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: fake)
    return fake


@pytest.fixture
def resolver(monkeypatch):
    fake = FakeResolver()
    monkeypatch.setattr("it_agent.cli.SystemResolver", lambda: fake)
    return fake


def seed_sweep(home, target="192.168.1.0/24"):
    with Inventory(home / "inventory.db") as inv:
        inv.record(
            SweepResult(
                target=target,
                ports=(22, 443),
                probed=254,
                sightings=[Sighting(HOST, "aa:bb:cc:00:00:0a", "web.example", (22, 443), ("tcp",))],
            ),
            "test",
        )


def audit_actions(home):
    with AuditLog(home / "audit.db") as a:
        return [(e.action, e.result) for e in a.entries()]


def run_args(*extra):
    return ["monitor", "run", "--reason", "weekly check", *extra]


def test_run_reports_new_crit_and_exits_2(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home)
    assert main(run_args("--only", "cert")) == 2
    out = capsys.readouterr().out
    assert "NEW" in out and "certificate for web.example" in out
    assert "1 crit" in out
    assert ("monitor_run", "started") in audit_actions(home)
    assert ("monitor_run", "ok") in audit_actions(home)


def test_second_identical_run_is_quiet_but_still_exits_2(
    home, prober, ssh_runner, resolver, capsys
):
    seed_sweep(home)
    assert main(run_args("--only", "cert")) == 2
    capsys.readouterr()
    assert main(run_args("--only", "cert")) == 2
    out = capsys.readouterr().out
    assert "no changes" in out and "NEW" not in out


def test_run_all_clear_exits_0(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home)
    prober.certs[(HOST, 443, "web.example")] = cert_info(datetime.now(UTC) + timedelta(days=400))
    assert main(run_args("--only", "cert")) == 0
    out = capsys.readouterr().out
    assert "active: none" in out


def test_findings_and_digest_after_run(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home)
    assert main(run_args("--only", "cert")) == 2
    capsys.readouterr()
    assert main(["monitor", "findings"]) == 0
    out = capsys.readouterr().out
    assert "CRITICAL (1)" in out and "certificate for web.example" in out
    assert main(["monitor", "digest"]) == 0
    out = capsys.readouterr().out
    assert "# Monitoring digest" in out
    assert "## Active findings" in out and "certificate for web.example" in out
    assert "## Changes in the period" in out and "NEW" in out
    assert "## Coverage (latest run)" in out


def test_digest_and_findings_with_no_data(home, capsys):
    assert main(["monitor", "digest"]) == 0
    assert "No monitoring data yet" in capsys.readouterr().out
    assert main(["monitor", "findings"]) == 0
    assert "no active findings" in capsys.readouterr().out


def test_kill_switch_blocks_the_run_audited(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home)
    KillSwitch(home / "KILL").engage("cli:test", "test")
    assert main(run_args("--only", "cert")) == 3
    assert "kill switch" in capsys.readouterr().err
    assert prober.calls == []
    assert ("monitor_run", "denied:kill_switch") in audit_actions(home)


def test_gate_denies_when_swept_range_is_out_of_scope(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home, target="10.0.0.0/24")  # inventory claims a range the scope forbids
    assert main(run_args("--only", "cert")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert prober.calls == []


def test_malformed_monitor_yaml_fails_the_run_loudly(home, prober, capsys):
    (home / "monitor.yaml").write_text("bogus_key: 3\n")
    seed_sweep(home)
    assert main(run_args("--only", "cert")) == 1
    assert "unknown threshold" in capsys.readouterr().err
    assert prober.calls == []
    assert ("monitor_run", "started") not in audit_actions(home)


def test_unknown_only_check_is_an_error(home, capsys):
    assert main(run_args("--only", "cert,bogus")) == 1
    assert "unknown check" in capsys.readouterr().err


def test_ssh_flags_must_come_in_pairs(home, capsys):
    assert main(run_args("--ssh-user", "itagent")) == 1
    assert "go together" in capsys.readouterr().err


def test_run_with_ssh_checks_uses_the_allowlist(home, prober, ssh_runner, resolver, capsys):
    seed_sweep(home)
    code = main(
        run_args(
            "--only",
            "uptime",
            "--ssh-user",
            "itagent",
            "--ssh-identity",
            "env:ssh-test",
        )
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "no changes" in out  # canned uptime is 123456s: no reboot, not recent
    assert {c["argv"] for c in ssh_runner.calls} == {("cat", "/proc/uptime")}
