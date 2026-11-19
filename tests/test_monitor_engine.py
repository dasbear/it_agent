"""The monitor engine: target hygiene, the SSH phase, failure isolation.

Uptime is the SSH-driven check in this commit, so the reboot sequence is
exercised end to end here: collect -> observe -> next run compares.
"""

from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakeSshRunner, FakeTlsProber, cert_info, result_of
from it_agent.connectors.ssh import COMMANDS, SshCollector, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.engine import MonitorEngine
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope
from it_agent.secrets import default_secrets

HOST = "192.168.1.10"
OK = {"source": "interview", "confidence": "stated"}


@pytest.fixture
def key_file(tmp_path):
    key = tmp_path / "key"
    key.write_text("fake")
    return key


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def engine(inv, store, *, profile=None, tls=None, ssh_collector=None, exclusions=None, clock=None):
    return MonitorEngine(
        inventory=inv,
        store=store,
        profile=profile or Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=exclusions or Exclusions(),
        thresholds=THRESHOLDS,
        actor="test",
        tls_prober=tls,
        ssh_collector=ssh_collector,
        now_fn=clock or (lambda: datetime.now(UTC)),
    )


def seed_ssh_host(inv, ip=HOST):
    inv.record(
        result_of(
            "192.168.1.0/24",
            Sighting(ip, "aa:bb:cc:00:00:01", "pve1", (22,), ("tcp",)),
            ports=(22,),
        ),
        "test",
    )


def ssh_collector(runner, key_file):
    secrets = default_secrets({"IT_AGENT_SECRET_SSH_TEST": str(key_file)})
    return SshCollector(runner, secrets)


def uptime_runner(seconds):
    return FakeSshRunner({COMMANDS["uptime"]: SshOutput(0, f"{seconds}.0 1.0\n".encode())})


def run_uptime(eng):
    return eng.run(("uptime",), reason="t", ssh_user="itagent", ssh_identity="env:ssh-test")


def test_reboot_sequence_fires_once_and_resolves(inv, store, key_file):
    seed_ssh_host(inv)
    runner = uptime_runner(90000)
    eng = engine(inv, store, ssh_collector=ssh_collector(runner, key_file))
    r1 = run_uptime(eng)
    assert r1.transitions == []  # first sighting: no previous, long uptime
    runner.responses[COMMANDS["uptime"]] = SshOutput(0, b"120.0 1.0\n")
    r2 = run_uptime(eng)
    assert sorted(t.subject for t in r2.transitions) == ["rebooted", "recently-rebooted"]
    assert all(t.kind == "activated" and t.to_severity == Severity.INFO for t in r2.transitions)
    runner.responses[COMMANDS["uptime"]] = SshOutput(0, b"4000.0 1.0\n")
    r3 = run_uptime(eng)
    assert sorted(t.kind for t in r3.transitions) == ["resolved", "resolved"]
    r4 = run_uptime(eng)
    assert r4.transitions == []  # steady state is silent


def test_reboot_detected_against_discover_ssh_facts(inv, store, key_file):
    # No monitor observation yet, but `discover ssh` recorded an uptime:
    # a lower uptime now still means the host rebooted in between.
    seed_ssh_host(inv)
    inv.record_host_facts(
        target=HOST,
        actor="t",
        hostname="pve1",
        os=None,
        kernel=None,
        arch=None,
        uptime_seconds=999999,
    )
    runner = uptime_runner(60)
    eng = engine(inv, store, ssh_collector=ssh_collector(runner, key_file))
    r = run_uptime(eng)
    assert any(t.subject == "rebooted" and t.kind == "activated" for t in r.transitions)


def test_ssh_not_configured_is_coverage_not_failure(inv, store):
    seed_ssh_host(inv)
    eng = engine(inv, store)
    r = eng.run(("uptime",), reason="t")
    assert r.transitions == []
    assert {c.check for c in r.coverage} == {"uptime"}
    assert all("SSH is not configured" in c.reason for c in r.coverage)
    assert r.exit_code == 0


def test_bad_identity_handle_is_one_coverage_note_per_check(inv, store, key_file):
    seed_ssh_host(inv)
    runner = uptime_runner(100)
    eng = engine(inv, store, ssh_collector=ssh_collector(runner, key_file))
    r = eng.run(("uptime",), reason="t", ssh_user="itagent", ssh_identity="env:missing")
    assert runner.calls == []  # nothing was ever attempted
    assert len(r.coverage) == 1 and "env:missing" in r.coverage[0].reason


def test_unreachable_host_is_coverage_and_keeps_findings(inv, store, key_file):
    seed_ssh_host(inv)
    runner = uptime_runner(30)  # < 600s: recently-rebooted finding
    eng = engine(inv, store, ssh_collector=ssh_collector(runner, key_file))
    r1 = run_uptime(eng)
    assert any(t.subject == "recently-rebooted" for t in r1.transitions)
    from it_agent.connectors.ssh import HostUnreachable

    runner.raises = HostUnreachable("cannot reach 192.168.1.10")
    r2 = run_uptime(eng)
    assert r2.transitions == []  # no resolution: the host was never evaluated
    assert any(c.check == "uptime" and c.target == HOST for c in r2.coverage)
    assert any(f.subject == "recently-rebooted" for f in r2.stale)
    f = store.finding("uptime", HOST, "recently-rebooted")
    assert f is not None and f.status == "active"


def test_off_limits_host_is_never_probed(inv, store, key_file):
    seed_ssh_host(inv)
    profile = Profile.model_validate(
        {
            "systems": {
                "hosts": [{"id": "pve1", "address": {"value": HOST, **_ok()}}],
            },
            "ops": {"off_limits": [{"id": "pve1", "target": {"value": "pve1", **_ok()}}]},
        }
    )
    runner = uptime_runner(30)
    eng = engine(
        inv,
        store,
        profile=profile,
        ssh_collector=ssh_collector(runner, key_file),
        exclusions=Exclusions.from_profile(profile),
    )
    r = run_uptime(eng)
    assert runner.calls == []
    assert r.transitions == []


def _ok():
    return {"source": "interview", "confidence": "stated"}


def test_out_of_scope_host_is_never_probed(inv, store, key_file):
    inv.record(
        result_of(
            "192.168.1.0/24",
            Sighting("10.9.9.9", "aa:bb:cc:00:00:09", "stray", (22,), ("tcp",)),
            ports=(22,),
        ),
        "test",
    )
    runner = uptime_runner(30)
    eng = engine(inv, store, ssh_collector=ssh_collector(runner, key_file))
    run_uptime(eng)
    assert runner.calls == []


def test_cert_crit_drives_exit_code_2(inv, store):
    now = datetime.now(UTC)
    inv.record(
        result_of(
            "192.168.1.0/24",
            Sighting(HOST, "aa:bb:cc:00:00:01", "web.example", (443,), ("tcp",)),
            ports=(443,),
        ),
        "test",
    )
    prober = FakeTlsProber({(HOST, 443, "web.example"): cert_info(now + timedelta(days=3))})
    eng = engine(inv, store, tls=prober)
    r = eng.run(("cert",), reason="t")
    assert r.exit_code == 2 and r.has_critical
    r2 = eng.run(("cert",), reason="t")
    assert r2.transitions == [] and r2.exit_code == 2  # still critical, no repeat alert


def test_broken_check_is_coverage_and_others_still_run(inv, store, monkeypatch):
    from it_agent.monitor import checks as checks_mod

    def boom(ctx):
        raise RuntimeError("bang")

    monkeypatch.setitem(checks_mod.CHECK_FUNCS, "cert", boom)
    eng = engine(inv, store, tls=FakeTlsProber())
    r = eng.run(("cert", "dhcp"), reason="t")
    assert any(c.check == "cert" and "RuntimeError" in c.reason for c in r.coverage)
    assert any(c.check == "dhcp" for c in r.coverage)  # the other check still ran/reported


def test_duplicate_fingerprints_collapse_to_worst(inv, store, monkeypatch):
    from it_agent.monitor import checks as checks_mod
    from it_agent.monitor.checks import CheckOutcome
    from it_agent.monitor.model import Evaluation

    def dup(ctx):
        return CheckOutcome(
            evaluations=[
                Evaluation("cert", HOST, "x:443", Severity.WARN, {}, HOST),
                Evaluation("cert", HOST, "x:443", Severity.CRIT, {}, HOST),
                Evaluation("cert", HOST, "x:443", None, {}, HOST),
            ]
        )

    monkeypatch.setitem(checks_mod.CHECK_FUNCS, "cert", dup)
    eng = engine(inv, store)
    r = eng.run(("cert",), reason="t")
    assert [t.to_severity for t in r.transitions] == [Severity.CRIT]
    assert r.evaluated == 1
