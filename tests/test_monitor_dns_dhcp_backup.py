"""The DNS, DHCP and backup checks: inventory/profile data only."""

from datetime import UTC, datetime

import pytest

from conftest import FakeResolver, f, profile_with
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting, SweepResult
from it_agent.monitor.checks import Context, check_backup, check_dhcp, check_dns
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.resolve import ResolutionError
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope

HOST = "192.168.1.10"


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store, *, resolver=None, profile=None, allowed=None):
    return Context(
        inventory=inv,
        store=store,
        profile=profile or Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=datetime.now(UTC),
        display_name=lambda ip: ip,
        resolver=resolver,
        allowed=allowed or (lambda ip: True),
    )


def seed(inv, *sightings, probed=6, target="192.168.1.0/24"):
    inv.record(
        SweepResult(target=target, ports=(22,), probed=probed, sightings=list(sightings)),
        "test",
    )


def sighting(ip=HOST, mac="aa:bb:cc:00:00:01", hostname="web.example", ports=(22,)):
    return Sighting(ip, mac, hostname, ports, ("tcp",))


# --- dns ----------------------------------------------------------------------


def test_dns_match_is_ok(inv, store):
    seed(inv, sighting())
    resolver = FakeResolver(answers={"web.example": (HOST,)})
    out = check_dns(ctx(inv, store, resolver=resolver))
    (ev,) = out.evaluations
    assert ev.severity is None and ev.detail["resolved"] == [HOST]


def test_dns_mismatch_warns(inv, store):
    seed(inv, sighting())
    resolver = FakeResolver(answers={"web.example": ("192.168.1.99",)})
    out = check_dns(ctx(inv, store, resolver=resolver))
    (ev,) = out.evaluations
    assert ev.severity == Severity.WARN
    assert ev.detail["expected"] == [HOST] and ev.detail["resolved"] == ["192.168.1.99"]


def test_dns_failure_warns(inv, store):
    seed(inv, sighting())
    resolver = FakeResolver(errors={"web.example": ResolutionError("does not resolve")})
    out = check_dns(ctx(inv, store, resolver=resolver))
    (ev,) = out.evaluations
    assert ev.severity == Severity.WARN and "error" in ev.detail


def test_dns_no_expectation_is_observation_only(inv, store):
    profile = profile_with(network={"domains": [{"id": "example", "name": f("example.com")}]})
    resolver = FakeResolver(answers={"example.com": ("203.0.113.7",)})
    out = check_dns(ctx(inv, store, resolver=resolver, profile=profile))
    (ev,) = out.evaluations
    assert ev.severity is None and ev.detail["expected"] == []


def test_dns_off_limits_name_is_not_resolved(inv, store):
    seed(inv, sighting())
    resolver = FakeResolver(answers={"web.example": (HOST,)})
    out = check_dns(ctx(inv, store, resolver=resolver, allowed=lambda ip: ip != HOST))
    assert out.evaluations == []
    assert resolver.calls == []  # never even asked
    assert any("off-limits" in c.reason for c in out.coverage)


def test_dns_no_resolver_is_coverage(inv, store):
    out = check_dns(ctx(inv, store))
    assert any(c.check == "dns" for c in out.coverage)


# --- dhcp ---------------------------------------------------------------------


def test_dhcp_mac_conflict_warns(inv, store):
    seed(inv, sighting(mac="aa:bb:cc:00:00:01"))
    seed(inv, sighting(mac="aa:bb:cc:00:00:99"))
    out = check_dhcp(ctx(inv, store))
    conflicts = [e for e in out.evaluations if e.subject == "mac-conflict"]
    (ev,) = conflicts
    assert ev.severity == Severity.WARN
    assert ev.detail["mac_a"] == "aa:bb:cc:00:00:01"
    assert ev.detail["mac_b"] == "aa:bb:cc:00:00:99"


def test_dhcp_same_mac_is_ok_and_missing_mac_is_silent(inv, store):
    seed(
        inv,
        sighting(ip="192.168.1.10", mac="aa:bb:cc:00:00:01"),
        sighting(ip="192.168.1.11", mac=None, hostname=None),
    )
    seed(
        inv,
        sighting(ip="192.168.1.10", mac="aa:bb:cc:00:00:01"),
        sighting(ip="192.168.1.11", mac="aa:bb:cc:00:00:02", hostname=None),
    )
    out = check_dhcp(ctx(inv, store))
    conflicts = [e for e in out.evaluations if e.subject == "mac-conflict"]
    assert len(conflicts) == 1  # only .10 was evaluated; .11 lacks a MAC in sweep 1
    assert conflicts[0].severity is None


def test_dhcp_pool_usage_boundaries(inv, store):
    nine = [sighting(ip=f"192.168.1.{i}", hostname=None) for i in range(1, 10)]
    seed(inv, *nine, probed=10)  # 9/10 = 90% in use
    out = check_dhcp(ctx(inv, store))
    (pool,) = [e for e in out.evaluations if e.subject == "pool-usage"]
    assert pool.severity == Severity.WARN and pool.detail["percent"] == 90.0


def test_dhcp_pool_below_threshold_is_ok(inv, store):
    eight = [sighting(ip=f"192.168.1.{i}", hostname=None) for i in range(1, 9)]
    seed(inv, *eight, probed=10)
    out = check_dhcp(ctx(inv, store))
    (pool,) = [e for e in out.evaluations if e.subject == "pool-usage"]
    assert pool.severity is None and pool.detail["percent"] == 80.0


def test_dhcp_one_sweep_and_no_sweeps(inv, store):
    out = check_dhcp(ctx(inv, store))
    assert out.evaluations == []
    assert any("no sweeps yet" in c.reason for c in out.coverage)
    seed(inv, sighting())
    out = check_dhcp(ctx(inv, store))
    assert any(e.subject == "pool-usage" for e in out.evaluations)
    assert any("needs two" in c.reason for c in out.coverage)


# --- backup -------------------------------------------------------------------


def test_backup_claimed_but_unverifiable_is_a_standing_gap(inv, store):
    profile = profile_with(backup={"exists": f(True), "tooling": f("Proxmox Backup Server")})
    out = check_backup(ctx(inv, store, profile=profile))
    assert out.evaluations == []  # never an alarm, never a fabricated age
    (cov,) = out.coverage
    assert cov.check == "backup" and "backup status is unverified" in cov.reason


def test_backup_unknown_is_a_gap_note(inv, store):
    out = check_backup(ctx(inv, store))  # default profile: exists is unknown
    assert out.evaluations == []
    assert any("does not say whether backups exist" in c.reason for c in out.coverage)


def test_backup_absent_or_na_is_silent(inv, store):
    for value in (False, "not_applicable"):
        profile = profile_with(backup={"exists": f(value)})
        out = check_backup(ctx(inv, store, profile=profile))
        assert out.evaluations == [] and out.coverage == []
