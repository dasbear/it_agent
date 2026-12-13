"""The disk check's Proxmox half: storage usage from stored facts."""

from datetime import UTC, datetime

import pytest

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory, PveStorageRecord
from it_agent.monitor.checks import Context, check_disk
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope

TARGET = "192.168.1.103"


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store):
    return Context(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=datetime.now(UTC),
        display_name=lambda ip: ip,
    )


def seed(inv, *storages):
    inv.record_proxmox_facts(
        target=TARGET,
        actor="test",
        token_id="itagent@pve!agent",
        version="8.2.2",
        tls_insecure=False,
        failures=(),
        nodes=(),
        guests=(),
        storages=storages,
    )


def storage(name, used, total, avail=None):
    return PveStorageRecord("pve1", name, "dir", "active", used, total, avail)


def pve_evals(out):
    return {e.subject: e for e in out.evaluations if e.check == "disk" and e.target == TARGET}


def test_storage_usage_boundaries(inv, store):
    seed(
        inv,
        storage("calm", 849, 1000),  # 84.9%: fine
        storage("warm", 850, 1000),  # exactly 85%: warn
        storage("hot", 950, 1000),  # exactly 95%: crit
    )
    evs = pve_evals(check_disk(ctx(inv, store)))
    assert evs["pve1/calm"].severity is None and evs["pve1/calm"].detail["percent"] == 84.9
    assert evs["pve1/warm"].severity == Severity.WARN and evs["pve1/warm"].detail["percent"] == 85.0
    assert evs["pve1/hot"].severity == Severity.CRIT and evs["pve1/hot"].detail["percent"] == 95.0
    assert evs["pve1/hot"].detail["kind"] == "proxmox-storage"


def test_zero_total_is_coverage_not_a_finding(inv, store):
    seed(inv, storage("empty", 0, 0))
    out = check_disk(ctx(inv, store))
    assert pve_evals(out) == {}
    assert any("do not include used/total" in c.reason for c in out.coverage if c.target == TARGET)


def test_unrecorded_usage_keeps_the_standing_note(inv, store):
    seed(inv, storage("local", None, None))
    out = check_disk(ctx(inv, store))
    assert pve_evals(out) == {}
    reasons = [c.reason for c in out.coverage if c.target == TARGET]
    assert any("Proxmox storage usage is not checked" in r for r in reasons)


def test_mixed_usage_evaluates_what_exists_and_notes_the_rest(inv, store):
    seed(inv, storage("local", 900, 1000), storage("pbs", None, None))
    out = check_disk(ctx(inv, store))
    evs = pve_evals(out)
    assert evs["pve1/local"].severity == Severity.WARN
    assert "pve1/pbs" not in evs
    reasons = [c.reason for c in out.coverage if c.target == TARGET]
    assert any("not recorded for: pve1/pbs" in r for r in reasons)
    assert not any("is not checked" in r for r in reasons)


def test_shared_storage_evaluated_once_with_max_percentage(inv, store):
    """A cluster-shared storage across three nodes yields one evaluation using
    the conservative maximum percentage when CIFS readings disagree slightly."""
    seed(
        inv,
        PveStorageRecord("pve1", "media", "cifs", "active", 862, 1000, 138, shared=True),
        PveStorageRecord("pve2", "media", "cifs", "active", 874, 1000, 126, shared=True),
        PveStorageRecord("pve3", "media", "cifs", "active", 868, 1000, 132, shared=True),
        PveStorageRecord("pve1", "local", "dir", "active", 900, 1000, 100, shared=False),
        PveStorageRecord("pve2", "local", "dir", "active", 400, 1000, 600, shared=False),
    )
    evs = pve_evals(check_disk(ctx(inv, store)))
    assert set(evs) == {"media", "pve1/local", "pve2/local"}
    media = evs["media"]
    assert media.severity == Severity.WARN
    assert media.detail["shared"] is True
    assert media.detail["storage"] == "media"
    assert media.detail["percent"] == 87.4
    assert media.detail["nodes"] == ["pve1", "pve2", "pve3"]
    assert evs["pve1/local"].severity == Severity.WARN
    assert evs["pve2/local"].severity is None


def test_shared_on_any_node_is_treated_as_shared(inv, store):
    """If one node marks a storage shared and another marks it local in the
    same collection, treat it as shared and evaluate once."""
    seed(
        inv,
        PveStorageRecord("pve1", "nas", "cifs", "active", 950, 1000, 50, shared=True),
        PveStorageRecord("pve2", "nas", "cifs", "active", 940, 1000, 60, shared=False),
    )
    evs = pve_evals(check_disk(ctx(inv, store)))
    assert set(evs) == {"nas"}
    assert evs["nas"].severity == Severity.CRIT
    assert evs["nas"].detail["shared"] is True
    assert evs["nas"].detail["percent"] == 95.0


def test_shared_storage_missing_usage_on_one_node_still_evaluates(inv, store):
    seed(
        inv,
        PveStorageRecord("pve1", "media", "cifs", "active", 880, 1000, 120, shared=True),
        PveStorageRecord("pve2", "media", "cifs", "inactive", None, None, None, shared=True),
    )
    out = check_disk(ctx(inv, store))
    evs = pve_evals(out)
    assert set(evs) == {"media"}
    assert evs["media"].severity == Severity.WARN
    assert not any(c.target == TARGET for c in out.coverage)


def test_shared_storage_missing_usage_everywhere_is_coverage(inv, store):
    seed(
        inv,
        PveStorageRecord("pve1", "media", "cifs", "active", None, None, None, shared=True),
        PveStorageRecord("pve2", "media", "cifs", "active", None, None, None, shared=True),
    )
    out = check_disk(ctx(inv, store))
    assert pve_evals(out) == {}
    reasons = [c.reason for c in out.coverage if c.target == TARGET]
    assert any("Proxmox storage usage is not checked" in r for r in reasons)
