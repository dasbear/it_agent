import pytest

from it_agent.discovery import Inventory, Sighting, drift_between, latest_drift
from it_agent.discovery.drift import compare_sightings
from it_agent.profile import Profile
from test_discovery import NET, f, profile_with, result_of

OLD_TS = "2026-11-16T00:00:00"
NEW_TS = "2026-11-16T01:00:00"


def sight(ip, ports=(), mac=None, hostname=None):
    return Sighting(ip, mac, hostname, tuple(ports), ("ping",) if ports or mac else ("arp",))


def test_compare_finds_new_vanished_and_port_changes():
    old = [sight("192.168.1.1", (22, 443)), sight("192.168.1.2", (8006,)), sight("192.168.1.3")]
    new = [
        sight("192.168.1.1", (22, 8080)),  # 443 closed, 8080 opened
        sight("192.168.1.2", (8006,)),
        sight("192.168.1.4", (80,)),  # new
    ]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [s.ip for s in d.new_devices] == ["192.168.1.4"]
    assert [s.ip for s in d.vanished] == ["192.168.1.3"]
    assert [(c.ip, c.opened, c.closed) for c in d.port_changes] == [
        ("192.168.1.1", (8080,), (443,))
    ]
    assert not d.is_empty()


def test_compare_identical_sightings_has_no_drift():
    seen = [sight("192.168.1.1", (22,)), sight("192.168.1.2")]
    d = compare_sightings(seen, list(seen), 1, 2, OLD_TS, NEW_TS, NET)
    assert d.is_empty() and d.findings() == []


def test_compare_sorts_by_address_not_insertion_order():
    old = [sight("192.168.1.10"), sight("192.168.1.2")]
    new = [sight("192.168.1.2")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [s.ip for s in d.vanished] == ["192.168.1.10"]


def record(inv, *sightings):
    return inv.record(result_of(NET, *sightings), "t")


def test_drift_between_two_recorded_sweeps(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1", (22,)), sight("192.168.1.2"))
        b = record(inv, sight("192.168.1.1", (22, 443)), sight("192.168.1.3"))
        d = drift_between(inv, a, b)
        assert (d.old_id, d.new_id) == (a, b)
        assert [s.ip for s in d.new_devices] == ["192.168.1.3"]
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]
        assert [(c.ip, c.opened) for c in d.port_changes] == [("192.168.1.1", (443,))]


def test_drift_between_unknown_sweep_raises(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"))
        with pytest.raises(ValueError, match="no sweep 99"):
            drift_between(inv, 1, 99)


def test_latest_drift_returns_none_with_fewer_than_two_sweeps(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        assert latest_drift(inv) is None
        record(inv, sight("192.168.1.1"))
        assert latest_drift(inv) is None


def test_latest_drift_compares_previous_sweep_of_same_target(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1", (22,)))
        inv.record(result_of("10.0.0.0/29", sight("10.0.0.1")), "t")  # different range
        b = record(inv, sight("192.168.1.1", (22, 443)))
        d = latest_drift(inv)
        assert d is not None and (d.old_id, d.new_id) == (a, b)
        assert d.target == NET


def test_latest_drift_returns_none_when_no_earlier_sweep_of_same_target(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        inv.record(result_of("10.0.0.0/29", sight("10.0.0.1")), "t")
        record(inv, sight("192.168.1.1"))
        assert latest_drift(inv) is None


def test_drift_findings_cover_new_vanished_and_port_changes():
    d = compare_sightings(
        [sight("192.168.1.1", (22,)), sight("192.168.1.2")],
        [sight("192.168.1.1", (22, 443)), sight("192.168.1.3")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
    )
    rules = {x.rule: x for x in d.findings()}
    assert set(rules) == {
        "drift.new-device",
        "drift.vanished-device",
        "drift.port-opened",
    }
    assert rules["drift.new-device"].subjects == ("192.168.1.3",)
    assert rules["drift.vanished-device"].subjects == ("192.168.1.2",)
    assert rules["drift.port-opened"].subjects == ("192.168.1.1",)


def test_drift_findings_flag_profile_conflicts_but_do_not_edit_the_profile():
    p = profile_with(
        systems={"hosts": [{"id": "gone", "address": f("192.168.1.2")}]},
        network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]},
    )
    d = compare_sightings(
        [sight("192.168.1.1", (22,)), sight("192.168.1.2")],
        [sight("192.168.1.1", (22, 443)), sight("192.168.1.3")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
    )
    conflicts = d.conflicts(p)
    assert conflicts == [
        "192.168.1.2 (host gone) vanished but is still listed in the profile",
        "192.168.1.3 appeared but is not listed in the profile",
        "192.168.1.1 (device fw) changed ports: opened 443",
    ]
    rules = {x.rule for x in d.findings(p)}
    assert "drift.profile-conflict" in rules
    # The profile object itself is untouched: still lists the vanished host.
    assert [h.id for h in p.systems.hosts] == ["gone"]


def test_drift_findings_without_a_profile_have_no_conflict_finding():
    d = compare_sightings([sight("192.168.1.1")], [sight("192.168.1.2")], 1, 2, OLD_TS, NEW_TS, NET)
    assert "drift.profile-conflict" not in {x.rule for x in d.findings()}
    # An empty profile lists nothing, so every change is a conflict.
    assert "drift.profile-conflict" in {x.rule for x in d.findings(Profile())}
