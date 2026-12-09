import pytest

from conftest import NET, f, profile_with, result_of
from it_agent.discovery import Inventory, Sighting, drift_between, latest_drift
from it_agent.discovery.drift import (
    compare_sightings,
    drift_findings_for_report,
)
from it_agent.discovery.reconcile import reconcile
from it_agent.profile import Profile

OLD_TS = "2026-11-16T00:00:00"
NEW_TS = "2026-11-16T01:00:00"


def sight(ip, ports=(), mac=None, hostname=None):
    return Sighting(ip, mac, hostname, tuple(ports), ("ping",) if ports or mac else ("arp",))


def record(inv, *sightings, target=NET, **kw):
    return inv.record(result_of(target, *sightings, **kw), "t")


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


def test_drift_between_two_recorded_sweeps(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1", (22,)), sight("192.168.1.2"), ports=(22, 443))
        b = record(inv, sight("192.168.1.1", (22, 443)), sight("192.168.1.3"), ports=(22, 443))
        d = drift_between(inv, a, b)
        assert (d.old_id, d.new_id) == (a, b)
        assert [s.ip for s in d.new_devices] == ["192.168.1.3"]
        # .2 missed only one sweep so far: possibly vanished, not vanished.
        assert d.vanished == []
        assert [s.ip for s in d.possibly_vanished] == ["192.168.1.2"]
        assert [(c.ip, c.opened) for c in d.port_changes] == [("192.168.1.1", (443,))]


def test_drift_between_unknown_sweep_raises(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"))
        with pytest.raises(ValueError, match="no sweep 99"):
            drift_between(inv, 1, 99)


def test_drift_between_rejects_cross_target_reversed_and_same_sweep(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1"))
        b = record(inv, sight("10.0.0.1"), target="10.0.0.0/29")
        c = record(inv, sight("192.168.1.1"))
        with pytest.raises(ValueError, match="different ranges"):
            drift_between(inv, a, b)
        with pytest.raises(ValueError, match="must be earlier"):
            drift_between(inv, c, a)
        with pytest.raises(ValueError, match="must be earlier"):
            drift_between(inv, a, a)


def test_drift_between_rejects_overlapping_but_different_ranges(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1"))
        b = record(inv, sight("192.168.1.1"), target="192.168.1.0/28")
        with pytest.raises(ValueError, match="different ranges"):
            drift_between(inv, a, b)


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


def test_latest_drift_ignores_overlapping_range(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"))
        record(inv, sight("192.168.1.1"), target="192.168.1.0/28")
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
    # Only the vanished listed host is a conflict. The new device is
    # reconcile's unrecognised finding, and the profile records no ports,
    # so the port change on the listed firewall contradicts nothing.
    assert d.conflicts(p) == [
        "192.168.1.2 (host gone) vanished but is still listed in the profile",
    ]
    rules = {x.rule for x in d.findings(p)}
    assert "drift.profile-conflict" in rules
    # The profile object itself is untouched: still lists the vanished host.
    assert [h.id for h in p.systems.hosts] == ["gone"]


def test_port_change_on_listed_host_is_not_a_profile_conflict():
    p = profile_with(network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]})
    d = compare_sightings(
        [sight("192.168.1.1", (22,))],
        [sight("192.168.1.1", (22, 443))],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
    )
    assert d.conflicts(p) == []
    assert "drift.profile-conflict" not in {x.rule for x in d.findings(p)}


def test_drift_findings_without_a_profile_have_no_conflict_finding():
    d = compare_sightings([sight("192.168.1.1")], [sight("192.168.1.2")], 1, 2, OLD_TS, NEW_TS, NET)
    assert "drift.profile-conflict" not in {x.rule for x in d.findings()}
    # An empty profile lists nothing, so a vanished device contradicts nothing.
    assert "drift.profile-conflict" not in {x.rule for x in d.findings(Profile())}


# --- #1: differing port lists -----------------------------------------------
def test_differing_port_lists_only_compare_the_intersection():
    old = [sight("192.168.1.1", (22,))]
    new = [sight("192.168.1.1", (22, 443, 8080))]
    d = compare_sightings(
        old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(22, 80), new_ports=(22, 80, 443, 8080)
    )
    assert d.port_changes == []  # 443/8080 were never probed in sweep 1
    assert d.compared_ports == (22, 80)
    assert d.uncompared_ports == (443, 8080)
    assert "drift.port-opened" not in {x.rule for x in d.findings()}


def test_same_port_list_still_reports_an_opened_port():
    old = [sight("192.168.1.1", (22,))]
    new = [sight("192.168.1.1", (22, 443))]
    d = compare_sightings(
        old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(22, 443), new_ports=(22, 443)
    )
    assert [(c.ip, c.opened) for c in d.port_changes] == [("192.168.1.1", (443,))]
    assert d.uncompared_ports == ()


def test_empty_port_list_means_no_port_comparison():
    old = [sight("192.168.1.1", (22,))]
    new = [sight("192.168.1.1", (22, 443))]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(), new_ports=(22,))
    assert d.port_changes == []
    assert d.compared_ports == ()
    assert d.uncompared_ports == (22,)
    d2 = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(), new_ports=())
    assert d2.port_changes == [] and d2.uncompared_ports == ()


def test_drift_between_uses_the_stored_port_lists(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1", (22,)), ports=(22, 80))
        b = record(inv, sight("192.168.1.1", (22, 443)), ports=(22, 80, 443))
        d = drift_between(inv, a, b)
        assert d.port_changes == []
        assert d.uncompared_ports == (443,)


# --- #2: changed exclusions / scope -----------------------------------------
def test_skipped_addresses_are_not_probed_not_vanished_or_new():
    old = [sight("192.168.1.1"), sight("192.168.1.2")]
    new = [sight("192.168.1.1"), sight("192.168.1.5")]
    d = compare_sightings(
        old,
        new,
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_skipped=frozenset({"192.168.1.5"}),
        new_skipped=frozenset({"192.168.1.2"}),
    )
    assert d.new_devices == [] and d.vanished == []
    assert d.not_probed == ["192.168.1.2", "192.168.1.5"]
    rules = {x.rule for x in d.findings()}
    assert "drift.not-probed" in rules
    assert "drift.new-device" not in rules and "drift.vanished-device" not in rules


def test_whole_range_excluded_reports_nothing_as_vanished(tmp_path):
    from it_agent.discovery.sweep import SweepResult

    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        b = inv.record(
            SweepResult(
                target=NET,
                ports=(22,),
                probed=0,
                sightings=[],
                skipped_off_limits_ips=("192.168.1.1", "192.168.1.2"),
            ),
            "t",
        )
        d = drift_between(inv, a, b)
        assert d.vanished == [] and d.possibly_vanished == []
        assert d.not_probed == ["192.168.1.1", "192.168.1.2"]


def test_skipped_in_old_sweep_stays_not_probed_even_if_seen_before(tmp_path):
    from it_agent.discovery.sweep import SweepResult

    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.2"))
        b = inv.record(
            SweepResult(
                target=NET,
                ports=(22,),
                probed=5,
                sightings=[],
                skipped_off_limits_ips=("192.168.1.2",),
            ),
            "t",
        )
        c = record(inv, sight("192.168.1.2"))
        d = drift_between(inv, b, c)
        # .2 was skipped in sweep 2, so drift cannot say whether it is new.
        assert d.new_devices == [] and d.not_probed == ["192.168.1.2"]


# --- #4: MAC changes and moves ----------------------------------------------
def test_mac_change_at_same_ip_is_detected():
    old = [sight("192.168.1.1", (22,), mac="aa:aa:aa:aa:aa:01")]
    new = [sight("192.168.1.1", (22,), mac="bb:bb:bb:bb:bb:02")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [(c.ip, c.old_mac, c.new_mac) for c in d.mac_changes] == [
        ("192.168.1.1", "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02")
    ]
    assert d.new_devices == [] and d.vanished == []
    rules = {x.rule: x for x in d.findings()}
    assert rules["drift.mac-changed"].subjects == ("192.168.1.1",)


def test_missing_mac_is_not_a_mac_change():
    old = [sight("192.168.1.1", (22,), mac=None)]
    new = [sight("192.168.1.1", (22,), mac="bb:bb:bb:bb:bb:02")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert d.mac_changes == []


def test_device_moved_by_mac_is_not_new_and_vanished():
    old = [sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01")]
    new = [sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [(m.mac, m.old_ip, m.new_ip) for m in d.moved] == [
        ("aa:aa:aa:aa:aa:01", "192.168.1.2", "192.168.1.3")
    ]
    assert d.new_devices == [] and d.vanished == []
    rules = {x.rule: x for x in d.findings()}
    assert rules["drift.device-moved"].subjects == ("192.168.1.3",)


def test_two_devices_swapping_ips_are_both_moves():
    old = [
        sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01"),
        sight("192.168.1.3", (80,), mac="bb:bb:bb:bb:bb:02"),
    ]
    new = [
        sight("192.168.1.2", (80,), mac="bb:bb:bb:bb:bb:02"),
        sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"),
    ]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert len(d.moved) == 2
    assert d.new_devices == [] and d.vanished == []


def test_ambiguous_mac_is_not_matched_as_a_move():
    # The same MAC on two old addresses (e.g. a shared virtual MAC): drift
    # must not guess which one moved.
    old = [
        sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"),
        sight("192.168.1.3", mac="aa:aa:aa:aa:aa:01"),
    ]
    new = [sight("192.168.1.4", mac="aa:aa:aa:aa:aa:01")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert d.moved == []
    assert [s.ip for s in d.new_devices] == ["192.168.1.4"]
    assert [s.ip for s in d.vanished] == ["192.168.1.2", "192.168.1.3"]


def test_host_changing_both_ip_and_mac_is_new_and_vanished():
    # Nothing links the two sightings — not even the hostname — so drift
    # reports it honestly as one vanished plus one new device.
    old = [sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01", hostname="nas")]
    new = [sight("192.168.1.3", mac="bb:bb:bb:bb:bb:02", hostname="nas")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [s.ip for s in d.new_devices] == ["192.168.1.3"]
    assert [s.ip for s in d.vanished] == ["192.168.1.2"]
    assert d.moved == [] and d.mac_changes == []


# --- #5: report dedupe -------------------------------------------------------
def test_report_dedupe_drops_new_device_and_conflict_covered_by_reconcile(tmp_path):
    p = profile_with(systems={"hosts": [{"id": "gone", "address": f("192.168.1.2")}]})
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1", (22,)), sight("192.168.1.2"), ports=(22, 443))
        record(inv, sight("192.168.1.1", (22, 443)), ports=(22, 443))
        c = record(inv, sight("192.168.1.1", (22, 443)), ports=(22, 443))
        latest = inv.latest()
        rec_findings = reconcile(p, inv.sightings(latest.id), latest.target, latest.ts).findings()
        d = drift_between(inv, a, c)
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]
        rules = {x.rule for x in drift_findings_for_report(d, p, rec_findings)}
        # reconcile already says .2 was not seen and .1's ports are the
        # latest state; drift adds only the port change.
        assert "drift.profile-conflict" not in rules
        assert "drift.vanished-device" not in rules
        assert "drift.port-opened" in rules


def test_report_keeps_new_device_when_profile_lists_it(tmp_path):
    p = profile_with(systems={"hosts": [{"id": "cam", "address": f("192.168.1.3")}]})
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1", (22,)))
        record(inv, sight("192.168.1.1", (22,)), sight("192.168.1.3"))
        latest = inv.latest()
        rec_findings = reconcile(p, inv.sightings(latest.id), latest.target, latest.ts).findings()
        d = latest_drift(inv)
        assert d is not None
        rules = {x.rule for x in drift_findings_for_report(d, p, rec_findings)}
        # .3 is listed, so reconcile matches it: the change itself is news.
        assert "drift.new-device" in rules


# --- #6: flap threshold ------------------------------------------------------
def test_one_missed_sweep_is_possibly_vanished_two_is_vanished(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))
        d = latest_drift(inv)
        assert d is not None
        assert d.vanished == []
        assert [s.ip for s in d.possibly_vanished] == ["192.168.1.2"]
        assert "drift.possibly-vanished" in {x.rule for x in d.findings()}
        record(inv, sight("192.168.1.1"))
        d = latest_drift(inv)
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]
        assert d.possibly_vanished == []


def test_non_adjacent_comparison_counts_misses_from_history(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"))
        d = drift_between(inv, a, c)
        # .2 missed sweeps 2 and 3, even though only 1 and 3 were compared.
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]
        # And comparing 2 -> 3 also confirms it: the history is consulted.
        d2 = drift_between(inv, b, c)
        assert [s.ip for s in d2.vanished] == ["192.168.1.2"]


def test_device_flapping_in_the_middle_sweep_is_not_vanished(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        a = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))  # .2 misses sweep 2
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))  # back in sweep 3
        d = drift_between(inv, a, c)
        assert d.vanished == [] and d.possibly_vanished == []
        # Comparing 2 -> 3 it is a return, not a new device.
        d2 = latest_drift(inv)
        assert d2 is not None
        assert [s.ip for s in d2.returned] == ["192.168.1.2"]
        assert d2.new_devices == []
        assert "drift.device-returned" in {x.rule for x in d2.findings()}


def test_possibly_vanished_listed_host_is_not_a_profile_conflict(tmp_path):
    p = profile_with(systems={"hosts": [{"id": "gone", "address": f("192.168.1.2")}]})
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))
        d = latest_drift(inv)
        assert d is not None and d.conflicts(p) == []


def test_empty_sweeps_have_no_drift():
    d = compare_sightings([], [], 1, 2, OLD_TS, NEW_TS, NET)
    assert d.is_empty() and d.findings() == []


# --- smaller points: risky-port severity -------------------------------------
def test_newly_opened_risky_port_rates_higher():
    old = [sight("192.168.1.1", (22,))]
    cases = [
        ((23,), "high"),  # telnet: MEDIUM in RISKY, bumped to HIGH
        ((3389,), "medium"),  # rdp: LOW in RISKY, bumped to MEDIUM
        ((8080,), "medium"),  # ordinary port stays MEDIUM
    ]
    for ports, expected in cases:
        new = [sight("192.168.1.1", (22,) + ports)]
        d = compare_sightings(
            old,
            new,
            1,
            2,
            OLD_TS,
            NEW_TS,
            NET,
            old_ports=(22,) + ports,
            new_ports=(22,) + ports,
        )
        rules = {x.rule: x for x in d.findings()}
        assert rules["drift.port-opened"].severity.value == expected
        assert str(ports[0]) in rules["drift.port-opened"].title


# --- F1-F4 regression fixes --------------------------------------------------
def test_moved_device_is_not_reported_vanished_in_subsequent_sweeps(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(
            inv,
            sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01"),
            sight("192.168.1.4", (22,), mac="cc:cc:cc:cc:cc:03"),
        )
        b = record(inv, sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"))
        c = record(inv, sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"))
        d = drift_between(inv, b, c)
        # .2 moved to .3 in sweep 2 and is still online there in sweep 3;
        # .4 truly vanished and must still be reported vanished.
        assert [s.ip for s in d.vanished] == ["192.168.1.4"]
        assert d.possibly_vanished == []


def test_moved_device_suppression_requires_unambiguous_mac(tmp_path):
    # Ambiguous MAC at multiple IPs in the new sweep: no suppression.
    with Inventory(tmp_path / "ambig.db") as inv:
        record(inv, sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        b = record(
            inv,
            sight("192.168.1.3", mac="aa:aa:aa:aa:aa:01"),
            sight("192.168.1.4", mac="aa:aa:aa:aa:aa:01"),
        )
        c = record(
            inv,
            sight("192.168.1.3", mac="aa:aa:aa:aa:aa:01"),
            sight("192.168.1.4", mac="aa:aa:aa:aa:aa:01"),
        )
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]

    # Missing MAC on the absent sighting: no suppression.
    with Inventory(tmp_path / "missing.db") as inv:
        record(inv, sight("192.168.1.2", mac=None))
        b = record(inv, sight("192.168.1.3", mac="aa:aa:aa:aa:aa:01"))
        c = record(inv, sight("192.168.1.3", mac="aa:aa:aa:aa:aa:01"))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]


def test_two_devices_swapping_ips_have_no_port_changes():
    old = [
        sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01"),
        sight("192.168.1.3", (80,), mac="bb:bb:bb:bb:bb:02"),
    ]
    new = [
        sight("192.168.1.2", (80,), mac="bb:bb:bb:bb:bb:02"),
        sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"),
    ]
    d = compare_sightings(
        old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(22, 80), new_ports=(22, 80)
    )
    assert len(d.moved) == 2
    assert d.port_changes == []
    assert d.mac_changes == []
    assert d.new_devices == [] and d.vanished == []


def test_mac_change_at_same_ip_skips_port_diff():
    old = [sight("192.168.1.1", (22,), mac="aa:aa:aa:aa:aa:01")]
    new = [sight("192.168.1.1", (80, 443), mac="bb:bb:bb:bb:bb:02")]
    d = compare_sightings(
        old, new, 1, 2, OLD_TS, NEW_TS, NET, old_ports=(22, 80, 443), new_ports=(22, 80, 443)
    )
    assert d.port_changes == []
    assert [(c.ip, c.old_mac, c.new_mac) for c in d.mac_changes] == [
        ("192.168.1.1", "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02")
    ]


def test_same_mac_and_missing_mac_still_report_port_changes():
    # Same MAC with genuinely opened port still reports PortChange.
    d_same = compare_sightings(
        [sight("192.168.1.1", (22,), mac="aa:aa:aa:aa:aa:01")],
        [sight("192.168.1.1", (22, 443), mac="aa:aa:aa:aa:aa:01")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_ports=(22, 443),
        new_ports=(22, 443),
    )
    assert [(c.ip, c.opened, c.closed) for c in d_same.port_changes] == [
        ("192.168.1.1", (443,), ())
    ]

    # Missing MAC on one side keeps existing port-diff behaviour.
    d_missing = compare_sightings(
        [sight("192.168.1.1", (22,), mac=None)],
        [sight("192.168.1.1", (22, 443), mac="bb:bb:bb:bb:bb:02")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_ports=(22, 443),
        new_ports=(22, 443),
    )
    assert [(c.ip, c.opened, c.closed) for c in d_missing.port_changes] == [
        ("192.168.1.1", (443,), ())
    ]


def test_partial_move_through_new_device_reports_mac_change():
    old = [sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01")]
    new = [
        sight("192.168.1.2", (22,), mac="bb:bb:bb:bb:bb:02"),
        sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"),
    ]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [(m.mac, m.old_ip, m.new_ip) for m in d.moved] == [
        ("aa:aa:aa:aa:aa:01", "192.168.1.2", "192.168.1.3")
    ]
    assert [(c.ip, c.old_mac, c.new_mac) for c in d.mac_changes] == [
        ("192.168.1.2", "aa:aa:aa:aa:aa:01", "bb:bb:bb:bb:bb:02")
    ]


def test_partial_move_through_vanished_device_reports_mac_change():
    old = [
        sight("192.168.1.2", (22,), mac="bb:bb:bb:bb:bb:02"),
        sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01"),
    ]
    new = [sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01")]
    d = compare_sightings(old, new, 1, 2, OLD_TS, NEW_TS, NET)
    assert [(m.mac, m.old_ip, m.new_ip) for m in d.moved] == [
        ("aa:aa:aa:aa:aa:01", "192.168.1.3", "192.168.1.2")
    ]
    assert [(c.ip, c.old_mac, c.new_mac) for c in d.mac_changes] == [
        ("192.168.1.2", "bb:bb:bb:bb:bb:02", "aa:aa:aa:aa:aa:01")
    ]


def test_different_mac_at_previously_seen_ip_stays_new_not_returned(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="de:ad:be:ef:00:99"))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.new_devices] == ["192.168.1.2"]
        assert d.returned == []
        rules = {x.rule for x in d.findings()}
        assert "drift.new-device" in rules
        assert "drift.device-returned" not in rules


def test_same_mac_and_missing_mac_at_previously_seen_ip_are_returned(tmp_path):
    # Same MAC on both sides -> returned.
    with Inventory(tmp_path / "same.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.returned] == ["192.168.1.2"]
        assert d.new_devices == []

    # Missing MAC on new side -> returned.
    with Inventory(tmp_path / "missing_new.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac=None))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.returned] == ["192.168.1.2"]
        assert d.new_devices == []

    # Missing MAC on prior side -> returned.
    with Inventory(tmp_path / "missing_old.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac=None))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:aa:aa:aa:aa:01"))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.returned] == ["192.168.1.2"]
        assert d.new_devices == []


# --- F6, F10-F14 batch-2 regression fixes -----------------------------------
def test_move_detection_excludes_skipped_addresses():
    # Direction 1: .2 skipped in new sweep must not form a move with .3.
    old = [sight("192.168.1.2", (22,), mac="aa:aa:aa:aa:aa:01")]
    new = [sight("192.168.1.3", (22,), mac="aa:aa:aa:aa:aa:01")]
    d1 = compare_sightings(
        old,
        new,
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        new_skipped=frozenset({"192.168.1.2"}),
    )
    assert d1.moved == []
    assert d1.not_probed == ["192.168.1.2"]
    assert [s.ip for s in d1.new_devices] == ["192.168.1.3"]
    assert d1.vanished == []

    # Direction 2: .3 skipped in old sweep must not form a move with .2.
    d2 = compare_sightings(
        old,
        new,
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_skipped=frozenset({"192.168.1.3"}),
    )
    assert d2.moved == []
    assert d2.not_probed == ["192.168.1.3"]
    assert [s.ip for s in d2.vanished] == ["192.168.1.2"]
    assert d2.new_devices == []


def test_skipped_sweep_does_not_reset_miss_streak(tmp_path):
    from it_agent.discovery.sweep import SweepResult

    with Inventory(tmp_path / "inv.db") as inv:
        s1 = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))  # miss 1
        record(inv, sight("192.168.1.1"))  # miss 2 (confirmed vanished)
        inv.record(
            SweepResult(
                target=NET,
                ports=(22,),
                probed=5,
                sightings=[sight("192.168.1.1")],
                skipped_off_limits_ips=("192.168.1.2",),
            ),
            "t",
        )
        s5 = record(inv, sight("192.168.1.1"))  # miss 3
        d = latest_drift(inv)
        assert d is not None
        assert [s.ip for s in d.vanished] == ["192.168.1.2"]
        assert d.possibly_vanished == []

        d_span = drift_between(inv, s1, s5)
        assert [s.ip for s in d_span.vanished] == ["192.168.1.2"]
        assert d_span.possibly_vanished == []


def test_sighting_mid_streak_resets_miss_count(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))  # miss 1
        record(inv, sight("192.168.1.1"))  # miss 2
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"))  # seen alive again
        record(inv, sight("192.168.1.1"))  # fresh single miss
        d = latest_drift(inv)
        assert d is not None
        assert d.vanished == []
        assert [s.ip for s in d.possibly_vanished] == ["192.168.1.2"]


def test_skipped_in_latest_sweep_has_zero_misses_despite_prior_misses(tmp_path):
    from it_agent.discovery.sweep import SweepResult

    with Inventory(tmp_path / "inv.db") as inv:
        s1 = record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))  # miss 1
        s3 = inv.record(
            SweepResult(
                target=NET,
                ports=(22,),
                probed=5,
                sightings=[sight("192.168.1.1")],
                skipped_off_limits_ips=("192.168.1.2",),
            ),
            "t",
        )
        d = latest_drift(inv)
        assert d is not None
        assert d.vanished == []
        assert d.possibly_vanished == []

        d_span = drift_between(inv, s1, s3)
        assert d_span.vanished == []
        assert d_span.possibly_vanished == []
        assert d_span.not_probed == ["192.168.1.2"]


def test_report_dedupe_filters_subjects_per_ip(tmp_path):
    # Mixed covered/uncovered new-device finding: .4 is unrecognised in reconcile,
    # while .3 is listed in profile.
    p = profile_with(
        systems={
            "hosts": [
                {"id": "gw", "address": f("192.168.1.1")},
                {"id": "cam", "address": f("192.168.1.3")},
            ]
        }
    )
    with Inventory(tmp_path / "mixed_new.db") as inv:
        record(inv, sight("192.168.1.1"))
        record(inv, sight("192.168.1.1"), sight("192.168.1.3"), sight("192.168.1.4"))
        latest = inv.latest()
        rec_findings = reconcile(p, inv.sightings(latest.id), latest.target, latest.ts).findings()
        d = latest_drift(inv)
        assert d is not None
        raw_new = next(x for x in d.findings(p) if x.rule == "drift.new-device")
        report_findings = drift_findings_for_report(d, p, rec_findings)
        filtered = [x for x in report_findings if x.rule == "drift.new-device"]
        assert len(filtered) == 1
        assert filtered[0].subjects == ("192.168.1.3",)
        assert filtered[0].title == "1 new device(s) appeared since the last sweep"
        assert filtered[0].severity == raw_new.severity
        assert filtered[0].why == raw_new.why

    # Fully covered new-device finding is dropped completely.
    p_gw = profile_with(systems={"hosts": [{"id": "gw", "address": f("192.168.1.1")}]})
    with Inventory(tmp_path / "full_new.db") as inv:
        record(inv, sight("192.168.1.1"))
        record(inv, sight("192.168.1.1"), sight("192.168.1.4"))
        latest = inv.latest()
        rec_findings = reconcile(
            p_gw, inv.sightings(latest.id), latest.target, latest.ts
        ).findings()
        d = latest_drift(inv)
        assert d is not None
        report_findings = drift_findings_for_report(d, p_gw, rec_findings)
        assert "drift.new-device" not in {x.rule for x in report_findings}

    # Mixed covered/uncovered vanished-device finding: .2 is covered by
    # discovery.not-seen while unprofiled .3 remains.
    p_van = profile_with(
        systems={
            "hosts": [
                {"id": "gw", "address": f("192.168.1.1")},
                {"id": "gone", "address": f("192.168.1.2")},
            ]
        }
    )
    with Inventory(tmp_path / "mixed_van.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"), sight("192.168.1.3"))
        record(inv, sight("192.168.1.1"))
        record(inv, sight("192.168.1.1"))
        latest = inv.latest()
        rec_findings = reconcile(
            p_van, inv.sightings(latest.id), latest.target, latest.ts
        ).findings()
        d = latest_drift(inv)
        assert d is not None
        report_findings = drift_findings_for_report(d, p_van, rec_findings)
        filtered = [x for x in report_findings if x.rule == "drift.vanished-device"]
        assert len(filtered) == 1
        assert filtered[0].subjects == ("192.168.1.3",)
        assert filtered[0].title == "1 device(s) vanished since the last sweep"


def test_not_probed_only_drift_is_not_empty():
    old = [sight("192.168.1.1"), sight("192.168.1.2")]
    new = [sight("192.168.1.1")]
    d = compare_sightings(
        old,
        new,
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        new_skipped=frozenset({"192.168.1.2"}),
    )
    assert d.not_probed == ["192.168.1.2"]
    assert not d.is_empty()
    assert [x.rule for x in d.findings()] == ["drift.not-probed"]


def test_mac_comparisons_are_case_insensitive(tmp_path):
    # Same MAC in different case at same IP -> no mac_changes.
    d_same = compare_sightings(
        [sight("192.168.1.2", (22,), mac="aa:bb:cc:dd:ee:01")],
        [sight("192.168.1.2", (22,), mac="AA:BB:CC:DD:EE:01")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_ports=(22,),
        new_ports=(22,),
    )
    assert d_same.mac_changes == []
    assert d_same.is_empty()

    # Same MAC in different case with an opened port still reports PortChange.
    d_port = compare_sightings(
        [sight("192.168.1.2", (22,), mac="aa:bb:cc:dd:ee:01")],
        [sight("192.168.1.2", (22, 443), mac="AA:BB:CC:DD:EE:01")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
        old_ports=(22, 443),
        new_ports=(22, 443),
    )
    assert d_port.mac_changes == []
    assert [(c.ip, c.opened) for c in d_port.port_changes] == [("192.168.1.2", (443,))]

    # Move with case-changed MAC -> detected as moved, not new+vanished.
    d_move = compare_sightings(
        [sight("192.168.1.2", mac="aa:bb:cc:dd:ee:01")],
        [sight("192.168.1.3", mac="AA:BB:CC:DD:EE:01")],
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
    )
    assert len(d_move.moved) == 1
    assert (d_move.moved[0].old_ip, d_move.moved[0].new_ip) == ("192.168.1.2", "192.168.1.3")
    assert d_move.new_devices == [] and d_move.vanished == []

    # F1 move suppression in drift_between across case differences.
    with Inventory(tmp_path / "f1_case.db") as inv:
        record(inv, sight("192.168.1.2", mac="aa:bb:cc:dd:ee:01"))
        b = record(inv, sight("192.168.1.3", mac="AA:BB:CC:DD:EE:01"))
        c = record(inv, sight("192.168.1.3", mac="AA:BB:CC:DD:EE:01"))
        d = drift_between(inv, b, c)
        assert d.vanished == [] and d.possibly_vanished == []

    # F4 returned check in drift_between across case differences.
    with Inventory(tmp_path / "f4_case.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="aa:bb:cc:dd:ee:01"))
        b = record(inv, sight("192.168.1.1"))
        c = record(inv, sight("192.168.1.1"), sight("192.168.1.2", mac="AA:BB:CC:DD:EE:01"))
        d = drift_between(inv, b, c)
        assert [s.ip for s in d.returned] == ["192.168.1.2"]
        assert d.new_devices == []


def test_vanished_finding_why_does_not_hardcode_miss_count():
    d = compare_sightings([sight("192.168.1.2")], [], 1, 2, OLD_TS, NEW_TS, NET)
    vanished = next(x for x in d.findings() if x.rule == "drift.vanished-device")
    assert vanished.title == "1 device(s) vanished since the last sweep"
    when = f"Between sweeps 1 ({OLD_TS}) and 2 ({NEW_TS}). "
    assert vanished.why.startswith(when)
    explanation = vanished.why[len(when) :]
    assert not any(ch.isdigit() for ch in explanation)
    assert "consecutive" not in explanation.lower()
    assert "missed" not in explanation.lower()


# --- F9: unprofiled vanished devices reported once --------------------------
def test_unprofiled_vanished_device_reported_once_at_crossing(tmp_path):
    p = profile_with(systems={"hosts": [{"id": "gw", "address": f("192.168.1.1")}]})
    with Inventory(tmp_path / "guest.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.50"))
        s2 = record(inv, sight("192.168.1.1"))
        d12 = latest_drift(inv)
        assert d12 is not None
        assert d12.vanished == []
        assert [s.ip for s in d12.possibly_vanished] == ["192.168.1.50"]
        assert d12.vanished_misses == {"192.168.1.50": 1}

        s3 = record(inv, sight("192.168.1.1"))
        d23 = drift_between(inv, s2, s3)
        assert [s.ip for s in d23.vanished] == ["192.168.1.50"]
        assert d23.vanished_misses == {"192.168.1.50": 2}
        rec3 = reconcile(p, inv.sightings(s3), NET, inv.latest().ts).findings()
        rep23 = [
            x for x in drift_findings_for_report(d23, p, rec3) if x.rule == "drift.vanished-device"
        ]
        assert len(rep23) == 1
        assert rep23[0].subjects == ("192.168.1.50",)
        assert rep23[0].title == "1 device(s) vanished since the last sweep"

        s4 = record(inv, sight("192.168.1.1"))
        d34 = drift_between(inv, s3, s4)
        assert [s.ip for s in d34.vanished] == ["192.168.1.50"]
        assert d34.vanished_misses == {"192.168.1.50": 3}
        assert any(x.rule == "drift.vanished-device" for x in d34.findings(p))
        rec4 = reconcile(p, inv.sightings(s4), NET, inv.latest().ts).findings()
        rep34 = drift_findings_for_report(d34, p, rec4)
        assert "drift.vanished-device" not in {x.rule for x in rep34}

    # Mixed-age unprofiled devices: .50 is at miss 3 while .51 crosses at miss 2.
    with Inventory(tmp_path / "mixed_age.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.50"))
        record(inv, sight("192.168.1.1"), sight("192.168.1.51"))
        record(inv, sight("192.168.1.1"))
        s4 = record(inv, sight("192.168.1.1"))
        d = latest_drift(inv)
        assert d is not None
        assert [s.ip for s in d.vanished] == ["192.168.1.50", "192.168.1.51"]
        assert d.vanished_misses == {"192.168.1.50": 3, "192.168.1.51": 2}
        rec = reconcile(p, inv.sightings(s4), NET, inv.latest().ts).findings()
        rep = [x for x in drift_findings_for_report(d, p, rec) if x.rule == "drift.vanished-device"]
        assert len(rep) == 1
        assert rep[0].subjects == ("192.168.1.51",)
        assert rep[0].title == "1 device(s) vanished since the last sweep"


def test_unprofiled_vanished_crossing_delayed_by_skip(tmp_path):
    from it_agent.discovery.sweep import SweepResult

    p = profile_with(systems={"hosts": [{"id": "gw", "address": f("192.168.1.1")}]})
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.50"))
        record(inv, sight("192.168.1.1"))  # miss 1
        inv.record(
            SweepResult(
                target=NET,
                ports=(22,),
                probed=5,
                sightings=[sight("192.168.1.1")],
                skipped_off_limits_ips=("192.168.1.50",),
            ),
            "t",
        )
        s4 = record(inv, sight("192.168.1.1"))  # miss 2 (crossing delayed by skip)
        d34 = latest_drift(inv)
        assert d34 is not None
        assert [s.ip for s in d34.vanished] == ["192.168.1.50"]
        assert d34.vanished_misses["192.168.1.50"] == 2
        rec4 = reconcile(p, inv.sightings(s4), NET, inv.latest().ts).findings()
        rep34 = [
            x for x in drift_findings_for_report(d34, p, rec4) if x.rule == "drift.vanished-device"
        ]
        assert len(rep34) == 1
        assert rep34[0].subjects == ("192.168.1.50",)

        s5 = record(inv, sight("192.168.1.1"))  # miss 3
        d45 = latest_drift(inv)
        assert d45 is not None
        assert [s.ip for s in d45.vanished] == ["192.168.1.50"]
        assert d45.vanished_misses["192.168.1.50"] == 3
        rec5 = reconcile(p, inv.sightings(s5), NET, inv.latest().ts).findings()
        rep45 = drift_findings_for_report(d45, p, rec5)
        assert "drift.vanished-device" not in {x.rule for x in rep45}


def test_profiled_vanished_device_still_deduped_by_reconcile_not_seen(tmp_path):
    p = profile_with(
        systems={
            "hosts": [
                {"id": "gw", "address": f("192.168.1.1")},
                {"id": "gone", "address": f("192.168.1.2")},
            ]
        }
    )
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.2"))
        record(inv, sight("192.168.1.1"))  # miss 1
        s3 = record(inv, sight("192.168.1.1"))  # miss 2 (crossing)
        d23 = latest_drift(inv)
        assert d23 is not None
        assert [s.ip for s in d23.vanished] == ["192.168.1.2"]
        rec3 = reconcile(p, inv.sightings(s3), NET, inv.latest().ts).findings()
        assert any(f.rule == "discovery.not-seen" for f in rec3)
        assert "drift.vanished-device" not in {
            x.rule for x in drift_findings_for_report(d23, p, rec3)
        }

        s4 = record(inv, sight("192.168.1.1"))  # miss 3
        d34 = latest_drift(inv)
        assert d34 is not None
        assert [s.ip for s in d34.vanished] == ["192.168.1.2"]
        rec4 = reconcile(p, inv.sightings(s4), NET, inv.latest().ts).findings()
        assert any(f.rule == "discovery.not-seen" for f in rec4)
        assert "drift.vanished-device" not in {
            x.rule for x in drift_findings_for_report(d34, p, rec4)
        }


def test_unprofiled_vanished_device_returning_later_stays_returned(tmp_path):
    p = profile_with(systems={"hosts": [{"id": "gw", "address": f("192.168.1.1")}]})
    with Inventory(tmp_path / "inv.db") as inv:
        record(inv, sight("192.168.1.1"), sight("192.168.1.50", mac="aa:aa:aa:aa:aa:50"))
        record(inv, sight("192.168.1.1"))  # miss 1
        s3 = record(inv, sight("192.168.1.1"))  # miss 2 (reported once)
        rec3 = reconcile(p, inv.sightings(s3), NET, inv.latest().ts).findings()
        d23 = latest_drift(inv)
        assert d23 is not None
        assert any(
            x.rule == "drift.vanished-device" for x in drift_findings_for_report(d23, p, rec3)
        )

        s4 = record(inv, sight("192.168.1.1"))  # miss 3 (suppressed)
        rec4 = reconcile(p, inv.sightings(s4), NET, inv.latest().ts).findings()
        d34 = latest_drift(inv)
        assert d34 is not None
        assert "drift.vanished-device" not in {
            x.rule for x in drift_findings_for_report(d34, p, rec4)
        }

        record(inv, sight("192.168.1.1"), sight("192.168.1.50", mac="aa:aa:aa:aa:aa:50"))
        d45 = latest_drift(inv)
        assert d45 is not None
        assert [s.ip for s in d45.returned] == ["192.168.1.50"]
        assert d45.new_devices == []
        assert d45.vanished == []


def test_compare_sightings_fallback_emits_vanished_in_report():
    p = profile_with(
        systems={
            "hosts": [
                {"id": "gw", "address": f("192.168.1.1")},
                {"id": "gone", "address": f("192.168.1.2")},
            ]
        }
    )
    new_sightings = [sight("192.168.1.1")]
    d = compare_sightings(
        [sight("192.168.1.1"), sight("192.168.1.2"), sight("192.168.1.50")],
        new_sightings,
        1,
        2,
        OLD_TS,
        NEW_TS,
        NET,
    )
    assert d.vanished_misses == {}
    rec_findings = reconcile(p, new_sightings, NET, NEW_TS).findings()
    filtered = [
        x
        for x in drift_findings_for_report(d, p, rec_findings)
        if x.rule == "drift.vanished-device"
    ]
    assert len(filtered) == 1
    assert filtered[0].subjects == ("192.168.1.50",)
    assert filtered[0].title == "1 device(s) vanished since the last sweep"

    d_pure = compare_sightings([sight("192.168.1.50")], [], 1, 2, OLD_TS, NEW_TS, NET)
    assert d_pure.vanished_misses == {}
    pure_filtered = [
        x
        for x in drift_findings_for_report(d_pure, Profile(), [])
        if x.rule == "drift.vanished-device"
    ]
    assert len(pure_filtered) == 1
    assert pure_filtered[0].subjects == ("192.168.1.50",)
