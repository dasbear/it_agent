import socket
import subprocess

import pytest

from it_agent.discovery import (
    Exclusions,
    Inventory,
    Sighting,
    SweepRefused,
    reconcile,
    sweep,
)
from it_agent.discovery.probe import SystemProber, clean_name, parse_neigh
from it_agent.discovery.sweep import DEFAULT_PORTS, parse_ports
from it_agent.profile import Profile
from it_agent.scope import parse_scope

OK = {"source": "interview", "confidence": "stated"}


def f(v):
    return {"value": v, **OK}


def scope(*nets):
    return parse_scope({"version": 1, "networks": list(nets)})


class FakeNet:
    """A scripted network. Records every probe so tests can prove what was NOT touched."""

    def __init__(self, hosts=None, arp_only=(), names=None):
        self.hosts = hosts or {}  # ip -> {"ping": bool, "ports": set}
        self.arp_only = set(arp_only)
        self.names = names or {}
        self.pinged: list[str] = []
        self.tcp: list[tuple[str, int]] = []
        self.resolved: list[str] = []
        self.ping_available = True

    def ping(self, ip):
        self.pinged.append(ip)
        return self.hosts.get(ip, {}).get("ping", False)

    def tcp_open(self, ip, port):
        self.tcp.append((ip, port))
        return port in self.hosts.get(ip, {}).get("ports", set())

    def neighbors(self):
        macs = {ip: f"aa:bb:cc:00:00:{i:02x}" for i, ip in enumerate(sorted(self.hosts), 1)}
        macs.update({ip: "de:ad:be:ef:00:01" for ip in self.arp_only})
        return macs if self.hosts or self.arp_only else {}

    def reverse_dns(self, ip):
        self.resolved.append(ip)
        return self.names.get(ip)

    def probed_ips(self):
        return {ip for ip in self.pinged} | {ip for ip, _ in self.tcp}


# --- probe parsing ---------------------------------------------------------------
def test_parse_neigh_keeps_live_rows_only():
    text = "\n".join(
        [
            "192.168.1.1 dev eth0 lladdr AA:BB:CC:DD:EE:01 REACHABLE",
            "192.168.1.9 dev eth0 lladdr aa:bb:cc:dd:ee:09 STALE",
            "192.168.1.7 dev eth0  FAILED",
            "192.168.1.8 dev eth0 lladdr aa:bb:cc:dd:ee:08 INCOMPLETE",
            "not-an-ip dev eth0 lladdr aa:bb:cc:dd:ee:02 REACHABLE",
            "192.168.1.3 dev eth0 lladdr zz:zz:zz:zz:zz:zz REACHABLE",
            "",
        ]
    )
    assert parse_neigh(text) == {
        "192.168.1.1": "aa:bb:cc:dd:ee:01",
        "192.168.1.9": "aa:bb:cc:dd:ee:09",
    }


def test_clean_name_strips_control_and_injection_characters():
    assert clean_name("nas.lan") == "nas.lan"
    assert clean_name("evil\x1b[31m host; rm -rf /") == "evil??31m?host??rm?-rf??"
    assert len(clean_name("a" * 400)) == 253
    assert clean_name("") is None and clean_name(None) is None


def test_ping_rejects_non_addresses_before_any_subprocess(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("subprocess must not run")

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(ValueError):
        SystemProber().ping("1.1.1.1; reboot")


def test_ping_missing_binary_is_reported_not_fatal(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    p = SystemProber()
    assert p.ping("127.0.0.1") is False and p.ping_available is False


def test_real_tcp_probe_against_loopback():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert SystemProber(timeout=1).tcp_open("127.0.0.1", port) is True
    finally:
        srv.close()
    assert SystemProber(timeout=1).tcp_open("127.0.0.1", port) is False


def test_real_sweep_of_loopback_finds_the_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    try:
        r = sweep("127.0.0.1/32", scope("127.0.0.0/24"), Exclusions(), SystemProber(0.5), [port])
    finally:
        srv.close()
    assert [(s.ip, s.ports) for s in r.sightings] == [("127.0.0.1", (port,))]
    assert "tcp" in r.sightings[0].via


# --- exclusions ----------------------------------------------------------------------
def profile_with(**kw):
    return Profile.model_validate(kw)


def test_exclusions_resolve_ips_cidrs_and_host_names():
    p = profile_with(
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.20")}, {"id": "noaddr"}]},
        network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]},
        ops={
            "off_limits": [
                {"id": "a", "target": f("192.168.1.99")},
                {"id": "b", "target": f("10.0.5.0/24")},
                {"id": "c", "target": f("NAS")},
                {"id": "d", "target": f("fw")},
            ]
        },
    )
    ex = Exclusions.from_profile(p)
    assert ex.unresolved == ()
    assert all(ex.covers(i) for i in ("192.168.1.99", "10.0.5.77", "192.168.1.20", "192.168.1.1"))
    assert not ex.covers("192.168.1.21")


def test_unmappable_off_limits_entries_are_reported_not_ignored():
    p = profile_with(
        systems={"hosts": [{"id": "noaddr"}]},
        ops={
            "off_limits": [
                {"id": "a", "target": f("the old printer")},
                {"id": "b", "target": f("noaddr")},
                {"id": "c"},
            ]
        },
    )
    ex = Exclusions.from_profile(p)
    assert set(ex.unresolved) == {"the old printer", "noaddr", "c (target not stated)"}


# --- sweep -----------------------------------------------------------------------------
NET = "192.168.1.0/29"  # .1-.6 usable


def run(fake, **kw):
    return sweep(
        NET, kw.pop("scope", scope("192.168.1.0/24")), kw.pop("ex", Exclusions()), fake, **kw
    )


def test_sweep_finds_hosts_by_ping_tcp_and_arp_only():
    fake = FakeNet(
        {
            "192.168.1.1": {"ping": True, "ports": {22, 443}},
            "192.168.1.2": {"ping": False, "ports": {80}},
            "192.168.1.3": {"ping": False, "ports": set()},  # firewalled: only ARP shows it
        }
    )
    r = run(fake)
    got = {s.ip: s for s in r.sightings}
    assert set(got) == {"192.168.1.1", "192.168.1.2", "192.168.1.3"}
    assert got["192.168.1.1"].ports == (22, 443) and got["192.168.1.1"].via == (
        "ping",
        "tcp",
        "arp",
    )
    assert got["192.168.1.2"].via == ("tcp", "arp")
    assert got["192.168.1.3"].via == ("arp",) and got["192.168.1.3"].ports == ()
    assert r.probed == 6 and [s.ip for s in r.sightings] == sorted(got, key=lambda i: int(i[-1]))


def test_off_limits_addresses_are_never_probed():
    import ipaddress

    ex = Exclusions(
        (ipaddress.ip_network("192.168.1.2/32"), ipaddress.ip_network("192.168.1.4/31"))
    )
    fake = FakeNet({"192.168.1.2": {"ping": True}, "192.168.1.4": {"ping": True}})
    r = run(fake, ex=ex)
    assert r.skipped_off_limits == 3  # .2, .4, .5
    assert not {"192.168.1.2", "192.168.1.4", "192.168.1.5"} & fake.probed_ips()
    assert r.sightings == []


def test_addresses_outside_scope_are_skipped_even_if_target_slipped_through():
    fake = FakeNet()
    r = sweep(NET, scope("192.168.1.0/30"), Exclusions(), fake)  # scope covers only .0-.3
    assert r.skipped_scope == 3  # .4 .5 .6
    assert fake.probed_ips() <= {"192.168.1.1", "192.168.1.2", "192.168.1.3"}


def test_too_large_range_is_refused_not_truncated():
    fake = FakeNet()
    with pytest.raises(SweepRefused, match="over the limit"):
        sweep("192.168.0.0/22", scope("192.168.0.0/16"), Exclusions(), fake, max_hosts=512)
    assert fake.probed_ips() == set()


@pytest.mark.parametrize("bad", ["not-a-range", "fd00::/64", ""])
def test_bad_or_ipv6_target_refused(bad):
    with pytest.raises(SweepRefused):
        sweep(bad, scope("192.168.1.0/24"), Exclusions(), FakeNet())


def test_unresolved_off_limits_blocks_the_sweep_unless_acknowledged():
    fake = FakeNet()
    ex = Exclusions(unresolved=("the old printer",))
    with pytest.raises(SweepRefused, match="the old printer"):
        run(fake, ex=ex)
    assert fake.probed_ips() == set()
    assert run(fake, ex=ex, allow_unresolved=True).probed == 6


def test_single_address_and_point_to_point_ranges():
    assert sweep("192.168.1.5/32", scope("192.168.1.0/24"), Exclusions(), FakeNet()).probed == 1
    assert sweep("192.168.1.4/31", scope("192.168.1.0/24"), Exclusions(), FakeNet()).probed == 2


def test_reverse_dns_only_when_asked_and_only_for_live_hosts_and_is_sanitised():
    live = {"192.168.1.1": {"ping": True}}
    fake = FakeNet(live, names={"192.168.1.1": "ok\x1bname"})
    run(fake)
    assert fake.resolved == []
    fake = FakeNet(live, names={"192.168.1.1": "nas"})
    r = run(fake, resolve_names=True)
    assert fake.resolved == ["192.168.1.1"] and r.sightings[0].hostname == "nas"


def test_ports_parsing():
    assert parse_ports(None) == DEFAULT_PORTS
    assert parse_ports("443, 22,22") == (22, 443)
    assert parse_ports("") == DEFAULT_PORTS  # nothing given means the default list
    for bad in ("x", "0", "70000", ",".join(map(str, range(1, 70)))):
        with pytest.raises(SweepRefused):
            parse_ports(bad)


# --- inventory ----------------------------------------------------------------------------
def result_of(target, *sightings):
    from it_agent.discovery.sweep import SweepResult

    return SweepResult(target=target, ports=(22,), probed=6, sightings=list(sightings))


def test_inventory_records_sweeps_and_first_seen(tmp_path):
    with Inventory(tmp_path / "inv.db") as inv:
        assert inv.latest() is None
        a = inv.record(
            result_of(NET, Sighting("192.168.1.1", "aa:aa:aa:aa:aa:01", "gw", (22,), ("ping",))),
            "t",
        )
        b = inv.record(result_of(NET, Sighting("192.168.1.2", None, None, (), ("arp",))), "t")
        assert inv.latest().id == b and [s.id for s in inv.sweeps()] == [a, b]
        assert [s.ip for s in inv.sightings(a)] == ["192.168.1.1"]
        s = inv.sightings(a)[0]
        assert (s.mac, s.hostname, s.ports, s.via) == ("aa:aa:aa:aa:aa:01", "gw", (22,), ("ping",))
        assert inv.first_seen("192.168.1.1") is not None
        assert inv.first_seen("192.168.1.99") is None


def test_inventory_stores_hostile_values_as_data(tmp_path):
    evil = "x'); DROP TABLE sweeps;--"
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(result_of(NET, Sighting("192.168.1.1", None, evil, (), ("ping",))), "t")
        assert inv.sightings(sid)[0].hostname == evil
        assert inv.latest() is not None  # table still there


# --- reconcile ------------------------------------------------------------------------------
def test_reconcile_finds_forgotten_device_missing_host_and_risky_services():
    p = profile_with(
        systems={
            "hosts": [
                {"id": "pve1", "address": f("192.168.1.2")},
                {"id": "gone", "address": f("192.168.1.3")},
                {"id": "elsewhere", "address": f("10.9.9.9")},
                {"id": "nas", "address": f("192.168.1.4")},
            ]
        },
        network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]},
    )
    seen = [
        Sighting("192.168.1.1", "m1", None, (22,), ("ping",)),
        Sighting("192.168.1.2", "m2", None, (8006, 22), ("tcp",)),
        Sighting("192.168.1.5", "m5", "cam", (23, 80), ("tcp",)),  # nobody listed this
    ]
    import ipaddress

    ex = Exclusions((ipaddress.ip_network("192.168.1.4/32"),))
    rec = reconcile(p, seen, NET, "2026-11-16T00:00:00", ex)
    assert [k.entity for k, _ in rec.matched] == ["host pve1", "device fw"]
    assert [s.ip for s in rec.unrecognised] == ["192.168.1.5"]
    # "gone" is in the range and silent; "elsewhere" was not swept; "nas" is off-limits
    assert [k.entity for k in rec.not_seen] == ["host gone"]
    assert [(s.ip, port) for s, port in rec.risky] == [("192.168.1.5", 23)]
    rules = {x.rule: x for x in rec.findings()}
    assert set(rules) == {"discovery.unrecognised", "discovery.not-seen", "discovery.risky-telnet"}
    assert rules["discovery.unrecognised"].subjects == ("192.168.1.5",)
    assert rules["discovery.not-seen"].subjects == ("host gone (192.168.1.3)",)


def test_reconcile_clean_network_has_no_findings():
    p = profile_with(systems={"hosts": [{"id": "a", "address": f("192.168.1.1")}]})
    rec = reconcile(p, [Sighting("192.168.1.1", None, None, (22,), ("ping",))], NET, "t")
    assert rec.findings() == [] and len(rec.matched) == 1


def test_profile_without_addresses_flags_every_live_host_as_unrecognised():
    rec = reconcile(Profile(), [Sighting("192.168.1.1", None, None, (), ("arp",))], NET, "t")
    assert len(rec.unrecognised) == 1
