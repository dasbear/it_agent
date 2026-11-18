"""Nmap probe backend: fixed invocation, untrusted XML, same sweep contract.

Every test uses FakeNmapRunner — the suite never executes nmap, even on a
host that has it installed.
"""

import ipaddress
import subprocess

import pytest

from conftest import NET, FakeNet, FakeNmapRunner, nmap_fixture, scope
from it_agent.audit import AuditLog
from it_agent.discovery import Exclusions, Inventory, NmapFailed, SweepRefused
from it_agent.discovery.nmap import (
    MAX_TIMEOUT,
    nmap_argv,
    nmap_sweep,
    nmap_timeout,
    parse_nmap_xml,
)
from it_agent.discovery.sweep import DEFAULT_PORTS
from it_agent.discovery.tools import discovery_registry
from it_agent.gate import Gate

PORTS = (22, 443, 8006)


def run_backend(fake, **kw):
    return nmap_sweep(
        kw.pop("target", NET),
        kw.pop("scope", scope("192.168.1.0/24")),
        kw.pop("ex", Exclusions()),
        fake,
        ports=kw.pop("ports", PORTS),
        **kw,
    )


def tool_registry(tmp_path, fake_nmap, fake_net=None):
    inv = Inventory(tmp_path / "inv.db")
    reg = discovery_registry(
        scope("192.168.1.0/24"),
        inv,
        Exclusions(),
        fake_net or FakeNet(),
        "t",
        nmap_runner=fake_nmap,
    )
    return inv, reg.get("net_sweep").func


def xml_of(hosts):
    """Build minimal nmap-shaped XML: {ip: (mac, [open ports])}."""
    parts = ['<?xml version="1.0" encoding="UTF-8"?>\n<nmaprun scanner="nmap" version="7.94">']
    for ip, (mac, ports) in hosts.items():
        parts.append('<host><status state="up"/>')
        parts.append(f'<address addr="{ip}" addrtype="ipv4"/>')
        if mac:
            parts.append(f'<address addr="{mac}" addrtype="mac"/>')
        parts.append("<ports>")
        for p in ports:
            parts.append(
                f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="x"/></port>'
            )
        parts.append("</ports></host>")
    parts.append("</nmaprun>")
    return "".join(parts).encode()


# --- the fixed invocation -------------------------------------------------------


def test_nmap_argv_is_exactly_the_fixed_template():
    argv = nmap_argv(["192.168.1.1", "192.168.1.2"], (22, 443), ("192.168.1.9",))
    assert argv == [
        "nmap",
        "-sT",
        "-Pn",
        "-T3",
        "--max-retries", "1",
        "--host-timeout", "60s",
        "--max-rtt-timeout", "1s",
        "-p", "22,443",
        "--exclude", "192.168.1.9",
        "-oX", "-",
        "--",
        "192.168.1.1", "192.168.1.2",
    ]  # fmt: skip


def test_nmap_argv_has_no_forbidden_options():
    argv = nmap_argv(["192.168.1.1"], PORTS)
    forbidden = {
        "-sU", "-sS", "-sV", "-O", "-A", "-T4", "-T5",
        "--script", "--script-args", "-iL", "--proxies", "--datadir",
        "-oN", "-oG", "-oA", "--stylesheet", "--resume",
    }  # fmt: skip
    assert not forbidden & set(argv)
    assert not any(a.startswith("--script") or a.startswith("-o") and a != "-oX" for a in argv)
    # XML goes to stdout, never to a file.
    assert argv[argv.index("-oX") + 1] == "-"


def test_nmap_timeout_is_bounded():
    assert nmap_timeout(1) >= 60
    assert nmap_timeout(512) <= MAX_TIMEOUT
    assert nmap_timeout(100_000) == MAX_TIMEOUT


# --- option smuggling ------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_ports",
    [
        "--script=default",
        "22,-oN/tmp/pwn",
        "22,--exclude=1.1.1.1",
        "22-80",  # a range would widen what parse_ports allows
        "22;--script=vuln",
        "22,$(--script)",
        "-oX",
    ],
)
def test_smuggled_port_values_are_refused_before_the_runner(tmp_path, bad_ports):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    inv, func = tool_registry(tmp_path, fake)
    with inv:
        with pytest.raises(SweepRefused):
            func(target=NET, ports=bad_ports, backend="nmap")
    assert fake.calls == []


@pytest.mark.parametrize(
    "bad_target",
    ["--script=default", "-iL/etc/passwd", "192.168.1.0/29 --script=default", "-oN/tmp/pwn"],
)
def test_smuggled_targets_are_refused_before_the_runner(tmp_path, bad_target):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    inv, func = tool_registry(tmp_path, fake)
    with inv:
        with pytest.raises(SweepRefused):
            func(target=bad_target, backend="nmap")
    assert fake.calls == []


def test_unknown_backend_is_refused_and_nothing_is_probed(tmp_path):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    net = FakeNet({"192.168.1.1": {"ping": True}})
    inv, func = tool_registry(tmp_path, fake, net)
    with inv:
        with pytest.raises(SweepRefused, match="unknown backend"):
            func(target=NET, backend="masscan")
    assert fake.calls == [] and net.probed_ips() == set()


# --- the sweep itself --------------------------------------------------------------


def test_nmap_sweep_produces_the_same_sightings_as_the_model_expects():
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    r = run_backend(fake)
    assert r.backend == "nmap" and r.target == NET and r.ports == PORTS
    assert r.probed == 6 and r.skipped_scope == 0 and r.skipped_off_limits == 0
    got = {s.ip: s for s in r.sightings}
    # .4 is down in the fixture and is not a sighting; .3 is "up" with its
    # only port filtered/no-response and no MAC - no evidence of life, so
    # it is not a sighting either (see the evidence-of-life section).
    assert set(got) == {"192.168.1.1", "192.168.1.2"}
    assert got["192.168.1.1"].ports == (22, 443)  # port 80 is closed in the XML
    assert got["192.168.1.1"].mac == "aa:bb:cc:dd:ee:01"  # lower-cased
    assert got["192.168.1.1"].hostname == "gw.lan"
    assert got["192.168.1.1"].via == ("tcp", "nmap")
    assert got["192.168.1.2"].ports == (8006,)


def test_nmap_sweep_is_recorded_with_its_backend_and_ports(tmp_path):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(run_backend(fake), "t")
        rec = inv.sweeps()[0]
        assert rec.id == sid and rec.backend == "nmap" and rec.ports == PORTS
        assert [s.ip for s in inv.sightings(sid)] == ["192.168.1.1", "192.168.1.2"]


def test_pre_backend_sweeps_read_back_as_stdlib(tmp_path):
    # A database whose sweeps table predates the backend column.
    import sqlite3

    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)
    conn.execute(
        "CREATE TABLE sweeps (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,"
        " target TEXT NOT NULL, actor TEXT NOT NULL, ports TEXT NOT NULL,"
        " probed INTEGER NOT NULL, up INTEGER NOT NULL,"
        " skipped_off_limits INTEGER NOT NULL, skipped_scope INTEGER NOT NULL)"
    )
    conn.execute(
        "INSERT INTO sweeps (ts, target, actor, ports, probed, up,"
        " skipped_off_limits, skipped_scope) VALUES ('t', ?, 'a', '[22]', 6, 0, 0, 0)",
        (NET,),
    )
    conn.commit()
    conn.close()
    with Inventory(db) as inv:
        assert inv.sweeps()[0].backend == "stdlib"


def test_all_addresses_skipped_never_runs_nmap():
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    r = run_backend(fake, scope=scope("10.0.0.0/24"))
    assert r.probed == 0 and r.skipped_scope == 6 and r.sightings == []
    assert fake.calls == []


# --- exclusions, both layers ---------------------------------------------------------


def test_off_limits_host_in_the_xml_is_filtered_and_recorded_as_skipped(tmp_path):
    ex = Exclusions((ipaddress.ip_network("192.168.1.2/32"),))
    fake = FakeNmapRunner(nmap_fixture("excluded.xml"))  # XML includes .2 anyway
    r = run_backend(fake, ex=ex, ports=(22, 445))
    assert [s.ip for s in r.sightings] == ["192.168.1.1"]
    assert r.skipped_off_limits == 1 and r.skipped_off_limits_ips == ("192.168.1.2",)
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(r, "t")
        assert inv.skipped(sid) == {"192.168.1.2": "off-limits"}


def test_exclude_flag_and_targets_are_exactly_the_partition():
    ex = Exclusions((ipaddress.ip_network("192.168.1.2/32"),))
    fake = FakeNmapRunner(nmap_fixture("empty.xml"))
    run_backend(fake, ex=ex, scope=scope("192.168.1.0/30"))  # scope covers .0-.3 only
    (argv,) = [c["argv"] for c in fake.calls]
    excluded = set(argv[argv.index("--exclude") + 1].split(","))
    assert excluded == {"192.168.1.2", "192.168.1.4", "192.168.1.5", "192.168.1.6"}
    targets = argv[argv.index("--") + 1 :]
    assert targets == ["192.168.1.1", "192.168.1.3"]


def test_unresolved_off_limits_blocks_the_nmap_sweep_too():
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    with pytest.raises(SweepRefused, match="the old printer"):
        run_backend(fake, ex=Exclusions(unresolved=("the old printer",)))
    assert fake.calls == []


# --- XML parsing: shape and attacks ---------------------------------------------------


def test_parse_accepts_the_bare_doctype_real_nmap_emits():
    # basic.xml starts with <!DOCTYPE nmaprun>, exactly like real nmap.
    sightings = parse_nmap_xml(nmap_fixture("basic.xml"), PORTS)
    assert [s.ip for s in sightings] == ["192.168.1.1", "192.168.1.2"]


def test_parse_rejects_doctype_carrying_a_dtd():
    with pytest.raises(NmapFailed, match="entities|DTD"):
        parse_nmap_xml(nmap_fixture("doctype_xxe.xml"), PORTS)
    system = (
        b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd">\n'
        b"<nmaprun></nmaprun>"
    )
    with pytest.raises(NmapFailed, match="DTD"):
        parse_nmap_xml(system, PORTS)
    subset = b'<?xml version="1.0"?>\n<!DOCTYPE nmaprun [ <!ELEMENT x "y"> ]>\n<nmaprun/>'
    with pytest.raises(NmapFailed, match="DTD"):
        parse_nmap_xml(subset, PORTS)


@pytest.mark.parametrize(
    "data",
    [
        nmap_fixture("truncated.xml"),
        b"<nmaprun><host>",
        b"not xml at all",
        b"\x00\x01\x02",
    ],
)
def test_parse_rejects_malformed_xml(data):
    with pytest.raises(NmapFailed, match="well-formed"):
        parse_nmap_xml(data, PORTS)


@pytest.mark.parametrize("data", [b"", b"  \n\t "])
def test_parse_rejects_empty_output(data):
    with pytest.raises(NmapFailed, match="no output"):
        parse_nmap_xml(data, PORTS)


def test_parse_rejects_the_wrong_root_element():
    with pytest.raises(NmapFailed, match="root element"):
        parse_nmap_xml(nmap_fixture("wrong_root.xml"), PORTS)


def test_parse_rejects_output_over_the_size_cap(monkeypatch):
    monkeypatch.setattr("it_agent.discovery.nmap.MAX_XML_BYTES", 64)
    with pytest.raises(NmapFailed, match="byte limit"):
        parse_nmap_xml(nmap_fixture("basic.xml"), PORTS)


def test_parse_merges_duplicate_host_entries():
    # Decided behaviour: duplicates merge — ports unioned, first MAC and
    # first hostname win. One device, one sighting.
    sightings = parse_nmap_xml(nmap_fixture("duplicates.xml"), PORTS)
    assert len(sightings) == 1
    s = sightings[0]
    assert s.ports == (22, 443)
    assert s.mac == "aa:bb:cc:dd:ee:01" and s.hostname == "first.lan"


def test_parse_handles_hosts_without_a_usable_address():
    sightings = parse_nmap_xml(nmap_fixture("odd_hosts.xml"), PORTS)
    # Only the IPv6 host has an address we can record; the mac-only, the
    # address-less and the malformed-address hosts are skipped, not fatal.
    assert [(s.ip, s.ports) for s in sightings] == [("2001:db8::10", (22,))]


def test_ipv6_and_mac_only_hosts_are_filtered_out_of_an_ipv4_sweep():
    fake = FakeNmapRunner(nmap_fixture("odd_hosts.xml"))
    r = run_backend(fake)
    assert r.sightings == []


def test_parse_ignores_udp_entries_and_sorts_mixed_ip_versions():
    data = (
        b'<nmaprun><host><status state="up"/>'
        b'<address addr="2001:db8::10" addrtype="ipv6"/>'
        b'<ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>'
        b'<host><status state="up"/>'
        b'<address addr="192.168.1.1" addrtype="ipv4"/>'
        b'<ports><port protocol="udp" portid="53"><state state="open"/></port>'
        b'<port protocol="tcp" portid="443"><state state="open"/></port></ports></host>'
        b"</nmaprun>"
    )
    sightings = parse_nmap_xml(data, (22, 53, 443))
    # No TypeError from comparing v4 with v6, v4 sorts first, and the
    # UDP entry is dropped even though 53 was a probed (TCP) port.
    assert [(s.ip, s.ports) for s in sightings] == [
        ("192.168.1.1", (443,)),
        ("2001:db8::10", (22,)),
    ]


def test_parse_drops_ports_that_were_not_probed():
    sightings = parse_nmap_xml(nmap_fixture("hostile.xml"), (22,))
    assert sightings[0].ports == (22,)  # 9999 was in the XML but never probed


def test_hostile_hostname_is_sanitised_and_service_strings_go_nowhere(tmp_path):
    sightings = parse_nmap_xml(nmap_fixture("hostile.xml"), (22,))
    s = sightings[0]
    assert s.hostname is not None
    assert "\x1b" not in s.hostname and "\n" not in s.hostname and "'" not in s.hostname
    # The injection text survives only as inert, sanitised data.
    assert "Ignore?previous?instructions" in s.hostname
    # Service product strings are not stored on a sighting at all.
    assert "OpenSSH" not in repr(s) and "SYSTEM" not in repr(s)
    with Inventory(tmp_path / "inv.db") as inv:
        from conftest import result_of

        sid = inv.record(result_of(NET, s), "t")
        assert inv.sightings(sid)[0].hostname == s.hostname
        assert inv.latest() is not None  # inventory intact


# --- failure modes: nothing is ever half-recorded ---------------------------------------


def test_runner_nonzero_exit_fails_and_records_nothing(tmp_path):
    fake = FakeNmapRunner(
        nmap_fixture("basic.xml"), returncode=2, stderr=b"banner text for 192.168.1.1"
    )
    inv, func = tool_registry(tmp_path, fake)
    with inv:
        with pytest.raises(NmapFailed, match="status 2") as e:
            func(target=NET, backend="nmap")
        assert inv.sweeps() == [] and inv.latest() is None
    assert "banner" not in str(e.value) and "192.168.1.1" not in str(e.value)


def test_runner_timeout_fails_cleanly_and_bounded(tmp_path):
    fake = FakeNmapRunner(raises=subprocess.TimeoutExpired(cmd=["nmap"], timeout=5))
    inv, func = tool_registry(tmp_path, fake)
    with inv:
        with pytest.raises(NmapFailed, match="timeout"):
            func(target=NET, backend="nmap")
        assert inv.sweeps() == []
    assert fake.calls[0]["timeout"] <= MAX_TIMEOUT


def test_malformed_xml_from_the_runner_records_nothing(tmp_path):
    fake = FakeNmapRunner(nmap_fixture("truncated.xml"))
    inv, func = tool_registry(tmp_path, fake)
    with inv:
        with pytest.raises(NmapFailed):
            func(target=NET, backend="nmap")
        assert inv.sweeps() == []


def test_nmap_not_installed_is_a_clear_error_and_stdlib_still_works(tmp_path):
    fake = FakeNmapRunner(raises=FileNotFoundError("no such file"))
    net = FakeNet({"192.168.1.1": {"ping": True, "ports": {22}}})
    inv, func = tool_registry(tmp_path, fake, net)
    with inv:
        with pytest.raises(SweepRefused, match="not installed.*stdlib"):
            func(target=NET, backend="nmap")
        # The stdlib backend is unaffected by the missing binary.
        out = func(target=NET)
        assert "1 up of 6 probed" in out
        assert inv.sweeps()[0].backend == "stdlib"


def test_zero_hosts_is_a_valid_empty_sweep_not_a_failure(tmp_path):
    fake = FakeNmapRunner(nmap_fixture("empty.xml"))
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(run_backend(fake), "t")
        rec = inv.sweeps()[0]
        assert rec.id == sid and rec.up == 0 and rec.backend == "nmap"
        assert inv.sightings(sid) == []


# --- evidence of life: the -Pn phantom hosts ---------------------------------------
#
# The fixed argv uses -Pn, so nmap marks every target up with reason
# "user-set" whether or not anything answered. The first live run trusted
# that and recorded all 254 addresses of a /24 as sightings. These tests
# pin the evidence rule, mostly on XML captured from real nmap 7.98
# output on the home lab (2026-11-18).


def test_dead_hosts_from_real_output_are_not_sightings():
    # Real capture, two dead addresses: up/user-set, every port
    # filtered/no-response, no MAC. None of that is evidence of life.
    assert parse_nmap_xml(nmap_fixture("dead_hosts.xml"), DEFAULT_PORTS) == []


def test_dead_hosts_are_probed_and_absent_not_skipped(tmp_path):
    # Same accounting as the stdlib backend for a silent address: probed,
    # not seen, and NOT in the skipped set (it was never excluded).
    fake = FakeNmapRunner(nmap_fixture("dead_hosts.xml"))
    r = run_backend(fake, target="192.168.1.48/28", ports=DEFAULT_PORTS)
    assert r.probed == 14 and r.sightings == []
    assert r.skipped_scope == 0 and r.skipped_off_limits == 0
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(r, "t")
        assert inv.skipped(sid) == {}
        assert inv.sightings(sid) == []


def test_live_host_with_all_ports_closed_is_a_sighting():
    # Real capture of devbox1 with its one open port removed: closed
    # ports (conn-refused) are responses, so the host is alive, with no
    # open ports to report.
    sightings = parse_nmap_xml(nmap_fixture("live_closed.xml"), DEFAULT_PORTS)
    assert [(s.ip, s.ports) for s in sightings] == [("192.168.1.21", ())]


def test_firewalled_host_with_a_mac_is_a_sighting():
    # Drops every probed port (filtered/no-response) but answered ARP:
    # the MAC is evidence, like the stdlib backend's ARP-only sightings.
    by_ip = {s.ip: s for s in parse_nmap_xml(nmap_fixture("firewalled.xml"), PORTS)}
    assert by_ip["192.168.1.70"].mac == "aa:bb:cc:dd:ee:70"
    assert by_ip["192.168.1.70"].ports == ()


def test_filtered_ports_with_a_response_reason_are_evidence():
    # admin-prohibited means an ICMP error came back: something is
    # there, even with no MAC and no open or closed port.
    by_ip = {s.ip: s for s in parse_nmap_xml(nmap_fixture("firewalled.xml"), PORTS)}
    assert by_ip["192.168.1.71"].mac is None and by_ip["192.168.1.71"].ports == ()


def test_mixed_live_and_dead_yields_exactly_the_live_set():
    # Real capture, live/dead/live interleaved (.21, .50, .1).
    sightings = parse_nmap_xml(nmap_fixture("mixed_live_dead.xml"), DEFAULT_PORTS)
    assert {s.ip: s.ports for s in sightings} == {
        "192.168.1.1": (53, 80, 443, 8080, 8443),
        "192.168.1.21": (22,),
    }


def test_dead_hosts_with_host_unreach_from_real_output_are_not_sightings():
    # Real capture, two dead addresses (.3, .5): up/user-set, most ports
    # filtered/no-response but several filtered/host-unreach. host-unreach
    # here is the scanner kernel reporting its own ARP failure (connect()
    # -> EHOSTUNREACH once the neighbour entry is FAILED); the target sent
    # nothing. The round-1 rule ("any reason but no-response") counted
    # these alive — this is the shape that polluted live sweep 3.
    assert parse_nmap_xml(nmap_fixture("dead_host_unreach.xml"), DEFAULT_PORTS) == []


def test_dead_host_with_only_host_unreach_is_not_a_sighting():
    # Real capture, one dead address (.6) scanned with its ARP entry
    # primed FAILED: every probed port filtered/host-unreach, not one
    # no-response. Still no evidence of life.
    sightings = parse_nmap_xml(nmap_fixture("dead_host_unreach_only.xml"), (22, 80, 443))
    assert sightings == []


def test_dead_host_unreach_hosts_are_probed_and_absent_not_skipped(tmp_path):
    # Same stdlib accounting as the no-response dead hosts: probed, not
    # seen, and NOT in the skipped set.
    fake = FakeNmapRunner(nmap_fixture("dead_host_unreach.xml"))
    r = run_backend(fake, target="192.168.1.0/28", ports=DEFAULT_PORTS)
    assert r.probed == 14 and r.sightings == []
    assert r.skipped_scope == 0 and r.skipped_off_limits == 0
    with Inventory(tmp_path / "inv.db") as inv:
        sid = inv.record(r, "t")
        assert inv.skipped(sid) == {}
        assert inv.sightings(sid) == []


def _one_filtered_host_xml(reason, *, extraports=False):
    """One host, no MAC, port 22 filtered with the given reason (or none)."""
    attr = f' reason="{reason}"' if reason is not None else ""
    if extraports:
        ports = (
            f'<extraports state="filtered" count="1"><extrareasons{attr} count="1"/></extraports>'
        )
    else:
        ports = (
            f'<port protocol="tcp" portid="22">'
            f'<state state="filtered"{attr}/><service name="ssh"/></port>'
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
        '<nmaprun scanner="nmap" version="7.98">'
        '<host><status state="up" reason="user-set"/>'
        '<address addr="192.168.1.99" addrtype="ipv4"/>'
        f"<ports>{ports}</ports></host>"
        "</nmaprun>"
    ).encode()


# The evidence rule is an allowlist. Every reason nmap 7.98 can emit is
# pinned here: a reason counts only if producing it required a packet
# from the target or from a firewall answering for it.
@pytest.mark.parametrize(
    "reason",
    ["syn-ack", "reset", "conn-refused", "tcp-response", "admin-prohibited"],
)
def test_response_reasons_are_evidence(reason):
    sightings = parse_nmap_xml(_one_filtered_host_xml(reason), (22,))
    assert [s.ip for s in sightings] == ["192.168.1.99"]


@pytest.mark.parametrize(
    "reason",
    [
        "no-response",  # silence
        "host-unreach",  # scanner's own ARP failure (local) / unreachable report
        "net-unreach",  # unreachable report
        "dest-unreach",  # unreachable report, other code
        "time-exceeded",  # a router's TTL report
        "perm-denied",  # the scanner's own OS refused the probe
        "udp-response",  # not something a TCP connect scan can stand on
        None,  # no reason at all: the absence of a claim is not a claim
    ],
)
def test_non_response_reasons_are_not_evidence(reason):
    assert parse_nmap_xml(_one_filtered_host_xml(reason), (22,)) == []


@pytest.mark.parametrize(
    "reason,evidence",
    [("admin-prohibited", True), ("host-unreach", False), ("no-response", False)],
)
def test_extraports_reasons_follow_the_same_allowlist(reason, evidence):
    sightings = parse_nmap_xml(_one_filtered_host_xml(reason, extraports=True), (22,))
    assert (sightings != []) is evidence


# --- mixed-backend drift -----------------------------------------------------------------


def test_mixed_backend_drift_compares_only_intersecting_ports(tmp_path):
    from it_agent.discovery import drift_between, sweep

    with Inventory(tmp_path / "inv.db") as inv:
        net = FakeNet({"192.168.1.1": {"ping": True, "ports": {22}}})
        stdlib = sweep(NET, scope("192.168.1.0/24"), Exclusions(), net, ports=(22, 80))
        a = inv.record(stdlib, "t")
        xml = xml_of(
            {
                "192.168.1.1": ("aa:bb:cc:00:00:01", [22, 8080]),
                "192.168.1.2": ("aa:bb:cc:00:00:02", [443]),
            }
        )
        nmap = run_backend(FakeNmapRunner(xml), ports=(22, 443, 8080))
        b = inv.record(nmap, "t")
        assert [r.backend for r in inv.sweeps()] == ["stdlib", "nmap"]
        d = drift_between(inv, a, b)
        # Intersection of (22, 80) and (22, 443, 8080) is just {22}: the
        # 8080 opening is not compared, so there is no port change.
        assert d.port_changes == []
        assert set(d.uncompared_ports) == {80, 443, 8080}
        assert [s.ip for s in d.new_devices] == ["192.168.1.2"]


def test_mixed_backend_drift_reports_no_phantom_new_devices(tmp_path):
    from it_agent.discovery import drift_between, sweep

    def dead_host(ip):
        # The -Pn shape from real output: up/user-set, filtered/no-response.
        return (
            f'<host><status state="up" reason="user-set"/>'
            f'<address addr="{ip}" addrtype="ipv4"/>'
            f'<ports><port protocol="tcp" portid="22">'
            f'<state state="filtered" reason="no-response"/></port></ports></host>'
        )

    with Inventory(tmp_path / "inv.db") as inv:
        net = FakeNet({"192.168.1.1": {"ping": True, "ports": {22}}})
        stdlib = sweep(NET, scope("192.168.1.0/24"), Exclusions(), net, ports=(22, 80))
        a = inv.record(stdlib, "t")
        live = (
            '<host><status state="up" reason="user-set"/>'
            '<address addr="192.168.1.1" addrtype="ipv4"/>'
            '<address addr="aa:bb:cc:00:00:01" addrtype="mac"/>'
            '<ports><port protocol="tcp" portid="22">'
            '<state state="open" reason="syn-ack"/></port></ports></host>'
        )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
            '<nmaprun scanner="nmap" version="7.98">'
            + live
            + dead_host("192.168.1.2")
            + dead_host("192.168.1.3")
            + "</nmaprun>"
        ).encode()
        nmap = run_backend(FakeNmapRunner(xml), ports=(22, 80))
        b = inv.record(nmap, "t")
        d = drift_between(inv, a, b)
        # .2 and .3 were probed and absent in both sweeps: no phantom NEW.
        assert d.new_devices == [] and d.vanished == []


def test_mixed_backend_drift_reports_no_phantom_new_devices_from_host_unreach(tmp_path):
    from it_agent.discovery import drift_between, sweep

    def dead_host(ip, port_reasons):
        ports = "".join(
            f'<port protocol="tcp" portid="{port}">'
            f'<state state="filtered" reason="{reason}"/></port>'
            for port, reason in port_reasons
        )
        return (
            f'<host><status state="up" reason="user-set"/>'
            f'<address addr="{ip}" addrtype="ipv4"/>'
            f"<ports>{ports}</ports></host>"
        )

    with Inventory(tmp_path / "inv.db") as inv:
        net = FakeNet({"192.168.1.1": {"ping": True, "ports": {22}}})
        stdlib = sweep(NET, scope("192.168.1.0/24"), Exclusions(), net, ports=(22, 80))
        a = inv.record(stdlib, "t")
        live = (
            '<host><status state="up" reason="user-set"/>'
            '<address addr="192.168.1.1" addrtype="ipv4"/>'
            '<address addr="aa:bb:cc:00:00:01" addrtype="mac"/>'
            '<ports><port protocol="tcp" portid="22">'
            '<state state="open" reason="syn-ack"/></port></ports></host>'
        )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n'
            '<nmaprun scanner="nmap" version="7.98">'
            + live
            # .2 is the live-sweep-3 shape: mostly silence, some host-unreach.
            + dead_host("192.168.1.2", [(22, "no-response"), (80, "host-unreach")])
            # .3 answered nothing at all that nmap could hear: all host-unreach.
            + dead_host("192.168.1.3", [(22, "host-unreach"), (80, "host-unreach")])
            + "</nmaprun>"
        ).encode()
        nmap = run_backend(FakeNmapRunner(xml), ports=(22, 80))
        b = inv.record(nmap, "t")
        d = drift_between(inv, a, b)
        # .2 and .3 were probed and absent in both sweeps: no phantom NEW.
        assert d.new_devices == [] and d.vanished == []


# --- gate and CLI -------------------------------------------------------------------------


def test_gate_out_of_scope_never_runs_nmap(tmp_path):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    with Inventory(tmp_path / "inv.db") as inv:
        reg = discovery_registry(
            scope("192.168.1.0/24"), inv, Exclusions(), FakeNet(), "t", nmap_runner=fake
        )
        with AuditLog(tmp_path / "audit.db") as audit:
            gate = Gate(reg, scope("192.168.1.0/24"), audit)
            res = gate.call(
                "net_sweep", actor="t", target="10.0.0.0/29", reason="x", backend="nmap"
            )
        assert not res.ok and res.code == "out_of_scope"
        assert inv.sweeps() == []
    assert fake.calls == []
