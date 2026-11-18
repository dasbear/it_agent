"""Nmap probe backend for the sweep (decision 0001).

The stdlib sweep stays the default, zero-dependency fallback. This backend
produces the same ``SweepResult`` / ``Sighting`` records from an nmap
connect scan, through the same partitioning of the range into probed and
skipped addresses, so reconcile, drift and report cannot tell which
backend produced a sweep — and do not need to.

Everything about the invocation is fixed by this module, not by the
caller:

* The argument list is built only from values this module validated:
  the probed addresses and skipped addresses come from the sweep's own
  range partitioning (canonical IP strings derived from the CIDR, never
  raw user text), and the port list comes from ``parse_ports``. There is
  no passthrough for extra nmap arguments anywhere in the CLI or the
  tool API, so there is nowhere for ``--script``, ``-iL``, ``--proxies``
  or an output-file option to land.
* Connect scan only (``-sT``): no UDP scan, no OS detection, no NSE
  scripts, no version detection, normal timing (``-T3``) with bounded
  retries and a bounded per-host timeout. XML goes to stdout
  (``-oX -``), never to a file.
* Exclusions are enforced twice: skipped addresses are passed to nmap
  via ``--exclude``, and the parsed results are post-filtered to the
  probed set, so an excluded host that appears in the XML anyway is
  dropped and recorded as skipped, never as a sighting.
* ``-Pn`` makes nmap's <status> element worthless as a sign of life: it
  reports every target ``up`` with reason ``user-set``, dead addresses
  included. The parser therefore demands positive evidence before a
  host becomes a sighting — a MAC, a port that answered, or a response
  reason other than ``no-response`` (see ``parse_nmap_xml``). Dead
  addresses are probed and absent, recorded exactly as the stdlib
  backend records them: not at all.

The XML is untrusted, network-influenced data. It is parsed with the
stdlib ElementTree parser only, the input is size-capped, and any
DOCTYPE that carries a DTD — an internal subset, an ENTITY
declaration, or a SYSTEM/PUBLIC external DTD, i.e. every XXE or
entity-expansion vector — is rejected outright. The one DOCTYPE that
is accepted is the bare ``<!DOCTYPE nmaprun>`` real nmap output always
carries: it declares nothing and defines nothing. Hostnames are
sanitised with the same ``clean_name``
the stdlib probe uses before they are stored. Service product/version
strings are read by nobody: they are not stored and not shown, so a
banner cannot reach a terminal or the inventory through this backend.
A malformed document fails the whole sweep and nothing is recorded —
the inventory write happens only after a sweep returns successfully.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Protocol

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.probe import clean_name
from it_agent.discovery.sweep import (
    DEFAULT_MAX_HOSTS,
    Sighting,
    SweepRefused,
    SweepResult,
    partition_range,
)
from it_agent.scope import Scope

BACKEND = "nmap"

# nmap XML for a /24 with a few dozen hosts is tens of kilobytes. The cap
# is generous and still small enough that a hostile or broken document
# cannot make the parser chew on unbounded input.
MAX_XML_BYTES = 16 * 1024 * 1024
MAX_RTT_SECONDS = 1  # bound on one probe round trip (--max-rtt-timeout)
HOST_TIMEOUT_SECONDS = 60  # per host, handed to nmap (--host-timeout)
MAX_RETRIES = 1
TIMEOUT_PER_HOST = 10  # seconds of overall subprocess budget per probed host
MIN_TIMEOUT = 120
MAX_TIMEOUT = 1800

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


class NmapFailed(Exception):
    """The nmap run or its output failed. Messages are fixed strings: no raw stderr."""


@dataclass(frozen=True)
class _Completed:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


class NmapRunner(Protocol):
    """Transport: run one fixed nmap argument list, return raw output."""

    def run(self, argv: list[str], timeout: float) -> _Completed: ...


class SystemNmapRunner:
    def run(self, argv: list[str], timeout: float) -> _Completed:
        res = subprocess.run(  # noqa: S603
            argv,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
        return _Completed(res.returncode, res.stdout, res.stderr)


def nmap_timeout(probed: int) -> float:
    """Overall subprocess budget: bounded below and above, scales with range size."""
    return float(min(MAX_TIMEOUT, max(MIN_TIMEOUT, probed * TIMEOUT_PER_HOST)))


def nmap_argv(
    targets: list[str],
    ports: tuple[int, ...],
    excluded: tuple[str, ...] = (),
) -> list[str]:
    """The local nmap command line. Pure, so tests can inspect every flag.

    ``targets`` and ``excluded`` are canonical IP strings produced by the
    range partitioning, and ``ports`` is the validated probed list, so no
    element can begin with ``-`` or contain a separator nmap would read
    as another option.
    """
    argv = [
        "nmap",
        "-sT",  # connect scan only: no UDP, no OS detection, no scripts
        "-Pn",  # every target was already chosen by us; skip host discovery
        "-T3",  # normal timing, not the aggressive/insane templates
        "--max-retries",
        str(MAX_RETRIES),
        "--host-timeout",
        f"{HOST_TIMEOUT_SECONDS}s",
        "--max-rtt-timeout",
        f"{MAX_RTT_SECONDS}s",
        "-p",
        ",".join(str(p) for p in ports),
    ]
    if excluded:
        argv += ["--exclude", ",".join(excluded)]
    argv += ["-oX", "-", "--", *targets]
    return argv


def _port_evidence(ports_el: ET.Element | None) -> bool:
    """Did anything answer? Positive evidence of life from a <ports> element.

    A TCP port in state ``open`` or ``closed`` means a response came
    back. A port state carrying any reason other than ``no-response``
    also means something answered — an ICMP admin-prohibited, say.
    Collapsed <extraports> entries count the same way. A state with no
    reason at all is not evidence: the absence of a claim is not a
    claim, and real nmap output always carries a reason.
    """
    if ports_el is None:
        return False
    for port in ports_el.findall("port"):
        # UDP entries are not something this connect scan probed.
        if port.get("protocol") not in (None, "tcp"):
            continue
        state = port.find("state")
        if state is None:
            continue
        if state.get("state") in ("open", "closed"):
            return True
        reason = state.get("reason")
        if reason is not None and reason != "no-response":
            return True
    for extra in ports_el.findall("extraports"):
        if extra.get("state") in ("open", "closed"):
            return True
        for reasons in extra.findall("extrareasons"):
            reason = reasons.get("reason")
            if reason is not None and reason != "no-response":
                return True
    return False


@dataclass
class _HostAcc:
    """One device accumulated across its (possibly duplicate) host entries."""

    mac: str | None = None
    hostname: str | None = None
    open_ports: set[int] = field(default_factory=set)
    evidence: bool = False


def parse_nmap_xml(data: bytes, probed_ports: tuple[int, ...]) -> list[Sighting]:
    """Parse nmap XML output into sightings.

    Duplicate host entries for one address are merged: open ports are
    unioned, and the first non-empty MAC / hostname wins. Ports nmap
    reports that were not in the probed list are dropped — the document
    is untrusted and cannot widen what a sweep claims to have probed.
    An address element of addrtype ``mac`` alone is not a host (there is
    no IP to record), and a host entry with no address element at all is
    skipped.

    A host becomes a sighting only on positive evidence of life, never
    on its <status> element: the fixed argv uses ``-Pn``, so nmap skips
    host discovery and marks every target ``up`` with reason
    ``user-set`` whether or not anything answered. (The first live run
    trusted that status and recorded all 254 addresses of a /24 as
    sightings, some 200 of them dead.) Evidence is any of: a MAC
    address for the host (ARP answered), a probed TCP port in state
    ``open`` or ``closed`` (a response came back), or a port state
    whose reason is anything other than ``no-response`` (an ICMP
    admin-prohibited, say) — see ``_port_evidence``. A firewalled host
    that drops every port still counts when its MAC is present. A host
    whose only sign is the user-set ``up``, every port
    ``filtered``/``no-response`` and no MAC was probed and absent,
    exactly what the stdlib backend records for it: nothing. The
    <status> element is still honoured as a veto — a host nmap calls
    ``down`` is skipped — and a missing <status> is neither a veto nor
    evidence; the decision rests on evidence alone.
    """
    if len(data) > MAX_XML_BYTES:
        raise NmapFailed(f"nmap output is over the {MAX_XML_BYTES} byte limit; sweep not recorded")
    lowered = data.lower()
    if b"<!entity" in lowered:
        raise NmapFailed("nmap output declares entities; sweep not recorded")
    doctype = lowered.find(b"<!doctype")
    if doctype != -1:
        end = lowered.find(b">", doctype)
        decl = lowered[doctype:end] if end != -1 else lowered[doctype:]
        if b"[" in decl or b"system" in decl or b"public" in decl:
            raise NmapFailed("nmap output carries a DTD; sweep not recorded")
    if not data.strip():
        raise NmapFailed("nmap produced no output; sweep not recorded")
    try:
        root = ET.fromstring(data)  # noqa: S314 - DOCTYPE rejected above, stdlib parser
    except ET.ParseError:
        raise NmapFailed("nmap output is not well-formed XML; sweep not recorded") from None
    if root.tag != "nmaprun":
        raise NmapFailed("nmap output has an unexpected root element; sweep not recorded")

    allowed = set(probed_ports)
    accs: dict[str, _HostAcc] = {}
    for host in root.iter("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip: str | None = None
        mac: str | None = None
        for addr in host.findall("address"):
            raw = (addr.get("addr") or "").strip()
            kind = addr.get("addrtype") or ""
            if kind in ("ipv4", "ipv6"):
                if ip is None:
                    try:
                        ip = str(ipaddress.ip_address(raw))
                    except ValueError:
                        ip = None
            elif kind == "mac":
                candidate = raw.lower()
                if mac is None and _MAC.match(candidate):
                    mac = candidate
        if ip is None:
            continue
        hostname: str | None = None
        names = host.find("hostnames")
        if names is not None:
            for hn in names.findall("hostname"):
                hostname = clean_name(hn.get("name"))
                if hostname:
                    break
        open_ports: set[int] = set()
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                # The scan is TCP connect only; a UDP entry in the
                # document is not something this sweep probed.
                if port.get("protocol") not in (None, "tcp"):
                    continue
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                try:
                    number = int(port.get("portid") or "")
                except ValueError:
                    continue
                if number in allowed:
                    open_ports.add(number)
        acc = accs.setdefault(ip, _HostAcc())
        if acc.mac is None:
            acc.mac = mac
        if acc.hostname is None:
            acc.hostname = hostname
        acc.open_ports |= open_ports
        if mac is not None or _port_evidence(ports_el):
            acc.evidence = True
    sightings: list[Sighting] = []
    for ip, acc in accs.items():
        if not acc.evidence:
            # Probed and absent: no sighting, and (unlike a skipped
            # address) nothing in the skipped set either — the same
            # accounting the stdlib backend gives a silent address.
            continue
        ports = tuple(sorted(acc.open_ports))
        via = ("tcp", "nmap") if ports else ("nmap",)
        sightings.append(Sighting(ip, acc.mac, acc.hostname, ports, via))
    # Addresses of different IP versions are not comparable with each
    # other, so sort by (version, value) rather than by address object.
    return sorted(
        sightings,
        key=lambda s: (ipaddress.ip_address(s.ip).version, int(ipaddress.ip_address(s.ip))),
    )


def nmap_sweep(
    target: str,
    scope: Scope,
    exclusions: Exclusions,
    runner: NmapRunner,
    ports: tuple[int, ...],
    max_hosts: int = DEFAULT_MAX_HOSTS,
    allow_unresolved: bool = False,
) -> SweepResult:
    """Sweep one range with the nmap backend. Same contract as ``sweep``."""
    net, todo, skipped_scope, skipped_off_limits = partition_range(
        target, scope, exclusions, max_hosts, allow_unresolved
    )
    result = SweepResult(
        target=str(net),
        ports=tuple(ports),
        backend=BACKEND,
        probed=len(todo),
        skipped_scope=len(skipped_scope),
        skipped_off_limits=len(skipped_off_limits),
        skipped_scope_ips=tuple(skipped_scope),
        skipped_off_limits_ips=tuple(skipped_off_limits),
    )
    if not todo:
        return result
    excluded = tuple(skipped_scope + skipped_off_limits)
    argv = nmap_argv(todo, tuple(ports), excluded)
    try:
        out = runner.run(argv, timeout=nmap_timeout(len(todo)))
    except FileNotFoundError:
        raise SweepRefused(
            "nmap is not installed (not found on PATH); install nmap or use --backend stdlib"
        ) from None
    except subprocess.TimeoutExpired:
        raise NmapFailed("nmap did not finish inside its timeout; sweep not recorded") from None
    if out.returncode != 0:
        # stderr is never copied: it can contain target and banner text.
        raise NmapFailed(f"nmap exited with status {out.returncode}; sweep not recorded")
    sightings = parse_nmap_xml(out.stdout, tuple(ports))
    probed = set(todo)
    result.sightings = [s for s in sightings if s.ip in probed]
    return result
