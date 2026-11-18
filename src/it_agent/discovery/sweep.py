"""Read-only sweep of one network range.

Every address is re-checked against the scope and the off-limits list before it
is probed, even though the caller (the gate) already checked the whole range.
A range that is too large is refused up front rather than truncated, so a typo
cannot turn into a very large scan.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.probe import Prober
from it_agent.scope import Scope

# Services worth noticing on a small network: remote admin, file sharing,
# web UIs, and a few common self-hosted apps. Not a full port scan on purpose.
DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 139, 443, 445, 631, 1883, 3000, 3389, 5000,
    5900, 8006, 8080, 8123, 8443, 9090, 32400,
)  # fmt: skip
DEFAULT_MAX_HOSTS = 512
MAX_PORTS = 64


class SweepRefused(ValueError):
    """The sweep was not started (bad range, too big, unresolved off-limits, ...)."""


@dataclass(frozen=True)
class Sighting:
    ip: str
    mac: str | None
    hostname: str | None
    ports: tuple[int, ...]
    via: tuple[str, ...]  # how we know it is there: ping, tcp, arp


BACKEND_STDLIB = "stdlib"


@dataclass
class SweepResult:
    target: str
    ports: tuple[int, ...]
    # Which probe backend produced this sweep ("stdlib" or "nmap").
    # Stored per sweep in the inventory (decision 0001): drift compares
    # sweeps by their probed port lists, not by backend, so mixed-backend
    # histories stay comparable — but the record of what ran is kept.
    backend: str = BACKEND_STDLIB
    probed: int = 0
    skipped_scope: int = 0
    skipped_off_limits: int = 0
    ping_available: bool = True
    sightings: list[Sighting] = field(default_factory=list)
    # The addresses behind the skip counts. The inventory stores them per
    # sweep so drift can tell "not probed" from "gone".
    skipped_scope_ips: tuple[str, ...] = ()
    skipped_off_limits_ips: tuple[str, ...] = ()


def parse_ports(text: str | None) -> tuple[int, ...]:
    if not text:
        return DEFAULT_PORTS
    try:
        ports = sorted({int(p) for p in text.split(",") if p.strip()})
    except ValueError:
        raise SweepRefused(f"bad port list {text!r}; use e.g. 22,80,443") from None
    if not ports or any(not 1 <= p <= 65535 for p in ports):
        raise SweepRefused("ports must be between 1 and 65535")
    if len(ports) > MAX_PORTS:
        raise SweepRefused(f"at most {MAX_PORTS} ports per sweep")
    return tuple(ports)


def partition_range(
    target: str,
    scope: Scope,
    exclusions: Exclusions,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    allow_unresolved: bool = False,
) -> tuple[ipaddress.IPv4Network, list[str], list[str], list[str]]:
    """Split a range into (network, probed, skipped-as-scope, skipped-off-limits).

    Every probe backend (stdlib, nmap) partitions through here, so the
    scope check, the off-limits list and the size limit are applied
    identically no matter what does the probing, and the skipped sets a
    backend records are exactly the addresses it did not probe.
    """
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        raise SweepRefused(
            f"{target!r} is not a network range (use CIDR, e.g. 192.168.1.0/24)"
        ) from None
    if net.version != 4:
        raise SweepRefused("only IPv4 ranges can be swept")
    if net.num_addresses > max_hosts:
        raise SweepRefused(
            f"{net} has {net.num_addresses} addresses, over the limit of {max_hosts}; "
            "sweep a smaller range or raise --max-hosts"
        )
    if exclusions.unresolved and not allow_unresolved:
        raise SweepRefused(
            "off-limits entries could not be mapped to addresses: "
            + "; ".join(exclusions.unresolved)
            + ". Give them an address in the profile, or pass --allow-unresolved."
        )
    todo: list[str] = []
    skipped_scope: list[str] = []
    skipped_off_limits: list[str] = []
    for addr in net.hosts() if net.prefixlen < 31 else net:
        ip = str(addr)
        if not scope.allows(ip):
            skipped_scope.append(ip)
        elif exclusions.covers(ip):
            skipped_off_limits.append(ip)
        else:
            todo.append(ip)
    return net, todo, skipped_scope, skipped_off_limits


def sweep(
    target: str,
    scope: Scope,
    exclusions: Exclusions,
    prober: Prober,
    ports: Sequence[int] = DEFAULT_PORTS,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    workers: int = 32,
    resolve_names: bool = False,
    allow_unresolved: bool = False,
) -> SweepResult:
    net, todo, skipped_scope, skipped_off_limits = partition_range(
        target, scope, exclusions, max_hosts, allow_unresolved
    )
    result = SweepResult(target=str(net), ports=tuple(ports))
    result.skipped_scope = len(skipped_scope)
    result.skipped_off_limits = len(skipped_off_limits)
    result.skipped_scope_ips = tuple(skipped_scope)
    result.skipped_off_limits_ips = tuple(skipped_off_limits)
    result.probed = len(todo)

    def probe(ip: str) -> tuple[str, bool, tuple[int, ...], str | None]:
        pinged = prober.ping(ip)
        open_ports = tuple(p for p in ports if prober.tcp_open(ip, p))
        name = prober.reverse_dns(ip) if resolve_names and (pinged or open_ports) else None
        return ip, pinged, open_ports, name

    with ThreadPoolExecutor(max_workers=max(1, min(workers, 128))) as pool:
        probed = list(pool.map(probe, todo))

    # Our probes make the kernel ARP for each address, so firewalled hosts that
    # drop ping and every port still show up here with their MAC.
    neigh = prober.neighbors()
    result.ping_available = getattr(prober, "ping_available", True)
    for ip, pinged, open_ports, name in probed:
        mac = neigh.get(ip)
        via = tuple(
            v for v, ok in (("ping", pinged), ("tcp", bool(open_ports)), ("arp", bool(mac))) if ok
        )
        if via:
            result.sightings.append(Sighting(ip, mac, name, open_ports, via))
    result.sightings.sort(key=lambda s: ipaddress.ip_address(s.ip))
    return result
