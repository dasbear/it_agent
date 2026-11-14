"""Authorized scope: the only networks and hosts the agent may touch.

The scope is a file the operator writes and the agent cannot edit. Everything
else is denied by default (an empty scope allows nothing).

Notes on safety:
- Hostnames are matched by exact name and are never resolved. Resolving would
  let DNS answers (attacker-influenced) widen what counts as in scope.
- Networks that are too broad are rejected at load time to catch typos like
  ``192.168.1.0/2`` or ``0.0.0.0/0``.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

import yaml

MIN_PREFIX_V4 = 16
MIN_PREFIX_V6 = 48
_ALLOWED_KEYS = {"version", "name", "networks", "hosts"}

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ScopeError(ValueError):
    """The scope file is invalid."""


def _normalize_host(name: str) -> str:
    return name.strip().rstrip(".").lower()


@dataclass(frozen=True)
class Scope:
    name: str = "unnamed"
    networks: tuple[IPNetwork, ...] = ()
    hosts: frozenset[str] = frozenset()

    def allows(self, target: str) -> bool:
        """True if ``target`` (an IP, a CIDR, or a hostname) is inside the scope."""
        target = target.strip()
        if not target:
            return False
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            pass
        else:
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            return any(addr.version == n.version and addr in n for n in self.networks)
        if "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return False
            return any(net.version == n.version and net.subnet_of(n) for n in self.networks)
        return _normalize_host(target) in self.hosts


def parse_scope(data: object) -> Scope:
    if not isinstance(data, dict):
        raise ScopeError("scope must be a mapping")
    unknown = set(data) - _ALLOWED_KEYS
    if unknown:
        raise ScopeError(f"unknown keys: {sorted(unknown)}")
    if data.get("version") != 1:
        raise ScopeError("version must be 1")

    nets: list[IPNetwork] = []
    for raw in data.get("networks") or []:
        try:
            net = ipaddress.ip_network(str(raw), strict=True)
        except ValueError as e:
            raise ScopeError(f"bad network {raw!r}: {e}") from e
        floor = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
        if net.prefixlen < floor:
            raise ScopeError(f"network {raw!r} is too broad (minimum /{floor})")
        nets.append(net)

    hosts: set[str] = set()
    for raw in data.get("hosts") or []:
        if not isinstance(raw, str) or not _normalize_host(raw):
            raise ScopeError(f"bad host {raw!r}")
        h = _normalize_host(raw)
        if "/" in h or "*" in h or h.replace(".", "").isdigit():
            raise ScopeError(f"host {raw!r} must be a plain hostname (use networks for IPs)")
        hosts.add(h)

    return Scope(
        name=str(data.get("name", "unnamed")), networks=tuple(nets), hosts=frozenset(hosts)
    )


def load_scope(path: str | Path) -> Scope:
    try:
        data = yaml.safe_load(Path(path).read_text())
    except yaml.YAMLError as e:
        raise ScopeError(f"invalid YAML: {e}") from e
    return parse_scope(data)
