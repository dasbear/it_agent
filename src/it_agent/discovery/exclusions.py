"""Addresses the agent must not probe, derived from the profile's off-limits list.

Off-limits entries are free text from the interview ("the NAS", "10.0.5.0/24",
"pve1"). Whatever cannot be turned into addresses is reported as *unresolved*,
and a sweep refuses to run while any exist: guessing would mean scanning
something the operator said to leave alone.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from it_agent.profile import Profile
from it_agent.profile.facts import slugify

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class Exclusions:
    networks: tuple[Net, ...] = ()
    unresolved: tuple[str, ...] = field(default_factory=tuple)  # entries we could not map

    def covers(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self.networks)

    @classmethod
    def from_profile(cls, profile: Profile) -> Exclusions:
        addresses: dict[str, str | None] = {}
        for h in profile.systems.hosts:
            addr = str(h.address.value) if h.address.known else None
            addresses[h.id] = addr
        for d in profile.network.devices:
            addresses[d.id] = str(d.address.value) if d.address.known else None

        nets: list[Net] = []
        unresolved: list[str] = []
        for item in profile.ops.off_limits:
            if not item.target.known:
                unresolved.append(f"{item.id} (target not stated)")
                continue
            raw = str(item.target.value).strip()
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
                continue
            except ValueError:
                pass
            key = slugify(raw)
            addr = addresses.get(key) or addresses.get(item.id)
            if addr:
                nets.append(ipaddress.ip_network(addr))
            else:
                unresolved.append(raw)
        return cls(tuple(nets), tuple(unresolved))
