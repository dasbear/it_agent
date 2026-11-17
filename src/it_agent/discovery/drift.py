"""Drift over time: what changed between two sweeps.

Pure comparison of sightings already stored in the inventory — no network
access, no new probes, and nothing here edits the profile. A drift finding
says the profile and the network disagree; the operator decides which one is
wrong and fixes the profile by hand (or via the interview).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.profile import Profile
from it_agent.report.model import Finding, Kind, Severity


@dataclass(frozen=True)
class PortChange:
    ip: str
    opened: tuple[int, ...] = ()
    closed: tuple[int, ...] = ()


@dataclass
class Drift:
    old_id: int
    new_id: int
    old_ts: str
    new_ts: str
    target: str
    new_devices: list[Sighting] = field(default_factory=list)
    vanished: list[Sighting] = field(default_factory=list)
    port_changes: list[PortChange] = field(default_factory=list)

    def is_empty(self) -> bool:
        return not (self.new_devices or self.vanished or self.port_changes)

    def conflicts(self, profile: Profile) -> list[str]:
        """Changes that disagree with the profile, as plain text.

        A vanished device the profile still lists, a new device the profile
        does not list, or a port change on a listed host. These are proposals
        for the operator, not edits: nothing here writes to the profile.
        """
        known: dict[str, str] = {}
        for h in profile.systems.hosts:
            if h.address.known:
                known[str(h.address.value)] = f"host {h.id}"
        for d in profile.network.devices:
            if d.address.known:
                known[str(d.address.value)] = f"device {d.id}"
        out: list[str] = []
        for s in self.vanished:
            if s.ip in known:
                out.append(f"{s.ip} ({known[s.ip]}) vanished but is still listed in the profile")
        for s in self.new_devices:
            if s.ip not in known:
                out.append(f"{s.ip} appeared but is not listed in the profile")
        for c in self.port_changes:
            if c.ip in known:
                opened = f" opened {','.join(map(str, c.opened))}" if c.opened else ""
                closed = f" closed {','.join(map(str, c.closed))}" if c.closed else ""
                out.append(f"{c.ip} ({known[c.ip]}) changed ports:{opened}{closed}")
        return out

    def findings(self, profile: Profile | None = None) -> list[Finding]:
        out: list[Finding] = []
        when = f"Between sweeps {self.old_id} ({self.old_ts}) and {self.new_id} ({self.new_ts})."
        if self.new_devices:
            ips = [s.ip for s in self.new_devices]
            out.append(
                Finding(
                    "drift.new-device",
                    Kind.RISK,
                    Severity.MEDIUM,
                    f"{len(ips)} new device(s) appeared since the last sweep",
                    f"{when} A device that was not there before is now live on the network.",
                    "Identify each one, add it to the profile, or remove it from the network.",
                    tuple(ips),
                )
            )
        if self.vanished:
            ips = [s.ip for s in self.vanished]
            out.append(
                Finding(
                    "drift.vanished-device",
                    Kind.RISK,
                    Severity.LOW,
                    f"{len(ips)} device(s) vanished since the last sweep",
                    f"{when} Either it is off, it was removed, or the profile is stale.",
                    "Check each one and retire it from the profile if it is gone for good.",
                    tuple(ips),
                )
            )
        for port, ips in _by_port(self.port_changes, "opened").items():
            out.append(
                Finding(
                    "drift.port-opened",
                    Kind.RISK,
                    Severity.MEDIUM,
                    f"port {port} opened on {len(ips)} address(es)",
                    f"{when} A service that was closed before is now listening.",
                    f"Check why port {port} is open and close it if it is not needed.",
                    tuple(ips),
                )
            )
        for port, ips in _by_port(self.port_changes, "closed").items():
            out.append(
                Finding(
                    "drift.port-closed",
                    Kind.RISK,
                    Severity.LOW,
                    f"port {port} closed on {len(ips)} address(es)",
                    f"{when} A service that was listening before has stopped.",
                    f"Check whether port {port} was meant to stop, or the host changed.",
                    tuple(ips),
                )
            )
        if profile is not None:
            conflicts = self.conflicts(profile)
            if conflicts:
                out.append(
                    Finding(
                        "drift.profile-conflict",
                        Kind.RISK,
                        Severity.MEDIUM,
                        f"{len(conflicts)} drift change(s) conflict with the profile",
                        f"{when} The profile says one thing, the latest sweep says another.",
                        "Update the profile to match what is actually on the network, "
                        "or investigate the change.",
                        tuple(conflicts),
                    )
                )
        return out


def _by_port(changes: list[PortChange], which: str) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for c in changes:
        for port in getattr(c, which):
            out.setdefault(port, []).append(c.ip)
    return dict(sorted(out.items()))


def compare_sightings(
    old: list[Sighting],
    new: list[Sighting],
    old_id: int,
    new_id: int,
    old_ts: str,
    new_ts: str,
    target: str,
) -> Drift:
    old_by_ip = {s.ip: s for s in old}
    new_by_ip = {s.ip: s for s in new}
    drift = Drift(old_id, new_id, old_ts, new_ts, target)
    drift.new_devices = [s for ip, s in sorted(new_by_ip.items()) if ip not in old_by_ip]
    drift.vanished = [s for ip, s in sorted(old_by_ip.items()) if ip not in new_by_ip]
    for ip in sorted(set(old_by_ip) & set(new_by_ip)):
        opened = tuple(sorted(set(new_by_ip[ip].ports) - set(old_by_ip[ip].ports)))
        closed = tuple(sorted(set(old_by_ip[ip].ports) - set(new_by_ip[ip].ports)))
        if opened or closed:
            drift.port_changes.append(PortChange(ip, opened, closed))
    drift.new_devices.sort(key=lambda s: ipaddress.ip_address(s.ip))
    drift.vanished.sort(key=lambda s: ipaddress.ip_address(s.ip))
    return drift


def drift_between(inv: Inventory, old_id: int, new_id: int) -> Drift:
    """Compare two sweeps by id. Raises ValueError for an unknown sweep id."""
    records = {r.id: r for r in inv.sweeps()}
    if old_id not in records or new_id not in records:
        missing = old_id if old_id not in records else new_id
        raise ValueError(f"no sweep {missing}")
    old, new = records[old_id], records[new_id]
    return compare_sightings(
        inv.sightings(old_id),
        inv.sightings(new_id),
        old_id,
        new_id,
        old.ts,
        new.ts,
        new.target,
    )


def latest_drift(inv: Inventory) -> Drift | None:
    """Compare the latest sweep with the previous sweep of the same target.

    Returns None when there is no earlier sweep of that target to compare
    against — a single sweep, or a first sweep of a new range, has no drift.
    """
    sweeps = inv.sweeps()
    if len(sweeps) < 2:
        return None
    latest = sweeps[-1]
    for prev in reversed(sweeps[:-1]):
        if prev.target == latest.target:
            return drift_between(inv, prev.id, latest.id)
    return None
