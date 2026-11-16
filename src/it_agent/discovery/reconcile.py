"""Compare what a sweep saw with what the operator said.

Three outcomes matter:
  * live address nobody listed       -> something the operator forgot (or an intruder)
  * listed address that did not answer -> stale profile, or the host is off
  * risky service open               -> telnet and friends on the LAN

"Did not answer" is only claimed for addresses inside the swept range and not
off-limits; a sweep says nothing about places it did not look.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.sweep import Sighting
from it_agent.profile import Profile
from it_agent.report.model import Finding, Kind, Severity

# port -> (service, severity, why)
RISKY: dict[int, tuple[str, Severity, str]] = {
    23: ("telnet", Severity.MEDIUM, "Telnet sends passwords in clear text."),
    21: ("ftp", Severity.LOW, "FTP sends credentials in clear text unless wrapped in TLS."),
    3389: ("rdp", Severity.LOW, "Remote desktop is a common target; keep it off untrusted paths."),
    5900: ("vnc", Severity.LOW, "VNC is often weakly authenticated; prefer SSH or a VPN."),
}


@dataclass(frozen=True)
class Known:
    entity: str  # "host pve1" / "device fw"
    ip: str


@dataclass
class Reconciliation:
    target: str
    swept_at: str
    matched: list[tuple[Known, Sighting]] = field(default_factory=list)
    unrecognised: list[Sighting] = field(default_factory=list)
    not_seen: list[Known] = field(default_factory=list)
    risky: list[tuple[Sighting, int]] = field(default_factory=list)

    def findings(self) -> list[Finding]:
        out: list[Finding] = []
        when = f"Sweep of {self.target} at {self.swept_at}."
        if self.unrecognised:
            ips = [s.ip for s in self.unrecognised]
            out.append(
                Finding(
                    "discovery.unrecognised",
                    Kind.RISK,
                    Severity.MEDIUM,
                    f"{len(ips)} live address(es) are not in the profile",
                    f"{when} Devices nobody listed are either forgotten or not yours.",
                    "Identify each one, add it to the profile, or remove it from the network.",
                    tuple(ips),
                )
            )
        if self.not_seen:
            out.append(
                Finding(
                    "discovery.not-seen",
                    Kind.RISK,
                    Severity.LOW,
                    f"{len(self.not_seen)} listed system(s) did not answer",
                    f"{when} Either they are off, firewalled from here, or the profile is stale.",
                    "Check each one and correct its address or retire it from the profile.",
                    tuple(f"{k.entity} ({k.ip})" for k in self.not_seen),
                )
            )
        by_port: dict[int, list[str]] = {}
        for s, port in self.risky:
            by_port.setdefault(port, []).append(s.ip)
        for port, ips in sorted(by_port.items()):
            name, sev, why = RISKY[port]
            out.append(
                Finding(
                    f"discovery.risky-{name}",
                    Kind.RISK,
                    sev,
                    f"{name} is open on {len(ips)} address(es)",
                    f"{when} {why}",
                    f"Disable {name} or restrict it to a management network.",
                    tuple(ips),
                )
            )
        return out


def _known_addresses(profile: Profile) -> list[Known]:
    out: list[Known] = []
    for h in profile.systems.hosts:
        if h.address.known:
            out.append(Known(f"host {h.id}", str(h.address.value)))
    for d in profile.network.devices:
        if d.address.known:
            out.append(Known(f"device {d.id}", str(d.address.value)))
    return out


def reconcile(
    profile: Profile,
    sightings: list[Sighting],
    target: str,
    swept_at: str,
    exclusions: Exclusions | None = None,
) -> Reconciliation:
    exclusions = exclusions or Exclusions()
    net = ipaddress.ip_network(target, strict=False)
    by_ip = {s.ip: s for s in sightings}
    known = _known_addresses(profile)
    known_ips = {k.ip for k in known}

    rec = Reconciliation(target=str(net), swept_at=swept_at)
    for k in known:
        s = by_ip.get(k.ip)
        if s is not None:
            rec.matched.append((k, s))
        elif ipaddress.ip_address(k.ip) in net and not exclusions.covers(k.ip):
            rec.not_seen.append(k)
    rec.unrecognised = [s for s in sightings if s.ip not in known_ips]
    for s in sightings:
        for port in s.ports:
            if port in RISKY:
                rec.risky.append((s, port))
    return rec
