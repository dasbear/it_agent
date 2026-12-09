"""Drift over time: what changed between two sweeps.

Pure comparison of sightings already stored in the inventory — no network
access, no new probes, and nothing here edits the profile. A drift finding
says the profile and the network disagree; the operator decides which one is
wrong and fixes the profile by hand (or via the interview).

False drift is guarded against in several places, because a sweep only knows
what it probed:

* Ports are compared only in the intersection of the two sweeps' probed
  lists. A port probed in one sweep and not the other says nothing about
  whether it opened or closed.
* An address skipped in one sweep (off-limits, or out of scope) is dropped
  from the new/vanished comparison and listed as not probed instead: drift
  cannot tell "gone" from "not looked at".
* Skipped (not-probed) addresses are excluded from move matching so an
  unprobed IP cannot form a phantom move or hide a new or vanished device.
* ``drift_between`` refuses sweeps of different ranges, and refuses an
  earlier sweep id that is not earlier than the later one.
* A device counts as vanished only after missing ``VANISHED_AFTER_MISSES``
  consecutive sweeps of the same range. Missing from just the latest sweep
  is "possibly vanished": hosts that drop ping or have a stale ARP entry
  flap, and one missed sweep is weak evidence. Misses are counted from the
  sweep history, not just the compared pair, so the weekly latest-pair
  comparison still confirms a device that vanished two sweeps ago.
  ``Drift.vanished`` keeps listing a confirmed-vanished device while it stays
  missing; in reports, profiled devices persist via reconcile's ``not-seen``
  finding while unprofiled devices are reported once, at the comparison where
  they cross ``VANISHED_AFTER_MISSES``.
* A sweep that skipped an address neither counts as a miss nor breaks an
  existing miss streak.
* A device that moved to a new IP (matched unambiguously by MAC in the
  latest sweep) is not reported vanished at its old IP by later comparisons.
* The same flap applies in reverse: a device seen before the earlier sweep,
  missing from it, and back in the latest one is "returned", not new.
  Reclassifying a new sighting as "returned" requires a compatible MAC
  (matching, or missing on either side), so a different device reusing an
  old IP stays new.
  Two devices swapping addresses are matched by MAC and reported as moved.
  A host that changes both IP and MAC cannot be recognised as the same
  device, and is honestly reported as one vanished plus one new device —
  matching by hostname alone would be guessing.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, replace

from it_agent.discovery.inventory import Inventory
from it_agent.discovery.reconcile import RISKY
from it_agent.discovery.sweep import Sighting
from it_agent.profile import Profile
from it_agent.report.model import Finding, Kind, Severity

# A device must be absent from this many consecutive sweeps of the same
# range before drift calls it vanished. Missing from just the latest sweep
# is reported as possibly vanished instead (see Drift.possibly_vanished).
VANISHED_AFTER_MISSES = 2


@dataclass(frozen=True)
class PortChange:
    ip: str
    opened: tuple[int, ...] = ()
    closed: tuple[int, ...] = ()


@dataclass(frozen=True)
class MacChange:
    ip: str
    old_mac: str
    new_mac: str


@dataclass(frozen=True)
class MovedDevice:
    mac: str
    old_ip: str
    new_ip: str


@dataclass
class Drift:
    old_id: int
    new_id: int
    old_ts: str
    new_ts: str
    target: str
    new_devices: list[Sighting] = field(default_factory=list)
    vanished: list[Sighting] = field(default_factory=list)
    possibly_vanished: list[Sighting] = field(default_factory=list)
    # Seen in an earlier sweep, missing from the old one, back in the new
    # one: flapping, not a new device. (Classified in drift_between, which
    # can see the sweep history; compare_sightings leaves them in new.)
    returned: list[Sighting] = field(default_factory=list)
    port_changes: list[PortChange] = field(default_factory=list)
    mac_changes: list[MacChange] = field(default_factory=list)
    moved: list[MovedDevice] = field(default_factory=list)
    # Addresses skipped in one sweep (off-limits or out of scope) that were
    # seen in the other, so drift could not judge them.
    not_probed: list[str] = field(default_factory=list)
    # Ports compared, and ports probed in only one sweep (not compared).
    compared_ports: tuple[int, ...] = ()
    uncompared_ports: tuple[int, ...] = ()
    # Consecutive misses counted from sweep history for each IP classified
    # into vanished or possibly_vanished (populated by drift_between;
    # empty for direct compare_sightings callers).
    vanished_misses: dict[str, int] = field(default_factory=dict)

    def is_empty(self) -> bool:
        return not (
            self.new_devices
            or self.vanished
            or self.possibly_vanished
            or self.returned
            or self.port_changes
            or self.mac_changes
            or self.moved
            or self.not_probed
        )

    def conflicts(self, profile: Profile) -> list[str]:
        """Changes that disagree with what the profile actually asserts.

        The profile asserts addresses (hosts and devices have an address);
        it records no ports, so a port change contradicts nothing, and a
        new device is reconcile's unrecognised-device finding, not a
        conflict here. Only a device the profile still lists, confirmed
        vanished from the network, is a conflict. These are proposals for
        the operator, not edits: nothing here writes to the profile.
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
                    f"{when} They were seen before and are no longer answering on the network.",
                    "Check each one and retire it from the profile if it is gone for good.",
                    tuple(ips),
                )
            )
        if self.possibly_vanished:
            ips = [s.ip for s in self.possibly_vanished]
            out.append(
                Finding(
                    "drift.possibly-vanished",
                    Kind.RISK,
                    Severity.LOW,
                    f"{len(ips)} device(s) missed only the latest sweep",
                    f"{when} Either it is off, it was removed, or the sweep missed it "
                    "(hosts that drop ping or have a stale ARP entry flap). It counts as "
                    f"vanished only after missing {VANISHED_AFTER_MISSES} consecutive sweeps.",
                    "Run another sweep; if it is still missing, check it and retire it "
                    "from the profile if it is gone for good.",
                    tuple(ips),
                )
            )
        if self.returned:
            ips = [s.ip for s in self.returned]
            out.append(
                Finding(
                    "drift.device-returned",
                    Kind.RISK,
                    Severity.LOW,
                    f"{len(ips)} device(s) seen again after missing a sweep",
                    f"{when} They were seen before, missed a sweep, and are back: "
                    "flapping, not a new device.",
                    "No action unless the flapping itself needs investigating.",
                    tuple(ips),
                )
            )
        if self.mac_changes:
            ips = [c.ip for c in self.mac_changes]
            out.append(
                Finding(
                    "drift.mac-changed",
                    Kind.RISK,
                    Severity.MEDIUM,
                    f"MAC address changed on {len(ips)} address(es)",
                    f"{when} A different device is answering at an address that used to "
                    "belong to another one: a device was swapped, or another device took "
                    "over the address.",
                    "Check which device now holds each address and update the profile.",
                    tuple(ips),
                )
            )
        if self.moved:
            ips = [m.new_ip for m in self.moved]
            out.append(
                Finding(
                    "drift.device-moved",
                    Kind.RISK,
                    Severity.LOW,
                    f"{len(ips)} device(s) moved to a new address",
                    f"{when} The same MAC address now answers at a different IP: a DHCP "
                    "renumber or a manual move, not a new device.",
                    "Update the profile address for each moved device.",
                    tuple(ips),
                )
            )
        for port, ips in _opened_by_port(self.port_changes).items():
            out.append(
                Finding(
                    "drift.port-opened",
                    Kind.RISK,
                    _opened_severity(port),
                    _port_title(port, "opened", len(ips)),
                    f"{when} {_port_why(port)}",
                    f"Check why port {port} is open and close it if it is not needed.",
                    tuple(ips),
                )
            )
        for port, ips in _closed_by_port(self.port_changes).items():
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
        if self.not_probed:
            out.append(
                Finding(
                    "drift.not-probed",
                    Kind.RISK,
                    Severity.INFO,
                    f"{len(self.not_probed)} address(es) were not probed in one of the sweeps",
                    f"{when} They were skipped as off-limits or out of scope in one sweep, "
                    "so drift cannot tell whether they changed.",
                    "Check the scope or off-limits list if the gap matters.",
                    tuple(self.not_probed),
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


def _opened_by_port(changes: list[PortChange]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for c in changes:
        for port in c.opened:
            out.setdefault(port, []).append(c.ip)
    return dict(sorted(out.items()))


def _closed_by_port(changes: list[PortChange]) -> dict[int, list[str]]:
    out: dict[int, list[str]] = {}
    for c in changes:
        for port in c.closed:
            out.setdefault(port, []).append(c.ip)
    return dict(sorted(out.items()))


def _opened_severity(port: int) -> Severity:
    """A newly opened risky port rates higher than any other port.

    Reuses reconcile's risky-port list, bumped one notch: a port that is
    already risky when merely open is worse when it has just appeared.
    """
    if port not in RISKY:
        return Severity.MEDIUM
    _, sev, _ = RISKY[port]
    return Severity.HIGH if sev == Severity.MEDIUM else Severity.MEDIUM


def _port_title(port: int, what: str, count: int) -> str:
    name = RISKY[port][0] if port in RISKY else None
    label = f"{name} (port {port})" if name else f"port {port}"
    return f"{label} {what} on {count} address(es)"


def _port_why(port: int) -> str:
    if port in RISKY:
        return f"A service that was closed before is now listening. {RISKY[port][2]}"
    return "A service that was closed before is now listening."


def _sort_key(s: Sighting) -> ipaddress.IPv4Address:
    return ipaddress.ip_address(s.ip)


def compare_sightings(
    old: list[Sighting],
    new: list[Sighting],
    old_id: int,
    new_id: int,
    old_ts: str,
    new_ts: str,
    target: str,
    old_ports: tuple[int, ...] | None = None,
    new_ports: tuple[int, ...] | None = None,
    old_skipped: frozenset[str] = frozenset(),
    new_skipped: frozenset[str] = frozenset(),
) -> Drift:
    """Compare two sweeps' sightings.

    ``old_ports``/``new_ports`` are the port lists each sweep actually
    probed; only their intersection is compared. When they are not given
    (direct callers without stored sweeps), the union of the ports observed
    open in either sweep stands in for them — an approximation, since a
    port open in one sweep and closed in the other may simply not have
    been probed. ``drift_between`` always passes the stored lists, so
    prefer it. ``old_skipped``/``new_skipped`` are addresses the sweep did
    not probe; those are reported as not probed, never as new or vanished.
    """
    if old_ports is None or new_ports is None:
        observed = tuple(sorted({p for s in old + new for p in s.ports}))
        old_ports = old_ports if old_ports is not None else observed
        new_ports = new_ports if new_ports is not None else observed
    compared = tuple(sorted(set(old_ports) & set(new_ports)))
    uncompared = tuple(sorted(set(old_ports) ^ set(new_ports)))
    compared_set = set(compared)

    old_by_ip = {s.ip: s for s in old}
    new_by_ip = {s.ip: s for s in new}
    drift = Drift(
        old_id,
        new_id,
        old_ts,
        new_ts,
        target,
        compared_ports=compared,
        uncompared_ports=uncompared,
    )
    new_candidates = [s for s in new if s.ip not in old_by_ip]
    vanished_candidates = [s for s in old if s.ip not in new_by_ip]
    # Skipped in the sweep that would have seen it: not evidence of change.
    drift.not_probed = sorted(
        {s.ip for s in new_candidates if s.ip in old_skipped}
        | {s.ip for s in vanished_candidates if s.ip in new_skipped},
        key=ipaddress.ip_address,
    )
    not_probed = set(drift.not_probed)
    new_candidates = [s for s in new_candidates if s.ip not in not_probed]
    vanished_candidates = [s for s in vanished_candidates if s.ip not in not_probed]
    # Same MAC at a different IP is a move, not a vanished plus a new device.
    # Match over all sightings, not just the new/vanished candidates: two
    # devices swapping addresses keep both IPs present, so neither side
    # has a candidate. Only an unambiguous match counts: the MAC must
    # appear at exactly one IP on each side, otherwise it stays a
    # new/vanished pair.
    old_by_mac: dict[str, list[str]] = {}
    for s in old:
        if s.mac and s.ip not in new_skipped:
            old_by_mac.setdefault(s.mac.lower(), []).append(s.ip)
    new_by_mac: dict[str, list[str]] = {}
    for s in new:
        if s.mac and s.ip not in old_skipped:
            new_by_mac.setdefault(s.mac.lower(), []).append(s.ip)
    moved_macs = {
        mac
        for mac in old_by_mac.keys() & new_by_mac.keys()
        if len(old_by_mac[mac]) == 1
        and len(new_by_mac[mac]) == 1
        and old_by_mac[mac][0] != new_by_mac[mac][0]
    }
    for mac in sorted(moved_macs):
        drift.moved.append(MovedDevice(mac, old_by_mac[mac][0], new_by_mac[mac][0]))
    moved_old = {m.old_ip for m in drift.moved}
    moved_new = {m.new_ip for m in drift.moved}
    moved_macs_set = set(moved_macs)
    drift.new_devices = sorted((s for s in new_candidates if s.ip not in moved_new), key=_sort_key)
    drift.vanished = sorted(
        (s for s in vanished_candidates if s.ip not in moved_old), key=_sort_key
    )
    for ip in sorted(set(old_by_ip) & set(new_by_ip), key=ipaddress.ip_address):
        old_mac, new_mac = old_by_ip[ip].mac, new_by_ip[ip].mac
        old_mac_norm = old_mac.lower() if old_mac else None
        new_mac_norm = new_mac.lower() if new_mac else None
        if not (old_mac_norm and new_mac_norm and old_mac_norm != new_mac_norm):
            old_here = set(old_by_ip[ip].ports) & compared_set
            new_here = set(new_by_ip[ip].ports) & compared_set
            opened = tuple(sorted(new_here - old_here))
            closed = tuple(sorted(old_here - new_here))
            if opened or closed:
                drift.port_changes.append(PortChange(ip, opened, closed))
        # A MAC change is suppressed only when both the old and new MACs
        # are accounted for by moves (the swap case). If only one side
        # moved, the other device is new or vanished and must be reported.
        if (
            old_mac
            and new_mac
            and old_mac_norm != new_mac_norm
            and not (old_mac_norm in moved_macs_set and new_mac_norm in moved_macs_set)
        ):
            drift.mac_changes.append(MacChange(ip, old_mac, new_mac))
    drift.mac_changes.sort(key=lambda c: ipaddress.ip_address(c.ip))
    drift.moved.sort(key=lambda m: ipaddress.ip_address(m.new_ip))
    return drift


def _seen_before(
    inv: Inventory, target: str, ip: str, before_id: int, mac: str | None = None
) -> bool:
    """Was a compatible device at ``ip`` sighted in any sweep of ``target`` before ``before_id``?

    A prior sighting of ``ip`` is compatible when the MACs match or when
    either sighting has no MAC. Different known MACs on both sides mean
    a different device, not a returning flap.
    """
    mac_norm = mac.lower() if mac else None
    for r in inv.sweeps():
        if r.target == target and r.id < before_id:
            for s in inv.sightings(r.id):
                if s.ip == ip and (not mac_norm or not s.mac or s.mac.lower() == mac_norm):
                    return True
    return False


def _absent_history(inv: Inventory, target: str, new_id: int) -> dict[str, tuple[Sighting, int]]:
    """Devices seen in an earlier sweep of ``target`` but absent from the new one.

    Returns ip -> (last-seen sighting, consecutive misses). A miss only
    counts for a sweep that actually probed the address: an earlier sweep
    that skipped it (off-limits or out of scope) is ignored without
    counting a miss or breaking the streak. An address skipped in the new
    sweep itself scores zero misses and is not returned.
    """
    sweeps = [r for r in inv.sweeps() if r.target == target and r.id <= new_id]
    last_seen: dict[str, Sighting] = {}
    sighted: dict[int, set[str]] = {}
    skipped: dict[int, set[str]] = {}
    for r in sweeps:
        sightings = inv.sightings(r.id)
        sighted[r.id] = {s.ip for s in sightings}
        skipped[r.id] = set(inv.skipped(r.id))
        for s in sightings:
            last_seen[s.ip] = s
    out: dict[str, tuple[Sighting, int]] = {}
    for ip, sighting in last_seen.items():
        if ip in sighted[new_id] or ip in skipped[new_id]:
            continue
        misses = 0
        for r in reversed(sweeps):
            if ip in sighted[r.id]:
                break
            if ip in skipped[r.id]:
                continue
            misses += 1
        if misses:
            out[ip] = (sighting, misses)
    return out


def drift_between(inv: Inventory, old_id: int, new_id: int) -> Drift:
    """Compare two sweeps by id.

    Raises ValueError for an unknown sweep id, for sweeps of different
    ranges, or when the earlier id is not earlier than the later one.
    """
    records = {r.id: r for r in inv.sweeps()}
    if old_id not in records or new_id not in records:
        missing = old_id if old_id not in records else new_id
        raise ValueError(f"no sweep {missing}")
    if old_id >= new_id:
        raise ValueError(f"sweep {old_id} must be earlier than sweep {new_id}")
    old, new = records[old_id], records[new_id]
    if old.target != new.target:
        raise ValueError(
            f"sweeps {old_id} and {new_id} cover different ranges: {old.target} vs {new.target}"
        )
    new_sightings = inv.sightings(new_id)
    drift = compare_sightings(
        inv.sightings(old_id),
        new_sightings,
        old_id,
        new_id,
        old.ts,
        new.ts,
        new.target,
        old_ports=old.ports,
        new_ports=new.ports,
        old_skipped=frozenset(inv.skipped(old_id)),
        new_skipped=frozenset(inv.skipped(new_id)),
    )
    # One missed sweep is a flap, not a disappearance. Classify every
    # absent device by its consecutive misses in the sweep history, not
    # just by the compared pair: a device that vanished before the old
    # sweep (seen in sweep 1, absent from 2 and 3) is still a candidate
    # when comparing 2 -> 3, and it turns vanished the sweep its miss
    # count reaches VANISHED_AFTER_MISSES. Drift.vanished keeps listing a
    # confirmed-vanished device while it stays missing; drift_findings_for_report
    # uses vanished_misses so unprofiled devices are alerted once at crossing.
    new_by_mac: dict[str, list[str]] = {}
    for s in new_sightings:
        if s.mac:
            new_by_mac.setdefault(s.mac.lower(), []).append(s.ip)
    history = _absent_history(inv, new.target, new_id)
    drift.vanished = []
    drift.possibly_vanished = []
    drift.vanished_misses = {}
    for ip, (sighting, misses) in sorted(history.items(), key=lambda kv: _sort_key(kv[1][0])):
        if ip in {s.ip for s in drift.new_devices} or ip in set(drift.not_probed):
            continue
        if any(m.old_ip == ip for m in drift.moved):
            continue
        if sighting.mac:
            mac_norm = sighting.mac.lower()
            if len(new_by_mac.get(mac_norm, ())) == 1 and new_by_mac[mac_norm][0] != ip:
                continue
        drift.vanished_misses[ip] = misses
        if misses >= VANISHED_AFTER_MISSES:
            drift.vanished.append(sighting)
        else:
            drift.possibly_vanished.append(sighting)
    # The reverse flap: a "new" device that was already seen in an earlier
    # sweep of the same range is back after missing one, not new.
    still_new: list[Sighting] = []
    for s in drift.new_devices:
        if _seen_before(inv, new.target, s.ip, old_id, s.mac):
            drift.returned.append(s)
        else:
            still_new.append(s)
    drift.new_devices = still_new
    drift.returned.sort(key=_sort_key)
    return drift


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


def drift_findings_for_report(
    drift: Drift, profile: Profile, reconcile_findings: list[Finding]
) -> list[Finding]:
    """Drift findings for the report, minus what reconcile already says.

    Reconcile covers the latest sweep against the profile (unrecognised
    devices, listed systems that did not answer), so drift findings fully
    covered by it add nothing — a new device reconcile already flags, a
    vanished device reconcile already lists as not seen, and the
    profile-conflict finding is reconcile's not-seen in other words.
    What stays is change over time: port changes, MAC changes, moves,
    possibly-vanished devices, and not-probed gaps. Unprofiled vanished
    devices are emitted only on the comparison where their miss count equals
    VANISHED_AFTER_MISSES (falling back to keeping them when Drift.vanished_misses
    has no entry for the IP).
    """
    unrecognised = {
        ip for f in reconcile_findings if f.rule == "discovery.unrecognised" for ip in f.subjects
    }
    not_seen: set[str] = set()
    for f in reconcile_findings:
        if f.rule == "discovery.not-seen":
            for subject in f.subjects:
                # Subjects look like "host gone (192.168.1.3)".
                ip = subject.rsplit("(", 1)[-1].rstrip(")") if "(" in subject else subject
                not_seen.add(ip)
    out: list[Finding] = []
    for finding in drift.findings(profile):
        if finding.rule == "drift.profile-conflict":
            continue
        if finding.rule == "drift.new-device":
            remaining = tuple(ip for ip in finding.subjects if ip not in unrecognised)
            if not remaining:
                continue
            if len(remaining) != len(finding.subjects):
                finding = replace(
                    finding,
                    title=f"{len(remaining)} new device(s) appeared since the last sweep",
                    subjects=remaining,
                )
        elif finding.rule == "drift.vanished-device":
            remaining = tuple(
                ip
                for ip in finding.subjects
                if ip not in not_seen
                and (
                    ip not in drift.vanished_misses
                    or drift.vanished_misses[ip] == VANISHED_AFTER_MISSES
                )
            )
            if not remaining:
                continue
            if len(remaining) != len(finding.subjects):
                finding = replace(
                    finding,
                    title=f"{len(remaining)} device(s) vanished since the last sweep",
                    subjects=remaining,
                )
        out.append(finding)
    return out
