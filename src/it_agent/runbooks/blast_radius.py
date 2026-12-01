"""Blast-radius estimator built from the profile dependency map and inventory.

Walks:
* ``profile.systems.hosts`` (``runs_on`` parent -> child graph, recursively,
  with cycle protection) to see what VMs/containers run on a target hypervisor.
* ``profile.systems.services`` (``host`` references, ``criticality``, and
  ``internet_exposed``) across the target host and every hosted guest.
* Optional ``Inventory`` records: Proxmox guests on a matching node and NPM
  proxy hosts forwarding traffic to the target's IP.
"""

from __future__ import annotations

from collections import deque

from it_agent.discovery.inventory import Inventory
from it_agent.profile.models import Host, Profile
from it_agent.runbooks.model import BlastRadius, RiskLevel


def _match_host(profile: Profile, target: str) -> Host | None:
    needle = target.strip().lower()
    for h in profile.systems.hosts:
        if h.id.lower() == needle:
            return h
        if h.address.known and str(h.address.value).strip().lower() == needle:
            return h
    return None


def _target_addresses(target: str, host: Host | None) -> set[str]:
    out = {target.strip().lower()}
    if host is not None:
        out.add(host.id.lower())
        if host.address.known:
            out.add(str(host.address.value).strip().lower())
    return out


def estimate_blast_radius(
    target: str,
    profile: Profile,
    *,
    runbook_risk: RiskLevel = "medium",
    inventory: Inventory | None = None,
) -> BlastRadius:
    """Compute what depends on ``target`` and summarize the expected blast radius."""
    host = _match_host(profile, target)
    target_host_id = host.id if host is not None else None

    # 1. Walk profile host -> runs_on graph (BFS with visited set for cycle safety).
    hosted_guests: list[str] = []
    affected_host_ids: set[str] = set()
    if host is not None:
        affected_host_ids.add(host.id)
        children_by_parent: dict[str, list[Host]] = {}
        for h in profile.systems.hosts:
            if h.runs_on:
                children_by_parent.setdefault(h.runs_on, []).append(h)
        queue: deque[str] = deque([host.id])
        while queue:
            parent_id = queue.popleft()
            for child in children_by_parent.get(parent_id, ()):
                if child.id not in affected_host_ids:
                    affected_host_ids.add(child.id)
                    hosted_guests.append(child.id)
                    queue.append(child.id)

    # 2. Enrich with Proxmox guests and NPM forwards from inventory if available.
    proxy_domains: list[str] = []
    if inventory is not None:
        addrs = _target_addresses(target, host)
        for pve_target in inventory.proxmox_targets():
            coll = inventory.latest_proxmox_facts(pve_target)
            if coll is None:
                continue
            for g in coll.guests:
                if g.node.lower() in addrs or coll.target.lower() in addrs:
                    label = f"{g.type}/{g.vmid}" + (f" ({g.name})" if g.name else "")
                    if label not in hosted_guests and (not g.name or g.name not in hosted_guests):
                        hosted_guests.append(label)
        for _npm_target, ph in inventory.latest_npm_proxy_hosts():
            if ph.enabled and ph.forward_host and ph.forward_host.lower() in addrs:
                for dom in ph.domains:
                    if dom not in proxy_domains:
                        proxy_domains.append(dom)

    # 3. Collect dependent services across the target and all hosted guests.
    dependent_services: list[str] = []
    critical_services: list[str] = []
    internet_exposed = bool(
        host is not None and host.internet_exposed.known and host.internet_exposed.value
    )
    if proxy_domains:
        internet_exposed = True
    for h in profile.systems.hosts:
        if h.id in affected_host_ids and h.internet_exposed.known and h.internet_exposed.value:
            internet_exposed = True

    for sv in profile.systems.services:
        if sv.host and sv.host in affected_host_ids:
            label = str(sv.name.value) if sv.name.known else sv.id
            dependent_services.append(label)
            if sv.criticality.known and str(sv.criticality.value).lower() == "high":
                critical_services.append(label)
            if sv.internet_exposed.known and sv.internet_exposed.value:
                internet_exposed = True

    for dom in proxy_domains:
        label = f"proxy:{dom}"
        if label not in dependent_services:
            dependent_services.append(label)

    # 4. Determine overall blast-radius level.
    score = {"low": 0, "medium": 1, "high": 2}[runbook_risk]
    if hosted_guests:
        score = max(score, 2 if len(hosted_guests) >= 2 else 1)
    if critical_services:
        score = 2
    elif internet_exposed and dependent_services:
        score = max(score, 1)
    if hosted_guests and internet_exposed:
        score = 2

    level: RiskLevel = ("low", "medium", "high")[score]

    # 5. Plain-English summary.
    subject = f"host '{target_host_id}' ({target})" if target_host_id else f"target {target}"
    parts: list[str] = []
    if hosted_guests:
        parts.append(f"{len(hosted_guests)} hosted guest(s): {', '.join(hosted_guests[:5])}")
    if dependent_services:
        parts.append(
            f"{len(dependent_services)} dependent service(s): {', '.join(dependent_services[:5])}"
        )
    if critical_services:
        parts.append(f"high-criticality: {', '.join(critical_services[:5])}")
    if internet_exposed:
        parts.append("internet-exposed")

    if parts:
        summary = f"{level.upper()} blast radius on {subject} — " + "; ".join(parts)
    else:
        summary = (
            f"{level.upper()} blast radius on {subject} — "
            "no downstream guests or services recorded in profile"
        )

    return BlastRadius(
        level=level,
        target_host_id=target_host_id,
        hosted_guests=tuple(hosted_guests),
        dependent_services=tuple(dependent_services),
        critical_services=tuple(critical_services),
        internet_exposed=internet_exposed,
        summary=summary,
    )
