"""The connector tools, registered so they only run through the gate.

Built per invocation because they need the operator's scope, profile
off-limits list and secrets backend; the gate then still checks the target
against the scope, writes the audit entries, and enforces the tier.
"""

from __future__ import annotations

from it_agent.connectors.proxmox import PveCollector
from it_agent.connectors.proxmox import find_conflicts as pve_find_conflicts
from it_agent.connectors.ssh import HostFacts, SshCollector, find_conflicts
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import (
    Inventory,
    PveGuestRecord,
    PveNodeRecord,
    PveStorageRecord,
)
from it_agent.gate import Tier, ToolRegistry
from it_agent.profile import Profile
from it_agent.scope import Scope


def _profile_names(profile: Profile) -> dict[str, str]:
    return {h.id: str(h.address.value) for h in profile.systems.hosts if h.address.known} | {
        d.id: str(d.address.value) for d in profile.network.devices if d.address.known
    }


def connector_registry(
    scope: Scope,
    profile: Profile,
    inventory: Inventory,
    collector: SshCollector,
    actor: str,
    proxmox_collector: PveCollector | None = None,
) -> ToolRegistry:
    reg = ToolRegistry()
    exclusions = Exclusions.from_profile(profile)

    @reg.register(
        "ssh_collect",
        Tier.OBSERVE,
        "Read-only SSH fact collection: hostname, OS, kernel and uptime via an "
        "allowlist of fixed commands. Key auth by secrets handle only.",
    )
    def ssh_collect(
        target: str,
        user: str = "",
        identity: str = "",
        port: int = 22,
        allow_unresolved: bool = False,
        **_: object,
    ) -> HostFacts:
        facts = collector.collect(
            target,
            user=str(user),
            identity_ref=str(identity),
            port=int(port),
            exclusions=exclusions,
            allow_unresolved=bool(allow_unresolved),
        )
        sighting = inventory.latest_sighting(facts.target)
        facts.conflicts = find_conflicts(
            facts,
            sighting_hostname=sighting.hostname if sighting else None,
            profile_names=_profile_names(profile),
        )
        inventory.record_host_facts(
            target=facts.target,
            actor=actor,
            hostname=facts.hostname,
            os=facts.os,
            kernel=facts.kernel,
            arch=facts.arch,
            uptime_seconds=facts.uptime_seconds,
        )
        return facts

    if proxmox_collector is not None:

        @reg.register(
            "proxmox_collect",
            Tier.OBSERVE,
            "Read-only Proxmox VE API collection: version, nodes, VMs, LXCs and "
            "storages via a fixed GET allowlist. API token by secrets handle only.",
        )
        def proxmox_collect(
            target: str,
            token_id: str = "",
            identity: str = "",
            port: int = 8006,
            ca_file: str = "",
            allow_insecure_tls: bool = False,
            allow_unresolved: bool = False,
            **_: object,
        ):
            facts = proxmox_collector.collect(
                target,
                token_id=str(token_id),
                identity_ref=str(identity),
                port=int(port),
                ca_file=str(ca_file) or None,
                allow_insecure_tls=bool(allow_insecure_tls),
                exclusions=exclusions,
                allow_unresolved=bool(allow_unresolved),
            )
            sighting = inventory.latest_sighting(facts.target)
            facts.conflicts = pve_find_conflicts(
                facts,
                sighting_hostname=sighting.hostname if sighting else None,
                profile_names=_profile_names(profile),
            )
            inventory.record_proxmox_facts(
                target=facts.target,
                actor=actor,
                token_id=facts.token_id,
                version=facts.version,
                tls_insecure=facts.tls_insecure,
                failures=facts.failures,
                nodes=tuple(
                    PveNodeRecord(n.name, n.status, n.cpu, n.maxcpu, n.mem, n.maxmem, n.uptime)
                    for n in facts.nodes
                ),
                guests=tuple(
                    PveGuestRecord(g.node, g.vmid, g.type, g.name, g.status) for g in facts.guests
                ),
                storages=tuple(
                    PveStorageRecord(s.node, s.storage, s.type, s.status) for s in facts.storages
                ),
            )
            return facts

    return reg
