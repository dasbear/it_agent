"""The connector tools, registered so they only run through the gate.

Built per invocation because they need the operator's scope, profile
off-limits list and secrets backend; the gate then still checks the target
against the scope, writes the audit entries, and enforces the tier.
"""

from __future__ import annotations

from it_agent.connectors.npm import NpmCollector, NpmFacts
from it_agent.connectors.npm import find_conflicts as npm_conflicts
from it_agent.connectors.proxmox import PveCollector
from it_agent.connectors.proxmox import find_conflicts as pve_find_conflicts
from it_agent.connectors.ssh import HostFacts, SshCollector, find_conflicts
from it_agent.connectors.unifi import UnifiCollector, UnifiFacts
from it_agent.connectors.unifi import find_conflicts as unifi_conflicts
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import (
    Inventory,
    NpmDeadHostRow,
    NpmProxyHostRow,
    NpmRedirectionHostRow,
    PveBackupJobRecord,
    PveBackupRecord,
    PveGuestRecord,
    PveNodeRecord,
    PveStorageRecord,
    UnifiClientRow,
    UnifiDeviceRow,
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
    collector: SshCollector | None,
    actor: str,
    proxmox_collector: PveCollector | None = None,
    *,
    unifi_collector: UnifiCollector | None = None,
    npm_collector: NpmCollector | None = None,
) -> ToolRegistry:
    reg = ToolRegistry()
    exclusions = Exclusions.from_profile(profile)

    if collector is not None:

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
            "Read-only Proxmox VE API collection: version, nodes, VMs, LXCs, "
            "storages (with usage), backup archives and backup jobs via a "
            "fixed GET allowlist. API token by secrets handle only.",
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
                    PveGuestRecord(g.node, g.vmid, g.type, g.name, g.status, g.template)
                    for g in facts.guests
                ),
                storages=tuple(
                    PveStorageRecord(
                        s.node, s.storage, s.type, s.status, s.used, s.total, s.avail, s.shared
                    )
                    for s in facts.storages
                ),
                backups=tuple(
                    PveBackupRecord(b.node, b.storage, b.volid, b.vmid, b.ctime, b.size)
                    for b in facts.backups
                ),
                backup_jobs=tuple(
                    PveBackupJobRecord(
                        j.id, j.enabled, j.schedule, j.storage, j.all_guests, j.vmids, j.mode
                    )
                    for j in facts.backup_jobs
                ),
                backup_data=facts.backup_data,
            )
            return facts

    if unifi_collector is not None:

        @reg.register(
            "unifi_collect",
            Tier.OBSERVE,
            "Read-only UniFi OS collection: devices and clients from the "
            "Network application via a fixed GET allowlist. Password by "
            "secrets handle only; one login exchange per collection.",
        )
        def unifi_collect(
            target: str,
            user: str = "",
            identity: str = "",
            port: int = 443,
            site: str = "default",
            ca_file: str = "",
            allow_insecure_tls: bool = False,
            allow_unresolved: bool = False,
            **_: object,
        ) -> UnifiFacts:
            facts = unifi_collector.collect(
                target,
                user=str(user),
                identity_ref=str(identity),
                port=int(port),
                site=str(site),
                ca_file=str(ca_file) or None,
                allow_insecure_tls=bool(allow_insecure_tls),
                exclusions=exclusions,
                allow_unresolved=bool(allow_unresolved),
            )
            sightings: dict[str, tuple[str | None, str | None]] = {}
            for item in (*facts.devices, *facts.clients):
                if item.ip and item.ip not in sightings:
                    s = inventory.latest_sighting(item.ip)
                    sightings[item.ip] = (s.mac, s.hostname) if s else (None, None)
            facts.conflicts = tuple(facts.conflicts) + unifi_conflicts(
                facts,
                sightings=sightings,
                profile_names=_profile_names(profile),
            )
            inventory.record_unifi_collection(
                target=facts.target,
                actor=actor,
                site=facts.site,
                insecure_tls=facts.insecure_tls,
                devices=[
                    UnifiDeviceRow(d.mac, d.ip, d.name, d.model, d.version, d.device_type)
                    for d in facts.devices
                ],
                clients=[UnifiClientRow(c.mac, c.ip, c.hostname, c.wired) for c in facts.clients],
            )
            return facts

    if npm_collector is not None:

        @reg.register(
            "npm_collect",
            Tier.OBSERVE,
            "Read-only Nginx Proxy Manager collection: proxy, redirection "
            "and dead hosts via a fixed GET allowlist. Secret by secrets "
            "handle only; HTTPS unless the operator opts into plain HTTP.",
        )
        def npm_collect(
            target: str,
            user: str = "",
            identity: str = "",
            port: int = 0,
            allow_http: bool = False,
            ca_file: str = "",
            allow_insecure_tls: bool = False,
            allow_unresolved: bool = False,
            **_: object,
        ) -> NpmFacts:
            facts = npm_collector.collect(
                target,
                user=str(user),
                identity_ref=str(identity),
                port=int(port),
                scheme="http" if allow_http else "https",
                allow_http=bool(allow_http),
                ca_file=str(ca_file) or None,
                allow_insecure_tls=bool(allow_insecure_tls),
                exclusions=exclusions,
                allow_unresolved=bool(allow_unresolved),
            )
            facts.conflicts = tuple(facts.conflicts) + npm_conflicts(facts, exclusions=exclusions)
            inventory.record_npm_collection(
                target=facts.target,
                actor=actor,
                allow_http=facts.allow_http,
                insecure_tls=facts.insecure_tls,
                proxy_hosts=[
                    NpmProxyHostRow(
                        h.domains, h.forward_host, h.forward_port, h.enabled, h.certificate_id
                    )
                    for h in facts.proxy_hosts
                ],
                redirection_hosts=[
                    NpmRedirectionHostRow(
                        h.domains,
                        h.forward_scheme,
                        h.forward_domain_name,
                        h.preserve_path,
                        h.enabled,
                    )
                    for h in facts.redirection_hosts
                ],
                dead_hosts=[NpmDeadHostRow(h.domains, h.enabled) for h in facts.dead_hosts],
            )
            return facts

    return reg
