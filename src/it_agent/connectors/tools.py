"""The connector tools, registered so they only run through the gate.

Built per invocation because they need the operator's scope, profile
off-limits list and secrets backend; the gate then still checks the target
against the scope, writes the audit entries, and enforces the tier.
"""

from __future__ import annotations

from it_agent.connectors.ssh import HostFacts, SshCollector, find_conflicts
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.gate import Tier, ToolRegistry
from it_agent.profile import Profile
from it_agent.scope import Scope


def connector_registry(
    scope: Scope,
    profile: Profile,
    inventory: Inventory,
    collector: SshCollector,
    actor: str,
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
        profile_names = {
            h.id: str(h.address.value) for h in profile.systems.hosts if h.address.known
        } | {d.id: str(d.address.value) for d in profile.network.devices if d.address.known}
        facts.conflicts = find_conflicts(
            facts,
            sighting_hostname=sighting.hostname if sighting else None,
            profile_names=profile_names,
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

    return reg
