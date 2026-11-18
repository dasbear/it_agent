"""The discovery tools, registered so they only run through the gate.

Built per invocation because they need the operator's scope, inventory and
off-limits list; the gate then still checks the target range against the scope,
writes the audit entries, and enforces the tier.
"""

from __future__ import annotations

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.nmap import NmapRunner, SystemNmapRunner, nmap_sweep
from it_agent.discovery.probe import Prober
from it_agent.discovery.sweep import (
    BACKEND_STDLIB,
    DEFAULT_MAX_HOSTS,
    SweepRefused,
    parse_ports,
    sweep,
)
from it_agent.gate import Tier, ToolRegistry
from it_agent.scope import Scope

BACKENDS = (BACKEND_STDLIB, "nmap")


def discovery_registry(
    scope: Scope,
    inventory: Inventory,
    exclusions: Exclusions,
    prober: Prober,
    actor: str,
    nmap_runner: NmapRunner | None = None,
) -> ToolRegistry:
    reg = ToolRegistry()
    runner = nmap_runner if nmap_runner is not None else SystemNmapRunner()

    @reg.register(
        "net_sweep",
        Tier.OBSERVE,
        "Read-only sweep of a network range (stdlib probes, or an nmap "
        "connect scan with --backend nmap): ping, TCP connect on common "
        "ports, ARP table.",
    )
    def net_sweep(
        target: str,
        ports: str | None = None,
        max_hosts: int = DEFAULT_MAX_HOSTS,
        resolve_names: bool = False,
        allow_unresolved: bool = False,
        backend: str = BACKEND_STDLIB,
        **_: object,
    ) -> str:
        if backend not in BACKENDS:
            raise SweepRefused(f"unknown backend {backend!r}; use stdlib or nmap")
        parsed = parse_ports(ports)
        if backend == "nmap":
            result = nmap_sweep(
                target,
                scope,
                exclusions,
                runner,
                ports=parsed,
                max_hosts=int(max_hosts),
                allow_unresolved=bool(allow_unresolved),
            )
        else:
            result = sweep(
                target,
                scope,
                exclusions,
                prober,
                ports=parsed,
                max_hosts=int(max_hosts),
                resolve_names=bool(resolve_names),
                allow_unresolved=bool(allow_unresolved),
            )
        sweep_id = inventory.record(result, actor)
        return (
            f"sweep {sweep_id} of {result.target}: {len(result.sightings)} up of "
            f"{result.probed} probed, {result.skipped_off_limits} skipped as off-limits"
        )

    return reg
