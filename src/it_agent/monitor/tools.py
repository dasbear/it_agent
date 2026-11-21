"""The monitor tool, registered so a run only happens through the gate.

Built per invocation because the engine needs the operator's scope, profile
and inventory; the gate then still checks the run's target against the
scope, writes the audit entries, and enforces the tier.
"""

from __future__ import annotations

from it_agent.gate import Tier, ToolRegistry
from it_agent.monitor.engine import MonitorEngine, RunReport


def monitor_registry(engine: MonitorEngine, reason: str) -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        "monitor_run",
        Tier.OBSERVE,
        "Read-only health monitoring run: certificate expiry, disk, patches, "
        "backup verifiability, DNS, DHCP and uptime checks over what discovery "
        "already recorded, plus (with --ssh-user/--ssh-identity) an SSH "
        "allowlist collection. Stores observations and deduplicated findings; "
        "reports only what changed.",
    )
    def monitor_run(
        target: str,
        checks: str = "",
        ssh_user: str = "",
        ssh_identity: str = "",
        **_: object,
    ) -> RunReport:
        names = tuple(c.strip() for c in checks.split(",") if c.strip())
        return engine.run(
            names,
            reason=reason,
            ssh_user=ssh_user or None,
            ssh_identity=ssh_identity or None,
        )

    return reg
