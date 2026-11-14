"""The tool gate: the single path through which the agent does anything.

Every call is checked, in order, for: a known tool, a stated reason, the kill
switch (tier 1 and 2 only), the target being inside the authorized scope, and
the tier's approval requirements. Every
decision, denial included, is written to the audit log. Allowed calls are
logged *before* they run (write-ahead), so a tool never executes if the audit
log cannot record it.

Tiers:
  0 observe  read-only; allowed if in scope
  1 propose  changes; needs a named human approver (never the actor itself)
  2 act      pre-approved low-risk runbooks; runs unattended only if the tool
             is on the gate's ``preapproved`` allowlist, otherwise behaves as tier 1

Tool arguments and results are untrusted data; nothing here lets them widen
scope or permissions.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

from it_agent.audit import AuditLog
from it_agent.killswitch import KillSwitch
from it_agent.scope import Scope

_MAX_DETAIL_CHARS = 500


class Tier(IntEnum):
    OBSERVE = 0
    PROPOSE = 1
    ACT = 2


@dataclass(frozen=True)
class Tool:
    name: str
    tier: Tier
    func: Callable[..., Any]
    description: str = ""


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, name: str, tier: Tier, description: str = "") -> Callable:
        def deco(func: Callable[..., Any]) -> Callable[..., Any]:
            if name in self._tools:
                raise ValueError(f"tool {name!r} already registered")
            self._tools[name] = Tool(name, Tier(tier), func, description)
            return func

        return deco

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return sorted(self._tools)


@dataclass(frozen=True)
class GateResult:
    outcome: str  # "ok" | "denied" | "error"
    code: str = ""  # machine-readable reason when not ok
    message: str = ""
    value: Any = None

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"


def _clip(value: Any) -> Any:
    text = repr(value)
    return text if len(text) <= _MAX_DETAIL_CHARS else text[:_MAX_DETAIL_CHARS] + "…"


@dataclass
class Gate:
    registry: ToolRegistry
    scope: Scope
    audit: AuditLog
    preapproved: Collection[str] = field(default_factory=frozenset)
    killswitch: KillSwitch | None = None

    def call(
        self,
        tool_name: str,
        *,
        actor: str,
        target: str,
        reason: str,
        approved_by: str | None = None,
        **kwargs: Any,
    ) -> GateResult:
        tool = self.registry.get(tool_name)
        tier = int(tool.tier) if tool else 0
        args = {k: _clip(v) for k, v in kwargs.items()}

        def log(result: str, **extra: Any):
            return self.audit.append(
                actor=actor,
                action=tool_name,
                tier=tier,
                target=target,
                reason=reason,
                result=result,
                details={"args": args, "approved_by": approved_by, **extra},
            )

        def deny(code: str, message: str) -> GateResult:
            log(f"denied:{code}", message=message)
            return GateResult("denied", code, message)

        if tool is None:
            return deny("unknown_tool", f"no such tool: {tool_name!r}")
        if not reason or not reason.strip():
            return deny("no_reason", "a reason is required for every call")
        if tool.tier >= Tier.PROPOSE and self.killswitch and self.killswitch.engaged():
            return deny("kill_switch", "kill switch is engaged: tier 1 and 2 actions are frozen")
        if not self.scope.allows(target):
            return deny("out_of_scope", f"target {target!r} is outside the authorized scope")

        if tool.tier >= Tier.PROPOSE:
            unattended = tool.tier == Tier.ACT and tool_name in self.preapproved
            if not unattended:
                if not approved_by or not approved_by.strip():
                    return deny(
                        "approval_required", f"tier {int(tool.tier)} needs a human approver"
                    )
                if approved_by == actor:
                    return deny("self_approval", "the actor cannot approve its own action")

        log("started")  # write-ahead: if this raises, the tool never runs
        try:
            value = tool.func(target=target, **kwargs)
        except Exception as e:  # noqa: BLE001 - tool failures must be recorded, not crash the agent
            log("error", error=type(e).__name__, message=_clip(str(e)))
            return GateResult("error", type(e).__name__, str(e))
        log("ok")
        return GateResult("ok", value=value)
