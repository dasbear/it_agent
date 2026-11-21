"""The enrollment tool, registered so a session only happens through the gate.

Built per invocation because the wizard needs the operator's scope, profile
exclusions, inventory candidates and audit log; the gate then still checks
the session's target against the scope, requires the stated reason, writes
the audit entries, and — this tool is tier 1, because adding a key changes
a computer — requires a named human approver who is not the actor. In the
CLI flow that approver is the person at the keyboard, who gives their name
before anything starts and then personally authorizes each computer by
typing its password into its own prompt (see ``enroll.wizard``).
"""

from __future__ import annotations

from it_agent.enroll.wizard import EnrollResult, EnrollWizard
from it_agent.gate import Tier, ToolRegistry


def enroll_registry(wizard: EnrollWizard) -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        "ssh_enroll",
        Tier.PROPOSE,
        "Guided setup of health-check access: makes the monitoring key, "
        "remembers each in-scope computer's ID code, and — with the operator "
        "typing each computer's password into its own prompt — adds the key "
        "so the read-only SSH checks can log in. Interactive only.",
    )
    def ssh_enroll(target: str, **_: object) -> EnrollResult:
        return wizard.run()

    return reg
