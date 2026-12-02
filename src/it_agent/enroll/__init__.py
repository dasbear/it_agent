"""Guided enrollment: deployment flows a non-technical operator can run.

The operator answers plain questions; the wizard does every mechanic.
See ``enroll.wizard`` for the flow and its safety rails.
"""

from it_agent.enroll.scope_wizard import (
    ScopeEnrollWizard,
    ScopeWizardResult,
    suggest_networks_from_profile,
)
from it_agent.enroll.system import (
    EnrollSystemError,
    FedCopyResult,
    PasswordHolder,
    ScannedKey,
    SystemEnrollOps,
)
from it_agent.enroll.tools import enroll_registry
from it_agent.enroll.wizard import (
    CandidateHost,
    EnrollAborted,
    EnrollError,
    EnrollResult,
    EnrollWizard,
    HostOutcome,
)

__all__ = [
    "CandidateHost",
    "EnrollAborted",
    "EnrollError",
    "EnrollResult",
    "EnrollSystemError",
    "EnrollWizard",
    "FedCopyResult",
    "HostOutcome",
    "PasswordHolder",
    "ScannedKey",
    "ScopeEnrollWizard",
    "ScopeWizardResult",
    "SystemEnrollOps",
    "enroll_registry",
    "suggest_networks_from_profile",
]
