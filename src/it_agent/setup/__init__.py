"""Guided first-time setup flows a non-technical operator can run.

Each flow lives in its own module beside a small system-operations seam
(``ops.py``) so local detection, file writes, and verification stay
injectable and testable without touching real sockets or filesystems.
"""

from it_agent.setup.ops import ScopeOps, SystemScopeOps
from it_agent.setup.scope_wizard import (
    DEFAULT_NETWORK_NAME,
    ScopeSetupResult,
    ScopeSetupWizard,
    describe_network,
)

__all__ = [
    "DEFAULT_NETWORK_NAME",
    "ScopeOps",
    "ScopeSetupResult",
    "ScopeSetupWizard",
    "SystemScopeOps",
    "describe_network",
]
