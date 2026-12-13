"""Guided first-time setup flows a non-technical operator can run.

Each flow lives in its own module beside a small system-operations seam
(``ops.py``) so local detection, file writes, and verification stay
injectable and testable without touching real sockets or filesystems.
"""

from it_agent.setup.ops import ScopeOps, SystemScopeOps
from it_agent.setup.schedule_ops import (
    SERVICE_UNIT,
    TIMER_UNIT,
    CommandOutcome,
    DigestSchedule,
    ScheduleOps,
    SystemScheduleOps,
    describe_schedule,
    describe_time,
    digests_dir_for,
    parse_timer_schedule,
    render_service_unit,
    render_timer_unit,
)
from it_agent.setup.schedule_wizard import (
    PRESET_SCHEDULES,
    DigestScheduleWizard,
    ScheduleSetupResult,
)
from it_agent.setup.scope_wizard import (
    DEFAULT_NETWORK_NAME,
    ScopeSetupResult,
    ScopeSetupWizard,
    describe_network,
)

__all__ = [
    "DEFAULT_NETWORK_NAME",
    "PRESET_SCHEDULES",
    "SERVICE_UNIT",
    "TIMER_UNIT",
    "CommandOutcome",
    "DigestSchedule",
    "DigestScheduleWizard",
    "ScheduleOps",
    "ScheduleSetupResult",
    "ScopeOps",
    "ScopeSetupResult",
    "ScopeSetupWizard",
    "SystemScheduleOps",
    "SystemScopeOps",
    "describe_network",
    "describe_schedule",
    "describe_time",
    "digests_dir_for",
    "parse_timer_schedule",
    "render_service_unit",
    "render_timer_unit",
]
