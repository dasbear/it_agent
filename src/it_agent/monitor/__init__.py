"""Phase 3: health monitoring over what discovery already learned.

Read-only checks (Tier 0) produce observations; the dedupe store turns them
into findings that persist across runs and alert only on change.
"""

from it_agent.monitor.config import THRESHOLDS, MonitorConfigError, Thresholds, load_thresholds
from it_agent.monitor.engine import MonitorEngine, RunReport
from it_agent.monitor.model import FindingRecord, Severity
from it_agent.monitor.store import MonitorStore

__all__ = [
    "THRESHOLDS",
    "FindingRecord",
    "MonitorConfigError",
    "MonitorEngine",
    "MonitorStore",
    "RunReport",
    "Severity",
    "Thresholds",
    "load_thresholds",
]
