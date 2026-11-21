"""Monitor thresholds: one place, with validated operator overrides.

``THRESHOLDS`` holds the defaults. An operator may override any subset in
``<home>/monitor.yaml``; the file is validated strictly (unknown keys,
non-integer values, out-of-range values and self-contradictory orderings are
all a loud ``MonitorConfigError``) because a silently ignored threshold file
would mean the monitor is checking against numbers nobody chose.
"""

from __future__ import annotations

from dataclasses import dataclass, fields, replace
from pathlib import Path

import yaml


class MonitorConfigError(ValueError):
    """monitor.yaml exists but is not usable. Always loud, never ignored."""


@dataclass(frozen=True)
class Thresholds:
    cert_warn_days: int = 30  # certificate expiry: warn at or below this many days left
    cert_crit_days: int = 14  # ...critical at or below this
    disk_warn_percent: int = 85  # per-mount usage
    disk_crit_percent: int = 95
    dhcp_pool_warn_percent: int = 90  # share of a swept range seen in use
    uptime_recent_seconds: int = 600  # below this, a host counts as just-rebooted
    backup_warn_hours: int = 48  # newest backup older than this: warn
    backup_crit_hours: int = 96  # ...older than this: critical


THRESHOLDS = Thresholds()

_RANGES: dict[str, tuple[int, int]] = {
    "cert_warn_days": (0, 3650),
    "cert_crit_days": (0, 3650),
    "disk_warn_percent": (1, 100),
    "disk_crit_percent": (1, 100),
    "dhcp_pool_warn_percent": (1, 100),
    "uptime_recent_seconds": (0, 7 * 86400),
    "backup_warn_hours": (1, 24 * 366),
    "backup_crit_hours": (1, 24 * 366),
}


def load_thresholds(path: str | Path | None) -> Thresholds:
    """Defaults, merged with the validated overrides in ``path`` if it exists."""
    if path is None:
        return THRESHOLDS
    p = Path(path)
    if not p.exists():
        return THRESHOLDS
    try:
        data = yaml.safe_load(p.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise MonitorConfigError(f"cannot read monitor thresholds {p}: {e}") from e
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise MonitorConfigError(f"monitor thresholds {p} must be a mapping of threshold names")
    known = {f.name for f in fields(Thresholds)}
    unknown = sorted(set(data) - known)
    if unknown:
        raise MonitorConfigError(
            f"unknown threshold(s) in {p}: {', '.join(unknown)} (known: {', '.join(sorted(known))})"
        )
    overrides: dict[str, int] = {}
    for key, value in data.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise MonitorConfigError(f"threshold {key} in {p} must be an integer, got {value!r}")
        lo, hi = _RANGES[key]
        if not lo <= value <= hi:
            raise MonitorConfigError(f"threshold {key} in {p} must be between {lo} and {hi}")
        overrides[key] = value
    merged = replace(THRESHOLDS, **overrides)
    if merged.cert_crit_days > merged.cert_warn_days:
        raise MonitorConfigError(
            f"in {p}: cert_crit_days ({merged.cert_crit_days}) must not exceed "
            f"cert_warn_days ({merged.cert_warn_days})"
        )
    if merged.disk_warn_percent >= merged.disk_crit_percent:
        raise MonitorConfigError(
            f"in {p}: disk_warn_percent ({merged.disk_warn_percent}) must be below "
            f"disk_crit_percent ({merged.disk_crit_percent})"
        )
    if merged.backup_warn_hours >= merged.backup_crit_hours:
        raise MonitorConfigError(
            f"in {p}: backup_warn_hours ({merged.backup_warn_hours}) must be below "
            f"backup_crit_hours ({merged.backup_crit_hours})"
        )
    return merged
