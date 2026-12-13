"""System operations and unit-file helpers for ``it-agent setup schedule digest``.

All environment interaction — checking for the user service manager,
running ``systemctl --user``, resolving the installed ``it-agent`` entry
point, reading/writing/removing unit files, creating the digests folder,
and checking whether any health-check runs exist — lives behind
``ScheduleOps`` so tests never touch the real systemd or home directory.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SERVICE_UNIT = "it-agent-digest.service"
TIMER_UNIT = "it-agent-digest.timer"
DIGESTS_SUBDIR = "digests"
DIGEST_FILENAME_TEMPLATE = "digest-{date}.md"

DAY_NAMES: tuple[str, ...] = (
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
)
_CALENDAR_DAYS: tuple[str, ...] = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_DAY_LOOKUP: dict[str, int] = {
    **{abbr.lower(): idx for idx, abbr in enumerate(_CALENDAR_DAYS)},
    **{full.lower(): idx for idx, full in enumerate(DAY_NAMES)},
}

_ON_CALENDAR_RE = re.compile(
    r"^\s*OnCalendar\s*=\s*([A-Za-z]+)\s+\*-\*-\*\s+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*$"
)
_RUN_TIMEOUT = 15


@dataclass(frozen=True)
class DigestSchedule:
    """Weekly schedule defined by day of week (0=Monday..6=Sunday) and hour (0..23)."""

    day: int
    hour: int
    minute: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.day <= 6:
            raise ValueError(f"day must be 0..6, got {self.day}")
        if not 0 <= self.hour <= 23:
            raise ValueError(f"hour must be 0..23, got {self.hour}")
        if not 0 <= self.minute <= 59:
            raise ValueError(f"minute must be 0..59, got {self.minute}")

    @property
    def day_name(self) -> str:
        return DAY_NAMES[self.day]

    @property
    def on_calendar(self) -> str:
        return f"{_CALENDAR_DAYS[self.day]} *-*-* {self.hour:02d}:{self.minute:02d}:00"


def describe_time(hour: int, minute: int = 0) -> str:
    """Describe a clock time in plain everyday words."""
    if hour == 0 and minute == 0:
        return "midnight"
    if hour == 12 and minute == 0:
        return "noon"
    if hour == 0:
        return f"12:{minute:02d} in the morning"
    if 1 <= hour <= 11:
        return f"{hour}:{minute:02d} in the morning"
    if hour == 12:
        return f"12:{minute:02d} in the afternoon"
    if 13 <= hour <= 16:
        return f"{hour - 12}:{minute:02d} in the afternoon"
    if 17 <= hour <= 20:
        return f"{hour - 12}:{minute:02d} in the evening"
    return f"{hour - 12}:{minute:02d} at night"


def describe_schedule(schedule: DigestSchedule) -> str:
    """Describe a weekly digest schedule in plain everyday words."""
    return f"every {schedule.day_name} at {describe_time(schedule.hour, schedule.minute)}"


def _quote_exec_arg(arg: str) -> str:
    """Format one ExecStart argument safely for systemd unit files."""
    escaped = arg.replace("%", "%%")
    needs_quotes = not escaped or any(ch.isspace() or ch in "\"'\\;" for ch in escaped)
    if not needs_quotes:
        return escaped
    inner = escaped.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{inner}"'


def digests_dir_for(home: Path) -> Path:
    """Return the folder inside ``home`` where weekly digest files land."""
    return Path(os.path.abspath(home)) / DIGESTS_SUBDIR


def render_service_unit(entrypoint: tuple[str, ...], home: Path) -> str:
    """Render the oneshot systemd user service unit for the weekly digest."""
    if not entrypoint or not os.path.isabs(entrypoint[0]):
        raise ValueError("entrypoint must start with an absolute path")
    home_abs = Path(os.path.abspath(home))
    output_template = str(home_abs / DIGESTS_SUBDIR / DIGEST_FILENAME_TEMPLATE)
    argv = [
        *entrypoint,
        "--home",
        str(home_abs),
        "monitor",
        "digest",
        "--days",
        "7",
        "--output",
        output_template,
    ]
    exec_start = " ".join(_quote_exec_arg(part) for part in argv)
    return (
        "[Unit]\n"
        "Description=IT_Agent weekly health summary\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={exec_start}\n"
    )


def render_timer_unit(schedule: DigestSchedule) -> str:
    """Render the persistent-across-reboots systemd user timer unit."""
    return (
        "[Unit]\n"
        "Description=IT_Agent weekly health summary schedule\n"
        "\n"
        "[Timer]\n"
        f"OnCalendar={schedule.on_calendar}\n"
        "Persistent=false\n"
        f"Unit={SERVICE_UNIT}\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def parse_timer_schedule(timer_text: str) -> DigestSchedule | None:
    """Parse a weekly ``DigestSchedule`` from an existing timer unit file."""
    for line in timer_text.splitlines():
        match = _ON_CALENDAR_RE.match(line)
        if not match:
            continue
        day_token, hour_str, minute_str, _sec = match.groups()
        day = _DAY_LOOKUP.get(day_token.lower())
        if day is None:
            return None
        try:
            return DigestSchedule(day=day, hour=int(hour_str), minute=int(minute_str))
        except ValueError:
            return None
    return None


@dataclass(frozen=True)
class CommandOutcome:
    """Outcome of one ``systemctl --user`` invocation."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


class ScheduleOps(Protocol):
    """Fakeable operations seam for ``DigestScheduleWizard``."""

    @property
    def unit_dir(self) -> Path:
        """Directory holding user unit files (~/.config/systemd/user)."""

    def has_systemctl(self) -> bool:
        """Return True if ``systemctl`` is present on this computer."""

    def run_systemctl(self, *args: str) -> CommandOutcome:
        """Run ``systemctl --user <args>`` and return its outcome."""

    def resolve_entrypoint(self) -> tuple[str, ...]:
        """Return the absolute command vector for the ``it-agent`` entry point."""

    def read_unit(self, name: str) -> str | None:
        """Return unit file text if present, otherwise None."""

    def write_unit(self, name: str, content: str) -> None:
        """Safely write a unit file into ``unit_dir``."""

    def remove_unit(self, name: str) -> None:
        """Remove a unit file from ``unit_dir`` if present."""

    def ensure_dir(self, path: Path) -> None:
        """Create ``path`` (and parents) if missing."""

    def has_monitor_runs(self, home: Path) -> bool:
        """Return True if at least one monitoring run has been recorded under ``home``."""


def default_user_unit_dir() -> Path:
    """Default systemd user unit directory (~/.config/systemd/user)."""
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else Path.home() / ".config"
    return base / "systemd" / "user"


def check_prior_monitor_runs(home: Path) -> bool:
    """Check read-only whether any monitoring run exists in ``home/inventory.db``."""
    db_path = Path(home) / "inventory.db"
    if not db_path.is_file():
        return False
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'monitor_runs'"
        ).fetchone()
        if row is None:
            return False
        return conn.execute("SELECT 1 FROM monitor_runs LIMIT 1").fetchone() is not None
    except sqlite3.Error:
        return False
    finally:
        if conn is not None:
            conn.close()


class SystemScheduleOps:
    """Real system operations for ``it-agent setup schedule digest``."""

    def __init__(self, unit_dir: Path | None = None):
        self._unit_dir = unit_dir or default_user_unit_dir()

    @property
    def unit_dir(self) -> Path:
        return self._unit_dir

    def has_systemctl(self) -> bool:
        return shutil.which("systemctl") is not None

    def run_systemctl(self, *args: str) -> CommandOutcome:
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return CommandOutcome(returncode=127, stderr="not found")
        try:
            proc = subprocess.run(  # noqa: S603 - fixed systemctl --user invocation
                [systemctl, "--user", *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=_RUN_TIMEOUT,
            )
        except FileNotFoundError:
            return CommandOutcome(returncode=127, stderr="not found")
        except subprocess.TimeoutExpired:
            return CommandOutcome(returncode=124, stderr="timed out")
        return CommandOutcome(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )

    def resolve_entrypoint(self) -> tuple[str, ...]:
        if sys.argv and sys.argv[0]:
            argv0 = sys.argv[0]
            if Path(argv0).name == "it-agent":
                if os.sep in argv0 or (os.altsep and os.altsep in argv0):
                    candidate = Path(os.path.abspath(argv0))
                    if candidate.is_file() and os.access(candidate, os.X_OK):
                        return (str(candidate),)
                else:
                    found = shutil.which(argv0)
                    if found:
                        return (os.path.abspath(found),)
        sibling = Path(os.path.abspath(sys.executable)).parent / "it-agent"
        if sibling.is_file() and os.access(sibling, os.X_OK):
            return (str(sibling),)
        found = shutil.which("it-agent")
        if found:
            return (os.path.abspath(found),)
        return (os.path.abspath(sys.executable), "-m", "it_agent")

    def read_unit(self, name: str) -> str | None:
        path = self._unit_dir / name
        if not path.is_file():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def write_unit(self, name: str, content: str) -> None:
        self._unit_dir.mkdir(parents=True, exist_ok=True)
        target = self._unit_dir / name
        fd, tmp_name = tempfile.mkstemp(prefix=".unit-", suffix=".tmp", dir=str(self._unit_dir))
        tmp_path = Path(tmp_name)
        fd_owned = True
        try:
            os.fchmod(fd, 0o644)
            fd_owned = False
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except Exception:
            if fd_owned:
                os.close(fd)
            tmp_path.unlink(missing_ok=True)
            raise

    def remove_unit(self, name: str) -> None:
        (self._unit_dir / name).unlink(missing_ok=True)

    def ensure_dir(self, path: Path) -> None:
        path.mkdir(parents=True, exist_ok=True)

    def has_monitor_runs(self, home: Path) -> bool:
        return check_prior_monitor_runs(home)


# -- thin systemctl-verb wrappers so the wizard stays jargon-free ------------


def user_manager_available(ops: ScheduleOps) -> bool:
    """Return True if user scheduling is installed and reachable in this session."""
    if not ops.has_systemctl():
        return False
    res = ops.run_systemctl("list-timers", "--no-pager")
    return res.returncode == 0


def reload_units(ops: ScheduleOps) -> CommandOutcome:
    return ops.run_systemctl("daemon-reload")


def enable_timer(ops: ScheduleOps) -> CommandOutcome:
    return ops.run_systemctl("enable", "--now", TIMER_UNIT)


def restart_timer(ops: ScheduleOps) -> CommandOutcome:
    return ops.run_systemctl("restart", TIMER_UNIT)


def disable_timer(ops: ScheduleOps) -> CommandOutcome:
    return ops.run_systemctl("disable", "--now", TIMER_UNIT)


def timer_is_enabled(ops: ScheduleOps) -> bool:
    res = ops.run_systemctl("is-enabled", TIMER_UNIT)
    return res.returncode == 0 and res.stdout.strip().startswith("enabled")


def timer_is_listed(ops: ScheduleOps) -> bool:
    res = ops.run_systemctl("list-timers", "--all", "--no-pager", TIMER_UNIT)
    return res.returncode == 0 and TIMER_UNIT in res.stdout
