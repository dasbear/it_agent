"""Global kill switch: while engaged, the gate refuses all tier 1 and tier 2 calls.

State is a single flag file, so it works even if the agent process is wedged:
``touch`` the file by hand and the next gated call is refused. Reads are
fail-safe: if the flag cannot be inspected for any reason other than "does not
exist", the switch is treated as engaged.

The agent has no tool that releases the switch. Releasing is a human action
through the CLI (``it-agent kill release``).
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class KillSwitch:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def engaged(self) -> bool:
        try:
            os.stat(self.path)
        except FileNotFoundError:
            return False
        except OSError:
            return True  # fail safe: cannot tell, so stop
        return True

    def info(self) -> dict[str, Any] | None:
        """Who/when/why, if the flag file holds it (a hand-made empty file is valid)."""
        if not self.engaged():
            return None
        try:
            data = json.loads(self.path.read_text() or "{}")
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def engage(self, by: str, reason: str) -> bool:
        """Engage the switch. Returns False if it was already engaged (original kept)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"by": by, "reason": reason, "at": datetime.now(UTC).isoformat()}
        try:
            with self.path.open("x") as f:
                json.dump(payload, f)
        except FileExistsError:
            return False
        return True

    def release(self) -> bool:
        """Release the switch. Returns False if it was not engaged."""
        try:
            self.path.unlink()
        except FileNotFoundError:
            return False
        return True
