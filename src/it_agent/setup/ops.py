"""System operations for ``it-agent setup scope``.

All environment interaction — detecting this computer's primary local
address, writing the boundary file safely, loading it back through the
real scope loader, and removing a failed file — lives behind this seam
so the wizard itself makes no raw socket or filesystem calls directly.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import tempfile
from pathlib import Path
from typing import Protocol

from it_agent.scope import Scope
from it_agent.scope import load_scope as _load_scope

# Non-routable / private targets for UDP routing-table lookup only.
# UDP ``connect()`` asks the OS which local interface would reach the
# destination without sending a single packet on the wire.
_ROUTE_PROBES: tuple[tuple[str, int], ...] = (
    ("192.0.2.1", 80),
    ("10.255.255.255", 1),
)


class ScopeOps(Protocol):
    """Operations seam for ``ScopeSetupWizard``."""

    def detect_local_ipv4(self) -> str | None:
        """Return this computer's primary LAN IPv4 address, or None."""

    def write_scope_atomic(self, path: Path, content: str) -> None:
        """Write ``content`` to ``path`` via temp file + rename, mode 0600."""

    def load_scope(self, path: Path) -> Scope:
        """Load and parse a scope file using the real scope loader."""

    def remove_file(self, path: Path) -> None:
        """Remove ``path`` if it exists."""


def _usable_lan_ipv4(raw: str) -> str | None:
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return None
    return str(addr)


class SystemScopeOps:
    """Real system operations for ``it-agent setup scope``."""

    def detect_local_ipv4(self) -> str | None:
        """Inspect the OS routing table to find this computer's primary LAN IPv4."""
        for target_ip, target_port in _ROUTE_PROBES:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.connect((target_ip, target_port))
                    candidate = sock.getsockname()[0]
            except OSError:
                continue
            usable = _usable_lan_ipv4(candidate)
            if usable is not None:
                return usable
        return None

    def write_scope_atomic(self, path: Path, content: str) -> None:
        """Atomically write ``content`` to ``path`` with 0600 permissions.

        Writes to a temporary file in the same directory, sets mode 0600
        before flushing and fsyncing, then replaces ``path``. On any
        error, the temporary file is removed so no partial file remains.
        """
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(prefix=".scope-", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        fd_owned = True
        try:
            os.fchmod(fd, 0o600)
            fd_owned = False
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            if fd_owned:
                os.close(fd)
            tmp_path.unlink(missing_ok=True)
            raise

    def load_scope(self, path: Path) -> Scope:
        """Load and validate a scope file using ``it_agent.scope.load_scope``."""
        return _load_scope(path)

    def remove_file(self, path: Path) -> None:
        """Remove ``path`` if present."""
        path.unlink(missing_ok=True)
