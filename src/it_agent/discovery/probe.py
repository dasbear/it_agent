"""Low-level probes behind a small interface, so sweeps can be tested without a network.

Only stdlib and tools already on a Linux host are used: ``ping``, a plain TCP
connect, and the kernel neighbour table (``ip neigh``). Nothing here sends
payloads, grabs banners or authenticates; a probe either gets a connection/echo
or it does not. Anything read back from the network (names, MACs) is untrusted
and is sanitised before it is stored.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
from typing import Protocol

_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_NAME_OK = re.compile(r"[^A-Za-z0-9._-]")
_DEAD_NEIGH = {"FAILED", "INCOMPLETE"}


class Prober(Protocol):
    def ping(self, ip: str) -> bool: ...
    def tcp_open(self, ip: str, port: int) -> bool: ...
    def neighbors(self) -> dict[str, str]: ...  # ip -> mac, live entries only
    def reverse_dns(self, ip: str) -> str | None: ...


def clean_name(raw: str | None) -> str | None:
    """A DNS name from the network is data: keep it short and printable."""
    if not raw:
        return None
    return _NAME_OK.sub("?", raw.strip())[:253] or None


def parse_neigh(text: str) -> dict[str, str]:
    """Parse ``ip neigh show`` output into {ip: mac}, dropping dead and malformed rows."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or "lladdr" not in parts or parts[-1] in _DEAD_NEIGH:
            continue
        try:
            ip = str(ipaddress.ip_address(parts[0]))
        except ValueError:
            continue
        mac = parts[parts.index("lladdr") + 1].lower()
        if _MAC.match(mac):
            out[ip] = mac
    return out


class SystemProber:
    def __init__(self, timeout: float = 0.5):
        self.timeout = timeout
        self.ping_available = True

    def ping(self, ip: str) -> bool:
        ipaddress.ip_address(ip)  # never pass anything but an address to a subprocess
        try:
            res = subprocess.run(  # noqa: S603
                ["ping", "-c", "1", "-W", str(max(1, math.ceil(self.timeout))), ip],  # noqa: S607
                capture_output=True,
                check=False,
                timeout=self.timeout + 3,
            )
        except FileNotFoundError:
            self.ping_available = False
            return False
        except subprocess.TimeoutExpired:
            return False
        return res.returncode == 0

    def tcp_open(self, ip: str, port: int) -> bool:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            return s.connect_ex((ip, port)) == 0

    def neighbors(self) -> dict[str, str]:
        try:
            res = subprocess.run(  # noqa: S603
                ["ip", "-4", "neigh", "show"],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}
        return parse_neigh(res.stdout)

    def reverse_dns(self, ip: str) -> str | None:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.timeout * 2)
        try:
            return clean_name(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError):
            return None
        finally:
            socket.setdefaulttimeout(old)
