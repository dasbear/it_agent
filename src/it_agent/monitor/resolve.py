"""Name resolution for the DNS check, with a hard time bound.

``socket.getaddrinfo`` has no timeout parameter and a wedged resolver can
block a thread for minutes, so the system resolver runs lookups on a small
thread pool and simply stops waiting after the deadline: a name that has
not answered by then is reported as a timeout, and the pool's threads are
left to finish in the background (``shutdown(wait=False)``) rather than
stalling the whole monitor run on one bad name.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from typing import Protocol

RESOLVE_TIMEOUT = 5.0  # seconds per batch of names


class ResolutionError(Exception):
    """A name did not resolve (or not in time). Message is a fixed category."""


ResolveResult = tuple[str, ...] | ResolutionError


class Resolver(Protocol):
    def resolve_all(self, names: list[str]) -> dict[str, ResolveResult]:
        """name -> sorted unique IPs, or a ResolutionError for that name."""
        ...


def _lookup(name: str) -> tuple[str, ...]:
    try:
        infos = socket.getaddrinfo(name, None)
    except (socket.gaierror, UnicodeError) as e:
        raise ResolutionError(f"does not resolve ({e.__class__.__name__})") from None
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        raise ResolutionError("does not resolve (no addresses)")
    return tuple(ips)


class SystemResolver:
    def __init__(self, timeout: float = RESOLVE_TIMEOUT, max_workers: int = 8):
        self.timeout = timeout
        self.max_workers = max_workers

    def resolve_all(self, names: list[str]) -> dict[str, ResolveResult]:
        out: dict[str, ResolveResult] = {}
        if not names:
            return out
        pool = ThreadPoolExecutor(max_workers=self.max_workers)
        try:
            futures = {pool.submit(_lookup, name): name for name in names}
            for fut, name in futures.items():
                try:
                    out[name] = fut.result(timeout=self.timeout)
                except FuturesTimeout:
                    out[name] = ResolutionError("resolution timed out")
                except ResolutionError as e:
                    out[name] = e
        finally:
            pool.shutdown(wait=False)
        return out
