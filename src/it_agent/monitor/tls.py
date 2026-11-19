"""TLS certificate collection for the cert check (stdlib only).

Two handshakes per target, both bounded by the caller's timeout:

* an *unverified* one (``CERT_NONE``) purely to read the certificate — a
  monitor that refused self-signed or expired certificates could never
  report on them, which is most of what it exists to catch;
* a *verified* one against the system trust store, whose only product is a
  boolean: would a client that checks properly accept this chain?

The peer certificate comes back as DER and is decoded with the system
``openssl`` binary (fixed argument list, DER on stdin — the same pattern as
the other collectors shelling out to system tools). Nothing the server sent
is trusted: subject/issuer are size-capped and stripped of control
characters before they are stored or shown.
"""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_OPENSSL_TIMEOUT = 10


class TlsError(Exception):
    """Collection failed. Messages are fixed categories: no server text."""


@dataclass(frozen=True)
class CertInfo:
    subject: str | None
    issuer: str | None
    not_before: datetime
    not_after: datetime
    fingerprint: str  # sha256 of the DER encoding, hex
    verified: bool  # a verifying handshake against the system store succeeded


class TlsProber(Protocol):
    def fetch(self, host: str, port: int, server_name: str, timeout: float) -> CertInfo: ...


def _clean(raw: str | None, limit: int = 300) -> str | None:
    if raw is None:
        return None
    return _CONTROL.sub("?", raw.strip())[:limit] or None


def _parse_date(value: str) -> datetime:
    # openssl prints e.g. "Nov 28 12:00:00 2026 GMT" (day may be space-padded).
    text = " ".join(value.split())
    return datetime.strptime(text, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)


def decode_cert_der(der: bytes) -> tuple[str | None, str | None, datetime, datetime]:
    """(subject, issuer, not_before, not_after) for one DER certificate."""
    try:
        res = subprocess.run(  # noqa: S603
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-dates"],  # noqa: S607
            input=der,
            capture_output=True,
            check=False,
            timeout=_OPENSSL_TIMEOUT,
        )
    except FileNotFoundError:
        raise TlsError("openssl is not available to decode certificates") from None
    except subprocess.TimeoutExpired:
        raise TlsError("decoding the certificate timed out") from None
    if res.returncode != 0:
        raise TlsError("the peer did not present a decodable certificate")
    fields: dict[str, str] = {}
    for line in res.stdout.decode("utf-8", errors="replace").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            fields[key.strip()] = value.strip()
    try:
        return (
            _clean(fields.get("subject")),
            _clean(fields.get("issuer")),
            _parse_date(fields["notBefore"]),
            _parse_date(fields["notAfter"]),
        )
    except (KeyError, ValueError):
        raise TlsError("the peer did not present a decodable certificate") from None


class SystemTlsProber:
    """Real handshakes with the system ssl stack."""

    def fetch(self, host: str, port: int, server_name: str, timeout: float) -> CertInfo:
        der = self._grab(host, port, server_name, timeout, verify=False)
        verified = False
        try:
            self._grab(host, port, server_name, timeout, verify=True)
            verified = True
        except TlsError:
            verified = False
        subject, issuer, not_before, not_after = decode_cert_der(der)
        return CertInfo(
            subject=subject,
            issuer=issuer,
            not_before=not_before,
            not_after=not_after,
            fingerprint=hashlib.sha256(der).hexdigest(),
            verified=verified,
        )

    @staticmethod
    def _grab(host: str, port: int, server_name: str, timeout: float, *, verify: bool) -> bytes:
        if verify:
            ctx = ssl.create_default_context()
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                raw.settimeout(timeout)
                with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
                    der = tls.getpeercert(binary_form=True)
        except TimeoutError:
            raise TlsError(f"connecting to {host}:{port} timed out") from None
        except ssl.SSLCertVerificationError:
            raise TlsError(f"the certificate for {server_name} does not verify") from None
        except ssl.SSLError:
            raise TlsError(f"the TLS handshake with {host}:{port} failed") from None
        except ConnectionRefusedError:
            raise TlsError(f"connection to {host}:{port} was refused") from None
        except OSError:
            raise TlsError(f"cannot reach {host}:{port}") from None
        if not der:
            raise TlsError(f"{host}:{port} presented no certificate")
        return der
