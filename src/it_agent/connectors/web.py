"""Shared HTTP transport and validation for the API connectors.

The UniFi and Nginx Proxy Manager connectors are both the same shape: one
POST that exchanges a password for a session (a cookie + CSRF token, or a
bearer token), then GETs against a fixed allowlist of endpoints. This module
is the transport and the input hygiene they share:

* Stdlib ``urllib`` only. Redirects are refused, never followed: a session
  cookie or bearer token must never be forwarded to another origin, and a
  redirect on a data endpoint is a failure, not a detour.
* TLS is verified with the platform trust store by default
  (``ssl.create_default_context``). A ``--ca-file`` pins a private CA (a
  UDM Pro's self-signed cert chains to one), and an explicit insecure
  opt-in disables verification — off by default, and recorded wherever
  the connectors record anything.
* Timeouts are explicit and responses are size-capped. Response *bodies*
  are never copied into exceptions: an error body is server-controlled
  data that may echo the request (credentials included), so errors carry
  a status code and a fixed message only.
* Targets, ports and login names are validated with ``fullmatch``
  patterns before they can reach a URL. (``re.match`` with ``$`` anchors
  accepts a trailing newline; a target or token with a newline in it must
  never reach a request line or a header.)

Server-supplied strings are untrusted network data: cleaned of control
characters before they are stored or shown, and never executed or
followed.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from it_agent.secrets import SecretError

REQUEST_TIMEOUT = 15  # seconds per HTTP request
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # per response; anything longer is refused
MAX_JSON_DEPTH = 64  # API payloads are shallow; deeper nesting is hostile, not data

_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOSTNAME_OK = re.compile(rf"{_HOST_LABEL}(?:\.{_HOST_LABEL})*")
_DIGITS_AND_DOTS = re.compile(r"[0-9.]+")
_LOGIN_NAME_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_EMAIL_OK = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_MAC_OK = re.compile(r"[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}")
_MAC_PLAIN_OK = re.compile(r"[0-9A-Fa-f]{12}")


class ApiError(Exception):
    """An API collection failed. Messages are fixed strings: no secrets, no raw bodies."""


class ApiRefused(ApiError, ValueError):
    """The collection was not started (bad input, forbidden scheme, off-limits, ...)."""


class AuthFailed(ApiError):
    """The server rejected the login, or the session/token mid-collection."""


class TlsFailed(ApiError):
    """TLS setup or certificate verification failed."""


class HostUnreachable(ApiError):
    """No route, refusal, or DNS failure before a session was established."""


class ApiTimeout(ApiError):
    """A request did not finish inside its timeout."""


class DataError(ApiError):
    """The server answered, but not with usable data (bad JSON, wrong shape, redirect)."""


class HttpStatusError(ApiError):
    """The server answered with an unexpected HTTP status (status only, never the body)."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    # Header names are lower-cased. "set-cookie" may hold several cookies
    # joined by newlines, because a dict cannot repeat a key.
    headers: dict[str, str]
    body: bytes = b""


class HttpRunner(Protocol):
    """Transport: one HTTP request, returning the raw response.

    Non-2xx statuses are responses, not exceptions; transport-level
    failures (TLS, timeout, unreachable) raise the ApiError family.
    """

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        ca_file: str | None,
        insecure_tls: bool,
    ) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the caller sees the 3xx as a response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        return None


def _tls_context(ca_file: str | None, insecure_tls: bool) -> ssl.SSLContext:
    if insecure_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # noqa: S323 - explicit operator opt-in only
        return ctx
    return ssl.create_default_context(cafile=ca_file)


def _headers_of(message: object) -> dict[str, str]:
    out: dict[str, str] = {}
    get_all = getattr(message, "get_all", None)
    items = getattr(message, "items", None)
    if get_all is None or items is None:
        return out
    cookies = get_all("Set-Cookie") or []
    if cookies:
        out["set-cookie"] = "\n".join(cookies)
    for key, value in items():
        lowered = key.lower()
        if lowered != "set-cookie":
            out[lowered] = value
    return out


class UrllibRunner:
    """Runs requests with the system urllib, hardened as described above."""

    def request(
        self,
        *,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        ca_file: str | None,
        insecure_tls: bool,
    ) -> HttpResponse:
        host = urllib.parse.urlsplit(url).hostname or "the host"
        ctx = _tls_context(ca_file, insecure_tls)
        opener = urllib.request.build_opener(
            _NoRedirect(),
            # Never route through an environment-configured proxy: these
            # connectors only talk to in-scope LAN appliances, and a proxy
            # would see (over HTTP) or carry (over HTTPS) a login exchange
            # the operator never chose to share.
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ctx),
        )
        req = urllib.request.Request(  # noqa: S310 - URL is built from validated parts only
            url, data=body, headers=dict(headers), method=method
        )
        try:
            with opener.open(req, timeout=timeout) as res:  # noqa: S310
                raw = res.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise DataError(f"the response from {host} exceeded the size limit")
                return HttpResponse(res.status, _headers_of(res.headers), raw)
        except urllib.error.HTTPError as e:
            # A status is a response. Its body is server data that may echo
            # the request: read a capped slice only to drain, never surface it.
            try:
                e.read(MAX_RESPONSE_BYTES + 1)
            except Exception:  # noqa: BLE001, S110 - draining is best-effort
                pass
            return HttpResponse(e.code, _headers_of(e.headers), b"")
        except ssl.SSLCertVerificationError:
            raise TlsFailed(
                f"TLS certificate verification failed for {host}; refusing to connect "
                "(pin the CA with --ca-file, or verify the device out of band)"
            ) from None
        except ssl.SSLError:
            raise TlsFailed(f"TLS setup failed for {host}") from None
        except TimeoutError:
            raise ApiTimeout(f"the request to {host} did not finish within {timeout:g}s") from None
        except urllib.error.URLError as e:
            reason = e.reason
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise TlsFailed(
                    f"TLS certificate verification failed for {host}; refusing to connect "
                    "(pin the CA with --ca-file, or verify the device out of band)"
                ) from None
            if isinstance(reason, ssl.SSLError):
                raise TlsFailed(f"TLS setup failed for {host}") from None
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise ApiTimeout(
                    f"the request to {host} did not finish within {timeout:g}s"
                ) from None
            raise HostUnreachable(f"cannot reach {host}") from None


def parse_target(raw: str) -> str:
    """Validate and normalise a target: an IP address or a plain hostname.

    Anything else — shell or URL metacharacters, whitespace, ``user@host``,
    a leading dash, a mangled IP — is refused here, before the value can
    reach a URL.
    """
    target = raw.strip()
    if not target or target != raw or any(c.isspace() for c in target):
        raise ApiRefused(f"bad target {raw!r}: use an IP address or a plain hostname")
    if "%" in target:  # an IPv6 zone id ("%eth0") is not a plain target
        raise ApiRefused(f"bad target {raw!r}: use an IP address or a plain hostname")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if _DIGITS_AND_DOTS.fullmatch(target):
        raise ApiRefused(f"bad target {raw!r}: not a valid IP address")
    if len(target) > 253 or not _HOSTNAME_OK.fullmatch(target):
        raise ApiRefused(f"bad target {raw!r}: use an IP address or a plain hostname")
    return target.lower()


def parse_port(port: object, default: int) -> int:
    """A TCP port; 0 or None means the caller's scheme default."""
    if port is None or port == 0:
        return default
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ApiRefused(f"bad port {port!r}: must be an integer between 1 and 65535")
    return port


def parse_login_name(raw: str, *, what: str = "user") -> str:
    """A login name: a plain account name or an email address, nothing else."""
    if len(raw) > 254 or not (_LOGIN_NAME_OK.fullmatch(raw) or _EMAIL_OK.fullmatch(raw)):
        raise ApiRefused(f"bad {what} {raw!r}: use a plain login name or email address")
    return raw


def parse_ca_file(raw: str | None) -> str | None:
    """A CA bundle path the operator pinned; it must exist to be used."""
    if raw is None:
        return None
    if not Path(raw).is_file():
        raise ApiRefused(f"CA file {raw!r} does not exist")
    return raw


def guard_secret(ref: str, value: str) -> str:
    """Refuse a resolved secret that could smuggle whitespace into a header or body field.

    Env values pick up trailing newlines from shells and files; a password
    with whitespace or control characters in it is far more likely to be a
    mis-pasted file than a real credential, and in a header it would be an
    injection. The message names the handle, never the value.
    """
    if value != value.strip() or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        raise SecretError(
            f"secret for handle {ref!r} contains whitespace or control characters; "
            "refusing to use it"
        )
    return value


def guard_header_value(kind: str, value: str) -> str:
    """A server-issued token/cookie must be printable ASCII with no whitespace.

    Anything else cannot safely go into a header; rather than sanitise a
    credential (silently changing it), refuse to use it.
    """
    if not value or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise DataError(f"the server returned an unusable {kind}; refusing to use it")
    return value


def parse_json_body(body: bytes, what: str) -> object:
    """Parse a response body as JSON, with size and shape hygiene."""
    if len(body) > MAX_RESPONSE_BYTES:
        raise DataError(f"{what} exceeded the size limit")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise DataError(f"{what} was not UTF-8 JSON") from None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise DataError(f"{what} was not valid JSON") from None
    # json.loads does not bound nesting depth (a deeply nested body parses
    # fine on modern Python and then blows up recursive consumers). Walk
    # the result iteratively and refuse anything absurdly deep.
    stack: list[tuple[object, int]] = [(data, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise DataError(f"{what} was nested too deeply")
        if isinstance(node, dict):
            stack.extend((v, depth + 1) for v in node.values())
        elif isinstance(node, list):
            stack.extend((v, depth + 1) for v in node)
    return data


def clean_text(raw: str, limit: int = 200) -> str:
    """Server text for storage/display: control characters out, length capped."""
    return _CONTROL.sub("?", raw.strip())[:limit]


def clean_mac(raw: object) -> str | None:
    """A MAC address normalised to lower-case colon form, or None."""
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if _MAC_PLAIN_OK.fullmatch(value):
        value = ":".join(value[i : i + 2] for i in range(0, 12, 2))
    elif not _MAC_OK.fullmatch(value):
        return None
    return value.replace("-", ":").lower()


def clean_ip(raw: object) -> str | None:
    """An IP address as a normalised string, or None."""
    if not isinstance(raw, str):
        return None
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def base_url(scheme: str, host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}"
