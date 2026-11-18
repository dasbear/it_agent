"""Read-only UniFi OS connector (Tier 0): the UniFi Dream Machine Pro.

Collects the Network application's inventory picture — devices (model,
firmware) and clients (IP/MAC) — from a UniFi OS device. Everything about
the access is fixed by this module, not by the caller:

* Auth is a session exchange: ``POST /api/auth/login`` with a username and
  a password resolved from a secrets handle, which returns a session
  cookie and a CSRF token. That POST is an *auth exchange, not a data
  write*: it creates no configuration and changes nothing on the device.
  Every data endpoint after it is a GET on the fixed allowlist below —
  callers pick nothing, there is no way to express another path, method
  or site through this API. The session is logged out at the end.
* The site name goes into URL paths, so it is validated with a strict
  ``fullmatch`` pattern: it can never smuggle a path segment, a query
  string, or ``..`` into a request.
* TLS is verified by default. A UDM ships a self-signed certificate:
  pin its CA with ``--ca-file``, or use the explicit insecure opt-in —
  off by default, warned about in the CLI, and recorded in the audit
  args and the inventory row. Redirects are refused (see
  ``connectors.web``): the session cookie and CSRF token are never
  forwarded to another origin.
* A session that dies mid-collection (a 401 on a data endpoint) fails
  that endpoint as an auth failure. The connector never silently
  re-logs in: one login per collection, so a credential problem is a
  visible failure, not a retry loop hammering the device.

Server output is untrusted network data. It is size-capped, cleaned of
control characters before it is stored or shown, and never executed or
followed.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field

from it_agent.connectors.web import (
    REQUEST_TIMEOUT,
    ApiError,
    ApiRefused,
    AuthFailed,
    DataError,
    HttpRunner,
    HttpStatusError,
    base_url,
    clean_ip,
    clean_mac,
    clean_text,
    guard_header_value,
    guard_secret,
    parse_ca_file,
    parse_json_body,
    parse_login_name,
    parse_port,
    parse_target,
)
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.probe import clean_name
from it_agent.secrets import Secrets

LOGIN_PATH = "/api/auth/login"
LOGOUT_PATH = "/api/auth/logout"

# The read-only collection set: name -> fixed path template. Adding an
# entry here is the *only* way to read something new from the device,
# and it should stay a boring list of inventory reads. All GET.
ENDPOINTS: dict[str, str] = {
    "devices": "/proxy/network/api/s/{site}/stat/device",
    "clients": "/proxy/network/api/s/{site}/stat/sta",
    "health": "/proxy/network/api/s/{site}/stat/health",
}

_SITE_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")


class UnifiRefused(ApiRefused):
    """The collection was not started (bad target/site, off-limits, ...)."""


def parse_site(raw: str) -> str:
    """A UniFi site name for URL paths: one segment, nothing else."""
    if not _SITE_OK.fullmatch(raw):
        raise UnifiRefused(
            f"bad site {raw!r}: use a single site name such as 'default' "
            "(letters, digits, '-' and '_' only)"
        )
    return raw


@dataclass(frozen=True)
class DeviceFact:
    mac: str | None
    ip: str | None
    name: str | None
    model: str | None
    version: str | None
    device_type: str | None


@dataclass(frozen=True)
class ClientFact:
    mac: str | None
    ip: str | None
    hostname: str | None
    wired: bool


@dataclass
class UnifiFacts:
    target: str
    site: str
    user: str
    devices: tuple[DeviceFact, ...] = ()
    clients: tuple[ClientFact, ...] = ()
    health: tuple[str, ...] = ()
    # Allowlisted endpoints that failed, by name.
    failures: tuple[str, ...] = ()
    # Entries dropped as unusable (not objects, or no MAC and no IP).
    dropped: int = 0
    insecure_tls: bool = False
    # Ways the facts disagree with the inventory or the profile. Surfaced
    # to the operator; nothing is overwritten anywhere.
    conflicts: tuple[str, ...] = field(default_factory=tuple)


def _clean_field(raw: object) -> str | None:
    return clean_text(raw) if isinstance(raw, str) and raw.strip() else None


def _parse_devices(entries: list) -> tuple[list[DeviceFact], int, list[str]]:
    devices: list[DeviceFact] = []
    dropped = 0
    notes: list[str] = []
    seen_mac: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            dropped += 1
            continue
        mac = clean_mac(entry.get("mac"))
        ip = clean_ip(entry.get("ip"))
        if mac is None and ip is None:
            dropped += 1
            continue
        if mac is not None:
            seen_mac[mac] = seen_mac.get(mac, 0) + 1
            if seen_mac[mac] > 1:
                dropped += 1
                continue
        devices.append(
            DeviceFact(
                mac=mac,
                ip=ip,
                name=clean_name(entry.get("name")) if isinstance(entry.get("name"), str) else None,
                model=_clean_field(entry.get("model")),
                version=_clean_field(entry.get("version")),
                device_type=_clean_field(entry.get("type")),
            )
        )
    for mac, count in sorted(seen_mac.items()):
        if count > 1:
            notes.append(f"UniFi reported MAC {mac} on {count} devices; kept the first")
    return devices, dropped, notes


def _parse_clients(entries: list) -> tuple[list[ClientFact], int, list[str]]:
    clients: list[ClientFact] = []
    dropped = 0
    notes: list[str] = []
    seen_mac: dict[str, int] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            dropped += 1
            continue
        mac = clean_mac(entry.get("mac"))
        ip = clean_ip(entry.get("ip"))
        if mac is None and ip is None:
            dropped += 1
            continue
        if mac is not None:
            seen_mac[mac] = seen_mac.get(mac, 0) + 1
            if seen_mac[mac] > 1:
                dropped += 1
                continue
        raw_name = entry.get("hostname") or entry.get("name")
        clients.append(
            ClientFact(
                mac=mac,
                ip=ip,
                hostname=clean_name(raw_name) if isinstance(raw_name, str) else None,
                wired=entry.get("is_wired") is True,
            )
        )
    for mac, count in sorted(seen_mac.items()):
        if count > 1:
            notes.append(f"UniFi reported MAC {mac} on {count} clients; kept the first")
    return clients, dropped, notes


def _parse_health(entries: list) -> tuple[str, ...]:
    out: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        subsystem = _clean_field(entry.get("subsystem"))
        status = _clean_field(entry.get("status"))
        if subsystem and status:
            out.append(f"{subsystem}:{status}")
    return tuple(out)


class UnifiCollector:
    """Logs in to one UniFi OS device and runs the GET allowlist."""

    def __init__(self, runner: HttpRunner, secrets: Secrets):
        self._runner = runner
        self._secrets = secrets

    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        body: bytes | None,
        ca_file: str | None,
        insecure_tls: bool,
    ):
        return self._runner.request(
            method=method,
            url=url,
            headers=headers,
            body=body,
            timeout=REQUEST_TIMEOUT,
            ca_file=ca_file,
            insecure_tls=insecure_tls,
        )

    def _login(
        self,
        base: str,
        *,
        host: str,
        user: str,
        password: str,
        ca_file: str | None,
        insecure_tls: bool,
    ) -> tuple[str, str]:
        """The auth exchange. Returns (cookie pair, CSRF token)."""
        body = json.dumps({"username": user, "password": password, "remember": False}).encode()
        res = self._request(
            "POST",
            base + LOGIN_PATH,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body=body,
            ca_file=ca_file,
            insecure_tls=insecure_tls,
        )
        if res.status in (401, 403):
            raise AuthFailed(f"the UniFi login for {user} at {host} was rejected")
        if 300 <= res.status < 400:
            raise DataError("the UniFi login was redirected; refusing to follow redirects")
        if res.status != 200:
            raise HttpStatusError(f"the UniFi login failed with HTTP {res.status}")
        cookie = self._session_cookie(res.headers.get("set-cookie", ""))
        if cookie is None:
            raise DataError("the UniFi login did not return a session cookie")
        csrf = res.headers.get("x-csrf-token", "")
        if not csrf:
            data = parse_json_body(res.body, "the UniFi login response")
            if isinstance(data, dict):
                raw = data.get("csrfToken") or data.get("x-csrf-token")
                csrf = raw if isinstance(raw, str) else ""
        if not csrf:
            raise DataError("the UniFi login did not return a CSRF token")
        return (
            guard_header_value("session cookie", cookie),
            guard_header_value("CSRF token", csrf),
        )

    @staticmethod
    def _session_cookie(header: str) -> str | None:
        """The session cookie pair from a (possibly multi-cookie) header.

        UniFi OS names its session cookie TOKEN; prefer it, else take the
        first cookie. Only the ``name=value`` pair is kept — attributes
        are the server's business, and the pair is what a Cookie header
        sends back.
        """
        pairs: list[str] = []
        for line in header.split("\n"):
            pair = line.split(";", 1)[0].strip()
            name, sep, _ = pair.partition("=")
            if sep and name:
                pairs.append(pair)
        for pair in pairs:
            if pair.partition("=")[0] == "TOKEN":
                return pair
        return pairs[0] if pairs else None

    def _get_data(
        self,
        url: str,
        *,
        name: str,
        headers: dict[str, str],
        ca_file: str | None,
        insecure_tls: bool,
    ) -> list:
        res = self._request(
            "GET", url, headers=headers, body=None, ca_file=ca_file, insecure_tls=insecure_tls
        )
        if res.status in (401, 403):
            raise AuthFailed(f"the UniFi session was rejected while reading {name}")
        if 300 <= res.status < 400:
            raise DataError(f"reading {name} was redirected; refusing to follow redirects")
        if res.status != 200:
            raise HttpStatusError(f"reading {name} failed with HTTP {res.status}")
        data = parse_json_body(res.body, f"the UniFi {name} response")
        if not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise DataError(f"the UniFi {name} response had an unexpected shape")
        meta = data.get("meta")
        if isinstance(meta, dict) and meta.get("rc") not in (None, "ok"):
            raise DataError(f"the UniFi {name} response reported an error")
        return data["data"]

    def collect(
        self,
        target: str,
        *,
        user: str,
        identity_ref: str,
        port: int = 443,
        site: str = "default",
        ca_file: str | None = None,
        allow_insecure_tls: bool = False,
        exclusions: Exclusions | None = None,
        allow_unresolved: bool = False,
    ) -> UnifiFacts:
        host = parse_target(target)
        user = parse_login_name(user)
        port = parse_port(port, 443)
        site = parse_site(site)
        ca_file = parse_ca_file(ca_file)
        exclusions = exclusions or Exclusions()
        if exclusions.unresolved and not allow_unresolved:
            raise UnifiRefused(
                "off-limits entries could not be mapped to addresses: "
                + "; ".join(exclusions.unresolved)
                + ". Give them an address in the profile, or pass --allow-unresolved."
            )
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and exclusions.covers(host):
            raise UnifiRefused(f"{host} is on the profile's off-limits list; not connecting")
        password = guard_secret(identity_ref, self._secrets.resolve(identity_ref))

        base = base_url("https", host, port)
        cookie, csrf = self._login(
            base,
            host=host,
            user=user,
            password=password,
            ca_file=ca_file,
            insecure_tls=allow_insecure_tls,
        )
        headers = {"Cookie": cookie, "X-CSRF-Token": csrf, "Accept": "application/json"}
        facts = UnifiFacts(target=host, site=site, user=user, insecure_tls=allow_insecure_tls)
        failures: list[str] = []
        notes: list[str] = []
        dropped = 0
        first_error: ApiError | None = None
        try:
            for name, template in ENDPOINTS.items():
                url = base + template.format(site=site)
                try:
                    entries = self._get_data(
                        url,
                        name=name,
                        headers=headers,
                        ca_file=ca_file,
                        insecure_tls=allow_insecure_tls,
                    )
                except ApiError as e:
                    failures.append(name)
                    if first_error is None:
                        first_error = e
                    continue
                if name == "devices":
                    facts.devices, d, n = _parse_devices(entries)
                    dropped += d
                    notes += n
                elif name == "clients":
                    facts.clients, d, n = _parse_clients(entries)
                    dropped += d
                    notes += n
                else:
                    facts.health = _parse_health(entries)
        finally:
            # Best-effort session logout: an auth-lifecycle POST like the
            # login, never a data write. Its failure changes nothing.
            try:
                self._request(
                    "POST",
                    base + LOGOUT_PATH,
                    headers=headers,
                    body=b"",
                    ca_file=ca_file,
                    insecure_tls=allow_insecure_tls,
                )
            except Exception:  # noqa: BLE001, S110 - logout is best-effort by design
                pass
        if len(failures) == len(ENDPOINTS):
            assert first_error is not None  # noqa: S101 - guaranteed by the loop above
            raise first_error
        facts.failures = tuple(failures)
        facts.dropped = dropped
        facts.conflicts = tuple(notes)
        return facts


def find_conflicts(
    facts: UnifiFacts,
    *,
    sightings: dict[str, tuple[str | None, str | None]],
    profile_names: dict[str, str],
) -> tuple[str, ...]:
    """Ways the UniFi picture disagrees with what is already recorded.

    ``sightings`` maps an address to the (MAC, hostname) the latest sweep
    recorded for it; ``profile_names`` maps profile entity ids to the
    address the profile lists for them. A different MAC for a known
    address, or a name the profile lists at a different address, is a
    finding for the operator, never a silent overwrite.
    """
    out: list[str] = []
    seen: list[tuple[str | None, str | None, str | None]] = [
        (d.ip, d.mac, d.name) for d in facts.devices
    ] + [(c.ip, c.mac, c.hostname) for c in facts.clients]
    for ip, mac, name in seen:
        if ip and mac:
            sweep_mac = sightings.get(ip, (None, None))[0]
            if sweep_mac and sweep_mac.lower() != mac.lower():
                out.append(
                    f"MAC conflict for {ip}: the latest sweep recorded {sweep_mac} "
                    f"but UniFi reports {mac}"
                )
        if ip and name:
            slug = name.split(".")[0].lower()
            listed = profile_names.get(slug)
            if listed is not None and listed != ip:
                out.append(
                    f"hostname conflict: UniFi reports {name!r} for {ip}, "
                    f"but the profile lists {slug} at {listed}"
                )
    return tuple(out)
