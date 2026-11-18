"""Read-only Nginx Proxy Manager connector (Tier 0).

Collects the proxy picture — proxy hosts (domains, forward host/port,
enabled, certificate), redirection hosts and dead hosts — from an NPM
instance. Everything about the access is fixed by this module, not by
the caller:

* Auth is a token exchange: ``POST /api/tokens`` with an identity and a
  secret resolved from a secrets handle, which returns a bearer token.
  That POST is an *auth exchange, not a data write*. Every data endpoint
  after it is a GET on the fixed allowlist below. The token travels only
  in the ``Authorization`` header. A token rejected mid-collection fails
  that endpoint as an auth failure; the connector never silently
  re-logs in — one token exchange per collection.
* Scheme safety: HTTPS by default. NPM's admin API commonly runs on
  plain HTTP port 81 on a LAN, so HTTP exists — but only behind an
  explicit opt-in (``allow_http``), never as a silent downgrade: asking
  for HTTP without the opt-in is refused before any connection, and the
  opt-in is warned about in the CLI and recorded in the audit args and
  the inventory row. Default ports follow the scheme (443 / 81).
* TLS, redirects, timeouts and response hygiene follow
  ``connectors.web``: verified by default, ``--ca-file`` to pin, an
  explicit insecure opt-in, redirects refused so the token is never
  forwarded to another origin, error bodies never surfaced.

Server output is untrusted network data. Domain names and forward hosts
are cleaned before they are stored or shown — a forward host containing
shell text or terminal escapes is inert data here, never executed or
followed.
"""

from __future__ import annotations

import ipaddress
import json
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

TOKEN_PATH = "/api/tokens"  # noqa: S105 - a URL path, not a credential

# The read-only collection set: name -> fixed path. Adding an entry here
# is the *only* way to read something new from NPM. All GET.
ENDPOINTS: dict[str, str] = {
    "proxy_hosts": "/api/nginx/proxy-hosts",
    "redirection_hosts": "/api/nginx/redirection-hosts",
    "dead_hosts": "/api/nginx/dead-hosts",
}


class NpmRefused(ApiRefused):
    """The collection was not started (bad target, forbidden scheme, off-limits, ...)."""


@dataclass(frozen=True)
class ProxyHostFact:
    domains: tuple[str, ...]
    forward_host: str | None
    forward_port: int | None
    enabled: bool
    certificate_id: int | None


@dataclass(frozen=True)
class RedirectionHostFact:
    domains: tuple[str, ...]
    forward_scheme: str | None
    forward_domain_name: str | None
    preserve_path: bool
    enabled: bool


@dataclass(frozen=True)
class DeadHostFact:
    domains: tuple[str, ...]
    enabled: bool


@dataclass
class NpmFacts:
    target: str
    user: str
    allow_http: bool = False
    proxy_hosts: tuple[ProxyHostFact, ...] = ()
    redirection_hosts: tuple[RedirectionHostFact, ...] = ()
    dead_hosts: tuple[DeadHostFact, ...] = ()
    # Allowlisted endpoints that failed, by name.
    failures: tuple[str, ...] = ()
    # Entries dropped as unusable (not objects, or no domain names).
    dropped: int = 0
    insecure_tls: bool = False
    # Ways the facts disagree with the profile or with themselves.
    # Surfaced to the operator; nothing is overwritten anywhere.
    conflicts: tuple[str, ...] = field(default_factory=tuple)


def _clean_field(raw: object) -> str | None:
    return clean_text(raw) if isinstance(raw, str) and raw.strip() else None


def _domains(entry: dict) -> tuple[str, ...]:
    raw = entry.get("domain_names")
    if not isinstance(raw, list):
        return ()
    out: list[str] = []
    for item in raw:
        if isinstance(item, str):
            name = clean_name(item)
            if name and name not in out:
                out.append(name)
    return tuple(out)


def _enabled(entry: dict) -> bool:
    return entry.get("enabled") in (True, 1)


def _forward_port(raw: object) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= 65535:
        return None
    return raw


def _certificate_id(raw: object) -> int | None:
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return None
    return raw


def _forward_host(raw: object) -> str | None:
    """A forward host is data: keep a plausible name/address, cleaned."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    return clean_name(raw) or clean_text(raw)


def _parse_proxy_hosts(entries: list) -> tuple[list[ProxyHostFact], int]:
    out: list[ProxyHostFact] = []
    dropped = 0
    for entry in entries:
        if not isinstance(entry, dict) or not _domains(entry):
            dropped += 1
            continue
        out.append(
            ProxyHostFact(
                domains=_domains(entry),
                forward_host=_forward_host(entry.get("forward_host")),
                forward_port=_forward_port(entry.get("forward_port")),
                enabled=_enabled(entry),
                certificate_id=_certificate_id(entry.get("certificate_id")),
            )
        )
    return out, dropped


def _parse_redirection_hosts(entries: list) -> tuple[list[RedirectionHostFact], int]:
    out: list[RedirectionHostFact] = []
    dropped = 0
    for entry in entries:
        if not isinstance(entry, dict) or not _domains(entry):
            dropped += 1
            continue
        out.append(
            RedirectionHostFact(
                domains=_domains(entry),
                forward_scheme=_clean_field(entry.get("forward_scheme")),
                forward_domain_name=_forward_host(entry.get("forward_domain_name")),
                preserve_path=entry.get("preserve_path") in (True, 1),
                enabled=_enabled(entry),
            )
        )
    return out, dropped


def _parse_dead_hosts(entries: list) -> tuple[list[DeadHostFact], int]:
    out: list[DeadHostFact] = []
    dropped = 0
    for entry in entries:
        if not isinstance(entry, dict) or not _domains(entry):
            dropped += 1
            continue
        out.append(DeadHostFact(domains=_domains(entry), enabled=_enabled(entry)))
    return out, dropped


class NpmCollector:
    """Exchanges a secret for a token and runs the GET allowlist."""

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

    def _token(
        self,
        base: str,
        *,
        host: str,
        user: str,
        password: str,
        ca_file: str | None,
        insecure_tls: bool,
    ) -> str:
        """The auth exchange. Returns the bearer token."""
        body = json.dumps({"identity": user, "secret": password}).encode()
        res = self._request(
            "POST",
            base + TOKEN_PATH,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body=body,
            ca_file=ca_file,
            insecure_tls=insecure_tls,
        )
        if res.status in (401, 403):
            raise AuthFailed(f"the NPM login for {user} at {host} was rejected")
        if 300 <= res.status < 400:
            raise DataError("the NPM token request was redirected; refusing to follow redirects")
        if res.status != 200:
            raise HttpStatusError(f"the NPM token request failed with HTTP {res.status}")
        data = parse_json_body(res.body, "the NPM token response")
        token = data.get("token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise DataError("the NPM token response did not contain a token")
        return guard_header_value("bearer token", token)

    def _get_list(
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
            raise AuthFailed(f"the NPM token was rejected while reading {name}")
        if 300 <= res.status < 400:
            raise DataError(f"reading {name} was redirected; refusing to follow redirects")
        if res.status != 200:
            raise HttpStatusError(f"reading {name} failed with HTTP {res.status}")
        data = parse_json_body(res.body, f"the NPM {name} response")
        if not isinstance(data, list):
            raise DataError(f"the NPM {name} response had an unexpected shape")
        return data

    def collect(
        self,
        target: str,
        *,
        user: str,
        identity_ref: str,
        port: int = 0,
        scheme: str = "https",
        allow_http: bool = False,
        ca_file: str | None = None,
        allow_insecure_tls: bool = False,
        exclusions: Exclusions | None = None,
        allow_unresolved: bool = False,
    ) -> NpmFacts:
        host = parse_target(target)
        user = parse_login_name(user, what="identity")
        if scheme not in ("https", "http"):
            raise NpmRefused(f"bad scheme {scheme!r}: use https (or http with the opt-in)")
        if scheme == "http" and not allow_http:
            raise NpmRefused(
                "plain HTTP would send the NPM secret and token unencrypted; "
                "refusing without the explicit --allow-http opt-in"
            )
        port = parse_port(port, 81 if scheme == "http" else 443)
        ca_file = parse_ca_file(ca_file)
        exclusions = exclusions or Exclusions()
        if exclusions.unresolved and not allow_unresolved:
            raise NpmRefused(
                "off-limits entries could not be mapped to addresses: "
                + "; ".join(exclusions.unresolved)
                + ". Give them an address in the profile, or pass --allow-unresolved."
            )
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and exclusions.covers(host):
            raise NpmRefused(f"{host} is on the profile's off-limits list; not connecting")
        password = guard_secret(identity_ref, self._secrets.resolve(identity_ref))

        base = base_url(scheme, host, port)
        token = self._token(
            base,
            host=host,
            user=user,
            password=password,
            ca_file=ca_file,
            insecure_tls=allow_insecure_tls,
        )
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        facts = NpmFacts(
            target=host, user=user, allow_http=allow_http, insecure_tls=allow_insecure_tls
        )
        failures: list[str] = []
        dropped = 0
        first_error: ApiError | None = None
        parsers = {
            "proxy_hosts": _parse_proxy_hosts,
            "redirection_hosts": _parse_redirection_hosts,
            "dead_hosts": _parse_dead_hosts,
        }
        for name, path in ENDPOINTS.items():
            try:
                entries = self._get_list(
                    base + path,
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
            parsed, d = parsers[name](entries)
            dropped += d
            setattr(facts, name, tuple(parsed))
        if len(failures) == len(ENDPOINTS):
            assert first_error is not None  # noqa: S101 - guaranteed by the loop above
            raise first_error
        facts.failures = tuple(failures)
        facts.dropped = dropped
        return facts


def find_conflicts(facts: NpmFacts, *, exclusions: Exclusions) -> tuple[str, ...]:
    """Ways the NPM picture disagrees with the profile or with itself.

    The same domain claimed by two host entries (of any type) is a
    conflict NPM itself would resolve arbitrarily; a proxy host that
    forwards into an address on the profile's off-limits list forwards
    traffic somewhere the operator said to leave alone. Both are
    findings for the operator, never silent overwrites.
    """
    out: list[str] = []
    claimed: dict[str, int] = {}
    for host_fact in (*facts.proxy_hosts, *facts.redirection_hosts, *facts.dead_hosts):
        for domain in host_fact.domains:
            claimed[domain] = claimed.get(domain, 0) + 1
    for domain, count in sorted(claimed.items()):
        if count > 1:
            out.append(f"domain conflict: {domain} is claimed by {count} NPM host entries")
    for proxy in facts.proxy_hosts:
        if proxy.forward_host:
            try:
                addr = ipaddress.ip_address(proxy.forward_host)
            except ValueError:
                addr = None
            if addr is not None and exclusions.covers(proxy.forward_host):
                shown = ", ".join(proxy.domains) or "a proxy host"
                out.append(
                    f"off-limits conflict: {shown} forwards to {proxy.forward_host}, "
                    "which is on the profile's off-limits list"
                )
    return tuple(out)
