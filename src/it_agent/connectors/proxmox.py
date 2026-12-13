"""Read-only Proxmox VE API connector (Tier 0).

Collects an inventory picture of one Proxmox host or cluster: API
version, nodes, VMs, LXCs, storages (with per-storage usage), backup
archives and backup job definitions. Everything about the access is
fixed by this module, not by the caller:

* Only HTTP GET, only a fixed allowlist of endpoints. Callers pick
  endpoint *names*, never paths, so there is no way to express another
  URL — and no POST/PUT/DELETE exists in this transport at all. The one
  query string in the whole connector (``content=backup`` on the
  storage-content listing) is fixed in code the same way paths are.
* Node and storage names used in follow-up paths come from API
  responses, so they are untrusted network data: a name is only turned
  into a path segment after it matches a strict name pattern, and it is
  URL-encoded on top of that. ``../``, slashes, query strings and
  unicode tricks have nowhere to land.
* Authentication is a Proxmox API token. The token *id*
  (``user@realm!tokenname``) is not a secret and is validated as a
  plain identifier. The token *secret* comes from a secrets backend by
  handle and is sent only in the ``Authorization`` header — never in a
  URL or query string, never stored, never logged. Note the difference
  from the SSH connector: for SSH the ``env:`` value is a key *file
  path* (key material never enters this process); for Proxmox the
  ``env:`` value *is* the token secret, held in memory only for the
  duration of the collection.
* Redirects are never followed: a 3xx from the API is a hard failure,
  so the Authorization header can never be forwarded to another host.
* TLS is verified by default. Homelab Proxmox installs usually have a
  self-signed certificate, so the operator can point at a CA/cert file
  (``--ca-file``) to verify properly. An explicit opt-in
  (``--allow-insecure-tls``) disables verification; it is off by
  default, named loudly, printed as a warning, and recorded in the
  audit log and the inventory.
* Server error bodies are untrusted and are never copied into
  exceptions or output: failures are a status code and a fixed string.
  The system transport discards error bodies outright.

API output is untrusted network data. It is size-capped, parsed
defensively (wrong shapes are recorded as endpoint failures, not
crashes), stripped of control characters before it is stored or
shown, and never executed or followed.
"""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from it_agent.discovery.exclusions import Exclusions
from it_agent.secrets import SecretError, Secrets

REQUEST_TIMEOUT = 15  # seconds per API request, enforced by the transport
MAX_RESPONSE_BYTES = 1_048_576  # per response; anything longer is refused

# The read-only collection set: name -> fixed API path template.
# Adding an entry here is the *only* way to query something new, and it
# should stay a boring list of GET fact reads under /api2/json.
ENDPOINTS: dict[str, str] = {
    "version": "/version",
    "nodes": "/nodes",
    "cluster_resources": "/cluster/resources",
    "node_status": "/nodes/{node}/status",
    "node_storage": "/nodes/{node}/storage",
    "storage_status": "/nodes/{node}/storage/{storage}/status",
    "storage_content": "/nodes/{node}/storage/{storage}/content",
    "backup_jobs": "/cluster/backup",
}

# Fixed query strings, for endpoints that need one. The query is part of
# the endpoint definition in code — never caller-supplied — for exactly
# the reason paths are: there must be no way to express another request.
# The storage-content listing is always narrowed to backup archives.
ENDPOINT_QUERIES: dict[str, str] = {
    "storage_content": "content=backup",
}

_TOKEN_ID_OK = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9._-]+$")
_NODE_OK = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
_STORAGE_OK = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOSTNAME_OK = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")
_DIGITS_AND_DOTS = re.compile(r"^[0-9.]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class PveError(Exception):
    """The Proxmox collection failed. Messages are fixed strings: no secrets, no raw bodies."""


class PveRefused(PveError, ValueError):
    """The collection was not started (bad target, off-limits, not allowlisted, ...)."""


class PveTimeout(PveError):
    """An API request did not finish inside its timeout."""


class HostUnreachable(PveError):
    """No route, refusal, or DNS failure before a session was established."""


class TlsFailed(PveError):
    """TLS verification or negotiation failed; refusing to talk to the host."""


class AuthFailed(PveError):
    """The API token was rejected by the host (401/403)."""


class RedirectRefused(PveError):
    """The API tried to redirect the request; redirects are never followed."""


@dataclass(frozen=True)
class PveResponse:
    status: int
    body: bytes = b""


class PveTransport(Protocol):
    """Transport: one GET against the API, returning status and raw body.

    Implementations return a response for *any* HTTP status (the
    collector classifies it) and raise ``PveError`` subclasses only for
    failures where no response exists (timeout, unreachable, TLS).
    The token secret arrives here and goes into the Authorization
    header only.
    """

    def get(
        self,
        path: str,
        *,
        host: str,
        port: int,
        token_id: str,
        token_secret: str,
        ca_file: str | None,
        allow_insecure_tls: bool,
        timeout: float,
    ) -> PveResponse: ...


def build_request(
    host: str, port: int, path: str, token_id: str, token_secret: str
) -> urllib.request.Request:
    """The API request. Pure, so tests can inspect URL, method and headers."""
    shown = f"[{host}]" if ":" in host else host
    req = urllib.request.Request(
        f"https://{shown}:{port}/api2/json{path}",
        method="GET",
    )
    req.add_header("Authorization", f"PVEAPIToken={token_id}={token_secret}")
    req.add_header("Accept", "application/json")
    return req


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the Authorization header must never be
    forwarded to a different origin (or resent anywhere at all)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        return None


def _tls_context(ca_file: str | None, allow_insecure_tls: bool) -> ssl.SSLContext:
    if allow_insecure_tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # noqa: S316 - explicit operator opt-in, audited
        return ctx
    try:
        return ssl.create_default_context(cafile=ca_file)
    except (ssl.SSLError, OSError):
        # The CA path is operator input, not a secret: it may be named.
        raise PveRefused(f"cannot load the CA file {ca_file!r} for TLS verification") from None


def _classify_url_error(host: str, reason: BaseException) -> PveError:
    """Turn a transport failure into a fixed, safe message.

    The underlying error text can embed URLs and local paths; only its
    *category* is used, never its text.
    """
    if isinstance(reason, ssl.SSLCertVerificationError):
        return TlsFailed(
            f"TLS verification failed for {host}: the certificate is not trusted "
            "(export the node's CA with --ca-file, or verify the host out of band)"
        )
    if isinstance(reason, ssl.SSLError):
        return TlsFailed(f"TLS negotiation failed for {host}")
    if isinstance(reason, TimeoutError):
        return PveTimeout(f"connecting to {host} timed out")
    return HostUnreachable(f"cannot reach {host}")


class SystemPveTransport:
    """Runs the allowlisted GETs with the stdlib HTTP client."""

    def __init__(self, opener_factory=None):  # noqa: ANN001
        # opener_factory(ssl_context) -> object with .open(req, timeout=...)
        # exists so tests can drive the real classification code without
        # a network. Production passes None and gets urllib's opener.
        self._opener_factory = opener_factory

    def get(
        self,
        path: str,
        *,
        host: str,
        port: int,
        token_id: str,
        token_secret: str,
        ca_file: str | None,
        allow_insecure_tls: bool,
        timeout: float,
    ) -> PveResponse:
        ctx = _tls_context(ca_file, allow_insecure_tls)
        if self._opener_factory is not None:
            opener = self._opener_factory(ctx)
        else:
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=ctx),
                _NoRedirect(),
            )
        req = build_request(host, port, path, token_id, token_secret)
        try:
            with opener.open(req, timeout=timeout) as resp:
                return PveResponse(int(resp.status), resp.read(MAX_RESPONSE_BYTES + 1))
        except urllib.error.HTTPError as e:
            # A response arrived (an error status, or a redirect we
            # refused to follow). Its body is untrusted server text and
            # is discarded here, unread: the collector classifies by
            # status code only.
            return PveResponse(int(e.code), b"")
        except urllib.error.URLError as e:
            raise _classify_url_error(host, getattr(e, "reason", e)) from None
        except TimeoutError:
            raise PveTimeout(f"connecting to {host} timed out") from None
        except ssl.SSLError:
            raise TlsFailed(f"TLS negotiation failed for {host}") from None


def parse_target(raw: str) -> str:
    """Validate and normalise a target: an IP address or a plain hostname.

    Same rules as the SSH connector, plus the URL view of the world:
    anything carrying ``/ ? # @`` would smuggle a path, query, fragment
    or userinfo into the API URL, so it is refused before a URL exists.
    """
    target = raw.strip()
    if not target or target != raw or any(c.isspace() for c in target):
        raise PveRefused(f"bad proxmox target {raw!r}: use an IP address or a plain hostname")
    if any(c in target for c in "/?#@%"):
        raise PveRefused(f"bad proxmox target {raw!r}: use an IP address or a plain hostname")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if _DIGITS_AND_DOTS.match(target):
        raise PveRefused(f"bad proxmox target {raw!r}: not a valid IP address")
    if len(target) > 253 or not _HOSTNAME_OK.match(target):
        raise PveRefused(f"bad proxmox target {raw!r}: use an IP address or a plain hostname")
    return target.lower()


def parse_port(port: object) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise PveRefused(f"bad proxmox port {port!r}: must be an integer between 1 and 65535")
    return port


def parse_token_id(raw: str) -> str:
    """Validate a Proxmox API token id: ``user@realm!tokenname``.

    The id is not a secret, but it lands in a header, so it is held to
    a plain-identifier shape: no whitespace, no extra ``@``/``!``, no
    header-breaking characters.
    """
    if not _TOKEN_ID_OK.fullmatch(raw):
        raise PveRefused(
            f"bad proxmox token id {raw!r}: use the form user@realm!tokenname, "
            "e.g. itagent@pve!agent"
        )
    return raw


def _node_path_segment(raw: object) -> str | None:
    """A node name from an API response, made safe for a URL path.

    Returns the URL-encoded segment, or None when the name is not a
    plain node name at all — in which case no path is built from it.
    """
    if not isinstance(raw, str) or not _NODE_OK.fullmatch(raw):
        return None
    return urllib.parse.quote(raw, safe="")


def _storage_path_segment(raw: object) -> str | None:
    """A storage name from an API response, made safe for a URL path.

    Same discipline as ``_node_path_segment``: storage ids are plain
    identifiers in Proxmox, so anything else is not turned into a path.
    """
    if not isinstance(raw, str) or not _STORAGE_OK.fullmatch(raw):
        return None
    return urllib.parse.quote(raw, safe="")


def _clean_text(raw: str, limit: int = 200) -> str:
    return _CONTROL.sub("?", raw.strip())[:limit]


def _clean_name(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = _clean_text(raw)
    return cleaned or None


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _as_float(value: object) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _as_flag(value: object) -> bool:
    """A Proxmox 1/0 flag (template, enabled, all) as a bool.

    Anything else — a missing key, a string, a 2 — is False: a flag the
    API did not plainly set is a flag that is not set.
    """
    if isinstance(value, bool):
        return value
    return isinstance(value, int) and value == 1


@dataclass(frozen=True)
class PveNode:
    name: str
    status: str | None = None
    cpu: float | None = None
    maxcpu: int | None = None
    mem: int | None = None
    maxmem: int | None = None
    uptime: int | None = None


@dataclass(frozen=True)
class PveGuest:
    node: str
    vmid: int
    type: str  # "qemu" or "lxc"
    name: str | None = None
    status: str | None = None
    template: bool = False  # a template is an image, not a machine to back up


@dataclass(frozen=True)
class PveStorage:
    node: str
    storage: str
    type: str | None = None
    status: str | None = None  # "active" / "inactive" when the API says
    # Usage in bytes, from the per-storage status endpoint. None when
    # that endpoint failed for this storage: unknown, never guessed.
    used: int | None = None
    total: int | None = None
    avail: int | None = None
    shared: bool = False  # cluster-shared storage (Proxmox 1/0 flag)


@dataclass(frozen=True)
class PveBackup:
    """One backup archive on one storage, from the content listing."""

    node: str
    storage: str
    volid: str
    vmid: int | None = None  # the API does not always attribute an archive
    ctime: int = 0  # archive creation time, epoch seconds
    size: int | None = None  # bytes, when the API reports it


@dataclass(frozen=True)
class PveBackupJob:
    """One scheduled backup job definition (``/cluster/backup``)."""

    id: str
    enabled: bool = True  # Proxmox jobs are enabled unless they say not
    schedule: str | None = None
    storage: str | None = None
    # Guest selection: either every guest, or an explicit VMID list.
    all_guests: bool = False
    vmids: tuple[int, ...] = ()
    mode: str | None = None  # "snapshot" / "suspend" / "stop"


@dataclass
class PveFacts:
    target: str
    port: int
    token_id: str
    version: str | None = None
    nodes: tuple[PveNode, ...] = ()
    guests: tuple[PveGuest, ...] = ()
    storages: tuple[PveStorage, ...] = ()
    backups: tuple[PveBackup, ...] = ()
    backup_jobs: tuple[PveBackupJob, ...] = ()
    # True when this collection queried the backup endpoints at all.
    # Collections recorded before backup collection existed read back
    # False, so the monitor can tell "no backups exist" apart from
    # "nobody looked" — the two must never be confused.
    backup_data: bool = False
    # Allowlisted endpoints that failed, as "name: fixed reason".
    failures: tuple[str, ...] = ()
    # Endpoints whose response hit the size cap and was refused.
    truncated: tuple[str, ...] = ()
    # True when the operator explicitly disabled TLS verification.
    tls_insecure: bool = False
    # Ways the facts disagree with the inventory or the profile. Surfaced
    # to the operator; nothing is overwritten anywhere.
    conflicts: tuple[str, ...] = field(default_factory=tuple)


class PveCollector:
    """Runs the endpoint allowlist against one host through a transport."""

    def __init__(self, transport: PveTransport, secrets: Secrets):
        self._transport = transport
        self._secrets = secrets

    def get_allowlisted(
        self,
        name: str,
        *,
        host: str,
        port: int,
        token_id: str,
        token_secret: str,
        ca_file: str | None,
        allow_insecure_tls: bool,
        node: str | None = None,
        storage: str | None = None,
    ) -> PveResponse:
        """GET one allowlisted endpoint by name. There is no other way in."""
        template = ENDPOINTS.get(name)
        if template is None:
            raise PveRefused(
                f"endpoint {name!r} is not on the read-only allowlist "
                f"({', '.join(sorted(ENDPOINTS))})"
            )
        path = template
        if "{node}" in template:
            segment = _node_path_segment(node)
            if segment is None:
                raise PveRefused("unusable node name; not building a path from it")
            path = path.replace("{node}", segment)
        if "{storage}" in template:
            segment = _storage_path_segment(storage)
            if segment is None:
                raise PveRefused("unusable storage name; not building a path from it")
            path = path.replace("{storage}", segment)
        query = ENDPOINT_QUERIES.get(name)
        if query is not None:
            path = f"{path}?{query}"
        return self._transport.get(
            path,
            host=host,
            port=port,
            token_id=token_id,
            token_secret=token_secret,
            ca_file=ca_file,
            allow_insecure_tls=allow_insecure_tls,
            timeout=REQUEST_TIMEOUT,
        )

    def collect(
        self,
        target: str,
        *,
        token_id: str,
        identity_ref: str,
        port: int = 8006,
        ca_file: str | None = None,
        allow_insecure_tls: bool = False,
        exclusions: Exclusions | None = None,
        allow_unresolved: bool = False,
    ) -> PveFacts:
        host = parse_target(target)
        port = parse_port(port)
        token_id = parse_token_id(token_id)
        exclusions = exclusions or Exclusions()
        if exclusions.unresolved and not allow_unresolved:
            raise PveRefused(
                "off-limits entries could not be mapped to addresses: "
                + "; ".join(exclusions.unresolved)
                + ". Give them an address in the profile, or pass --allow-unresolved."
            )
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and exclusions.covers(host):
            raise PveRefused(f"{host} is on the profile's off-limits list; not connecting")
        if ca_file is not None and not Path(ca_file).is_file():
            # The CA path is operator input, not a secret: it may be named.
            raise PveRefused(f"CA file {ca_file!r} does not name an existing file")
        token_secret = self._secrets.resolve(identity_ref)
        if any(c.isspace() for c in token_secret) or _CONTROL.search(token_secret):
            # The value itself is never named here — it is a secret.
            raise SecretError(
                f"the secret for handle {identity_ref!r} is malformed "
                "(whitespace or control characters); not sending it"
            )

        facts = PveFacts(
            target=host,
            port=port,
            token_id=token_id,
            tls_insecure=bool(allow_insecure_tls),
        )
        failures: list[str] = []
        truncated: list[str] = []
        successes = 0

        def fetch(  # noqa: ANN202
            name: str,
            kind: type,
            node: str | None = None,
            storage: str | None = None,
            label: str | None = None,
        ):
            """One endpoint's ``data``, or None with the failure recorded.

            Auth, TLS and redirect failures abort the whole collection:
            they are systemic and, for TLS/redirects, security-relevant.
            Everything else is a per-endpoint failure — the facts that
            did work are kept. ``label`` names the failure when one
            endpoint serves many targets (per-storage reads), so the
            operator can tell *which* storage failed.
            """
            nonlocal successes
            shown = label or name
            try:
                resp = self.get_allowlisted(
                    name,
                    host=host,
                    port=port,
                    token_id=token_id,
                    token_secret=token_secret,
                    ca_file=ca_file,
                    allow_insecure_tls=bool(allow_insecure_tls),
                    node=node,
                    storage=storage,
                )
            except PveTimeout:
                failures.append(f"{shown}: timed out")
                return None
            except HostUnreachable:
                failures.append(f"{shown}: unreachable")
                return None
            if 300 <= resp.status < 400:
                raise RedirectRefused(
                    f"the Proxmox API at {host} answered with a redirect "
                    f"(status {resp.status}); redirects are not followed"
                )
            if resp.status in (401, 403):
                raise AuthFailed(
                    f"the Proxmox API at {host} rejected the API token (status {resp.status})"
                )
            if not 200 <= resp.status < 300:
                # The body is untrusted server text: never copied anywhere.
                failures.append(f"{shown}: http {resp.status}")
                return None
            if len(resp.body) > MAX_RESPONSE_BYTES:
                failures.append(f"{shown}: response too large")
                truncated.append(name)
                return None
            try:
                doc = json.loads(resp.body.decode("utf-8", errors="replace"))
            except (ValueError, RecursionError):
                failures.append(f"{shown}: response was not JSON")
                return None
            if not isinstance(doc, dict) or not isinstance(doc.get("data"), kind):
                failures.append(f"{shown}: unexpected response shape")
                return None
            successes += 1
            return doc["data"]

        version_data = fetch("version", dict)
        if isinstance(version_data, dict):
            version = version_data.get("version")
            facts.version = _clean_text(version) if isinstance(version, str) else None

        node_rows: list[dict] = []
        nodes_data = fetch("nodes", list)
        if isinstance(nodes_data, list):
            for item in nodes_data:
                if not isinstance(item, dict):
                    continue
                name = _clean_name(item.get("node"))
                if name is None:
                    continue
                if _node_path_segment(item.get("node")) is None:
                    failures.append("nodes: unusable node name in API response")
                    continue
                node_rows.append(
                    {
                        "name": name,
                        "raw": item.get("node"),
                        "status": _clean_name(item.get("status")),
                        "cpu": _as_float(item.get("cpu")),
                        "maxcpu": _as_int(item.get("maxcpu")),
                        "mem": _as_int(item.get("mem")),
                        "maxmem": _as_int(item.get("maxmem")),
                        "uptime": _as_int(item.get("uptime")),
                    }
                )

        resources = fetch("cluster_resources", list)
        guests: dict[tuple[str, int, str], PveGuest] = {}
        if isinstance(resources, list):
            for item in resources:
                if not isinstance(item, dict):
                    continue
                gtype = item.get("type")
                if gtype not in ("qemu", "lxc"):
                    continue
                vmid = _as_int(item.get("vmid"))
                node = _clean_name(item.get("node"))
                if vmid is None or node is None:
                    continue
                guest = PveGuest(
                    node=node,
                    vmid=vmid,
                    type=gtype,
                    name=_clean_name(item.get("name")),
                    status=_clean_name(item.get("status")),
                    template=_as_flag(item.get("template")),
                )
                guests.setdefault((guest.node, guest.vmid, guest.type), guest)
        facts.guests = tuple(sorted(guests.values(), key=lambda g: (g.node, g.vmid, g.type)))

        # Storages are gathered as working rows first: usage and backup
        # archives are per-storage follow-up reads, made only after the
        # storage's name has passed the same validation a node name gets
        # — an unusable name is recorded and the storage skipped before
        # any path is built from it.
        storage_rows: dict[tuple[str, str], dict] = {}
        nodes_out: list[PveNode] = []
        for row in node_rows:
            raw_name = row["raw"]
            status_data = fetch("node_status", dict, node=raw_name)
            if isinstance(status_data, dict) and row["uptime"] is None:
                row["uptime"] = _as_int(status_data.get("uptime"))
            storage_data = fetch("node_storage", list, node=raw_name)
            if isinstance(storage_data, list):
                for item in storage_data:
                    if not isinstance(item, dict):
                        continue
                    sname = _clean_name(item.get("storage"))
                    if sname is None:
                        continue
                    if _storage_path_segment(item.get("storage")) is None:
                        failures.append("node_storage: unusable storage name in API response")
                        continue
                    active = item.get("active")
                    status = None
                    if isinstance(active, int) and not isinstance(active, bool):
                        status = "active" if active == 1 else "inactive"
                    content = item.get("content")
                    content_types = (
                        {c.strip() for c in content.split(",") if c.strip()}
                        if isinstance(content, str)
                        else set()
                    )
                    storage_rows.setdefault(
                        (row["name"], sname),
                        {
                            "node": row["name"],
                            "raw_node": raw_name,
                            "storage": sname,
                            "raw_storage": item.get("storage"),
                            "type": _clean_name(item.get("type")),
                            "status": status,
                            "content_types": content_types,
                            "used": None,
                            "total": None,
                            "avail": None,
                            "shared": _as_flag(item.get("shared")),
                        },
                    )
            nodes_out.append(
                PveNode(
                    name=row["name"],
                    status=row["status"],
                    cpu=row["cpu"],
                    maxcpu=row["maxcpu"],
                    mem=row["mem"],
                    maxmem=row["maxmem"],
                    uptime=row["uptime"],
                )
            )

        backups: dict[tuple[str, str, str], PveBackup] = {}
        for srow in storage_rows.values():
            label = f"{srow['node']}/{srow['storage']}"
            status_data = fetch(
                "storage_status",
                dict,
                node=srow["raw_node"],
                storage=srow["raw_storage"],
                label=f"storage_status ({label})",
            )
            if isinstance(status_data, dict):
                srow["used"] = _as_int(status_data.get("used"))
                srow["total"] = _as_int(status_data.get("total"))
                srow["avail"] = _as_int(status_data.get("avail"))
                if _as_flag(status_data.get("shared")):
                    srow["shared"] = True
            # A storage that declares its content types and does not
            # list backups cannot hold any: skip the call entirely.
            # When the types are unknown, ask — a clean API error is a
            # recorded per-endpoint failure, never a failed collection.
            if srow["content_types"] and "backup" not in srow["content_types"]:
                continue
            content_data = fetch(
                "storage_content",
                list,
                node=srow["raw_node"],
                storage=srow["raw_storage"],
                label=f"storage_content ({label})",
            )
            if isinstance(content_data, list):
                for item in content_data:
                    if not isinstance(item, dict):
                        continue
                    volid = _clean_name(item.get("volid"))
                    ctime = _as_int(item.get("ctime"))
                    if volid is None or ctime is None:
                        continue  # an archive with no id or no date is unusable
                    backup = PveBackup(
                        node=srow["node"],
                        storage=srow["storage"],
                        volid=volid,
                        vmid=_as_int(item.get("vmid")),
                        ctime=ctime,
                        size=_as_int(item.get("size")),
                    )
                    backups.setdefault((backup.node, backup.storage, backup.volid), backup)

        jobs: dict[str, PveBackupJob] = {}
        jobs_data = fetch("backup_jobs", list)
        if isinstance(jobs_data, list):
            for item in jobs_data:
                if not isinstance(item, dict):
                    continue
                job_id = _clean_name(item.get("id"))
                if job_id is None:
                    continue
                vmids: list[int] = []
                raw_vmids = item.get("vmid")
                if isinstance(raw_vmids, str):
                    candidates: list[object] = list(raw_vmids.split(","))
                elif raw_vmids is None:
                    candidates = []
                else:
                    candidates = [raw_vmids]
                for cand in candidates:
                    v = _as_int(cand)
                    if v is not None:
                        vmids.append(v)
                job = PveBackupJob(
                    id=job_id,
                    enabled=_as_flag(item["enabled"]) if "enabled" in item else True,
                    schedule=_clean_name(item.get("schedule")),
                    storage=_clean_name(item.get("storage")),
                    all_guests=_as_flag(item.get("all")),
                    vmids=tuple(sorted(set(vmids))),
                    mode=_clean_name(item.get("mode")),
                )
                jobs.setdefault(job.id, job)

        facts.nodes = tuple(sorted(nodes_out, key=lambda n: n.name))
        facts.storages = tuple(
            PveStorage(
                node=r["node"],
                storage=r["storage"],
                type=r["type"],
                status=r["status"],
                used=r["used"],
                total=r["total"],
                avail=r["avail"],
                shared=r["shared"],
            )
            for r in sorted(storage_rows.values(), key=lambda r: (r["node"], r["storage"]))
        )
        facts.backups = tuple(sorted(backups.values(), key=lambda b: (b.node, b.storage, b.volid)))
        facts.backup_jobs = tuple(sorted(jobs.values(), key=lambda j: j.id))
        facts.backup_data = True
        facts.failures = tuple(failures)
        facts.truncated = tuple(truncated)
        if successes == 0:
            # Every endpoint failed: there is no picture to record, and
            # claiming success would be a lie. The failure strings are
            # fixed categories and status codes only — no server text.
            raise PveError(f"proxmox collection from {host} failed: " + "; ".join(failures))
        return facts


def find_conflicts(
    facts: PveFacts,
    *,
    sighting_hostname: str | None,
    profile_names: dict[str, str],
) -> tuple[str, ...]:
    """Ways the collected facts disagree with what is already recorded.

    ``sighting_hostname`` is what the latest sweep recorded for this
    address; ``profile_names`` maps profile entity ids to the address
    the profile lists for them. A node the profile lists at a different
    address, or a lone node whose name disagrees with the sweep's
    hostname for the target, is a finding for the operator — never a
    silent overwrite. Guest names and VMIDs are *not* compared against
    the profile: the API gives a guest no address, so there is nothing
    the profile asserts about it to contradict.
    """
    out: list[str] = []
    for node in facts.nodes:
        slug = node.name.split(".")[0].lower()
        addr = profile_names.get(slug)
        if addr is not None and addr != facts.target:
            out.append(
                f"node conflict: proxmox reports node {node.name!r} at {facts.target}, "
                f"but the profile lists {slug} at {addr}"
            )
    if sighting_hostname and len(facts.nodes) == 1:
        node = facts.nodes[0]
        if sighting_hostname.split(".")[0].lower() != node.name.split(".")[0].lower():
            out.append(
                f"hostname conflict for {facts.target}: the latest sweep recorded "
                f"{sighting_hostname!r} but proxmox reports node {node.name!r}"
            )
    return tuple(out)
