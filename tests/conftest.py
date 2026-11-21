"""Shared discovery test helpers.

``FakeNet``, the profile/scope builders, and the inventory helpers live
here so no test module imports helpers from another test module.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from it_agent.connectors.proxmox import PveResponse
from it_agent.connectors.ssh import COMMANDS, SshOutput
from it_agent.connectors.web import HttpResponse
from it_agent.discovery.sweep import SweepResult
from it_agent.profile import Profile
from it_agent.scope import parse_scope

OK = {"source": "interview", "confidence": "stated"}

NET = "192.168.1.0/29"  # .1-.6 usable


def f(v):
    return {"value": v, **OK}


def scope(*nets):
    return parse_scope({"version": 1, "networks": list(nets)})


def profile_with(**kw):
    return Profile.model_validate(kw)


def result_of(target, *sightings, ports=(22,)):
    return SweepResult(target=target, ports=ports, probed=6, sightings=list(sightings))


class FakeNet:
    """A scripted network. Records every probe so tests can prove what was NOT touched."""

    def __init__(self, hosts=None, arp_only=(), names=None):
        self.hosts = hosts or {}  # ip -> {"ping": bool, "ports": set}
        self.arp_only = set(arp_only)
        self.names = names or {}
        self.pinged: list[str] = []
        self.tcp: list[tuple[str, int]] = []
        self.resolved: list[str] = []
        self.ping_available = True

    def ping(self, ip):
        self.pinged.append(ip)
        return self.hosts.get(ip, {}).get("ping", False)

    def tcp_open(self, ip, port):
        self.tcp.append((ip, port))
        return port in self.hosts.get(ip, {}).get("ports", set())

    def neighbors(self):
        # MACs are derived from the IP, so a device keeps its MAC when the
        # host set changes. (Index-based MACs renumbered on every change,
        # which made drift see a move every time a host appeared or left.)
        macs = {ip: f"aa:bb:cc:00:00:{int(ip.split('.')[-1]):02x}" for ip in self.hosts}
        macs.update({ip: "de:ad:be:ef:00:01" for ip in self.arp_only})
        return macs if self.hosts or self.arp_only else {}

    def reverse_dns(self, ip):
        self.resolved.append(ip)
        return self.names.get(ip)

    def probed_ips(self):
        return {ip for ip in self.pinged} | {ip for ip, _ in self.tcp}


def good_ssh_responses(
    hostname=b"pve1\n",
    os_release=b'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\n',
    uname=b"Linux 6.8.0-31-generic x86_64\n",
    uptime=b"123456.78 98765.43\n",
):
    """Canned successful outputs for the whole SSH allowlist."""
    return {
        COMMANDS["hostname"]: SshOutput(0, hostname),
        COMMANDS["os_release"]: SshOutput(0, os_release),
        COMMANDS["uname"]: SshOutput(0, uname),
        COMMANDS["uptime"]: SshOutput(0, uptime),
    }


class FakeSshRunner:
    """A scripted SSH transport. Records every call so tests can prove what was NOT run."""

    def __init__(self, responses=None, raises=None):
        self.responses = responses if responses is not None else good_ssh_responses()
        self.raises = raises
        self.calls: list[dict] = []

    def run(self, *, host, user, port, identity_file, argv, timeout):
        self.calls.append(
            {
                "host": host,
                "user": user,
                "port": port,
                "identity_file": identity_file,
                "argv": argv,
                "timeout": timeout,
            }
        )
        if self.raises is not None:
            raise self.raises
        return self.responses.get(argv, SshOutput(0, b"", b""))

    def argvs(self):
        return [c["argv"] for c in self.calls]


def _pve_json(data):
    import json as _json

    return PveResponse(200, _json.dumps({"data": data}).encode())


def good_pve_responses():
    """Canned successful Proxmox API responses for the whole allowlist."""
    return {
        "/version": _pve_json({"version": "8.2.2", "release": "8.2", "repoid": "abc123"}),
        "/nodes": _pve_json(
            [
                {
                    "node": "pve1",
                    "status": "online",
                    "cpu": 0.05,
                    "maxcpu": 8,
                    "mem": 1024,
                    "maxmem": 8192,
                    "uptime": 12345,
                    "level": "",
                }
            ]
        ),
        "/cluster/resources": _pve_json(
            [
                {"type": "node", "node": "pve1", "status": "online"},
                {
                    "type": "qemu",
                    "node": "pve1",
                    "vmid": 100,
                    "name": "web",
                    "status": "running",
                },
                {
                    "type": "lxc",
                    "node": "pve1",
                    "vmid": 101,
                    "name": "db",
                    "status": "running",
                },
                {"type": "storage", "node": "pve1", "storage": "local", "status": "available"},
            ]
        ),
        "/nodes/pve1/status": _pve_json({"uptime": 12345, "kversion": "Linux 6.8"}),
        "/nodes/pve1/storage": _pve_json(
            [
                {
                    "storage": "local",
                    "type": "dir",
                    "active": 1,
                    "enabled": 1,
                    "avail": 500,
                    "total": 1000,
                    "content": "iso,vztmpl,backup",
                }
            ]
        ),
        "/nodes/pve1/storage/local/status": _pve_json(
            {"used": 400, "total": 1000, "avail": 600, "type": "dir", "active": 1}
        ),
        "/nodes/pve1/storage/local/content?content=backup": _pve_json(
            [
                {
                    "volid": "local:backup/vzdump-qemu-100-2026_11_19-02_00_00.vma.zst",
                    "vmid": 100,
                    "ctime": 1795000000,
                    "size": 2000000,
                    "content": "backup",
                    "format": "vma.zst",
                },
                {
                    "volid": "local:backup/vzdump-lxc-101-2026_11_19-02_05_00.tar.zst",
                    "vmid": 101,
                    "ctime": 1795000300,
                    "size": 500000,
                    "content": "backup",
                    "format": "tar.zst",
                },
            ]
        ),
        "/cluster/backup": _pve_json(
            [
                {
                    "id": "backup-daily",
                    "schedule": "daily 02:00",
                    "storage": "local",
                    "enabled": 1,
                    "all": 1,
                    "mode": "snapshot",
                    "type": "backup",
                }
            ]
        ),
    }


class FakePveTransport:
    """A scripted Proxmox HTTP transport. Records every call so tests can
    prove what was NOT requested.

    ``responses`` maps API path -> PveResponse (unknown paths get a 404).
    ``raises`` maps API path -> exception instance to raise for that path.
    """

    def __init__(self, responses=None, raises=None):
        self.responses = responses if responses is not None else good_pve_responses()
        self.raises = raises or {}
        self.calls: list[dict] = []

    def get(
        self,
        path,
        *,
        host,
        port,
        token_id,
        token_secret,
        ca_file,
        allow_insecure_tls,
        timeout,
    ):
        self.calls.append(
            {
                "path": path,
                "host": host,
                "port": port,
                "token_id": token_id,
                "token_secret": token_secret,
                "ca_file": ca_file,
                "allow_insecure_tls": allow_insecure_tls,
                "timeout": timeout,
            }
        )
        if path in self.raises:
            raise self.raises[path]
        return self.responses.get(path, PveResponse(404, b"{}"))

    def paths(self):
        return [c["path"] for c in self.calls]


@dataclass
class NmapResult:
    returncode: int = 0
    stdout: bytes = b""
    stderr: bytes = b""


class FakeNmapRunner:
    """A scripted nmap transport. Records every call; never runs nmap.

    ``stdout`` is the XML the fake scan "produced" (usually a committed
    fixture), regardless of the arguments — tests that care about what
    nmap would really have scanned assert on ``argvs()`` instead, and
    tests for exclusion post-filtering deliberately return XML that
    includes hosts nmap should never have probed.
    """

    def __init__(self, stdout=b"", returncode=0, stderr=b"", raises=None):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr
        self.raises = raises
        self.calls: list[dict] = []

    def run(self, argv, timeout):
        self.calls.append({"argv": list(argv), "timeout": timeout})
        if self.raises is not None:
            raise self.raises
        return NmapResult(self.returncode, self.stdout, self.stderr)

    def argvs(self):
        return [c["argv"] for c in self.calls]


def nmap_fixture(name: str) -> bytes:
    return (Path(__file__).parent / "fixtures" / "nmap" / name).read_bytes()


# --- monitor fakes -----------------------------------------------------------


def cert_info(not_after, not_before=None, **kw):
    """A CertInfo with explicit validity dates (tests pin 'now' themselves)."""
    from datetime import UTC, datetime, timedelta

    from it_agent.monitor.tls import CertInfo

    return CertInfo(
        subject=kw.get("subject", "CN = test.example"),
        issuer=kw.get("issuer", "CN = Test CA"),
        not_before=not_before or (datetime.now(UTC) - timedelta(days=1)),
        not_after=not_after,
        fingerprint=kw.get("fingerprint", "ab" * 32),
        verified=kw.get("verified", False),
    )


class FakeTlsProber:
    """A scripted TLS prober. Records every fetch so tests can prove what
    was NOT probed. Unscripted targets raise TlsError, like a dead host."""

    def __init__(self, certs=None, errors=None):
        self.certs = certs or {}  # (host, port, server_name) -> CertInfo
        self.errors = errors or {}  # (host, port, server_name) -> Exception
        self.calls: list[tuple] = []

    def fetch(self, host, port, server_name, timeout):
        self.calls.append((host, port, server_name))
        key = (host, port, server_name)
        if key in self.errors:
            raise self.errors[key]
        if key in self.certs:
            return self.certs[key]
        from it_agent.monitor.tls import TlsError

        raise TlsError(f"cannot reach {host}:{port}")


class FakeResolver:
    """A scripted DNS resolver: name -> IPs tuple, or a ResolutionError."""

    def __init__(self, answers=None, errors=None):
        self.answers = answers or {}
        self.errors = errors or {}
        self.calls: list[str] = []

    def resolve_all(self, names):
        from it_agent.monitor.resolve import ResolutionError

        out = {}
        for name in names:
            self.calls.append(name)
            if name in self.errors:
                out[name] = self.errors[name]
            elif name in self.answers:
                out[name] = self.answers[name]
            else:
                out[name] = ResolutionError("does not resolve (gaierror)")
        return out


class FakeEnrollOps:
    """A scripted stand-in for SystemEnrollOps: no real tools, no network.

    ``verify_queues`` maps a host to a list of outcomes consumed one per
    verify call: None means success, anything else is raised. Hosts with an
    empty or missing queue verify successfully.
    """

    def __init__(self):
        self.generated: list[Path] = []
        self.derived: list[Path] = []
        self.verify_queues: dict[str, list] = {}
        self.verify_calls: list[str] = []
        self.scan_results: dict[str, object] = {}
        self.stored_fps: dict[str, str | None] = {}
        self.appended: list = []
        self.copy_rcs: dict[str, int] = {}
        self.copy_calls: list[str] = []
        self.copy_error: Exception | None = None
        # The shared-password path. ``shared_results`` maps a host to the
        # FedCopyResult it gets (default: exit 0, password fed);
        # ``shared_raises`` maps a host to an exception (BaseException, so
        # interrupts can be simulated). Every call records the holder's
        # live buffer object — so a test can check afterwards that the
        # wizard wiped it — and a copy of the bytes as fed, so a test can
        # check the feeding was byte-exact.
        self.shared_results: dict[str, object] = {}
        self.shared_raises: dict[str, BaseException] = {}
        self.shared_calls: list[str] = []
        self.shared_buffers: dict[str, bytearray] = {}
        self.shared_fed: dict[str, bytes] = {}

    def generate_key(self, key_path):
        self.generated.append(key_path)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text("fake private key")
        Path(str(key_path) + ".pub").write_text("ssh-ed25519 AAAAfake rob")

    def derive_public(self, key_path):
        self.derived.append(key_path)
        Path(str(key_path) + ".pub").write_text("ssh-ed25519 AAAAfake rob")

    def verify(self, *, host, user, identity_path):
        self.verify_calls.append(host)
        queue = self.verify_queues.get(host)
        if queue:
            outcome = queue.pop(0)
            if outcome is not None:
                raise outcome

    def scan_host_key(self, host):
        return self.scan_results.get(host)

    def stored_fingerprint(self, host):
        return self.stored_fps.get(host)

    def append_known_key(self, scanned):
        self.appended.append(scanned)

    def copy_key(self, *, host, user, public_key_path):
        self.copy_calls.append(host)
        if self.copy_error is not None:
            raise self.copy_error
        return self.copy_rcs.get(host, 0)

    def copy_key_with_password(self, *, host, user, public_key_path, password):
        from it_agent.enroll.system import FedCopyResult

        self.shared_calls.append(host)
        self.shared_buffers[host] = password.buffer
        self.shared_fed[host] = bytes(password.buffer)
        if host in self.shared_raises:
            raise self.shared_raises[host]
        return self.shared_results.get(host, FedCopyResult(returncode=0, fed=True))


def scanned_key(host, fingerprint="SHA256:fakefp"):
    from it_agent.enroll.system import ScannedKey

    line = f"{host} ssh-ed25519 AAAAfake"
    return ScannedKey(lines=(line,), fingerprints=(fingerprint,))


class FakeHttpRunner:
    """A scripted HTTP transport for the API connectors.

    Routes are keyed by (method, path); anything unrouted answers 404.
    Records every call so tests can prove what was NOT requested — and
    where credentials were and were not sent.
    """

    def __init__(self, routes=None, raises=None, raise_on=None):
        self.routes = routes if routes is not None else {}
        self.raises = raises
        self.raise_on = raise_on or {}
        self.calls: list[dict] = []

    def request(self, *, method, url, headers, body, timeout, ca_file, insecure_tls):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "path": urlsplit(url).path,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
                "ca_file": ca_file,
                "insecure_tls": insecure_tls,
            }
        )
        if self.raises is not None:
            raise self.raises
        exc = self.raise_on.get((method, urlsplit(url).path))
        if exc is not None:
            raise exc
        return self.routes.get((method, urlsplit(url).path), HttpResponse(404, {}, b""))

    def calls_to(self, method, path):
        return [c for c in self.calls if c["method"] == method and c["path"] == path]


def unifi_login_response(cookie="TOKEN=test-cookie", csrf="test-csrf"):
    return HttpResponse(
        200,
        {"set-cookie": f"{cookie}; Path=/; HttpOnly", "x-csrf-token": csrf},
        b'{"meta": {"rc": "ok"}, "data": []}',
    )


def unifi_data_response(payload):
    body = json.dumps({"meta": {"rc": "ok"}, "data": payload}).encode()
    return HttpResponse(200, {}, body)


UNIFI_DEVICES = [
    {
        "mac": "aa:bb:cc:00:00:01",
        "ip": "192.168.1.1",
        "name": "udm",
        "model": "UDMPRO",
        "version": "4.0.6",
        "type": "udm",
    },
    {
        "mac": "aa:bb:cc:00:00:02",
        "ip": "192.168.1.2",
        "name": "switch",
        "model": "USW-Mini",
        "version": "2.0.4",
        "type": "usw",
    },
]
UNIFI_CLIENTS = [
    {"mac": "aa:bb:cc:00:00:0a", "ip": "192.168.1.10", "hostname": "pve1", "is_wired": True},
    {"mac": "aa:bb:cc:00:00:0b", "ip": "192.168.1.11", "hostname": "phone", "is_wired": False},
]
UNIFI_HEALTH = [
    {"subsystem": "wan", "status": "ok"},
    {"subsystem": "lan", "status": "ok"},
]


def good_unifi_routes(site="default"):
    base = f"/proxy/network/api/s/{site}"
    return {
        ("POST", "/api/auth/login"): unifi_login_response(),
        ("POST", "/api/auth/logout"): HttpResponse(200, {}, b"{}"),
        ("GET", f"{base}/stat/device"): unifi_data_response(UNIFI_DEVICES),
        ("GET", f"{base}/stat/sta"): unifi_data_response(UNIFI_CLIENTS),
        ("GET", f"{base}/stat/health"): unifi_data_response(UNIFI_HEALTH),
    }


def npm_token_response(token="test-token"):  # noqa: S107 - a fake token for tests
    body = json.dumps({"token": token, "expires": "2030-01-01T00:00:00.000Z"}).encode()
    return HttpResponse(200, {}, body)


def npm_list_response(payload):
    return HttpResponse(200, {}, json.dumps(payload).encode())


NPM_PROXY_HOSTS = [
    {
        "domain_names": ["cloud.example.com"],
        "forward_host": "192.168.1.10",
        "forward_port": 8080,
        "enabled": True,
        "certificate_id": 3,
    },
    {
        "domain_names": ["git.example.com", "git.lan"],
        "forward_host": "192.168.1.20",
        "forward_port": 3000,
        "enabled": 1,
        "certificate_id": 0,
    },
]
NPM_REDIRECTION_HOSTS = [
    {
        "domain_names": ["old.example.com"],
        "forward_scheme": "https",
        "forward_domain_name": "cloud.example.com",
        "preserve_path": True,
        "enabled": True,
    }
]
NPM_DEAD_HOSTS = [{"domain_names": ["dead.example.com"], "enabled": False}]


def good_npm_routes():
    return {
        ("POST", "/api/tokens"): npm_token_response(),
        ("GET", "/api/nginx/proxy-hosts"): npm_list_response(NPM_PROXY_HOSTS),
        ("GET", "/api/nginx/redirection-hosts"): npm_list_response(NPM_REDIRECTION_HOSTS),
        ("GET", "/api/nginx/dead-hosts"): npm_list_response(NPM_DEAD_HOSTS),
    }


__all__ = [
    "NET",
    "NPM_DEAD_HOSTS",
    "NPM_PROXY_HOSTS",
    "NPM_REDIRECTION_HOSTS",
    "OK",
    "UNIFI_CLIENTS",
    "UNIFI_DEVICES",
    "UNIFI_HEALTH",
    "FakeHttpRunner",
    "FakeNet",
    "FakeSshRunner",
    "f",
    "good_npm_routes",
    "good_ssh_responses",
    "good_unifi_routes",
    "npm_list_response",
    "npm_token_response",
    "profile_with",
    "result_of",
    "scope",
    "unifi_data_response",
    "unifi_login_response",
    "FakePveTransport",
    "good_pve_responses",
    "FakeNmapRunner",
    "NmapResult",
    "nmap_fixture",
    "FakeTlsProber",
    "FakeResolver",
    "cert_info",
    "FakeEnrollOps",
    "scanned_key",
]
