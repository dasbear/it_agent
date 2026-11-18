"""Shared discovery test helpers.

``FakeNet``, the profile/scope builders, and the inventory helpers live
here so no test module imports helpers from another test module.
"""

import json
from urllib.parse import urlsplit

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
]
