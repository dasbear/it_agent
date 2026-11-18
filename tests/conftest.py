"""Shared discovery test helpers.

``FakeNet``, the profile/scope builders, and the inventory helpers live
here so no test module imports helpers from another test module.
"""

from dataclasses import dataclass
from pathlib import Path

from it_agent.connectors.ssh import COMMANDS, SshOutput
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


__all__ = [
    "NET",
    "OK",
    "FakeNet",
    "FakeNmapRunner",
    "FakeSshRunner",
    "NmapResult",
    "f",
    "good_ssh_responses",
    "nmap_fixture",
    "profile_with",
    "result_of",
    "scope",
]
