"""Read-only SSH connector (Tier 0).

Collects a tight set of host facts (hostname, OS, kernel, uptime) from one
host. Everything about the access is fixed by this module, not by the
caller:

* The remote operations are an allowlist of named, fixed argument lists.
  Callers pick names, never arguments, so there is no way to express a
  redirect, a pipe, ``sudo`` or a different binary through this API.
* Nothing runs through a local shell: the system ``ssh`` client is invoked
  with an argument list. The target, user and port are validated before
  they can reach that list (a target is an IP or a plain hostname, a user
  is a plain login name), so option injection (``-oProxyCommand=...``)
  and ``user@host`` tricks have nowhere to land.
* Host keys are verified against the operator's known_hosts with
  ``StrictHostKeyChecking=yes``. An unknown or changed key is a hard
  failure, reported as such, never accepted silently.
* Authentication is by key file only (``BatchMode``, ``IdentitiesOnly``),
  and the key file comes from a secrets backend by handle: the connector
  resolves the handle to a path and hands the path to ssh. Key material
  is never read by this process, and the resolved path never appears in
  output, exceptions or the audit log.

Output from the host is untrusted network data. It is size-capped, decoded
leniently, stripped of control characters before it is stored or shown,
and never executed or followed.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.probe import clean_name
from it_agent.secrets import SecretError, Secrets

CONNECT_TIMEOUT = 10  # seconds, handed to ssh itself
COMMAND_TIMEOUT = 30  # seconds per remote command, enforced by subprocess
MAX_OUTPUT_BYTES = 65536  # per command; anything longer is truncated

# The read-only collection set: name -> fixed remote argument list.
# Adding an entry here is the *only* way to run something new over SSH,
# and it should stay a boring list of fact reads.
COMMANDS: dict[str, tuple[str, ...]] = {
    "hostname": ("hostname",),
    "os_release": ("cat", "/etc/os-release"),
    "uname": ("uname", "-srm"),
    "uptime": ("cat", "/proc/uptime"),
    # For the monitor's disk check: POSIX mode (one line per filesystem,
    # no wrapping of long device names), 1K blocks.
    "disk": ("df", "-P", "-k"),
    # For the monitor's patches check: stdout only — apt's "not a stable
    # CLI" warning goes to stderr and is never parsed.
    "patches": ("apt", "list", "--upgradable"),
}

# The subset collect() runs: the host *facts*. The monitor runs "disk" and
# "patches" itself, per check; a fact collection must not grow extra remote
# commands (or extra failure modes, like a missing apt) just because the
# allowlist grew.
FACT_COMMANDS: tuple[str, ...] = ("hostname", "os_release", "uname", "uptime")

_USER_OK = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_HOSTNAME_OK = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")
_DIGITS_AND_DOTS = re.compile(r"^[0-9.]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class SshError(Exception):
    """The SSH collection failed. Messages are fixed strings: no secrets, no raw stderr."""


class SshRefused(SshError, ValueError):
    """The collection was not started (bad target, off-limits, not allowlisted, ...)."""


class SshTimeout(SshError):
    """A remote command did not finish inside its timeout."""


class HostKeyUnknown(SshError):
    """The host key is not in known_hosts."""


class HostKeyChanged(SshError):
    """The presented host key differs from known_hosts: possible takeover."""


class AuthFailed(SshError):
    """The key was rejected by the host."""


class HostUnreachable(SshError):
    """No route, refusal, or DNS failure before a session was established."""


@dataclass(frozen=True)
class SshOutput:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""


class SshRunner(Protocol):
    """Transport: run one fixed argument list on one host, return raw output."""

    def run(
        self,
        *,
        host: str,
        user: str,
        port: int,
        identity_file: str,
        argv: tuple[str, ...],
        timeout: float,
    ) -> SshOutput: ...


def ssh_argv(
    host: str,
    user: str,
    port: int,
    identity_file: str,
    remote_argv: tuple[str, ...],
    connect_timeout: int = CONNECT_TIMEOUT,
) -> list[str]:
    """The local ssh command line. Pure, so tests can inspect every flag."""
    return [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "IdentitiesOnly=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "PreferredAuthentications=publickey",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-T",
        "-i", identity_file,
        "-l", user,
        "-p", str(port),
        "--",
        host,
        *remote_argv,
    ]  # fmt: skip


class SystemSshRunner:
    """Runs the allowlisted commands with the system ssh client."""

    def run(
        self,
        *,
        host: str,
        user: str,
        port: int,
        identity_file: str,
        argv: tuple[str, ...],
        timeout: float,
    ) -> SshOutput:
        cmd = ssh_argv(host, user, port, identity_file, argv)
        try:
            res = subprocess.run(  # noqa: S603
                cmd,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
        except FileNotFoundError:
            raise SshError("no ssh client found on this host") from None
        except subprocess.TimeoutExpired:
            # The exception's text embeds the command line, identity path
            # included: never let it propagate.
            raise SshTimeout(f"ssh to {host} did not finish within {timeout:g}s") from None
        return SshOutput(res.returncode, res.stdout, res.stderr)


def parse_target(raw: str) -> str:
    """Validate and normalise a target: an IP address or a plain hostname.

    Anything else — shell metacharacters, whitespace, ``user@host``, a
    leading dash that ssh would read as an option, a mangled IP — is
    refused here, before the value can reach a command line.
    """
    target = raw.strip()
    if not target or target != raw or any(c.isspace() for c in target):
        raise SshRefused(f"bad ssh target {raw!r}: use an IP address or a plain hostname")
    if "%" in target:  # an IPv6 zone id ("%eth0") is not a plain target
        raise SshRefused(f"bad ssh target {raw!r}: use an IP address or a plain hostname")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if _DIGITS_AND_DOTS.match(target):
        raise SshRefused(f"bad ssh target {raw!r}: not a valid IP address")
    if len(target) > 253 or not _HOSTNAME_OK.match(target):
        raise SshRefused(f"bad ssh target {raw!r}: use an IP address or a plain hostname")
    return target.lower()


def parse_user(raw: str) -> str:
    if not _USER_OK.match(raw):
        raise SshRefused(f"bad ssh user {raw!r}: use a plain login name")
    return raw


def parse_port(port: object) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise SshRefused(f"bad ssh port {port!r}: must be an integer between 1 and 65535")
    return port


def _clean_text(raw: str, limit: int = 200) -> str:
    return _CONTROL.sub("?", raw.strip())[:limit]


@dataclass
class HostFacts:
    target: str
    user: str
    hostname: str | None = None
    os: str | None = None
    kernel: str | None = None
    arch: str | None = None
    uptime_seconds: int | None = None
    # Allowlisted commands that exited non-zero, by name.
    failures: tuple[str, ...] = ()
    # Commands whose output hit the size cap and was truncated.
    truncated: tuple[str, ...] = ()
    # Ways the facts disagree with the inventory or the profile. Surfaced
    # to the operator; nothing is overwritten anywhere.
    conflicts: tuple[str, ...] = field(default_factory=tuple)


def _classify_failure(host: str, out: SshOutput) -> SshError:
    """Turn an ssh-level failure (exit 255) into a fixed, safe message.

    ssh's stderr decides the *category* only; its text is remote- and
    network-influenced and is never copied into our messages.
    """
    text = out.stderr.decode("utf-8", errors="replace").lower()
    if "remote host identification has changed" in text:
        return HostKeyChanged(
            f"the host key for {host} has CHANGED since it was recorded in known_hosts; "
            "refusing to connect (possible takeover — verify the host out of band)"
        )
    if "host key verification failed" in text:
        return HostKeyUnknown(
            f"the host key for {host} is not in known_hosts; refusing to connect "
            "(add it out of band after verifying the host)"
        )
    if "permission denied" in text:
        return AuthFailed(f"the host {host} rejected the identity key")
    if "timed out" in text:
        return HostUnreachable(f"connecting to {host} timed out")
    if any(
        s in text
        for s in (
            "no route to host",
            "connection refused",
            "network is unreachable",
            "could not resolve",
            "name or service not known",
            "temporary failure in name resolution",
        )
    ):
        return HostUnreachable(f"cannot reach {host}")
    return SshError(f"ssh to {host} failed (exit 255)")


def _parse_os_release(text: str) -> str | None:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or not re.match(r"^[A-Z0-9_]+$", key):
            continue
        fields[key] = value.strip().strip('"').strip("'")
    pretty = fields.get("PRETTY_NAME") or fields.get("NAME")
    return _clean_text(pretty) if pretty else None


class SshCollector:
    """Runs the allowlist against one host through an ``SshRunner``."""

    def __init__(self, runner: SshRunner, secrets: Secrets):
        self._runner = runner
        self._secrets = secrets

    def resolve_identity(self, identity_ref: str) -> str:
        """Resolve a secrets handle to the identity file path, checking it exists.

        The resolved path is a secret value: it is handed to the ssh client
        and never named in messages, output or the audit log.
        """
        identity_file = self._secrets.resolve(identity_ref)
        if not Path(identity_file).is_file():
            raise SecretError(
                f"identity for handle {identity_ref!r} does not name an existing file"
            )
        return identity_file

    def run_allowlisted(
        self,
        name: str,
        *,
        host: str,
        user: str,
        port: int,
        identity_file: str,
    ) -> SshOutput:
        """Run one allowlisted command by name. There is no other way in."""
        argv = COMMANDS.get(name)
        if argv is None:
            raise SshRefused(
                f"command {name!r} is not on the read-only allowlist "
                f"({', '.join(sorted(COMMANDS))})"
            )
        out = self._runner.run(
            host=host,
            user=user,
            port=port,
            identity_file=identity_file,
            argv=argv,
            timeout=COMMAND_TIMEOUT,
        )
        if out.returncode == 255:  # ssh itself failed; the command never ran
            raise _classify_failure(host, out)
        return out

    def collect(
        self,
        target: str,
        *,
        user: str,
        identity_ref: str,
        port: int = 22,
        exclusions: Exclusions | None = None,
        allow_unresolved: bool = False,
    ) -> HostFacts:
        host = parse_target(target)
        user = parse_user(user)
        port = parse_port(port)
        exclusions = exclusions or Exclusions()
        if exclusions.unresolved and not allow_unresolved:
            raise SshRefused(
                "off-limits entries could not be mapped to addresses: "
                + "; ".join(exclusions.unresolved)
                + ". Give them an address in the profile, or pass --allow-unresolved."
            )
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and exclusions.covers(host):
            raise SshRefused(f"{host} is on the profile's off-limits list; not connecting")
        identity_file = self.resolve_identity(identity_ref)

        facts = HostFacts(target=host, user=user)
        failures: list[str] = []
        truncated: list[str] = []

        def text_of(name: str, out: SshOutput) -> str:
            raw = out.stdout
            if len(raw) > MAX_OUTPUT_BYTES:
                truncated.append(name)
                raw = raw[:MAX_OUTPUT_BYTES]
            return raw.decode("utf-8", errors="replace")

        for name in FACT_COMMANDS:
            out = self.run_allowlisted(
                name, host=host, user=user, port=port, identity_file=identity_file
            )
            if out.returncode != 0:
                failures.append(name)
                continue
            text = text_of(name, out)
            if name == "hostname":
                first = next((ln for ln in text.splitlines() if ln.strip()), "")
                facts.hostname = clean_name(first)
            elif name == "os_release":
                facts.os = _parse_os_release(text)
            elif name == "uname":
                parts = text.split()
                if len(parts) >= 3:
                    facts.kernel = _clean_text(parts[1])
                    facts.arch = _clean_text(parts[-1])
                    if facts.os is None:
                        facts.os = _clean_text(parts[0])
            elif name == "uptime":
                try:
                    facts.uptime_seconds = int(float(text.split()[0]))
                except (ValueError, IndexError):
                    failures.append(name)
        facts.failures = tuple(failures)
        facts.truncated = tuple(truncated)
        return facts


def find_conflicts(
    facts: HostFacts,
    *,
    sighting_hostname: str | None,
    profile_names: dict[str, str],
) -> tuple[str, ...]:
    """Ways the collected facts disagree with what is already recorded.

    ``sighting_hostname`` is what the latest sweep recorded for this
    address; ``profile_names`` maps profile entity ids to the address the
    profile lists for them. A different hostname for a known address is a
    finding for the operator, never a silent overwrite. The profile's
    free-text OS facts are *not* compared: they have no canonical form,
    so comparing them would manufacture conflicts (the drift lesson).
    """
    out: list[str] = []
    if facts.hostname:
        if sighting_hostname and sighting_hostname.lower() != facts.hostname.lower():
            out.append(
                f"hostname conflict for {facts.target}: the latest sweep recorded "
                f"{sighting_hostname!r} but ssh reports {facts.hostname!r}"
            )
        slug = facts.hostname.split(".")[0].lower()
        for entity, addr in sorted(profile_names.items()):
            if entity == slug and addr != facts.target:
                out.append(
                    f"hostname conflict: ssh reports {facts.hostname!r} for {facts.target}, "
                    f"but the profile lists {entity} at {addr}"
                )
    return tuple(out)
