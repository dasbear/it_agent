"""System operations for enrollment: the local tools, run with fixed arguments.

Everything here is a fixed argument list handed to a system binary — never a
shell, never operator-typed text — mirroring the SSH connector's discipline.
Three kinds of run exist, and the differences matter:

* Captured runs (key generation, host-key scanning, fingerprinting) involve
  no password and no operator interaction; their output is data for the
  wizard.
* The per-computer authorization run (``copy_key``) keeps the password out
  of this process entirely: the system tool runs with *inherited* stdio, so
  the remote computer asks the operator directly and the operator types
  into the tool's own prompt. This module never reads, captures, pipes or
  logs that interaction.
* The shared-password authorization run (``copy_key_with_password``) is the
  one place a password passes through this process, under strict rules the
  wizard chooses and this module keeps: the password arrives in a
  ``PasswordHolder`` (a bytearray the wizard wipes when the authorization
  phase ends); it is written to the tool's terminal exactly once, only
  after the tool's own password prompt appears; it is never in the tool's
  arguments or environment; and everything the tool prints is drained and
  discarded — never stored, returned or logged — so even a tool that
  echoes the password cannot leak it through us.

Host-key bookkeeping lives here too: what is stored for a host, what the
host presents now, and appending a newly trusted key. A stored key is only
ever appended to, never edited or removed by this code.
"""

from __future__ import annotations

import os
import pty
import re
import select
import shutil
import signal
import subprocess  # noqa: S404 - fixed argument lists only, never a shell
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from it_agent.connectors.ssh import SshCollector, SshError, SystemSshRunner
from it_agent.secrets import default_secrets

SCAN_TIMEOUT = 5  # seconds per host for the key scan
RUN_TIMEOUT = 20  # subprocess cap for the captured runs
CONNECT_TIMEOUT = 10  # seconds, handed to ssh itself
PTY_TIMEOUT = 30.0  # seconds cap for one password-fed authorization run

_PASSWORD_PROMPT = re.compile(rb"password:", re.IGNORECASE)
_PROMPT_WINDOW = 1024  # bytes of tool output kept for prompt matching; discarded after

_PUBKEY_OK = re.compile(r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+( .*)?$")


class EnrollSystemError(Exception):
    """A local tool failed. Messages are internal; the wizard rephrases them."""


class PasswordHolder:
    """The shared password, held in memory only, behind one seam.

    The wizard stores the typed password here, the PTY feeder reads the
    buffer, and the wizard wipes it when the authorization phase ends —
    however it ends. The buffer is a bytearray precisely so it can be
    overwritten; a plain string could not be. Nothing in this package
    writes the buffer anywhere else: not to a file, not to a spawned
    tool's arguments or environment, not to the audit log.
    """

    def __init__(self) -> None:
        self.buffer = bytearray()

    def store(self, text: str) -> None:
        self.wipe()
        self.buffer.extend(text.encode("utf-8"))

    def wipe(self) -> None:
        for i in range(len(self.buffer)):
            self.buffer[i] = 0
        del self.buffer[:]

    def __bool__(self) -> bool:
        return bool(self.buffer)


@dataclass(frozen=True)
class FedCopyResult:
    """How one password-fed authorization run ended.

    ``returncode`` is None when the run had to be stopped at the timeout.
    ``fed`` says the password was written to the tool's terminal — it is
    written at most once, only after the password prompt appears. There is
    deliberately no output field: what the tool printed was discarded.
    """

    returncode: int | None
    fed: bool


def _run_pty(argv: list[str], password: bytearray, timeout: float = PTY_TIMEOUT) -> FedCopyResult:
    """Run ``argv`` attached to a terminal this process controls, and feed
    it ``password``.

    The password is written (with a newline) exactly once, and only after
    the tool's password prompt appears in its output — matching "password:"
    in any casing covers the system tools' prompt forms. The tool is told
    (by the caller's arguments) to ask only once, so a rejected password
    ends the run instead of prompting again. Everything the tool prints is
    read and thrown away on the spot. A run that never asks, or never
    finishes, is stopped at ``timeout`` and reported with a None return
    code rather than hanging the wizard.
    """
    pid, fd = pty.fork()
    if pid == 0:  # the tool itself; its stdio is the terminal we control
        try:
            os.execvp(argv[0], argv)  # noqa: S606 - fixed argument list, never a shell
        except BaseException:  # noqa: BLE001 - the child must not fall through
            os._exit(127)
    fed = False
    tail = bytearray()
    status: int | None = None
    timed_out = False
    deadline = time.monotonic() + timeout
    try:
        while status is None:
            if time.monotonic() >= deadline:
                timed_out = True
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, status = os.waitpid(pid, 0)
                break
            ready, _, _ = select.select([fd], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    chunk = b""
                if not chunk:  # the tool closed the terminal: it is done
                    _, status = os.waitpid(pid, 0)
                    break
                if not fed:
                    tail += chunk
                    if len(tail) > _PROMPT_WINDOW:
                        del tail[: len(tail) - _PROMPT_WINDOW]
                    if _PASSWORD_PROMPT.search(bytes(tail)):
                        try:
                            os.write(fd, bytes(password) + b"\n")
                            fed = True
                        except OSError:
                            pass  # the tool died as it asked; the reap follows
                        tail.clear()
                # Whether fed or not, the chunk ends here: drained and
                # discarded, never stored, returned or logged — so a tool
                # that echoes the password cannot leak it through us.
            done, st = os.waitpid(pid, os.WNOHANG)
            if done:
                status = st
    except KeyboardInterrupt:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        raise
    finally:
        os.close(fd)
    if timed_out or status is None:
        return FedCopyResult(returncode=None, fed=fed)
    return FedCopyResult(returncode=os.waitstatus_to_exitcode(status), fed=fed)


@dataclass(frozen=True)
class ScannedKey:
    """What a host presented when asked for its ID code."""

    lines: tuple[str, ...]  # key lines, in the order the host offered them
    fingerprints: tuple[str, ...]  # one per line, same order

    @property
    def display_fingerprint(self) -> str:
        """The fingerprint to show the operator: the modern key's, if offered."""
        for line, fp in zip(self.lines, self.fingerprints, strict=True):
            if line.split()[1] == "ssh-ed25519":
                return fp
        return self.fingerprints[0]


def _run_captured(argv: list[str], timeout: float = RUN_TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(  # noqa: S603
            argv, capture_output=True, check=False, timeout=timeout
        )
    except FileNotFoundError:
        raise EnrollSystemError(f"missing tool: {argv[0]}") from None
    except subprocess.TimeoutExpired:
        raise EnrollSystemError(f"{argv[0]} did not finish in time") from None


def _fingerprint_of_line(line: str) -> str:
    """The SHA256 fingerprint of one host-key line, via the system tool."""
    with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as tmp:
        tmp.write(line + "\n")
        tmp_path = Path(tmp.name)
    try:
        res = _run_captured(["ssh-keygen", "-lf", str(tmp_path)])
    finally:
        tmp_path.unlink(missing_ok=True)
    if res.returncode != 0:
        raise EnrollSystemError("could not read a host key fingerprint")
    parts = res.stdout.decode("utf-8", errors="replace").split()
    for part in parts:
        if part.startswith("SHA256:"):
            return part
    raise EnrollSystemError("could not read a host key fingerprint")


class SystemEnrollOps:
    """The real operations, against the operator's own ~/.ssh directory."""

    def __init__(self, ssh_dir: Path):
        self._ssh_dir = ssh_dir

    @property
    def known_hosts_path(self) -> Path:
        return self._ssh_dir / "known_hosts"

    # -- the monitoring key -------------------------------------------------

    def generate_key(self, key_path: Path) -> None:
        """Create the key pair. Empty passphrase: the file is the credential,
        and enrollment protects the file (0600 in a 0700 directory)."""
        res = _run_captured(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-f",
                str(key_path),
                "-N",
                "",
                "-C",
                "it-agent health checks",
            ]
        )
        if res.returncode != 0 or not key_path.is_file():
            raise EnrollSystemError("ssh-keygen could not create the key")

    def derive_public(self, key_path: Path) -> None:
        """Recreate a missing public half from the private half."""
        res = _run_captured(["ssh-keygen", "-y", "-f", str(key_path)])
        if res.returncode != 0 or not res.stdout.strip():
            raise EnrollSystemError("could not read the existing key")
        key_path.with_name(key_path.name + ".pub").write_bytes(res.stdout)

    # -- host-key trust ------------------------------------------------------

    def scan_host_key(self, host: str) -> ScannedKey | None:
        """Ask a host for its ID code. None means the host could not be asked
        (unreachable, refused, or no key offered)."""
        try:
            res = _run_captured(
                ["ssh-keyscan", "-T", str(SCAN_TIMEOUT), host],
                timeout=RUN_TIMEOUT + SCAN_TIMEOUT,
            )
        except EnrollSystemError:
            return None
        lines: list[str] = []
        for raw in res.stdout.decode("utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 3 and _PUBKEY_OK.match(" ".join(parts[1:])):
                lines.append(line)
        if not lines:
            return None
        return ScannedKey(
            lines=tuple(lines),
            fingerprints=tuple(_fingerprint_of_line(ln) for ln in lines),
        )

    def stored_fingerprint(self, host: str) -> str | None:
        """The fingerprint recorded for this host, or None if none is.

        Asks the system tool, so entries stored in hashed form are found
        too; the file itself is never parsed by hand for this.
        """
        path = self.known_hosts_path
        if not path.is_file():
            return None
        res = _run_captured(["ssh-keygen", "-F", host, "-f", str(path), "-l"])
        if res.returncode != 0:
            return None
        for part in res.stdout.decode("utf-8", errors="replace").split():
            if part.startswith("SHA256:"):
                return part
        return None

    def append_known_key(self, scanned: ScannedKey) -> None:
        """Append freshly trusted key lines. Never edits existing lines."""
        self._ssh_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self._ssh_dir, 0o700)
        path = self.known_hosts_path
        existing = path.read_text() if path.is_file() else ""
        present = {ln.strip() for ln in existing.splitlines()}
        fresh = [ln for ln in scanned.lines if ln.strip() not in present]
        if not fresh:
            return
        with path.open("a") as f:
            if existing and not existing.endswith("\n"):
                f.write("\n")
            for ln in fresh:
                f.write(ln + "\n")
        os.chmod(path, 0o600)

    # -- authorization -------------------------------------------------------

    def _copy_argv(
        self, *, host: str, user: str, public_key_path: Path, single_attempt: bool
    ) -> list[str]:
        """The fixed argument list that adds the key to one host.

        ``single_attempt`` is for the password-fed run: the tool may ask
        for the password only once, so a wrong shared password fails at
        once instead of asking again (which the feeder would never answer,
        and which would count against the operator's account). The
        inherited-stdio run leaves the tool's own retries alone — there
        the operator is sitting at the prompt and can correct a typo.
        """
        target = f"{user}@{host}"
        once = ["-o", "NumberOfPasswordPrompts=1"] if single_attempt else []
        if shutil.which("ssh-copy-id"):
            return [
                "ssh-copy-id",
                "-i",
                str(public_key_path),
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                f"ConnectTimeout={CONNECT_TIMEOUT}",
                *once,
                target,
            ]
        if not shutil.which("ssh"):
            raise EnrollSystemError("no ssh client found on this computer")
        pub = public_key_path.read_text().strip()
        if not _PUBKEY_OK.match(pub):
            raise EnrollSystemError("the public key file is not in the expected form")
        # Only the type and the key material are embedded in the remote
        # command — both strictly validated above — never the comment,
        # which is free text and could carry a quote.
        key_only = " ".join(pub.split()[:2])
        remote = (
            "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
            f"grep -qxF '{key_only}' ~/.ssh/authorized_keys || "
            f"echo '{key_only}' >> ~/.ssh/authorized_keys"
        )
        return [
            "ssh",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            f"ConnectTimeout={CONNECT_TIMEOUT}",
            *once,
            target,
            remote,
        ]

    def copy_key(self, *, host: str, user: str, public_key_path: Path) -> int:
        """Add the key to one host. Inherited stdio on purpose: the host asks
        the operator for its password directly. Returns the tool's exit code.

        There is deliberately no stdin, capture or timeout handling here:
        nothing about the password exchange may pass through this process.
        """
        argv = self._copy_argv(
            host=host, user=user, public_key_path=public_key_path, single_attempt=False
        )
        return subprocess.run(argv, check=False).returncode  # noqa: S603

    def copy_key_with_password(
        self, *, host: str, user: str, public_key_path: Path, password: PasswordHolder
    ) -> FedCopyResult:
        """Add the key to one host, feeding it the shared password.

        The same fixed command as ``copy_key``, but run under a terminal
        this process controls (see ``_run_pty``): the password leaves the
        holder's buffer only as bytes written to that terminal, once,
        after the tool's prompt appears. The holder is not copied, and
        wiping it stays the wizard's job.
        """
        argv = self._copy_argv(
            host=host, user=user, public_key_path=public_key_path, single_attempt=True
        )
        return _run_pty(argv, password.buffer)

    # -- verification ----------------------------------------------------------

    def verify(self, *, host: str, user: str, identity_path: Path) -> None:
        """Prove the key works: the connector's harmless hostname read, key
        only, strict host-key checking. Raises the connector's classified
        errors (HostKeyUnknown, HostKeyChanged, AuthFailed, HostUnreachable,
        SshTimeout) for the wizard to translate."""
        collector = SshCollector(
            SystemSshRunner(),
            default_secrets({"IT_AGENT_SECRET_SSH_KEY": str(identity_path)}),
        )
        identity_file = collector.resolve_identity("env:SSH_KEY")
        out = collector.run_allowlisted(
            "hostname", host=host, user=user, port=22, identity_file=identity_file
        )
        if out.returncode != 0:
            raise SshError("the host answered but the check read failed")
