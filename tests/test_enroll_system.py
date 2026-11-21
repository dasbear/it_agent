"""The password-fed authorization run: real terminals, scripted tools.

The tool under the terminal is a small Python script standing in for the
system SSH tool, so these tests exercise the actual terminal machinery —
prompt matching, exactly one write, output drained and discarded, runs
that never ask stopped instead of hanging — with no network and no real
SSH server. Wizard-level behavior lives in test_enroll.py; the language
contract in test_enroll_persona.py.
"""

import dataclasses
import shutil
import sys
import time

import pytest

from it_agent.enroll import system as enroll_system
from it_agent.enroll.system import (
    EnrollSystemError,
    FedCopyResult,
    PasswordHolder,
    SystemEnrollOps,
    _run_pty,
)

CANARY = "Canary! fed pw 7"

# A tool that behaves like the real one at the password moment: it takes
# the terminal raw (as the real tool does before asking), shows its
# prompt, and records the exact bytes of the line it is fed.
READER = """
import sys, tty
tty.setraw(sys.stdin.fileno())
sys.stdout.write({prompt!r})
sys.stdout.flush()
data = sys.stdin.buffer.readline()
with open(sys.argv[1], "wb") as f:
    f.write(data)
"""

# A tool on a normal (echoing) terminal that repeats what it was fed —
# the leak-shaped case: whatever it prints must be discarded by the
# feeder, never surfaced.
ECHOER = """
import sys
sys.stdout.write("password: ")
sys.stdout.flush()
line = sys.stdin.buffer.readline()
sys.stdout.write("you typed: " + line.decode("utf-8", "replace"))
sys.stdout.flush()
"""

# A tool that asks twice. The feeder may answer only the first ask; the
# script exits 3 if a second line ever arrives.
ASKS_TWICE = """
import select, sys
sys.stdout.write("password: ")
sys.stdout.flush()
sys.stdin.buffer.readline()
sys.stdout.write("password: ")
sys.stdout.flush()
ready, _, _ = select.select([sys.stdin], [], [], 1.5)
sys.exit(3 if ready else 0)
"""

# A tool that never asks and never finishes.
SILENT = """
import time
time.sleep(30)
"""

# A tool that asks, takes the password, and then hangs.
HANGS_AFTER = """
import sys, time
sys.stdout.write("password: ")
sys.stdout.flush()
sys.stdin.buffer.readline()
time.sleep(30)
"""


def tool(tmp_path, body, name="faketool.py"):
    script = tmp_path / name
    script.write_text(body)
    return script


@pytest.mark.parametrize(
    "prompt",
    ["rob@till's password: ", "(rob@till) Password: ", "password:"],
)
def test_pty_feeds_the_password_byte_exactly(tmp_path, prompt):
    """Every prompt form the real tools use is matched, and the bytes fed
    are the password exactly — spaces, a quote, unicode, a trailing
    backslash — plus the newline that answers the prompt."""
    received = tmp_path / "received.bin"
    script = tool(tmp_path, READER.format(prompt=prompt))
    password = bytearray('pä ss"wörd\\'.encode())
    result = _run_pty([sys.executable, str(script), str(received)], password, timeout=10)
    assert result == FedCopyResult(returncode=0, fed=True)
    assert received.read_bytes() == bytes(password) + b"\n"


def test_pty_output_is_drained_and_discarded(tmp_path, capsys):
    """A tool that echoes the password back cannot leak it through the
    feeder: the result carries no output at all, and nothing the tool
    printed reaches this process's own output."""
    script = tool(tmp_path, ECHOER)
    result = _run_pty([sys.executable, str(script)], bytearray(CANARY.encode()), timeout=10)
    assert result == FedCopyResult(returncode=0, fed=True)
    captured = capsys.readouterr()
    assert CANARY not in captured.out
    assert CANARY not in captured.err


def test_fed_copy_result_has_no_output_field():
    """By construction: the result of a fed run can only ever say how it
    ended and whether the password was written — never what was printed."""
    assert [f.name for f in dataclasses.fields(FedCopyResult)] == ["returncode", "fed"]


def test_pty_answers_the_prompt_only_once(tmp_path):
    script = tool(tmp_path, ASKS_TWICE)
    result = _run_pty([sys.executable, str(script)], bytearray(b"pw"), timeout=10)
    # exit 0 means the second ask received nothing: exactly one write
    assert result == FedCopyResult(returncode=0, fed=True)


def test_pty_run_that_never_asks_is_stopped_not_hung(tmp_path):
    script = tool(tmp_path, SILENT)
    start = time.monotonic()
    result = _run_pty([sys.executable, str(script)], bytearray(b"pw"), timeout=1.0)
    assert result == FedCopyResult(returncode=None, fed=False)
    assert time.monotonic() - start < 10


def test_pty_run_that_hangs_after_feeding_is_stopped(tmp_path):
    script = tool(tmp_path, HANGS_AFTER)
    start = time.monotonic()
    result = _run_pty([sys.executable, str(script)], bytearray(b"pw"), timeout=1.0)
    assert result == FedCopyResult(returncode=None, fed=True)
    assert time.monotonic() - start < 10


# --- the holder ---------------------------------------------------------------


def test_password_holder_store_and_wipe():
    holder = PasswordHolder()
    assert not holder
    holder.store("secret")
    assert holder and bytes(holder.buffer) == b"secret"
    same_object = holder.buffer
    holder.wipe()
    assert not holder
    assert bytes(same_object) == b""  # the same buffer, overwritten and emptied


def test_password_holder_store_replaces_the_previous_password():
    holder = PasswordHolder()
    holder.store("first")
    holder.store("second")
    assert bytes(holder.buffer) == b"second"


# --- the spawned command --------------------------------------------------------


def _pub(tmp_path):
    pub = tmp_path / "id_itagent.pub"
    pub.write_text("ssh-ed25519 AAAAfake rob")
    return pub


def _which(monkeypatch, present):
    monkeypatch.setattr(
        shutil, "which", lambda name: f"/usr/bin/{name}" if name in present else None
    )


def test_copy_argv_asks_once_only_for_the_fed_run(tmp_path, monkeypatch):
    ops = SystemEnrollOps(tmp_path)
    pub = _pub(tmp_path)
    _which(monkeypatch, {"ssh-copy-id", "ssh"})
    fed = ops._copy_argv(host="192.168.1.11", user="rob", public_key_path=pub, single_attempt=True)
    assert fed[0] == "ssh-copy-id"
    assert "NumberOfPasswordPrompts=1" in fed
    plain = ops._copy_argv(
        host="192.168.1.11", user="rob", public_key_path=pub, single_attempt=False
    )
    assert not any("NumberOfPasswordPrompts" in arg for arg in plain)


def test_copy_argv_falls_back_to_ssh_without_copy_id(tmp_path, monkeypatch):
    ops = SystemEnrollOps(tmp_path)
    pub = _pub(tmp_path)
    _which(monkeypatch, {"ssh"})
    fed = ops._copy_argv(host="192.168.1.11", user="rob", public_key_path=pub, single_attempt=True)
    assert fed[0] == "ssh"
    assert "NumberOfPasswordPrompts=1" in fed
    # the remote command carries the key type and material only — the
    # public file's comment field ("rob") is never embedded in it
    assert fed[-1].startswith("umask 077")
    assert "AAAAfake" in fed[-1]
    assert "rob" not in fed[-1]


def test_copy_key_with_password_spawns_the_command_without_the_password(tmp_path, monkeypatch):
    """The fed run's spawned command is captured and checked: the password
    reaches the terminal feeder as the holder's buffer, and appears in no
    argument of the command itself."""
    ops = SystemEnrollOps(tmp_path)
    pub = _pub(tmp_path)
    _which(monkeypatch, {"ssh-copy-id", "ssh"})
    seen = {}

    def fake_run_pty(argv, password, timeout=enroll_system.PTY_TIMEOUT):
        seen["argv"] = argv
        seen["password"] = bytes(password)
        return FedCopyResult(returncode=0, fed=True)

    monkeypatch.setattr(enroll_system, "_run_pty", fake_run_pty)
    holder = PasswordHolder()
    holder.store(CANARY)
    result = ops.copy_key_with_password(
        host="192.168.1.11", user="rob", public_key_path=pub, password=holder
    )
    assert result == FedCopyResult(returncode=0, fed=True)
    assert seen["password"] == CANARY.encode()
    assert all(CANARY not in arg for arg in seen["argv"])
    assert seen["argv"][0] == "ssh-copy-id"


def test_copy_key_with_password_without_any_ssh_client(tmp_path, monkeypatch):
    ops = SystemEnrollOps(tmp_path)
    _which(monkeypatch, set())
    holder = PasswordHolder()
    holder.store("pw")
    with pytest.raises(EnrollSystemError):
        ops.copy_key_with_password(
            host="192.168.1.11", user="rob", public_key_path=_pub(tmp_path), password=holder
        )
