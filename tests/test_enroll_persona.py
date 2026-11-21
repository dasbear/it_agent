"""The dad test for enrollment: full sessions driven the way Rob — who
runs a car wash, has no IT staff, and has never used a key-based login —
would actually drive them.

The contract: the wizard never gets stuck, never shows him a word he
would have to look up, never touches a computer he marked off-limits,
and one computer going wrong never spoils the rest. Every transcript
produced here is also checked against the jargon blocklist.
"""

import ast
from pathlib import Path

import pytest

from conftest import FakeEnrollOps, scanned_key, scope
from it_agent.audit import AuditLog
from it_agent.connectors.ssh import (
    AuthFailed,
    HostKeyChanged,
    HostKeyUnknown,
    HostUnreachable,
)
from it_agent.discovery import Exclusions
from it_agent.enroll import CandidateHost, EnrollWizard
from it_agent.enroll.system import FedCopyResult

TILL = CandidateHost("192.168.1.11", "till computer")
CAMERAS = CandidateHost("192.168.1.12", "camera recorder")
WASH = CandidateHost("192.168.1.13", "wash controller")


class Rob:
    """Feeds canned answers and keeps the whole transcript."""

    def __init__(self, tmp_path, *, ops, candidates, answers, secrets=(), home=None):
        self.home = home or tmp_path / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.ops = ops
        self.answers = list(answers)
        self.secrets = list(secrets)
        self.secret_calls = 0
        self.transcript: list[str] = []
        self.audit = AuditLog(tmp_path / "audit.db")
        self.wizard = EnrollWizard(
            home=self.home,
            ops=ops,
            scope=scope("192.168.1.0/24"),
            exclusions=Exclusions(),
            candidates=list(candidates),
            audit=self.audit,
            actor="cli:rob",
            reason="setting up health-check access",
            ask=self._ask,
            get_secret=self._get_secret,
            say=self.transcript.append,
        )

    def _ask(self, prompt):
        self.transcript.append(prompt)
        assert self.answers, f"Rob ran out of answers at: {prompt!r}"
        return self.answers.pop(0)

    def _get_secret(self, prompt):
        self.transcript.append(prompt)
        self.secret_calls += 1
        assert self.secrets, f"Rob was asked for a password he didn't script: {prompt!r}"
        return self.secrets.pop(0)

    def run(self):
        try:
            result = self.wizard.run()
        finally:
            self.audit.close()
        assert self.answers == [], f"unspent answers: {self.answers}"
        assert self.secrets == [], f"unspent secrets: {self.secrets}"
        return result

    @property
    def text(self):
        return "\n".join(self.transcript)


@pytest.fixture
def rob(tmp_path):
    def make(**kw):
        return Rob(tmp_path, **kw)

    return make


def test_full_session_three_computers_monitor_declined(rob):
    """One already set up, one needing its ID saved and a password, one
    typed in by address and needing a password. Two computers end up
    needing a password, so Rob is offered the shared password; he says
    no, and each computer asks him itself. He declines the checks."""
    ops = FakeEnrollOps()
    ops.verify_queues[CAMERAS.address] = [HostKeyUnknown("new"), None]
    ops.scan_results[CAMERAS.address] = scanned_key(CAMERAS.address, "SHA256:cameras1")
    ops.verify_queues[WASH.address] = [AuthFailed("no"), None]
    r = rob(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["1,2", "192.168.1.13", "done", "rob", "no", "no"],
    )
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {
        "192.168.1.11": "ready",
        "192.168.1.12": "added",
        "192.168.1.13": "added",
    }
    # the opening promised the only typing left would be passwords
    assert "The only typing left is passwords" in r.text
    # with two computers waiting, the shared password was offered first
    assert "Is it the same password for all of them?" in r.text
    assert r.secret_calls == 0 and ops.shared_calls == []
    # the ID-code moment explained itself in one clause
    assert "ID code (called a fingerprint: SHA256:cameras1)" in r.text
    # the password moment said who asks, and that the wizard can't see it
    assert "the computer asks you directly, so I can't see it" in r.text
    # the summary and the exact re-run sentence
    assert "3 computer(s) are ready for the health checks" in r.text
    assert (
        "You can run `it-agent enroll ssh` again any time — computers that "
        "are already set up will be skipped." in r.text
    )
    assert result.monitor_requested is False
    assert_no_jargon(r.text)


def test_wrong_password_skips_only_that_computer(rob):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [AuthFailed("no"), AuthFailed("still no")]
    ops.copy_rcs[TILL.address] = 1
    r = rob(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {"192.168.1.11": "skipped", "192.168.1.12": "ready"}
    assert "the password wasn't accepted" in r.text
    assert "caps lock" in r.text
    assert "Skipped till computer: the password wasn't accepted." in r.text
    assert_no_jargon(r.text)


def test_switched_off_computer_is_skipped_calmly(rob):
    ops = FakeEnrollOps()
    ops.verify_queues[CAMERAS.address] = [HostUnreachable("off")]
    r = rob(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {"192.168.1.11": "ready", "192.168.1.12": "skipped"}
    assert "It may be switched off" in r.text
    assert_no_jargon(r.text)


def test_changed_id_code_stops_that_computer_but_not_the_session(rob):
    ops = FakeEnrollOps()
    ops.verify_queues[CAMERAS.address] = [HostKeyChanged("changed")]
    r = rob(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {"192.168.1.11": "ready", "192.168.1.12": "skipped"}
    assert "I won't connect to it" in r.text
    # nothing was written anywhere for the changed computer
    assert ops.copy_calls == [] and ops.appended == []
    assert_no_jargon(r.text)


def test_second_run_is_all_skips_and_changes_nothing(rob):
    ops = FakeEnrollOps()
    ops.verify_queues[CAMERAS.address] = [AuthFailed("no"), None]
    first = rob(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    first.run()
    env_before = (first.home / "secrets.env").read_bytes()
    key_before = (first.home / "keys" / "id_itagent").read_bytes()

    ops2 = FakeEnrollOps()  # every computer now verifies first try
    second = rob(
        ops=ops2,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "no"],
        home=first.home,
    )
    result = second.run()
    assert [o.status for o in result.outcomes] == ["ready", "ready"]
    assert result.key_created is False
    assert ops2.generated == [] and ops2.copy_calls == []
    assert (first.home / "secrets.env").read_bytes() == env_before
    assert (first.home / "keys" / "id_itagent").read_bytes() == key_before
    assert "already set up" in second.text
    assert_no_jargon(second.text)


# --- the shared password, the way Rob would drive it ---------------------------


def _needs_password(ops, *hosts):
    for host in hosts:
        ops.verify_queues[host.address] = [AuthFailed("no"), None]


def test_shared_password_typed_once_for_three_computers(rob):
    """All three computers need a password and it's the same one: Rob
    types it once, hidden, and all three are set up."""
    ops = FakeEnrollOps()
    _needs_password(ops, TILL, CAMERAS, WASH)
    r = rob(
        ops=ops,
        candidates=[TILL, CAMERAS, WASH],
        answers=["all", "rob", "yes", "no"],
        secrets=["washday"],
    )
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added", "added"]
    assert r.secret_calls == 1
    assert ops.shared_calls == [TILL.address, CAMERAS.address, WASH.address]
    assert ops.copy_calls == []  # no computer ever asked him itself
    # he was told where the password would live before he typed it
    assert "never saved anywhere" in r.text
    assert "wiped from memory" in r.text
    # and it really was wiped when the run ended
    assert ops.shared_buffers and all(not any(b) for b in ops.shared_buffers.values())
    assert "3 computer(s) are ready for the health checks" in r.text
    assert result.monitor_requested is False
    assert_no_jargon(r.text)


def test_shared_password_rejected_one_gets_its_own_one_skips(rob):
    """The shared password works for the till computer only. The camera
    recorder rejects it, so Rob types that one's own password at its own
    prompt and it works; the wash controller rejects it too, and Rob
    skips it rather than typing again."""
    ops = FakeEnrollOps()
    _needs_password(ops, TILL)
    ops.verify_queues[CAMERAS.address] = [AuthFailed("no"), AuthFailed("no"), None]
    ops.verify_queues[WASH.address] = [AuthFailed("no"), AuthFailed("still no")]
    rejected = FedCopyResult(returncode=1, fed=True)
    ops.shared_results[CAMERAS.address] = rejected
    ops.shared_results[WASH.address] = rejected
    r = rob(
        ops=ops,
        candidates=[TILL, CAMERAS, WASH],
        answers=["all", "rob", "yes", "yes", "no", "no"],
        secrets=["washday"],
    )
    result = r.run()
    by_addr = {o.address: (o.status, o.reason_class) for o in result.outcomes}
    assert by_addr[TILL.address] == ("added", "")
    assert by_addr[CAMERAS.address] == ("added", "")
    assert by_addr[WASH.address] == ("skipped", "password_rejected")
    assert ops.shared_calls == [TILL.address, CAMERAS.address, WASH.address]
    assert ops.copy_calls == [CAMERAS.address]  # one own-prompt, for the recorder
    assert r.secret_calls == 1  # the shared password was still typed only once
    assert "the password you typed wasn't accepted" in r.text
    assert "Skipped wash controller: the password wasn't accepted." in r.text
    assert_no_jargon(r.text)


def test_shared_password_declined_means_each_computer_asks(rob):
    """Rob says the passwords aren't all the same: nothing changes from
    how it has always worked — each computer asks him itself."""
    ops = FakeEnrollOps()
    _needs_password(ops, TILL, CAMERAS)
    r = rob(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no", "no"])
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 0 and ops.shared_calls == []
    assert ops.copy_calls == [TILL.address, CAMERAS.address]
    assert "the computer asks you directly, so I can't see it" in r.text
    assert_no_jargon(r.text)


def test_shared_password_empty_then_typed(rob):
    """Rob hits enter too soon at the hidden prompt: he is asked once
    more, types it, and everything proceeds."""
    ops = FakeEnrollOps()
    _needs_password(ops, TILL, CAMERAS)
    r = rob(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=["", "washday"],
    )
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 2
    assert ops.shared_calls == [TILL.address, CAMERAS.address]
    assert "That came out empty" in r.text
    assert_no_jargon(r.text)


def test_interrupted_shared_phase_wipes_the_password(rob):
    """The run is interrupted mid-way through the shared phase: the
    password buffer is still wiped, and the password itself never lands
    in the transcript."""
    ops = FakeEnrollOps()
    _needs_password(ops, TILL, CAMERAS)
    ops.shared_raises[CAMERAS.address] = KeyboardInterrupt
    r = rob(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes"],
        secrets=["washday-canary"],
    )
    with pytest.raises(KeyboardInterrupt):
        r.run()
    assert ops.shared_buffers and all(not any(b) for b in ops.shared_buffers.values())
    assert "washday-canary" not in r.text


# --- the language contract -----------------------------------------------------

# Words a non-technical operator should never have to decode. "fingerprint"
# is handled separately below: it may appear only inside its one-clause
# explanation ("called a fingerprint").
BLOCKLIST = [
    "authorized_keys",
    "known_hosts",
    "bootstrap",
    "idempotent",
    "tty",
    "env handle",
    "batchmode",
    "ssh-copy-id",
    "ssh-keygen",
    "ssh-keyscan",
    "public key",
    "private key",
]


def assert_no_jargon(text: str) -> None:
    low = text.lower()
    for word in BLOCKLIST:
        assert word not in low, f"jargon in operator text: {word!r}"
    unexplained = low.replace("called a fingerprint", "")
    assert "fingerprint" not in unexplained


def test_wizard_strings_have_no_unexplained_jargon():
    """Every string literal in the wizard module is operator-facing (or a
    format for one), so all of them are held to the blocklist. Docstrings
    are exempt — they are for developers — and are skipped explicitly."""
    path = Path(__file__).parent.parent / "src" / "it_agent" / "enroll" / "wizard.py"
    tree = ast.parse(path.read_text())
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            doc = ast.get_docstring(node, clean=False)
            if doc:
                docstrings.add(doc)
    literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    facing = [lit for lit in literals if lit not in docstrings]
    assert facing, "expected operator-facing literals"
    for lit in facing:
        low = lit.lower()
        for word in BLOCKLIST:
            assert word not in low, f"jargon in wizard string: {word!r} in {lit!r}"
    fingerprint_literals = [lit for lit in facing if "fingerprint" in lit.lower()]
    assert len(fingerprint_literals) == 1
    assert "ID code" in fingerprint_literals[0]
