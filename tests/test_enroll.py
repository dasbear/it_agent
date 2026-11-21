"""Enrollment wizard mechanics: key setup, the secrets file, choosing
computers, per-computer outcomes. All transports are fakes; all state is in
a temp home. The persona transcripts live in test_enroll_persona.py.
"""

import ast
import inspect
import ipaddress
import os
import stat
import textwrap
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
from it_agent.enroll import CandidateHost, EnrollError, EnrollWizard
from it_agent.enroll import system as enroll_system

NET = "192.168.1.0/24"
TILL = CandidateHost("192.168.1.11", "till computer")
CAMERAS = CandidateHost("192.168.1.12", "camera recorder")


class Rig:
    """A wizard wired to fakes, with a transcript and scripted answers."""

    def __init__(
        self,
        tmp_path,
        *,
        ops=None,
        candidates=(),
        answers=(),
        scope_obj=None,
        exclusions=None,
        secrets=(),
    ):
        self.home = tmp_path / "home"
        self.home.mkdir(exist_ok=True)
        self.ops = ops or FakeEnrollOps()
        self.answers = list(answers)
        self.secrets = list(secrets)
        self.secret_calls = 0
        self.transcript: list[str] = []
        self.audit = AuditLog(tmp_path / "audit.db")
        self.wizard = EnrollWizard(
            home=self.home,
            ops=self.ops,
            scope=scope_obj or scope(NET),
            exclusions=exclusions if exclusions is not None else Exclusions(),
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
        if not self.answers:
            raise EOFError
        return self.answers.pop(0)

    def _get_secret(self, prompt):
        self.transcript.append(prompt)
        self.secret_calls += 1
        if not self.secrets:
            raise EOFError
        return self.secrets.pop(0)

    def run(self):
        try:
            return self.wizard.run()
        finally:
            self.audit.close()

    @property
    def text(self):
        return "\n".join(self.transcript)

    def audit_results(self):
        with AuditLog(self.audit.path) as log:
            return [(e.action, e.result) for e in log.entries()]


@pytest.fixture
def rig(tmp_path):
    def make(**kw):
        return Rig(tmp_path, **kw)

    return make


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def seed_key(home, perms=0o600):
    key_dir = home / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    key = key_dir / "id_itagent"
    key.write_text("fake private key")
    os.chmod(key, perms)
    pub = key_dir / "id_itagent.pub"
    pub.write_text("ssh-ed25519 AAAAfake rob")
    os.chmod(pub, 0o644)
    return key


# --- the key and the secrets file -------------------------------------------


def test_fresh_setup_makes_key_and_wires_the_secrets_file(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    key = r.home / "keys" / "id_itagent"
    assert result.key_created is True
    assert r.ops.generated == [key]
    assert mode(key) == 0o600
    assert mode(r.home / "keys" / "id_itagent.pub") == 0o644
    env = r.home / "secrets.env"
    assert mode(env) == 0o600
    assert env.read_text() == f"export IT_AGENT_SECRET_SSH_KEY={key}\n"
    assert result.ready and result.user == "rob"


def test_existing_key_is_reused_and_missing_public_half_rebuilt(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    key = seed_key(r.home)
    (r.home / "keys" / "id_itagent.pub").unlink()
    result = r.run()
    assert result.key_created is False
    assert r.ops.generated == []
    assert r.ops.derived == [key]
    assert "already made" in r.text


def test_loose_key_permissions_are_tightened(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    key = seed_key(r.home, perms=0o644)
    r.run()
    assert mode(key) == 0o600
    assert "tightened" in r.text


def test_secrets_file_lines_are_preserved_byte_for_byte(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    seed_key(r.home)
    env = r.home / "secrets.env"
    original = "# my notes\nexport IT_AGENT_SECRET_PROXMOX=hunter2\nexport EDITOR=vi\n"
    env.write_text(original)
    r.run()
    text = env.read_text()
    assert text.startswith(original)
    assert text == original + f"export IT_AGENT_SECRET_SSH_KEY={r.home}/keys/id_itagent\n"
    # nothing from the file is ever shown to the operator
    assert "hunter2" not in r.text


def test_secrets_file_wrong_value_is_corrected_in_place(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    key = seed_key(r.home)
    env = r.home / "secrets.env"
    env.write_text(
        "export EDITOR=vi\n"
        "export IT_AGENT_SECRET_SSH_KEY=/somewhere/old\n"
        "# trailing note, no newline at end"
    )
    before = env.read_bytes()
    r.run()
    after = env.read_text()
    lines = after.splitlines()
    assert lines[0] == "export EDITOR=vi"
    assert lines[1] == f"export IT_AGENT_SECRET_SSH_KEY={key}"
    assert lines[2] == "# trailing note, no newline at end"
    assert len(after.splitlines()) == len(before.decode().splitlines())


def test_secrets_file_already_right_is_untouched(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "no"])
    key = seed_key(r.home)
    env = r.home / "secrets.env"
    env.write_text(f"export IT_AGENT_SECRET_SSH_KEY={key}\n")
    before = env.read_bytes()
    r.run()
    assert env.read_bytes() == before


def test_key_failure_stops_before_any_host_is_contacted(rig):
    ops = FakeEnrollOps()

    def boom(key_path):
        raise enroll_system.EnrollSystemError("no tool")

    ops.generate_key = boom
    r = rig(ops=ops, candidates=[TILL], answers=[])
    with pytest.raises(EnrollError) as excinfo:
        r.run()
    assert ops.verify_calls == []
    assert "couldn't set up the key file" in str(excinfo.value)


def test_unresolvable_off_limits_stops_before_anything(rig):
    r = rig(
        candidates=[TILL],
        answers=[],
        exclusions=Exclusions(unresolved=("the camera box",)),
    )
    with pytest.raises(EnrollError) as excinfo:
        r.run()
    assert "off-limits" in str(excinfo.value)
    assert not (r.home / "keys").exists()
    assert r.ops.verify_calls == []


# --- choosing computers --------------------------------------------------------


def test_numbers_choose_a_subset(rig):
    ops = FakeEnrollOps()
    r = rig(ops=ops, candidates=[TILL, CAMERAS], answers=["2", "done", "rob", "no"])
    result = r.run()
    assert [o.address for o in result.outcomes] == ["192.168.1.12"]
    assert ops.verify_calls == ["192.168.1.12"]


def test_off_limits_and_out_of_scope_candidates_are_left_out_with_a_note(rig):
    off = CandidateHost("192.168.1.50", "the vault")
    outside = CandidateHost("10.9.9.9", "somewhere else")
    r = rig(
        candidates=[TILL, off, outside],
        answers=["all", "rob", "no"],
        exclusions=Exclusions(networks=(ipaddress.ip_network("192.168.1.50/32"),)),
    )
    result = r.run()
    assert [o.address for o in result.outcomes] == ["192.168.1.11"]
    assert "left out" in r.text and "off-limits" in r.text
    assert "outside the area" in r.text
    assert r.ops.verify_calls == ["192.168.1.11"]


def test_typed_address_is_used(rig):
    r = rig(candidates=[], answers=["192.168.1.20", "done", "rob", "no"])
    result = r.run()
    assert [o.address for o in result.outcomes] == ["192.168.1.20"]


def test_typed_off_limits_address_is_refused_and_audited(rig):
    r = rig(
        candidates=[TILL],
        answers=["192.168.1.50", "q"],
        exclusions=Exclusions(networks=(ipaddress.ip_network("192.168.1.50/32"),)),
    )
    result = r.run()
    assert result.outcomes == []
    assert "off-limits list" in r.text
    assert r.ops.verify_calls == []
    assert ("ssh_enroll.host", "skipped:off_limits") in r.audit_results()


def test_typed_out_of_scope_address_is_refused(rig):
    r = rig(candidates=[TILL], answers=["10.9.9.9", "q"])
    r.run()
    assert "outside the area" in r.text
    assert r.ops.verify_calls == []
    assert ("ssh_enroll.host", "skipped:out_of_scope") in r.audit_results()


def test_typed_garbage_is_reasked_in_plain_words(rig):
    r = rig(candidates=[], answers=["what is this?", "192.168.1.20", "done", "rob", "no"])
    result = r.run()
    assert "doesn't look like an address" in r.text
    assert [o.address for o in result.outcomes] == ["192.168.1.20"]


def test_username_blank_twice_stops_politely(rig):
    r = rig(candidates=[TILL], answers=["all", "", ""])
    result = r.run()
    assert result.outcomes == []
    assert r.ops.verify_calls == []
    assert "stop here" in r.text


def test_username_bad_format_is_reasked(rig):
    r = rig(candidates=[TILL], answers=["all", "Rob Smith", "rob", "no"])
    result = r.run()
    assert "doesn't look like a login name" in r.text
    assert result.user == "rob"


# --- per-computer outcomes ---------------------------------------------------


def test_already_set_up_computer_is_left_alone(rig):
    ops = FakeEnrollOps()
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].status == "ready"
    assert ops.copy_calls == []
    assert "already set up" in r.text


def test_password_flow_adds_the_key(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [AuthFailed("no"), None]
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].status == "added"
    assert ops.copy_calls == [TILL.address]
    assert "doesn't know the key yet" in r.text


def test_wrong_password_skips_with_the_caps_lock_hint(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [AuthFailed("no"), AuthFailed("still no")]
    ops.copy_rcs[TILL.address] = 1
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    outcome = result.outcomes[0]
    assert (outcome.status, outcome.reason_class) == ("skipped", "password_rejected")
    assert "caps lock" in r.text
    assert ("ssh_enroll.host", "skipped:password_rejected") in r.audit_results()


def test_key_added_but_still_refused_is_its_own_outcome(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [AuthFailed("no"), AuthFailed("still no")]
    ops.copy_rcs[TILL.address] = 0
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    outcome = result.outcomes[0]
    assert (outcome.status, outcome.reason_class) == ("skipped", "key_refused")
    assert "still won't let the checks in" in r.text


def test_unreachable_computer_is_skipped_and_never_copied_to(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostUnreachable("no route")]
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].reason_class == "unreachable"
    assert ops.copy_calls == []
    assert "couldn't reach it" in r.text


def test_unknown_id_is_saved_then_the_key_is_added(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostKeyUnknown("new"), None]
    ops.scan_results[TILL.address] = scanned_key(TILL.address, "SHA256:abc123")
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].status == "added"
    assert len(ops.appended) == 1
    assert "ID code" in r.text and "SHA256:abc123" in r.text


def test_changed_id_is_a_hard_stop_for_that_computer(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostKeyChanged("changed")]
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].reason_class == "host_key_changed"
    assert ops.copy_calls == [] and ops.appended == []
    assert "doesn't match the one I saved" in r.text


def test_scanned_id_conflicting_with_the_saved_one_stops(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostKeyUnknown("new-ish"), None]
    ops.scan_results[TILL.address] = scanned_key(TILL.address, "SHA256:newkey")
    ops.stored_fps[TILL.address] = "SHA256:somebodyelse"
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].reason_class == "host_key_changed"
    assert ops.appended == [] and ops.copy_calls == []


def test_unscannable_computer_counts_as_unreachable(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostKeyUnknown("new")]
    ops.scan_results[TILL.address] = None
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].reason_class == "unreachable"
    assert ops.copy_calls == []


def test_one_computers_failure_never_stops_the_others(rig):
    ops = FakeEnrollOps()
    ops.copy_error = enroll_system.EnrollSystemError("tool exploded")
    ops.verify_queues[TILL.address] = [AuthFailed("no")]
    r = rig(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    # CAMERAS verifies cleanly by default; TILL fails during the copy step.
    result = r.run()
    by_addr = {o.address: o for o in result.outcomes}
    assert by_addr[TILL.address].status == "skipped"
    assert by_addr[CAMERAS.address].status == "ready"


def test_the_monitor_offer_sets_the_flag(rig):
    r = rig(candidates=[TILL], answers=["all", "rob", "yes"])
    result = r.run()
    assert result.monitor_requested is True


def test_no_ready_computers_means_no_monitor_offer(rig):
    ops = FakeEnrollOps()
    ops.verify_queues[TILL.address] = [HostUnreachable("off")]
    r = rig(ops=ops, candidates=[TILL], answers=["all", "rob"])
    result = r.run()
    assert result.monitor_requested is False
    assert "No computers are ready yet" in r.text
    assert r.answers == []  # the offer question was never asked


# --- the shared password: typed once, memory only, wiped ----------------------

CANARY = "Canary! shared pw 42"  # distinctive: greppable in every sink


def needs_password(ops, *hosts):
    for host in hosts:
        ops.verify_queues[host.address] = [AuthFailed("no"), None]


def assert_buffers_wiped(ops):
    assert ops.shared_buffers, "the shared path really ran"
    for buf in ops.shared_buffers.values():
        assert not any(buf), "the password buffer was not wiped"


def test_one_waiting_computer_never_asks_about_sharing(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL)
    r = rig(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no"])
    result = r.run()
    assert result.outcomes[0].status == "added"
    assert "same password" not in r.text
    assert r.secret_calls == 0
    assert ops.copy_calls == [TILL.address] and ops.shared_calls == []


def test_shared_password_is_typed_once_and_feeds_each_computer(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=["one-pw-for-all"],
    )
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 1
    assert ops.shared_calls == [TILL.address, CAMERAS.address]
    assert ops.copy_calls == []  # no per-computer prompts at all
    assert "same password for all of them" in r.text
    assert "never saved anywhere" in r.text
    assert_buffers_wiped(ops)


def test_shared_password_declined_keeps_per_computer_prompts(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    r = rig(ops=ops, candidates=[TILL, CAMERAS], answers=["all", "rob", "no", "no"])
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 0 and ops.shared_calls == []
    assert ops.copy_calls == [TILL.address, CAMERAS.address]


def test_shared_password_empty_then_good(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=["", "the-real-one"],
    )
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 2
    assert ops.shared_calls == [TILL.address, CAMERAS.address]
    assert "That came out empty" in r.text


def test_shared_password_empty_twice_falls_back_without_looping(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=["", ""],
    )
    result = r.run()
    assert [o.status for o in result.outcomes] == ["added", "added"]
    assert r.secret_calls == 2  # asked twice, never a third time
    assert ops.shared_calls == []
    assert ops.copy_calls == [TILL.address, CAMERAS.address]
    assert "each computer will ask you for its password itself" in r.text


def test_shared_rejection_offers_the_computers_own_prompt(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL)
    ops.verify_queues[CAMERAS.address] = [AuthFailed("no"), AuthFailed("no"), None]
    ops.shared_results[CAMERAS.address] = enroll_system.FedCopyResult(returncode=1, fed=True)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "yes", "no"],
        secrets=["shared-pw"],
    )
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {TILL.address: "added", CAMERAS.address: "added"}
    assert ops.copy_calls == [CAMERAS.address]  # only the fallback used a prompt
    assert "the password you typed wasn't accepted" in r.text
    assert_buffers_wiped(ops)


def test_shared_rejection_declined_own_prompt_skips_that_computer(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL)
    ops.verify_queues[CAMERAS.address] = [AuthFailed("no"), AuthFailed("still no")]
    ops.shared_results[CAMERAS.address] = enroll_system.FedCopyResult(returncode=1, fed=True)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no", "no"],
        secrets=["shared-pw"],
    )
    result = r.run()
    by_addr = {o.address: (o.status, o.reason_class) for o in result.outcomes}
    assert by_addr[TILL.address] == ("added", "")
    assert by_addr[CAMERAS.address] == ("skipped", "password_rejected")
    assert ops.copy_calls == []
    assert ("ssh_enroll.host", "skipped:password_rejected") in r.audit_results()
    assert_buffers_wiped(ops)


def test_shared_password_never_fed_offers_the_own_prompt(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    # CAMERAS stopped asking (the run timed out): nothing was fed.
    ops.shared_results[CAMERAS.address] = enroll_system.FedCopyResult(returncode=None, fed=False)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "yes", "no"],
        secrets=["shared-pw"],
    )
    result = r.run()
    by_addr = {o.address: o.status for o in result.outcomes}
    assert by_addr == {TILL.address: "added", CAMERAS.address: "added"}
    assert "couldn't get the password typed in" in r.text
    assert ops.copy_calls == [CAMERAS.address]


def test_shared_password_never_fed_and_declined_is_its_own_skip(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    ops.shared_results[CAMERAS.address] = enroll_system.FedCopyResult(returncode=1, fed=False)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no", "no"],
        secrets=["shared-pw"],
    )
    result = r.run()
    by_addr = {o.address: (o.status, o.reason_class) for o in result.outcomes}
    assert by_addr[CAMERAS.address] == ("skipped", "password_not_delivered")
    assert ("ssh_enroll.host", "skipped:password_not_delivered") in r.audit_results()
    assert "Skipped camera recorder: I couldn't get the password typed in for it." in r.text


def test_computer_unreachable_between_check_and_password(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL)
    ops.verify_queues[CAMERAS.address] = [AuthFailed("no"), HostUnreachable("went off")]
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=["shared-pw"],
    )
    result = r.run()
    by_addr = {o.address: (o.status, o.reason_class) for o in result.outcomes}
    assert by_addr[TILL.address] == ("added", "")
    assert by_addr[CAMERAS.address] == ("skipped", "unreachable")
    assert_buffers_wiped(ops)


def test_shared_password_is_fed_byte_exact(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    tricky = 'pä ss"wörd\\'  # spaces, a quote, unicode, a trailing backslash
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=[tricky],
    )
    r.run()
    for host in (TILL.address, CAMERAS.address):
        assert ops.shared_fed[host] == tricky.encode("utf-8")


def test_interrupt_during_the_shared_phase_still_wipes(rig):
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    ops.shared_raises[CAMERAS.address] = KeyboardInterrupt
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes"],
        secrets=[CANARY],
    )
    with pytest.raises(KeyboardInterrupt):
        r.run()
    assert_buffers_wiped(ops)


def test_the_shared_password_reaches_no_sink(rig, tmp_path):
    """The canary password flows through the holder (the fake saw its exact
    bytes) and appears in NO sink: not the transcript, not an audit entry,
    not the audit database's raw bytes, not any file under the agent home."""
    ops = FakeEnrollOps()
    needs_password(ops, TILL, CAMERAS)
    r = rig(
        ops=ops,
        candidates=[TILL, CAMERAS],
        answers=["all", "rob", "yes", "no"],
        secrets=[CANARY],
    )
    r.run()
    # proof the password really travelled the shared path (test not vacuous)
    assert ops.shared_fed[TILL.address] == CANARY.encode()
    assert CANARY not in r.text
    with AuditLog(r.audit.path) as log:
        entries = list(log.entries())
    blob = " ".join(str(getattr(e, name, "")) for e in entries for name in vars(e)) + " ".join(
        str(e.details) for e in entries
    )
    assert CANARY not in blob
    assert CANARY.encode() not in (tmp_path / "audit.db").read_bytes()
    for path in r.home.rglob("*"):
        if path.is_file():
            assert CANARY.encode() not in path.read_bytes(), path
    assert_buffers_wiped(ops)


# --- the password only ever travels the one seam -------------------------------


def test_hidden_input_is_only_reachable_through_the_seam():
    """The hidden-input call is bound in the CLI (get_secret=getpass.getpass)
    and invoked in exactly one place — the wizard's _ask_secret. Nothing in
    the enroll package even names it: the seam is the only way a secret can
    be asked for, and no other seam carries one."""
    package = Path(enroll_system.__file__).parent
    for path in package.glob("*.py"):
        assert "getpass" not in path.read_text(), path
    wizard_source = (package / "wizard.py").read_text()
    assert wizard_source.count("self._get_secret_fn(") == 1
    cli_source = (package.parent / "cli.py").read_text()
    assert "get_secret=getpass.getpass" in cli_source


def test_no_spawned_command_gets_an_environment():
    """A password must never ride in a spawned tool's environment, so no
    call anywhere in the enroll package passes an env mapping."""
    package = Path(enroll_system.__file__).parent
    for path in package.glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                assert "env" not in {kw.arg for kw in node.keywords}, path


def test_copy_key_never_captures_or_pipes_stdin():
    """The authorization run must inherit stdio: inspect the actual calls
    and require that no subprocess invocation in copy_key passes stdin or
    captures output."""
    source = textwrap.dedent(inspect.getsource(enroll_system.SystemEnrollOps.copy_key))
    tree = ast.parse(source)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    assert calls, "copy_key should run a system tool"
    for call in calls:
        keywords = {kw.arg for kw in call.keywords}
        assert "stdin" not in keywords
        assert "capture_output" not in keywords
        assert "stdout" not in keywords
        assert "stderr" not in keywords
