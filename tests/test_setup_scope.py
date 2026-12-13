"""Unit, Rob-persona, ops, and jargon-scan tests for ``it-agent setup scope``."""

from __future__ import annotations

import ast
import ipaddress
import stat
from pathlib import Path

import pytest

from it_agent.audit import AuditLog
from it_agent.scope import Scope, ScopeError, load_scope
from it_agent.setup import ScopeSetupWizard, SystemScopeOps, describe_network


class FakeScopeOps:
    """Fakeable ops seam backed by real file operations by default."""

    def __init__(
        self,
        *,
        local_ipv4: str | None = "192.168.1.42",
        write_error: Exception | None = None,
        verify_override: Scope | Exception | None = None,
    ):
        self._real = SystemScopeOps()
        self.local_ipv4 = local_ipv4
        self.write_error = write_error
        self.verify_override = verify_override
        self.detect_calls = 0
        self.write_calls: list[Path] = []
        self.load_calls: list[Path] = []
        self.remove_calls: list[Path] = []

    def detect_local_ipv4(self) -> str | None:
        self.detect_calls += 1
        return self.local_ipv4

    def write_scope_atomic(self, path: Path, content: str) -> None:
        self.write_calls.append(path)
        if self.write_error is not None:
            raise self.write_error
        self._real.write_scope_atomic(path, content)

    def load_scope(self, path: Path) -> Scope:
        self.load_calls.append(path)
        # Only override post-write verification (after write_calls is non-empty).
        if self.write_calls and self.verify_override is not None:
            if isinstance(self.verify_override, Exception):
                raise self.verify_override
            return self.verify_override
        return self._real.load_scope(path)

    def remove_file(self, path: Path) -> None:
        self.remove_calls.append(path)
        self._real.remove_file(path)


class RobSetup:
    """Drives ``ScopeSetupWizard`` with scripted answers and keeps the full transcript."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        answers: list[str],
        ops: FakeScopeOps | None = None,
        scope_path: Path | None = None,
    ):
        self.tmp_path = tmp_path
        self.scope_path = scope_path or tmp_path / "scope.yaml"
        self.audit_path = tmp_path / "audit.db"
        self.audit = AuditLog(self.audit_path)
        self.ops = ops if ops is not None else FakeScopeOps()
        self.answers = list(answers)
        self.transcript: list[str] = []
        self.wizard = ScopeSetupWizard(
            scope_path=self.scope_path,
            audit=self.audit,
            actor="cli:rob",
            reason="creating initial network boundary",
            ops=self.ops,
            ask=self._ask,
            say=self.transcript.append,
        )

    def _ask(self, prompt: str) -> str:
        self.transcript.append(prompt)
        assert self.answers, f"Rob ran out of answers at: {prompt!r}"
        return self.answers.pop(0)

    def run(self):
        try:
            res = self.wizard.run()
        finally:
            self.audit.close()
        assert self.answers == [], f"unspent answers: {self.answers}"
        return res

    @property
    def text(self) -> str:
        return "\n".join(self.transcript)

    def audit_entries(self):
        with AuditLog(self.audit_path) as log:
            assert log.verify().ok
            return log.entries()


def assert_audit_minimal(entries) -> None:
    """Audit entries for setup_scope never carry anything beyond name/range/actor."""
    for entry in entries:
        assert entry.action == "setup_scope"
        assert entry.actor == "cli:rob"
        assert set(entry.details.keys()) <= {"name", "range"}, (
            f"unexpected audit details keys: {entry.details!r}"
        )


# --- the language contract ---------------------------------------------------

BLOCKLIST = [
    "cidr",
    "subnet",
    "yaml",
    "atomic",
    "netmask",
    "prefixlen",
    "rfc1918",
    "schema",
    "octet",
    "ipv4",
    "ipv6",
    "tty",
    "idempotent",
    "bootstrap",
    "regex",
    "socket",
    "chmod",
    "unlink",
]


def assert_no_jargon(text: str) -> None:
    low = text.lower()
    for word in BLOCKLIST:
        assert word not in low, f"jargon in operator text: {word!r}"


# --- persona & flow tests ----------------------------------------------------


def test_happy_path_accept_proposed_range_and_default_name(tmp_path):
    r = RobSetup(
        tmp_path,
        answers=[
            "",  # accept default "My network"
            "yes",  # accept proposed 192.168.1.0/24
            "yes",  # confirm saving final scope
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.status == "created"
    assert res.name == "My network"
    assert res.network == "192.168.1.0/24"

    # File permissions 0600 and parses back cleanly via real loader
    assert stat.S_IMODE(r.scope_path.stat().st_mode) == 0o600
    loaded = load_scope(r.scope_path)
    assert loaded.name == "My network"
    assert loaded.networks == (ipaddress.IPv4Network("192.168.1.0/24"),)
    assert loaded.hosts == frozenset()

    # Plain-language opening, proposal, count, and next step
    assert "fence" in r.text
    assert "Computers numbered 192.168.1.1 to 192.168.1.254" in r.text
    assert "usual size for a home or small shop network" in r.text
    assert "254 addresses" in r.text
    assert "it-agent interview" in r.text
    assert "it-agent enroll ssh" in r.text
    assert_no_jargon(r.text)

    # Audit log: start, confirmed name+range, outcome; nothing extra
    entries = r.audit_entries()
    assert_audit_minimal(entries)
    results = [(e.result, e.details) for e in entries]
    assert results == [
        ("started", {}),
        ("confirmed", {"name": "My network", "range": "192.168.1.0/24"}),
        ("ok", {"name": "My network", "range": "192.168.1.0/24"}),
    ]


def test_happy_path_custom_name_and_typed_own_range_declining_proposal(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=[
            "the shop",
            "no",  # decline proposed 192.168.1.0/24
            "10.20.30.0/24",  # type own range
            "yes",  # confirm final scope
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.name == "the shop"
    assert res.network == "10.20.30.0/24"
    loaded = load_scope(r.scope_path)
    assert loaded.name == "the shop"
    assert loaded.allows("10.20.30.55")
    assert not loaded.allows("192.168.1.42")
    assert "10.20.30.1 to 10.20.30.254" in r.text
    assert_no_jargon(r.text)


def test_typed_own_range_directly_at_proposal_prompt(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=[
            "home",
            "10.0.5.0/24",  # type directly instead of yes/no
            "yes",
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.network == "10.0.5.0/24"
    assert load_scope(r.scope_path).networks == (ipaddress.IPv4Network("10.0.5.0/24"),)
    assert_no_jargon(r.text)


def test_detection_failure_skips_proposal_and_asks_with_example(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=[
            "home",
            "192.168.50.0/24",
            "yes",
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.network == "192.168.50.0/24"
    assert "couldn't tell automatically" in r.text
    assert "192.168.1.0/24" in r.text  # concrete example shown
    assert "usual size for a home or small shop network" not in r.text
    assert_no_jargon(r.text)


def test_loopback_detection_treated_as_no_proposal(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="127.0.0.1"),
        answers=["home", "192.168.8.0/24", "yes"],
    )
    res = r.run()
    assert res.created is True
    assert "127.0.0" not in r.text
    assert_no_jargon(r.text)


def test_host_bits_normalization_shown_and_confirmed(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=[
            "the shop",
            "192.168.1.5/24",  # host bits set
            "yes",  # confirms normalized 192.168.1.0/24
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.network == "192.168.1.0/24"
    assert "192.168.1.5/24" in r.text
    assert "adjusted it to the full network range: 192.168.1.0/24" in r.text
    # Confirmation summary shows the normalized range, not the raw input
    summary_idx = r.text.index("Here is the network boundary ready to save:")
    assert "192.168.1.0/24" in r.text[summary_idx:]
    assert "192.168.1.5/24" not in r.text[summary_idx:]

    loaded = load_scope(r.scope_path)
    assert loaded.networks == (ipaddress.IPv4Network("192.168.1.0/24"),)
    assert_audit_minimal(r.audit_entries())
    assert_no_jargon(r.text)


def test_host_bits_normalization_declined_writes_nothing(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=["the shop", "192.168.1.5/24", "no"],
    )
    res = r.run()
    assert res.created is False
    assert res.status == "cancelled"
    assert not r.scope_path.exists()
    assert_no_jargon(r.text)


def test_ipv6_refused_plainly_then_valid_ipv4_succeeds(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=[
            "home",
            "fd00:1234::/64",
            "192.168.3.0/24",
            "yes",
        ],
    )
    res = r.run()
    assert res.created is True
    assert res.network == "192.168.3.0/24"
    assert (
        "for now I work with the older style of addresses, like 192.168.1.0/24"
        in r.text.replace("For now", "for now")
    )
    assert_no_jargon(r.text)


@pytest.mark.parametrize(
    "bad_input",
    [
        "not-a-network",
        "192.168.1.5",  # missing /prefix
        "10.0.0.0/8",  # too broad (< /16)
        "10.1.2.3/8",  # host bits + too broad
        "0.0.0.0/0",  # too broad
        "fe80::1",  # bare IPv6
        "999.999.1.0/24",
    ],
)
def test_invalid_range_then_valid_succeeds(tmp_path, bad_input):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=["shop", bad_input, "192.168.4.0/24", "yes"],
    )
    res = r.run()
    assert res.created is True
    assert res.network == "192.168.4.0/24"
    assert "192.168.1.0/24" in r.text  # concrete example in error message
    assert_no_jargon(r.text)


def test_invalid_range_twice_stops_politely_with_no_file(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4=None),
        answers=["shop", "not-a-range", "still-bad"],
    )
    res = r.run()
    assert res.created is False
    assert res.status == "invalid_input"
    assert not r.scope_path.exists()
    assert "Nothing was written" in r.text
    assert_no_jargon(r.text)

    entries = r.audit_entries()
    assert_audit_minimal(entries)
    assert [(e.result, e.details) for e in entries] == [
        ("started", {}),
        ("stopped:invalid_input", {}),
    ]


def test_invalid_range_twice_starting_at_proposal_prompt_stops_politely(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=["shop", "0.0.0.0/0", "fd00::/64"],
    )
    res = r.run()
    assert res.created is False
    assert res.status == "invalid_input"
    assert not r.scope_path.exists()
    assert_no_jargon(r.text)


def test_existing_valid_scope_shown_and_refused_byte_identical(tmp_path):
    original = (
        b"# hand-written boundary comment\n"
        b"version: 1\n"
        b"name: Rob's Existing Shop\n"
        b"networks:\n"
        b"  - 192.168.10.0/24\n"
        b"hosts:\n"
        b"  - till.local\n"
    )
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_bytes(original)

    r = RobSetup(tmp_path, answers=[], scope_path=scope_path)
    res = r.run()
    assert res.created is False
    assert res.status == "already_exists"
    assert scope_path.read_bytes() == original
    assert r.ops.write_calls == []
    assert r.ops.detect_calls == 0

    assert "already exists" in r.text
    assert "Rob's Existing Shop" in r.text
    assert "192.168.10.0/24" in r.text
    assert "192.168.10.1 to 192.168.10.254" in r.text
    assert "till.local" in r.text
    assert "by hand" in r.text
    assert_no_jargon(r.text)

    entries = r.audit_entries()
    assert_audit_minimal(entries)
    assert [(e.result, e.details) for e in entries] == [
        ("started", {}),
        ("refused:already_exists", {}),
    ]


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b":::not valid yaml:::\n\t[unclosed",
        b"version: 99\nname: broken\nnetworks:\n  - 0.0.0.0/0\n",
    ],
)
def test_existing_malformed_scope_stops_plainly_and_leaves_file_untouched(tmp_path, raw_bytes):
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_bytes(raw_bytes)

    r = RobSetup(tmp_path, answers=[], scope_path=scope_path)
    res = r.run()
    assert res.created is False
    assert res.status == "malformed_existing"
    assert scope_path.read_bytes() == raw_bytes
    assert r.ops.write_calls == []
    assert "couldn't read it" in r.text
    assert "left the file untouched" in r.text
    assert_no_jargon(r.text)

    entries = r.audit_entries()
    assert_audit_minimal(entries)
    assert [(e.result, e.details) for e in entries] == [
        ("started", {}),
        ("refused:malformed_existing", {}),
    ]


@pytest.mark.parametrize(
    "hostile_name",
    [
        "- leading dash",
        "shop: main floor",
        'Rob\'s "Main" Shop',
        '- "Rob\'s": Shop #1 [bay]',
        "true",
        "null",
        "12345",
    ],
)
def test_yaml_hostile_names_round_trip_to_exact_confirmed_values(tmp_path, hostile_name):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=[hostile_name, "yes", "yes"],
    )
    res = r.run()
    assert res.created is True
    assert res.name == hostile_name
    loaded = load_scope(r.scope_path)
    assert loaded.name == hostile_name
    assert loaded.networks == (ipaddress.IPv4Network("192.168.1.0/24"),)
    assert_audit_minimal(r.audit_entries())


def test_control_character_name_reasked_then_accepted(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=["bad\x00name", "the shop", "yes", "yes"],
    )
    res = r.run()
    assert res.created is True
    assert res.name == "the shop"
    assert_no_jargon(r.text)


def test_blank_confirmation_does_not_silently_accept(tmp_path):
    r = RobSetup(
        tmp_path,
        ops=FakeScopeOps(local_ipv4="192.168.1.42"),
        answers=["home", "yes", "", "yes"],
    )
    res = r.run()
    assert res.created is True
    assert "Please type 'yes' to save it" in r.text
    assert_no_jargon(r.text)


def test_quit_early_writes_nothing(tmp_path):
    r = RobSetup(tmp_path, answers=["q"])
    res = r.run()
    assert res.created is False
    assert res.status == "cancelled"
    assert not r.scope_path.exists()
    assert_audit_minimal(r.audit_entries())
    assert_no_jargon(r.text)


def test_write_failure_leaves_no_partial_file_and_shows_plain_error(tmp_path):
    ops = FakeScopeOps(local_ipv4="192.168.1.42", write_error=OSError("disk full"))
    r = RobSetup(tmp_path, ops=ops, answers=["the shop", "yes", "yes"])
    res = r.run()
    assert res.created is False
    assert res.status == "write_failed"
    assert not r.scope_path.exists()
    assert "couldn't save the boundary file" in r.text
    assert "disk full" not in r.text
    assert_no_jargon(r.text)

    entries = r.audit_entries()
    assert_audit_minimal(entries)
    assert [(e.result, e.details) for e in entries] == [
        ("started", {}),
        ("confirmed", {"name": "the shop", "range": "192.168.1.0/24"}),
        ("error:write_failed", {"name": "the shop", "range": "192.168.1.0/24"}),
    ]


def test_real_atomic_write_cleans_up_temp_file_on_replace_error(tmp_path, monkeypatch):
    def fail_replace(src, dst):
        raise OSError("simulated rename failure")

    monkeypatch.setattr("os.replace", fail_replace)
    target = tmp_path / "scope.yaml"
    with pytest.raises(OSError, match="simulated rename failure"):
        SystemScopeOps().write_scope_atomic(target, "version: 1\n")
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "override",
    [
        Scope(name="WRONG", networks=(ipaddress.IPv4Network("192.168.1.0/24"),)),
        Scope(name="the shop", networks=(ipaddress.IPv4Network("10.0.0.0/24"),)),
        ScopeError("corrupted on readback"),
    ],
)
def test_verification_failure_removes_written_file_and_reports_plainly(tmp_path, override):
    ops = FakeScopeOps(local_ipv4="192.168.1.42", verify_override=override)
    r = RobSetup(tmp_path, ops=ops, answers=["the shop", "yes", "yes"])
    res = r.run()
    assert res.created is False
    assert res.status == "verify_failed"
    # The file was written, failed verification, and was removed.
    assert ops.write_calls == [r.scope_path]
    assert ops.remove_calls == [r.scope_path]
    assert not r.scope_path.exists()
    assert "removed the file" in r.text
    assert_no_jargon(r.text)

    entries = r.audit_entries()
    assert_audit_minimal(entries)
    assert [(e.result, e.details) for e in entries] == [
        ("started", {}),
        ("confirmed", {"name": "the shop", "range": "192.168.1.0/24"}),
        ("error:verify_failed", {"name": "the shop", "range": "192.168.1.0/24"}),
    ]


# --- SystemScopeOps and helper unit tests ------------------------------------


def test_system_ops_detect_local_ipv4_filters_loopback_and_handles_oserror(monkeypatch):
    class FakeSock:
        def __init__(self, ip, fail=False):
            self._ip = ip
            self._fail = fail

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

        def connect(self, addr):
            if self._fail:
                raise OSError("network unreachable")

        def getsockname(self):
            return (self._ip, 12345)

    monkeypatch.setattr("socket.socket", lambda *a, **kw: FakeSock("192.168.42.17"))
    assert SystemScopeOps().detect_local_ipv4() == "192.168.42.17"

    monkeypatch.setattr("socket.socket", lambda *a, **kw: FakeSock("127.0.0.1"))
    assert SystemScopeOps().detect_local_ipv4() is None

    monkeypatch.setattr("socket.socket", lambda *a, **kw: FakeSock("", fail=True))
    assert SystemScopeOps().detect_local_ipv4() is None


def test_describe_network_covers_single_pair_and_standard_ranges():
    assert "1 address" in describe_network(ipaddress.IPv4Network("192.168.1.5/32"))
    assert "2 addresses" in describe_network(ipaddress.IPv4Network("192.168.1.0/31"))
    assert "192.168.1.1 to 192.168.1.254 — 254 addresses" in describe_network(
        ipaddress.IPv4Network("192.168.1.0/24")
    )
    assert "65,534 addresses" in describe_network(ipaddress.IPv4Network("10.0.0.0/16"))


# --- AST jargon scan over the entire setup package ---------------------------


def test_setup_package_strings_have_no_jargon():
    """Every non-docstring string literal in ``src/it_agent/setup/`` stays jargon-free."""
    setup_dir = Path(__file__).parent.parent / "src" / "it_agent" / "setup"
    py_files = sorted(setup_dir.glob("*.py"))
    assert py_files, "expected python files in src/it_agent/setup/"

    exempt = {
        ".scope-",
        ".tmp",
        "setup_scope",
        "already_exists",
        "malformed_existing",
        "invalid_input",
        "write_failed",
        "verify_failed",
        "refused:already_exists",
        "refused:malformed_existing",
        "stopped:invalid_input",
        "error:write_failed",
        "error:verify_failed",
        "utf-8",
    }
    checked = 0
    for path in py_files:
        tree = ast.parse(path.read_text())
        docstrings: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc:
                    docstrings.add(doc)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                lit = node.value
                if lit in docstrings or lit in exempt:
                    continue
                checked += 1
                low = lit.lower()
                for word in BLOCKLIST:
                    assert word not in low, f"jargon {word!r} in {path.name}: {lit!r}"
    assert checked > 0
