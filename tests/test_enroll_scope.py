"""Unit and Rob-persona tests for ``it-agent enroll scope``.

Covers plain-language input interpretation, safety guardrails, profile
suggestions, updating an existing scope, atomic 0600 writes, audit entries,
and an AST jargon check across every operator-facing literal in
``scope_wizard.py``.
"""

from __future__ import annotations

import ast
import stat
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.enroll.scope_wizard import (
    ScopeEnrollWizard,
    suggest_networks_from_profile,
)
from it_agent.profile import Profile
from it_agent.profile.facts import Fact
from it_agent.profile.models import Host, NetDevice, OffLimits, Subnet
from it_agent.scope import Scope, load_scope


class RobScope:
    """Drives ScopeEnrollWizard with scripted answers and captures the transcript."""

    def __init__(self, tmp_path: Path, *, answers, existing: Scope | None = None, profile=None):
        self.scope_path = tmp_path / "scope.yaml"
        self.audit = AuditLog(tmp_path / "audit.db")
        self.answers = list(answers)
        self.transcript: list[str] = []
        self.wizard = ScopeEnrollWizard(
            scope_path=self.scope_path,
            audit=self.audit,
            actor="cli:rob",
            approved_by="Rob",
            reason="setting up boundary list",
            existing=existing,
            profile=profile,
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


def _f(value):
    return Fact(value=value, source="interview", confidence="stated")


def _sample_profile() -> Profile:
    p = Profile()
    p.org.name = _f("Rob's Car Wash")
    p.network.subnets = [Subnet(id="lan", cidr=_f("192.168.10.0/24"))]
    p.network.devices = [NetDevice(id="router", address=_f("192.168.10.1"))]
    p.systems.hosts = [
        Host(id="till", address=_f("192.168.10.15")),
        Host(id="cameras", address=_f("10.20.30.5")),
    ]
    p.ops.off_limits = [OffLimits(id="pos", target=_f("192.168.10.99"))]
    return p


def test_suggest_networks_from_profile_dedupes_and_infers_groups():
    profile = _sample_profile()
    # 192.168.10.1 and .15 are already covered by 192.168.10.0/24; 10.20.30.5 infers /24.
    assert suggest_networks_from_profile(profile) == ["192.168.10.0/24", "10.20.30.0/24"]


def test_rob_gives_one_computer_address_and_picks_whole_group(tmp_path):
    r = RobScope(
        tmp_path,
        answers=[
            "car-wash",  # network name
            "not sure",  # asks for help first
            "192.168.1.15",  # example computer address
            "1",  # whole group 192.168.1.0/24
            "till.local",  # named computer
            "done",
            "yes",  # confirm save
        ],
    )
    res = r.run()
    assert res.saved is True
    assert res.name == "car-wash"
    assert res.networks == ("192.168.1.0/24",)
    assert res.hosts == ("till.local",)

    loaded = load_scope(r.scope_path)
    assert loaded.name == "car-wash"
    assert loaded.allows("192.168.1.50")
    assert loaded.allows("till.local")
    assert not loaded.allows("10.0.0.1")

    mode = stat.S_IMODE(r.scope_path.stat().st_mode)
    assert mode == 0o600
    assert "four numbers separated by dots" in r.text
    assert_no_jargon(r.text)


def test_single_computer_choice_creates_slash_32(tmp_path):
    r = RobScope(
        tmp_path,
        answers=["", "192.168.1.15", "2", "done", "yes"],
    )
    res = r.run()
    assert res.saved is True
    assert res.name == "my-network"
    assert res.networks == ("192.168.1.15/32",)
    loaded = load_scope(r.scope_path)
    assert loaded.allows("192.168.1.15")
    assert not loaded.allows("192.168.1.16")
    assert_no_jargon(r.text)


def test_shorthand_and_normalization_and_dedupe(tmp_path):
    r = RobScope(
        tmp_path,
        answers=[
            "lab",
            "192.168.5.*",
            "192.168.5",  # duplicate -> noted calmly
            "10.0.2.7/24",  # host bits normalized to 10.0.2.0/24
            "done",
            "yes",
        ],
    )
    res = r.run()
    assert res.saved is True
    assert res.networks == ("192.168.5.0/24", "10.0.2.0/24")
    assert "already on the list" in r.text
    assert "rounded 10.0.2.7/24" in r.text
    assert_no_jargon(r.text)


def test_rejects_too_broad_and_wildcards_then_recovers(tmp_path):
    r = RobScope(
        tmp_path,
        answers=[
            "office",
            "0.0.0.0/0",  # too broad
            "10.0.0.0/8",  # too broad
            "*.office.local",  # wildcard hostname
            "999.999.999",  # bad shorthand
            "192.168.2.0/24",  # valid
            "done",
            "yes",
        ],
    )
    res = r.run()
    assert res.saved is True
    assert res.networks == ("192.168.2.0/24",)
    assert "safety guardrail" in r.text
    assert "Wildcards like '*' aren't allowed" in r.text
    assert_no_jargon(r.text)


def test_profile_suggestions_and_off_limits_reminder(tmp_path):
    profile = _sample_profile()
    r = RobScope(
        tmp_path,
        profile=profile,
        answers=[
            "",  # accept default "Rob's Car Wash"
            "1",  # pick only 192.168.10.0/24 from suggestions
            "done",
            "yes",
        ],
    )
    res = r.run()
    assert res.saved is True
    assert res.name == "Rob's Car Wash"
    assert res.networks == ("192.168.10.0/24",)
    assert "off-limits" in r.text
    assert "1. 192.168.10.0/24" in r.text
    assert "2. 10.20.30.0/24" in r.text
    assert_no_jargon(r.text)


def test_updating_existing_scope_keep_and_rebuild_show_diff(tmp_path):
    # First build
    r1 = RobScope(tmp_path, answers=["home", "192.168.1.0/24", "done", "yes"])
    r1.run()
    existing = load_scope(r1.scope_path)

    # Keep existing and add a computer
    r2 = RobScope(
        tmp_path,
        existing=existing,
        answers=["yes", "", "proxmox.home", "done", "yes"],
    )
    res2 = r2.run()
    assert res2.saved is True
    assert res2.networks == ("192.168.1.0/24",)
    assert res2.hosts == ("proxmox.home",)
    assert "New on this list: proxmox.home" in r2.text

    # Rebuild fresh -> shows removed item
    existing2 = load_scope(r2.scope_path)
    r3 = RobScope(
        tmp_path,
        existing=existing2,
        answers=["no", "fresh", "10.0.1.0/24", "done", "yes"],
    )
    res3 = r3.run()
    assert res3.saved is True
    assert res3.networks == ("10.0.1.0/24",)
    assert res3.hosts == ()
    assert "Removed from the old list:" in r3.text
    assert_no_jargon(r2.text)
    assert_no_jargon(r3.text)


def test_declining_confirmation_or_quitting_writes_nothing_and_audits(tmp_path):
    r = RobScope(tmp_path, answers=["lab", "192.168.1.0/24", "done", "no"])
    res = r.run()
    assert res.saved is False
    assert res.cancelled is True
    assert not r.scope_path.exists()
    with AuditLog(tmp_path / "audit.db") as log:
        pairs = [(e.action, e.result) for e in log.entries()]
    assert ("scope_enroll", "started") in pairs
    assert ("scope_enroll", "cancelled") in pairs


def test_quit_immediately_writes_nothing(tmp_path):
    r = RobScope(tmp_path, answers=["q"])
    res = r.run()
    assert res.saved is False
    assert res.cancelled is True
    assert not r.scope_path.exists()


# --- the language contract ---------------------------------------------------

BLOCKLIST = [
    "cidr",
    "subnet",
    "netmask",
    "prefixlen",
    "rfc1918",
    "yaml",
    "schema",
    "octet",
    "ipv4",
    "ipv6",
    "tty",
    "idempotent",
    "bootstrap",
    "regex",
]


def assert_no_jargon(text: str) -> None:
    low = text.lower()
    for word in BLOCKLIST:
        assert word not in low, f"jargon in operator text: {word!r}"


def test_scope_wizard_strings_have_no_unexplained_jargon():
    """Every non-docstring string literal in ``scope_wizard.py`` stays jargon-free."""
    path = Path(__file__).parent.parent / "src" / "it_agent" / "enroll" / "scope_wizard.py"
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
    # Exempt internal file-header comment and atomic temp prefix/suffix
    exempt = {
        ".scope-",
        ".tmp",
        "scope_enroll",
        "empty_scope",
    }
    facing = [
        lit
        for lit in literals
        if lit not in docstrings and lit not in exempt and not lit.startswith("# Authorized")
    ]
    assert facing, "expected operator-facing literals"
    for lit in facing:
        low = lit.lower()
        for word in BLOCKLIST:
            assert word not in low, f"jargon in scope wizard string: {word!r} in {lit!r}"
