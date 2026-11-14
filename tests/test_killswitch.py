import json

import pytest

from it_agent.audit import AuditLog
from it_agent.gate import Gate, Tier, ToolRegistry
from it_agent.killswitch import KillSwitch
from it_agent.scope import parse_scope

SCOPE = parse_scope({"version": 1, "networks": ["192.168.1.0/24"]})
IN = "192.168.1.10"


def test_engage_release_cycle(tmp_path):
    ks = KillSwitch(tmp_path / "state" / "KILL")
    assert not ks.engaged() and ks.info() is None
    assert ks.engage("dylan", "weird traffic")
    assert ks.engaged()
    assert ks.info()["by"] == "dylan" and ks.info()["reason"] == "weird traffic"
    assert not ks.engage("someone", "again")  # original kept
    assert ks.info()["by"] == "dylan"
    assert ks.release()
    assert not ks.engaged()
    assert not ks.release()


def test_hand_made_empty_flag_file_engages(tmp_path):
    p = tmp_path / "KILL"
    p.touch()
    ks = KillSwitch(p)
    assert ks.engaged() and ks.info() == {}


def test_garbage_flag_file_still_engaged(tmp_path):
    p = tmp_path / "KILL"
    p.write_text("{not json")
    assert KillSwitch(p).engaged()
    p.write_text(json.dumps([1, 2]))
    assert KillSwitch(p).info() == {}


def test_fail_safe_when_state_unreadable(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    # parent "directory" is a file -> NotADirectoryError, not FileNotFoundError
    assert KillSwitch(blocker / "KILL").engaged()


@pytest.fixture
def setup(tmp_path):
    calls = []
    reg = ToolRegistry()
    reg.register("look", Tier.OBSERVE)(lambda target, **kw: calls.append("look") or "seen")
    reg.register("change", Tier.PROPOSE)(lambda target, **kw: calls.append("change") or "done")
    reg.register("restart", Tier.ACT)(lambda target, **kw: calls.append("restart") or "done")
    audit = AuditLog(tmp_path / "a.db")
    ks = KillSwitch(tmp_path / "KILL")
    gate = Gate(reg, SCOPE, audit, preapproved={"restart"}, killswitch=ks)
    yield gate, ks, calls, audit
    audit.close()


def go(gate, tool, **kw):
    return gate.call(tool, actor="agent", target=IN, reason="r", **kw)


def test_kill_switch_freezes_tier1_and_2_but_not_observe(setup):
    gate, ks, calls, audit = setup
    ks.engage("dylan", "test")
    assert go(gate, "look").ok
    assert go(gate, "change", approved_by="dylan").code == "kill_switch"
    assert go(gate, "restart").code == "kill_switch"  # even though preapproved
    assert calls == ["look"]
    assert audit.verify().ok
    assert audit.entries()[-1].result == "denied:kill_switch"


def test_release_resumes(setup):
    gate, ks, calls, _ = setup
    ks.engage("dylan", "test")
    assert go(gate, "restart").code == "kill_switch"
    ks.release()
    assert go(gate, "restart").ok
    assert calls == ["restart"]


def test_gate_without_killswitch_unchanged(tmp_path):
    reg = ToolRegistry()
    reg.register("restart", Tier.ACT)(lambda target, **kw: "x")
    with AuditLog(tmp_path / "a.db") as a:
        assert go(Gate(reg, SCOPE, a, preapproved={"restart"}), "restart").ok
