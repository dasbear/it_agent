import pytest

from it_agent.audit import AuditLog
from it_agent.gate import Gate, Tier, ToolRegistry
from it_agent.scope import parse_scope
from it_agent.tools.builtin import registry as builtin_registry

SCOPE = parse_scope({"version": 1, "networks": ["192.168.1.0/24"]})
IN, OUT = "192.168.1.10", "10.9.9.9"


@pytest.fixture
def audit(tmp_path):
    with AuditLog(tmp_path / "a.db") as a:
        yield a


@pytest.fixture
def calls():
    return []


@pytest.fixture
def gate(audit, calls):
    reg = ToolRegistry()

    @reg.register("look", Tier.OBSERVE)
    def look(target, **kw):
        calls.append(("look", target, kw))
        return "seen"

    @reg.register("change", Tier.PROPOSE)
    def change(target, **kw):
        calls.append(("change", target))
        return "changed"

    @reg.register("restart", Tier.ACT)
    def restart(target, **kw):
        calls.append(("restart", target))
        return "restarted"

    @reg.register("boom", Tier.OBSERVE)
    def boom(target, **kw):
        raise RuntimeError("kaboom")

    return Gate(reg, SCOPE, audit, preapproved={"restart"})


def call(gate, tool, target=IN, reason="because", **kw):
    return gate.call(tool, actor="agent", target=target, reason=reason, **kw)


def results(audit):
    return [e.result for e in audit.entries()]


def test_tier0_in_scope_runs_and_is_audited(gate, audit, calls):
    r = call(gate, "look", port=22)
    assert r.ok and r.value == "seen"
    assert calls == [("look", IN, {"port": 22})]
    assert results(audit) == ["started", "ok"]
    assert audit.verify().ok


def test_unknown_tool_denied(gate, audit):
    r = call(gate, "nope")
    assert r.outcome == "denied" and r.code == "unknown_tool"
    assert results(audit) == ["denied:unknown_tool"]


def test_out_of_scope_denied_and_not_executed(gate, audit, calls):
    r = call(gate, "look", target=OUT)
    assert r.code == "out_of_scope" and calls == []
    assert results(audit) == ["denied:out_of_scope"]


@pytest.mark.parametrize("reason", ["", "   "])
def test_reason_required(gate, calls, reason):
    r = call(gate, "look", reason=reason)
    assert r.code == "no_reason" and calls == []


def test_tier1_needs_approver(gate, calls):
    r = call(gate, "change")
    assert r.code == "approval_required" and calls == []


def test_tier1_self_approval_denied(gate, calls):
    r = call(gate, "change", approved_by="agent")
    assert r.code == "self_approval" and calls == []


def test_tier1_with_human_approval_runs(gate, audit, calls):
    r = call(gate, "change", approved_by="dylan")
    assert r.ok and calls == [("change", IN)]
    assert audit.entries()[-1].details["approved_by"] == "dylan"


def test_tier1_still_checks_scope_even_if_approved(gate, calls):
    r = call(gate, "change", target=OUT, approved_by="dylan")
    assert r.code == "out_of_scope" and calls == []


def test_tier2_preapproved_runs_unattended(gate, calls):
    assert call(gate, "restart").ok
    assert calls == [("restart", IN)]


def test_tier2_not_preapproved_needs_approver(audit, calls):
    reg = ToolRegistry()
    reg.register("restart", Tier.ACT)(lambda target, **kw: calls.append(target))
    g = Gate(reg, SCOPE, audit)  # nothing preapproved
    assert call(g, "restart").code == "approval_required"
    assert call(g, "restart", approved_by="dylan").ok


def test_tool_exception_is_audited_not_raised(gate, audit):
    r = call(gate, "boom")
    assert r.outcome == "error" and r.code == "RuntimeError"
    assert results(audit) == ["started", "error"]
    assert "kaboom" in audit.entries()[-1].details["message"]


def test_audit_failure_prevents_execution(audit, calls):
    reg = ToolRegistry()
    reg.register("look", Tier.OBSERVE)(lambda target, **kw: calls.append(target))
    g = Gate(reg, SCOPE, audit)
    audit.close()  # the audit log can no longer record
    with pytest.raises(Exception):  # noqa: B017
        call(g, "look")
    assert calls == []


def test_long_args_are_clipped_in_audit(gate, audit):
    call(gate, "look", blob="x" * 5000)
    assert len(audit.entries()[0].details["args"]["blob"]) < 600


def test_chain_valid_after_mixed_traffic(gate, audit):
    call(gate, "look")
    call(gate, "look", target=OUT)
    call(gate, "change")
    call(gate, "boom")
    assert audit.verify().ok


def test_duplicate_registration_rejected():
    reg = ToolRegistry()
    reg.register("a", Tier.OBSERVE)(lambda target: None)
    with pytest.raises(ValueError):
        reg.register("a", Tier.OBSERVE)(lambda target: None)


def test_builtin_hello_through_gate(audit):
    g = Gate(builtin_registry, SCOPE, audit)
    r = call(g, "hello")
    assert r.ok and IN in r.value
    assert call(g, "hello", target=OUT).code == "out_of_scope"
