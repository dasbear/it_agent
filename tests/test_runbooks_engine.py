"""Tests for RunbookEngine: propose, dry-run, approve, apply, verify, rollback, and safety rails."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from conftest import scope
from it_agent.audit import AuditLog
from it_agent.connectors.ssh import SshOutput
from it_agent.killswitch import KillSwitch
from it_agent.profile.facts import Fact
from it_agent.profile.models import MaintenanceWindow, OffLimits, Profile
from it_agent.runbooks import (
    RunbookEngine,
    RunbookRefused,
    RunbookStore,
    load_catalog,
)
from it_agent.secrets import EnvSecrets, Secrets


class FakeRunbookSsh:
    """Deterministic SSH runner keyed by exact argv tuple."""

    def __init__(self, responses: dict[tuple[str, ...], SshOutput | list[SshOutput]] | None = None):
        self.responses = dict(responses or {})
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def run(self, *, host, user, port, identity_file, argv, timeout):
        self.calls.append((host, argv))
        entry = self.responses.get(argv)
        if entry is None:
            return SshOutput(0, b"ok\n", b"")
        if isinstance(entry, list):
            return entry.pop(0) if len(entry) > 1 else entry[0]
        return entry


def _make_engine(
    tmp_path: Path,
    *,
    ssh: FakeRunbookSsh | None = None,
    profile: Profile | None = None,
    preapproved: set[str] | None = None,
    killswitch: KillSwitch | None = None,
):
    key_file = tmp_path / "id_test"
    key_file.write_text("dummy-private-key")
    secrets = Secrets({"env": EnvSecrets({"IT_AGENT_SECRET_SSH_KEY": str(key_file)})})
    audit = AuditLog(tmp_path / "audit.db")
    store = RunbookStore(tmp_path / "runbooks.db")
    runner = ssh or FakeRunbookSsh()
    eng = RunbookEngine(
        catalog=load_catalog(),
        store=store,
        scope=scope("192.168.1.0/24"),
        profile=profile or Profile(),
        audit=audit,
        ssh_runner=runner,
        secrets=secrets,
        killswitch=killswitch or KillSwitch(tmp_path / "KILL"),
        preapproved=preapproved or frozenset(),
    )
    return eng, store, audit, runner, key_file


def test_full_propose_dry_run_approve_apply_verify_manual_rollback_cycle(tmp_path):
    ssh = FakeRunbookSsh(
        {
            ("id", "-u", "newops"): SshOutput(1, b"", b"no such user"),
            ("useradd", "--defaults"): SshOutput(0, b"SHELL=/bin/bash\n", b""),
            ("useradd", "--create-home", "--shell", "/bin/bash", "newops"): SshOutput(0, b"", b""),
            ("id", "newops"): SshOutput(0, b"uid=1005(newops)\n", b""),
            ("userdel", "--remove", "newops"): SshOutput(0, b"", b""),
        }
    )
    eng, store, audit, _, key_file = _make_engine(tmp_path, ssh=ssh)
    try:
        # 1. Propose
        plan = eng.propose(
            "add-user",
            target="192.168.1.20",
            params={"user": "newops"},
            reason="onboard lab operator",
            actor="cli:agent",
        )
        assert plan.status == "proposed"
        assert plan.steps[0].argv == ("useradd", "--create-home", "--shell", "/bin/bash", "newops")

        # 2. Dry-run works before approval and does NOT mutate
        dry = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
            dry_run=True,
        )
        assert dry.ok and dry.value.ok is True
        assert dry.value.mode == "dry_run"
        assert store.get_plan(plan.id).status == "proposed"
        assert (
            "192.168.1.20",
            ("useradd", "--create-home", "--shell", "/bin/bash", "newops"),
        ) not in ssh.calls

        # 3. Unapproved live apply is denied by Gate
        denied = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
        )
        assert not denied.ok and denied.code == "approval_required"

        # 4. Approve (separate human approver)
        approved = eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")
        assert approved.status == "approved"
        assert approved.approved_by == "Dylan"

        # 5. Apply + verify
        applied = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
        )
        assert applied.ok and applied.value.ok is True
        assert applied.value.status == "applied"
        assert store.get_plan(plan.id).status == "applied"

        # 6. Manual rollback
        rb = eng.rollback(
            plan.id,
            actor="cli:agent",
            approved_by="Dylan",
            reason="operator requested revert",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
        )
        assert rb.ok and rb.value.ok is True
        assert rb.value.status == "rolled_back"
        assert store.get_plan(plan.id).status == "rolled_back"
        assert len(store.executions_for(plan.id)) == 3

        # Audit log chain verifies cleanly and never leaks the private key path
        assert audit.verify().ok
        for entry in audit.entries():
            assert str(key_file) not in str(entry.details)
    finally:
        store.close()
        audit.close()


def test_precondition_failure_aborts_before_mutation_without_rollback(tmp_path):
    ssh = FakeRunbookSsh(
        {
            ("systemctl", "cat", "ghost"): SshOutput(1, b"", b"No files found for ghost"),
        }
    )
    eng, store, audit, _, _ = _make_engine(tmp_path, ssh=ssh)
    try:
        plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "ghost"},
            reason="restart test",
            actor="cli:agent",
        )
        eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")
        res = eng.apply(plan.id, actor="cli:agent", ssh_user="itagent", ssh_identity="env:SSH_KEY")
        assert res.ok
        ex = res.value
        assert ex.ok is False
        assert ex.status == "failed"
        assert ex.rolled_back is False
        assert "aborted before making any changes" in ex.summary
        # Only precondition ran — never restart or rollback
        assert ssh.calls == [("192.168.1.20", ("systemctl", "cat", "ghost"))]
    finally:
        store.close()
        audit.close()


def test_verify_failure_triggers_automatic_rollback(tmp_path):
    ssh = FakeRunbookSsh(
        {
            ("id", "-u", "bob"): SshOutput(1, b"", b""),
            ("useradd", "--create-home", "--shell", "/bin/bash", "bob"): SshOutput(0, b"", b""),
            ("id", "bob"): SshOutput(1, b"", b"verify failed"),
            ("userdel", "--remove", "bob"): SshOutput(0, b"", b""),
        }
    )
    eng, store, audit, _, _ = _make_engine(tmp_path, ssh=ssh)
    try:
        plan = eng.propose(
            "add-user",
            target="192.168.1.20",
            params={"user": "bob"},
            reason="add bob",
            actor="cli:agent",
        )
        eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")
        res = eng.apply(plan.id, actor="cli:agent", ssh_user="itagent", ssh_identity="env:SSH_KEY")
        assert res.ok
        ex = res.value
        assert ex.ok is False
        assert ex.rolled_back is True
        assert ex.rollback_ok is True
        assert ex.status == "rolled_back"
        assert ("192.168.1.20", ("userdel", "--remove", "bob")) in ssh.calls
    finally:
        store.close()
        audit.close()


def test_step_failure_and_rollback_failure_marks_rollback_failed(tmp_path):
    ssh = FakeRunbookSsh(
        {
            ("systemctl", "cat", "nginx"): SshOutput(0, b"unit ok", b""),
            ("systemctl", "restart", "nginx"): SshOutput(1, b"", b"boom"),
            ("systemctl", "reload-or-restart", "nginx"): SshOutput(1, b"", b"still broken"),
        }
    )
    eng, store, audit, _, _ = _make_engine(tmp_path, ssh=ssh)
    try:
        plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "nginx"},
            reason="restart nginx",
            actor="cli:agent",
        )
        eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")
        res = eng.apply(plan.id, actor="cli:agent", ssh_user="itagent", ssh_identity="env:SSH_KEY")
        assert res.ok
        assert res.value.status == "rollback_failed"
        assert res.value.rollback_ok is False
    finally:
        store.close()
        audit.close()


def test_preapproved_tier2_runbook_runs_unattended_through_gate(tmp_path):
    eng, store, audit, _, _ = _make_engine(tmp_path, preapproved={"restart-service"})
    try:
        plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "nginx"},
            reason="auto-restart hung nginx",
            actor="cli:agent",
        )
        assert plan.preapproved is True
        # No separate approve() call required for pre-approved Tier 2!
        res = eng.apply(plan.id, actor="cli:agent", ssh_user="itagent", ssh_identity="env:SSH_KEY")
        assert res.ok and res.value.ok is True
        assert res.value.status == "applied"
    finally:
        store.close()
        audit.close()


def test_maintenance_window_blocks_non_urgent_apply_and_allows_urgent_or_dry_run(tmp_path):
    p = Profile()
    p.ops.maintenance_windows = [
        MaintenanceWindow(id="sun", days=["sun"], start="02:00", end="04:00", timezone="UTC")
    ]
    tuesday = datetime(2026, 12, 1, 15, 0, tzinfo=UTC)
    sunday_in = datetime(2026, 12, 6, 2, 30, tzinfo=UTC)
    eng, store, audit, _, _ = _make_engine(tmp_path, profile=p)
    try:
        # Plan proposed outside window records warning
        plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "nginx"},
            reason="restart nginx",
            actor="cli:agent",
            now=tuesday,
        )
        assert plan.window_check.allowed is False
        eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")

        # Dry-run succeeds even outside window
        dry = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
            dry_run=True,
            now=tuesday,
        )
        assert dry.ok and dry.value.ok is True

        # Live apply outside window is refused
        blocked = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
            now=tuesday,
        )
        assert not blocked.ok and blocked.code == "RunbookRefused"
        assert "outside configured maintenance windows" in blocked.message

        # Live apply inside the Sunday window succeeds
        allowed = eng.apply(
            plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
            now=sunday_in,
        )
        assert allowed.ok and allowed.value.ok is True

        # Urgent plan applies immediately outside window
        urgent_plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "nginx"},
            reason="emergency outage",
            actor="cli:agent",
            urgent=True,
            now=tuesday,
        )
        eng.approve(urgent_plan.id, approved_by="Dylan", actor="cli:agent")
        urgent_res = eng.apply(
            urgent_plan.id,
            actor="cli:agent",
            ssh_user="itagent",
            ssh_identity="env:SSH_KEY",
            now=tuesday,
        )
        assert urgent_res.ok and urgent_res.value.ok is True
    finally:
        store.close()
        audit.close()


def test_safety_rails_scope_off_limits_self_approval_and_kill_switch(tmp_path):
    p = Profile()
    p.ops.off_limits = [
        OffLimits(
            id="pos",
            target=Fact(value="192.168.1.99", source="interview", confidence="stated"),
        )
    ]
    ks = KillSwitch(tmp_path / "KILL")
    eng, store, audit, _, _ = _make_engine(tmp_path, profile=p, killswitch=ks)
    try:
        # Out of scope refused
        with pytest.raises(RunbookRefused, match="outside the authorized scope"):
            eng.propose(
                "restart-service",
                target="10.9.9.9",
                params={"service": "nginx"},
                reason="test",
                actor="cli:agent",
            )

        # Off-limits refused
        with pytest.raises(RunbookRefused, match="off-limits"):
            eng.propose(
                "restart-service",
                target="192.168.1.99",
                params={"service": "nginx"},
                reason="test",
                actor="cli:agent",
            )

        plan = eng.propose(
            "restart-service",
            target="192.168.1.20",
            params={"service": "nginx"},
            reason="test",
            actor="cli:agent",
        )
        # Self-approval refused
        with pytest.raises(RunbookRefused, match="cannot approve their own"):
            eng.approve(plan.id, approved_by="cli:agent", actor="cli:agent")

        # Kill switch blocks approve and apply
        ks.engage("cli:dylan", "freeze")
        with pytest.raises(RunbookRefused, match="kill switch"):
            eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")

        ks.release()
        eng.approve(plan.id, approved_by="Dylan", actor="cli:agent")

        ks.engage("cli:dylan", "freeze before apply")
        denied = eng.apply(
            plan.id, actor="cli:agent", ssh_user="itagent", ssh_identity="env:SSH_KEY"
        )
        assert not denied.ok and denied.code == "kill_switch"
    finally:
        store.close()
        audit.close()
