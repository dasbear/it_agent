"""Runbook execution engine: propose -> approve -> execute -> verify -> rollback.

Every state-changing execution runs through ``Gate`` (which enforces scope,
kill switch, tier approval, and write-ahead audit logging) and additionally
enforces profile off-limits exclusions and maintenance windows.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.connectors.ssh import (
    SshError,
    SshRunner,
    parse_port,
    parse_target,
    parse_user,
)
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.gate import Gate, GateResult, Tier, ToolRegistry
from it_agent.killswitch import KillSwitch
from it_agent.profile.models import Profile
from it_agent.runbooks.blast_radius import estimate_blast_radius
from it_agent.runbooks.model import (
    ChangePlan,
    ExecutionResult,
    PlanStatus,
    ResolvedStep,
    Runbook,
    RunbookError,
    RunbookRefused,
    StepResult,
)
from it_agent.runbooks.store import RunbookStore
from it_agent.runbooks.windows import check_maintenance_window
from it_agent.scope import Scope
from it_agent.secrets import SecretError, Secrets

_MAX_OUTPUT_CHARS = 4000
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _iso(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    return ts.astimezone(UTC).isoformat(timespec="seconds")


def _clean_output(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    text = _CONTROL.sub("?", text).strip()
    if len(text) > _MAX_OUTPUT_CHARS:
        return text[:_MAX_OUTPUT_CHARS] + "\n…(truncated)"
    return text


def _check_exclusions(
    exclusions: Exclusions,
    target: str,
    profile: Profile | None = None,
    *,
    allow_unresolved: bool = False,
) -> None:
    if exclusions.unresolved and not allow_unresolved:
        names = ", ".join(exclusions.unresolved)
        raise RunbookRefused(
            f"profile has unresolved off-limits entries ({names}); refusing to act on {target} "
            "(resolve them in the profile or pass --allow-unresolved)"
        )
    try:
        ipaddress.ip_address(target)
    except ValueError:
        if profile is not None:
            needle = target.strip().lower()
            for item in profile.ops.off_limits:
                if item.id.lower() == needle:
                    raise RunbookRefused(
                        f"target {target!r} is marked off-limits in the network profile"
                    ) from None
                if item.target.known and str(item.target.value).strip().lower() == needle:
                    raise RunbookRefused(
                        f"target {target!r} is marked off-limits in the network profile"
                    ) from None
    else:
        if exclusions.covers(target):
            raise RunbookRefused(f"target {target!r} is marked off-limits in the network profile")


def _resolve_key_file(secrets: Secrets, handle: str) -> str:
    resolved = secrets.resolve(handle)
    path = Path(resolved).expanduser()
    if not path.is_file():
        raise SecretError(f"SSH key file for handle {handle!r} does not exist")
    return str(path)


@dataclass
class RunbookEngine:
    """Orchestrates planning, approval, dry-run, apply, verify, and rollback."""

    catalog: Mapping[str, Runbook]
    store: RunbookStore
    scope: Scope
    profile: Profile
    audit: AuditLog
    ssh_runner: SshRunner
    secrets: Secrets
    killswitch: KillSwitch | None = None
    inventory: Inventory | None = None
    preapproved: Collection[str] = field(default_factory=frozenset)
    exclusions: Exclusions | None = None

    def _exclusions(self) -> Exclusions:
        return (
            self.exclusions
            if self.exclusions is not None
            else Exclusions.from_profile(self.profile)
        )

    def _run_step(
        self,
        *,
        phase: str,
        step: ResolvedStep,
        argv: tuple[str, ...],
        host: str,
        user: str,
        port: int,
        identity_file: str,
        expect_rc: tuple[int, ...] = (0,),
    ) -> StepResult:
        try:
            out = self.ssh_runner.run(
                host=host,
                user=user,
                port=port,
                identity_file=identity_file,
                argv=argv,
                timeout=step.timeout,
            )
        except SshError as e:
            return StepResult(
                phase=phase,  # type: ignore[arg-type]
                step_id=step.id,
                description=step.description,
                argv=argv,
                ok=False,
                returncode=None,
                error=str(e),
            )
        ok = out.returncode in expect_rc
        return StepResult(
            phase=phase,  # type: ignore[arg-type]
            step_id=step.id,
            description=step.description,
            argv=argv,
            ok=ok,
            returncode=out.returncode,
            stdout=_clean_output(out.stdout),
            stderr=_clean_output(out.stderr),
            error="" if ok else f"exit code {out.returncode} (expected {list(expect_rc)})",
        )

    def propose(
        self,
        runbook_id: str,
        *,
        target: str,
        params: Mapping[str, str],
        reason: str,
        actor: str,
        urgent: bool = False,
        allow_unresolved: bool = False,
        now: datetime | None = None,
    ) -> ChangePlan:
        """Create and persist a staged change plan with blast radius & window check."""
        rb = self.catalog.get(runbook_id)
        if rb is None:
            raise RunbookError(f"unknown runbook: {runbook_id!r}")
        if not reason or not reason.strip():
            raise RunbookRefused("a reason is required to propose a change plan")
        clean_target = parse_target(target)
        if not self.scope.allows(clean_target):
            self.audit.append(
                actor=actor,
                action=f"runbook.propose:{rb.id}",
                tier=0,
                target=clean_target,
                reason=reason,
                result="denied:out_of_scope",
                details={"message": f"target {clean_target!r} is outside authorized scope"},
            )
            raise RunbookRefused(f"target {clean_target!r} is outside the authorized scope")
        _check_exclusions(
            self._exclusions(), clean_target, self.profile, allow_unresolved=allow_unresolved
        )

        resolved_params = rb.resolve_params(params)
        ts = now if now is not None else datetime.now(UTC)
        blast = estimate_blast_radius(
            clean_target, self.profile, runbook_risk=rb.risk, inventory=self.inventory
        )
        win = check_maintenance_window(
            self.profile,
            now=ts,
            urgent=urgent,
            respects_window=rb.respects_maintenance_window,
        )

        def render_steps(steps: tuple) -> tuple[ResolvedStep, ...]:
            return tuple(
                ResolvedStep(
                    id=s.id,
                    description=s.description,
                    argv=s.render(resolved_params),
                    expect_rc=s.expect_rc,
                    timeout=s.timeout,
                    dry_run_argv=s.render_dry_run(resolved_params),
                )
                for s in steps
            )

        is_preapproved = rb.tier == Tier.ACT and rb.id in self.preapproved
        draft = ChangePlan(
            id=0,
            runbook_id=rb.id,
            runbook_title=rb.title,
            target=clean_target,
            params=resolved_params,
            reason=reason.strip(),
            tier=rb.tier,
            risk=rb.risk,
            status="proposed",
            proposed_by=actor,
            proposed_at=_iso(ts),
            urgent=urgent,
            preapproved=is_preapproved,
            blast_radius=blast,
            window_check=win,
            preconditions=render_steps(rb.preconditions),
            steps=render_steps(rb.steps),
            verify=render_steps(rb.verify),
            rollback=render_steps(rb.rollback),
        )
        saved = self.store.create_plan(draft)
        self.audit.append(
            actor=actor,
            action=f"runbook.propose:{rb.id}",
            tier=0,
            target=clean_target,
            reason=reason.strip(),
            result="ok",
            details={
                "plan_id": saved.id,
                "params": resolved_params,
                "blast_level": blast.level,
                "urgent": urgent,
                "preapproved": is_preapproved,
                "window_allowed": win.allowed,
            },
        )
        return saved

    def approve(
        self,
        plan_id: int,
        *,
        approved_by: str,
        actor: str,
        reason: str = "operator approved change plan",
        now: datetime | None = None,
    ) -> ChangePlan:
        """Approve a proposed change plan (separate approver, blocked by kill switch)."""
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise RunbookError(f"no change plan with id {plan_id}")
        if self.killswitch and self.killswitch.engaged():
            self.audit.append(
                actor=actor,
                action=f"runbook.approve:{plan.runbook_id}",
                tier=1,
                target=plan.target,
                reason=reason,
                result="denied:kill_switch",
                details={"plan_id": plan_id, "approved_by": approved_by},
            )
            raise RunbookRefused("kill switch is engaged: approvals and changes are frozen")
        if plan.status != "proposed":
            raise RunbookRefused(
                f"plan {plan_id} has status {plan.status!r} and cannot be approved"
            )
        approver = approved_by.strip()
        if not approver:
            raise RunbookRefused("an approver name is required")
        if approver == plan.proposed_by or approver == actor:
            self.audit.append(
                actor=actor,
                action=f"runbook.approve:{plan.runbook_id}",
                tier=1,
                target=plan.target,
                reason=reason,
                result="denied:self_approval",
                details={"plan_id": plan_id, "approved_by": approver},
            )
            raise RunbookRefused("the proposer/actor cannot approve their own change plan")

        ts = now if now is not None else datetime.now(UTC)
        updated = self.store.mark_approved(plan_id, approved_by=approver, approved_at=_iso(ts))
        self.audit.append(
            actor=actor,
            action=f"runbook.approve:{plan.runbook_id}",
            tier=1,
            target=plan.target,
            reason=reason,
            result="ok",
            details={"plan_id": plan_id, "approved_by": approver},
        )
        return updated

    def reject(
        self,
        plan_id: int,
        *,
        actor: str,
        reason: str,
    ) -> ChangePlan:
        """Reject a proposed or approved change plan."""
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise RunbookError(f"no change plan with id {plan_id}")
        if plan.status not in ("proposed", "approved"):
            raise RunbookRefused(
                f"plan {plan_id} has status {plan.status!r} and cannot be rejected"
            )
        if not reason or not reason.strip():
            raise RunbookRefused("a reason is required to reject a change plan")
        updated = self.store.mark_rejected(
            plan_id, rejected_by=actor, rejected_reason=reason.strip()
        )
        self.audit.append(
            actor=actor,
            action=f"runbook.reject:{plan.runbook_id}",
            tier=0,
            target=plan.target,
            reason=reason.strip(),
            result="ok",
            details={"plan_id": plan_id},
        )
        return updated

    def apply(
        self,
        plan_id: int,
        *,
        actor: str,
        ssh_user: str,
        ssh_identity: str,
        port: int = 22,
        dry_run: bool = False,
        auto_rollback: bool = True,
        allow_unresolved: bool = False,
        now: datetime | None = None,
    ) -> GateResult:
        """Execute a change plan (or dry-run it) strictly through ``Gate``."""
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise RunbookError(f"no change plan with id {plan_id}")
        clean_user = parse_user(ssh_user)
        clean_port = parse_port(port)
        rb = self.catalog.get(plan.runbook_id)
        respects_window = rb.respects_maintenance_window if rb is not None else True

        ts = now if now is not None else datetime.now(UTC)

        # Validate plan readiness before dispatching to Gate (or let Gate deny approval/scope/kill)
        if dry_run:
            if plan.status == "rejected":
                raise RunbookRefused(f"plan {plan_id} was rejected")
        else:
            is_preapproved = plan.tier == Tier.ACT and plan.runbook_id in self.preapproved
            if plan.status == "rejected":
                raise RunbookRefused(f"plan {plan_id} was rejected")
            if plan.status in ("applied", "rolled_back"):
                raise RunbookRefused(f"plan {plan_id} already finished with status {plan.status!r}")
            if plan.status == "proposed" and not is_preapproved:
                # Let Gate emit the canonical audited approval_required denial.
                pass
            elif plan.status not in ("approved", "proposed"):
                raise RunbookRefused(
                    f"plan {plan_id} has status {plan.status!r} and cannot be applied"
                )

        reg = ToolRegistry()
        tool_name = (
            f"runbook_dry_run:{plan.runbook_id}" if dry_run else f"runbook_apply:{plan.runbook_id}"
        )
        tool_tier = Tier.OBSERVE if dry_run else plan.tier
        gate_preapproved = (
            {f"runbook_apply:{rid}" for rid in self.preapproved} if not dry_run else frozenset()
        )

        def _execute(target: str, **_: object) -> ExecutionResult:
            _check_exclusions(
                self._exclusions(), target, self.profile, allow_unresolved=allow_unresolved
            )
            if not dry_run:
                win = check_maintenance_window(
                    self.profile,
                    now=ts,
                    urgent=plan.urgent,
                    respects_window=respects_window,
                )
                if not win.allowed:
                    raise RunbookRefused(win.reason)

            key_file = _resolve_key_file(self.secrets, ssh_identity)
            started_at = _iso(ts)
            results: list[StepResult] = []

            if dry_run:
                return self._run_dry(
                    plan=plan,
                    host=target,
                    user=clean_user,
                    port=clean_port,
                    key_file=key_file,
                    actor=actor,
                    started_at=started_at,
                )

            # 1. Preconditions (read-only; abort before mutation if any fail)
            for step in plan.preconditions:
                sr = self._run_step(
                    phase="precondition",
                    step=step,
                    argv=step.argv,
                    host=target,
                    user=clean_user,
                    port=clean_port,
                    identity_file=key_file,
                    expect_rc=step.expect_rc,
                )
                results.append(sr)
                if not sr.ok:
                    exec_res = ExecutionResult(
                        plan_id=plan.id,
                        runbook_id=plan.runbook_id,
                        target=target,
                        mode="apply",
                        ok=False,
                        status="failed",
                        started_at=started_at,
                        finished_at=_iso(datetime.now(UTC)),
                        actor=actor,
                        rolled_back=False,
                        summary=(
                            f"precondition '{step.id}' failed ({sr.error}); "
                            "aborted before making any changes"
                        ),
                        steps=tuple(results),
                    )
                    self.store.record_execution(exec_res, update_status=True)
                    return exec_res

            # 2. Steps (mutating)
            failed_reason = ""
            for step in plan.steps:
                sr = self._run_step(
                    phase="step",
                    step=step,
                    argv=step.argv,
                    host=target,
                    user=clean_user,
                    port=clean_port,
                    identity_file=key_file,
                    expect_rc=step.expect_rc,
                )
                results.append(sr)
                if not sr.ok:
                    failed_reason = f"step '{step.id}' failed ({sr.error})"
                    break

            # 3. Verify (only if all steps succeeded)
            if not failed_reason:
                for step in plan.verify:
                    sr = self._run_step(
                        phase="verify",
                        step=step,
                        argv=step.argv,
                        host=target,
                        user=clean_user,
                        port=clean_port,
                        identity_file=key_file,
                        expect_rc=step.expect_rc,
                    )
                    results.append(sr)
                    if not sr.ok:
                        failed_reason = f"verification '{step.id}' failed ({sr.error})"
                        break

            # 4. Success or automatic rollback
            if not failed_reason:
                exec_res = ExecutionResult(
                    plan_id=plan.id,
                    runbook_id=plan.runbook_id,
                    target=target,
                    mode="apply",
                    ok=True,
                    status="applied",
                    started_at=started_at,
                    finished_at=_iso(datetime.now(UTC)),
                    actor=actor,
                    rolled_back=False,
                    summary=f"applied and verified {plan.runbook_id} on {target}",
                    steps=tuple(results),
                )
                self.store.record_execution(exec_res, update_status=True)
                return exec_res

            rolled_back = False
            rollback_ok: bool | None = None
            status: PlanStatus = "failed"
            summary = failed_reason
            if auto_rollback and plan.rollback:
                rolled_back = True
                rollback_ok = True
                for rb_step in plan.rollback:
                    rbs = self._run_step(
                        phase="rollback",
                        step=rb_step,
                        argv=rb_step.argv,
                        host=target,
                        user=clean_user,
                        port=clean_port,
                        identity_file=key_file,
                        expect_rc=rb_step.expect_rc,
                    )
                    results.append(rbs)
                    if not rbs.ok:
                        rollback_ok = False
                if rollback_ok:
                    status = "rolled_back"
                    summary = f"{failed_reason}; automatic rollback succeeded"
                else:
                    status = "rollback_failed"
                    summary = f"{failed_reason}; automatic rollback FAILED — manual check required"

            exec_res = ExecutionResult(
                plan_id=plan.id,
                runbook_id=plan.runbook_id,
                target=target,
                mode="apply",
                ok=False,
                status=status,
                started_at=started_at,
                finished_at=_iso(datetime.now(UTC)),
                actor=actor,
                rolled_back=rolled_back,
                rollback_ok=rollback_ok,
                summary=summary,
                steps=tuple(results),
            )
            self.store.record_execution(exec_res, update_status=True)
            return exec_res

        reg.register(tool_name, tool_tier, f"Execute runbook {plan.runbook_id}")(_execute)
        gate = Gate(
            reg,
            self.scope,
            self.audit,
            preapproved=gate_preapproved,
            killswitch=self.killswitch,
        )
        return gate.call(
            tool_name,
            actor=actor,
            target=plan.target,
            reason=plan.reason,
            approved_by=None if dry_run else plan.approved_by,
            plan_id=plan.id,
            dry_run=dry_run,
            ssh_user=clean_user,
            ssh_identity=ssh_identity,
        )

    def _run_dry(
        self,
        *,
        plan: ChangePlan,
        host: str,
        user: str,
        port: int,
        key_file: str,
        actor: str,
        started_at: str,
    ) -> ExecutionResult:
        results: list[StepResult] = []
        all_ok = True
        for step in plan.preconditions:
            sr = self._run_step(
                phase="precondition",
                step=step,
                argv=step.argv,
                host=host,
                user=user,
                port=port,
                identity_file=key_file,
                expect_rc=step.expect_rc,
            )
            results.append(sr)
            if not sr.ok:
                all_ok = False

        for step in plan.steps:
            if step.dry_run_argv is not None:
                sr = self._run_step(
                    phase="dry_run",
                    step=step,
                    argv=step.dry_run_argv,
                    host=host,
                    user=user,
                    port=port,
                    identity_file=key_file,
                    expect_rc=(0,),
                )
                results.append(sr)
                if not sr.ok:
                    all_ok = False
            else:
                results.append(
                    StepResult(
                        phase="dry_run",
                        step_id=step.id,
                        description=step.description,
                        argv=step.argv,
                        ok=True,
                        returncode=0,
                        stdout="would run: " + " ".join(step.argv),
                        simulated=True,
                    )
                )

        summary = (
            f"dry-run passed for plan {plan.id} ({plan.runbook_id} on {host})"
            if all_ok
            else f"dry-run found issues for plan {plan.id} ({plan.runbook_id} on {host})"
        )
        exec_res = ExecutionResult(
            plan_id=plan.id,
            runbook_id=plan.runbook_id,
            target=host,
            mode="dry_run",
            ok=all_ok,
            status=plan.status,
            started_at=started_at,
            finished_at=_iso(datetime.now(UTC)),
            actor=actor,
            summary=summary,
            steps=tuple(results),
        )
        self.store.record_execution(exec_res, update_status=False)
        return exec_res

    def rollback(
        self,
        plan_id: int,
        *,
        actor: str,
        approved_by: str | None,
        reason: str,
        ssh_user: str,
        ssh_identity: str,
        port: int = 22,
        allow_unresolved: bool = False,
        now: datetime | None = None,
    ) -> GateResult:
        """Manually execute a plan's rollback steps through ``Gate`` (Tier 1)."""
        plan = self.store.get_plan(plan_id)
        if plan is None:
            raise RunbookError(f"no change plan with id {plan_id}")
        if plan.status not in ("applied", "failed", "rollback_failed"):
            raise RunbookRefused(
                f"plan {plan_id} has status {plan.status!r}; "
                "only applied or failed plans can be rolled back"
            )
        if not plan.rollback:
            raise RunbookRefused(f"plan {plan_id} ({plan.runbook_id}) defines no rollback steps")

        clean_user = parse_user(ssh_user)
        clean_port = parse_port(port)
        ts = now if now is not None else datetime.now(UTC)

        reg = ToolRegistry()
        tool_name = f"runbook_rollback:{plan.runbook_id}"

        def _execute_rollback(target: str, **_: object) -> ExecutionResult:
            _check_exclusions(
                self._exclusions(), target, self.profile, allow_unresolved=allow_unresolved
            )
            key_file = _resolve_key_file(self.secrets, ssh_identity)
            started_at = _iso(ts)
            results: list[StepResult] = []
            ok = True
            for rb_step in plan.rollback:
                sr = self._run_step(
                    phase="rollback",
                    step=rb_step,
                    argv=rb_step.argv,
                    host=target,
                    user=clean_user,
                    port=clean_port,
                    identity_file=key_file,
                    expect_rc=rb_step.expect_rc,
                )
                results.append(sr)
                if not sr.ok:
                    ok = False
            status: PlanStatus = "rolled_back" if ok else "rollback_failed"
            summary = (
                f"rollback succeeded for plan {plan.id} ({plan.runbook_id} on {target})"
                if ok
                else f"rollback FAILED for plan {plan.id} ({plan.runbook_id} on {target})"
            )
            exec_res = ExecutionResult(
                plan_id=plan.id,
                runbook_id=plan.runbook_id,
                target=target,
                mode="rollback",
                ok=ok,
                status=status,
                started_at=started_at,
                finished_at=_iso(datetime.now(UTC)),
                actor=actor,
                rolled_back=True,
                rollback_ok=ok,
                summary=summary,
                steps=tuple(results),
            )
            self.store.record_execution(exec_res, update_status=True)
            return exec_res

        reg.register(tool_name, Tier.PROPOSE, f"Rollback runbook {plan.runbook_id}")(
            _execute_rollback
        )
        gate = Gate(reg, self.scope, self.audit, killswitch=self.killswitch)
        return gate.call(
            tool_name,
            actor=actor,
            target=plan.target,
            reason=reason,
            approved_by=approved_by,
            plan_id=plan.id,
            ssh_user=clean_user,
            ssh_identity=ssh_identity,
        )
