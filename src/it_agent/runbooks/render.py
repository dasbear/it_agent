"""Human-readable and JSON rendering for runbooks, change plans, and executions."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping, Sequence

from it_agent.report.render import clean
from it_agent.runbooks.model import ChangePlan, ExecutionResult, ResolvedStep, Runbook


def render_catalog(catalog: Mapping[str, Runbook], preapproved: Collection[str] = ()) -> str:
    lines = ["ID\tTIER\tRISK\tPREAPPROVED\tTITLE"]
    for rid in sorted(catalog):
        rb = catalog[rid]
        pre = "yes" if rid in preapproved else "no"
        lines.append(f"{rb.id}\ttier {int(rb.tier)}\t{rb.risk}\t{pre}\t{clean(rb.title)}")
    return "\n".join(lines)


def render_runbook(rb: Runbook, *, preapproved: bool = False) -> str:
    tier_label = "act/pre-approvable" if int(rb.tier) == 2 else "propose/approval required"
    lines = [
        f"Runbook: {rb.id} — {clean(rb.title)}",
        f"Tier: {int(rb.tier)} ({tier_label})" + (" [PRE-APPROVED]" if preapproved else ""),
        f"Risk: {rb.risk}",
        f"Trigger: {clean(rb.trigger)}",
        f"Description: {clean(rb.description)}",
    ]
    if rb.params:
        lines.append("Parameters:")
        for p in rb.params:
            req = "required" if p.required and p.default is None else f"default={p.default}"
            lines.append(f"  - {p.name} ({p.kind}, {req}): {clean(p.description)}")
    for label, steps in (
        ("Preconditions", rb.preconditions),
        ("Steps", rb.steps),
        ("Verify", rb.verify),
        ("Rollback", rb.rollback),
    ):
        lines.append(f"{label}:")
        if not steps:
            lines.append("  (none)")
        for s in steps:
            lines.append(f"  - {s.id}: {clean(s.description)}")
            lines.append(f"      cmd: {' '.join(s.argv_template)}")
            if s.dry_run_argv_template:
                lines.append(f"      dry-run: {' '.join(s.dry_run_argv_template)}")
    return "\n".join(lines)


def _render_resolved_section(label: str, steps: Sequence[ResolvedStep]) -> list[str]:
    lines = [f"{label}:"]
    if not steps:
        lines.append("  (none)")
        return lines
    for s in steps:
        lines.append(f"  - {s.id}: {clean(s.description)}")
        lines.append(f"      cmd: {' '.join(s.argv)}")
        if s.dry_run_argv:
            lines.append(f"      dry-run: {' '.join(s.dry_run_argv)}")
    return lines


def render_plan(plan: ChangePlan, executions: Sequence[ExecutionResult] = ()) -> str:
    lines = [
        f"Plan #{plan.id}: {plan.runbook_id} ({clean(plan.runbook_title)}) on {clean(plan.target)}",
        f"Status: {plan.status}"
        + (" [PRE-APPROVED Tier 2]" if plan.preapproved else "")
        + (" [URGENT]" if plan.urgent else ""),
        f"Tier: {int(plan.tier)}  Risk: {plan.risk}  Blast radius: {plan.blast_radius.level}",
        f"Proposed: {plan.proposed_at} by {clean(plan.proposed_by)}",
        f"Reason: {clean(plan.reason)}",
    ]
    if plan.approved_by:
        lines.append(f"Approved: {plan.approved_at} by {clean(plan.approved_by)}")
    if plan.rejected_by:
        lines.append(f"Rejected by {clean(plan.rejected_by)}: {clean(plan.rejected_reason or '-')}")
    if plan.params:
        kv = ", ".join(f"{k}={clean(v)}" for k, v in sorted(plan.params.items()))
        lines.append(f"Params: {kv}")
    lines.append(f"Blast radius: {clean(plan.blast_radius.summary)}")
    lines.append(f"Maintenance window: {clean(plan.window_check.reason)}")

    lines.extend(_render_resolved_section("Preconditions", plan.preconditions))
    lines.extend(_render_resolved_section("Steps", plan.steps))
    lines.extend(_render_resolved_section("Verify", plan.verify))
    lines.extend(_render_resolved_section("Rollback", plan.rollback))

    if plan.last_summary:
        lines.append(f"Last run: {clean(plan.last_summary)}")
    if executions:
        lines.append(f"Execution history ({len(executions)} run(s)):")
        for ex in executions:
            outcome = "OK" if ex.ok else "FAIL"
            lines.append(
                f"  - [{ex.mode}] {outcome} ({ex.status}) at {ex.finished_at} "
                f"by {clean(ex.actor)}: {clean(ex.summary)}"
            )

    apply_cmd = (
        f"it-agent runbook apply {plan.id} --ssh-user <user> --ssh-identity <handle> [--dry-run]"
    )
    if plan.status == "proposed":
        if plan.preapproved:
            lines.append(f"next: {apply_cmd}")
        else:
            lines.append(
                f"next: it-agent runbook approve {plan.id} --approved-by <your-name> "
                f"(or test first with `it-agent runbook apply {plan.id} --dry-run ...`)"
            )
    elif plan.status == "approved":
        lines.append(f"next: {apply_cmd}")
    return "\n".join(lines)


def render_plans_table(plans: Sequence[ChangePlan]) -> str:
    if not plans:
        return "no change plans yet"
    lines = ["ID\tSTATUS\tRUNBOOK\tTARGET\tBLAST\tAPPROVED_BY\tPROPOSED_AT"]
    for p in plans:
        approver = p.approved_by or ("(pre-approved)" if p.preapproved else "-")
        lines.append(
            f"{p.id}\t{p.status}\t{p.runbook_id}\t{clean(p.target)}\t"
            f"{p.blast_radius.level}\t{clean(approver)}\t{p.proposed_at}"
        )
    return "\n".join(lines)


def render_execution(res: ExecutionResult) -> str:
    header = "OK" if res.ok else "FAILED"
    lines = [
        f"Plan #{res.plan_id} [{res.mode}] {header} -> status={res.status}",
        f"Summary: {clean(res.summary)}",
    ]
    for sr in res.steps:
        tag = "SIM" if sr.simulated else ("OK" if sr.ok else "FAIL")
        rc = "-" if sr.returncode is None else str(sr.returncode)
        lines.append(f"  [{sr.phase}] {sr.step_id}: {tag} (rc={rc}) — {' '.join(sr.argv)}")
        if sr.error:
            lines.append(f"      error: {clean(sr.error)}")
        if sr.stdout:
            first = clean(sr.stdout.splitlines()[0])
            lines.append(f"      out: {first}")
    return "\n".join(lines)


def render_plan_json(plan: ChangePlan, executions: Sequence[ExecutionResult] = ()) -> str:
    return json.dumps(
        {
            "id": plan.id,
            "runbook_id": plan.runbook_id,
            "runbook_title": plan.runbook_title,
            "target": plan.target,
            "params": plan.params,
            "reason": plan.reason,
            "tier": int(plan.tier),
            "risk": plan.risk,
            "status": plan.status,
            "proposed_by": plan.proposed_by,
            "proposed_at": plan.proposed_at,
            "approved_by": plan.approved_by,
            "approved_at": plan.approved_at,
            "rejected_by": plan.rejected_by,
            "rejected_reason": plan.rejected_reason,
            "urgent": plan.urgent,
            "preapproved": plan.preapproved,
            "blast_radius": plan.blast_radius.to_dict(),
            "window_check": plan.window_check.to_dict(),
            "preconditions": [s.to_dict() for s in plan.preconditions],
            "steps": [s.to_dict() for s in plan.steps],
            "verify": [s.to_dict() for s in plan.verify],
            "rollback": [s.to_dict() for s in plan.rollback],
            "last_summary": plan.last_summary,
            "executions": [e.to_dict() for e in executions],
        },
        indent=2,
    )
