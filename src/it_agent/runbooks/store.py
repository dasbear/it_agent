"""SQLite persistence for staged runbook change plans and execution history."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from it_agent.gate import Tier
from it_agent.runbooks.model import (
    BlastRadius,
    ChangePlan,
    ExecutionResult,
    PlanStatus,
    ResolvedStep,
    WindowCheck,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runbook_plans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    runbook_id      TEXT NOT NULL,
    runbook_title   TEXT NOT NULL,
    target          TEXT NOT NULL,
    params_json     TEXT NOT NULL,
    reason          TEXT NOT NULL,
    tier            INTEGER NOT NULL CHECK (tier IN (1, 2)),
    risk            TEXT NOT NULL,
    status          TEXT NOT NULL,
    proposed_by     TEXT NOT NULL,
    proposed_at     TEXT NOT NULL,
    urgent          INTEGER NOT NULL DEFAULT 0,
    preapproved     INTEGER NOT NULL DEFAULT 0,
    blast_json      TEXT NOT NULL,
    window_json     TEXT NOT NULL,
    precond_json    TEXT NOT NULL,
    steps_json      TEXT NOT NULL,
    verify_json     TEXT NOT NULL,
    rollback_json   TEXT NOT NULL,
    approved_by     TEXT,
    approved_at     TEXT,
    rejected_by     TEXT,
    rejected_reason TEXT,
    last_summary    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS runbook_executions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    plan_id         INTEGER NOT NULL REFERENCES runbook_plans(id),
    mode            TEXT NOT NULL,
    ok              INTEGER NOT NULL,
    status          TEXT NOT NULL,
    started_at      TEXT NOT NULL,
    finished_at     TEXT NOT NULL,
    actor           TEXT NOT NULL,
    rolled_back     INTEGER NOT NULL DEFAULT 0,
    rollback_ok     INTEGER,
    summary         TEXT NOT NULL,
    steps_json      TEXT NOT NULL
);
"""


def _row_to_plan(row: sqlite3.Row) -> ChangePlan:
    return ChangePlan(
        id=int(row["id"]),
        runbook_id=str(row["runbook_id"]),
        runbook_title=str(row["runbook_title"]),
        target=str(row["target"]),
        params=json.loads(row["params_json"]),
        reason=str(row["reason"]),
        tier=Tier(int(row["tier"])),
        risk=row["risk"],
        status=row["status"],
        proposed_by=str(row["proposed_by"]),
        proposed_at=str(row["proposed_at"]),
        urgent=bool(row["urgent"]),
        preapproved=bool(row["preapproved"]),
        blast_radius=BlastRadius.from_dict(json.loads(row["blast_json"])),
        window_check=WindowCheck.from_dict(json.loads(row["window_json"])),
        preconditions=tuple(ResolvedStep.from_dict(s) for s in json.loads(row["precond_json"])),
        steps=tuple(ResolvedStep.from_dict(s) for s in json.loads(row["steps_json"])),
        verify=tuple(ResolvedStep.from_dict(s) for s in json.loads(row["verify_json"])),
        rollback=tuple(ResolvedStep.from_dict(s) for s in json.loads(row["rollback_json"])),
        approved_by=row["approved_by"],
        approved_at=row["approved_at"],
        rejected_by=row["rejected_by"],
        rejected_reason=row["rejected_reason"],
        last_summary=str(row["last_summary"] or ""),
    )


def _row_to_execution(row: sqlite3.Row, runbook_id: str, target: str) -> ExecutionResult:
    rb_ok = row["rollback_ok"]
    data: dict[str, Any] = {
        "plan_id": row["plan_id"],
        "runbook_id": runbook_id,
        "target": target,
        "mode": row["mode"],
        "ok": bool(row["ok"]),
        "status": row["status"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "actor": row["actor"],
        "rolled_back": bool(row["rolled_back"]),
        "rollback_ok": None if rb_ok is None else bool(rb_ok),
        "summary": row["summary"],
        "steps": json.loads(row["steps_json"]),
    }
    return ExecutionResult.from_dict(data)


class RunbookStore:
    """SQLite store for proposed/approved runbook plans and execution logs."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._db = sqlite3.connect(self.path)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> RunbookStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def create_plan(self, plan: ChangePlan) -> ChangePlan:
        with self._db:
            cur = self._db.execute(
                """
                INSERT INTO runbook_plans (
                    runbook_id, runbook_title, target, params_json, reason, tier, risk,
                    status, proposed_by, proposed_at, urgent, preapproved,
                    blast_json, window_json, precond_json, steps_json, verify_json,
                    rollback_json, approved_by, approved_at, rejected_by,
                    rejected_reason, last_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.runbook_id,
                    plan.runbook_title,
                    plan.target,
                    json.dumps(plan.params, sort_keys=True),
                    plan.reason,
                    int(plan.tier),
                    plan.risk,
                    plan.status,
                    plan.proposed_by,
                    plan.proposed_at,
                    int(plan.urgent),
                    int(plan.preapproved),
                    json.dumps(plan.blast_radius.to_dict(), sort_keys=True),
                    json.dumps(plan.window_check.to_dict(), sort_keys=True),
                    json.dumps([s.to_dict() for s in plan.preconditions]),
                    json.dumps([s.to_dict() for s in plan.steps]),
                    json.dumps([s.to_dict() for s in plan.verify]),
                    json.dumps([s.to_dict() for s in plan.rollback]),
                    plan.approved_by,
                    plan.approved_at,
                    plan.rejected_by,
                    plan.rejected_reason,
                    plan.last_summary,
                ),
            )
            plan_id = int(cur.lastrowid)  # type: ignore[arg-type]
        saved = self.get_plan(plan_id)
        if saved is None:
            raise RuntimeError(f"newly created plan {plan_id} disappeared")
        return saved

    def get_plan(self, plan_id: int) -> ChangePlan | None:
        row = self._db.execute("SELECT * FROM runbook_plans WHERE id = ?", (plan_id,)).fetchone()
        return _row_to_plan(row) if row is not None else None

    def list_plans(self, *, status: PlanStatus | None = None, limit: int = 50) -> list[ChangePlan]:
        if status is not None:
            rows = self._db.execute(
                "SELECT * FROM runbook_plans WHERE status = ? ORDER BY id DESC LIMIT ?",
                (status, limit),
            ).fetchall()
        else:
            rows = self._db.execute(
                "SELECT * FROM runbook_plans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [_row_to_plan(r) for r in rows]

    def mark_approved(self, plan_id: int, *, approved_by: str, approved_at: str) -> ChangePlan:
        with self._db:
            self._db.execute(
                """
                UPDATE runbook_plans
                SET status = 'approved', approved_by = ?, approved_at = ?
                WHERE id = ?
                """,
                (approved_by, approved_at, plan_id),
            )
        plan = self.get_plan(plan_id)
        if plan is None:
            raise RuntimeError(f"plan {plan_id} disappeared")
        return plan

    def mark_rejected(self, plan_id: int, *, rejected_by: str, rejected_reason: str) -> ChangePlan:
        with self._db:
            self._db.execute(
                """
                UPDATE runbook_plans
                SET status = 'rejected', rejected_by = ?, rejected_reason = ?
                WHERE id = ?
                """,
                (rejected_by, rejected_reason, plan_id),
            )
        plan = self.get_plan(plan_id)
        if plan is None:
            raise RuntimeError(f"plan {plan_id} disappeared")
        return plan

    def record_execution(self, result: ExecutionResult, *, update_status: bool = True) -> int:
        with self._db:
            cur = self._db.execute(
                """
                INSERT INTO runbook_executions (
                    plan_id, mode, ok, status, started_at, finished_at, actor,
                    rolled_back, rollback_ok, summary, steps_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.plan_id,
                    result.mode,
                    int(result.ok),
                    result.status,
                    result.started_at,
                    result.finished_at,
                    result.actor,
                    int(result.rolled_back),
                    None if result.rollback_ok is None else int(result.rollback_ok),
                    result.summary,
                    json.dumps([s.to_dict() for s in result.steps]),
                ),
            )
            if update_status:
                self._db.execute(
                    "UPDATE runbook_plans SET status = ?, last_summary = ? WHERE id = ?",
                    (result.status, result.summary, result.plan_id),
                )
            else:
                self._db.execute(
                    "UPDATE runbook_plans SET last_summary = ? WHERE id = ?",
                    (result.summary, result.plan_id),
                )
            return int(cur.lastrowid)  # type: ignore[arg-type]

    def executions_for(self, plan_id: int) -> list[ExecutionResult]:
        plan = self.get_plan(plan_id)
        if plan is None:
            return []
        rows = self._db.execute(
            "SELECT * FROM runbook_executions WHERE plan_id = ? ORDER BY id ASC",
            (plan_id,),
        ).fetchall()
        return [_row_to_execution(r, plan.runbook_id, plan.target) for r in rows]
