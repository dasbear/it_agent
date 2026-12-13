"""Monitor storage: runs, observations, coverage, findings, transitions.

Lives in the same SQLite database as the discovery inventory (the caller
passes the inventory path), in its own tables, all ``IF NOT EXISTS`` — opening
this store never migrates or drops anything the inventory owns.

The dedupe state machine lives here, in ``apply_evaluations``:

* fingerprint = (check, target, subject); a finding persists across runs.
* severity present, no finding yet          -> insert active, ``activated``
* severity present, finding resolved        -> reactivate, occurrences + 1,
                                               ``reactivated``
* severity present, active, worse severity  -> update, ``escalated``
* severity present, active, lower severity  -> update quietly, ``deescalated``
  (recorded for the digest, never a run alert)
* severity present, active, same severity   -> last_seen/detail refreshed only
* severity absent (evaluated OK), active    -> resolve, ``resolved``
* not evaluated at all this run             -> untouched. An unreachable or
  skipped target can never resolve its own finding; the finding just goes
  stale (see ``is_stale``).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from it_agent.monitor.model import (
    Coverage,
    Evaluation,
    FindingRecord,
    RunRecord,
    Severity,
    Transition,
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS monitor_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, checks TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS monitor_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES monitor_runs(id),
    ts TEXT NOT NULL, check_name TEXT NOT NULL, target TEXT NOT NULL,
    subject TEXT NOT NULL, severity TEXT, detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS monitor_obs_fp ON monitor_observations(check_name, target, subject);
CREATE TABLE IF NOT EXISTS monitor_coverage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES monitor_runs(id),
    ts TEXT NOT NULL, check_name TEXT NOT NULL, target TEXT NOT NULL,
    reason TEXT NOT NULL, display TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS monitor_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_name TEXT NOT NULL, target TEXT NOT NULL, subject TEXT NOT NULL,
    severity TEXT NOT NULL, status TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_ts TEXT,
    occurrences INTEGER NOT NULL, detail TEXT NOT NULL, display TEXT NOT NULL,
    last_run_id INTEGER NOT NULL DEFAULT 0,
    UNIQUE(check_name, target, subject)
);
CREATE TABLE IF NOT EXISTS monitor_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES monitor_runs(id),
    ts TEXT NOT NULL, finding_id INTEGER NOT NULL,
    kind TEXT NOT NULL, from_severity TEXT, to_severity TEXT,
    check_name TEXT NOT NULL, target TEXT NOT NULL, subject TEXT NOT NULL,
    detail TEXT NOT NULL, display TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1
);
"""


class MonitorStore:
    def __init__(self, path: str | Path):
        self._db = sqlite3.connect(str(path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> MonitorStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- runs ---------------------------------------------------------------

    def start_run(self, *, ts: str, actor: str, reason: str, checks: tuple[str, ...]) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO monitor_runs (ts, actor, reason, checks) VALUES (?,?,?,?)",
                (ts, actor, reason, json.dumps(list(checks))),
            )
        return int(cur.lastrowid or 0)

    def runs(self) -> list[RunRecord]:
        rows = self._db.execute("SELECT * FROM monitor_runs ORDER BY id").fetchall()
        return [self._run(r) for r in rows]

    def latest_run(self) -> RunRecord | None:
        row = self._db.execute("SELECT * FROM monitor_runs ORDER BY id DESC LIMIT 1").fetchone()
        return self._run(row) if row else None

    @staticmethod
    def _run(row: sqlite3.Row) -> RunRecord:
        return RunRecord(
            id=row["id"],
            ts=row["ts"],
            actor=row["actor"],
            reason=row["reason"],
            checks=tuple(json.loads(row["checks"])),
        )

    # -- observations and coverage ------------------------------------------

    def latest_observation(self, check: str, target: str, subject: str) -> dict[str, Any] | None:
        """The detail of the most recent observation of one fingerprint."""
        row = self._db.execute(
            "SELECT detail FROM monitor_observations WHERE check_name = ? AND target = ?"
            " AND subject = ? ORDER BY id DESC LIMIT 1",
            (check, target, subject),
        ).fetchone()
        return json.loads(row["detail"]) if row else None

    def record_coverage(self, run_id: int, ts: str, items: list[Coverage]) -> None:
        with self._db:
            self._db.executemany(
                "INSERT INTO monitor_coverage (run_id, ts, check_name, target, reason, display)"
                " VALUES (?,?,?,?,?,?)",
                [(run_id, ts, c.check, c.target, c.reason, c.display) for c in items],
            )

    def coverage_for_run(self, run_id: int) -> list[Coverage]:
        rows = self._db.execute(
            "SELECT * FROM monitor_coverage WHERE run_id = ? ORDER BY check_name, target",
            (run_id,),
        ).fetchall()
        return [
            Coverage(r["check_name"], r["target"], r["reason"], r["display"] or "") for r in rows
        ]

    def latest_coverage(self) -> list[Coverage]:
        run = self.latest_run()
        return self.coverage_for_run(run.id) if run else []

    def ssh_evaluated_hosts(self, run_id: int) -> set[str]:
        """Distinct hosts that produced at least one SSH-backed observation in ``run_id``.

        Excludes Proxmox storage observations on the ``disk`` check, which come
        from the Proxmox API rather than SSH.
        """
        rows = self._db.execute(
            "SELECT DISTINCT check_name, target, detail FROM monitor_observations"
            " WHERE run_id = ? AND check_name IN ('disk', 'patches', 'uptime')",
            (run_id,),
        ).fetchall()
        hosts: set[str] = set()
        for r in rows:
            if r["check_name"] == "disk":
                try:
                    detail = json.loads(r["detail"])
                except ValueError:
                    detail = {}
                if isinstance(detail, dict) and detail.get("kind") == "proxmox-storage":
                    continue
            hosts.add(r["target"])
        return hosts

    # -- the dedupe state machine --------------------------------------------

    def apply_evaluations(
        self, run_id: int, ts: str, evaluations: list[Evaluation]
    ) -> list[Transition]:
        transitions: list[Transition] = []
        with self._db:
            for ev in evaluations:
                self._db.execute(
                    "INSERT INTO monitor_observations (run_id, ts, check_name, target,"
                    " subject, severity, detail) VALUES (?,?,?,?,?,?,?)",
                    (
                        run_id,
                        ts,
                        ev.check,
                        ev.target,
                        ev.subject,
                        ev.severity.value if ev.severity else None,
                        json.dumps(ev.detail, default=str),
                    ),
                )
                row = self._db.execute(
                    "SELECT * FROM monitor_findings WHERE check_name = ? AND target = ?"
                    " AND subject = ?",
                    (ev.check, ev.target, ev.subject),
                ).fetchone()
                if ev.severity is None:
                    if row is not None and row["status"] == "active":
                        self._db.execute(
                            "UPDATE monitor_findings SET status = 'resolved', resolved_ts = ?,"
                            " last_seen = ?, last_run_id = ? WHERE id = ?",
                            (ts, ts, run_id, row["id"]),
                        )
                        transitions.append(
                            self._record_transition(
                                run_id,
                                ts,
                                row["id"],
                                "resolved",
                                Severity(row["severity"]),
                                None,
                                ev,
                                row["occurrences"],
                            )
                        )
                    continue
                if row is None:
                    cur = self._db.execute(
                        "INSERT INTO monitor_findings (check_name, target, subject, severity,"
                        " status, first_seen, last_seen, resolved_ts, occurrences, detail,"
                        " display, last_run_id) VALUES (?,?,?,?,'active',?,?,NULL,1,?,?,?)",
                        (
                            ev.check,
                            ev.target,
                            ev.subject,
                            ev.severity.value,
                            ts,
                            ts,
                            json.dumps(ev.detail, default=str),
                            ev.display,
                            run_id,
                        ),
                    )
                    transitions.append(
                        self._record_transition(
                            run_id,
                            ts,
                            int(cur.lastrowid or 0),
                            "activated",
                            None,
                            ev.severity,
                            ev,
                            1,
                        )
                    )
                elif row["status"] == "resolved":
                    occ = row["occurrences"] + 1
                    self._db.execute(
                        "UPDATE monitor_findings SET status = 'active', severity = ?,"
                        " last_seen = ?, resolved_ts = NULL, occurrences = ?, detail = ?,"
                        " display = ?, last_run_id = ? WHERE id = ?",
                        (
                            ev.severity.value,
                            ts,
                            occ,
                            json.dumps(ev.detail, default=str),
                            ev.display,
                            run_id,
                            row["id"],
                        ),
                    )
                    transitions.append(
                        self._record_transition(
                            run_id,
                            ts,
                            row["id"],
                            "reactivated",
                            Severity(row["severity"]),
                            ev.severity,
                            ev,
                            occ,
                        )
                    )
                else:
                    old = Severity(row["severity"])
                    self._db.execute(
                        "UPDATE monitor_findings SET severity = ?, last_seen = ?, detail = ?,"
                        " display = ?, last_run_id = ? WHERE id = ?",
                        (
                            ev.severity.value,
                            ts,
                            json.dumps(ev.detail, default=str),
                            ev.display,
                            run_id,
                            row["id"],
                        ),
                    )
                    if ev.severity.rank > old.rank:
                        transitions.append(
                            self._record_transition(
                                run_id,
                                ts,
                                row["id"],
                                "escalated",
                                old,
                                ev.severity,
                                ev,
                                row["occurrences"],
                            )
                        )
                    elif ev.severity.rank < old.rank:
                        transitions.append(
                            self._record_transition(
                                run_id,
                                ts,
                                row["id"],
                                "deescalated",
                                old,
                                ev.severity,
                                ev,
                                row["occurrences"],
                            )
                        )
            transitions.extend(self._supersede_proxmox_storages(run_id, ts, evaluations))
        return transitions

    def _supersede_proxmox_storages(
        self, run_id: int, ts: str, evaluations: list[Evaluation]
    ) -> list[Transition]:
        """Explicit, scoped supersession between per-node and shared Proxmox storage findings.

        The global dedupe rule ("not evaluated -> goes stale, never self-resolves")
        stays untouched everywhere else. This path fires ONLY when the current run
        actually evaluated a Proxmox storage:

        * Evaluated at cluster level (``shared=True``): resolve any still-active
          per-node findings for that same storage as superseded.
        * Evaluated per-node (``shared`` absent/False, and not shared in this run):
          resolve any still-active cluster-level shared finding for that same
          storage as superseded.
        """
        shared_evals: dict[str, tuple[str, str]] = {}  # storage -> (target, subject)
        local_storages: set[str] = set()
        for ev in evaluations:
            if ev.check != "disk" or ev.detail.get("kind") != "proxmox-storage":
                continue
            storage_name = ev.detail.get("storage")
            if not isinstance(storage_name, str) or not storage_name:
                continue
            if ev.detail.get("shared"):
                shared_evals[storage_name] = (ev.target, ev.subject)
            else:
                local_storages.add(storage_name)
        local_only = local_storages - set(shared_evals)
        if not shared_evals and not local_only:
            return []

        rows = self._db.execute(
            "SELECT * FROM monitor_findings WHERE check_name = 'disk' AND status = 'active'"
            " ORDER BY target, subject"
        ).fetchall()
        transitions: list[Transition] = []
        for row in rows:
            try:
                detail = json.loads(row["detail"])
            except ValueError:
                detail = {}
            if not isinstance(detail, dict):
                detail = {}
            superseded_by: str | None = None
            if shared_evals:
                for storage_name, (cluster_target, cluster_subject) in shared_evals.items():
                    if row["target"] == cluster_target and row["subject"] == cluster_subject:
                        continue
                    is_pve_per_node = (
                        detail.get("kind") == "proxmox-storage"
                        and not detail.get("shared")
                        and detail.get("storage") == storage_name
                    )
                    # Also match legacy per-node rows shaped as "<node>/<storage>"
                    # on the same Proxmox target even if detail lacked storage/kind.
                    # Leading "/" (SSH mount points) has an empty node_part and
                    # never matches.
                    node_part, sep, storage_part = row["subject"].partition("/")
                    is_subject_per_node = (
                        row["target"] == cluster_target
                        and bool(sep)
                        and bool(node_part)
                        and storage_part == storage_name
                    )
                    if is_pve_per_node or is_subject_per_node:
                        superseded_by = "shared"
                        break
            if superseded_by is None and local_only:
                if (
                    detail.get("kind") == "proxmox-storage"
                    and detail.get("shared")
                    and detail.get("storage") in local_only
                ):
                    superseded_by = "per-node"
            if superseded_by is None:
                continue
            self._db.execute(
                "UPDATE monitor_findings SET status = 'resolved', resolved_ts = ?,"
                " last_seen = ?, last_run_id = ? WHERE id = ?",
                (ts, ts, run_id, row["id"]),
            )
            t_detail = {**detail, "superseded": True, "superseded_by": superseded_by}
            ev_stub = Evaluation(
                check=row["check_name"],
                target=row["target"],
                subject=row["subject"],
                severity=None,
                detail=t_detail,
                display=row["display"],
            )
            transitions.append(
                self._record_transition(
                    run_id,
                    ts,
                    row["id"],
                    "resolved",
                    Severity(row["severity"]),
                    None,
                    ev_stub,
                    row["occurrences"],
                )
            )
        return transitions

    def _record_transition(
        self,
        run_id: int,
        ts: str,
        finding_id: int,
        kind: str,
        from_sev: Severity | None,
        to_sev: Severity | None,
        ev: Evaluation,
        occurrences: int,
    ) -> Transition:
        self._db.execute(
            "INSERT INTO monitor_transitions (run_id, ts, finding_id, kind, from_severity,"
            " to_severity, check_name, target, subject, detail, display, occurrences)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                run_id,
                ts,
                finding_id,
                kind,
                from_sev.value if from_sev else None,
                to_sev.value if to_sev else None,
                ev.check,
                ev.target,
                ev.subject,
                json.dumps(ev.detail, default=str),
                ev.display,
                occurrences,
            ),
        )
        return Transition(
            kind=kind,
            check=ev.check,
            target=ev.target,
            subject=ev.subject,
            display=ev.display,
            from_severity=from_sev,
            to_severity=to_sev,
            detail=ev.detail,
            occurrences=occurrences,
        )

    # -- findings -------------------------------------------------------------

    @staticmethod
    def _finding(row: sqlite3.Row) -> FindingRecord:
        return FindingRecord(
            id=row["id"],
            check=row["check_name"],
            target=row["target"],
            subject=row["subject"],
            severity=Severity(row["severity"]),
            status=row["status"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            resolved_ts=row["resolved_ts"],
            occurrences=row["occurrences"],
            detail=json.loads(row["detail"]),
            display=row["display"],
            last_run_id=row["last_run_id"],
        )

    def finding(self, check: str, target: str, subject: str) -> FindingRecord | None:
        row = self._db.execute(
            "SELECT * FROM monitor_findings WHERE check_name = ? AND target = ? AND subject = ?",
            (check, target, subject),
        ).fetchone()
        return self._finding(row) if row else None

    def active_findings(self) -> list[FindingRecord]:
        rows = self._db.execute(
            "SELECT * FROM monitor_findings WHERE status = 'active' ORDER BY check_name, target,"
            " subject"
        ).fetchall()
        out = [self._finding(r) for r in rows]
        out.sort(key=lambda f: (f.severity.rank, f.check, f.target, f.subject))
        return out

    def transitions_since(self, since_ts: str) -> list[Transition]:
        rows = self._db.execute(
            "SELECT * FROM monitor_transitions WHERE ts >= ? ORDER BY id", (since_ts,)
        ).fetchall()
        return [
            Transition(
                kind=r["kind"],
                check=r["check_name"],
                target=r["target"],
                subject=r["subject"],
                display=r["display"],
                from_severity=Severity(r["from_severity"]) if r["from_severity"] else None,
                to_severity=Severity(r["to_severity"]) if r["to_severity"] else None,
                detail=json.loads(r["detail"]),
                occurrences=r["occurrences"],
            )
            for r in rows
        ]

    def is_stale(self, finding: FindingRecord) -> bool:
        """Active, and the latest run that included its check did not evaluate it.

        Runs that did not include the check at all say nothing about the
        finding (``--only`` runs must not mark everything else stale).
        """
        if finding.status != "active":
            return False
        rows = self._db.execute(
            "SELECT id, checks FROM monitor_runs WHERE id > ? ORDER BY id DESC",
            (finding.last_run_id,),
        ).fetchall()
        for r in rows:
            if finding.check not in json.loads(r["checks"]):
                continue
            seen = self._db.execute(
                "SELECT 1 FROM monitor_observations WHERE run_id = ? AND check_name = ?"
                " AND target = ? AND subject = ? LIMIT 1",
                (r["id"], finding.check, finding.target, finding.subject),
            ).fetchone()
            return seen is None
        return False
