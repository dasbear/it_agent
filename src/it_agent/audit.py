"""Append-only, hash-chained audit log backed by SQLite.

Every action the agent takes is recorded here. Each row stores the hash of the
previous row, so editing or removing history is detectable via ``verify()``.
SQLite triggers additionally reject UPDATE and DELETE on the table, which stops
accidental or casual tampering (a determined attacker with file access can
rewrite the whole database, which is why ``verify()`` and, later, off-host
anchoring of the latest hash exist).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    tier      INTEGER NOT NULL CHECK (tier IN (0, 1, 2)),
    target    TEXT NOT NULL,
    reason    TEXT NOT NULL,
    result    TEXT NOT NULL,
    details   TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""

_HASHED_FIELDS = ("ts", "actor", "action", "tier", "target", "reason", "result", "details")


@dataclass(frozen=True)
class AuditEntry:
    id: int
    ts: str
    actor: str
    action: str
    tier: int
    target: str
    reason: str
    result: str
    details: dict[str, Any]
    prev_hash: str
    hash: str


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    first_bad_id: int | None = None
    problem: str | None = None


def _compute_hash(prev_hash: str, fields: Mapping[str, Any]) -> str:
    payload = json.dumps(
        {k: fields[k] for k in _HASHED_FIELDS},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256((prev_hash + payload).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = str(path)
        # isolation_level=None -> we manage transactions explicitly.
        self._db = sqlite3.connect(self.path, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def append(
        self,
        *,
        actor: str,
        action: str,
        tier: int,
        target: str,
        reason: str,
        result: str,
        details: Mapping[str, Any] | None = None,
    ) -> AuditEntry:
        """Record one action. Serialised so concurrent writers keep the chain linear."""
        fields: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="microseconds"),
            "actor": actor,
            "action": action,
            "tier": tier,
            "target": target,
            "reason": reason,
            "result": result,
            "details": json.dumps(dict(details or {}), sort_keys=True, default=str),
        }
        self._db.execute("BEGIN IMMEDIATE")
        try:
            row = self._db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["hash"] if row else GENESIS_HASH
            digest = _compute_hash(prev_hash, fields)
            cur = self._db.execute(
                "INSERT INTO audit_log "
                "(ts, actor, action, tier, target, reason, result, details, prev_hash, hash) "
                "VALUES (:ts, :actor, :action, :tier, :target, :reason, :result, :details, "
                ":prev_hash, :hash)",
                {**fields, "prev_hash": prev_hash, "hash": digest},
            )
            self._db.execute("COMMIT")
        except Exception:
            self._db.execute("ROLLBACK")
            raise
        return AuditEntry(
            id=int(cur.lastrowid or 0),
            **{**fields, "details": json.loads(fields["details"])},
            prev_hash=prev_hash,
            hash=digest,
        )

    def entries(self) -> list[AuditEntry]:
        rows = self._db.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        return [AuditEntry(**{**dict(r), "details": json.loads(r["details"])}) for r in rows]

    def head_hash(self) -> str:
        row = self._db.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        return row["hash"] if row else GENESIS_HASH

    def verify(self) -> VerifyResult:
        """Walk the chain; report the first row whose hash or link does not match."""
        prev = GENESIS_HASH
        count = 0
        for r in self._db.execute("SELECT * FROM audit_log ORDER BY id"):
            count += 1
            if r["prev_hash"] != prev:
                return VerifyResult(False, count, r["id"], "broken link to previous entry")
            if _compute_hash(prev, dict(r)) != r["hash"]:
                return VerifyResult(False, count, r["id"], "entry contents do not match hash")
            prev = r["hash"]
        return VerifyResult(True, count)
