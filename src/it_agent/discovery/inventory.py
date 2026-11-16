"""Asset inventory: every sweep and what it saw, in SQLite.

Sightings are kept per sweep (not overwritten) so "first seen" and "no longer
seen" can be answered later. Values come from the network, so they are stored
as data and never executed or interpolated into queries.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from it_agent.discovery.sweep import Sighting, SweepResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sweeps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    ports TEXT NOT NULL, probed INTEGER NOT NULL, up INTEGER NOT NULL,
    skipped_off_limits INTEGER NOT NULL, skipped_scope INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sightings (
    sweep_id INTEGER NOT NULL REFERENCES sweeps(id),
    ip TEXT NOT NULL, mac TEXT, hostname TEXT, ports TEXT NOT NULL, via TEXT NOT NULL,
    PRIMARY KEY (sweep_id, ip)
);
CREATE INDEX IF NOT EXISTS sightings_ip ON sightings(ip);
"""


@dataclass(frozen=True)
class SweepRecord:
    id: int
    ts: str
    target: str
    actor: str
    probed: int
    up: int
    skipped_off_limits: int


class Inventory:
    def __init__(self, path: str | Path):
        self._db = sqlite3.connect(str(path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Inventory:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def record(self, result: SweepResult, actor: str) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO sweeps (ts, target, actor, ports, probed, up, skipped_off_limits,"
                " skipped_scope) VALUES (?,?,?,?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    result.target,
                    actor,
                    json.dumps(list(result.ports)),
                    result.probed,
                    len(result.sightings),
                    result.skipped_off_limits,
                    result.skipped_scope,
                ),
            )
            sweep_id = int(cur.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO sightings (sweep_id, ip, mac, hostname, ports, via)"
                " VALUES (?,?,?,?,?,?)",
                [
                    (
                        sweep_id,
                        s.ip,
                        s.mac,
                        s.hostname,
                        json.dumps(list(s.ports)),
                        json.dumps(list(s.via)),
                    )
                    for s in result.sightings
                ],
            )
        return sweep_id

    def latest(self) -> SweepRecord | None:
        row = self._db.execute("SELECT * FROM sweeps ORDER BY id DESC LIMIT 1").fetchone()
        return self._record(row) if row else None

    def sweeps(self) -> list[SweepRecord]:
        rows = self._db.execute("SELECT * FROM sweeps ORDER BY id").fetchall()
        return [self._record(r) for r in rows]

    @staticmethod
    def _record(row: sqlite3.Row) -> SweepRecord:
        return SweepRecord(
            row["id"],
            row["ts"],
            row["target"],
            row["actor"],
            row["probed"],
            row["up"],
            row["skipped_off_limits"],
        )

    def sightings(self, sweep_id: int) -> list[Sighting]:
        rows = self._db.execute(
            "SELECT * FROM sightings WHERE sweep_id = ?", (sweep_id,)
        ).fetchall()
        out = [
            Sighting(
                r["ip"],
                r["mac"],
                r["hostname"],
                tuple(json.loads(r["ports"])),
                tuple(json.loads(r["via"])),
            )
            for r in rows
        ]
        out.sort(key=lambda s: tuple(int(x) for x in s.ip.split(".")))
        return out

    def first_seen(self, ip: str) -> str | None:
        row = self._db.execute(
            "SELECT MIN(w.ts) AS ts FROM sightings s JOIN sweeps w ON w.id = s.sweep_id"
            " WHERE s.ip = ?",
            (ip,),
        ).fetchone()
        return row["ts"] if row and row["ts"] else None
