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
    skipped_off_limits INTEGER NOT NULL, skipped_scope INTEGER NOT NULL,
    backend TEXT NOT NULL DEFAULT 'stdlib'
);
CREATE TABLE IF NOT EXISTS sightings (
    sweep_id INTEGER NOT NULL REFERENCES sweeps(id),
    ip TEXT NOT NULL, mac TEXT, hostname TEXT, ports TEXT NOT NULL, via TEXT NOT NULL,
    PRIMARY KEY (sweep_id, ip)
);
CREATE INDEX IF NOT EXISTS sightings_ip ON sightings(ip);
-- Addresses a sweep did not probe, and why: 'off-limits' or 'scope'.
-- Drift needs them per address: an address skipped in one sweep is "not
-- probed", not "vanished" or "new". Sweeps recorded before this table
-- existed simply have no rows, and read back as "nothing skipped".
CREATE TABLE IF NOT EXISTS skipped (
    sweep_id INTEGER NOT NULL REFERENCES sweeps(id),
    ip TEXT NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY (sweep_id, ip)
);
-- Host facts collected over SSH (connectors), appended per collection so
-- a change of hostname/OS for an address is visible over time. Values are
-- network-supplied and already sanitised by the connector.
CREATE TABLE IF NOT EXISTS host_facts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    hostname TEXT, os TEXT, kernel TEXT, arch TEXT, uptime_seconds INTEGER
);
"""


@dataclass(frozen=True)
class HostFactsRecord:
    id: int
    ts: str
    target: str
    actor: str
    hostname: str | None
    os: str | None
    kernel: str | None
    arch: str | None
    uptime_seconds: int | None


@dataclass(frozen=True)
class SweepRecord:
    id: int
    ts: str
    target: str
    actor: str
    probed: int
    up: int
    skipped_off_limits: int
    # The port list this sweep actually probed, and how many addresses it
    # skipped as out of scope. Drift compares ports only in the intersection
    # of two sweeps' probed lists, so it needs the lists, not just the counts.
    ports: tuple[int, ...] = ()
    skipped_scope: int = 0
    # Which probe backend produced the sweep. Sweeps recorded before the
    # column existed read back as "stdlib", the only backend there was.
    backend: str = "stdlib"


class Inventory:
    def __init__(self, path: str | Path):
        self._db = sqlite3.connect(str(path))
        self._db.row_factory = sqlite3.Row
        self._db.executescript(_SCHEMA)
        # Databases created before the backend column existed: add it.
        # Existing rows get the default, which is correct — stdlib was
        # the only backend when they were recorded.
        cols = {r[1] for r in self._db.execute("PRAGMA table_info(sweeps)")}
        if "backend" not in cols:
            self._db.execute("ALTER TABLE sweeps ADD COLUMN backend TEXT NOT NULL DEFAULT 'stdlib'")
            self._db.commit()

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
                " skipped_scope, backend) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    result.target,
                    actor,
                    json.dumps(list(result.ports)),
                    result.probed,
                    len(result.sightings),
                    result.skipped_off_limits,
                    result.skipped_scope,
                    result.backend,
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
            self._db.executemany(
                "INSERT INTO skipped (sweep_id, ip, reason) VALUES (?,?,?)",
                [(sweep_id, ip, "off-limits") for ip in result.skipped_off_limits_ips]
                + [(sweep_id, ip, "scope") for ip in result.skipped_scope_ips],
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
            id=row["id"],
            ts=row["ts"],
            target=row["target"],
            actor=row["actor"],
            probed=row["probed"],
            up=row["up"],
            skipped_off_limits=row["skipped_off_limits"],
            ports=tuple(json.loads(row["ports"])),
            skipped_scope=row["skipped_scope"],
            backend=row["backend"] if "backend" in row.keys() else "stdlib",
        )

    def skipped(self, sweep_id: int) -> dict[str, str]:
        """Addresses a sweep did not probe: ip -> 'off-limits' or 'scope'."""
        rows = self._db.execute(
            "SELECT ip, reason FROM skipped WHERE sweep_id = ? ORDER BY ip",
            (sweep_id,),
        ).fetchall()
        return {r["ip"]: r["reason"] for r in rows}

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

    def latest_sighting(self, ip: str) -> Sighting | None:
        """The sighting of ``ip`` in the most recent sweep that saw it."""
        row = self._db.execute(
            "SELECT s.* FROM sightings s JOIN sweeps w ON w.id = s.sweep_id"
            " WHERE s.ip = ? ORDER BY w.id DESC LIMIT 1",
            (ip,),
        ).fetchone()
        if row is None:
            return None
        return Sighting(
            row["ip"],
            row["mac"],
            row["hostname"],
            tuple(json.loads(row["ports"])),
            tuple(json.loads(row["via"])),
        )

    def record_host_facts(
        self,
        *,
        target: str,
        actor: str,
        hostname: str | None,
        os: str | None,
        kernel: str | None,
        arch: str | None,
        uptime_seconds: int | None,
    ) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO host_facts (ts, target, actor, hostname, os, kernel, arch,"
                " uptime_seconds) VALUES (?,?,?,?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    target,
                    actor,
                    hostname,
                    os,
                    kernel,
                    arch,
                    uptime_seconds,
                ),
            )
        return int(cur.lastrowid or 0)

    def latest_host_facts(self, target: str) -> HostFactsRecord | None:
        row = self._db.execute(
            "SELECT * FROM host_facts WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row is None:
            return None
        return HostFactsRecord(
            id=row["id"],
            ts=row["ts"],
            target=row["target"],
            actor=row["actor"],
            hostname=row["hostname"],
            os=row["os"],
            kernel=row["kernel"],
            arch=row["arch"],
            uptime_seconds=row["uptime_seconds"],
        )

    def first_seen(self, ip: str) -> str | None:
        row = self._db.execute(
            "SELECT MIN(w.ts) AS ts FROM sightings s JOIN sweeps w ON w.id = s.sweep_id"
            " WHERE s.ip = ?",
            (ip,),
        ).fetchone()
        return row["ts"] if row and row["ts"] else None
