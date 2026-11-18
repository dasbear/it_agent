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
-- UniFi collections (connectors): one row per collection, then the
-- devices and clients it saw. insecure_tls records whether the operator
-- opted out of TLS verification for that collection. Values are
-- network-supplied and already sanitised by the connector.
CREATE TABLE IF NOT EXISTS unifi_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    site TEXT NOT NULL, insecure_tls INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS unifi_devices (
    collection_id INTEGER NOT NULL REFERENCES unifi_collections(id),
    mac TEXT, ip TEXT, name TEXT, model TEXT, version TEXT, device_type TEXT
);
CREATE TABLE IF NOT EXISTS unifi_clients (
    collection_id INTEGER NOT NULL REFERENCES unifi_collections(id),
    mac TEXT, ip TEXT, hostname TEXT, wired INTEGER
);
-- Nginx Proxy Manager collections (connectors): one row per collection,
-- then the hosts it saw. allow_http records whether the operator opted
-- into plain HTTP for that collection.
CREATE TABLE IF NOT EXISTS npm_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    allow_http INTEGER NOT NULL DEFAULT 0, insecure_tls INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS npm_proxy_hosts (
    collection_id INTEGER NOT NULL REFERENCES npm_collections(id),
    domains TEXT NOT NULL, forward_host TEXT, forward_port INTEGER,
    enabled INTEGER, certificate_id INTEGER
);
CREATE TABLE IF NOT EXISTS npm_redirection_hosts (
    collection_id INTEGER NOT NULL REFERENCES npm_collections(id),
    domains TEXT NOT NULL, forward_scheme TEXT, forward_domain_name TEXT,
    preserve_path INTEGER, enabled INTEGER
);
CREATE TABLE IF NOT EXISTS npm_dead_hosts (
    collection_id INTEGER NOT NULL REFERENCES npm_collections(id),
    domains TEXT NOT NULL, enabled INTEGER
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
class UnifiCollectionRecord:
    id: int
    ts: str
    target: str
    actor: str
    site: str
    insecure_tls: bool


@dataclass(frozen=True)
class UnifiDeviceRow:
    mac: str | None
    ip: str | None
    name: str | None
    model: str | None
    version: str | None
    device_type: str | None


@dataclass(frozen=True)
class UnifiClientRow:
    mac: str | None
    ip: str | None
    hostname: str | None
    wired: bool


@dataclass(frozen=True)
class NpmCollectionRecord:
    id: int
    ts: str
    target: str
    actor: str
    allow_http: bool
    insecure_tls: bool


@dataclass(frozen=True)
class NpmProxyHostRow:
    domains: tuple[str, ...]
    forward_host: str | None
    forward_port: int | None
    enabled: bool
    certificate_id: int | None


@dataclass(frozen=True)
class NpmRedirectionHostRow:
    domains: tuple[str, ...]
    forward_scheme: str | None
    forward_domain_name: str | None
    preserve_path: bool
    enabled: bool


@dataclass(frozen=True)
class NpmDeadHostRow:
    domains: tuple[str, ...]
    enabled: bool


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

    def record_unifi_collection(
        self,
        *,
        target: str,
        actor: str,
        site: str,
        insecure_tls: bool,
        devices: list[UnifiDeviceRow],
        clients: list[UnifiClientRow],
    ) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO unifi_collections (ts, target, actor, site, insecure_tls)"
                " VALUES (?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    target,
                    actor,
                    site,
                    int(insecure_tls),
                ),
            )
            collection_id = int(cur.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO unifi_devices (collection_id, mac, ip, name, model, version,"
                " device_type) VALUES (?,?,?,?,?,?,?)",
                [
                    (collection_id, d.mac, d.ip, d.name, d.model, d.version, d.device_type)
                    for d in devices
                ],
            )
            self._db.executemany(
                "INSERT INTO unifi_clients (collection_id, mac, ip, hostname, wired)"
                " VALUES (?,?,?,?,?)",
                [(collection_id, c.mac, c.ip, c.hostname, int(c.wired)) for c in clients],
            )
        return collection_id

    def latest_unifi_collection(self, target: str) -> UnifiCollectionRecord | None:
        row = self._db.execute(
            "SELECT * FROM unifi_collections WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row is None:
            return None
        return UnifiCollectionRecord(
            id=row["id"],
            ts=row["ts"],
            target=row["target"],
            actor=row["actor"],
            site=row["site"],
            insecure_tls=bool(row["insecure_tls"]),
        )

    def unifi_devices(self, collection_id: int) -> list[UnifiDeviceRow]:
        rows = self._db.execute(
            "SELECT * FROM unifi_devices WHERE collection_id = ? ORDER BY ip, mac",
            (collection_id,),
        ).fetchall()
        return [
            UnifiDeviceRow(
                mac=r["mac"],
                ip=r["ip"],
                name=r["name"],
                model=r["model"],
                version=r["version"],
                device_type=r["device_type"],
            )
            for r in rows
        ]

    def unifi_clients(self, collection_id: int) -> list[UnifiClientRow]:
        rows = self._db.execute(
            "SELECT * FROM unifi_clients WHERE collection_id = ? ORDER BY ip, mac",
            (collection_id,),
        ).fetchall()
        return [
            UnifiClientRow(mac=r["mac"], ip=r["ip"], hostname=r["hostname"], wired=bool(r["wired"]))
            for r in rows
        ]

    def record_npm_collection(
        self,
        *,
        target: str,
        actor: str,
        allow_http: bool,
        insecure_tls: bool,
        proxy_hosts: list[NpmProxyHostRow],
        redirection_hosts: list[NpmRedirectionHostRow],
        dead_hosts: list[NpmDeadHostRow],
    ) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO npm_collections (ts, target, actor, allow_http, insecure_tls)"
                " VALUES (?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    target,
                    actor,
                    int(allow_http),
                    int(insecure_tls),
                ),
            )
            collection_id = int(cur.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO npm_proxy_hosts (collection_id, domains, forward_host,"
                " forward_port, enabled, certificate_id) VALUES (?,?,?,?,?,?)",
                [
                    (
                        collection_id,
                        json.dumps(list(h.domains)),
                        h.forward_host,
                        h.forward_port,
                        int(h.enabled),
                        h.certificate_id,
                    )
                    for h in proxy_hosts
                ],
            )
            self._db.executemany(
                "INSERT INTO npm_redirection_hosts (collection_id, domains, forward_scheme,"
                " forward_domain_name, preserve_path, enabled) VALUES (?,?,?,?,?,?)",
                [
                    (
                        collection_id,
                        json.dumps(list(h.domains)),
                        h.forward_scheme,
                        h.forward_domain_name,
                        int(h.preserve_path),
                        int(h.enabled),
                    )
                    for h in redirection_hosts
                ],
            )
            self._db.executemany(
                "INSERT INTO npm_dead_hosts (collection_id, domains, enabled) VALUES (?,?,?)",
                [(collection_id, json.dumps(list(h.domains)), int(h.enabled)) for h in dead_hosts],
            )
        return collection_id

    def latest_npm_collection(self, target: str) -> NpmCollectionRecord | None:
        row = self._db.execute(
            "SELECT * FROM npm_collections WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row is None:
            return None
        return NpmCollectionRecord(
            id=row["id"],
            ts=row["ts"],
            target=row["target"],
            actor=row["actor"],
            allow_http=bool(row["allow_http"]),
            insecure_tls=bool(row["insecure_tls"]),
        )

    def npm_proxy_hosts(self, collection_id: int) -> list[NpmProxyHostRow]:
        rows = self._db.execute(
            "SELECT * FROM npm_proxy_hosts WHERE collection_id = ? ORDER BY domains",
            (collection_id,),
        ).fetchall()
        return [
            NpmProxyHostRow(
                domains=tuple(json.loads(r["domains"])),
                forward_host=r["forward_host"],
                forward_port=r["forward_port"],
                enabled=bool(r["enabled"]),
                certificate_id=r["certificate_id"],
            )
            for r in rows
        ]

    def npm_redirection_hosts(self, collection_id: int) -> list[NpmRedirectionHostRow]:
        rows = self._db.execute(
            "SELECT * FROM npm_redirection_hosts WHERE collection_id = ? ORDER BY domains",
            (collection_id,),
        ).fetchall()
        return [
            NpmRedirectionHostRow(
                domains=tuple(json.loads(r["domains"])),
                forward_scheme=r["forward_scheme"],
                forward_domain_name=r["forward_domain_name"],
                preserve_path=bool(r["preserve_path"]),
                enabled=bool(r["enabled"]),
            )
            for r in rows
        ]

    def npm_dead_hosts(self, collection_id: int) -> list[NpmDeadHostRow]:
        rows = self._db.execute(
            "SELECT * FROM npm_dead_hosts WHERE collection_id = ? ORDER BY domains",
            (collection_id,),
        ).fetchall()
        return [
            NpmDeadHostRow(domains=tuple(json.loads(r["domains"])), enabled=bool(r["enabled"]))
            for r in rows
        ]

    def first_seen(self, ip: str) -> str | None:
        row = self._db.execute(
            "SELECT MIN(w.ts) AS ts FROM sightings s JOIN sweeps w ON w.id = s.sweep_id"
            " WHERE s.ip = ?",
            (ip,),
        ).fetchone()
        return row["ts"] if row and row["ts"] else None
