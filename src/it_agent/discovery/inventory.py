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
-- Proxmox collections (connectors), appended per collection like
-- host_facts. Guests are keyed by (node, vmid, type): the same VMID on
-- two nodes is two different guests. Values are network-supplied and
-- already sanitised by the connector. tls_insecure records that the
-- operator explicitly disabled TLS verification for that collection.
CREATE TABLE IF NOT EXISTS pve_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    token_id TEXT, version TEXT, tls_insecure INTEGER NOT NULL DEFAULT 0,
    failures TEXT NOT NULL,
    backup_data INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pve_nodes (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, status TEXT, cpu REAL, maxcpu INTEGER,
    mem INTEGER, maxmem INTEGER, uptime INTEGER,
    PRIMARY KEY (collection_id, node)
);
CREATE TABLE IF NOT EXISTS pve_guests (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, vmid INTEGER NOT NULL, type TEXT NOT NULL,
    name TEXT, status TEXT, template INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection_id, node, vmid, type)
);
CREATE TABLE IF NOT EXISTS pve_storages (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, storage TEXT NOT NULL, type TEXT, status TEXT,
    used INTEGER, total INTEGER, avail INTEGER,
    shared INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection_id, node, storage)
);
-- Backup archives seen on storages, per collection. ctime is the
-- archive creation time as epoch seconds, exactly as the API reports
-- it (clock skew and all: judging it is the monitor's job, not the
-- store's). vmid is nullable because the API does not always say
-- which guest an archive belongs to.
CREATE TABLE IF NOT EXISTS pve_backups (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, storage TEXT NOT NULL, volid TEXT NOT NULL,
    vmid INTEGER, ctime INTEGER NOT NULL, size INTEGER,
    PRIMARY KEY (collection_id, node, storage, volid)
);
-- Backup job definitions per collection: is anything even scheduled,
-- and for which guests (all_guests, or the vmids JSON list).
CREATE TABLE IF NOT EXISTS pve_backup_jobs (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    job_id TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    schedule TEXT, storage TEXT, all_guests INTEGER NOT NULL DEFAULT 0,
    vmids TEXT NOT NULL DEFAULT '[]', mode TEXT,
    PRIMARY KEY (collection_id, job_id)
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
class PveNodeRecord:
    node: str
    status: str | None
    cpu: float | None
    maxcpu: int | None
    mem: int | None
    maxmem: int | None
    uptime: int | None


@dataclass(frozen=True)
class PveGuestRecord:
    node: str
    vmid: int
    type: str
    name: str | None
    status: str | None
    template: bool = False


@dataclass(frozen=True)
class PveStorageRecord:
    node: str
    storage: str
    type: str | None
    status: str | None
    used: int | None = None  # bytes; None = usage was not recorded
    total: int | None = None
    avail: int | None = None
    shared: bool = False  # True when Proxmox marks this storage cluster-shared


@dataclass(frozen=True)
class PveBackupRecord:
    node: str
    storage: str
    volid: str
    vmid: int | None
    ctime: int  # archive creation time, epoch seconds as reported
    size: int | None


@dataclass(frozen=True)
class PveBackupJobRecord:
    job_id: str
    enabled: bool
    schedule: str | None
    storage: str | None
    all_guests: bool
    vmids: tuple[int, ...]
    mode: str | None


@dataclass(frozen=True)
class PveCollectionRecord:
    id: int
    ts: str
    target: str
    actor: str
    token_id: str | None
    version: str | None
    tls_insecure: bool
    failures: tuple[str, ...]
    nodes: tuple[PveNodeRecord, ...]
    guests: tuple[PveGuestRecord, ...]
    storages: tuple[PveStorageRecord, ...]
    backups: tuple[PveBackupRecord, ...] = ()
    backup_jobs: tuple[PveBackupJobRecord, ...] = ()
    # False for collections recorded before backup collection existed:
    # their empty backup lists mean "not looked", not "nothing there".
    backup_data: bool = False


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
        # Same story for the Proxmox backup/storage-usage columns: a
        # database written before they existed keeps every row, and the
        # defaults say the true thing about old collections — guests
        # were not marked as templates, storage usage was not recorded
        # (NULL), and backup endpoints were never queried (0), so the
        # monitor must treat those collections as "not looked", never
        # as "looked, and there was nothing".
        added = False
        for table, column, ddl in (
            ("pve_collections", "backup_data", "INTEGER NOT NULL DEFAULT 0"),
            ("pve_guests", "template", "INTEGER NOT NULL DEFAULT 0"),
            ("pve_storages", "used", "INTEGER"),
            ("pve_storages", "total", "INTEGER"),
            ("pve_storages", "avail", "INTEGER"),
            ("pve_storages", "shared", "INTEGER NOT NULL DEFAULT 0"),
        ):
            cols = {r[1] for r in self._db.execute(f"PRAGMA table_info({table})")}
            if column not in cols:
                self._db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
                added = True
        if added:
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

    def record_proxmox_facts(
        self,
        *,
        target: str,
        actor: str,
        token_id: str | None,
        version: str | None,
        tls_insecure: bool,
        failures: tuple[str, ...],
        nodes: tuple[PveNodeRecord, ...],
        guests: tuple[PveGuestRecord, ...],
        storages: tuple[PveStorageRecord, ...],
        backups: tuple[PveBackupRecord, ...] = (),
        backup_jobs: tuple[PveBackupJobRecord, ...] = (),
        backup_data: bool = False,
    ) -> int:
        with self._db:
            cur = self._db.execute(
                "INSERT INTO pve_collections (ts, target, actor, token_id, version,"
                " tls_insecure, failures, backup_data) VALUES (?,?,?,?,?,?,?,?)",
                (
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    target,
                    actor,
                    token_id,
                    version,
                    1 if tls_insecure else 0,
                    json.dumps(list(failures)),
                    1 if backup_data else 0,
                ),
            )
            collection_id = int(cur.lastrowid or 0)
            self._db.executemany(
                "INSERT INTO pve_nodes (collection_id, node, status, cpu, maxcpu, mem,"
                " maxmem, uptime) VALUES (?,?,?,?,?,?,?,?)",
                [
                    (collection_id, n.node, n.status, n.cpu, n.maxcpu, n.mem, n.maxmem, n.uptime)
                    for n in nodes
                ],
            )
            self._db.executemany(
                "INSERT INTO pve_guests (collection_id, node, vmid, type, name, status,"
                " template) VALUES (?,?,?,?,?,?,?)",
                [
                    (
                        collection_id,
                        g.node,
                        g.vmid,
                        g.type,
                        g.name,
                        g.status,
                        1 if g.template else 0,
                    )
                    for g in guests
                ],
            )
            self._db.executemany(
                "INSERT INTO pve_storages (collection_id, node, storage, type, status,"
                " used, total, avail, shared) VALUES (?,?,?,?,?,?,?,?,?)",
                [
                    (
                        collection_id,
                        s.node,
                        s.storage,
                        s.type,
                        s.status,
                        s.used,
                        s.total,
                        s.avail,
                        1 if s.shared else 0,
                    )
                    for s in storages
                ],
            )
            self._db.executemany(
                "INSERT INTO pve_backups (collection_id, node, storage, volid, vmid,"
                " ctime, size) VALUES (?,?,?,?,?,?,?)",
                [
                    (collection_id, b.node, b.storage, b.volid, b.vmid, b.ctime, b.size)
                    for b in backups
                ],
            )
            self._db.executemany(
                "INSERT INTO pve_backup_jobs (collection_id, job_id, enabled, schedule,"
                " storage, all_guests, vmids, mode) VALUES (?,?,?,?,?,?,?,?)",
                [
                    (
                        collection_id,
                        j.job_id,
                        1 if j.enabled else 0,
                        j.schedule,
                        j.storage,
                        1 if j.all_guests else 0,
                        json.dumps(list(j.vmids)),
                        j.mode,
                    )
                    for j in backup_jobs
                ],
            )
        return collection_id

    def latest_proxmox_facts(self, target: str) -> PveCollectionRecord | None:
        row = self._db.execute(
            "SELECT * FROM pve_collections WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        if row is None:
            return None
        cid = row["id"]
        nodes = tuple(
            PveNodeRecord(
                r["node"], r["status"], r["cpu"], r["maxcpu"], r["mem"], r["maxmem"], r["uptime"]
            )
            for r in self._db.execute(
                "SELECT * FROM pve_nodes WHERE collection_id = ? ORDER BY node", (cid,)
            )
        )
        guests = tuple(
            PveGuestRecord(
                r["node"], r["vmid"], r["type"], r["name"], r["status"], bool(r["template"])
            )
            for r in self._db.execute(
                "SELECT * FROM pve_guests WHERE collection_id = ? ORDER BY node, vmid, type",
                (cid,),
            )
        )
        storages = tuple(
            PveStorageRecord(
                r["node"],
                r["storage"],
                r["type"],
                r["status"],
                r["used"],
                r["total"],
                r["avail"],
                bool(r["shared"]),
            )
            for r in self._db.execute(
                "SELECT * FROM pve_storages WHERE collection_id = ? ORDER BY node, storage",
                (cid,),
            )
        )
        backups = tuple(
            PveBackupRecord(r["node"], r["storage"], r["volid"], r["vmid"], r["ctime"], r["size"])
            for r in self._db.execute(
                "SELECT * FROM pve_backups WHERE collection_id = ? ORDER BY node, storage, volid",
                (cid,),
            )
        )
        backup_jobs = tuple(
            PveBackupJobRecord(
                r["job_id"],
                bool(r["enabled"]),
                r["schedule"],
                r["storage"],
                bool(r["all_guests"]),
                tuple(json.loads(r["vmids"])),
                r["mode"],
            )
            for r in self._db.execute(
                "SELECT * FROM pve_backup_jobs WHERE collection_id = ? ORDER BY job_id",
                (cid,),
            )
        )
        return PveCollectionRecord(
            id=cid,
            ts=row["ts"],
            target=row["target"],
            actor=row["actor"],
            token_id=row["token_id"],
            version=row["version"],
            tls_insecure=bool(row["tls_insecure"]),
            failures=tuple(json.loads(row["failures"])),
            nodes=nodes,
            guests=guests,
            storages=storages,
            backups=backups,
            backup_jobs=backup_jobs,
            backup_data=bool(row["backup_data"]),
        )

    def proxmox_guest_first_seen(self, target: str) -> dict[tuple[str, int, str], str]:
        """When each guest of ``target`` first appeared in a collection.

        Keyed by (node, vmid, type) like the guest rows themselves; the
        value is the earliest collection timestamp that recorded the
        guest. This is the inventory's only age signal for a guest, and
        the backup check's grace window is measured from it. A guest in
        the latest collection always has an entry (that collection is
        itself a sighting); the map is empty when the target was never
        collected.
        """
        rows = self._db.execute(
            "SELECT g.node AS node, g.vmid AS vmid, g.type AS type, MIN(c.ts) AS ts"
            " FROM pve_guests g JOIN pve_collections c ON c.id = g.collection_id"
            " WHERE c.target = ? GROUP BY g.node, g.vmid, g.type",
            (target,),
        ).fetchall()
        return {(r["node"], r["vmid"], r["type"]): r["ts"] for r in rows}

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

    def latest_npm_proxy_hosts(self) -> list[tuple[str, NpmProxyHostRow]]:
        """Proxy hosts from the newest NPM collection for each collected target.

        Returns (collection target, row) pairs: the domains in a row are
        served by that target (the NPM host itself), which is what a caller
        needs to reach them. Several NPM hosts can be collected over time;
        each contributes only its latest collection, so a domain removed
        from NPM stops appearing here.
        """
        rows = self._db.execute(
            "SELECT target, MAX(id) AS cid FROM npm_collections GROUP BY target ORDER BY target"
        ).fetchall()
        out: list[tuple[str, NpmProxyHostRow]] = []
        for r in rows:
            out.extend((r["target"], h) for h in self.npm_proxy_hosts(r["cid"]))
        return out

    def proxmox_targets(self) -> list[str]:
        """Every target a Proxmox collection has ever been recorded for."""
        rows = self._db.execute(
            "SELECT DISTINCT target FROM pve_collections ORDER BY target"
        ).fetchall()
        return [r["target"] for r in rows]

    def latest_npm_domains(self) -> list[str]:
        """All domains from the newest NPM collection for each target.

        Proxy, redirection and dead hosts alike: any name NPM answers for
        is a name worth resolving.
        """
        rows = self._db.execute(
            "SELECT target, MAX(id) AS cid FROM npm_collections GROUP BY target ORDER BY target"
        ).fetchall()
        domains: set[str] = set()
        for r in rows:
            cid = r["cid"]
            for host in self.npm_proxy_hosts(cid):
                domains.update(host.domains)
            for host in self.npm_redirection_hosts(cid):
                domains.update(host.domains)
            for host in self.npm_dead_hosts(cid):
                domains.update(host.domains)
        return sorted(domains)

    def first_seen(self, ip: str) -> str | None:
        row = self._db.execute(
            "SELECT MIN(w.ts) AS ts FROM sightings s JOIN sweeps w ON w.id = s.sweep_id"
            " WHERE s.ip = ?",
            (ip,),
        ).fetchone()
        return row["ts"] if row and row["ts"] else None
