"""Proxmox backup data in the inventory: round-trip and schema upgrade.

The upgrade test builds a database with the *pre-change* table shapes
(the pve tables as they were before backup collection existed), seeds
it with rows, and opens it with the current code: every row must
survive, and the new fields must read back as the honest defaults —
"not recorded" / "not looked", never as invented data.
"""

import sqlite3

from it_agent.discovery.inventory import (
    Inventory,
    PveBackupJobRecord,
    PveBackupRecord,
    PveGuestRecord,
    PveNodeRecord,
    PveStorageRecord,
)

TARGET = "192.168.1.10"

# The pve tables exactly as the schema defined them before backup
# archives, backup jobs, storage usage, the guest template flag and
# the collections' backup_data flag existed.
_OLD_PVE_SCHEMA = """
CREATE TABLE pve_collections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
    token_id TEXT, version TEXT, tls_insecure INTEGER NOT NULL DEFAULT 0,
    failures TEXT NOT NULL
);
CREATE TABLE pve_nodes (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, status TEXT, cpu REAL, maxcpu INTEGER,
    mem INTEGER, maxmem INTEGER, uptime INTEGER,
    PRIMARY KEY (collection_id, node)
);
CREATE TABLE pve_guests (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, vmid INTEGER NOT NULL, type TEXT NOT NULL,
    name TEXT, status TEXT,
    PRIMARY KEY (collection_id, node, vmid, type)
);
CREATE TABLE pve_storages (
    collection_id INTEGER NOT NULL REFERENCES pve_collections(id),
    node TEXT NOT NULL, storage TEXT NOT NULL, type TEXT, status TEXT,
    PRIMARY KEY (collection_id, node, storage)
);
"""


def _seed_old_db(path):
    db = sqlite3.connect(str(path))
    db.executescript(_OLD_PVE_SCHEMA)
    db.execute(
        "INSERT INTO pve_collections (id, ts, target, actor, token_id, version,"
        " tls_insecure, failures) VALUES (1, '2026-11-01T00:00:00+00:00', ?, 'test',"
        " 'itagent@pve!agent', '8.2.2', 0, '[]')",
        (TARGET,),
    )
    db.execute("INSERT INTO pve_nodes VALUES (1, 'pve1', 'online', 0.05, 8, 1024, 8192, 12345)")
    db.execute("INSERT INTO pve_guests VALUES (1, 'pve1', 100, 'qemu', 'web', 'running')")
    db.execute("INSERT INTO pve_storages VALUES (1, 'pve1', 'local', 'dir', 'active')")
    db.commit()
    db.close()


def test_pre_change_database_upgrades_losslessly(tmp_path):
    path = tmp_path / "inventory.db"
    _seed_old_db(path)
    with Inventory(path) as inv:
        stored = inv.latest_proxmox_facts(TARGET)
        assert stored is not None and stored.version == "8.2.2"
        (guest,) = stored.guests
        assert guest.name == "web" and guest.template is False
        (storage,) = stored.storages
        assert storage.storage == "local"
        assert storage.used is None and storage.total is None and storage.avail is None
        assert storage.shared is False
        # The old collection never queried the backup endpoints: its
        # empty backup lists must say "not looked", not "nothing there".
        assert stored.backups == () and stored.backup_jobs == ()
        assert stored.backup_data is False
        # And the upgraded database accepts new-shaped collections.
        inv.record_proxmox_facts(
            target=TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(PveGuestRecord("pve1", 100, "qemu", "web", "running", True),),
            storages=(),
            backups=(PveBackupRecord("pve1", "local", "local:backup/a.vma", 100, 1795000000, 5),),
            backup_jobs=(),
            backup_data=True,
        )
        upgraded = inv.latest_proxmox_facts(TARGET)
        assert upgraded is not None and upgraded.backup_data is True
        assert len(upgraded.backups) == 1 and upgraded.guests[0].template is True
        # The guest's first sighting is still the old collection's.
        first = inv.proxmox_guest_first_seen(TARGET)
        assert first[("pve1", 100, "qemu")] == "2026-11-01T00:00:00+00:00"


def test_backup_facts_round_trip(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        inv.record_proxmox_facts(
            target=TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=("storage_content (pve1/pbs): http 500",),
            nodes=(PveNodeRecord("pve1", "online", 0.05, 8, 1024, 8192, 12345),),
            guests=(
                PveGuestRecord("pve1", 100, "qemu", "web", "running", False),
                PveGuestRecord("pve1", 200, "qemu", "tmpl", "stopped", True),
            ),
            storages=(
                PveStorageRecord("pve1", "local", "dir", "active", 400, 1000, 600, False),
                PveStorageRecord("pve1", "pbs", "pbs", "active", None, None, None, True),
            ),
            backups=(
                PveBackupRecord("pve1", "local", "local:backup/a.vma", 100, 1795000000, 2048),
                PveBackupRecord("pve1", "local", "local:backup/b.vma", None, 1795000300, None),
            ),
            backup_jobs=(
                PveBackupJobRecord("job-all", True, "daily 02:00", "local", True, (), "snapshot"),
                PveBackupJobRecord("job-some", False, None, "pbs", False, (100, 101), None),
            ),
            backup_data=True,
        )
        stored = inv.latest_proxmox_facts(TARGET)
    assert stored is not None and stored.backup_data is True
    assert stored.failures == ("storage_content (pve1/pbs): http 500",)
    backups = {b.volid: b for b in stored.backups}
    assert backups["local:backup/a.vma"].vmid == 100
    assert backups["local:backup/a.vma"].ctime == 1795000000
    assert backups["local:backup/b.vma"].vmid is None and backups["local:backup/b.vma"].size is None
    jobs = {j.job_id: j for j in stored.backup_jobs}
    assert jobs["job-all"].all_guests is True and jobs["job-all"].vmids == ()
    assert jobs["job-some"].enabled is False and jobs["job-some"].vmids == (100, 101)
    usage = {s.storage: s for s in stored.storages}
    assert (usage["local"].used, usage["local"].total, usage["local"].avail) == (400, 1000, 600)
    assert usage["local"].shared is False
    assert usage["pbs"].used is None
    assert usage["pbs"].shared is True
    assert {g.vmid: g.template for g in stored.guests} == {100: False, 200: True}


def test_guest_first_seen_uses_the_earliest_collection(tmp_path):
    path = tmp_path / "inventory.db"
    with Inventory(path):
        pass  # create the current schema, then seed by hand for exact timestamps
    db = sqlite3.connect(str(path))
    for cid, ts in ((1, "2026-11-01T00:00:00+00:00"), (2, "2026-11-10T00:00:00+00:00")):
        db.execute(
            "INSERT INTO pve_collections (id, ts, target, actor, failures, backup_data)"
            " VALUES (?, ?, ?, 'test', '[]', 1)",
            (cid, ts, TARGET),
        )
    db.execute("INSERT INTO pve_guests VALUES (1, 'pve1', 100, 'qemu', 'web', 'running', 0)")
    db.execute("INSERT INTO pve_guests VALUES (2, 'pve1', 100, 'qemu', 'web', 'running', 0)")
    db.execute("INSERT INTO pve_guests VALUES (2, 'pve1', 101, 'lxc', 'db', 'running', 0)")
    db.commit()
    db.close()
    with Inventory(path) as inv:
        first = inv.proxmox_guest_first_seen(TARGET)
        assert inv.proxmox_guest_first_seen("192.168.1.99") == {}
    assert first[("pve1", 100, "qemu")] == "2026-11-01T00:00:00+00:00"
    assert first[("pve1", 101, "lxc")] == "2026-11-10T00:00:00+00:00"
