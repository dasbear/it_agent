"""The backup check: freshness measured from collected Proxmox data.

Collections are seeded by hand (direct SQL through the inventory's
connection) because ``record_proxmox_facts`` stamps collections with
the current time, and these tests need exact first-sighting ages.
"""

import json
from datetime import UTC, datetime

import pytest

from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.monitor.checks import Context, check_backup
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope

TARGET = "192.168.1.103"
NOW = datetime(2026, 11, 20, 12, 0, 0, tzinfo=UTC)
NOW_EPOCH = int(NOW.timestamp())
HOUR = 3600


def iso(epoch):
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store, *, profile=None):
    return Context(
        inventory=inv,
        store=store,
        profile=profile or Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=NOW,
        display_name=lambda ip: ip,
    )


def guest(vmid, name="web", template=0, node="pve1", gtype="qemu"):
    return (node, vmid, gtype, name, "running", template)


def archive(vmid, *, age_hours=None, ctime=None, volid=None, storage="local"):
    if ctime is None:
        ctime = NOW_EPOCH - int(age_hours * HOUR)
    return ("pve1", storage, volid or f"local:backup/vzdump-{vmid}-{ctime}.vma", vmid, ctime, 1000)


def job(job_id="job-all", enabled=1, all_guests=1, vmids=()):
    return (
        job_id,
        enabled,
        "daily 02:00",
        "local",
        all_guests,
        json.dumps(list(vmids)),
        "snapshot",
    )


def seed_collection(
    inv,
    *,
    ts_epoch=None,
    ts=None,
    guests=(),
    backups=(),
    jobs=(),
    storages=(),
    failures=(),
    backup_data=True,
):
    with inv._db:
        cur = inv._db.execute(
            "INSERT INTO pve_collections (ts, target, actor, token_id, version,"
            " tls_insecure, failures, backup_data) VALUES (?,?,?,?,?,?,?,?)",
            (
                ts if ts is not None else iso(ts_epoch),
                TARGET,
                "test",
                "itagent@pve!agent",
                "8.2.2",
                0,
                json.dumps(list(failures)),
                1 if backup_data else 0,
            ),
        )
        cid = int(cur.lastrowid or 0)
        inv._db.executemany(
            "INSERT INTO pve_guests VALUES (?,?,?,?,?,?,?)", [(cid, *g) for g in guests]
        )
        inv._db.executemany(
            "INSERT INTO pve_storages (collection_id, node, storage, type, status,"
            " used, total, avail) VALUES (?,?,?,?,?,?,?,?)",
            [(cid, *s) for s in storages],
        )
        inv._db.executemany(
            "INSERT INTO pve_backups VALUES (?,?,?,?,?,?,?)", [(cid, *b) for b in backups]
        )
        inv._db.executemany(
            "INSERT INTO pve_backup_jobs VALUES (?,?,?,?,?,?,?,?)", [(cid, *j) for j in jobs]
        )
    return cid


def by_subject(out):
    return {e.subject: e for e in out.evaluations}


# --- freshness ------------------------------------------------------------------


def test_fresh_backup_is_ok(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=1)],
        jobs=[job()],
    )
    out = check_backup(ctx(inv, store))
    ev = by_subject(out)["vmid-100"]
    assert ev.severity is None and ev.detail["kind"] == "freshness"
    assert ev.detail["age_hours"] == 1.0


def test_backup_warn_and_crit_boundaries(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100), guest(101), guest(102), guest(103)],
        backups=[
            archive(100, age_hours=47),  # inside the warn window: fine
            archive(101, age_hours=48),  # exactly at the warn threshold: warn
            archive(102, age_hours=95),  # past warn, short of crit: warn
            archive(103, age_hours=96),  # exactly at the crit threshold: crit
        ],
        jobs=[job()],
    )
    evs = by_subject(check_backup(ctx(inv, store)))
    assert evs["vmid-100"].severity is None
    assert evs["vmid-101"].severity == Severity.WARN
    assert evs["vmid-102"].severity == Severity.WARN
    assert evs["vmid-103"].severity == Severity.CRIT
    assert evs["vmid-103"].detail["last_backup"] == iso(NOW_EPOCH - 96 * HOUR)


def test_newest_archive_across_storages_wins(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[
            archive(100, age_hours=200, storage="local"),
            archive(100, age_hours=2, storage="pbs"),
        ],
        jobs=[job()],
    )
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity is None and ev.detail["archives"] == 2


# --- templates, grace, missing backups -------------------------------------------


def test_template_guests_need_no_backups(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH - 500 * HOUR,
        guests=[guest(200, name="tmpl", template=1)],
        jobs=[],
    )
    out = check_backup(ctx(inv, store))
    assert "vmid-200" not in by_subject(out)
    # A cluster of only templates does not trip the no-jobs warning.
    assert by_subject(out)["backup-jobs"].severity is None


def test_new_guest_is_within_grace(inv, store):
    seed_collection(inv, ts_epoch=NOW_EPOCH - HOUR, guests=[guest(100)], jobs=[job()])
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity is None and ev.detail["kind"] == "no-backup"
    assert ev.detail["guest_age_hours"] == 1.0


def test_old_guest_without_any_backup_warns(inv, store):
    seed_collection(inv, ts_epoch=NOW_EPOCH - 100 * HOUR, guests=[guest(100)], jobs=[job()])
    seed_collection(inv, ts_epoch=NOW_EPOCH, guests=[guest(100)], jobs=[job()])
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity == Severity.WARN and ev.detail["kind"] == "no-backup"
    assert ev.detail["covered_by_job"] is True  # an enabled all-guest job exists
    assert ev.detail["guest_age_hours"] == 100.0


def test_no_backup_without_a_covering_job_still_warns(inv, store):
    seed_collection(inv, ts_epoch=NOW_EPOCH - 100 * HOUR, guests=[guest(100)], jobs=[])
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity == Severity.WARN and ev.detail["covered_by_job"] is False


def test_guest_without_an_age_signal_warns(inv, store):
    # A collection timestamp that will not parse is no basis for grace.
    seed_collection(inv, ts="not-a-timestamp", guests=[guest(100)], jobs=[job()])
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity == Severity.WARN and ev.detail["guest_age_hours"] is None


# --- clock skew -------------------------------------------------------------------


def test_only_future_archives_warn_as_clock_skew(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, ctime=NOW_EPOCH + HOUR)],
        jobs=[job()],
    )
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity == Severity.WARN and ev.detail["kind"] == "clock-skew"
    assert ev.detail["clock_skew"]["future_archives"] == 1


def test_future_archive_does_not_mask_a_stale_backup(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=200), archive(100, ctime=NOW_EPOCH + HOUR)],
        jobs=[job()],
    )
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity == Severity.CRIT  # judged by the newest honest archive
    assert ev.detail["last_backup"] == iso(NOW_EPOCH - 200 * HOUR)
    assert ev.detail["clock_skew"]["future_archives"] == 1


def test_future_archive_beside_a_fresh_one_is_noted_not_flagged(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=1), archive(100, ctime=NOW_EPOCH + HOUR)],
        jobs=[job()],
    )
    ev = by_subject(check_backup(ctx(inv, store)))["vmid-100"]
    assert ev.severity is None and ev.detail["clock_skew"]["future_archives"] == 1


# --- jobs -------------------------------------------------------------------------


def test_no_jobs_at_all_warns_at_cluster_level(inv, store):
    seed_collection(
        inv, ts_epoch=NOW_EPOCH, guests=[guest(100)], backups=[archive(100, age_hours=1)], jobs=[]
    )
    ev = by_subject(check_backup(ctx(inv, store)))["backup-jobs"]
    assert ev.severity == Severity.WARN
    assert ev.detail["jobs_defined"] == 0 and ev.detail["guests"] == 1


def test_all_jobs_disabled_warns_too(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=1)],
        jobs=[job(enabled=0)],
    )
    ev = by_subject(check_backup(ctx(inv, store)))["backup-jobs"]
    assert ev.severity == Severity.WARN and ev.detail["jobs_defined"] == 1


def test_no_jobs_warning_fires_once_across_runs(inv, store):
    seed_collection(
        inv, ts_epoch=NOW_EPOCH, guests=[guest(100)], backups=[archive(100, age_hours=1)], jobs=[]
    )
    c = ctx(inv, store)
    run1 = store.start_run(ts=iso(NOW_EPOCH), actor="test", reason="t", checks=("backup",))
    first = store.apply_evaluations(run1, iso(NOW_EPOCH), check_backup(c).evaluations)
    assert [t.kind for t in first if t.subject == "backup-jobs"] == ["activated"]
    run2 = store.start_run(ts=iso(NOW_EPOCH), actor="test", reason="t", checks=("backup",))
    second = store.apply_evaluations(run2, iso(NOW_EPOCH), check_backup(c).evaluations)
    assert second == []  # the dedupe fingerprint is stable: no repeat alert
    # And when a job appears, the finding resolves.
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=1)],
        jobs=[job()],
    )
    run3 = store.start_run(ts=iso(NOW_EPOCH), actor="test", reason="t", checks=("backup",))
    third = store.apply_evaluations(run3, iso(NOW_EPOCH), check_backup(c).evaluations)
    assert [t.kind for t in third if t.subject == "backup-jobs"] == ["resolved"]


# --- orphans ----------------------------------------------------------------------


def test_orphaned_archives_are_observations_never_findings(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=1), archive(999, age_hours=300)],
        jobs=[job()],
    )
    out = check_backup(ctx(inv, store))
    ev = by_subject(out)["orphaned-vmid-999"]
    assert ev.severity is None and ev.detail["kind"] == "orphaned-archives"
    run = store.start_run(ts=iso(NOW_EPOCH), actor="test", reason="t", checks=("backup",))
    store.apply_evaluations(run, iso(NOW_EPOCH), out.evaluations)
    assert store.active_findings() == []


# --- degraded data ------------------------------------------------------------------


def test_collection_predating_backup_collection_is_coverage(inv, store):
    seed_collection(
        inv, ts_epoch=NOW_EPOCH, guests=[guest(100)], backups=[], jobs=[], backup_data=False
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []
    (cov,) = out.coverage
    assert cov.target == TARGET and "predates backup collection" in cov.reason


def test_partial_archive_listing_is_coverage_not_a_guess(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=500)],
        jobs=[job()],
        failures=["storage_content (pve1/pbs): http 500"],
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []  # the stale archive is NOT judged on partial data
    assert any("archive listing" in c.reason and "incomplete" in c.reason for c in out.coverage)


def test_jobs_failure_skips_only_the_jobs_evaluation(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=100)],
        jobs=[],
        failures=["backup_jobs: http 500"],
    )
    out = check_backup(ctx(inv, store))
    evs = by_subject(out)
    assert evs["vmid-100"].severity == Severity.CRIT  # freshness still judged
    assert "backup-jobs" not in evs  # but the jobs question is left open
    assert any("job definitions could not be collected" in c.reason for c in out.coverage)


# --- listing failures partitioned by storage status --------------------------
#
# Found live: the CIFS `nas` storage is inactive on two nodes, its archive
# listing fails with HTTP 500 there, and the old all-or-nothing rule then
# skipped the whole backup verdict even though every active storage had
# listed fine. Failures confined to inactive storages now note the gap
# and judge freshness from the listed storages; anything else still blocks.


def storage_row(node, name, status, stype="dir"):
    return (node, name, stype, status, None, None, None)


def test_inactive_storage_listing_failure_still_judges_freshness(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100), guest(101, name="db")],
        backups=[archive(100, age_hours=500), archive(101, age_hours=1)],
        jobs=[job()],
        storages=[
            storage_row("pve1", "local", "active"),
            storage_row("pve", "nas", "inactive", "cifs"),
            storage_row("pve3", "nas", "inactive", "cifs"),
        ],
        failures=[
            "storage_content (pve/nas): http 500",
            "storage_content (pve3/nas): http 500",
        ],
    )
    out = check_backup(ctx(inv, store))
    evs = by_subject(out)
    assert evs["vmid-100"].severity == Severity.CRIT  # stale guest still judged
    assert evs["vmid-101"].severity is None  # fresh guest still OK
    notes = [c.reason for c in out.coverage if "inactive storage" in c.reason]
    assert any("pve/nas" in r and "remaining storages" in r for r in notes)
    assert any("pve3/nas" in r for r in notes)  # one note per failed storage


def test_active_storage_listing_failure_still_blocks(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=500)],
        jobs=[job()],
        storages=[storage_row("pve1", "pbs", "active", "pbs")],
        failures=["storage_content (pve1/pbs): http 500"],
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []
    assert any("incomplete" in c.reason for c in out.coverage)
    assert not any("inactive storage" in c.reason for c in out.coverage)


def test_mixed_inactive_and_active_listing_failures_block(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=500)],
        jobs=[job()],
        storages=[
            storage_row("pve", "nas", "inactive", "cifs"),
            storage_row("pve1", "pbs", "active", "pbs"),
        ],
        failures=[
            "storage_content (pve/nas): http 500",
            "storage_content (pve1/pbs): http 500",
        ],
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []  # one active failure is enough to block
    assert any("incomplete" in c.reason for c in out.coverage)


def test_unknown_status_listing_failure_blocks(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=500)],
        jobs=[job()],
        storages=[storage_row("pve1", "pbs", None, "pbs")],  # status not recorded
        failures=["storage_content (pve1/pbs): http 500"],
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []
    assert any("incomplete" in c.reason for c in out.coverage)


def test_node_storage_failure_blocks_even_with_inactive_failures(inv, store):
    seed_collection(
        inv,
        ts_epoch=NOW_EPOCH,
        guests=[guest(100)],
        backups=[archive(100, age_hours=500)],
        jobs=[job()],
        storages=[storage_row("pve", "nas", "inactive", "cifs")],
        failures=[
            "storage_content (pve/nas): http 500",
            "node_storage: http 500",
        ],
    )
    out = check_backup(ctx(inv, store))
    assert out.evaluations == []  # what storages pve3 has is unknown
    assert any("incomplete" in c.reason for c in out.coverage)
