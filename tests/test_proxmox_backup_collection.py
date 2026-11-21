"""The Proxmox connector's backup collection: archives, jobs, storage usage.

Payloads are shaped like the real API's. The properties under test:
backup data is collected per storage with the same path discipline as
everything else, one storage's failure never sinks the others, and
malformed archive entries degrade to "skipped", never to a crash or an
invented archive.
"""

import json

from conftest import FakePveTransport
from it_agent.connectors.proxmox import PveCollector, PveResponse
from it_agent.secrets import default_secrets

CANARY = "CANARY-TOKEN-SECRET-67890"
TOKEN_ID = "itagent@pve!agent"  # noqa: S105 - a token *id*, not a secret

LOCAL_ARCHIVE = "local:backup/vzdump-qemu-100-2026_11_19-02_00_00.vma.zst"
PBS_ARCHIVE = "pbs:backup/vzdump-qemu-100-2026_11_18-02_00_00.vma.zst"


def _json(data):
    return PveResponse(200, json.dumps({"data": data}).encode())


def base_responses():
    """One node, two guests plus a template, two storages (one backup)."""
    return {
        "/version": _json({"version": "8.2.2"}),
        "/nodes": _json([{"node": "pve1", "status": "online", "maxcpu": 8}]),
        "/cluster/resources": _json(
            [
                {"type": "qemu", "node": "pve1", "vmid": 100, "name": "web", "status": "running"},
                {"type": "lxc", "node": "pve1", "vmid": 101, "name": "db", "status": "running"},
                {
                    "type": "qemu",
                    "node": "pve1",
                    "vmid": 200,
                    "name": "tmpl",
                    "status": "stopped",
                    "template": 1,
                },
            ]
        ),
        "/nodes/pve1/status": _json({"uptime": 999}),
        "/nodes/pve1/storage": _json(
            [
                {
                    "storage": "local",
                    "type": "dir",
                    "active": 1,
                    "content": "iso,vztmpl,backup",
                },
                {"storage": "iso-store", "type": "nfs", "active": 1, "content": "iso"},
            ]
        ),
        "/nodes/pve1/storage/local/status": _json({"used": 400, "total": 1000, "avail": 600}),
        "/nodes/pve1/storage/iso-store/status": _json({"used": 10, "total": 50, "avail": 40}),
        "/nodes/pve1/storage/local/content?content=backup": _json(
            [
                {
                    "volid": LOCAL_ARCHIVE,
                    "vmid": 100,
                    "ctime": 1795000000,
                    "size": 2000000,
                    "content": "backup",
                }
            ]
        ),
        "/cluster/backup": _json(
            [
                {
                    "id": "job-all",
                    "schedule": "daily 02:00",
                    "storage": "local",
                    "enabled": 1,
                    "all": 1,
                    "mode": "snapshot",
                },
                {
                    "id": "job-some",
                    "schedule": "sun 03:00",
                    "storage": "local",
                    "enabled": 0,
                    "vmid": "100,101",
                    "mode": "stop",
                },
            ]
        ),
    }


def collect_with(responses):
    transport = FakePveTransport(responses)
    coll = PveCollector(transport, default_secrets({"IT_AGENT_SECRET_PVE_TEST": CANARY}))
    facts = coll.collect("192.168.1.10", token_id=TOKEN_ID, identity_ref="env:pve-test")
    return facts, transport


# --- happy path ---------------------------------------------------------------


def test_backup_picture_is_collected():
    facts, transport = collect_with(base_responses())
    assert facts.failures == ()
    assert facts.backup_data is True
    (backup,) = facts.backups
    assert (backup.node, backup.storage, backup.volid) == ("pve1", "local", LOCAL_ARCHIVE)
    assert backup.vmid == 100 and backup.ctime == 1795000000 and backup.size == 2000000
    jobs = {j.id: j for j in facts.backup_jobs}
    assert jobs["job-all"].enabled is True and jobs["job-all"].all_guests is True
    assert jobs["job-all"].schedule == "daily 02:00" and jobs["job-all"].mode == "snapshot"
    assert jobs["job-some"].enabled is False and jobs["job-some"].vmids == (100, 101)
    usage = {s.storage: s for s in facts.storages}
    assert (usage["local"].used, usage["local"].total, usage["local"].avail) == (400, 1000, 600)
    assert (usage["iso-store"].used, usage["iso-store"].total) == (10, 50)
    templates = {g.vmid: g.template for g in facts.guests}
    assert templates == {100: False, 101: False, 200: True}
    # The iso-only storage was never asked for a backup listing.
    assert not any("iso-store/content" in p for p in transport.paths())


def test_storage_without_declared_content_types_is_asked_anyway():
    responses = base_responses()
    # No "content" key at all: the types are unknowable, so the listing
    # is requested — and its clean API error is a recorded failure.
    responses["/nodes/pve1/storage"] = _json([{"storage": "mystery", "type": "dir", "active": 1}])
    responses["/nodes/pve1/storage/mystery/status"] = _json({"used": 1, "total": 2, "avail": 1})
    responses["/nodes/pve1/storage/mystery/content?content=backup"] = PveResponse(500, b"")
    facts, transport = collect_with(responses)
    assert "/nodes/pve1/storage/mystery/content?content=backup" in transport.paths()
    assert "storage_content (pve1/mystery): http 500" in facts.failures
    assert facts.backups == ()  # nothing invented from the failed listing


# --- partial failure ------------------------------------------------------------


def test_one_storages_content_failure_keeps_the_others():
    responses = base_responses()
    responses["/nodes/pve1/storage"] = _json(
        [
            {"storage": "local", "type": "dir", "active": 1, "content": "backup"},
            {"storage": "pbs", "type": "pbs", "active": 1, "content": "backup"},
        ]
    )
    responses["/nodes/pve1/storage/pbs/status"] = _json({"used": 5, "total": 10, "avail": 5})
    responses["/nodes/pve1/storage/pbs/content?content=backup"] = PveResponse(500, b"no")
    facts, _ = collect_with(responses)
    assert [b.volid for b in facts.backups] == [LOCAL_ARCHIVE]
    assert "storage_content (pve1/pbs): http 500" in facts.failures
    # The failed storage itself is still recorded, usage included.
    assert {s.storage for s in facts.storages} == {"local", "pbs"}


def test_storage_status_failure_keeps_the_storage_with_unknown_usage():
    responses = base_responses()
    responses["/nodes/pve1/storage/local/status"] = PveResponse(500, b"")
    facts, _ = collect_with(responses)
    (local,) = [s for s in facts.storages if s.storage == "local"]
    assert local.used is None and local.total is None and local.avail is None
    assert "storage_status (pve1/local): http 500" in facts.failures
    assert len(facts.backups) == 1  # archives are a separate read; unaffected


def test_backup_jobs_failure_is_recorded_not_fatal():
    responses = base_responses()
    responses["/cluster/backup"] = PveResponse(500, b"")
    facts, _ = collect_with(responses)
    assert facts.backup_jobs == ()
    assert "backup_jobs: http 500" in facts.failures
    assert len(facts.backups) == 1 and facts.backup_data is True


# --- malformed API data ---------------------------------------------------------


def test_malformed_archive_entries_are_skipped_not_invented():
    responses = base_responses()
    responses["/nodes/pve1/storage/local/content?content=backup"] = _json(
        [
            {"volid": "local:backup/ok.vma", "vmid": 100, "ctime": 1795000000, "size": 10},
            {"volid": "local:backup/no-date.vma", "vmid": 100, "size": 10},  # no ctime: skip
            {"vmid": 100, "ctime": 1795000000, "size": 10},  # no volid: skip
            {
                "volid": "local:backup/no-vmid.vma",
                "ctime": "1795000100",  # a string ctime still parses
                "size": 99999999999999999999,  # huge sizes are kept as-is
            },
            "not-a-dict",
        ]
    )
    facts, _ = collect_with(responses)
    by_volid = {b.volid: b for b in facts.backups}
    assert set(by_volid) == {"local:backup/ok.vma", "local:backup/no-vmid.vma"}
    orphan = by_volid["local:backup/no-vmid.vma"]
    assert orphan.vmid is None and orphan.ctime == 1795000100
    assert orphan.size == 99999999999999999999


def test_malformed_job_entries_are_skipped_and_defaults_hold():
    responses = base_responses()
    responses["/cluster/backup"] = _json(
        [
            {"schedule": "daily"},  # no id: skip
            {"id": "job-int", "vmid": 100},  # enabled absent: defaults to enabled
            "junk",
        ]
    )
    facts, _ = collect_with(responses)
    (job,) = facts.backup_jobs
    assert job.id == "job-int" and job.enabled is True and job.vmids == (100,)
    assert job.all_guests is False


def test_malicious_storage_names_never_reach_a_url():
    responses = base_responses()
    responses["/nodes/pve1/storage"] = _json(
        [
            {"storage": "../evil", "type": "dir", "active": 1, "content": "backup"},
            {"storage": "a b", "type": "dir", "active": 1, "content": "backup"},
            {"storage": "local", "type": "dir", "active": 1, "content": "iso,vztmpl,backup"},
        ]
    )
    facts, transport = collect_with(responses)
    assert facts.failures.count("node_storage: unusable storage name in API response") == 2
    assert {s.storage for s in facts.storages} == {"local"}
    for path in transport.paths():
        assert "evil" not in path and ".." not in path and "a b" not in path
