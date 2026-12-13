"""Monitor coverage honesty: SSH coverage summary + shared-storage dedupe/supersession.

Covers:
* Grouped SSH coverage summaries in both ``render_run`` and ``render_digest``
  (keeping per-host detail stored untouched in SQLite).
* All SSH edge cases: zero candidates, all rejected, all OK, mixed outcomes,
  all unreachable, not attempted, ``--only disk``, and pre-change DB digests.
* Proxmox ``shared`` flag collection and cluster-level shared-storage dedupe.
* Real-SQLite supersession regression tests: pre-change per-node findings
  superseded when evaluated as shared, reverse shared -> local transition,
  unevaluated storage still going stale (never self-resolving), and strict
  scoping leaving non-matching findings untouched.
* Rob persona transcript test verifying plain language and no jargon.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakePveTransport, FakeTlsProber, cert_info, result_of
from it_agent.connectors.proxmox import PveCollector, PveResponse
from it_agent.connectors.ssh import (
    COMMANDS,
    AuthFailed,
    HostKeyChanged,
    HostKeyUnknown,
    HostUnreachable,
    SshCollector,
    SshError,
    SshOutput,
    SshTimeout,
)
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory, PveStorageRecord
from it_agent.discovery.sweep import Sighting
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.engine import MonitorEngine
from it_agent.monitor.model import Coverage, Evaluation, Severity
from it_agent.monitor.render import (
    format_ssh_summary,
    partition_coverage,
    render_digest,
    render_findings,
    render_run,
)
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope
from it_agent.secrets import default_secrets

PVE_TARGET = "192.168.1.103"
NOW = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)

DF_OK = (
    "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
    "/dev/sda1 10000000 3000000 7000000 30% /\n"
)
APT_OK = "Listing... Done\n"
UPTIME_OK = "90000.0 1000.0\n"


class PerHostSshRunner:
    """Scripted SSH runner with per-host outcomes (success or exception)."""

    def __init__(self, host_errors: dict[str, Exception] | None = None, df_out: str = DF_OK):
        self.host_errors = host_errors or {}
        self.df_out = df_out
        self.calls: list[dict] = []

    def run(self, *, host, user, port, identity_file, argv, timeout):
        self.calls.append({"host": host, "argv": argv})
        if host in self.host_errors:
            raise self.host_errors[host]
        if argv == COMMANDS["disk"]:
            return SshOutput(0, self.df_out.encode())
        if argv == COMMANDS["patches"]:
            return SshOutput(0, APT_OK.encode())
        if argv == COMMANDS["uptime"]:
            return SshOutput(0, UPTIME_OK.encode())
        return SshOutput(0, b"")


@pytest.fixture
def key_file(tmp_path):
    key = tmp_path / "monitor-key"
    key.write_text("fake-key")
    return key


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "inventory.db"


def make_engine(
    inv: Inventory,
    store: MonitorStore,
    *,
    runner=None,
    key_file=None,
    tls=None,
    clock=None,
) -> MonitorEngine:
    ssh_coll = None
    if runner is not None and key_file is not None:
        secrets = default_secrets({"IT_AGENT_SECRET_SSH_MON": str(key_file)})
        ssh_coll = SshCollector(runner, secrets)
    return MonitorEngine(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        actor="test",
        tls_prober=tls,
        ssh_collector=ssh_coll,
        now_fn=clock or (lambda: NOW),
    )


def seed_port22_hosts(inv: Inventory, ips: list[str]) -> None:
    sightings = [
        Sighting(ip, f"aa:bb:cc:00:00:{i:02x}", f"host{i}", (22,), ("tcp",))
        for i, ip in enumerate(ips, start=1)
    ]
    inv.record(result_of("192.168.1.0/24", *sightings, ports=(22,)), "test")


# --- Problem 1: SSH coverage summary -----------------------------------------


def test_ssh_mixed_3_ok_11_rejected_grouped_in_run_and_digest_while_stored_unchanged(
    db_path, key_file
):
    ips = [f"192.168.1.{10 + i}" for i in range(14)]
    errors = {ip: AuthFailed(f"the host {ip} rejected the identity key") for ip in ips[3:]}
    runner = PerHostSshRunner(errors)
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        # Stored coverage data MUST stay intact: 11 hosts * 3 checks = 33 rows.
        stored_cov = store.coverage_for_run(report.run_id)
        assert len(stored_cov) == 33
        assert all("rejected the identity key" in c.reason for c in stored_cov)

        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="Rob's Car Wash")

    for text in (run_out, digest_out):
        assert (
            "The login-based checks (disk space, updates, uptime) reached 3 of 14 computers. "
            "The other 11 have not been set up for access yet."
        ) in text
        # Never show jargon or per-host rejection wall to the operator.
        assert "identity key" not in text.lower()
        assert "192.168.1.15" not in text
        assert "192.168.1.23" not in text


def test_ssh_zero_candidate_hosts_omits_line_and_never_says_0_of_0(db_path, key_file):
    runner = PerHostSshRunner()
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    assert "0 of 0" not in run_out
    assert "COVERAGE" not in run_out
    assert "0 of 0" not in digest_out
    assert "Everything the latest run set out to check was checked." in digest_out
    assert "login-based" not in digest_out


def test_ssh_all_hosts_ok(db_path, key_file):
    ips = ["192.168.1.11", "192.168.1.12", "192.168.1.13"]
    runner = PerHostSshRunner()
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    assert "COVERAGE" not in run_out
    assert "Everything the latest run set out to check was checked." in digest_out
    assert (
        "The login-based checks (disk space, updates, uptime) reached all 3 computers."
        in digest_out
    )


def test_ssh_all_hosts_rejected(db_path, key_file):
    ips = ["192.168.1.11", "192.168.1.12", "192.168.1.13"]
    errors = {
        "192.168.1.11": AuthFailed("the host 192.168.1.11 rejected the identity key"),
        "192.168.1.12": HostKeyUnknown(
            "the host key for 192.168.1.12 is not in known_hosts; refusing to connect"
        ),
        "192.168.1.13": AuthFailed("the host 192.168.1.13 rejected the identity key"),
    }
    runner = PerHostSshRunner(errors)
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    for text in (run_out, digest_out):
        assert (
            "The login-based checks (disk space, updates, uptime) reached 0 of 3 computers. "
            "None of them have been set up for access yet."
        ) in text
        assert "identity key" not in text.lower()
        assert "known_hosts" not in text.lower()


def test_ssh_all_hosts_unreachable(db_path, key_file):
    ips = ["192.168.1.11", "192.168.1.12"]
    errors = {ip: HostUnreachable(f"cannot reach {ip}") for ip in ips}
    runner = PerHostSshRunner(errors)
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    for text in (run_out, digest_out):
        assert (
            "The login-based checks (disk space, updates, uptime) reached 0 of 2 computers. "
            "None of them could be reached."
        ) in text


def test_ssh_mixed_failure_classes(db_path, key_file):
    ips = [f"192.168.1.{10 + i}" for i in range(6)]
    errors = {
        ips[1]: AuthFailed(f"the host {ips[1]} rejected the identity key"),
        ips[2]: HostUnreachable(f"cannot reach {ips[2]}"),
        ips[3]: SshTimeout(f"ssh to {ips[3]} did not finish within 30s"),
        ips[4]: HostKeyChanged(
            f"the host key for {ips[4]} has CHANGED since it was recorded in known_hosts"
        ),
        ips[5]: SshError(f"ssh to {ips[5]} failed (exit 255)"),
    }
    runner = PerHostSshRunner(errors)
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk", "patches", "uptime"),
            reason="weekly",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    expected = (
        "The login-based checks (disk space, updates, uptime) reached 1 of 6 computers. "
        "Of the other 5: 1 not set up for access yet, 1 unreachable, 1 timed out, "
        "2 failed for other reasons."
    )
    assert expected in run_out
    assert expected in digest_out
    assert "identity key" not in run_out.lower()
    assert "exit 255" not in run_out.lower()


def test_ssh_only_disk_names_only_disk_space_and_keeps_proxmox_notes(db_path, key_file):
    ips = ["192.168.1.11", "192.168.1.12", "192.168.1.13"]
    errors = {
        "192.168.1.12": AuthFailed("the host 192.168.1.12 rejected the identity key"),
        "192.168.1.13": AuthFailed("the host 192.168.1.13 rejected the identity key"),
    }
    runner = PerHostSshRunner(errors)
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ips)
        # Also seed a Proxmox target with one storage missing usage: its coverage
        # note must stay separate from the SSH summary.
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "local", "dir", "active", 500, 1000, 500, shared=False),
                PveStorageRecord("pve1", "pbs", "pbs", "active", None, None, None, shared=False),
            ),
        )
        eng = make_engine(inv, store, runner=runner, key_file=key_file)
        report = eng.run(
            ("disk",),
            reason="disk only",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    for text in (run_out, digest_out):
        assert (
            "The login-based check (disk space) reached 1 of 3 computers. "
            "The other 2 have not been set up for access yet."
        ) in text
        assert "updates" not in text
        assert "uptime" not in text
        assert "Proxmox storage usage is not recorded for: pve1/pbs" in text


def test_ssh_not_attempted_is_single_plain_note(db_path):
    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        seed_port22_hosts(inv, ["192.168.1.11", "192.168.1.12"])
        eng = make_engine(inv, store)
        report = eng.run(("disk", "patches", "uptime"), reason="no ssh")
        # Stored coverage still has one row per check as before.
        assert len(report.coverage) == 3
        run_out = render_run(report)
        digest_out = render_digest(store, days=7, now=NOW, title="office")

    expected = (
        "The login-based checks (disk space, updates, uptime) were not run: "
        "login access was not set up for this run (pass --ssh-user and --ssh-identity)."
    )
    for text in (run_out, digest_out):
        assert text.count(expected) == 1
        assert "- disk -:" not in text
        assert "- patches -:" not in text
        assert "- uptime -:" not in text


def test_digest_renders_pre_change_db_stored_in_old_shape(tmp_path):
    """A database written before this change (old monitor_runs/observations/coverage
    rows) must render cleanly in render_digest with grouped SSH summary."""
    path = tmp_path / "legacy.db"
    db = sqlite3.connect(str(path))
    db.executescript(
        """
        CREATE TABLE monitor_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, checks TEXT NOT NULL
        );
        CREATE TABLE monitor_observations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ts TEXT NOT NULL, check_name TEXT NOT NULL, target TEXT NOT NULL,
            subject TEXT NOT NULL, severity TEXT, detail TEXT NOT NULL
        );
        CREATE TABLE monitor_coverage (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ts TEXT NOT NULL, check_name TEXT NOT NULL, target TEXT NOT NULL,
            reason TEXT NOT NULL, display TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE monitor_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            check_name TEXT NOT NULL, target TEXT NOT NULL, subject TEXT NOT NULL,
            severity TEXT NOT NULL, status TEXT NOT NULL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_ts TEXT,
            occurrences INTEGER NOT NULL, detail TEXT NOT NULL, display TEXT NOT NULL,
            last_run_id INTEGER NOT NULL DEFAULT 0,
            UNIQUE(check_name, target, subject)
        );
        CREATE TABLE monitor_transitions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_id INTEGER NOT NULL,
            ts TEXT NOT NULL, finding_id INTEGER NOT NULL,
            kind TEXT NOT NULL, from_severity TEXT, to_severity TEXT,
            check_name TEXT NOT NULL, target TEXT NOT NULL, subject TEXT NOT NULL,
            detail TEXT NOT NULL, display TEXT NOT NULL, occurrences INTEGER NOT NULL DEFAULT 1
        );
        """
    )
    ts = "2026-12-09T08:00:00+00:00"
    db.execute(
        "INSERT INTO monitor_runs (id, ts, actor, reason, checks)"
        " VALUES (1, ?, 'cli:rob', 'old', ?)",
        (ts, json.dumps(["cert", "disk", "patches", "uptime"])),
    )
    # 2 hosts succeeded on SSH, plus 1 Proxmox storage observation on disk
    # (which must NOT count as an SSH host).
    db.execute(
        "INSERT INTO monitor_observations"
        " (run_id, ts, check_name, target, subject, severity, detail)"
        " VALUES (1, ?, 'uptime', '192.168.1.10', '', NULL, ?)",
        (ts, json.dumps({"uptime_seconds": 50000})),
    )
    db.execute(
        "INSERT INTO monitor_observations"
        " (run_id, ts, check_name, target, subject, severity, detail)"
        " VALUES (1, ?, 'disk', '192.168.1.11', '/', NULL, ?)",
        (ts, json.dumps({"mount": "/", "percent": 40})),
    )
    db.execute(
        "INSERT INTO monitor_observations"
        " (run_id, ts, check_name, target, subject, severity, detail)"
        " VALUES (1, ?, 'disk', '192.168.1.103', 'pve1/local', NULL, ?)",
        (
            ts,
            json.dumps(
                {"kind": "proxmox-storage", "node": "pve1", "storage": "local", "percent": 30}
            ),
        ),
    )
    # 4 hosts rejected across all 3 SSH checks (12 rows) + 1 timed out (3 rows).
    for i in range(20, 24):
        ip = f"192.168.1.{i}"
        for chk in ("disk", "patches", "uptime"):
            db.execute(
                "INSERT INTO monitor_coverage (run_id, ts, check_name, target, reason, display)"
                " VALUES (1, ?, ?, ?, ?, ?)",
                (ts, chk, ip, f"the host {ip} rejected the identity key", f"box{i}"),
            )
    for chk in ("disk", "patches", "uptime"):
        db.execute(
            "INSERT INTO monitor_coverage (run_id, ts, check_name, target, reason, display)"
            " VALUES (1, ?, ?, '192.168.1.25', 'connecting to 192.168.1.25 timed out', 'slowbox')",
            (ts, chk),
        )
    db.commit()
    db.close()

    with MonitorStore(path) as store:
        out = render_digest(store, days=7, now=NOW, title="Legacy Lab")

    assert (
        "The login-based checks (disk space, updates, uptime) reached 2 of 7 computers. "
        "Of the other 5: 4 not set up for access yet, 1 timed out."
    ) in out
    assert "identity key" not in out.lower()


def test_partition_and_format_unit_singular_forms():
    summary, other = partition_coverage(
        ("uptime",),
        [Coverage("uptime", "192.168.1.5", "connecting to 192.168.1.5 timed out", "nas")],
        {"192.168.1.1"},
    )
    assert other == []
    assert summary is not None
    assert format_ssh_summary(summary) == (
        "The login-based check (uptime) reached 1 of 2 computers. The other computer timed out."
    )


# --- Problem 2: Proxmox connector shared flag & real-SQLite supersession -----


def test_proxmox_connector_records_shared_flag_from_api():
    def _j(data):
        return PveResponse(200, json.dumps({"data": data}).encode())

    responses = {
        "/version": _j({"version": "8.2.2"}),
        "/nodes": _j(
            [
                {"node": "pve1", "status": "online"},
                {"node": "pve2", "status": "online"},
            ]
        ),
        "/cluster/resources": _j([]),
        "/nodes/pve1/status": _j({"uptime": 1000}),
        "/nodes/pve2/status": _j({"uptime": 1000}),
        "/nodes/pve1/storage": _j(
            [
                {"storage": "local", "type": "dir", "active": 1, "shared": 0, "content": "images"},
                {"storage": "media", "type": "cifs", "active": 1, "shared": 1, "content": "iso"},
                # shared absent here, but set on storage_status below:
                {"storage": "nas", "type": "cifs", "active": 1, "content": "iso"},
            ]
        ),
        "/nodes/pve2/storage": _j(
            [
                {"storage": "local", "type": "dir", "active": 1, "shared": 0, "content": "images"},
                {"storage": "media", "type": "cifs", "active": 1, "shared": 1, "content": "iso"},
                {"storage": "nas", "type": "cifs", "active": 1, "shared": 1, "content": "iso"},
            ]
        ),
        "/nodes/pve1/storage/local/status": _j({"used": 400, "total": 1000, "avail": 600}),
        "/nodes/pve2/storage/local/status": _j({"used": 300, "total": 1000, "avail": 700}),
        "/nodes/pve1/storage/media/status": _j({"used": 870, "total": 1000, "avail": 130}),
        "/nodes/pve2/storage/media/status": _j({"used": 872, "total": 1000, "avail": 128}),
        "/nodes/pve1/storage/nas/status": _j(
            {"used": 910, "total": 1000, "avail": 90, "shared": 1}
        ),
        "/nodes/pve2/storage/nas/status": _j({"used": 910, "total": 1000, "avail": 90}),
        "/cluster/backup": _j([]),
    }
    coll = PveCollector(
        FakePveTransport(responses), default_secrets({"IT_AGENT_SECRET_PVE_TEST": "secret"})
    )
    facts = coll.collect(PVE_TARGET, token_id="itagent@pve!agent", identity_ref="env:pve-test")
    by_key = {(s.node, s.storage): s for s in facts.storages}
    assert by_key[("pve1", "local")].shared is False
    assert by_key[("pve2", "local")].shared is False
    assert by_key[("pve1", "media")].shared is True
    assert by_key[("pve2", "media")].shared is True
    assert by_key[("pve1", "nas")].shared is True  # picked up from storage_status
    assert by_key[("pve2", "nas")].shared is True


def test_sqlite_supersession_pre_change_per_node_to_shared_and_steady_second_run(db_path):
    """Real-SQLite regression test shaped like the live pre-change lab DB:
    active per-node findings for shared storage 'media' across 3 nodes, plus
    unrelated local storage, SSH mount, and cert findings. After running with
    shared=True, exactly one cluster finding is active for 'media', the 3
    legacy findings are resolved (and visible in digest transitions), unrelated
    findings stay active, and a second run produces zero transitions/duplicates.
    """
    t0 = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)

    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        # Step 1: Seed pre-change state — per-node storage findings (shared=False),
        # plus an SSH mount finding and a cert finding to verify strict scoping.
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 870, 1000, 130, shared=False),
                PveStorageRecord("pve2", "media", "cifs", "active", 870, 1000, 130, shared=False),
                PveStorageRecord("pve3", "media", "cifs", "active", 870, 1000, 130, shared=False),
                PveStorageRecord("pve1", "local", "dir", "active", 900, 1000, 100, shared=False),
            ),
        )
        eng0 = make_engine(inv, store, clock=lambda: t0)
        r0 = eng0.run(("disk",), reason="pre-change")
        assert len(r0.transitions) == 4  # 3 per-node media + 1 local

        # Also seed an active SSH disk finding and an active cert finding directly.
        seed_run = store.start_run(
            ts=t0.isoformat(timespec="seconds"),
            actor="test",
            reason="seed-other",
            checks=("disk", "cert"),
        )
        store.apply_evaluations(
            seed_run,
            t0.isoformat(timespec="seconds"),
            [
                Evaluation(
                    "disk",
                    "192.168.1.50",
                    "/media",
                    Severity.WARN,
                    {"mount": "/media", "percent": 88},
                    "fileserver",
                ),
                Evaluation(
                    "cert",
                    "192.168.1.10",
                    "web.example:443",
                    Severity.WARN,
                    {"server_name": "web.example", "days_remaining": 10},
                    "web.example",
                ),
            ],
        )

        # Confirm pre-change DB holds 3 active legacy per-node findings for media.
        active_before = {(f.check, f.target, f.subject) for f in store.active_findings()}
        assert {
            ("disk", PVE_TARGET, "pve1/media"),
            ("disk", PVE_TARGET, "pve2/media"),
            ("disk", PVE_TARGET, "pve3/media"),
            ("disk", PVE_TARGET, "pve1/local"),
            ("disk", "192.168.1.50", "/media"),
            ("cert", "192.168.1.10", "web.example:443"),
        } == active_before

        # Step 2: New Proxmox collection marks 'media' as shared=True (slight CIFS variance).
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 868, 1000, 132, shared=True),
                PveStorageRecord("pve2", "media", "cifs", "active", 872, 1000, 128, shared=True),
                PveStorageRecord("pve3", "media", "cifs", "active", 870, 1000, 130, shared=True),
                PveStorageRecord("pve1", "local", "dir", "active", 900, 1000, 100, shared=False),
            ),
        )
        eng1 = make_engine(inv, store, clock=lambda: t1)
        r1 = eng1.run(("disk",), reason="post-change-1")

        # Exactly one cluster finding for 'media'; legacy per-node ones resolved.
        active_after_1 = store.active_findings()
        media_active = [
            f for f in active_after_1 if f.check == "disk" and f.detail.get("storage") == "media"
        ]
        assert len(media_active) == 1
        assert media_active[0].target == PVE_TARGET
        assert media_active[0].subject == "media"
        assert media_active[0].detail["shared"] is True
        assert media_active[0].detail["percent"] == 87.2

        for node in ("pve1", "pve2", "pve3"):
            legacy = store.finding("disk", PVE_TARGET, f"{node}/media")
            assert legacy is not None
            assert legacy.status == "resolved"
            assert legacy.resolved_ts == t1.isoformat(timespec="seconds")
            assert legacy.last_run_id == r1.run_id

        # Legacy superseded findings must NOT appear as stale; the unevaluated
        # SSH /media mount MUST stay active and stale (strict scoping).
        assert {(f.target, f.subject) for f in r1.stale} == {("192.168.1.50", "/media")}

        # Transitions include 1 activation + 3 superseded resolutions.
        activated = [t for t in r1.transitions if t.kind == "activated"]
        resolved = [t for t in r1.transitions if t.kind == "resolved"]
        assert [(t.target, t.subject) for t in activated] == [(PVE_TARGET, "media")]
        assert [(t.target, t.subject) for t in resolved] == [
            (PVE_TARGET, "pve1/media"),
            (PVE_TARGET, "pve2/media"),
            (PVE_TARGET, "pve3/media"),
        ]
        assert all(t.detail.get("superseded") is True for t in resolved)

        # Unrelated findings (local storage, SSH /media mount, cert) stay active!
        local_f = store.finding("disk", PVE_TARGET, "pve1/local")
        ssh_f = store.finding("disk", "192.168.1.50", "/media")
        cert_f = store.finding("cert", "192.168.1.10", "web.example:443")
        assert local_f is not None and local_f.status == "active"
        assert ssh_f is not None and ssh_f.status == "active"
        assert cert_f is not None and cert_f.status == "active"

        # Step 3: Second run with the same shared data -> quiet steady state, no duplicates.
        eng2 = make_engine(inv, store, clock=lambda: t2)
        r2 = eng2.run(("disk",), reason="post-change-2")
        assert r2.transitions == []
        media_active_2 = [
            f
            for f in store.active_findings()
            if f.check == "disk" and f.detail.get("storage") == "media"
        ]
        assert len(media_active_2) == 1

        digest_out = render_digest(store, days=7, now=t2, title="Lab")
        assert "The shared storage 'media' (192.168.1.103) is 87.2% full." in digest_out
        assert "replaced by the single shared-storage check" in digest_out


def test_sqlite_supersession_shared_evaluated_ok_still_resolves_legacy_per_node(db_path):
    """If shared storage 'media' drops below threshold (evaluated OK) in the same
    run it transitions to shared, the legacy per-node warnings still resolve."""
    t0 = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)

    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 900, 1000, 100, shared=False),
                PveStorageRecord("pve2", "media", "cifs", "active", 900, 1000, 100, shared=False),
            ),
        )
        make_engine(inv, store, clock=lambda: t0).run(("disk",), reason="r0")
        assert len(store.active_findings()) == 2

        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 400, 1000, 600, shared=True),
                PveStorageRecord("pve2", "media", "cifs", "active", 400, 1000, 600, shared=True),
            ),
        )
        r1 = make_engine(inv, store, clock=lambda: t1).run(("disk",), reason="r1")
        assert store.active_findings() == []
        assert [t.kind for t in r1.transitions] == ["resolved", "resolved"]


def test_sqlite_unevaluated_shared_storage_does_not_self_resolve_legacy_findings(db_path):
    """Preserves 'goes stale, never self-resolves': when the new collection marks
    media as shared but has no usage data (coverage only), legacy per-node findings
    must remain active and go stale."""
    t0 = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)

    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 900, 1000, 100, shared=False),
                PveStorageRecord("pve2", "media", "cifs", "active", 900, 1000, 100, shared=False),
            ),
        )
        make_engine(inv, store, clock=lambda: t0).run(("disk",), reason="r0")

        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", None, None, None, shared=True),
                PveStorageRecord("pve2", "media", "cifs", "active", None, None, None, shared=True),
            ),
        )
        r1 = make_engine(inv, store, clock=lambda: t1).run(("disk",), reason="r1")
        assert r1.transitions == []
        assert len(store.active_findings()) == 2
        assert len(r1.stale) == 2


def test_sqlite_reverse_transition_shared_to_local_has_no_duplicates_or_orphans(db_path):
    """Symmetrical supersession: a storage that was shared last collection and is
    recorded local now resolves the cluster finding and follows the per-node shape."""
    t0 = datetime(2026, 12, 8, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 9, 9, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)

    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        # Run 0: media is shared and full -> 1 cluster finding.
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "cifs", "active", 900, 1000, 100, shared=True),
                PveStorageRecord("pve2", "media", "cifs", "active", 900, 1000, 100, shared=True),
            ),
        )
        make_engine(inv, store, clock=lambda: t0).run(("disk",), reason="r0")
        assert [(f.target, f.subject) for f in store.active_findings()] == [(PVE_TARGET, "media")]

        # Run 1: media is now local (pve1 full, pve2 fine).
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=(
                PveStorageRecord("pve1", "media", "dir", "active", 910, 1000, 90, shared=False),
                PveStorageRecord("pve2", "media", "dir", "active", 300, 1000, 700, shared=False),
            ),
        )
        r1 = make_engine(inv, store, clock=lambda: t1).run(("disk",), reason="r1")

        # Cluster finding resolved as superseded; only pve1/media is active.
        shared_f = store.finding("disk", PVE_TARGET, "media")
        assert shared_f is not None and shared_f.status == "resolved"
        assert [(f.target, f.subject) for f in store.active_findings()] == [
            (PVE_TARGET, "pve1/media")
        ]
        resolved = [t for t in r1.transitions if t.kind == "resolved"]
        assert len(resolved) == 1 and resolved[0].detail.get("superseded_by") == "per-node"

        # Run 2: steady state, zero duplicates or transitions.
        r2 = make_engine(inv, store, clock=lambda: t2).run(("disk",), reason="r2")
        assert r2.transitions == []
        assert [(f.target, f.subject) for f in store.active_findings()] == [
            (PVE_TARGET, "pve1/media")
        ]

        digest_out = render_digest(store, days=7, now=t2, title="Lab")
        assert "replaced by per-node storage checks" in digest_out


# --- Persona test: Rob reading run, findings, and digest ---------------------


def test_rob_persona_run_findings_and_digest_transcript(db_path, key_file):
    """Non-technical operator (Rob) reads a realistic run, findings list, and
    weekly digest from a lab with 3 enrolled hosts, 11 unenrolled hosts, an
    expiring cert, and 2 shared Proxmox storages across 3 nodes (upgrading
    from pre-change per-node warnings)."""
    t0 = NOW - timedelta(days=1)
    ips = [f"192.168.1.{10 + i}" for i in range(14)]
    errors = {ip: AuthFailed(f"the host {ip} rejected the identity key") for ip in ips[3:]}
    runner = PerHostSshRunner(errors)
    prober = FakeTlsProber(
        {("192.168.1.10", 443, "till.local"): cert_info(NOW + timedelta(days=12))}
    )

    with Inventory(db_path) as inv, MonitorStore(db_path) as store:
        sightings = [
            Sighting("192.168.1.10", "aa:bb:cc:00:00:01", "till.local", (22, 443), ("tcp",)),
            *[
                Sighting(ip, f"aa:bb:cc:00:00:{i:02x}", f"box{i}", (22,), ("tcp",))
                for i, ip in enumerate(ips[1:], start=2)
            ],
        ]
        inv.record(result_of("192.168.1.0/24", *sightings, ports=(22, 443)), "test")

        # Seed legacy pre-change per-node findings for shared 'media' and 'nas'.
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=tuple(
                PveStorageRecord(
                    node, name, "cifs", "active", used, 1000, 1000 - used, shared=False
                )
                for node in ("pve1", "pve2", "pve3")
                for name, used in (("media", 870), ("nas", 960))
            ),
        )
        make_engine(inv, store, clock=lambda: t0).run(("disk",), reason="before")
        assert len(store.active_findings()) == 6

        # Now collection records 'media' and 'nas' as shared.
        inv.record_proxmox_facts(
            target=PVE_TARGET,
            actor="test",
            token_id="itagent@pve!agent",
            version="8.2.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(),
            storages=tuple(
                PveStorageRecord(node, name, "cifs", "active", used, 1000, 1000 - used, shared=True)
                for node in ("pve1", "pve2", "pve3")
                for name, used in (("media", 870), ("nas", 960))
            ),
        )
        eng = make_engine(
            inv, store, runner=runner, key_file=key_file, tls=prober, clock=lambda: NOW
        )
        report = eng.run(
            ("cert", "disk", "patches", "uptime"),
            reason="weekly check",
            ssh_user="itagent",
            ssh_identity="env:ssh-mon",
        )
        active = store.active_findings()
        stale = {f.id for f in active if store.is_stale(f)}
        run_text = render_run(report)
        findings_text = render_findings(active, stale)
        digest_text = render_digest(store, days=7, now=NOW, title="Rob's Car Wash")

    # Rob sees 3 real active findings: 1 crit (nas), 2 warn (media + cert) — NOT 7.
    assert len(active) == 3
    assert report.exit_code == 2  # nas at 96% is critical

    # Plain language checks across every piece of operator output.
    for text in (run_text, findings_text, digest_text):
        assert "identity key" not in text.lower()
        assert "known_hosts" not in text.lower()
        assert "exit 255" not in text.lower()
        assert "The shared storage 'media'" in text and "87.0% full" in text
        assert "The shared storage 'nas'" in text and "96.0% full" in text
        assert "certificate for till.local" in text

    # SSH coverage is ONE clear line, never 11 or 33 per-host rejection lines.
    for text in (run_text, digest_text):
        assert (
            "The login-based checks (disk space, updates, uptime) reached 3 of 14 computers. "
            "The other 11 have not been set up for access yet."
        ) in text
        assert text.count("not been set up for access") == 1

    # Findings list shows each shared storage once (not once per node).
    assert findings_text.count("shared storage 'media'") == 1
    assert findings_text.count("shared storage 'nas'") == 1
    assert "on node pve1" not in findings_text
