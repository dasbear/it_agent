"""Tests for plain-language "Why it matters" + "What to do" finding explanations.

Covers:
* Every check variant emitted by ``it_agent.monitor.checks`` (cert, disk,
  patches, backup, dns, dhcp, uptime) — both unit-level guidance and rendered
  ``monitor findings`` / ``monitor digest`` output.
* Missing-detail, partial old-DB records, corrupt types, and unknown/future
  check types degrading safely to ``GENERIC_GUIDANCE`` (never raising, never
  blank).
* Single-placement guarantee in ``render_digest`` (no duplicate explanations
  when an active finding also appears in ``## Changes in the period``).
* Determinism, brevity (1-2 sentences), and absence of jargon (e.g. ``VMID``).
* Realistic live-lab end-to-end findings + digest rendering through SQLite
  (stale backups, expired/expiring certs, full shared/local storage, patches,
  uptime) plus CLI integration.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakeResolver, FakeSshRunner, FakeTlsProber, cert_info
from it_agent.cli import main
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting, SweepResult
from it_agent.monitor.explain import (
    GENERIC_GUIDANCE,
    FindingGuidance,
    explain_finding,
    explain_record,
)
from it_agent.monitor.model import Coverage, Evaluation, FindingRecord, Severity
from it_agent.monitor.render import render_digest, render_findings
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile, ProfileStore

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


def _record(
    check: str,
    detail: dict,
    *,
    target: str = "192.168.1.10",
    subject: str = "sub",
    display: str = "box1",
    severity: Severity = Severity.WARN,
    finding_id: int = 1,
) -> FindingRecord:
    return FindingRecord(
        id=finding_id,
        check=check,
        target=target,
        subject=subject,
        severity=severity,
        status="active",
        first_seen="2026-11-10T08:00:00+00:00",
        last_seen="2026-11-19T08:00:00+00:00",
        resolved_ts=None,
        occurrences=1,
        detail=detail,
        display=display,
        last_run_id=1,
    )


def _sentence_count(text: str) -> int:
    """Count sentences roughly by terminal punctuation."""
    parts = [p.strip() for p in text.strip().split(". ") if p.strip()]
    return len(parts)


def _assert_valid_non_generic(
    f: FindingRecord,
    *,
    expected_facts: tuple[str, ...],
    forbidden: tuple[str, ...] = ("VMID",),
) -> tuple[FindingGuidance, str]:
    g = explain_record(f)
    assert g != GENERIC_GUIDANCE
    assert g.why.strip()
    assert g.action.strip()
    assert 1 <= _sentence_count(g.why) <= 2
    assert 1 <= _sentence_count(g.action) <= 2

    rendered = render_findings([f], set())
    why_line = f"  Why it matters: {g.why}"
    action_line = f"  What to do: {g.action}"
    assert why_line in rendered
    assert action_line in rendered

    combined = f"{g.why} {g.action}"
    for fact in expected_facts:
        assert fact in combined, f"Expected fact {fact!r} in explanation: {combined!r}"
    for bad in forbidden:
        assert bad not in combined, f"Unexpected jargon {bad!r} in explanation: {combined!r}"
    return g, rendered


# --- cert variants ------------------------------------------------------------


def test_explain_cert_expired():
    f = _record(
        "cert",
        {
            "ip": "192.168.1.10",
            "port": 443,
            "server_name": "portal.robscarwash.local",
            "not_before": "2025-11-01T00:00:00+00:00",
            "not_after": "2026-11-01T00:00:00+00:00",
            "days_remaining": -18,
            "expired": True,
            "not_yet_valid": False,
        },
        subject="portal.robscarwash.local:443",
        display="portal.robscarwash.local",
        severity=Severity.CRIT,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("portal.robscarwash.local", "2026-11-01"),
    )
    assert "warning" in g.why.lower()
    assert "renew" in g.action.lower()


def test_explain_cert_not_yet_valid():
    f = _record(
        "cert",
        {
            "ip": "192.168.1.10",
            "port": 443,
            "server_name": "newsite.local",
            "not_before": "2026-12-01T00:00:00+00:00",
            "not_after": "2027-12-01T00:00:00+00:00",
            "days_remaining": 377,
            "expired": False,
            "not_yet_valid": True,
        },
        subject="newsite.local:443",
        display="newsite.local",
        severity=Severity.CRIT,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("newsite.local", "2026-12-01"),
    )
    assert "clock" in g.action.lower() or "dates" in g.action.lower()


def test_explain_cert_expiring_crit_and_warn():
    f_crit = _record(
        "cert",
        {
            "ip": "192.168.1.10",
            "port": 443,
            "server_name": "till.local",
            "not_after": "2026-11-28T12:00:00+00:00",
            "days_remaining": 9,
            "expired": False,
            "not_yet_valid": False,
        },
        subject="till.local:443",
        display="till.local",
        severity=Severity.CRIT,
    )
    g_crit, _ = _assert_valid_non_generic(
        f_crit,
        expected_facts=("till.local", "2026-11-28", "9 days"),
    )
    assert "this week" in g_crit.action.lower()

    f_warn = _record(
        "cert",
        {
            "ip": "192.168.1.10",
            "port": 443,
            "server_name": "booking.local",
            "not_after": "2026-12-14T12:00:00+00:00",
            "days_remaining": 25,
            "expired": False,
            "not_yet_valid": False,
        },
        subject="booking.local:443",
        display="booking.local",
        severity=Severity.WARN,
    )
    g_warn, _ = _assert_valid_non_generic(
        f_warn,
        expected_facts=("booking.local", "2026-12-14", "25 days"),
    )
    assert "before 2026-12-14" in g_warn.action

    # Zero-day and single-day edge cases read cleanly.
    g_today = explain_finding(
        "cert",
        {
            "server_name": "till.local",
            "not_after": "2026-11-19T18:00:00+00:00",
            "days_remaining": 0,
            "expired": False,
            "not_yet_valid": False,
        },
        "till.local",
        "192.168.1.10",
        severity=Severity.CRIT,
    )
    assert "today" in g_today.action.lower()

    g_one = explain_finding(
        "cert",
        {
            "server_name": "till.local",
            "not_after": "2026-11-20T18:00:00+00:00",
            "days_remaining": 1,
            "expired": False,
            "not_yet_valid": False,
        },
        "till.local",
        "192.168.1.10",
        severity=Severity.CRIT,
    )
    assert "1 day left" in g_one.action


# --- disk variants ------------------------------------------------------------


def test_explain_disk_host_filesystem():
    f_root = _record(
        "disk",
        {"mount": "/", "source": "/dev/sda1", "percent": 91, "used_kb": 910, "total_kb": 1000},
        target="192.168.1.20",
        subject="/",
        display="pos-server",
        severity=Severity.WARN,
    )
    g_root, _ = _assert_valid_non_generic(
        f_root,
        expected_facts=("pos-server", "91%", "main drive"),
    )
    assert "slows" in g_root.why.lower()

    f_var = _record(
        "disk",
        {"mount": "/var", "source": "/dev/sdb1", "percent": 97, "used_kb": 970, "total_kb": 1000},
        target="192.168.1.20",
        subject="/var",
        display="pos-server",
        severity=Severity.CRIT,
    )
    g_var, _ = _assert_valid_non_generic(
        f_var,
        expected_facts=("pos-server", "97%", "/var"),
    )
    assert "right away" in g_var.action.lower()


def test_explain_disk_proxmox_shared_storage():
    f = _record(
        "disk",
        {
            "kind": "proxmox-storage",
            "shared": True,
            "storage": "nas",
            "nodes": ["pve1", "pve2", "pve3"],
            "percent": 96.0,
            "used": 960,
            "total": 1000,
            "avail": 40,
        },
        target="192.168.1.103",
        subject="nas",
        display="pve1",
        severity=Severity.CRIT,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("nas", "96.0%"),
    )
    assert "backups fail" in g.why.lower()
    assert "right away" in g.action.lower()


def test_explain_disk_proxmox_local_storage():
    f = _record(
        "disk",
        {
            "kind": "proxmox-storage",
            "node": "pve2",
            "storage": "local-lvm",
            "percent": 88.5,
            "used": 885,
            "total": 1000,
            "avail": 115,
        },
        target="192.168.1.103",
        subject="pve2/local-lvm",
        display="pve1",
        severity=Severity.WARN,
    )
    _assert_valid_non_generic(
        f,
        expected_facts=("local-lvm", "pve2", "88.5%"),
    )


# --- patches variant ----------------------------------------------------------


def test_explain_patches_security_updates():
    f_many = _record(
        "patches",
        {"security": 4, "upgradable": 12},
        target="192.168.1.20",
        subject="security-updates",
        display="pos-server",
        severity=Severity.WARN,
    )
    g_many, _ = _assert_valid_non_generic(
        f_many,
        expected_facts=("pos-server", "4 security updates"),
    )
    assert "restart" in g_many.action.lower()

    f_one = _record(
        "patches",
        {"security": 1, "upgradable": 1},
        target="192.168.1.20",
        subject="security-updates",
        display="pos-server",
        severity=Severity.WARN,
    )
    _assert_valid_non_generic(
        f_one,
        expected_facts=("pos-server", "1 security update"),
    )


# --- backup variants ----------------------------------------------------------


def test_explain_backup_stale_archive():
    f = _record(
        "backup",
        {
            "kind": "freshness",
            "guest": "midgard",
            "vmid": 100,
            "node": "pve1",
            "type": "qemu",
            "archives": 2,
            "last_backup": "2026-11-01T02:00:00+00:00",
            "age_seconds": 18 * 86400,
            "age_hours": 432.0,
        },
        target="192.168.1.103",
        subject="vmid-100",
        display="pve1",
        severity=Severity.CRIT,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("midgard", "2026-11-01"),
        forbidden=("VMID", "100"),
    )
    assert "the midgard computer" in g.why
    assert "plugged in" in g.action.lower()


def test_explain_backup_stale_unnamed_guest_avoids_vmid_jargon():
    f = _record(
        "backup",
        {
            "kind": "freshness",
            "guest": "VMID 105",
            "vmid": 105,
            "last_backup": "2026-11-02T02:00:00+00:00",
            "age_seconds": 17 * 86400,
        },
        target="192.168.1.103",
        subject="vmid-105",
        display="pve1",
        severity=Severity.CRIT,
    )
    _assert_valid_non_generic(
        f,
        expected_facts=("computer 105", "2026-11-02"),
        forbidden=("VMID",),
    )


def test_explain_backup_no_archive_not_covered_by_job():
    f = _record(
        "backup",
        {
            "kind": "no-backup",
            "guest": "accounting",
            "vmid": 101,
            "node": "pve1",
            "type": "qemu",
            "archives": 0,
            "covered_by_job": False,
        },
        target="192.168.1.103",
        subject="vmid-101",
        display="pve1",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("accounting",),
        forbidden=("VMID",),
    )
    assert "no backup copy" in g.why.lower()
    assert "add accounting" in g.action.lower()


def test_explain_backup_no_archive_covered_by_job():
    f = _record(
        "backup",
        {
            "kind": "no-backup",
            "guest": "heimdall",
            "vmid": 102,
            "node": "pve1",
            "type": "lxc",
            "archives": 0,
            "covered_by_job": True,
        },
        target="192.168.1.103",
        subject="vmid-102",
        display="pve1",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("heimdall",),
        forbidden=("VMID",),
    )
    assert "schedule" in g.why.lower()
    assert "plugged in" in g.action.lower()


def test_explain_backup_no_enabled_job_disabled_vs_missing():
    f_disabled = _record(
        "backup",
        {
            "kind": "no-scheduled-jobs",
            "jobs_defined": 2,
            "jobs_enabled": 0,
            "guests": 5,
        },
        target="192.168.1.103",
        subject="backup-jobs",
        display="pve1",
        severity=Severity.WARN,
    )
    g_disabled, _ = _assert_valid_non_generic(
        f_disabled,
        expected_facts=("pve1", "5 computers"),
    )
    assert "turned off" in g_disabled.why.lower()
    assert "re-enable" in g_disabled.action.lower()

    f_none = _record(
        "backup",
        {
            "kind": "no-scheduled-jobs",
            "jobs_defined": 0,
            "jobs_enabled": 0,
            "guests": 1,
        },
        target="192.168.1.103",
        subject="backup-jobs",
        display="pve1",
        severity=Severity.WARN,
    )
    g_none, _ = _assert_valid_non_generic(
        f_none,
        expected_facts=("pve1", "1 computer"),
    )
    assert "set up" in g_none.action.lower()


def test_explain_backup_clock_skew():
    f = _record(
        "backup",
        {
            "kind": "clock-skew",
            "guest": "midgard",
            "vmid": 100,
            "clock_skew": {
                "future_archives": 2,
                "newest_future_archive": "2027-01-15T00:00:00+00:00",
            },
        },
        target="192.168.1.103",
        subject="vmid-100",
        display="pve1",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("midgard", "2027-01-15"),
        forbidden=("VMID",),
    )
    assert "clock" in g.action.lower()


# --- dns variants -------------------------------------------------------------


def test_explain_dns_does_not_resolve():
    f = _record(
        "dns",
        {"name": "printer.local", "error": "NXDOMAIN", "expected": ["192.168.1.50"]},
        target="printer.local",
        subject="resolution",
        display="printer.local",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("printer.local",),
        forbidden=("NXDOMAIN",),
    )
    assert "don't need to do anything today" in g.action.lower()


def test_explain_dns_mismatch():
    f = _record(
        "dns",
        {
            "name": "till.local",
            "resolved": ["192.168.1.99"],
            "expected": ["192.168.1.10"],
        },
        target="till.local",
        subject="resolution",
        display="till.local",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("till.local", "192.168.1.99", "192.168.1.10"),
    )
    assert "wrong computer" in g.why.lower()


# --- dhcp variants ------------------------------------------------------------


def test_explain_dhcp_mac_conflict():
    f = _record(
        "dhcp",
        {
            "kind": "mac-conflict",
            "mac_a": "aa:bb:cc:00:00:01",
            "mac_b": "aa:bb:cc:00:00:02",
            "sweeps": [1, 2],
        },
        target="192.168.1.50",
        subject="mac-conflict",
        display="receipt-printer",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("receipt-printer", "192.168.1.50"),
        forbidden=("MAC", "aa:bb:cc"),
    )
    assert "receipt-printer (192.168.1.50)" in g.why
    assert "don't need to do anything today" in g.action.lower()


def test_explain_dhcp_pool_usage():
    f = _record(
        "dhcp",
        {"kind": "pool-usage", "up": 235, "probed": 254, "percent": 92.5},
        target="192.168.1.0/24",
        subject="pool-usage",
        display="192.168.1.0/24",
        severity=Severity.WARN,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("192.168.1.0/24", "92.5%"),
    )
    assert "connect" in g.why.lower()


# --- uptime variants ----------------------------------------------------------


def test_explain_uptime_rebooted():
    f = _record(
        "uptime",
        {"uptime_seconds": 720, "previous_uptime_seconds": 864000},
        target="192.168.1.20",
        subject="rebooted",
        display="pos-server",
        severity=Severity.INFO,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("pos-server", "12 minutes"),
    )
    assert "don't need to do anything today" in g.action.lower()


def test_explain_uptime_recently_rebooted():
    f = _record(
        "uptime",
        {"uptime_seconds": 300, "threshold_seconds": 600},
        target="192.168.1.20",
        subject="recently-rebooted",
        display="pos-server",
        severity=Severity.INFO,
    )
    g, _ = _assert_valid_non_generic(
        f,
        expected_facts=("pos-server", "5 minutes"),
    )
    assert "don't need to do anything today" in g.action.lower()


# --- degradation & old-DB resilience ------------------------------------------


@pytest.mark.parametrize("check", ["temperature", "raid", "future-check", ""])
def test_unknown_check_degrades_to_generic_without_raising(check):
    g = explain_finding(check, {"value": 99}, "server1", "192.168.1.5", severity=Severity.WARN)
    assert g == GENERIC_GUIDANCE
    assert g.why.strip() and g.action.strip()


@pytest.mark.parametrize(
    "check,detail",
    [
        ("cert", {}),
        ("cert", {"expired": True}),  # missing not_after
        ("cert", {"not_yet_valid": True}),  # missing not_before
        ("cert", {"server_name": "a.local", "days_remaining": True, "not_after": "2026-12-01"}),
        ("cert", {"server_name": "a.local", "days_remaining": 5, "not_after": "not-a-date"}),
        ("disk", {}),
        ("disk", {"mount": "/"}),  # missing percent
        ("disk", {"kind": "proxmox-storage", "storage": "nas"}),  # missing percent/node
        ("disk", {"kind": "proxmox-storage", "storage": "nas", "percent": 90}),  # missing node
        ("disk", {"kind": "proxmox-storage", "shared": True, "percent": 90}),  # missing storage
        ("disk", {"kind": "future-disk-kind", "percent": 90}),
        ("patches", {}),
        ("patches", {"security": 0}),
        ("patches", {"security": True}),
        ("backup", {}),
        ("backup", {"kind": "freshness", "guest": "midgard"}),  # missing last_backup
        ("backup", {"kind": "freshness", "last_backup": "2026-11-01"}),  # missing guest
        ("backup", {"kind": "no-backup"}),  # missing guest
        ("backup", {"kind": "clock-skew"}),  # missing guest
        ("backup", {"kind": "unknown-backup-kind"}),
        ("dns", {}),
        ("dns", {"name": "a.local", "resolved": ["1.2.3.4"]}),  # missing expected
        ("dhcp", {}),
        ("dhcp", {"kind": "pool-usage"}),  # missing percent
        ("dhcp", {"kind": "unknown-dhcp-kind"}),
        ("uptime", {}),
        ("uptime", {"uptime_seconds": -5}),
        ("uptime", {"uptime_seconds": True}),
        ("cert", None),  # type: ignore[arg-type]
    ],
)
def test_missing_or_corrupt_detail_degrades_to_generic(check, detail):
    g = explain_finding(check, detail, "box1", "192.168.1.10", severity=Severity.WARN)
    assert g == GENERIC_GUIDANCE
    assert g.why == "Something on this computer needs attention."
    assert g.action.strip()


def test_old_db_finding_with_missing_detail_keys_renders_in_findings_and_digest(tmp_path):
    """Pre-existing rows in SQLite missing newer detail keys must never crash."""
    db_path = tmp_path / "inventory.db"
    with MonitorStore(db_path) as store:
        run_id = store.start_run(
            ts="2026-11-19T08:00:00+00:00",
            actor="test",
            reason="legacy",
            checks=("backup", "disk", "future"),
        )
        # Seed a legacy finding with empty detail and an unknown future check directly in SQLite.
        conn = sqlite3.connect(db_path)
        try:
            conn.execute(
                """
                INSERT INTO monitor_findings
                    (check_name, target, subject, severity, status, first_seen, last_seen,
                     resolved_ts, occurrences, detail, display, last_run_id)
                VALUES (?, ?, ?, ?, 'active', ?, ?, NULL, 1, ?, ?, ?)
                """,
                (
                    "backup",
                    "192.168.1.103",
                    "vmid-100",
                    "warn",
                    "2026-10-01T08:00:00+00:00",
                    "2026-11-19T08:00:00+00:00",
                    json.dumps({"kind": "freshness"}),  # missing guest & last_backup
                    "pve1",
                    run_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO monitor_findings
                    (check_name, target, subject, severity, status, first_seen, last_seen,
                     resolved_ts, occurrences, detail, display, last_run_id)
                VALUES (?, ?, ?, ?, 'active', ?, ?, NULL, 1, ?, ?, ?)
                """,
                (
                    "future-check",
                    "192.168.1.50",
                    "sensor-1",
                    "crit",
                    "2026-11-19T08:00:00+00:00",
                    "2026-11-19T08:00:00+00:00",
                    json.dumps({}),
                    "nas-box",
                    run_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        active = store.active_findings()
        findings_out = render_findings(active, set())
        digest_out = render_digest(store, days=7, now=NOW, title="Legacy Lab")

    for text in (findings_out, digest_out):
        assert text.count(f"Why it matters: {GENERIC_GUIDANCE.why}") == 2
        assert text.count(f"What to do: {GENERIC_GUIDANCE.action}") == 2


def test_determinism_identical_across_calls():
    f = _record(
        "backup",
        {"kind": "freshness", "guest": "midgard", "vmid": 100, "last_backup": "2026-11-01"},
        severity=Severity.CRIT,
    )
    first = explain_record(f)
    for _ in range(5):
        assert explain_record(f) == first


# --- Realistic live-lab end-to-end findings + digest rendering ----------------


def test_realistic_live_lab_findings_and_digest_end_to_end(tmp_path):
    """End-to-end rendering on a realistic small-business lab finding set.

    Models the live lab: stale backups, missing backup despite job, expired and
    expiring certs, full shared storage, host disk warning, security updates,
    and a recent reboot. Verifies every active finding gets clear plain-English
    explanations once in findings and once in digest (never duplicated into
    ``## Changes in the period``).
    """
    db_path = tmp_path / "inventory.db"
    evals = [
        # CRIT: stale backup on midgard
        Evaluation(
            "backup",
            "192.168.1.103",
            "vmid-100",
            Severity.CRIT,
            {
                "kind": "freshness",
                "guest": "midgard",
                "vmid": 100,
                "node": "pve1",
                "type": "qemu",
                "archives": 1,
                "last_backup": "2026-11-01T02:00:00+00:00",
                "age_seconds": 18 * 86400,
                "age_hours": 432.0,
            },
            "pve1",
        ),
        # CRIT: expired certificate
        Evaluation(
            "cert",
            "192.168.1.10",
            "portal.robscarwash.local:443",
            Severity.CRIT,
            {
                "ip": "192.168.1.10",
                "port": 443,
                "server_name": "portal.robscarwash.local",
                "not_after": "2026-11-10T00:00:00+00:00",
                "days_remaining": -9,
                "expired": True,
                "not_yet_valid": False,
            },
            "portal.robscarwash.local",
        ),
        # CRIT: full shared storage
        Evaluation(
            "disk",
            "192.168.1.103",
            "nas",
            Severity.CRIT,
            {
                "kind": "proxmox-storage",
                "shared": True,
                "storage": "nas",
                "nodes": ["pve1", "pve2", "pve3"],
                "percent": 96.0,
                "used": 960,
                "total": 1000,
                "avail": 40,
            },
            "pve1",
        ),
        # WARN: backup job covers heimdall but no archive exists
        Evaluation(
            "backup",
            "192.168.1.103",
            "vmid-101",
            Severity.WARN,
            {
                "kind": "no-backup",
                "guest": "heimdall",
                "vmid": 101,
                "node": "pve1",
                "type": "lxc",
                "archives": 0,
                "covered_by_job": True,
            },
            "pve1",
        ),
        # WARN: expiring certificate
        Evaluation(
            "cert",
            "192.168.1.11",
            "till.local:443",
            Severity.WARN,
            {
                "ip": "192.168.1.11",
                "port": 443,
                "server_name": "till.local",
                "not_after": "2026-12-10T12:00:00+00:00",
                "days_remaining": 21,
                "expired": False,
                "not_yet_valid": False,
            },
            "till.local",
        ),
        # WARN: host disk nearly full
        Evaluation(
            "disk",
            "192.168.1.20",
            "/",
            Severity.WARN,
            {"mount": "/", "source": "/dev/sda1", "percent": 89, "used_kb": 890, "total_kb": 1000},
            "pos-server",
        ),
        # WARN: security updates pending
        Evaluation(
            "patches",
            "192.168.1.20",
            "security-updates",
            Severity.WARN,
            {"security": 3, "upgradable": 7},
            "pos-server",
        ),
        # INFO: computer restarted
        Evaluation(
            "uptime",
            "192.168.1.20",
            "rebooted",
            Severity.INFO,
            {"uptime_seconds": 900, "previous_uptime_seconds": 500000},
            "pos-server",
        ),
    ]

    with MonitorStore(db_path) as store:
        run_id = store.start_run(
            ts="2026-11-19T08:00:00+00:00",
            actor="rob",
            reason="weekly check",
            checks=("cert", "disk", "patches", "backup", "uptime"),
        )
        transitions = store.apply_evaluations(run_id, "2026-11-19T08:00:00+00:00", evals)
        store.record_coverage(
            run_id,
            "2026-11-19T08:00:00+00:00",
            [Coverage("disk", "192.168.1.99", "the host 192.168.1.99 rejected the identity key")],
        )
        assert len(transitions) == len(evals)

        active = store.active_findings()
        stale = {f.id for f in active if store.is_stale(f)}
        findings_text = render_findings(active, stale)
        digest_text = render_digest(store, days=7, now=NOW, title="Rob's Car Wash")

    assert len(active) == 8

    # Every active finding has exactly one Why + one What to do in findings AND in digest.
    assert findings_text.count("  Why it matters: ") == 8
    assert findings_text.count("  What to do: ") == 8
    assert digest_text.count("  Why it matters: ") == 8
    assert digest_text.count("  What to do: ") == 8

    # In the digest, explanations appear ONLY in Active findings, NEVER duplicated in Changes.
    active_section, changes_section = digest_text.split("## Changes in the period", 1)
    assert active_section.count("  Why it matters: ") == 8
    assert active_section.count("  What to do: ") == 8
    assert "Why it matters:" not in changes_section
    assert "What to do:" not in changes_section
    assert "NEW [CRIT]" in changes_section

    # Key plain-language facts appear clearly in both outputs.
    for text in (findings_text, digest_text):
        assert "If the midgard computer died today, any work or changes since 2026-11-01" in text
        assert "portal.robscarwash.local" in text and "2026-11-10" in text
        assert "'nas' is almost out of room" in text and "96.0%" in text
        assert "heimdall" in text
        assert "till.local" in text and "2026-12-10" in text
        assert "pos-server" in text and "89%" in text and "3 security updates" in text
        assert "15 minutes" in text and "don't need to do anything today" in text

    # Explanation lines themselves never repeat VMID jargon.
    for text in (findings_text, digest_text):
        for line in text.splitlines():
            if line.lstrip().startswith(("Why it matters:", "What to do:")):
                assert "VMID" not in line
                assert "SNI" not in line
                assert "CIFS" not in line


def test_cli_findings_and_digest_include_explanations_without_changing_exit_codes(
    tmp_path, monkeypatch, capsys
):
    """CLI ``monitor findings`` and ``monitor digest`` print both explanation lines."""
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text("version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n")
    ProfileStore(tmp_path / "profile").save(Profile.model_validate({}), "t")

    fake_tls = FakeTlsProber(
        {("192.168.1.10", 443, "web.example"): cert_info(datetime.now(UTC) + timedelta(days=5))}
    )
    monkeypatch.setattr("it_agent.cli.SystemTlsProber", lambda: fake_tls)
    monkeypatch.setattr("it_agent.cli.SystemSshRunner", lambda: FakeSshRunner())
    monkeypatch.setattr("it_agent.cli.SystemResolver", lambda: FakeResolver())

    with Inventory(tmp_path / "inventory.db") as inv:
        inv.record(
            SweepResult(
                target="192.168.1.0/24",
                ports=(443,),
                probed=254,
                sightings=[
                    Sighting("192.168.1.10", "aa:bb:cc:00:00:0a", "web.example", (443,), ("tcp",))
                ],
            ),
            "test",
        )

    assert main(["monitor", "run", "--reason", "test", "--only", "cert"]) == 2
    run_out = capsys.readouterr().out
    assert "NEW" in run_out

    assert main(["monitor", "findings"]) == 0
    findings_out = capsys.readouterr().out
    assert findings_out.count("  Why it matters: ") == 1
    assert findings_out.count("  What to do: ") == 1
    assert "web.example" in findings_out

    assert main(["monitor", "digest"]) == 0
    digest_out = capsys.readouterr().out
    assert digest_out.count("  Why it matters: ") == 1
    assert digest_out.count("  What to do: ") == 1
    active_part, changes_part = digest_out.split("## Changes in the period", 1)
    assert "Why it matters:" in active_part
    assert "Why it matters:" not in changes_part
