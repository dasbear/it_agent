"""Tests for maintenance-window enforcement and dependency-map blast-radius estimation."""

from __future__ import annotations

from datetime import UTC, datetime

from it_agent.discovery.inventory import Inventory, NpmProxyHostRow, PveGuestRecord
from it_agent.profile.facts import Fact
from it_agent.profile.models import Host, MaintenanceWindow, Profile, Service
from it_agent.runbooks import check_maintenance_window, estimate_blast_radius


def _f(value):
    return Fact(value=value, source="interview", confidence="stated")


# --- Maintenance windows -----------------------------------------------------


def test_no_windows_configured_allows_with_note():
    res = check_maintenance_window(Profile(), now=datetime(2026, 12, 1, 14, 0, tzinfo=UTC))
    assert res.allowed is True
    assert res.has_windows is False
    assert "no maintenance windows" in res.reason


def test_daytime_window_enforcement_and_urgent_override():
    p = Profile()
    # Sunday 02:00 - 05:00 UTC
    p.ops.maintenance_windows = [
        MaintenanceWindow(id="sun-early", days=["sun"], start="02:00", end="05:00", timezone="UTC")
    ]
    # 2026-12-06 is a Sunday
    inside = check_maintenance_window(p, now=datetime(2026, 12, 6, 3, 15, tzinfo=UTC))
    assert inside.allowed is True
    assert inside.in_window is True
    assert inside.active_window and "sun-early" in inside.active_window

    # Tuesday 15:00 UTC -> outside
    outside = check_maintenance_window(p, now=datetime(2026, 12, 1, 15, 0, tzinfo=UTC))
    assert outside.allowed is False
    assert outside.in_window is False
    assert outside.next_window and "2026-12-06 02:00 UTC" in outside.next_window

    # Urgent override allows outside window and records why
    urgent = check_maintenance_window(p, now=datetime(2026, 12, 1, 15, 0, tzinfo=UTC), urgent=True)
    assert urgent.allowed is True
    assert urgent.in_window is False
    assert urgent.urgent is True
    assert "--urgent" in urgent.reason


def test_overnight_window_wraps_across_midnight_and_respects_timezone():
    p = Profile()
    # Saturday 23:00 to Sunday 03:00 America/Denver (MST = UTC-7 in December)
    p.ops.maintenance_windows = [
        MaintenanceWindow(
            id="sat-night",
            days=["saturday"],
            start="23:00",
            end="03:00",
            timezone="America/Denver",
        )
    ]
    # Saturday 23:30 MST = Sunday 06:30 UTC -> inside
    sat_late = check_maintenance_window(p, now=datetime(2026, 12, 6, 6, 30, tzinfo=UTC))
    assert sat_late.allowed is True and sat_late.in_window is True

    # Sunday 01:30 MST = Sunday 08:30 UTC -> still inside (overnight wrap!)
    sun_early = check_maintenance_window(p, now=datetime(2026, 12, 6, 8, 30, tzinfo=UTC))
    assert sun_early.allowed is True and sun_early.in_window is True

    # Sunday 03:30 MST = Sunday 10:30 UTC -> outside
    sun_after = check_maintenance_window(p, now=datetime(2026, 12, 6, 10, 30, tzinfo=UTC))
    assert sun_after.allowed is False


# --- Blast radius estimation -------------------------------------------------


def test_blast_radius_isolated_host_is_low():
    p = Profile()
    p.systems.hosts = [Host(id="test-vm", address=_f("192.168.1.50"))]
    br = estimate_blast_radius("192.168.1.50", p, runbook_risk="low")
    assert br.level == "low"
    assert br.target_host_id == "test-vm"
    assert br.hosted_guests == ()
    assert br.dependent_services == ()


def test_blast_radius_hypervisor_walks_guests_and_critical_services():
    p = Profile()
    p.systems.hosts = [
        Host(id="pve1", kind=_f("hypervisor"), address=_f("192.168.1.10")),
        Host(id="web1", kind=_f("vm"), address=_f("192.168.1.21"), runs_on="pve1"),
        Host(id="db1", kind=_f("vm"), address=_f("192.168.1.22"), runs_on="pve1"),
    ]
    p.systems.services = [
        Service(
            id="billing",
            name=_f("Billing API"),
            host="web1",
            criticality=_f("high"),
            internet_exposed=_f(True),
        ),
        Service(id="pg", name=_f("Postgres"), host="db1", criticality=_f("medium")),
    ]
    br = estimate_blast_radius("192.168.1.10", p, runbook_risk="low")
    assert br.level == "high"
    assert br.target_host_id == "pve1"
    assert set(br.hosted_guests) == {"web1", "db1"}
    assert "Billing API" in br.dependent_services
    assert "Billing API" in br.critical_services
    assert br.internet_exposed is True
    assert "HIGH blast radius" in br.summary


def test_blast_radius_enriches_from_inventory_proxmox_and_npm(tmp_path):
    p = Profile()
    with Inventory(tmp_path / "inventory.db") as inv:
        inv.record_proxmox_facts(
            target="192.168.1.10",
            actor="test",
            token_id="a@pve!t",
            version="8.2",
            tls_insecure=False,
            failures=(),
            nodes=(),
            guests=(
                PveGuestRecord(
                    node="pve1",
                    vmid=101,
                    type="qemu",
                    name="gitlab",
                    status="running",
                    template=False,
                ),
                PveGuestRecord(
                    node="pve1",
                    vmid=102,
                    type="lxc",
                    name="pihole",
                    status="running",
                    template=False,
                ),
            ),
            storages=(),
        )
        inv.record_npm_collection(
            target="192.168.1.5",
            actor="test",
            allow_http=False,
            insecure_tls=False,
            proxy_hosts=[
                NpmProxyHostRow(
                    domains=("git.example.com",),
                    forward_host="192.168.1.10",
                    forward_port=443,
                    enabled=True,
                    certificate_id=1,
                )
            ],
            redirection_hosts=[],
            dead_hosts=[],
        )
        br = estimate_blast_radius("192.168.1.10", p, runbook_risk="low", inventory=inv)
    assert br.level == "high"
    assert any("gitlab" in g for g in br.hosted_guests)
    assert "proxy:git.example.com" in br.dependent_services
    assert br.internet_exposed is True
