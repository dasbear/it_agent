"""The digest and findings rendering against the store: the empty cases
matter as much as the full ones — a digest must never crash or invent."""

from datetime import UTC, datetime

import pytest

from it_agent.monitor.model import Coverage, Evaluation, Severity
from it_agent.monitor.render import render_digest, render_findings
from it_agent.monitor.store import MonitorStore

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def run(store, evaluations, ts, checks=("cert",), coverage=()):
    run_id = store.start_run(ts=ts, actor="t", reason="t", checks=checks)
    transitions = store.apply_evaluations(run_id, ts, evaluations)
    if coverage:
        store.record_coverage(run_id, ts, list(coverage))
    return transitions


def cert_ev(severity, days=9):
    return Evaluation(
        "cert",
        "192.168.1.10",
        "web.example:443",
        severity,
        {
            "server_name": "web.example",
            "ip": "192.168.1.10",
            "days_remaining": days,
            "not_after": "2026-11-28T12:00:00+00:00",
            "expired": False,
            "not_yet_valid": False,
        },
        "web.example",
    )


def test_digest_with_no_data_at_all(store):
    out = render_digest(store, days=7, now=NOW, title="home")
    assert "No monitoring data yet" in out


def test_digest_runs_but_all_clear(store):
    run(store, [cert_ev(None)], "2026-11-19T08:00:00+00:00")
    out = render_digest(store, days=7, now=NOW, title="home")
    assert "All clear: no active findings." in out
    assert "No changes" in out
    assert "Everything the latest run set out to check was checked." in out


def test_digest_active_finding_without_transitions_in_window(store):
    run(store, [cert_ev(Severity.CRIT)], "2026-10-01T08:00:00+00:00")  # activated long ago
    out = render_digest(store, days=7, now=NOW, title="home")
    assert "### Critical (1)" in out
    assert "expires in 9 days, on 2026-11-28" in out
    assert "No changes" in out  # the activation is outside the window


def test_digest_changes_and_coverage_sections(store):
    run(
        store,
        [cert_ev(Severity.CRIT)],
        "2026-11-19T08:00:00+00:00",
        coverage=[Coverage("disk", "192.168.1.10", "df failed (exit 127)", "pve1")],
    )
    out = render_digest(store, days=7, now=NOW, title="home")
    assert "NEW" in out and "certificate for web.example" in out
    assert "df failed" in out


def test_digest_notes_improvements(store):
    run(store, [cert_ev(Severity.CRIT)], "2026-11-18T08:00:00+00:00")
    run(store, [cert_ev(Severity.WARN, days=20)], "2026-11-19T08:00:00+00:00")
    out = render_digest(store, days=7, now=NOW, title="home")
    assert "IMPROVED" in out and "CRIT -> WARN" in out
    assert "### Warning (1)" in out


def test_render_findings_empty_and_grouped(store):
    assert render_findings([], set()) == "no active findings"
    run(store, [cert_ev(Severity.CRIT)], "2026-11-19T08:00:00+00:00")
    run(store, [cert_ev(Severity.CRIT)], "2026-11-19T09:00:00+00:00")
    findings = store.active_findings()
    out = render_findings(findings, set())
    assert "CRITICAL (1)" in out and "expires in 9 days" in out


def test_render_findings_marks_stale(store):
    run(store, [cert_ev(Severity.WARN)], "2026-11-19T08:00:00+00:00")
    run(store, [], "2026-11-19T09:00:00+00:00")  # cert ran, target not evaluated
    findings = store.active_findings()
    stale = {f.id for f in findings if store.is_stale(f)}
    assert len(stale) == 1
    out = render_findings(findings, stale)
    assert "stale" in out
