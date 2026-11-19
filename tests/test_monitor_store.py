"""The dedupe state machine, exercised directly against MonitorStore.

The sequence that matters most: ok -> bad -> bad -> worse -> ok -> bad must
produce exactly four alertable transitions (activate, escalate, resolve,
reactivate), and a run that never evaluated the target must change nothing.
"""

import pytest

from it_agent.monitor.model import Evaluation, Severity
from it_agent.monitor.store import MonitorStore

TS = "2026-11-19T12:00:00+00:00"


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ev(severity, check="disk", target="192.168.1.10", subject="/", detail=None):
    return Evaluation(check, target, subject, severity, detail or {"percent": 90}, "pve1")


def run(store, evaluations, checks=("disk",), ts=TS):
    run_id = store.start_run(ts=ts, actor="test", reason="t", checks=checks)
    return store.apply_evaluations(run_id, ts, evaluations)


def test_activate_repeat_escalate_resolve_reactivate(store):
    assert run(store, [ev(None)]) == []  # ok first: nothing exists, nothing happens
    t = run(store, [ev(Severity.WARN)])
    assert [x.kind for x in t] == ["activated"]
    assert run(store, [ev(Severity.WARN)]) == []  # identical repeat is silent
    t = run(store, [ev(Severity.CRIT)])
    assert [x.kind for x in t] == ["escalated"]
    assert t[0].from_severity == Severity.WARN and t[0].to_severity == Severity.CRIT
    t = run(store, [ev(None)])
    assert [x.kind for x in t] == ["resolved"]
    f = store.finding("disk", "192.168.1.10", "/")
    assert f is not None and f.status == "resolved" and f.occurrences == 1
    t = run(store, [ev(Severity.WARN)])
    assert [x.kind for x in t] == ["reactivated"]
    assert t[0].occurrences == 2
    f = store.finding("disk", "192.168.1.10", "/")
    assert f is not None and f.status == "active" and f.occurrences == 2


def test_severity_decrease_is_recorded_but_not_alertable(store):
    run(store, [ev(Severity.CRIT)])
    t = run(store, [ev(Severity.WARN)])
    assert [x.kind for x in t] == ["deescalated"]
    assert t[0].alertable is False
    f = store.finding("disk", "192.168.1.10", "/")
    assert f is not None and f.severity == Severity.WARN and f.status == "active"


def test_unevaluated_run_never_resolves_and_marks_stale(store):
    run(store, [ev(Severity.CRIT)])
    # A later run of the same check that could not evaluate the target:
    # no evaluation for the fingerprint at all (coverage lives elsewhere).
    run(store, [], checks=("disk",))
    f = store.finding("disk", "192.168.1.10", "/")
    assert f is not None and f.status == "active"
    assert store.is_stale(f) is True


def test_run_without_the_check_does_not_mark_stale(store):
    run(store, [ev(Severity.CRIT)], checks=("disk",))
    run(store, [], checks=("cert",))  # a --only cert run says nothing about disk
    f = store.finding("disk", "192.168.1.10", "/")
    assert f is not None and store.is_stale(f) is False


def test_evaluated_ok_after_gap_resolves(store):
    run(store, [ev(Severity.WARN)])
    run(store, [], checks=("disk",))
    t = run(store, [ev(None)])
    assert [x.kind for x in t] == ["resolved"]


def test_distinct_subjects_are_distinct_findings(store):
    run(store, [ev(Severity.WARN, subject="/"), ev(Severity.CRIT, subject="/var")])
    active = store.active_findings()
    assert {(f.subject, f.severity) for f in active} == {
        ("/", Severity.WARN),
        ("/var", Severity.CRIT),
    }
    t = run(store, [ev(None, subject="/"), ev(Severity.CRIT, subject="/var")])
    assert [x.kind for x in t] == ["resolved"]  # /var unchanged at the same severity


def test_observations_chain(store):
    run(store, [ev(None, check="uptime", subject="", detail={"uptime_seconds": 100})])
    run(store, [ev(None, check="uptime", subject="", detail={"uptime_seconds": 50})])
    assert store.latest_observation("uptime", "192.168.1.10", "") == {"uptime_seconds": 50}
    assert store.latest_observation("uptime", "192.168.1.99", "") is None


def test_transitions_since_window(store):
    run(store, [ev(Severity.WARN)], ts="2026-11-01T00:00:00+00:00")
    run(store, [ev(Severity.CRIT)], ts="2026-11-19T00:00:00+00:00")
    recent = store.transitions_since("2026-11-18T00:00:00+00:00")
    assert [t.kind for t in recent] == ["escalated"]
    everything = store.transitions_since("2026-01-01T00:00:00+00:00")
    assert [t.kind for t in everything] == ["activated", "escalated"]


def test_coverage_roundtrip(store):
    from it_agent.monitor.model import Coverage

    run_id = store.start_run(ts=TS, actor="t", reason="t", checks=("cert",))
    store.record_coverage(run_id, TS, [Coverage("cert", "192.168.1.10", "timed out", "pve1")])
    assert store.latest_coverage() == [Coverage("cert", "192.168.1.10", "timed out", "pve1")]
    assert store.coverage_for_run(run_id)[0].reason == "timed out"
