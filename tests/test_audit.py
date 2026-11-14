import sqlite3

import pytest

from it_agent.audit import GENESIS_HASH, AuditLog


@pytest.fixture
def log(tmp_path):
    with AuditLog(tmp_path / "audit.db") as lg:
        yield lg


def _add(log, n=1, **over):
    base = dict(
        actor="operator",
        action="hello",
        tier=0,
        target="192.168.1.10",
        reason="test",
        result="ok",
        details={"k": "v"},
    )
    base.update(over)
    return [log.append(**base) for _ in range(n)]


def test_empty_log_verifies(log):
    assert log.verify().ok
    assert log.verify().entries == 0
    assert log.head_hash() == GENESIS_HASH


def test_entries_are_chained(log):
    a, b = _add(log, 2)
    assert a.prev_hash == GENESIS_HASH
    assert b.prev_hash == a.hash
    assert log.head_hash() == b.hash
    assert log.verify().ok
    assert [e.id for e in log.entries()] == [a.id, b.id]


def test_details_round_trip(log):
    (e,) = _add(log, details={"ports": [22, 443], "note": "ünï"})
    assert log.entries()[0].details == e.details == {"ports": [22, 443], "note": "ünï"}


def test_update_and_delete_are_blocked(log):
    _add(log, 2)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        log._db.execute("UPDATE audit_log SET result='x' WHERE id=1")
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        log._db.execute("DELETE FROM audit_log WHERE id=1")


def test_invalid_tier_rejected(log):
    with pytest.raises(sqlite3.IntegrityError):
        _add(log, tier=3)


def _tamper(path, sql):
    """Bypass the append-only triggers the way someone with file access could."""
    db = sqlite3.connect(path)
    db.executescript("DROP TRIGGER audit_log_no_update; DROP TRIGGER audit_log_no_delete;")
    db.execute(sql)
    db.commit()
    db.close()


def test_edited_row_is_detected(tmp_path):
    path = tmp_path / "a.db"
    with AuditLog(path) as lg:
        _add(lg, 3)
    _tamper(path, "UPDATE audit_log SET result='forged' WHERE id=2")
    with AuditLog(path) as lg:
        res = lg.verify()
    assert not res.ok and res.first_bad_id == 2


def test_deleted_row_is_detected(tmp_path):
    path = tmp_path / "a.db"
    with AuditLog(path) as lg:
        _add(lg, 3)
    _tamper(path, "DELETE FROM audit_log WHERE id=2")
    with AuditLog(path) as lg:
        res = lg.verify()
    assert not res.ok and res.first_bad_id == 3


def test_persists_across_reopen(tmp_path):
    path = tmp_path / "a.db"
    with AuditLog(path) as lg:
        (first,) = _add(lg)
    with AuditLog(path) as lg:
        (second,) = _add(lg)
        assert second.prev_hash == first.hash
        assert lg.verify().ok
