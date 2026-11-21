"""Threading regression tests: pool workers must never touch sqlite state.

The bug these pin (found live, first real ``monitor run``): the cert check
crashed with ``check failed unexpectedly: ProgrammingError`` while the
whole suite was green. ``Context.display_name`` resolves through the
profile and the inventory — sqlite connections created on the calling
thread, and sqlite3 objects are thread-bound — but the cert probe, and
the per-host SSH workers, called it (and, for uptime, the store and
inventory directly) from ThreadPoolExecutor workers.

The suite missed it twice over: the cert tests' ``display_name`` was a
pure lambda that never touched sqlite, and the SSH check tests used a
single host, which takes the inline path and never starts the pool.
These tests therefore use a Context whose display_name, inventory and
store raise AssertionError when touched from any thread but the one that
built them, and always drive the checks with enough targets to engage
the pool. The DNS test pins the opposite: its resolver pool was already
safe (the worker is a pure function of the name), and must stay safe.

One test skips the guard and uses the real classes end to end — a real
MonitorEngine's display_name over real Inventory/MonitorStore — which is
the exact shape that raised sqlite3.ProgrammingError live.
"""

import threading
from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakeResolver, FakeSshRunner, FakeTlsProber, cert_info, result_of
from it_agent.connectors.ssh import COMMANDS, SshCollector, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.monitor.checks import (
    Context,
    SshAccess,
    check_cert,
    check_disk,
    check_dns,
    check_patches,
    check_uptime,
)
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.engine import MonitorEngine
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope
from it_agent.secrets import default_secrets

NOW = datetime(2026, 11, 19, 12, 0, 0, tzinfo=UTC)
H1, H2, H3 = "192.168.1.10", "192.168.1.11", "192.168.1.12"


class ThreadGuard:
    """Wraps a sqlite-backed object: any method call from a thread other
    than the constructing one raises AssertionError. Stands in for the
    real failure, sqlite3.ProgrammingError, with a clearer message."""

    def __init__(self, inner):
        object.__setattr__(self, "_inner", inner)
        object.__setattr__(self, "_owner", threading.get_ident())

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        attr = getattr(object.__getattribute__(self, "_inner"), name)
        if not callable(attr):
            return attr
        owner = object.__getattribute__(self, "_owner")

        def guarded(*args, **kwargs):
            assert threading.get_ident() == owner, (
                f"{name} called from a worker thread; sqlite-backed state "
                "must be resolved on the calling thread before dispatch"
            )
            return attr(*args, **kwargs)

        return guarded


def guarded_display_name(owner):
    def display(ip):
        assert threading.get_ident() == owner, (
            "display_name called from a worker thread; it reads the "
            "profile/inventory (sqlite) and must be resolved before dispatch"
        )
        return f"display:{ip}"

    return display


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def guarded_ctx(inv, store, **kw):
    owner = threading.get_ident()
    return Context(
        inventory=ThreadGuard(inv),
        store=ThreadGuard(store),
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=NOW,
        display_name=guarded_display_name(owner),
        **kw,
    )


def seed(inv, *sightings):
    inv.record(result_of("192.168.1.0/24", *sightings, ports=(22, 443)), "test")


def sighting(ip, hostname):
    return Sighting(ip, "aa:bb:cc:00:00:01", hostname, (443,), ("tcp",))


# --- cert: success path, hostname-less success path, and TlsError path ------


def test_cert_workers_never_touch_sqlite_state(inv, store):
    seed(inv, sighting(H1, None), sighting(H2, "web.example"), sighting(H3, "app.example"))
    prober = FakeTlsProber(
        {
            # H1 has no hostname: server_name == connect, the case that
            # resolved the display name inside the worker on success.
            (H1, 443, H1): cert_info(
                NOW + timedelta(days=200), not_before=NOW - timedelta(days=30)
            ),
            (H3, 443, "app.example"): cert_info(
                NOW + timedelta(days=200), not_before=NOW - timedelta(days=30)
            ),
            # H2 unscripted: FakeTlsProber raises TlsError, the other
            # branch that resolved the display name inside the worker.
        }
    )
    out = check_cert(guarded_ctx(inv, store, tls_prober=prober))
    assert len(out.evaluations) == 2
    assert len(out.coverage) == 1
    by_target = {e.target: e for e in out.evaluations}
    # Resolved on the calling thread (the guard's marker), then handed over.
    assert by_target[H1].display == f"display:{H1}"
    assert by_target[H3].display == "app.example"
    (cov,) = out.coverage
    assert cov.target == H2
    assert cov.display == f"display:{H2}"


def test_cert_with_real_sqlite_state_and_real_display_name(inv, store):
    """The live shape, no guard: the real engine's display_name over real
    sqlite connections. Raised sqlite3.ProgrammingError before the fix."""
    seed(inv, sighting(H1, None), sighting(H2, "web.example"))
    engine = MonitorEngine(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        actor="test",
    )
    prober = FakeTlsProber(
        {(H1, 443, H1): cert_info(NOW + timedelta(days=200), not_before=NOW - timedelta(days=30))}
    )
    ctx = Context(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=NOW,
        display_name=engine.display_name,
        tls_prober=prober,
        allowed=engine._allowed,
    )
    out = check_cert(ctx)
    assert len(out.evaluations) == 1  # H1 success (display resolved via inventory)
    assert len(out.coverage) == 1  # H2 TlsError -> coverage, not a crash
    assert out.coverage[0].target == H2


# --- SSH checks: the per-host workers ----------------------------------------

DF = """Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1         10000000  5000000    5000000      50% /
tmpfs              2000000  1980000     20000      99% /run
"""

APT = """Listing...
openssl/now 3.0.13-0ubuntu0.1 amd64 [upgradable from: 3.0.10-0ubuntu0.1]
libssl3/jammy-security 3.0.2-0ubuntu1.14 amd64 [upgradable from: 3.0.2-0ubuntu1.10]
"""


def ssh_ctx(inv, store):
    runner = FakeSshRunner(
        {
            COMMANDS["disk"]: SshOutput(0, DF.encode()),
            COMMANDS["patches"]: SshOutput(0, APT.encode()),
            COMMANDS["uptime"]: SshOutput(0, b"90000.0 1.0\n"),
        }
    )
    collector = SshCollector(runner, default_secrets({}))
    ssh = SshAccess(collector, "itagent", "/nonexistent/key")
    # Two hosts: one host takes the inline path and never starts the pool.
    return guarded_ctx(inv, store, ssh=ssh, ssh_targets=(H1, H2))


def test_disk_workers_never_touch_sqlite_state(inv, store):
    out = check_disk(ssh_ctx(inv, store))
    assert {e.target for e in out.evaluations} == {H1, H2}
    assert all(e.display == f"display:{e.target}" for e in out.evaluations)


def test_patches_workers_never_touch_sqlite_state(inv, store):
    out = check_patches(ssh_ctx(inv, store))
    assert {e.target for e in out.evaluations} == {H1, H2}
    assert all(e.display == f"display:{e.target}" for e in out.evaluations)


def test_uptime_workers_never_touch_sqlite_state(inv, store):
    # Uptime's worker also read the store (latest observation) and the
    # inventory (host facts) directly — both are guarded here.
    out = check_uptime(ssh_ctx(inv, store))
    plain = [e for e in out.evaluations if e.subject == ""]
    assert {e.target for e in plain} == {H1, H2}
    assert all(e.display == f"display:{e.target}" for e in out.evaluations)


# --- dns: the resolver pool was already safe; pin that it stays so -----------


def test_dns_workers_never_touch_sqlite_state(inv, store):
    seed(inv, sighting(H1, "web.example"), sighting(H2, "app.example"))
    resolver = FakeResolver(answers={"web.example": (H1,), "app.example": (H2,)})
    out = check_dns(guarded_ctx(inv, store, resolver=resolver))
    assert len(out.evaluations) == 2
    assert all(e.severity is None for e in out.evaluations)
