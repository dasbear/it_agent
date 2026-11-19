"""The disk check: df parsing, the pinned pseudo-filesystem rule, thresholds."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from conftest import FakeSshRunner
from it_agent.connectors.ssh import COMMANDS, SshCollector, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.monitor.checks import Context, SshAccess, check_disk, is_real_mount, parse_df
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope
from it_agent.secrets import default_secrets

HOST = "192.168.1.10"

DF = """Filesystem     1024-blocks     Used Available Capacity Mounted on
/dev/sda1         10000000  9600000    400000      96% /
/dev/sdb1         20000000 17000000   3000000      85% /var
/dev/sdc1         50000000 10000000  40000000      20% /home
tmpfs              2000000  1980000     20000      99% /run
overlay           10000000  9900000    100000      99% /var/lib/docker/overlay2
/dev/loop0          128000   128000         0     100% /snap/core/123
nas:/volume1     80000000 76000000   4000000      95% /mnt/nas
udev               1000000        0   1000000       0% /dev
"""


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store, runner=None, thresholds=THRESHOLDS):
    ssh = None
    if runner is not None:
        collector = SshCollector(runner, default_secrets({}))
        ssh = SshAccess(collector, "itagent", "/nonexistent/key")
    return Context(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=thresholds,
        now=datetime.now(UTC),
        display_name=lambda ip: "pve1",
        ssh=ssh,
        ssh_targets=(HOST,) if ssh else (),
    )


def disk_runner(stdout=DF, rc=0):
    return FakeSshRunner({COMMANDS["disk"]: SshOutput(rc, stdout.encode())})


def test_parse_df_rows_and_spaces_in_mount():
    rows = parse_df(DF + "/dev/sdd1 1000 500 500 50% /media/my disk\n")
    by_mount = {r.mount: r for r in rows}
    assert by_mount["/"].percent == 96 and by_mount["/"].total_kb == 10000000
    assert by_mount["/media/my disk"].source == "/dev/sdd1"
    assert by_mount["/var"].used_kb == 17000000


def test_parse_df_empty_and_garbage():
    assert parse_df("") == []
    assert parse_df("Filesystem 1024-blocks Used Available Capacity Mounted on\n") == []
    assert parse_df("not df output at all\n/dev/sda1 x y z 50% /\n") == []


def test_parse_df_capacity_dash_is_unjudged():
    (row,) = parse_df("somedev 0 0 0 - /weird\n")
    assert row.percent is None


@pytest.mark.parametrize(
    "source,mount,real",
    [
        ("/dev/sda1", "/", True),
        ("/dev/mapper/vg-lv", "/data", True),
        ("nas:/volume1", "/mnt/nas", True),
        ("//nas/share", "/mnt/cifs", False),  # not the pinned ':/' share shape
        ("tmpfs", "/run", False),
        ("overlay", "/var/lib/docker/overlay2", False),
        ("udev", "/dev", False),
        ("/dev/loop0", "/snap/core/123", False),  # snap squashfs, despite /dev/
        ("/dev/loop1", "/snap", False),
        ("squashfs", "/snap/other", False),
    ],
)
def test_is_real_mount_rule(source, mount, real):
    from it_agent.monitor.checks import DfRow

    assert is_real_mount(DfRow(source, 100, 50, 50, mount)) is real


def test_check_disk_severities_and_exclusions(inv, store):
    out = check_disk(ctx(inv, store, disk_runner()))
    by_mount = {e.subject: e for e in out.evaluations}
    assert set(by_mount) == {"/", "/var", "/home", "/mnt/nas"}  # pseudo mounts never evaluated
    assert by_mount["/"].severity == Severity.CRIT  # 96 >= 95
    assert by_mount["/var"].severity == Severity.WARN  # 85 >= 85 boundary
    assert by_mount["/home"].severity is None
    assert by_mount["/mnt/nas"].severity == Severity.CRIT  # remote share counts, 95 >= 95
    assert by_mount["/"].detail["percent"] == 96
    assert out.coverage == []


def test_check_disk_threshold_override(inv, store):
    th = replace(THRESHOLDS, disk_warn_percent=10, disk_crit_percent=15)
    out = check_disk(ctx(inv, store, disk_runner(), thresholds=th))
    by_mount = {e.subject: e for e in out.evaluations}
    assert by_mount["/home"].severity == Severity.CRIT  # 20% is plenty under these


def test_check_disk_df_failure_is_coverage(inv, store):
    out = check_disk(ctx(inv, store, disk_runner(rc=127)))
    assert out.evaluations == []
    (cov,) = out.coverage
    assert cov.target == HOST and "df failed" in cov.reason


def test_check_disk_unparseable_output_is_coverage(inv, store):
    out = check_disk(ctx(inv, store, disk_runner(stdout="hello?\n")))
    assert out.evaluations == []
    assert any("no parseable output" in c.reason for c in out.coverage)


def test_check_disk_ssh_error_is_coverage(inv, store):
    from it_agent.connectors.ssh import HostUnreachable

    runner = FakeSshRunner(raises=HostUnreachable("cannot reach 192.168.1.10"))
    out = check_disk(ctx(inv, store, runner))
    assert out.evaluations == []
    assert any(c.target == HOST for c in out.coverage)


def test_check_disk_proxmox_storage_note(inv, store):
    inv.record_proxmox_facts(
        target="192.168.1.20",
        actor="t",
        token_id="root@pam!x",
        version="8.2",
        tls_insecure=False,
        failures=(),
        nodes=(),
        guests=(),
        storages=(),
    )
    out = check_disk(ctx(inv, store))  # no SSH at all: the note still appears
    reasons = [c.reason for c in out.coverage]
    assert any("Proxmox storage usage is not checked" in r for r in reasons)
    assert any(c.target == "192.168.1.20" for c in out.coverage)
