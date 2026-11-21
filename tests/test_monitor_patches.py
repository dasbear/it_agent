"""The patches check: apt output parsing and the security/plain split."""

from datetime import UTC, datetime

import pytest

from conftest import FakeSshRunner
from it_agent.connectors.ssh import COMMANDS, SshCollector, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.monitor.checks import Context, SshAccess, check_patches, parse_apt
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.profile import Profile
from it_agent.scope import parse_scope
from it_agent.secrets import default_secrets

HOST = "192.168.1.10"

APT = """Listing... Done
openssl/bookworm-security 3.0.17-1~deb12u2 amd64 [upgradable from: 3.0.14-1]
libssl3/bookworm-security 3.0.17-1~deb12u2 amd64 [upgradable from: 3.0.14-1]
htop/bookworm 3.2.2-2 amd64 [upgradable from: 3.2.1-1]
curl/jammy-updates,jammy-security 7.81.0-1ubuntu1.20 amd64 [upgradable from: 7.81.0-1]
"""


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store, runner):
    collector = SshCollector(runner, default_secrets({}))
    ssh = SshAccess(collector, "itagent", "/nonexistent/key")
    return Context(
        inventory=inv,
        store=store,
        profile=Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=datetime.now(UTC),
        display_name=lambda ip: "pve1",
        ssh=ssh,
        ssh_targets=(HOST,),
    )


def apt_runner(stdout=APT, rc=0):
    return FakeSshRunner({COMMANDS["patches"]: SshOutput(rc, stdout.encode())})


def test_parse_apt_counts_and_security_split():
    total, security = parse_apt(APT)
    assert total == 4
    assert security == 3  # two bookworm-security + the jammy combo suite


def test_parse_apt_zero_and_garbage():
    assert parse_apt("Listing... Done\n") == (0, 0)
    assert parse_apt("") == (0, 0)
    assert parse_apt("random line\nfoo bar baz\nListing...\n") == (0, 0)


def test_check_patches_security_updates_warn(inv, store):
    out = check_patches(ctx(inv, store, apt_runner()))
    (ev,) = out.evaluations
    assert ev.severity == Severity.WARN
    assert ev.detail == {"security": 3, "upgradable": 4}
    assert out.coverage == []


def test_check_patches_plain_updates_only_are_info(inv, store):
    plain = "Listing... Done\nhtop/bookworm 3.2.2-2 amd64 [upgradable from: 3.2.1-1]\n"
    out = check_patches(ctx(inv, store, apt_runner(stdout=plain)))
    (ev,) = out.evaluations
    assert ev.severity is None  # digest-info only, never a finding
    assert ev.detail == {"security": 0, "upgradable": 1}


def test_check_patches_apt_missing_is_coverage_not_failure(inv, store):
    out = check_patches(ctx(inv, store, apt_runner(rc=127)))
    assert out.evaluations == []
    (cov,) = out.coverage
    assert "apt is not available" in cov.reason and cov.target == HOST
