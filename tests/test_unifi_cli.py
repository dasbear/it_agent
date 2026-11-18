"""``discover unifi`` end to end, with a fake transport — no live network."""

import json

import pytest

from conftest import FakeHttpRunner, f, good_unifi_routes, unifi_data_response
from it_agent.cli import main
from it_agent.connectors.web import HttpResponse
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.killswitch import KillSwitch
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
CANARY_PASSWORD = "CANARY-PASSWORD-12345"  # noqa: S105 - a canary, not a credential
CANARY_COOKIE = "CANARY-COOKIE-12345"
CANARY_CSRF = "CANARY-CSRF-12345"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    monkeypatch.setenv("IT_AGENT_SECRET_UNIFI_TEST", "test-password")
    return tmp_path


@pytest.fixture
def runner(monkeypatch):
    fake = FakeHttpRunner(good_unifi_routes())
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: fake)
    return fake


def unifi_args(*extra, target="192.168.1.1"):
    return [
        "discover",
        "unifi",
        target,
        "--user",
        "admin",
        "--identity",
        "env:unifi-test",
        "--reason",
        "test",
        *extra,
    ]


def save_profile(home, **kw):
    ProfileStore(home / "profile").save(Profile.model_validate(kw), "t")


def audit_actions(home):
    from it_agent.audit import AuditLog

    with AuditLog(home / "audit.db") as a:
        return [(e.action, e.result) for e in a.entries()]


def audit_details(home):
    from it_agent.audit import AuditLog

    with AuditLog(home / "audit.db") as a:
        return " ".join(str(e.details) for e in a.entries())


def test_unifi_collects_and_records(home, runner, capsys):
    assert main(unifi_args()) == 0
    out = capsys.readouterr().out
    assert "2 device(s), 2 client(s)" in out
    assert "UDMPRO" in out and "wan:ok" in out
    assert ("unifi_collect", "started") in audit_actions(home)
    assert ("unifi_collect", "ok") in audit_actions(home)
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_unifi_collection("192.168.1.1")
        assert stored is not None and stored.insecure_tls is False
        devices = inv.unifi_devices(stored.id)
        clients = inv.unifi_clients(stored.id)
    assert len(devices) == 2 and devices[0].model == "UDMPRO"
    assert len(clients) == 2 and clients[0].hostname == "pve1"


def test_unifi_json_format_is_structured(home, runner, capsys):
    assert main(unifi_args("--format", "json")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["site"] == "default"
    assert data["devices"][0]["model"] == "UDMPRO"
    assert data["clients"][0]["hostname"] == "pve1"
    assert data["health"] == ["wan:ok", "lan:ok"]
    assert data["conflicts"] == []


def test_unifi_kill_switch_refuses_before_any_connection(home, runner, capsys):
    KillSwitch(home / "KILL").engage("cli:test", "drill")
    assert main(unifi_args()) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert runner.calls == []
    assert ("unifi_collect", "denied:kill_switch") in audit_actions(home)


def test_unifi_out_of_scope_never_connects(home, runner, capsys):
    assert main(unifi_args(target="10.0.0.1")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert runner.calls == []


@pytest.mark.parametrize(
    "target", ["192.168.1.1;id", "-oProxyCommand=id", "admin@192.168.1.1", "192.168.1.1/x"]
)
def test_unifi_injection_targets_never_connect(home, runner, target):
    try:
        rc = main(unifi_args(target=target))
    except SystemExit as e:  # argparse itself refuses a leading-dash target
        rc = e.code
    assert rc != 0
    assert runner.calls == []


def test_unifi_bad_site_never_connects(home, runner, capsys):
    assert main(unifi_args("--site", "../default")) == 1
    assert "bad site" in capsys.readouterr().err
    assert runner.calls == []


def test_unifi_off_limits_host_is_refused(home, runner, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "udm", "address": f("192.168.1.1")}]},
        ops={"off_limits": [{"id": "n", "target": f("udm")}]},
    )
    assert main(unifi_args()) == 1
    assert "off-limits" in capsys.readouterr().err
    assert runner.calls == []


def test_unifi_missing_secret_is_an_error_and_never_connects(home, runner, monkeypatch, capsys):
    monkeypatch.delenv("IT_AGENT_SECRET_UNIFI_TEST")
    assert main(unifi_args()) == 1
    assert "no secret for handle 'env:unifi-test'" in capsys.readouterr().err
    assert runner.calls == []


def test_unifi_bad_port_is_an_error(home, runner, capsys):
    assert main(unifi_args("--port", "70000")) == 1
    assert "bad port" in capsys.readouterr().err
    assert runner.calls == []


def test_unifi_non_numeric_port_is_a_usage_error(home, runner):
    with pytest.raises(SystemExit) as e:
        main(unifi_args("--port", "abc"))
    assert e.value.code == 2
    assert runner.calls == []


def test_unifi_login_auth_failure(home, monkeypatch, capsys):
    routes = good_unifi_routes()
    routes[("POST", "/api/auth/login")] = HttpResponse(401, {}, b"denied")
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(unifi_args()) == 4
    assert "was rejected" in capsys.readouterr().err


def test_unifi_insecure_tls_warns_and_is_recorded(home, runner, capsys):
    assert main(unifi_args("--allow-insecure-tls")) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err and "DISABLED" in captured.err
    assert "allow_insecure_tls" in audit_details(home)
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_unifi_collection("192.168.1.1")
    assert stored is not None and stored.insecure_tls is True
    assert runner.calls and all(c["insecure_tls"] for c in runner.calls)


def test_unifi_mac_conflict_with_the_latest_sweep_is_shown(home, runner, capsys):
    with Inventory(home / "inventory.db") as inv:
        from conftest import result_of

        inv.record(
            result_of(
                "192.168.1.0/24",
                Sighting("192.168.1.10", "de:ad:be:ef:00:01", "pve1", (22,), ("tcp",)),
            ),
            "cli:test",
        )
    assert main(unifi_args()) == 0
    out = capsys.readouterr().out
    assert "CONFLICT" in out and "de:ad:be:ef:00:01" in out and "aa:bb:cc:00:00:0a" in out
    # Surfaced, not applied: the sweep's sighting keeps its own MAC.
    with Inventory(home / "inventory.db") as inv:
        assert inv.latest_sighting("192.168.1.10").mac == "de:ad:be:ef:00:01"


def test_unifi_canary_credentials_appear_nowhere(home, monkeypatch, capsys):
    routes = good_unifi_routes()
    routes[("POST", "/api/auth/login")] = HttpResponse(
        200,
        {"set-cookie": f"TOKEN={CANARY_COOKIE}; Path=/", "x-csrf-token": CANARY_CSRF},
        b"{}",
    )
    routes[("GET", "/proxy/network/api/s/default/stat/device")] = HttpResponse(
        500, {}, f"echo {CANARY_PASSWORD} {CANARY_COOKIE} {CANARY_CSRF}".encode()
    )
    fake = FakeHttpRunner(routes)
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: fake)
    monkeypatch.setenv("IT_AGENT_SECRET_UNIFI_TEST", CANARY_PASSWORD)
    assert main(unifi_args()) == 0  # partial success; the failure echoes nothing
    captured = capsys.readouterr()
    for canary in (CANARY_PASSWORD, CANARY_COOKIE, CANARY_CSRF):
        assert canary not in captured.out and canary not in captured.err
        assert canary.encode() not in (home / "audit.db").read_bytes()
        assert canary.encode() not in (home / "inventory.db").read_bytes()


def test_unifi_partial_failure_still_reports_facts(home, monkeypatch, capsys):
    routes = good_unifi_routes()
    routes[("GET", "/proxy/network/api/s/default/stat/sta")] = HttpResponse(500, {}, b"boom")
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(unifi_args()) == 0
    out = capsys.readouterr().out
    assert "2 device(s)" in out and "endpoints failed: clients" in out


def test_unifi_dropped_entries_are_reported(home, monkeypatch, capsys):
    routes = good_unifi_routes()
    routes[("GET", "/proxy/network/api/s/default/stat/device")] = unifi_data_response(
        [{"name": "ghost"}, {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9", "name": "ap"}]
    )
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(unifi_args()) == 0
    assert "entries dropped as unusable: 1" in capsys.readouterr().out
