"""``discover npm`` end to end, with a fake transport — no live network."""

import json

import pytest

from conftest import FakeHttpRunner, f, good_npm_routes
from it_agent.cli import main
from it_agent.connectors.web import HttpResponse
from it_agent.discovery.inventory import Inventory
from it_agent.killswitch import KillSwitch
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
CANARY_PASSWORD = "CANARY-PASSWORD-12345"  # noqa: S105 - a canary, not a credential
CANARY_TOKEN = "CANARY-TOKEN-12345"  # noqa: S105 - a canary, not a credential


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    monkeypatch.setenv("IT_AGENT_SECRET_NPM_TEST", "test-password")
    return tmp_path


@pytest.fixture
def runner(monkeypatch):
    fake = FakeHttpRunner(good_npm_routes())
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: fake)
    return fake


def npm_args(*extra, target="192.168.1.5"):
    return [
        "discover",
        "npm",
        target,
        "--user",
        "admin@example.com",
        "--identity",
        "env:npm-test",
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


def test_npm_collects_and_records(home, runner, capsys):
    assert main(npm_args()) == 0
    out = capsys.readouterr().out
    assert "2 proxy host(s), 1 redirection host(s), 1 dead host(s)" in out
    assert "cloud.example.com" in out and "192.168.1.10:8080" in out
    assert ("npm_collect", "started") in audit_actions(home)
    assert ("npm_collect", "ok") in audit_actions(home)
    # HTTPS by default: the token exchange went to 443.
    assert runner.calls[0]["url"] == "https://192.168.1.5:443/api/tokens"
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_npm_collection("192.168.1.5")
        assert stored is not None and stored.allow_http is False
        assert len(inv.npm_proxy_hosts(stored.id)) == 2


def test_npm_json_format_is_structured(home, runner, capsys):
    assert main(npm_args("--format", "json")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["proxy_hosts"][0]["domains"] == ["cloud.example.com"]
    assert data["proxy_hosts"][0]["forward_host"] == "192.168.1.10"
    assert data["redirection_hosts"][0]["forward_domain_name"] == "cloud.example.com"
    assert data["dead_hosts"][0]["enabled"] is False
    assert data["conflicts"] == []


def test_npm_port_81_alone_does_not_downgrade_to_http(home, runner, capsys):
    # There is no --scheme flag and port 81 must not imply plain HTTP:
    # without --allow-http the connection stays HTTPS on whatever port.
    assert main(npm_args("--port", "81")) == 0
    assert runner.calls[0]["url"] == "https://192.168.1.5:81/api/tokens"


def test_npm_allow_http_warns_and_is_recorded(home, runner, capsys):
    assert main(npm_args("--allow-http")) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err and "plain HTTP" in captured.err
    assert "allow_http" in audit_details(home)
    assert runner.calls[0]["url"] == "http://192.168.1.5:81/api/tokens"
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_npm_collection("192.168.1.5")
    assert stored is not None and stored.allow_http is True


def test_npm_kill_switch_refuses_before_any_connection(home, runner, capsys):
    KillSwitch(home / "KILL").engage("cli:test", "drill")
    assert main(npm_args()) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert runner.calls == []
    assert ("npm_collect", "denied:kill_switch") in audit_actions(home)


def test_npm_out_of_scope_never_connects(home, runner, capsys):
    assert main(npm_args(target="10.0.0.5")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert runner.calls == []


@pytest.mark.parametrize(
    "target", ["192.168.1.5;id", "-oProxyCommand=id", "admin@192.168.1.5", "192.168.1.5/x"]
)
def test_npm_injection_targets_never_connect(home, runner, target):
    try:
        rc = main(npm_args(target=target))
    except SystemExit as e:
        rc = e.code
    assert rc != 0
    assert runner.calls == []


def test_npm_off_limits_host_is_refused(home, runner, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "npm", "address": f("192.168.1.5")}]},
        ops={"off_limits": [{"id": "n", "target": f("npm")}]},
    )
    assert main(npm_args()) == 1
    assert "off-limits" in capsys.readouterr().err
    assert runner.calls == []


def test_npm_missing_secret_is_an_error_and_never_connects(home, runner, monkeypatch, capsys):
    monkeypatch.delenv("IT_AGENT_SECRET_NPM_TEST")
    assert main(npm_args()) == 1
    assert "no secret for handle 'env:npm-test'" in capsys.readouterr().err
    assert runner.calls == []


def test_npm_token_auth_failure(home, monkeypatch, capsys):
    routes = good_npm_routes()
    routes[("POST", "/api/tokens")] = HttpResponse(401, {}, b"denied")
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(npm_args()) == 4
    assert "was rejected" in capsys.readouterr().err


def test_npm_bad_port_is_an_error(home, runner, capsys):
    assert main(npm_args("--port", "70000")) == 1
    assert "bad port" in capsys.readouterr().err
    assert runner.calls == []


def test_npm_insecure_tls_warns_and_is_recorded(home, runner, capsys):
    assert main(npm_args("--allow-insecure-tls")) == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err and "DISABLED" in captured.err
    assert "allow_insecure_tls" in audit_details(home)
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_npm_collection("192.168.1.5")
    assert stored is not None and stored.insecure_tls is True


def test_npm_canary_credentials_appear_nowhere(home, monkeypatch, capsys):
    routes = good_npm_routes()
    routes[("POST", "/api/tokens")] = HttpResponse(
        200, {}, json.dumps({"token": CANARY_TOKEN}).encode()
    )
    routes[("GET", "/api/nginx/proxy-hosts")] = HttpResponse(
        500, {}, f"echo {CANARY_PASSWORD} {CANARY_TOKEN}".encode()
    )
    fake = FakeHttpRunner(routes)
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: fake)
    monkeypatch.setenv("IT_AGENT_SECRET_NPM_TEST", CANARY_PASSWORD)
    assert main(npm_args()) == 0  # partial success; the failure echoes nothing
    captured = capsys.readouterr()
    for canary in (CANARY_PASSWORD, CANARY_TOKEN):
        assert canary not in captured.out and canary not in captured.err
        assert canary.encode() not in (home / "audit.db").read_bytes()
        assert canary.encode() not in (home / "inventory.db").read_bytes()


def test_npm_duplicate_domain_conflict_is_shown(home, monkeypatch, capsys):
    routes = good_npm_routes()
    routes[("GET", "/api/nginx/dead-hosts")] = HttpResponse(
        200,
        {},
        json.dumps([{"domain_names": ["cloud.example.com"], "enabled": True}]).encode(),
    )
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(npm_args()) == 0
    out = capsys.readouterr().out
    assert "CONFLICT" in out and "domain conflict" in out and "cloud.example.com" in out


def test_npm_partial_failure_still_reports_facts(home, monkeypatch, capsys):
    routes = good_npm_routes()
    routes[("GET", "/api/nginx/dead-hosts")] = HttpResponse(500, {}, b"boom")
    monkeypatch.setattr("it_agent.cli.UrllibRunner", lambda: FakeHttpRunner(routes))
    assert main(npm_args()) == 0
    out = capsys.readouterr().out
    assert "2 proxy host(s)" in out and "endpoints failed: dead_hosts" in out
