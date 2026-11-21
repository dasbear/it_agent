"""``discover proxmox`` end to end, with a fake transport — no live API."""

import json

import pytest

from conftest import FakePveTransport, f, good_pve_responses
from it_agent.cli import main
from it_agent.connectors.proxmox import PveResponse
from it_agent.discovery.inventory import Inventory
from it_agent.discovery.sweep import Sighting
from it_agent.killswitch import KillSwitch
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
CANARY = "CANARY-TOKEN-SECRET-67890"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    monkeypatch.setenv("IT_AGENT_SECRET_PVE_TEST", "test-token-secret")
    return tmp_path


@pytest.fixture
def transport(monkeypatch):
    fake = FakePveTransport()
    monkeypatch.setattr("it_agent.cli.SystemPveTransport", lambda: fake)
    return fake


def proxmox_args(*extra, target="192.168.1.10"):
    return [
        "discover",
        "proxmox",
        target,
        "--token-id",
        "itagent@pve!agent",
        "--identity",
        "env:pve-test",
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


def test_proxmox_collects_facts_and_records_them(home, transport, capsys):
    assert main(proxmox_args()) == 0
    out = capsys.readouterr().out
    assert "proxmox 192.168.1.10: version 8.2.2" in out
    assert "1 node(s), 2 guest(s), 1 storage(s)" in out
    assert "guest qemu/100" in out and "web" in out
    assert "storage local" in out
    assert ("proxmox_collect", "started") in audit_actions(home)
    assert ("proxmox_collect", "ok") in audit_actions(home)
    with Inventory(home / "inventory.db") as inv:
        stored = inv.latest_proxmox_facts("192.168.1.10")
    assert stored is not None and stored.version == "8.2.2"
    assert {(g.node, g.vmid, g.type) for g in stored.guests} == {
        ("pve1", 100, "qemu"),
        ("pve1", 101, "lxc"),
    }
    assert stored.storages[0].storage == "local"
    assert {c["path"] for c in transport.calls} == {
        "/version",
        "/nodes",
        "/cluster/resources",
        "/nodes/pve1/status",
        "/nodes/pve1/storage",
        "/nodes/pve1/storage/local/status",
        "/nodes/pve1/storage/local/content?content=backup",
        "/cluster/backup",
    }


def test_proxmox_json_format_is_structured(home, transport, capsys):
    assert main(proxmox_args("--format", "json")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "8.2.2"
    assert data["token_id"] == "itagent@pve!agent"  # noqa: S105 - an id, not a secret
    assert data["nodes"][0]["node"] == "pve1"
    assert data["guests"][0]["vmid"] == 100
    assert data["failures"] == [] and data["conflicts"] == []
    assert "test-token-secret" not in json.dumps(data)


def test_proxmox_kill_switch_refuses_before_any_connection(home, transport, capsys):
    KillSwitch(home / "KILL").engage("cli:test", "drill")
    assert main(proxmox_args()) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert transport.calls == []
    assert ("proxmox_collect", "denied:kill_switch") in audit_actions(home)


def test_proxmox_out_of_scope_never_connects(home, transport, capsys):
    assert main(proxmox_args(target="10.0.0.10")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert transport.calls == []


@pytest.mark.parametrize(
    "target", ["192.168.1.10;id", "192.168.1.10/admin", "192.168.1.10?x=1", "-oProxyCommand=id"]
)
def test_proxmox_injection_targets_never_connect(home, transport, target):
    try:
        rc = main(proxmox_args(target=target))
    except SystemExit as e:  # argparse itself refuses a leading-dash target
        rc = e.code
    assert rc != 0
    assert transport.calls == []


def test_proxmox_off_limits_host_is_refused(home, transport, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.10")}]},
        ops={"off_limits": [{"id": "n", "target": f("nas")}]},
    )
    assert main(proxmox_args()) == 1
    assert "off-limits" in capsys.readouterr().err
    assert transport.calls == []


def test_proxmox_missing_secret_is_an_error_and_never_connects(
    home, transport, monkeypatch, capsys
):
    monkeypatch.delenv("IT_AGENT_SECRET_PVE_TEST")
    assert main(proxmox_args()) == 1
    assert "no secret for handle 'env:pve-test'" in capsys.readouterr().err
    assert transport.calls == []


def test_proxmox_bad_token_id_is_an_error_and_never_connects(home, transport, capsys):
    args = proxmox_args()
    args[args.index("itagent@pve!agent")] = "root@pam"
    assert main(args) == 1
    assert "bad proxmox token id" in capsys.readouterr().err
    assert transport.calls == []


def test_proxmox_bad_port_is_an_error(home, transport, capsys):
    assert main(proxmox_args("--port", "70000")) == 1
    assert "bad proxmox port" in capsys.readouterr().err
    assert transport.calls == []


def test_proxmox_non_numeric_port_is_a_usage_error(home, transport):
    with pytest.raises(SystemExit) as e:
        main(proxmox_args("--port", "abc"))
    assert e.value.code == 2
    assert transport.calls == []


def test_proxmox_missing_ca_file_is_an_error_and_never_connects(home, transport, capsys):
    assert main(proxmox_args("--ca-file", "/nonexistent/pve-ca.pem")) == 1
    assert "does not name an existing file" in capsys.readouterr().err
    assert transport.calls == []


def test_proxmox_auth_failure_is_a_tool_error_without_the_secret(home, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_SECRET_PVE_TEST", CANARY)
    responses = {path: PveResponse(401, CANARY.encode()) for path in good_pve_responses()}
    monkeypatch.setattr("it_agent.cli.SystemPveTransport", lambda: FakePveTransport(responses))
    assert main(proxmox_args()) == 4
    err = capsys.readouterr().err
    assert "rejected the API token" in err
    assert CANARY not in err


def test_proxmox_canary_secret_appears_nowhere(home, transport, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_SECRET_PVE_TEST", CANARY)
    assert main(proxmox_args()) == 0
    captured = capsys.readouterr()
    assert CANARY not in captured.out and CANARY not in captured.err
    assert CANARY.encode() not in (home / "audit.db").read_bytes()
    assert CANARY.encode() not in (home / "inventory.db").read_bytes()


def test_proxmox_partial_failure_still_reports_facts(home, monkeypatch, capsys):
    responses = good_pve_responses()
    responses["/nodes/pve1/storage"] = PveResponse(500, CANARY.encode())
    monkeypatch.setattr("it_agent.cli.SystemPveTransport", lambda: FakePveTransport(responses))
    assert main(proxmox_args()) == 0
    out = capsys.readouterr().out
    assert "version 8.2.2" in out
    assert "endpoints failed: node_storage: http 500" in out
    assert CANARY not in out


def test_proxmox_insecure_tls_warns_loudly_and_is_recorded(home, transport, capsys):
    assert main(proxmox_args("--allow-insecure-tls")) == 0
    out = capsys.readouterr().out
    assert "TLS verification is DISABLED" in out
    assert all(c["allow_insecure_tls"] is True for c in transport.calls)
    with Inventory(home / "inventory.db") as inv:
        assert inv.latest_proxmox_facts("192.168.1.10").tls_insecure is True
    assert ("proxmox_collect", "ok") in audit_actions(home)


def test_proxmox_hostname_conflict_with_the_latest_sweep_is_shown(home, transport, capsys):
    with Inventory(home / "inventory.db") as inv:
        from conftest import result_of

        inv.record(
            result_of(
                "192.168.1.0/24",
                Sighting("192.168.1.10", "aa:bb:cc:00:00:0a", "oldname", (8006,), ("tcp",)),
            ),
            "cli:test",
        )
    assert main(proxmox_args()) == 0
    out = capsys.readouterr().out
    assert "CONFLICT" in out and "oldname" in out and "pve1" in out
    with Inventory(home / "inventory.db") as inv:
        assert inv.latest_proxmox_facts("192.168.1.10").nodes[0].node == "pve1"
        assert inv.latest_sighting("192.168.1.10").hostname == "oldname"
