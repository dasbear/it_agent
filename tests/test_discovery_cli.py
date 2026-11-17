import json

import pytest

from conftest import FakeNet, f
from it_agent.cli import main
from it_agent.profile import Profile, ProfileStore

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
RANGE = "192.168.1.0/29"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    return tmp_path


@pytest.fixture
def net(monkeypatch):
    fake = FakeNet(
        {
            "192.168.1.1": {"ping": True, "ports": {22, 443}},
            "192.168.1.2": {"ping": True, "ports": {8006}},
            "192.168.1.5": {"ping": True, "ports": {23}},  # unlisted, with telnet
        }
    )
    monkeypatch.setattr("it_agent.cli.SystemProber", lambda: fake)
    return fake


def save_profile(home, **kw):
    ProfileStore(home / "profile").save(Profile.model_validate(kw), "t")


def sweep_args(*extra, target=RANGE):
    return ["discover", "sweep", target, "--reason", "test", *extra]


def audit_actions(home):
    from it_agent.audit import AuditLog

    with AuditLog(home / "audit.db") as a:
        return [(e.action, e.result) for e in a.entries()]


def test_sweep_runs_through_gate_and_is_audited(home, net, capsys):
    assert main(sweep_args()) == 0
    out = capsys.readouterr().out
    assert "3 up of 6 probed" in out
    actions = audit_actions(home)
    assert ("net_sweep", "started") in actions and ("net_sweep", "ok") in actions
    assert main(["audit", "verify"]) == 0


def test_out_of_scope_sweep_is_denied_and_nothing_is_probed(home, net, capsys):
    assert main(sweep_args(target="10.0.0.0/29")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert net.probed_ips() == set()
    assert ("net_sweep", "denied:out_of_scope") in audit_actions(home)


def test_range_larger_than_scope_allows_is_denied(home, net):
    assert main(sweep_args(target="192.168.0.0/16")) == 3
    assert net.probed_ips() == set()


def test_scope_file_is_required(tmp_path, monkeypatch, net, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    assert main(sweep_args()) == 1
    assert "cannot load scope" in capsys.readouterr().err
    assert net.probed_ips() == set()


def test_diff_finds_the_forgotten_device_and_risky_service(home, net, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "pve1", "address": f("192.168.1.2")}]},
        network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]},
    )
    assert main(sweep_args()) == 0
    capsys.readouterr()
    assert main(["discover", "diff"]) == 0
    out = capsys.readouterr().out
    assert "2 matched the profile" in out
    assert "NOT IN PROFILE  192.168.1.5" in out and "ports 23" in out
    assert "RISKY SERVICE   192.168.1.5  port 23" in out


def test_list_shows_sightings(home, net, capsys):
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "list"]) == 0
    out = capsys.readouterr().out
    assert "192.168.1.1" in out and "ports 22,443" in out


def test_list_and_diff_before_any_sweep(home, capsys):
    assert main(["discover", "list"]) == 0
    assert main(["discover", "diff"]) == 0
    assert "no sweeps yet" in capsys.readouterr().out


def test_off_limits_address_is_never_probed_end_to_end(home, net):
    save_profile(
        home,
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.2")}]},
        ops={"off_limits": [{"id": "n", "target": f("nas")}]},
    )
    assert main(sweep_args()) == 0
    assert "192.168.1.2" not in net.probed_ips()
    assert "192.168.1.1" in net.probed_ips()


def test_unmappable_off_limits_stops_the_sweep(home, net, capsys):
    save_profile(home, ops={"off_limits": [{"id": "p", "target": f("the old printer")}]})
    assert main(sweep_args()) == 1
    assert "the old printer" in capsys.readouterr().err
    assert net.probed_ips() == set()
    assert main(sweep_args("--allow-unresolved")) == 0


def test_too_big_range_is_refused_with_exit_1(home, net, capsys):
    assert main(sweep_args("--max-hosts", "4")) == 1
    assert "over the limit" in capsys.readouterr().err
    assert net.probed_ips() == set()


def test_bad_ports_refused(home, net, capsys):
    assert main(sweep_args("--ports", "22,abc")) == 1
    assert "bad port list" in capsys.readouterr().err


def test_custom_ports_are_the_only_ones_probed(home, net):
    assert main(sweep_args("--ports", "22,443")) == 0
    assert {p for _, p in net.tcp} == {22, 443}


def test_report_includes_discovery_findings_after_a_sweep(home, net, capsys):
    save_profile(home, systems={"hosts": [{"id": "pve1", "address": f("192.168.1.2")}]})
    main(sweep_args())
    capsys.readouterr()
    assert main(["report", "--format", "json"]) == 0
    rules = {r["rule"] for r in json.loads(capsys.readouterr().out)["risks"]}
    assert {"discovery.unrecognised", "discovery.risky-telnet"} <= rules


def test_report_without_any_sweep_has_no_discovery_findings(home, capsys):
    assert main(["report", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert not any(r["rule"].startswith("discovery.") for r in data["risks"])


def test_corrupt_inventory_is_an_error_not_a_crash(home, capsys):
    (home / "inventory.db").write_text("not a database")
    assert main(["report"]) == 1
    assert main(["discover", "list"]) == 1


def test_drift_before_any_sweep(home, capsys):
    assert main(["discover", "drift"]) == 0
    assert "no sweeps yet" in capsys.readouterr().out


def test_drift_after_one_sweep_needs_another(home, net, capsys):
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    assert "only one sweep" in capsys.readouterr().out


def _second_sweep_with_changes(net):
    # .1 gains a port, .5 vanishes, .3 appears.
    net.hosts["192.168.1.1"]["ports"] = {22, 443, 8080}
    del net.hosts["192.168.1.5"]
    net.hosts["192.168.1.3"] = {"ping": True, "ports": {80}}


def test_drift_after_two_sweeps(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    # .5 missed only one sweep so far: possibly vanished, not vanished.
    assert "1 new, 0 vanished, 1 host(s) changed ports, 1 possibly vanished" in out
    assert "NEW         192.168.1.3" in out
    assert "POSSIBLY VANISHED  192.168.1.5" in out
    assert "VANISHED    192.168.1.5" not in out
    assert "PORT OPENED 192.168.1.1  ports 8080" in out


def test_drift_after_three_sweeps_confirms_vanished(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    assert "VANISHED    192.168.1.5" in out
    assert "POSSIBLY VANISHED  192.168.1.5" not in out


def test_drift_returned_device_is_not_new(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    net.hosts["192.168.1.5"] = {"ping": True, "ports": {23}}
    del net.hosts["192.168.1.3"]
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    assert "RETURNED    192.168.1.5" in out
    assert "NEW         192.168.1.5" not in out


def test_drift_named_sweeps_and_unknown_sweep(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift", "--from", "1", "--to", "2"]) == 0
    assert "drift sweep 1" in capsys.readouterr().out
    assert main(["discover", "drift", "--from", "1", "--to", "99"]) == 1
    assert "no sweep 99" in capsys.readouterr().err
    assert main(["discover", "drift", "--from", "1"]) == 1
    assert "--from and --to go together" in capsys.readouterr().err


def test_drift_with_no_changes(home, net, capsys):
    main(sweep_args())
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    assert "no drift" in capsys.readouterr().out


def test_drift_profile_conflicts_are_shown_not_applied(home, net, capsys):
    save_profile(
        home,
        systems={
            "hosts": [
                {"id": "pve1", "address": f("192.168.1.2")},
                {"id": "oldcam", "address": f("192.168.1.5")},
            ]
        },
        network={"devices": [{"id": "fw", "address": f("192.168.1.1")}]},
    )
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    # After two sweeps .5 is only possibly vanished: no conflict yet.
    assert "PROFILE CONFLICT" not in out
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    assert (
        "PROFILE CONFLICT  192.168.1.5 (host oldcam) vanished but is still listed in "
        "the profile" in out
    )
    # A port change on a listed host is not a conflict: the profile has no ports.
    assert "changed ports:" not in out


def test_report_includes_drift_findings_after_two_sweeps(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    capsys.readouterr()
    assert main(["report", "--format", "json"]) == 0
    rules = {r["rule"] for r in json.loads(capsys.readouterr().out)["risks"]}
    # Only the change-over-time findings stay: the new device is already
    # reconcile's unrecognised finding, and there is no profile-conflict
    # finding in reports.
    assert {"drift.possibly-vanished", "drift.port-opened"} <= rules
    assert "drift.new-device" not in rules
    assert "drift.profile-conflict" not in rules


def test_report_keeps_drift_new_device_when_profile_lists_it(home, net, capsys):
    save_profile(
        home,
        systems={
            "hosts": [
                {"id": "pve1", "address": f("192.168.1.2")},
                {"id": "cam", "address": f("192.168.1.3")},
            ]
        },
    )
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    capsys.readouterr()
    assert main(["report", "--format", "json"]) == 0
    rules = {r["rule"] for r in json.loads(capsys.readouterr().out)["risks"]}
    assert "drift.new-device" in rules


def test_drift_rejects_cross_target_and_reversed_sweeps(home, net, capsys):
    main(sweep_args())
    _second_sweep_with_changes(net)
    main(sweep_args())
    main(sweep_args(target="192.168.1.128/29"))
    capsys.readouterr()
    assert main(["discover", "drift", "--from", "1", "--to", "3"]) == 1
    assert "different ranges" in capsys.readouterr().err
    assert main(["discover", "drift", "--from", "2", "--to", "1"]) == 1
    assert "must be earlier" in capsys.readouterr().err
    assert main(["discover", "drift", "--from", "1", "--to", "1"]) == 1
    assert "must be earlier" in capsys.readouterr().err


def test_drift_with_different_port_lists_has_no_fake_port_changes(home, net, capsys):
    main(sweep_args("--ports", "22,80"))
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    assert "not compared" in out
    assert "PORT OPENED" not in out
    assert "no drift" in out


def test_drift_with_exclusion_change_reports_not_probed(home, net, capsys):
    save_profile(
        home,
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.2")}]},
    )
    main(sweep_args())
    save_profile(
        home,
        systems={"hosts": [{"id": "nas", "address": f("192.168.1.2")}]},
        ops={"off_limits": [{"id": "n", "target": f("nas")}]},
    )
    main(sweep_args())
    capsys.readouterr()
    assert main(["discover", "drift"]) == 0
    out = capsys.readouterr().out
    assert "NOT PROBED  192.168.1.2" in out
    assert "VANISHED    192.168.1.2" not in out
    assert "POSSIBLY VANISHED  192.168.1.2" not in out
