"""CLI wiring for --backend: default stdlib unchanged, nmap opt-in."""

import pytest

from conftest import FakeNet, FakeNmapRunner, nmap_fixture
from it_agent.cli import main
from it_agent.discovery import Inventory

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"
RANGE = "192.168.1.0/29"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "scope.yaml").write_text(SCOPE_YAML)
    return tmp_path


@pytest.fixture
def fake_nmap(monkeypatch):
    fake = FakeNmapRunner(nmap_fixture("basic.xml"))
    monkeypatch.setattr("it_agent.discovery.tools.SystemNmapRunner", lambda: fake)
    return fake


@pytest.fixture
def fake_net(monkeypatch):
    fake = FakeNet({"192.168.1.1": {"ping": True, "ports": {22, 443}}})
    monkeypatch.setattr("it_agent.cli.SystemProber", lambda: fake)
    return fake


def sweep_args(*extra, target=RANGE):
    return ["discover", "sweep", target, "--reason", "test", *extra]


def recorded_backend(home):
    with Inventory(home / "inventory.db") as inv:
        sweeps = inv.sweeps()
        return sweeps[-1].backend if sweeps else None


def test_cli_nmap_sweep_runs_through_the_gate(home, fake_nmap, capsys):
    assert main(sweep_args("--backend", "nmap")) == 0
    out = capsys.readouterr().out
    assert "3 up of 6 probed" in out
    assert recorded_backend(home) == "nmap"
    (argv,) = [c["argv"] for c in fake_nmap.calls]
    assert argv[0] == "nmap" and "-sT" in argv


def test_cli_default_backend_is_stdlib_and_never_touches_nmap(home, fake_net, fake_nmap, capsys):
    assert main(sweep_args()) == 0
    assert "1 up of 6 probed" in capsys.readouterr().out
    assert recorded_backend(home) == "stdlib"
    assert fake_nmap.calls == []


def test_cli_out_of_scope_nmap_sweep_never_runs(home, fake_nmap, capsys):
    assert main(sweep_args("--backend", "nmap", target="10.0.0.0/29")) == 3
    assert "out_of_scope" in capsys.readouterr().err
    assert fake_nmap.calls == []


def test_cli_kill_switch_refuses_the_nmap_backend_before_any_runner(home, fake_nmap, capsys):
    assert main(["kill", "engage", "--reason", "test"]) == 0
    capsys.readouterr()
    assert main(sweep_args("--backend", "nmap")) == 3
    assert "kill_switch" in capsys.readouterr().err
    assert fake_nmap.calls == []
    assert recorded_backend(home) is None


def test_cli_nmap_not_installed_is_a_clear_error(home, monkeypatch, capsys):
    fake = FakeNmapRunner(raises=FileNotFoundError("no such file"))
    monkeypatch.setattr("it_agent.discovery.tools.SystemNmapRunner", lambda: fake)
    assert main(sweep_args("--backend", "nmap")) == 1
    err = capsys.readouterr().err
    assert "not installed" in err and "stdlib" in err


def test_cli_unknown_backend_is_a_usage_error(home, fake_nmap):
    with pytest.raises(SystemExit) as e:
        main(sweep_args("--backend", "masscan"))
    assert e.value.code == 2
    assert fake_nmap.calls == []
