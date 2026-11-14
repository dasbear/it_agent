import sqlite3

import pytest

from it_agent.cli import main

SCOPE_YAML = "version: 1\nname: t\nnetworks:\n  - 192.168.1.0/24\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "scope.yaml").write_text(SCOPE_YAML)
    return tmp_path / "home"


def run(*argv):
    return main(list(argv))


def test_run_hello_in_scope(home, capsys):
    assert run("run", "hello", "--target", "192.168.1.5", "--reason", "smoke") == 0
    assert "192.168.1.5" in capsys.readouterr().out
    assert run("audit", "verify") == 0


def test_run_out_of_scope_exit_3(home, capsys):
    assert run("run", "hello", "--target", "10.0.0.1", "--reason", "smoke") == 3
    assert "out_of_scope" in capsys.readouterr().err
    run("audit", "tail", "-n", "1")
    assert "denied:out_of_scope" in capsys.readouterr().out


def test_unknown_tool_exit_3(home):
    assert run("run", "nope", "--target", "192.168.1.5", "--reason", "x") == 3


def test_missing_scope_is_clear_error(home, capsys):
    (home / "scope.yaml").unlink()
    assert run("run", "hello", "--target", "192.168.1.5", "--reason", "x") == 1
    assert "scope.example.yaml" in capsys.readouterr().err


def test_bad_arg_format(home):
    assert run("run", "hello", "--target", "192.168.1.5", "--reason", "x", "--arg", "oops") == 1


def test_kill_cycle_is_audited(home, capsys):
    assert run("kill", "status") == 0
    assert "released" in capsys.readouterr().out
    assert run("kill", "engage", "--reason", "drill") == 0
    run("kill", "status")
    out = capsys.readouterr().out
    assert "ENGAGED" in out and "drill" in out
    assert run("kill", "engage", "--reason", "again") == 0
    assert "already engaged" in capsys.readouterr().out
    assert run("kill", "release") == 0
    run("kill", "status")
    assert "released" in capsys.readouterr().out
    run("audit", "tail", "-n", "10")
    out = capsys.readouterr().out
    assert "killswitch.engage" in out and "killswitch.release" in out
    assert run("audit", "verify") == 0


def test_observe_tools_still_work_while_engaged(home):
    run("kill", "engage", "--reason", "drill")
    assert run("run", "hello", "--target", "192.168.1.5", "--reason", "x") == 0


def test_scope_check(home, capsys):
    assert run("scope", "check", "192.168.1.9") == 0
    assert run("scope", "check", "8.8.8.8") == 3
    assert "OUT" in capsys.readouterr().out


def test_tools_listing(home, capsys):
    assert run("tools") == 0
    assert "hello" in capsys.readouterr().out


def test_audit_verify_detects_tampering(home, capsys):
    run("run", "hello", "--target", "192.168.1.5", "--reason", "x")
    db = sqlite3.connect(home / "audit.db")
    db.executescript("DROP TRIGGER audit_log_no_update;")
    db.execute("UPDATE audit_log SET result='forged' WHERE id=1")
    db.commit()
    db.close()
    assert run("audit", "verify") == 1
    assert "TAMPERED" in capsys.readouterr().out
