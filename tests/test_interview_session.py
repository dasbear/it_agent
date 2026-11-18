import pytest

from it_agent.audit import AuditLog
from it_agent.cli import main
from it_agent.interview.session import run_session
from it_agent.profile import ProfileStore


def scripted(answers):
    it = iter(answers)

    def ask_input(_prompt):
        try:
            return next(it)
        except StopIteration:
            raise EOFError from None

    return ask_input


@pytest.fixture
def env(tmp_path):
    with AuditLog(tmp_path / "audit.db") as audit:
        yield ProfileStore(tmp_path / "profile"), tmp_path / "interview.json", audit


def out():
    lines: list[str] = []
    return lines, lines.append


def test_quit_saves_profile_state_and_audit(env):
    store, state, audit = env
    lines, say = out()
    res = run_session(store, state, audit, "t", scripted(["Home Lab", "4", "q"]), say)
    assert (res.answered, res.finished, res.saved_commits) == (2, False, 1)
    assert store.load().org.user_count.value == 4
    assert store.history()[0].endswith("interview: Sites and organisation")
    e = audit.entries()[-1]
    assert e.action == "interview.save" and e.details["profile_commit"] == store.head()
    assert audit.verify().ok


def test_resume_does_not_repeat_answered_or_unknown_questions(env):
    store, state, audit = env
    run_session(store, state, audit, "t", scripted(["?", "4", "q"]), lambda _: None)
    prompts: list[str] = []

    def ask_input(prompt):
        prompts.append(prompt)
        return "q"

    run_session(store, state, audit, "t", ask_input, lambda _: None)
    assert "name of your business" not in prompts[0]  # '?' on org.name is remembered
    assert "how many people" not in prompts[0]  # answered
    assert "What places do you have" in prompts[0]


def test_eof_behaves_like_quit(env):
    store, state, audit = env
    res = run_session(store, state, audit, "t", scripted(["Lab"]), lambda _: None)
    assert res.answered == 1 and store.load().org.name.value == "Lab"


def test_ctrl_c_still_saves(env):
    store, state, audit = env

    def ask_input(prompt):
        if "how many" in prompt:
            raise KeyboardInterrupt
        return "Lab"

    res = run_session(store, state, audit, "t", ask_input, lambda _: None)
    assert not res.finished
    assert store.load().org.name.value == "Lab"


def test_bad_answer_reprompts_and_help_why_do_not_count(env):
    store, state, audit = env
    lines, say = out()
    run_session(
        store,
        state,
        audit,
        "t",
        scripted(["Lab", "help", "why", "lots", "7", "q"]),
        say,
    )
    text = "\n".join(lines)
    assert "just a number" in text and "saves what you've said and stops" in text
    assert store.load().org.user_count.value == 7


def test_full_run_completes_with_one_commit_per_changed_section(env):
    store, state, audit = env

    def ask_input(prompt):
        if "name of your business" in prompt:
            return "Lab"
        if "Do you have backups" in prompt:
            return "no"
        return "none" if "comma" in prompt or "e.g." in prompt else "?"

    res = run_session(store, state, audit, "t", ask_input, lambda _: None)
    assert res.finished and res.saved_commits == 2
    log = store.history()
    assert log[0].endswith("interview: Backups") and log[1].endswith("organisation")
    assert store.load().backup.exists.value is False
    assert audit.verify().ok


def test_cli_interview_and_status(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    answers = iter(["Lab", "3", "q"])
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    assert main(["interview"]) == 0
    assert "2 answer(s)" in capsys.readouterr().out
    assert main(["interview", "--status"]) == 0
    status = capsys.readouterr().out
    assert "profile facts known: 2/" in status and "What places do you have" in status
    assert main(["audit", "verify"]) == 0


def test_cli_interview_needs_no_scope_file(tmp_path, monkeypatch):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))  # no scope.yaml here
    monkeypatch.setattr("builtins.input", lambda _="": "q")
    assert main(["interview"]) == 0


def test_cli_reports_corrupt_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    (tmp_path / "interview.json").write_text("{nope")
    assert main(["interview", "--status"]) == 1
    assert "bad interview state" in capsys.readouterr().err


def test_revisit_reasks_unknowns_and_open_choice_hint_is_shown(env):
    store, state, audit = env
    run_session(store, state, audit, "t", scripted(["?", "q"]), lambda _: None)
    lines, say = out()
    prompts: list[str] = []

    def ask_input(prompt):
        prompts.append(prompt)
        return "q"

    run_session(store, state, audit, "t", ask_input, say, revisit=True)
    assert "Re-asking 1 question(s)" in "\n".join(lines)
    assert "name of your business" in prompts[0]

    prompts.clear()
    # walk to the email provider question; its hint must say free text is welcome
    answers = iter(["Lab", "1", "none", "none", "none", "none", "none", "none", "none"])

    def walk(prompt):
        prompts.append(prompt)
        if "get your email from" in prompt:
            return "q"
        return next(answers, "skip")

    run_session(store, state, audit, "t", walk, lambda _: None)
    email = next(p for p in prompts if "get your email from" in p)
    assert "or type your own" in email and "google" in email


def test_cli_revisit_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    answers = iter(["?", "q", "q"])
    monkeypatch.setattr("builtins.input", lambda _="": next(answers))
    assert main(["interview"]) == 0
    assert main(["interview", "--revisit"]) == 0
    assert "Re-asking 1 question(s)" in capsys.readouterr().out
