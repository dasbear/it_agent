"""Interactive loop around the engine. I/O is injected so it can be scripted in tests.

Saves (one git commit of the profile plus one audit entry) happen when a section
finishes and when the session ends, however it ends, rather than per answer, so
the profile history reads as one commit per topic.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.interview.banks import BANKS
from it_agent.interview.engine import AnswerError, Interview, InterviewState
from it_agent.profile import ProfileStore

_QUIT = {"q", "quit", "exit"}
_HELP = (
    "  Just answer in your own words. If you don't know, say 'not sure' — that's\n"
    "  always fine, and we'll come back to it another day. 'skip' also moves on,\n"
    "  'none' or 'n/a' means something doesn't apply to you, 'why' explains the\n"
    "  question in more detail, and 'q' saves what you've said and stops."
)


@dataclass
class SessionResult:
    answered: int
    saved_commits: int
    finished: bool
    commit: str | None


def run_session(
    store: ProfileStore,
    state_path: Path,
    audit: AuditLog,
    actor: str,
    ask_input: Callable[[str], str] | None = None,
    say: Callable[[str], None] = print,
    revisit: bool = False,
) -> SessionResult:
    iv = Interview(store.load(), InterviewState.load(state_path))
    titles = {s.id: s.title for s in BANKS}
    ask_input = ask_input or input
    if revisit:
        say(f"Re-asking {iv.reopen_gaps()} question(s) you previously didn't know.")
    result = SessionResult(answered=0, saved_commits=0, finished=False, commit=None)
    current_section: str | None = None

    def save(note: str) -> None:
        if not iv.changed:
            state_path.write_text(iv.state.to_json())
            return
        commit = store.save(iv.profile, f"interview: {note}")
        result.commit = commit
        state_path.write_text(iv.state.to_json())
        audit.append(
            actor=actor,
            action="interview.save",
            tier=0,
            target=str(store.path),
            reason="operator interview",
            result="ok",
            details={"section": note, "profile_commit": commit},
        )
        iv.changed = False
        result.saved_commits += 1

    say(
        "Let's go through some questions about your network. There are no wrong "
        "answers — if you don't know something, just say 'not sure' and we'll "
        "move on. Type 'help' at any time for a reminder of the options."
    )
    try:
        while True:
            ask = iv.next()
            if ask is None:
                result.finished = True
                break
            if ask.section != current_section:
                if current_section is not None:
                    save(titles[current_section])
                current_section = ask.section
                say(f"\n== {titles[ask.section]} ==")
            hint = f" [{'/'.join(ask.options)}{' or type your own' if ask.allow_other else ''}]"
            if not ask.options:
                hint = ""
            while True:
                try:
                    raw = ask_input(f"{ask.text}{hint}\n> ")
                except EOFError:
                    raw = "q"
                low = raw.strip().lower()
                if low in _QUIT:
                    save(titles.get(current_section or "", "session end"))
                    return result
                if low == "help":
                    say(_HELP)
                    continue
                if low == "why":
                    say(ask.question.why or "  (no extra explanation for this one)")
                    continue
                try:
                    say("  " + iv.answer(ask, raw))
                except AnswerError as e:
                    say(f"  {e}")
                    continue
                result.answered += 1
                break
        say("\nInterview complete.")
    except KeyboardInterrupt:
        say("\nInterrupted; saving what you have.")
    save(titles.get(current_section or "", "session end"))
    return result
