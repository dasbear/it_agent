"""List answers that feed safety machinery: negatives, targets, garbage.

The off-limits list is consumed by discovery's exclusions, so a free-form
answer recorded verbatim as an entry ("nothing" became a host the operator
had supposedly banned) blocks every sweep. These tests pin the fix: negative
answers mean an empty list, every recorded target must be resolvable, and
anything unreadable is re-asked rather than recorded.
"""

from datetime import date

import pytest

from conftest import NET, FakeNet, scope
from it_agent.discovery import Exclusions, sweep
from it_agent.interview import AnswerError, Interview
from it_agent.profile import Profile
from it_agent.profile.facts import Confidence, Fact, Source
from it_agent.profile.models import Host

TODAY = date(2026, 11, 16)


def make(profile=None):
    return Interview(profile or Profile(), today=TODAY)


def until(iv, qid):
    while (ask := iv.next()) is not None and ask.question.id != qid:
        iv.answer(ask, "skip")
    assert ask is not None, f"never reached {qid}"
    return ask


def with_hosts(*ids):
    profile = Profile()
    for hid in ids:
        profile.systems.hosts.append(Host(id=hid))
    return profile


def targets(iv):
    return [i.target.value for i in iv.profile.ops.off_limits]


# --- negatives: the operator said there are none, in their own words ---------


@pytest.mark.parametrize(
    "raw",
    [
        "nothing",
        "Nothing",
        "NOTHING!",
        "nothing.",
        "none",
        "no",
        "nope",
        "n/a",
        "na",
        "nowhere",
        "no one",
        "nothing at all",
        "nothing is off-limits",
        "nothing is off limits",
        "Nothing is off-limits.",
        "nothing, I trust the agent",
    ],
)
def test_off_limits_negative_answers_record_an_empty_list(raw):
    iv = make()
    ask = until(iv, "ops.off_limits")
    assert iv.answer(ask, raw) == "noted: none"
    assert iv.profile.ops.off_limits == []
    # settled for good: no per-entity reason question follows an empty list
    assert iv.next().question.id == "ops.on_call_process"


def test_regression_nothing_answer_resolves_cleanly_and_sweep_runs():
    """The Nov 16 bug end to end: 'nothing' must not become an exclusion."""
    iv = make()
    iv.answer(until(iv, "ops.off_limits"), "nothing")
    ex = Exclusions.from_profile(iv.profile)
    assert ex.unresolved == ()
    fake = FakeNet({"192.168.1.2": {"ping": True}})
    result = sweep(NET, scope(NET), ex, fake)  # must not raise SweepRefused
    assert result.probed == 6
    assert {s.ip for s in result.sightings} == {"192.168.1.2"}


def test_session_regression_nothing_answer_saves_a_clean_profile(tmp_path):
    from it_agent.audit import AuditLog
    from it_agent.interview.session import run_session
    from it_agent.profile import ProfileStore

    store = ProfileStore(tmp_path / "profile")

    def ask_input(prompt):
        return "nothing" if "never touch" in prompt else "?"

    with AuditLog(tmp_path / "audit.db") as audit:
        res = run_session(store, tmp_path / "interview.json", audit, "t", ask_input, lambda _: None)
    assert res.finished
    profile = store.load()
    assert profile.ops.off_limits == []
    assert Exclusions.from_profile(profile).unresolved == ()


# --- valid targets still parse, and are recorded in resolvable form ----------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("192.168.1.10", ["192.168.1.10"]),
        ("10.0.5.0/24", ["10.0.5.0/24"]),
        ("10.0.5.9/24", ["10.0.5.0/24"]),  # a CIDR is recorded as its network
        ("192.168.1.10, 10.0.5.0/24", ["192.168.1.10", "10.0.5.0/24"]),
        ("192.168.1.10\n10.0.5.0/24", ["192.168.1.10", "10.0.5.0/24"]),
        ("printer.example.com", ["printer.example.com"]),
        ("  192.168.1.10  ", ["192.168.1.10"]),
        ("2001:db8::10", ["2001:db8::10"]),
    ],
)
def test_off_limits_valid_targets_are_recorded(raw, expected):
    iv = make()
    iv.answer(until(iv, "ops.off_limits"), raw)
    assert targets(iv) == expected


def test_off_limits_bare_name_must_name_a_profile_host():
    iv = make(with_hosts("nas", "pve1"))
    iv.answer(until(iv, "ops.off_limits"), "NAS")
    assert targets(iv) == ["NAS"]
    nxt = iv.next()  # the reason follow-up still fires for the recorded entry
    assert (nxt.question.id, nxt.entity_id) == ("off_limits.reason", "nas")


def test_off_limits_and_separated_names():
    iv = make(with_hosts("nas", "pve1"))
    iv.answer(until(iv, "ops.off_limits"), "nas and pve1")
    assert targets(iv) == ["nas", "pve1"]


def test_recorded_off_limits_name_resolves_in_exclusions():
    profile = with_hosts("nas")
    profile.systems.hosts[0].address = Fact(
        value="192.168.1.50", source=Source.INTERVIEW, confidence=Confidence.STATED, as_of=TODAY
    )
    iv = make(profile)
    iv.answer(until(iv, "ops.off_limits"), "nas")
    ex = Exclusions.from_profile(iv.profile)
    assert ex.unresolved == ()
    assert ex.covers("192.168.1.50")


# --- garbage: re-asked, never recorded ---------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "banana",  # a bare word naming nothing in the profile
        "the thing in the corner",
        "🔥",
        "999.1.1.1",  # a dotted quad that is not an IP is a typo, not a hostname
        "nas",  # no host called nas exists in this profile
        "10.0.5.0/33",
    ],
)
def test_off_limits_garbage_is_reasked_and_never_recorded(raw):
    iv = make()
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError):
        iv.answer(ask, raw)
    assert iv.profile.ops.off_limits == []
    assert iv.next().question.id == "ops.off_limits"  # still pending


def test_off_limits_one_bad_entry_rejects_the_whole_answer():
    iv = make()
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError):
        iv.answer(ask, "192.168.1.10, banana")
    assert iv.profile.ops.off_limits == []


@pytest.mark.parametrize("raw", ["...", "?!?", " , "])
def test_off_limits_punctuation_only_is_reasked(raw):
    iv = make()
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError):
        iv.answer(ask, raw)
    assert iv.profile.ops.off_limits == []


# --- "nothing except X": extract only when certain, otherwise clarify --------


def test_off_limits_nothing_except_a_known_host():
    iv = make(with_hosts("nas"))
    iv.answer(until(iv, "ops.off_limits"), "nothing except nas")
    assert targets(iv) == ["nas"]


def test_off_limits_nothing_except_an_ip():
    iv = make()
    iv.answer(until(iv, "ops.off_limits"), "nothing except 10.0.0.9")
    assert targets(iv) == ["10.0.0.9"]


def test_off_limits_sentence_form_with_an_exception_keeps_the_exception():
    iv = make(with_hosts("nas"))
    iv.answer(until(iv, "ops.off_limits"), "nothing is off-limits except nas")
    assert targets(iv) == ["nas"]


@pytest.mark.parametrize(
    "raw",
    [
        "nothing except the NAS",  # even with a nas host, "the NAS" is not an entry
        "nothing except banana",
        "nothing except the thing in the corner",
    ],
)
def test_off_limits_unreadable_exception_is_clarified_not_guessed(raw):
    iv = make(with_hosts("nas"))
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError):
        iv.answer(ask, raw)
    assert iv.profile.ops.off_limits == []


def test_off_limits_nothing_plus_a_real_target_is_clarified():
    iv = make()
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError):
        iv.answer(ask, "nothing, 10.0.0.9")
    assert iv.profile.ops.off_limits == []


# --- the same looseness in the other list questions ---------------------------


def test_entities_negative_answers_record_empty_lists():
    iv = make()
    iv.answer(until(iv, "org.sites"), "nothing")
    assert iv.profile.org.sites == []
    iv.answer(until(iv, "org.contacts"), "no one")
    assert iv.profile.org.contacts == []
    iv.answer(until(iv, "sys.hosts"), "nope")
    assert iv.profile.systems.hosts == []


def test_entities_negative_word_inside_a_list_is_reasked():
    iv = make()
    ask = until(iv, "org.sites")
    with pytest.raises(AnswerError):
        iv.answer(ask, "home, nothing")
    assert iv.profile.org.sites == []
    assert iv.next().question.id == "org.sites"


def test_entities_none_except_keeps_the_exception():
    iv = make()
    iv.answer(until(iv, "org.sites"), "none except garage")
    assert [s.id for s in iv.profile.org.sites] == ["garage"]


def test_windows_nothing_means_no_window():
    iv = make()
    ask = until(iv, "ops.windows")
    assert iv.answer(ask, "nothing") == "noted: no maintenance window"
    assert iv.profile.ops.maintenance_windows == []


def test_host_address_garbage_is_reasked_by_schema_validation():
    """Per-entity addresses were already forced: Fact[Address] rejects on commit."""
    iv = make()
    iv.answer(until(iv, "sys.hosts"), "nas")
    ask = until(iv, "host.address")
    with pytest.raises(AnswerError):
        iv.answer(ask, "banana")
    assert iv.next().question.id == "host.address"
    iv.answer(iv.next(), "192.168.1.50")
    assert iv.profile.systems.hosts[0].address.value == "192.168.1.50"
