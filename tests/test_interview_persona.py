"""The dad test: a full interview answered the way a non-technical SMB
operator actually talks.

The persona is Steve, who runs a print shop and has no IT staff. He answers
in descriptions ("the Dell in the back office"), brand names, spoken numbers
("192 dot 168 dot 1 dot 1"), half-answers ("I think so"), and deflections
("ask my son"). The contract for every answer: the session never gets stuck,
never records a garbage fact, and either records a sane fact or leaves a
clean gap that the report can surface later.

Known limitations are pinned where they occur (relative dates, "and" inside
an entity list, reference questions showing machine ids): each one ends in a
re-ask or a gap, never in a bad fact.
"""

from datetime import date

import pytest

from it_agent.discovery import Exclusions
from it_agent.interview import AnswerError, Interview
from it_agent.profile import Profile
from it_agent.profile.models import Host
from it_agent.report import build_report

TODAY = date(2026, 11, 16)


def make(profile=None):
    return Interview(profile or Profile(), today=TODAY)


def until(iv, qid):
    while (ask := iv.next()) is not None and ask.question.id != qid:
        iv.answer(ask, "skip")
    assert ask is not None, f"never reached {qid}"
    return ask


class Dad:
    """Feeds canned answers. A list for a question is 'first try, then retry':
    an AnswerError just means the interview asked again, as it should."""

    def __init__(self, script):
        self.script = {k: list(v) for k, v in script.items()}
        self.errors: dict[tuple[str, str | None], int] = {}

    def answer_next(self, iv) -> None:
        ask = iv.next()
        assert ask is not None, "ran out of questions with answers unspent"
        key = (ask.question.id, ask.entity_id)
        queue = self.script.get(key) or self.script.get((ask.question.id, None))
        assert queue, f"no dad answer scripted for {key}"
        raw = queue.pop(0)
        try:
            iv.answer(ask, raw)
        except AnswerError:
            self.errors[key] = self.errors.get(key, 0) + 1
            raise

    def run(self, iv) -> None:
        steps = 0
        while iv.next() is not None:
            steps += 1
            assert steps < 300, "the interview got stuck"
            try:
                self.answer_next(iv)
            except AnswerError:
                continue  # re-asked; the script's next entry is the retry


# Steve's answers, in his own words. Keys are (question id, entity id).
STEVE = {
    ("org.name", None): ["Steve's Print Shop"],
    ("org.user_count", None): ["oh about a dozen", "12"],
    ("org.sites", None): ["just the shop"],
    ("site.kind", "just-the-shop"): ["a shop"],
    ("org.contacts", None): ["Steve, Dylan"],
    ("contact.role", "steve"): ["I own the place"],
    ("contact.role", "dylan"): ["he's the computer guy"],
    ("contact.on_call", "steve"): ["yeah"],
    ("contact.on_call", "dylan"): ["yes"],
    ("wan.links", None): ["Comcast"],
    ("wan.link_type", "comcast"): ["cable"],
    ("wan.static_ip", "comcast"): ["not sure"],
    ("wan.failover", "comcast"): ["no"],
    ("net.subnets", None): ["the office network"],
    ("subnet.cidr", "the-office-network"): ["192 dot 168 dot 1 dot 0 slash 24"],
    ("subnet.purpose", "the-office-network"): ["everything plugs into it"],
    ("net.devices", None): ["the comcast box, a netgear wifi box"],
    ("device.role", "the-comcast-box"): ["router"],
    ("device.role", "a-netgear-wifi-box"): ["it does the wifi"],
    ("device.vendor", "the-comcast-box"): ["it says Xfinity on it"],
    ("device.vendor", "a-netgear-wifi-box"): ["Netgear"],
    ("device.address", "the-comcast-box"): ["192 dot 168 dot 1 dot 1"],
    ("device.address", "a-netgear-wifi-box"): ["no idea"],
    ("device.managed_via", "the-comcast-box"): ["through the browser"],
    ("device.managed_via", "a-netgear-wifi-box"): ["an app on my phone"],
    ("net.dns", None): ["ask my son"],
    ("net.dhcp", None): ["the comcast box does that"],
    ("sys.hosts", None): ["the Dell in the back office, the register computer"],
    ("host.kind", "the-dell-in-the-back-office"): ["a real one", "physical"],
    ("host.kind", "the-register-computer"): ["physical"],
    ("host.os", "the-dell-in-the-back-office"): ["Windows, the new one"],
    ("host.os", "the-register-computer"): ["Windows 10 I think"],
    ("host.address", "the-dell-in-the-back-office"): ["19216815", "not sure"],
    ("host.address", "the-register-computer"): ["192.168.1.20"],
    ("host.role", "the-dell-in-the-back-office"): [
        "it runs the shop program and holds all the job files"
    ],
    ("host.role", "the-register-computer"): ["it's the till"],
    ("host.owner", "the-dell-in-the-back-office"): ["me", "Steve"],
    ("host.owner", "the-register-computer"): ["Dylan"],
    ("host.patch_cadence", "the-dell-in-the-back-office"): ["whenever it asks me to"],
    ("host.patch_cadence", "the-register-computer"): ["not sure"],
    ("host.backup_covered", "the-dell-in-the-back-office"): ["I think so", "yes"],
    ("host.backup_covered", "the-register-computer"): ["yeah"],
    ("host.internet_exposed", "the-dell-in-the-back-office"): ["no"],
    ("host.internet_exposed", "the-register-computer"): ["no"],
    ("host.managed_via", "the-dell-in-the-back-office"): ["my son logs into it"],
    ("host.managed_via", "the-register-computer"): ["not sure"],
    ("sys.services", None): ["the print shop program, the cameras"],
    ("service.host", "the-print-shop-program"): ["the dell", "the-dell-in-the-back-office"],
    ("service.host", "the-cameras"): ["the-register-computer"],
    ("service.criticality", "the-print-shop-program"): [
        "if it stops we can't print anything",
        "high",
    ],
    ("service.criticality", "the-cameras"): ["low"],
    ("service.internet_exposed", "the-print-shop-program"): ["no"],
    ("service.internet_exposed", "the-cameras"): ["I hope not", "no"],
    ("id.provider", None): ["the Microsoft one"],
    ("id.sso", None): ["not sure"],
    ("id.mfa", None): ["yes, we get a text with a code", "yes"],
    ("id.accounts", None): ["about 8", "8"],
    ("id.offboarding", None): ["my son handles that"],
    ("access.vpn", None): ["ask my son"],
    ("access.remote_admin", None): ["Dylan logs in from his house"],
    ("access.reverse_proxy", None): ["what's that?"],
    ("access.tunnel", None): ["none"],
    ("email.provider", None): ["Gmail"],
    ("net.domains", None): ["stevesprintshop.com"],
    ("domain.registrar", "stevesprintshop-com"): ["GoDaddy I think"],
    ("domain.dns_provider", "stevesprintshop-com"): ["no idea"],
    ("domain.handles_email", "stevesprintshop-com"): ["yes"],
    ("domain.mail_auth", "stevesprintshop-com"): ["not sure"],
    ("email.filtering", None): ["Gmail just does it"],
    ("email.mailboxes", None): ["6"],
    ("backup.exists", None): ["yes"],
    ("backup.tooling", None): ["a plug-in drive and something online"],
    ("backup.offsite", None): ["yeah"],
    ("backup.last_successful", None): ["last Tuesday", "not sure"],
    ("backup.last_restore_test", None): ["never", "not sure"],
    ("backup.retention", None): ["a few months I think"],
    ("compliance.frameworks", None): ["we take cards so PCI I guess"],
    ("compliance.regulated_data", None): ["customer names and card payments"],
    ("compliance.last_audit", None): ["March 2025"],
    ("compliance.retention", None): ["no, we just keep everything"],
    ("compliance.insurance", None): ["yes"],
    ("ops.windows", None): ["Saturday nights", "sat 8pm to 11pm"],
    ("ops.off_limits", None): ["just the camera box", "the register computer"],
    ("off_limits.reason", "the-register-computer"): [
        "it's the till — if it goes down we can't sell anything"
    ],
    ("ops.on_call_process", None): ["they call my cell"],
    ("ops.escalation", None): ["Dylan"],
    ("ops.outage_notification", None): ["we put a sign on the door"],
    ("ops.change_policy", None): ["Dylan has to say it's ok"],
    ("ops.monitoring", None): ["none that I know of"],
    ("ops.ticketing", None): ["a notebook by the register"],
}


def test_dad_full_interview_completes_with_a_sane_profile():
    iv = make()
    dad = Dad(STEVE)
    dad.run(iv)
    assert iv.next() is None  # the session finished; it never got stuck

    p = iv.profile
    # the finished profile is valid, its references hold, and the machinery
    # that consumes it (exclusions, the report) works on it as-is
    Profile.model_validate(p.model_dump())
    p.check_refs()
    ex = Exclusions.from_profile(p)
    assert ex.unresolved == ()
    assert ex.covers("192.168.1.20")  # the till, via its spoken name
    report = build_report(p, iv.state, today=TODAY)
    assert report.facts_known > 20 and len(report.gaps) > 5

    # the answers that could be understood became sane facts
    assert p.org.user_count.value == 12
    assert [s.id for s in p.org.sites] == ["just-the-shop"]
    assert p.network.subnets[0].cidr.value == "192.168.1.0/24"
    assert p.network.devices[0].address.value == "192.168.1.1"
    hosts = {h.id: h for h in p.systems.hosts}
    assert hosts["the-register-computer"].address.value == "192.168.1.20"
    assert hosts["the-register-computer"].owner == "dylan"
    assert [i.target.value for i in p.ops.off_limits] == ["the register computer"]
    assert p.compliance.last_audit.value == date(2025, 3, 1)
    window = p.ops.maintenance_windows[0]
    assert (window.days, window.start, window.end) == (["sat"], "20:00", "23:00")

    # the answers that could not be understood became gaps, not facts
    gap_keys = {(g.question.id, g.entity_id) for g in iv.gaps()}
    for key in [
        ("wan.static_ip", "comcast"),
        ("net.dns", None),
        ("device.address", "a-netgear-wifi-box"),
        ("host.address", "the-dell-in-the-back-office"),
        ("host.patch_cadence", "the-register-computer"),
        ("id.sso", None),
        ("access.vpn", None),
        ("access.reverse_proxy", None),
        ("domain.dns_provider", "stevesprintshop-com"),
        ("domain.mail_auth", "stevesprintshop-com"),
        ("backup.last_successful", None),  # "last Tuesday" is not guessed
        ("backup.last_restore_test", None),  # "never" does not fit a date field
    ]:
        assert key in gap_keys, key
    assert not hosts["the-dell-in-the-back-office"].address.known

    # every muddled first attempt was re-asked, exactly once each
    for key in [
        ("org.user_count", None),  # "oh about a dozen"
        ("host.kind", "the-dell-in-the-back-office"),  # "a real one"
        ("host.address", "the-dell-in-the-back-office"),  # "19216815"
        ("host.owner", "the-dell-in-the-back-office"),  # "me"
        ("host.backup_covered", "the-dell-in-the-back-office"),  # "I think so"
        ("service.host", "the-print-shop-program"),  # "the dell" (see limitation)
        ("service.criticality", "the-print-shop-program"),  # a sentence, not a level
        ("service.internet_exposed", "the-cameras"),  # "I hope not"
        ("id.mfa", None),  # "yes, we get a text with a code"
        ("id.accounts", None),  # "about 8"
        ("backup.last_successful", None),  # "last Tuesday"
        ("backup.last_restore_test", None),  # "never"
        ("ops.windows", None),  # "Saturday nights"
        ("ops.off_limits", None),  # "just the camera box"
    ]:
        assert dad.errors.get(key) == 1, key


# --- "not sure" in the operator's own words, for every kind of question ------


@pytest.mark.parametrize(
    "raw",
    [
        "not sure",
        "Not sure!",
        "I'm not sure",
        "dunno",
        "no idea",
        "I have no idea",
        "ask my son",
        "what's that?",
        "beats me",
    ],
)
def test_not_sure_is_a_gap_in_the_operators_own_words(raw):
    iv = make()
    ask = iv.next()
    msg = iv.answer(ask, raw)  # org.name, a plain text question
    assert msg == "left unknown"
    assert not iv.profile.org.name.known
    assert [g.question.id for g in iv.gaps()] == ["org.name"]


def test_not_sure_works_for_every_question_kind():
    iv = make()
    iv.answer(until(iv, "org.user_count"), "not sure")  # INT
    assert not iv.profile.org.user_count.known

    iv = make()
    iv.answer(until(iv, "backup.exists"), "dunno")  # BOOL
    assert not iv.profile.backup.exists.known

    iv = make()
    iv.answer(until(iv, "email.provider"), "ask my son")  # CHOICE with free text
    assert not iv.profile.email.provider.known

    iv = make()
    iv.answer(until(iv, "org.sites"), "no idea")  # ENTITIES
    assert iv.profile.org.sites == []

    iv = make()
    iv.answer(until(iv, "ops.off_limits"), "not sure")  # TARGETS
    assert iv.profile.ops.off_limits == []

    iv = make()
    iv.answer(until(iv, "ops.windows"), "dunno")  # WINDOWS
    assert iv.profile.ops.maintenance_windows == []

    iv = make()
    iv.answer(until(iv, "backup.exists"), "yes")
    iv.answer(until(iv, "backup.last_successful"), "not sure")  # DATE
    assert not iv.profile.backup.last_successful.known


def test_not_sure_works_for_reference_questions():
    iv = make()
    iv.answer(until(iv, "org.contacts"), "Steve")
    iv.answer(until(iv, "ops.escalation"), "not sure")  # REF
    assert iv.profile.ops.escalation_contact is None
    assert ("ops.escalation", None) in {(g.question.id, g.entity_id) for g in iv.gaps()}


# --- spoken and mistyped numbers ----------------------------------------------


def test_spoken_addresses_are_understood():
    iv = make()
    iv.answer(until(iv, "sys.hosts"), "nas")
    iv.answer(until(iv, "host.address"), "192 dot 168 dot 1 dot 5")
    assert iv.profile.systems.hosts[0].address.value == "192.168.1.5"

    iv = make()
    iv.answer(until(iv, "net.devices"), "router")
    iv.answer(until(iv, "device.address"), "192. 168. 1. 1")
    assert iv.profile.network.devices[0].address.value == "192.168.1.1"

    iv = make()
    iv.answer(until(iv, "net.subnets"), "lan")
    iv.answer(until(iv, "subnet.cidr"), "192 dot 168 dot 1 dot 0 slash 24")
    assert iv.profile.network.subnets[0].cidr.value == "192.168.1.0/24"


def test_unsplittable_number_is_reasked_not_guessed():
    iv = make()
    iv.answer(until(iv, "sys.hosts"), "nas")
    ask = until(iv, "host.address")
    with pytest.raises(AnswerError) as exc:
        iv.answer(ask, "19216815")
    assert "192.168.1.50" in str(exc.value)  # the re-ask shows the shape wanted
    assert not iv.profile.systems.hosts[0].address.known


def test_spoken_off_limits_ip_is_recorded():
    iv = make()
    iv.answer(until(iv, "ops.off_limits"), "192 dot 168 dot 1 dot 50")
    assert [i.target.value for i in iv.profile.ops.off_limits] == ["192.168.1.50"]


def test_off_limits_by_the_name_the_operator_used():
    profile = Profile()
    profile.systems.hosts.append(Host(id="the-register-computer"))
    iv = make(profile)
    iv.answer(until(iv, "ops.off_limits"), "the register computer")
    assert [i.target.value for i in iv.profile.ops.off_limits] == ["the register computer"]


def test_off_limits_unknown_description_is_reasked():
    iv = make()
    ask = until(iv, "ops.off_limits")
    with pytest.raises(AnswerError) as exc:
        iv.answer(ask, "just the camera box")
    assert "not sure" in str(exc.value)  # the guidance offers the way out
    assert iv.profile.ops.off_limits == []


# --- dates and times the way people say them -----------------------------------


def test_month_name_dates_are_understood():
    for raw in ("March 15 2026", "15 March 2026", "March 15th, 2026", "Mar 15 2026"):
        iv = make()
        iv.answer(until(iv, "backup.exists"), "yes")
        iv.answer(until(iv, "backup.last_successful"), raw)
        assert iv.profile.backup.last_successful.value == date(2026, 3, 15), raw

    iv = make()
    iv.answer(until(iv, "backup.exists"), "yes")
    iv.answer(until(iv, "backup.last_successful"), "March 2026")
    assert iv.profile.backup.last_successful.value == date(2026, 3, 1)


def test_relative_date_is_reasked_not_guessed():
    """Known limitation: 'last Tuesday' becomes a gap after one re-ask."""
    iv = make()
    iv.answer(until(iv, "backup.exists"), "yes")
    ask = until(iv, "backup.last_successful")
    with pytest.raises(AnswerError):
        iv.answer(ask, "last Tuesday")
    iv.answer(ask, "not sure")
    assert not iv.profile.backup.last_successful.known


def test_windows_in_am_pm_and_words():
    iv = make()
    iv.answer(until(iv, "ops.windows"), "sat 8pm to 11pm")
    w = iv.profile.ops.maintenance_windows[0]
    assert (w.days, w.start, w.end) == (["sat"], "20:00", "23:00")

    iv = make()
    iv.answer(until(iv, "ops.windows"), "sun 9am-12pm")
    w = iv.profile.ops.maintenance_windows[0]
    assert (w.days, w.start, w.end) == (["sun"], "09:00", "12:00")


# --- natural yes/no --------------------------------------------------------------


def test_natural_yes_and_no():
    iv = make()
    iv.answer(until(iv, "org.contacts"), "Steve")
    ask = until(iv, "contact.on_call")
    iv.answer(ask, "yeah")
    assert iv.profile.org.contacts[0].on_call.value is True

    iv = make()
    iv.answer(until(iv, "backup.exists"), "yes")
    ask = until(iv, "backup.offsite")
    iv.answer(ask, "nope")
    assert iv.profile.backup.offsite.value is False


# --- pinned limitations ----------------------------------------------------------


def test_limitation_and_inside_a_list_is_one_name():
    """Known limitation: entity lists split on commas, not on 'and', so
    'me and my son Dylan' is recorded as one contact with that name. It is a
    sane (if clumsy) fact and breaks nothing downstream."""
    iv = make()
    iv.answer(until(iv, "org.contacts"), "me and my son Dylan")
    assert [c.name.value for c in iv.profile.org.contacts] == ["me and my son Dylan"]


# --- whole sessions ----------------------------------------------------------------


def test_session_where_dad_only_says_not_sure_still_finishes(tmp_path):
    from it_agent.audit import AuditLog
    from it_agent.interview.session import run_session
    from it_agent.profile import ProfileStore

    store = ProfileStore(tmp_path / "profile")
    with AuditLog(tmp_path / "audit.db") as audit:
        res = run_session(
            store, tmp_path / "interview.json", audit, "t", lambda _p: "not sure", lambda _: None
        )
    assert res.finished and res.answered > 30
    profile = store.load()
    assert not profile.org.name.known
    assert Exclusions.from_profile(profile).unresolved == ()


def test_session_with_a_few_real_answers_and_not_sure_for_the_rest(tmp_path):
    from it_agent.audit import AuditLog
    from it_agent.interview.session import run_session
    from it_agent.profile import ProfileStore

    def ask_input(prompt):
        if "name of your business" in prompt:
            return "Steve's Print Shop"
        if "how many people" in prompt:
            return "12"
        if "Do you have backups" in prompt:
            return "no"
        return "not sure"

    store = ProfileStore(tmp_path / "profile")
    with AuditLog(tmp_path / "audit.db") as audit:
        res = run_session(store, tmp_path / "interview.json", audit, "t", ask_input, lambda _: None)
    assert res.finished
    profile = store.load()
    assert profile.org.name.value == "Steve's Print Shop"
    assert profile.org.user_count.value == 12
    assert profile.backup.exists.value is False
    Profile.model_validate(profile.model_dump())
    profile.check_refs()
    assert Exclusions.from_profile(profile).unresolved == ()
    assert build_report(profile, today=TODAY).facts_known >= 3
