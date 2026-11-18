from datetime import date

import pytest

from it_agent.interview import AnswerError, Interview, InterviewState, slugify
from it_agent.interview.banks import BANKS
from it_agent.profile import Profile

TODAY = date(2026, 11, 16)


def make(profile=None, state=None):
    return Interview(profile or Profile(), state, today=TODAY)


def say(iv, text):
    ask = iv.next()
    assert ask is not None
    return ask, iv.answer(ask, text)


def drive(iv, answers):
    """Feed answers in order; returns the ids of the questions asked."""
    seen = []
    for a in answers:
        ask = iv.next()
        assert ask is not None, f"ran out of questions before {a!r}"
        seen.append(ask.question.id)
        iv.answer(ask, a)
    return seen


def test_slugify():
    assert slugify("Nginx Proxy Manager!") == "nginx-proxy-manager"
    assert slugify("  PVE_1 ") == "pve-1"
    assert slugify("???") == ""


def test_bank_ids_are_unique_across_sections():
    ids = [q.id for s in BANKS for q in s.questions]
    assert len(ids) == len(set(ids))


def test_first_question_is_org_name_and_answer_is_a_stated_fact():
    iv = make()
    ask, _ = say(iv, "Home Lab")
    assert ask.question.id == "org.name"
    f = iv.profile.org.name
    assert (f.value, f.source, f.confidence, f.as_of) == ("Home Lab", "interview", "stated", TODAY)
    assert iv.profile.meta.last_interview == TODAY
    assert iv.profile.meta.created == TODAY


def test_entities_create_items_and_drive_per_entity_questions():
    iv = make()
    drive(iv, ["Lab", "3", "home, garage"])
    assert [s.id for s in iv.profile.org.sites] == ["home", "garage"]
    assert iv.profile.org.sites[0].name.value == "home"
    nxt = iv.next()
    assert (nxt.question.id, nxt.entity_id) == ("site.kind", "home")
    assert "home" in nxt.text
    iv.answer(nxt, "office")
    nxt = iv.next()
    assert (nxt.question.id, nxt.entity_id) == ("site.kind", "garage")


def test_duplicate_names_get_unique_ids():
    iv = make()
    drive(iv, ["Lab", "3", "home, Home, home"])
    assert [s.id for s in iv.profile.org.sites] == ["home", "home-2", "home-3"]


def test_unslugable_name_rejected_and_nothing_changes():
    iv = make()
    drive(iv, ["Lab", "3"])
    ask = iv.next()
    with pytest.raises(AnswerError):
        iv.answer(ask, "???")
    assert iv.profile.org.sites == []
    assert iv.next().question.id == "org.sites"  # still pending


def test_bad_answers_reask_the_same_question():
    iv = make()
    drive(iv, ["Lab"])
    ask = iv.next()
    assert ask.question.id == "org.user_count"
    for bad in ("lots", "-3", "2.5"):
        with pytest.raises(AnswerError):
            iv.answer(ask, bad)
    assert iv.next().question.id == "org.user_count"
    iv.answer(ask, "1,200")
    assert iv.profile.org.user_count.value == 1200


def test_strict_choice_accepts_unique_prefix_only():
    iv = make()
    iv.answer(_until(iv, "sys.hosts"), "pve1")
    ask = iv.next()
    assert ask.question.id == "host.kind" and not ask.allow_other
    with pytest.raises(AnswerError):
        iv.answer(ask, "toaster")
    iv.answer(ask, "ph")
    assert iv.profile.systems.hosts[0].kind.value == "physical"


def test_open_choice_takes_exact_listed_value_or_free_text_never_a_prefix():
    def provider(text):
        iv = make()
        ask = _until(iv, "email.provider")
        assert ask.allow_other and "google" in ask.options
        iv.answer(ask, text)
        fact = iv.profile.email.provider
        return fact.value, fact.source

    assert provider("Fastmail") == ("Fastmail", "interview")
    assert provider("GOOGLE")[0] == "google"  # exact, case-insensitive: normalised
    assert provider("go-daddy")[0] == "go-daddy"
    assert provider("g")[0] == "g"  # not silently expanded to "google"


def test_open_identity_provider_keeps_followups_but_none_still_prunes():
    iv = make()
    iv.answer(_until(iv, "id.provider"), "okta")
    assert iv.profile.identity.provider.value == "okta"
    assert iv.next().question.id == "id.sso"


def test_dont_know_leaves_unknown_and_does_not_reask_but_is_a_gap():
    iv = make()
    ask, msg = say(iv, "?")
    assert msg == "left unknown"
    assert not iv.profile.org.name.known
    assert iv.next().question.id != "org.name"
    assert [g.question.id for g in iv.gaps()] == ["org.name"]
    assert not iv.changed


def test_skip_is_also_not_reasked_this_interview():
    iv = make()
    say(iv, "skip")
    assert iv.next().question.id == "org.user_count"


def test_not_applicable_closes_the_question_for_good():
    iv = make()
    say(iv, "n/a")
    assert iv.profile.org.name.value == "not_applicable"
    fresh = make(iv.profile)  # new session, no state
    assert fresh.next().question.id == "org.user_count"
    assert fresh.gaps() == []


def test_known_facts_are_never_reasked_in_a_new_session():
    iv = make()
    drive(iv, ["Lab", "5"])
    again = make(iv.profile)
    assert again.next().question.id == "org.sites"


def test_state_roundtrip():
    iv = make()
    say(iv, "?")
    restored = InterviewState.from_json(iv.state.to_json())
    assert restored.asked == iv.state.asked
    with pytest.raises(ValueError):
        InterviewState.from_json("{nope")


def test_none_for_entities_marks_asked_and_adds_nothing():
    iv = make()
    drive(iv, ["Lab", "2", "none"])
    assert iv.profile.org.sites == []
    assert iv.next().question.id == "org.contacts"


def _to_backup(iv):
    """Answer everything before the backup section with 'skip'."""
    while (ask := iv.next()) and ask.section != "backup":
        iv.answer(ask, "skip")
    return ask


def test_backup_followups_only_when_backups_exist():
    yes = make()
    ask = _to_backup(yes)
    assert ask.question.id == "backup.exists"
    yes.answer(ask, "yes")
    assert yes.next().question.id == "backup.tooling"

    no = make()
    ask = _to_backup(no)
    no.answer(ask, "no")
    assert no.next().section != "backup"  # tooling/offsite/restore-test branch is pruned


def test_identity_followups_pruned_when_no_directory():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "id.provider":
        iv.answer(ask, "skip")
    iv.answer(ask, "none")  # exact choice, not "not applicable"
    assert iv.profile.identity.provider.value == "none"
    assert iv.next().question.id == "access.vpn"


def test_vm_asks_runs_on_but_physical_does_not():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "sys.hosts":
        iv.answer(ask, "skip")
    iv.answer(ask, "pve1, web1")
    ask = iv.next()
    assert (ask.question.id, ask.entity_id) == ("host.kind", "pve1")
    iv.answer(ask, "hypervisor")
    assert iv.next().question.id == "host.os"  # no runs_on for a hypervisor
    iv.answer(iv.next(), "proxmox 8")
    # finish pve1 then web1
    while iv.next().entity_id == "pve1":
        iv.answer(iv.next(), "skip")
    ask = iv.next()
    assert (ask.question.id, ask.entity_id) == ("host.kind", "web1")
    iv.answer(ask, "vm")
    ask = iv.next()
    assert ask.question.id == "host.runs_on"
    assert ask.options == ("pve1", "web1")


def test_reference_answers_must_exist():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "sys.hosts":
        iv.answer(ask, "skip")
    iv.answer(ask, "pve1, web1")
    iv.answer(iv.next(), "hypervisor")
    while iv.next().entity_id == "pve1":
        iv.answer(iv.next(), "skip")
    iv.answer(iv.next(), "vm")
    ask = iv.next()
    assert ask.question.id == "host.runs_on"
    with pytest.raises(AnswerError):
        iv.answer(ask, "nonexistent")
    iv.answer(ask, "PVE1")
    web = next(h for h in iv.profile.systems.hosts if h.id == "web1")
    assert web.runs_on == "pve1"


def test_ref_question_skipped_when_nothing_to_point_at():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "sys.hosts":
        iv.answer(ask, "skip")
    iv.answer(ask, "pve1")
    ids = []
    while (ask := iv.next()) and ask.section == "systems" and ask.question.id != "sys.services":
        ids.append(ask.question.id)
        iv.answer(ask, "skip")
    assert "host.owner" not in ids  # no contacts were given


def test_invalid_address_is_rejected_without_changing_profile():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "sys.hosts":
        iv.answer(ask, "skip")
    iv.answer(ask, "pve1")
    while (ask := iv.next()).question.id != "host.address":
        iv.answer(ask, "skip")
    before = iv.profile.model_dump()
    with pytest.raises(AnswerError):
        iv.answer(ask, "999.1.1.1")
    assert iv.profile.model_dump() == before
    iv.answer(ask, "192.168.1.5")
    assert iv.profile.systems.hosts[0].address.value == "192.168.1.5"


def test_maintenance_windows_parse():
    iv = make()
    while (ask := iv.next()) and ask.question.id != "ops.windows":
        iv.answer(ask, "skip")
    with pytest.raises(AnswerError):
        iv.answer(ask, "whenever")
    with pytest.raises(AnswerError):
        iv.answer(ask, "sat 25:00-26:00")
    iv.answer(ask, "weekends 2:00-06:00 America/Chicago; Mon,wed 22:00-23:30")
    w = iv.profile.ops.maintenance_windows
    assert [x.id for x in w] == ["window-1", "window-2"]
    assert w[0].days == ["sat", "sun"] and w[0].start == "02:00"
    assert w[0].timezone == "America/Chicago"
    assert w[1].days == ["mon", "wed"] and w[1].timezone == "UTC"


def test_off_limits_target_is_the_name_and_reason_follows():
    from it_agent.profile.models import Host

    profile = Profile()
    profile.systems.hosts.append(Host(id="nas"))
    iv = make(profile)
    while (ask := iv.next()) and ask.question.id != "ops.off_limits":
        iv.answer(ask, "skip")
    iv.answer(ask, "NAS")
    assert iv.profile.ops.off_limits[0].target.value == "NAS"
    ask = iv.next()
    assert (ask.question.id, ask.entity_id) == ("off_limits.reason", "nas")
    assert "NAS" in ask.text


def test_secrets_typed_into_answers_are_caught_on_save(tmp_path):
    from it_agent.profile import ProfileError, ProfileStore

    iv = make()
    iv.answer(iv.next(), "password: hunter2hunter2")
    with pytest.raises(ProfileError):
        ProfileStore(tmp_path / "p").save(iv.profile, "x")


def test_full_walkthrough_ends_with_none_and_valid_profile():
    iv = make()
    n = 0
    while (ask := iv.next()) is not None:
        iv.answer(ask, "?" if ask.question.kind.value != "entities" else "none")
        n += 1
        assert n < 500
    iv.profile.check_refs()
    assert iv.next() is None
    assert len(iv.gaps()) > 10


def _until(iv, qid):
    while (ask := iv.next()) and ask.question.id != qid:
        iv.answer(ask, "skip")
    assert ask is not None, qid
    return ask


def test_no_email_still_asks_about_domains_but_not_email_followups():
    iv = make()
    iv.answer(_until(iv, "email.provider"), "none")
    ask = iv.next()
    assert ask.question.id == "net.domains"
    iv.answer(ask, "example.com")
    ids = []
    while (ask := iv.next()) and ask.section == "email":
        ids.append(ask.question.id)
        iv.answer(ask, "skip")
    assert ids == ["domain.registrar", "domain.dns_provider"]


def test_multiple_domains_each_get_their_own_questions():
    iv = make()
    iv.answer(_until(iv, "email.provider"), "m365")
    iv.answer(iv.next(), "a.com, b.org")
    assert [d.id for d in iv.profile.network.domains] == ["a-com", "b-org"]
    assert iv.profile.network.domains[0].name.value == "a.com"
    seen = []
    while (ask := iv.next()) and ask.section == "email" and ask.question.id.startswith("domain."):
        seen.append((ask.question.id, ask.entity_id))
        iv.answer(ask, "skip")
    assert seen == [
        ("domain.registrar", "a-com"),
        ("domain.dns_provider", "a-com"),
        ("domain.handles_email", "a-com"),
        ("domain.registrar", "b-org"),
        ("domain.dns_provider", "b-org"),
        ("domain.handles_email", "b-org"),
    ]


def test_mail_auth_only_asked_for_domains_that_handle_email():
    iv = make()
    iv.answer(_until(iv, "email.provider"), "m365")
    iv.answer(iv.next(), "a.com, b.org")
    asked = []
    while (ask := iv.next()) and ask.section == "email":
        asked.append((ask.question.id, ask.entity_id))
        if ask.question.id == "domain.handles_email":
            iv.answer(ask, "yes" if ask.entity_id == "a-com" else "no")
        else:
            iv.answer(ask, "skip")
    assert ("domain.mail_auth", "a-com") in asked
    assert ("domain.mail_auth", "b-org") not in asked


def test_domain_answers_land_on_the_domain():
    iv = make()
    iv.answer(_until(iv, "email.provider"), "google")
    iv.answer(iv.next(), "example.com")
    iv.answer(_until(iv, "domain.handles_email"), "yes")
    iv.answer(iv.next(), "no")
    d = iv.profile.network.domains[0]
    assert d.handles_email.value is True and d.mail_auth_configured.value is False


def test_reopen_gaps_asks_unknowns_again_but_not_answers():
    iv = make()
    drive(iv, ["Lab", "?"])
    assert iv.next().question.id == "org.sites"
    assert iv.reopen_gaps() == 1
    assert iv.next().question.id == "org.user_count"
    assert iv.profile.org.name.value == "Lab"


def test_compliance_followups_pruned_when_none_apply():
    iv = make()
    iv.answer(_until(iv, "compliance.frameworks"), "none")  # generic n/a path
    assert iv.profile.compliance.frameworks.value == "not_applicable"
    assert iv.next().question.id == "compliance.insurance"


def test_compliance_followups_when_framework_named():
    iv = make()
    iv.answer(_until(iv, "compliance.frameworks"), "HIPAA")
    assert iv.next().question.id == "compliance.regulated_data"
    iv.answer(_until(iv, "compliance.last_audit"), "2026-03-01")
    assert iv.profile.compliance.last_audit.value == date(2026, 3, 1)


def test_escalation_contact_must_be_a_known_contact():
    iv = make()
    iv.answer(_until(iv, "org.contacts"), "Dylan, Sam")
    ask = _until(iv, "ops.escalation")
    assert ask.options == ("dylan", "sam")
    with pytest.raises(AnswerError):
        iv.answer(ask, "bob")
    iv.answer(ask, "sam")
    assert iv.profile.ops.escalation_contact == "sam"


def test_escalation_question_skipped_without_contacts():
    iv = make()
    seen = []
    while ask := iv.next():
        seen.append(ask.question.id)
        iv.answer(ask, "skip")
    assert "ops.on_call_process" in seen and "ops.escalation" not in seen
