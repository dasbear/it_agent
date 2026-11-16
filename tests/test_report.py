import json
from datetime import date

from it_agent.cli import main
from it_agent.interview import Interview, InterviewState
from it_agent.profile import Profile, ProfileStore
from it_agent.report import Severity, build_report, render_json, render_text

TODAY = date(2026, 11, 16)
OK = {"source": "interview", "confidence": "stated"}


def f(value, **kw):
    return {"value": value, **OK, **kw}


NA = {"value": "not_applicable"}


def profile(**sections):
    return Profile.model_validate(sections)


def rules(p, state=None):
    r = build_report(p, state, TODAY)
    return {x.rule: x for x in (*r.risks, *r.gaps)}


def test_empty_profile_has_no_risks_and_says_so():
    r = build_report(Profile(), None, TODAY)
    assert r.risks == () and r.gaps == ()
    assert "mostly empty" in render_text(r)


def test_unknown_is_never_a_risk():
    # everything unknown except that backups exist
    found = rules(profile(backup={"exists": f(True)}))
    assert not any(k.startswith("backup.") for k in found)


def test_no_backups_is_high_and_stops_other_backup_findings():
    found = rules(profile(backup={"exists": f(False), "offsite": f(False)}))
    assert found["backup.none"].severity is Severity.HIGH
    assert "backup.no-offsite" not in found


def test_restore_test_never_vs_old_vs_recent():
    base = {"exists": f(True)}
    never = rules(profile(backup={**base, "last_restore_test": NA}))
    assert "backup.never-restored" in never
    old = rules(profile(backup={**base, "last_restore_test": f("2025-01-01")}))
    assert "backup.restore-test-old" in old and "684 days" in old["backup.restore-test-old"].title
    recent = rules(profile(backup={**base, "last_restore_test": f("2026-09-01")}))
    assert not {"backup.never-restored", "backup.restore-test-old"} & recent.keys()


def test_stale_backup_severity_by_age():
    b = lambda d: profile(backup={"exists": f(True), "last_successful": f(d)})  # noqa: E731
    assert "backup.stale" not in rules(b("2026-11-12"))
    assert rules(b("2026-11-01"))["backup.stale"].severity is Severity.MEDIUM
    assert rules(b("2026-09-01"))["backup.stale"].severity is Severity.HIGH


def test_uncovered_hosts_listed():
    p = profile(
        backup={"exists": f(True)},
        systems={"hosts": [{"id": "a", "backup_covered": f(False)}, {"id": "b"}]},
    )
    assert rules(p)["backup.uncovered-hosts"].subjects == ("a",)


def test_mfa_offboarding_and_email_rules():
    found = rules(
        profile(
            identity={"mfa_enforced": f(False), "offboarding_process": NA},
            network={
                "domains": [
                    {"id": "a-com", "handles_email": f(True), "mail_auth_configured": f(False)},
                    {"id": "b-com", "handles_email": f(False), "mail_auth_configured": f(False)},
                ]
            },
            email={"filtering": f("nothing")},
        )
    )
    assert found["identity.no-mfa"].severity is Severity.HIGH
    assert {"identity.no-offboarding", "email.no-mail-auth", "email.no-filtering"} <= found.keys()
    assert found["email.no-mail-auth"].subjects == ("a-com",)  # b-com handles no email


def test_exposed_unpatched_is_high_and_separate_from_internal():
    p = profile(
        systems={
            "hosts": [
                {"id": "web", "internet_exposed": f(True), "patch_cadence": f("never")},
                {"id": "db", "internet_exposed": f(False), "patch_cadence": NA},
                {"id": "ok", "internet_exposed": f(True), "patch_cadence": f("weekly")},
            ]
        }
    )
    found = rules(p)
    assert found["patch.exposed-unpatched"].subjects == ("web",)
    assert found["patch.exposed-unpatched"].severity is Severity.HIGH
    assert found["patch.no-routine"].subjects == ("db",)


def test_cadence_text_matching_is_whole_word():
    p = profile(systems={"hosts": [{"id": "x", "patch_cadence": f("weekly, never skipped")}]})
    # "never" as a word does match: documented heuristic, flagged for the operator to review
    assert "patch.no-routine" in rules(p)
    p = profile(systems={"hosts": [{"id": "x", "patch_cadence": f("nonexistent policy")}]})
    assert "patch.no-routine" not in rules(p)


def test_flat_network_needs_exactly_one_known_subnet_and_something_exposed():
    sub = {"id": "lan", "cidr": f("192.168.1.0/24")}
    exposed = {"id": "web", "internet_exposed": f(True)}
    assert "network.flat" in rules(
        profile(network={"subnets": [sub]}, systems={"hosts": [exposed]})
    )
    two = [sub, {"id": "dmz", "cidr": f("10.0.0.0/24")}]
    assert "network.flat" not in rules(
        profile(network={"subnets": two}, systems={"hosts": [exposed]})
    )
    assert "network.flat" not in rules(profile(systems={"hosts": [exposed]}))


def test_single_wan_only_when_failover_known_false_and_critical_service():
    svc = {"services": [{"id": "gitlab", "criticality": f("high")}]}
    wan = lambda fo: {"wan": [{"id": "isp", "failover": fo}]}  # noqa: E731
    assert "network.single-wan" in rules(profile(network=wan(f(False)), systems=svc))
    assert "network.single-wan" not in rules(
        profile(network=wan({"value": "unknown"}), systems=svc)
    )
    assert "network.single-wan" not in rules(profile(network=wan(f(True)), systems=svc))
    assert "network.single-wan" not in rules(profile(network=wan(f(False))))


def test_single_hypervisor_and_single_admin_and_owner():
    hosts = [{"id": "pve", "kind": f("hypervisor")}] + [
        {"id": f"vm{i}", "kind": f("vm"), "runs_on": "pve"} for i in range(3)
    ]
    found = rules(
        profile(
            systems={"hosts": hosts},
            org={"contacts": [{"id": "dylan"}]},
        )
    )
    assert found["systems.single-hypervisor"].subjects[0] == "pve"
    assert "ops.single-admin" in found
    assert "systems.no-owner" in found


def test_ops_rules():
    p = profile(
        systems={"services": [{"id": "gl", "criticality": f("high")}]},
        ops={"on_call_process": NA, "monitoring": NA, "change_policy": NA},
    )
    assert {"ops.no-on-call", "ops.no-monitoring", "ops.no-change-policy"} <= rules(p).keys()


def test_compliance_rules_only_when_a_framework_applies():
    old = {"frameworks": f("SOC 2"), "last_audit": f("2025-06-01"), "cyber_insurance": f(False)}
    found = rules(profile(compliance=old))
    assert {"compliance.audit-old", "compliance.no-insurance"} <= found.keys()
    assert not any(
        k.startswith("compliance.") for k in rules(profile(compliance={**old, "frameworks": NA}))
    )


def test_conflict_and_stale_facts():
    p = profile(
        systems={
            "hosts": [
                {
                    "id": "web",
                    "os": f(
                        "debian 11",
                        conflict={"other_value": "debian 12", "other_source": "discovery"},
                    ),
                    "role": f("web", as_of="2024-01-01"),
                }
            ]
        }
    )
    found = rules(p)
    assert "debian 12" in found["profile.conflict"].why
    assert found["profile.stale"].subjects == ("systems.hosts[web].role",)


def test_gaps_come_from_asked_unknowns_and_are_weighted_and_grouped():
    iv = Interview(Profile(), today=TODAY)
    while ask := iv.next():
        iv.answer(ask, "pve1, web1" if ask.question.id == "sys.hosts" else "?")
        if ask.question.id == "sys.hosts":
            break
    while ask := iv.next():
        iv.answer(ask, "?" if ask.question.kind.value != "entities" else "none")
    r = build_report(iv.profile, iv.state, TODAY)
    by = {g.rule: g for g in r.gaps}
    exposed = by["gap.host.internet_exposed"]
    assert exposed.severity is Severity.HIGH and exposed.subjects == ("pve1", "web1")
    assert by["gap.org.name"].severity is Severity.LOW
    assert r.risks == ()
    assert r.not_yet_asked == 0
    assert r.gaps[0].severity is Severity.HIGH  # sorted most severe first


def test_unasked_questions_counted_not_reported_as_gaps():
    r = build_report(Profile(), InterviewState(), TODAY)
    assert r.gaps == () and r.not_yet_asked > 0
    assert "not asked yet" in render_text(r)


def test_text_render_strips_control_characters():
    p = profile(
        systems={"hosts": [{"id": "web", "patch_cadence": NA, "internet_exposed": f(True)}]},
        meta={"name": "lab\x1b[31mRED"},
    )
    text = render_text(build_report(p, None, TODAY))
    assert "\x1b" not in text and "lab?[31mRED" in text


def test_json_render_roundtrips():
    r = build_report(profile(identity={"mfa_enforced": f(False)}), None, TODAY)
    data = json.loads(render_json(r))
    assert data["risks"][0]["rule"] == "identity.no-mfa"
    assert data["risks"][0]["severity"] == "high"


def test_cli_report_text_json_and_audit(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    ProfileStore(tmp_path / "profile").save(profile(identity={"mfa_enforced": f(False)}), "t")
    assert main(["report"]) == 0
    assert "Multi-factor" in capsys.readouterr().out
    assert main(["report", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["counts"]["high"] >= 1
    assert main(["audit", "tail", "-n", "5"]) == 0
    assert "report.generate" in capsys.readouterr().out
    assert main(["audit", "verify"]) == 0


def test_cli_report_on_empty_home_and_bad_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("IT_AGENT_HOME", str(tmp_path))
    assert main(["report"]) == 0  # no profile yet: empty report, not a crash
    (tmp_path / "interview.json").write_text("{nope")
    assert main(["report"]) == 1
    assert "bad interview state" in capsys.readouterr().err


def test_flat_network_subjects_are_typed_so_same_names_are_distinguishable():
    p = profile(
        network={"subnets": [{"id": "lan", "cidr": f("192.168.1.0/24")}]},
        systems={
            "hosts": [{"id": "plex", "internet_exposed": f(True)}],
            "services": [{"id": "plex", "internet_exposed": f(True)}],
        },
    )
    assert rules(p)["network.flat"].subjects == ("host plex", "service plex")


def test_gap_titles_name_the_field_not_the_prompt():
    iv = Interview(profile(network={"devices": [{"id": "fw"}]}), today=TODAY)
    while ask := iv.next():
        iv.answer(ask, "?" if ask.question.kind.value != "entities" else "none")
    titles = {g.rule: g.title for g in build_report(iv.profile, iv.state, TODAY).gaps}
    assert titles["gap.device.address"] == "Unknown: devices: address"
    assert titles["gap.backup.exists"] == "Unknown: backup: exists"
    assert titles["gap.ops.windows"] == "Unknown: ops: maintenance windows"
    assert not any("each one" in t for t in titles.values())
