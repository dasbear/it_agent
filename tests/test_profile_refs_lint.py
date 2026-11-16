import pytest

from it_agent.profile.lint import find_secrets
from it_agent.profile.models import Profile, ProfileRefError


def prof(**sections):
    return Profile.model_validate(sections)


def test_valid_references_pass():
    prof(
        org={"sites": [{"id": "home"}], "contacts": [{"id": "dylan"}]},
        network={"subnets": [{"id": "lan", "site": "home"}]},
        systems={
            "hosts": [
                {"id": "pve1", "site": "home", "owner": "dylan"},
                {"id": "gitlab", "runs_on": "pve1"},
            ],
            "services": [{"id": "gl", "host": "gitlab", "owner": "dylan"}],
        },
    ).check_refs()


@pytest.mark.parametrize(
    "sections,fragment",
    [
        ({"systems": {"hosts": [{"id": "a"}, {"id": "a"}]}}, "duplicate host id 'a'"),
        ({"systems": {"hosts": [{"id": "a", "runs_on": "nope"}]}}, "unknown host 'nope'"),
        ({"systems": {"hosts": [{"id": "a", "runs_on": "a"}]}}, "cannot run on itself"),
        ({"systems": {"hosts": [{"id": "a", "owner": "ghost"}]}}, "unknown contact 'ghost'"),
        ({"systems": {"services": [{"id": "s", "host": "nope"}]}}, "unknown host 'nope'"),
        ({"network": {"subnets": [{"id": "lan", "site": "mars"}]}}, "unknown site 'mars'"),
    ],
)
def test_bad_references_fail(sections, fragment):
    with pytest.raises(ProfileRefError, match=fragment):
        prof(**sections).check_refs()


@pytest.mark.parametrize(
    "text",
    [
        "glpat-abcdefghij1234567890",
        "glrt-abcdefghij1234567890",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "AKIAABCDEFGHIJKLMNOP",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "https://admin:hunter2@router.lab/",
        "password: hunter2",
        "api_key=abcd1234",
        "eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.abcdefgh12345",
        "sk-abcdefghijklmnopqrstuvwxyz",
    ],
)
def test_secrets_detected_without_echoing_them(text):
    findings = find_secrets({"systems": {"hosts": [{"note": text}]}})
    assert findings
    assert text not in " ".join(findings)


def test_secret_named_keys_detected():
    assert find_secrets({"host": {"password": "x"}})
    assert find_secrets({"api_key": "x"})


@pytest.mark.parametrize(
    "data",
    [
        {"note": "runs gitlab and ForgeQueue"},
        {"secret_ref": "vaultwarden:proxmox-api"},
        {"note": "password rotation happens quarterly"},
        {"address": "192.168.1.5", "cidr": "192.168.1.0/24"},
    ],
)
def test_benign_content_not_flagged(data):
    assert find_secrets(data) == []


def test_unknown_escalation_contact_is_a_ref_error():
    from it_agent.profile import Profile
    from it_agent.profile.models import ProfileRefError

    p = Profile.model_validate({"ops": {"escalation_contact": "ghost"}})
    with pytest.raises(ProfileRefError, match="escalation_contact"):
        p.check_refs()
