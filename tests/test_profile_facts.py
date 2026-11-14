import pytest
from pydantic import ValidationError

from it_agent.profile.facts import Fact, iter_facts
from it_agent.profile.models import Host, Profile


def test_unknown_needs_no_provenance():
    f = Fact[str](value="unknown")
    assert not f.known
    assert not Fact[bool](value="not_applicable").known


def test_known_value_needs_source_and_confidence():
    with pytest.raises(ValidationError, match="source and confidence"):
        Fact[str](value="proxmox")
    with pytest.raises(ValidationError, match="source and confidence"):
        Fact[str](value="proxmox", source="interview")
    assert Fact[str](value="proxmox", source="interview", confidence="stated").known


def test_observed_requires_discovery():
    with pytest.raises(ValidationError, match="observed"):
        Fact[str](value="x", source="interview", confidence="observed")
    assert Fact[str](value="x", source="discovery", confidence="observed").known


def test_typed_values_and_sentinels_coexist():
    assert Fact[int](value=5, source="interview", confidence="stated").value == 5
    assert Fact[int](value="unknown").value == "unknown"
    with pytest.raises(ValidationError):
        Fact[int](value="five", source="interview", confidence="stated")


def test_conflict_only_on_known_values():
    c = {"other_value": "x", "other_source": "discovery"}
    ok = Fact[str](value="a", source="interview", confidence="stated", conflict=c)
    assert ok.conflict.other_source == "discovery"
    with pytest.raises(ValidationError, match="conflict"):
        Fact[str](value="unknown", conflict=c)


def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        Fact[str](value="unknown", bogus=1)
    with pytest.raises(ValidationError):
        Host(id="h1", passwrd="x")


def test_address_and_cidr_validated_and_normalised():
    ok = {"source": "interview", "confidence": "stated"}
    h = Host(id="pve1", address={"value": "FE80:0:0:0:0:0:0:1", **ok})
    assert h.address.value == "fe80::1"
    with pytest.raises(ValidationError):
        Host(id="pve1", address={"value": "not-an-ip", **ok})
    with pytest.raises(ValidationError):
        Profile.model_validate(
            {"network": {"subnets": [{"id": "lan", "cidr": {"value": "192.168.1.5/24", **ok}}]}}
        )  # host bits set


@pytest.mark.parametrize("bad", ["Has Caps", "-lead", "a" * 64, "", "sp ace"])
def test_ids_must_be_slugs(bad):
    with pytest.raises(ValidationError):
        Host(id=bad)


def test_secret_ref_format():
    assert Host(id="h", secret_ref="vaultwarden:proxmox-api").secret_ref
    for bad in ["hunter2", "p@ss:word with space", "vault:"]:
        with pytest.raises(ValidationError):
            Host(id="h", secret_ref=bad)


def test_empty_profile_is_all_unknown():
    p = Profile()
    known, total = p.completeness()
    assert known == 0 and total > 20


def test_completeness_and_fact_paths():
    p = Profile.model_validate(
        {
            "identity": {
                "provider": {"value": "none", "source": "interview", "confidence": "stated"}
            },
            "systems": {
                "hosts": [
                    {
                        "id": "pve1",
                        "os": {"value": "proxmox", "source": "interview", "confidence": "stated"},
                    }
                ]
            },
        }
    )
    paths = dict(iter_facts(p))
    assert paths["identity.provider"].known
    assert paths["systems.hosts[pve1].os"].known
    assert not paths["systems.hosts[pve1].address"].known
    assert p.completeness()[0] == 2
