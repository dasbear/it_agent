import subprocess  # noqa: S404

import pytest

from it_agent.profile import Profile, ProfileError, ProfileStore

OK = {"source": "interview", "confidence": "stated"}


def sample(**over):
    d = {
        "meta": {"name": "home-lab"},
        "org": {"contacts": [{"id": "dylan", "name": {"value": "Dylan", **OK}}]},
        "network": {"subnets": [{"id": "lan", "cidr": {"value": "192.168.1.0/24", **OK}}]},
        "systems": {
            "hosts": [
                {
                    "id": "pve1",
                    "owner": "dylan",
                    "address": {"value": "192.168.1.5", **OK},
                    "os": {"value": "proxmox", **OK},
                }
            ]
        },
        "backup": {"exists": {"value": True, **OK}},
    }
    d.update(over)
    return Profile.model_validate(d)


@pytest.fixture
def store(tmp_path):
    return ProfileStore(tmp_path / "profile")


def test_load_empty_dir_gives_empty_profile(store):
    p = store.load()
    assert p.completeness()[0] == 0
    assert store.head() is None


def test_round_trip(store):
    p = sample()
    store.save(p, "first interview")
    assert store.load() == p


def test_files_are_split_by_domain(store):
    store.save(sample(), "x")
    names = {f.name for f in store.path.glob("*.yaml")}
    assert names == {
        "profile.yaml",
        "org.yaml",
        "network.yaml",
        "systems.yaml",
        "identity.yaml",
        "backup.yaml",
        "access.yaml",
        "email.yaml",
        "compliance.yaml",
        "ops.yaml",
    }
    assert "pve1" in (store.path / "systems.yaml").read_text()
    assert "pve1" not in (store.path / "network.yaml").read_text()


def test_each_change_is_a_commit_and_noop_is_not(store):
    h1 = store.save(sample(), "first interview")
    assert store.save(sample(), "same again") == h1
    p2 = sample(backup={"exists": {"value": False, **OK}})
    h2 = store.save(p2, "corrected backups")
    assert h2 != h1
    log = store.history()
    assert len(log) == 2 and "corrected backups" in log[0]


def test_output_is_deterministic(store):
    store.save(sample(), "a")
    before = (store.path / "systems.yaml").read_text()
    store.save(sample(), "b")
    assert (store.path / "systems.yaml").read_text() == before


def test_secret_blocks_save_and_nothing_is_written(store):
    p = sample()
    p.systems.hosts[0].os.note = "login with password: hunter2"
    with pytest.raises(ProfileError, match="secret"):
        store.save(p, "oops")
    assert store.head() is None
    assert not list(store.path.glob("*.yaml"))


def test_bad_refs_block_save(store):
    p = sample()
    p.systems.hosts[0].owner = "ghost"
    with pytest.raises(ProfileError, match="ghost"):
        store.save(p, "x")
    assert store.head() is None


def test_hand_edit_with_unknown_field_rejected_on_load(store):
    store.save(sample(), "x")
    f = store.path / "identity.yaml"
    f.write_text(f.read_text() + "bogus: 1\n")
    with pytest.raises(ProfileError, match="bogus"):
        store.load()


def test_hand_edit_with_secret_rejected_on_load(store):
    store.save(sample(), "x")
    f = store.path / "ops.yaml"
    f.write_text(
        f.read_text() + "change_policy:\n  value: unknown\n  note: glpat-abcdefghij1234567890\n"
    )
    with pytest.raises(ProfileError, match="GitLab token"):
        store.load()


def test_invalid_yaml_and_wrong_schema_version(store):
    store.save(sample(), "x")
    (store.path / "ops.yaml").write_text("a: [1")
    with pytest.raises(ProfileError, match="invalid YAML"):
        store.load()
    (store.path / "ops.yaml").write_text("{}\n")
    (store.path / "profile.yaml").write_text("schema_version: 99\n")
    with pytest.raises(ProfileError, match="schema_version"):
        store.load()


def test_hand_edit_is_picked_up_and_committed(store):
    store.save(sample(), "x")
    f = store.path / "backup.yaml"
    f.write_text(f.read_text().replace("value: true", "value: false", 1))
    p = store.load()
    assert p.backup.exists.value is False
    store.save(p, "operator edit")  # a no-op for content, still consistent
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=store.path, capture_output=True, text=True, check=True
    ).stdout
    assert status == ""


# --- schema v1 -> v2: one email domain became a list of domains ------------------
V1_EMAIL = """\
provider:
  value: unknown
domain:
  value: example.com
  source: interview
  confidence: stated
  as_of: '2026-11-16'
dns_provider:
  value: cloudflare
  source: interview
  confidence: stated
mail_auth_configured:
  value: true
  source: interview
  confidence: stated
filtering:
  value: nothing
  source: interview
  confidence: stated
"""


def _v1(store, email=V1_EMAIL):
    store.path.mkdir(parents=True)
    (store.path / "profile.yaml").write_text("schema_version: 1\nname: lab\n")
    (store.path / "email.yaml").write_text(email)


def test_v1_email_domain_migrates_to_a_domain_entity(store):
    _v1(store)
    p = store.load()
    d = p.network.domains[0]
    assert d.id == "example-com" and d.name.value == "example.com"
    assert d.dns_provider.value == "cloudflare"
    assert d.mail_auth_configured.value is True
    assert d.handles_email.value is True and d.handles_email.source == "inferred"
    assert p.email.filtering.value == "nothing"  # untouched fields survive
    assert p.meta.schema_version == 2
    assert p.meta.name == "lab"


def test_migration_persists_on_save_and_is_stable(store):
    _v1(store)
    p = store.load()
    store.save(p, "migrate")
    assert "domain:" not in (store.path / "email.yaml").read_text().replace("domains", "")
    assert store.load() == p  # second load is a no-op migration
    assert store.save(p, "again") == store.head()  # nothing changed, no new commit


def test_v1_with_no_known_domain_data_just_bumps_version(store):
    _v1(store, "provider:\n  value: unknown\ndomain:\n  value: unknown\n")
    p = store.load()
    assert p.network.domains == [] and p.meta.schema_version == 2


def test_v1_unusable_domain_name_gets_fallback_id(store):
    _v1(
        store,
        "domain:\n  value: '???'\n  source: interview\n  confidence: stated\n",
    )
    assert store.load().network.domains[0].id == "domain-1"


def test_v1_migration_keeps_existing_network_domains_list(store):
    _v1(store)
    (store.path / "network.yaml").write_text("domains:\n  - id: other-org\n")
    ids = [d.id for d in store.load().network.domains]
    assert ids == ["other-org", "example-com"]
