import pytest

from it_agent.scope import Scope, ScopeError, load_scope, parse_scope


def mk(**over):
    d = {"version": 1, "name": "t", "networks": ["192.168.1.0/24"], "hosts": ["pve.lab"]}
    d.update(over)
    return parse_scope(d)


def test_ip_inside_and_outside():
    s = mk()
    assert s.allows("192.168.1.10")
    assert s.allows("192.168.1.255")
    assert not s.allows("192.168.2.10")
    assert not s.allows("10.0.0.1")


def test_cidr_subnet_allowed_but_not_supernet():
    s = mk()
    assert s.allows("192.168.1.0/24")
    assert s.allows("192.168.1.128/25")
    assert not s.allows("192.168.0.0/16")
    assert not s.allows("192.168.1.0/23")


def test_hostnames_exact_case_insensitive_no_wildcards():
    s = mk()
    assert s.allows("pve.lab")
    assert s.allows("PVE.lab.")
    assert not s.allows("evil.pve.lab")
    assert not s.allows("pve.lab.evil.com")


def test_ipv4_mapped_ipv6_is_normalised():
    s = mk()
    assert s.allows("::ffff:192.168.1.5")
    assert not s.allows("::ffff:10.0.0.5")


def test_ipv6_not_allowed_by_ipv4_scope():
    assert not mk().allows("fe80::1")


def test_empty_scope_denies_everything():
    s = Scope()
    assert not s.allows("192.168.1.1")
    assert not s.allows("pve.lab")
    assert not s.allows("")


@pytest.mark.parametrize("target", ["", "   ", "not an ip!", "192.168.1.1/99", "192.168.1"])
def test_garbage_targets_denied(target):
    assert not mk().allows(target)


@pytest.mark.parametrize("net", ["0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/15", "::/0"])
def test_too_broad_networks_rejected(net):
    with pytest.raises(ScopeError, match="too broad"):
        mk(networks=[net])


def test_host_bits_set_rejected():
    with pytest.raises(ScopeError, match="bad network"):
        mk(networks=["192.168.1.5/24"])


@pytest.mark.parametrize("bad", ["*.lab", "10.0.0.1", "a/b", ""])
def test_bad_hosts_rejected(bad):
    with pytest.raises(ScopeError):
        mk(hosts=[bad])


def test_unknown_key_and_bad_version_rejected():
    with pytest.raises(ScopeError, match="unknown keys"):
        mk(allow_all=True)
    with pytest.raises(ScopeError, match="version"):
        mk(version=2)
    with pytest.raises(ScopeError):
        parse_scope(["not", "a", "mapping"])


def test_load_example_file():
    s = load_scope("scope.example.yaml")
    assert s.name == "home-lab"
    assert s.allows("192.168.1.42")
    assert not s.allows("192.168.2.42")


def test_invalid_yaml(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("version: [1")
    with pytest.raises(ScopeError, match="invalid YAML"):
        load_scope(p)
