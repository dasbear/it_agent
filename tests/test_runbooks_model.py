"""Tests for declarative runbook models, parameter validation, YAML loader, and catalog."""

from __future__ import annotations

import pytest

from it_agent.gate import Tier
from it_agent.runbooks import (
    BUILTIN_RUNBOOKS,
    ParamSpec,
    RunbookError,
    load_catalog,
    load_preapproved,
    load_runbook_yaml,
    validate_param,
)


def test_builtin_catalog_has_expected_runbooks_and_complete_sections():
    catalog = load_catalog()
    expected = {
        "restart-service",
        "renew-cert",
        "rotate-logs",
        "patch-host",
        "add-user",
        "lock-user",
        "dhcp-reservation",
    }
    assert expected.issubset(catalog.keys())
    assert len(BUILTIN_RUNBOOKS) == 7
    for rb in BUILTIN_RUNBOOKS:
        assert rb.trigger
        assert rb.preconditions
        assert rb.steps
        assert rb.verify
        assert rb.rollback


@pytest.mark.parametrize(
    ("kind", "good", "expected"),
    [
        ("service", "nginx.service", "nginx.service"),
        ("service", "wg-quick@wg0", "wg-quick@wg0"),
        ("domain", "Git.Example.COM", "git.example.com"),
        ("user", "jdoe", "jdoe"),
        ("ipv4", "192.168.1.50", "192.168.1.50"),
        ("mac", "AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"),
        ("hostname", "Till-POS.local", "till-pos.local"),
        ("path", "/etc/logrotate.d/nginx", "/etc/logrotate.d/nginx"),
        ("slug", "till_pos", "till_pos"),
    ],
)
def test_validate_param_accepts_valid_values(kind, good, expected):
    spec = ParamSpec(name="x", kind=kind, description="d")
    assert validate_param(spec, good) == expected


@pytest.mark.parametrize(
    ("kind", "bad"),
    [
        ("service", "nginx; rm -rf /"),
        ("service", "-evil"),
        ("service", "../etc/passwd"),
        ("domain", "notadomain"),
        ("domain", "bad;host.com"),
        ("user", "root"),
        ("user", "alice;id"),
        ("user", "Bob"),
        ("ipv4", "999.1.1.1"),
        ("ipv4", "192.168.1.0/24"),
        ("mac", "aa-bb-cc-dd-ee-ff"),
        ("hostname", "-dash.local"),
        ("path", "relative/path"),
        ("path", "/etc/../shadow"),
        ("slug", "Bad Slug"),
    ],
)
def test_validate_param_rejects_unsafe_or_malformed_values(kind, bad):
    spec = ParamSpec(name="x", kind=kind, description="d")
    with pytest.raises(RunbookError):
        validate_param(spec, bad)


def test_resolve_params_checks_missing_and_unknown_and_applies_defaults():
    catalog = load_catalog()
    rb = catalog["renew-cert"]
    resolved = rb.resolve_params({"domain": "Lab.Example.com"})
    assert resolved == {"domain": "lab.example.com", "proxy_service": "nginx"}

    with pytest.raises(RunbookError, match="missing required"):
        rb.resolve_params({})
    with pytest.raises(RunbookError, match="unknown parameter"):
        rb.resolve_params({"domain": "a.example.com", "extra": "1"})


def test_load_custom_yaml_runbook_and_merge_with_catalog(tmp_path):
    rb_dir = tmp_path / "runbooks"
    rb_dir.mkdir()
    (rb_dir / "flush-dns.yaml").write_text(
        """
id: flush-dns
title: Flush systemd-resolved cache
description: Clears local DNS resolver caches.
tier: 2
risk: low
trigger: Stale DNS entries observed on a Linux host.
params:
  - name: iface
    kind: slug
    description: interface name
    required: false
    default: eth0
preconditions:
  - id: check-resolved
    description: Confirm systemd-resolved is active
    argv: [systemctl, is-active, systemd-resolved]
steps:
  - id: flush
    description: Flush resolver cache
    argv: [resolvectl, flush-caches]
    dry_run_argv: [resolvectl, statistics]
verify:
  - id: stats
    description: Read resolver statistics
    argv: [resolvectl, statistics]
rollback:
  - id: noop
    description: Cache flush is non-destructive
    argv: [resolvectl, statistics]
""",
        encoding="utf-8",
    )
    catalog = load_catalog(rb_dir)
    assert "flush-dns" in catalog
    rb = catalog["flush-dns"]
    assert rb.tier == Tier.ACT
    assert rb.steps[0].render({}) == ("resolvectl", "flush-caches")


@pytest.mark.parametrize(
    "bad_argv",
    [
        "[sh, -c, 'rm -rf /']",
        "[bash, -c, 'echo hi']",
        "[python3, -c, 'print(1)']",
        "[systemctl, 'restart;id']",
    ],
)
def test_load_runbook_yaml_rejects_shells_and_metacharacters(tmp_path, bad_argv):
    p = tmp_path / "bad.yaml"
    p.write_text(
        f"""
id: bad-rb
title: Bad
description: Bad
trigger: Never
tier: 1
risk: high
steps:
  - id: s1
    description: bad step
    argv: {bad_argv}
""",
        encoding="utf-8",
    )
    with pytest.raises(RunbookError):
        load_runbook_yaml(p)


def test_load_preapproved_only_allows_tier2_runbooks(tmp_path):
    catalog = load_catalog()
    cfg = tmp_path / "runbooks.yaml"
    cfg.write_text("preapproved:\n  - restart-service\n  - rotate-logs\n")
    assert load_preapproved(cfg, catalog) == frozenset({"restart-service", "rotate-logs"})

    # Tier 1 runbook cannot be pre-approved
    cfg.write_text("preapproved:\n  - patch-host\n")
    with pytest.raises(RunbookError, match="cannot be pre-approved"):
        load_preapproved(cfg, catalog)

    # Unknown runbook fails loudly
    cfg.write_text("preapproved:\n  - nonexistent\n")
    with pytest.raises(RunbookError, match="unknown runbook"):
        load_preapproved(cfg, catalog)
