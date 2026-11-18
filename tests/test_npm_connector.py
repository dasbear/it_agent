"""The NPM connector: scheme safety, token handling, parsing, gate wiring.

Everything runs against ``FakeHttpRunner`` — no live network. The tests
are organised by how an operator (or the server) could break the
collection: bad input, a hostile or broken server, leaking credentials.
"""

import ipaddress
import json

import pytest

from conftest import FakeHttpRunner, good_npm_routes, npm_list_response, profile_with, scope
from it_agent.audit import AuditLog
from it_agent.connectors.npm import NpmCollector, NpmFacts, find_conflicts
from it_agent.connectors.tools import connector_registry
from it_agent.connectors.web import (
    MAX_RESPONSE_BYTES,
    ApiRefused,
    ApiTimeout,
    AuthFailed,
    DataError,
    HostUnreachable,
    HttpResponse,
    HttpStatusError,
    TlsFailed,
)
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.gate import Gate
from it_agent.secrets import SecretError, default_secrets

CANARY_PASSWORD = "CANARY-PASSWORD-12345"  # noqa: S105 - a canary, not a credential
CANARY_TOKEN = "CANARY-TOKEN-12345"  # noqa: S105 - a canary, not a credential

TOKENS = ("POST", "/api/tokens")
PROXY = ("GET", "/api/nginx/proxy-hosts")
REDIR = ("GET", "/api/nginx/redirection-hosts")
DEAD = ("GET", "/api/nginx/dead-hosts")


@pytest.fixture
def secrets():
    return default_secrets({"IT_AGENT_SECRET_NPM_TEST": "test-password"})


@pytest.fixture
def collector(secrets):
    runner = FakeHttpRunner(good_npm_routes())
    return NpmCollector(runner, secrets), runner


def collect(collector, target="192.168.1.5", **kw):
    kw.setdefault("user", "admin@example.com")
    kw.setdefault("identity_ref", "env:npm-test")
    return collector.collect(target, **kw)


def collector_with(routes, environ=None):
    runner = FakeHttpRunner(routes)
    if environ is None:
        environ = {"IT_AGENT_SECRET_NPM_TEST": "test-password"}
    return NpmCollector(runner, default_secrets(environ)), runner


# --- secrets backend -------------------------------------------------------


def test_missing_env_var_is_a_clear_error():
    coll, runner = collector_with(good_npm_routes(), environ={})
    with pytest.raises(SecretError, match="no secret for handle 'env:npm-test'"):
        collect(coll)
    assert runner.calls == []


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_env_var_is_an_error_not_a_credential(value):
    coll, runner = collector_with(good_npm_routes(), environ={"IT_AGENT_SECRET_NPM_TEST": value})
    with pytest.raises(SecretError, match="set but empty"):
        collect(coll)
    assert runner.calls == []


@pytest.mark.parametrize("value", ["test-password\n", "test-password ", "pass word"])
def test_password_with_whitespace_is_refused_before_connecting(value):
    coll, runner = collector_with(good_npm_routes(), environ={"IT_AGENT_SECRET_NPM_TEST": value})
    with pytest.raises(SecretError, match="whitespace or control"):
        collect(coll)
    assert runner.calls == []


def test_secret_deleted_between_runs_fails_the_second_run():
    environ = {"IT_AGENT_SECRET_NPM_TEST": "test-password"}
    coll, runner = collector_with(good_npm_routes(), environ=environ)
    collect(coll)
    calls_after_first = len(runner.calls)
    del environ["IT_AGENT_SECRET_NPM_TEST"]
    with pytest.raises(SecretError):
        collect(coll)
    assert len(runner.calls) == calls_after_first


@pytest.mark.parametrize("ref", ["nocolon", ":name", "env:", "env:bad name"])
def test_malformed_secret_refs_are_rejected(ref):
    coll, runner = collector_with(good_npm_routes())
    with pytest.raises(SecretError):
        collect(coll, identity_ref=ref)
    assert runner.calls == []


def test_unknown_backend_is_rejected():
    coll, runner = collector_with(good_npm_routes())
    with pytest.raises(SecretError, match="unknown secrets backend"):
        collect(coll, identity_ref="vault:npm-test")
    assert runner.calls == []


# --- target / identity / port validation ------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "192.168.1.5;id",
        "192.168.1.5&&id",
        "$(id)",
        "`id`",
        "192.168.1.5\n",
        "-oProxyCommand=id",
        "admin@192.168.1.5",
        "192.168.1.5/path",
        "192.168.1.5?x=1",
        "192.168.1.5:81",
        "192.168.1.999",
        "fe80::1%eth0",
        "",
    ],
)
def test_bad_targets_are_refused(collector, raw):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, target=raw)
    assert runner.calls == []


@pytest.mark.parametrize("raw", ["not-an-email-or-name!", "ad min", "admin;id", "admin\n", ""])
def test_bad_identities_are_refused(collector, raw):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, user=raw)
    assert runner.calls == []


@pytest.mark.parametrize("raw", ["admin@example.com", "admin", "first.last@example.co.uk"])
def test_good_identities_pass(collector, raw):
    coll, _ = collector
    assert collect(coll, user=raw).user == raw


@pytest.mark.parametrize("port", [70000, -1, "81", 44.3, True])
def test_bad_ports_are_refused(collector, port):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, port=port)
    assert runner.calls == []


# --- scheme safety -------------------------------------------------------------


def test_https_is_the_default_scheme_and_port(collector):
    coll, runner = collector
    facts = collect(coll)
    assert facts.allow_http is False
    assert runner.calls[0]["url"] == "https://192.168.1.5:443/api/tokens"


def test_http_without_the_opt_in_is_refused_before_connecting(collector):
    coll, runner = collector
    with pytest.raises(ApiRefused, match="--allow-http"):
        collect(coll, scheme="http")
    assert runner.calls == []


def test_unknown_scheme_is_refused(collector):
    coll, runner = collector
    with pytest.raises(ApiRefused, match="bad scheme"):
        collect(coll, scheme="gopher", allow_http=True)
    assert runner.calls == []


def test_http_with_the_opt_in_uses_port_81(collector):
    coll, runner = collector
    facts = collect(coll, scheme="http", allow_http=True)
    assert facts.allow_http is True
    assert runner.calls[0]["url"] == "http://192.168.1.5:81/api/tokens"


def test_explicit_port_wins_over_the_scheme_default(collector):
    coll, runner = collector
    collect(coll, port=8443)
    assert runner.calls[0]["url"] == "https://192.168.1.5:8443/api/tokens"


# --- happy path -------------------------------------------------------------------


def test_collect_parses_all_three_host_kinds(collector):
    coll, _ = collector
    facts = collect(coll)
    assert facts.failures == () and facts.dropped == 0
    assert len(facts.proxy_hosts) == 2
    first = facts.proxy_hosts[0]
    assert first.domains == ("cloud.example.com",)
    assert first.forward_host == "192.168.1.10" and first.forward_port == 8080
    assert first.enabled is True and first.certificate_id == 3
    second = facts.proxy_hosts[1]
    assert second.domains == ("git.example.com", "git.lan")
    assert second.enabled is True  # NPM's 1 is truthy too
    assert second.certificate_id is None  # 0 means "no certificate"
    assert len(facts.redirection_hosts) == 1
    redir = facts.redirection_hosts[0]
    assert redir.forward_domain_name == "cloud.example.com" and redir.preserve_path is True
    assert len(facts.dead_hosts) == 1 and facts.dead_hosts[0].enabled is False


def test_token_travels_only_in_the_authorization_header(collector):
    coll, runner = collector
    collect(coll)
    token_calls = runner.calls_to(*TOKENS)
    assert len(token_calls) == 1
    sent = json.loads(token_calls[0]["body"])
    assert sent == {"identity": "admin@example.com", "secret": "test-password"}
    assert "Authorization" not in token_calls[0]["headers"]
    for call in runner.calls:
        if (call["method"], call["path"]) == TOKENS:
            continue
        assert call["headers"]["Authorization"] == "Bearer test-token"
        assert "test-token" not in call["url"]
        assert "test-password" not in str(call["headers"])
        assert "test-password" not in (call["body"] or b"").decode("utf-8", "replace")


def test_partial_endpoint_failure_keeps_the_other_facts(secrets):
    routes = good_npm_routes()
    routes[REDIR] = HttpResponse(500, {}, b"server boom")
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.proxy_hosts) == 2 and len(facts.dead_hosts) == 1
    assert facts.failures == ("redirection_hosts",)


def test_all_endpoints_failed_raises(secrets):
    routes = good_npm_routes()
    for key in (PROXY, REDIR, DEAD):
        routes[key] = HttpResponse(500, {}, b"server boom")
    with pytest.raises(HttpStatusError, match="HTTP 500"):
        collect(NpmCollector(FakeHttpRunner(routes), secrets))


# --- token exchange edge cases -------------------------------------------------------


@pytest.mark.parametrize("status", [401, 403])
def test_token_rejection_is_an_auth_failure(secrets, status):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(status, {}, b"denied")
    runner = FakeHttpRunner(routes)
    with pytest.raises(AuthFailed, match="was rejected"):
        collect(NpmCollector(runner, secrets))
    assert runner.calls_to("GET", PROXY[1]) == []


def test_token_error_body_echoing_the_secret_is_not_surfaced():
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(500, {}, f"bad secret {CANARY_PASSWORD}".encode())
    coll, _ = collector_with(routes, environ={"IT_AGENT_SECRET_NPM_TEST": CANARY_PASSWORD})
    with pytest.raises(HttpStatusError) as e:
        collect(coll)
    assert CANARY_PASSWORD not in str(e.value)


def test_token_redirect_is_refused_and_never_followed(secrets):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(302, {"location": "https://evil.example/tokens"}, b"")
    runner = FakeHttpRunner(routes)
    with pytest.raises(DataError, match="redirected"):
        collect(NpmCollector(runner, secrets))
    assert len(runner.calls) == 1
    assert all("evil.example" not in c["url"] for c in runner.calls)


def test_token_response_without_a_token_is_a_data_error(secrets):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(200, {}, b'{"expires": "2030-01-01"}')
    with pytest.raises(DataError, match="did not contain a token"):
        collect(NpmCollector(FakeHttpRunner(routes), secrets))


@pytest.mark.parametrize("token", ["", "abc\n", "a b", "tok\x7fen", 123, None])
def test_unusable_tokens_are_refused(secrets, token):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(200, {}, json.dumps({"token": token}).encode())
    with pytest.raises(DataError):
        collect(NpmCollector(FakeHttpRunner(routes), secrets))


def test_token_response_non_json_is_a_data_error(secrets):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(200, {}, b"<html>proxy error</html>")
    with pytest.raises(DataError):
        collect(NpmCollector(FakeHttpRunner(routes), secrets))


def test_token_expiry_mid_collection_fails_that_endpoint_as_auth(secrets):
    routes = good_npm_routes()
    routes[REDIR] = HttpResponse(401, {}, b"token expired")
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("redirection_hosts",)
    assert len(facts.proxy_hosts) == 2


def test_all_data_401_raises_auth_failed_without_a_second_token(secrets):
    routes = good_npm_routes()
    for key in (PROXY, REDIR, DEAD):
        routes[key] = HttpResponse(401, {}, b"token expired")
    runner = FakeHttpRunner(routes)
    with pytest.raises(AuthFailed, match="token was rejected"):
        collect(NpmCollector(runner, secrets))
    assert len(runner.calls_to(*TOKENS)) == 1  # no silent re-login loop


def test_data_error_body_echoing_the_token_is_not_surfaced():
    routes = good_npm_routes()
    echo = f"token {CANARY_TOKEN} secret {CANARY_PASSWORD}".encode()
    for key in (PROXY, REDIR, DEAD):
        routes[key] = HttpResponse(500, {}, echo)
    routes[TOKENS] = HttpResponse(200, {}, json.dumps({"token": CANARY_TOKEN}).encode())
    coll, _ = collector_with(routes, environ={"IT_AGENT_SECRET_NPM_TEST": CANARY_PASSWORD})
    with pytest.raises(HttpStatusError) as e:
        collect(coll)
    assert CANARY_TOKEN not in str(e.value) and CANARY_PASSWORD not in str(e.value)


def test_data_redirect_is_refused_and_the_token_is_not_forwarded(secrets):
    routes = good_npm_routes()
    routes[PROXY] = HttpResponse(302, {"location": "https://evil.example/steal"}, b"")
    runner = FakeHttpRunner(routes)
    facts = collect(NpmCollector(runner, secrets))
    assert facts.failures == ("proxy_hosts",)
    assert all("evil.example" not in c["url"] for c in runner.calls)


# --- data shape attacks ------------------------------------------------------------------


@pytest.mark.parametrize("payload", [{"not": "a list"}, "just a string", 42])
def test_wrong_top_level_shape_is_an_endpoint_failure(secrets, payload):
    routes = good_npm_routes()
    routes[PROXY] = HttpResponse(200, {}, json.dumps(payload).encode())
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("proxy_hosts",)
    assert len(facts.dead_hosts) == 1


def test_entries_without_domains_are_dropped(secrets):
    routes = good_npm_routes()
    routes[PROXY] = npm_list_response(
        [
            {"forward_host": "192.168.1.10", "forward_port": 80},
            {"domain_names": [], "forward_host": "192.168.1.10"},
            {"domain_names": [42, None], "forward_host": "192.168.1.10"},
            "junk",
            {"domain_names": ["ok.example.com"], "forward_host": "192.168.1.10"},
        ]
    )
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.proxy_hosts) == 1 and facts.dropped == 4


def test_duplicate_domains_within_an_entry_are_deduped(secrets):
    routes = good_npm_routes()
    routes[PROXY] = npm_list_response(
        [{"domain_names": ["a.example.com", "a.example.com"], "forward_host": "192.168.1.10"}]
    )
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.proxy_hosts[0].domains == ("a.example.com",)
    assert find_conflicts(facts, exclusions=Exclusions()) == ()


@pytest.mark.parametrize(
    "field, value, expected",
    [
        ("forward_port", 0, None),
        ("forward_port", 70000, None),
        ("forward_port", "8080", None),
        ("forward_port", True, None),
        ("forward_port", 8080, 8080),
        ("certificate_id", 0, None),
        ("certificate_id", -1, None),
        ("certificate_id", "3", None),
        ("certificate_id", 7, 7),
    ],
)
def test_proxy_host_field_hygiene(secrets, field, value, expected):
    routes = good_npm_routes()
    entry = {"domain_names": ["a.example.com"], "forward_host": "192.168.1.10", field: value}
    routes[PROXY] = npm_list_response([entry])
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert getattr(facts.proxy_hosts[0], field) == expected


@pytest.mark.parametrize("value, expected", [(True, True), (1, True), (False, False), (0, False)])
def test_enabled_variants(secrets, value, expected):
    routes = good_npm_routes()
    routes[DEAD] = npm_list_response([{"domain_names": ["d.example.com"], "enabled": value}])
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.dead_hosts[0].enabled is expected


def test_huge_proxy_host_list_parses(secrets):
    routes = good_npm_routes()
    many = [
        {"domain_names": [f"h{i}.example.com"], "forward_host": "192.168.1.10", "forward_port": 80}
        for i in range(300)
    ]
    routes[PROXY] = npm_list_response(many)
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.proxy_hosts) == 300


def test_deeply_nested_json_is_an_endpoint_failure(secrets):
    routes = good_npm_routes()
    depth = 3000
    routes[PROXY] = HttpResponse(200, {}, b"[" * depth + b"]" * depth)
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("proxy_hosts",)


def test_oversized_response_is_an_endpoint_failure(secrets):
    routes = good_npm_routes()
    routes[PROXY] = HttpResponse(200, {}, b" " * (MAX_RESPONSE_BYTES + 1))
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("proxy_hosts",)


def test_injected_forward_host_is_inert_data(secrets):
    routes = good_npm_routes()
    routes[PROXY] = npm_list_response(
        [{"domain_names": ["a.example.com"], "forward_host": "evil; rm -rf /", "forward_port": 80}]
    )
    runner = FakeHttpRunner(routes)
    facts = collect(NpmCollector(runner, secrets))
    stored = facts.proxy_hosts[0].forward_host or ""
    assert ";" not in stored and " " not in stored
    assert len(runner.calls) == 4  # token exchange + three reads; nothing else ran


def test_forward_host_with_terminal_escapes_is_cleaned(secrets):
    routes = good_npm_routes()
    routes[PROXY] = npm_list_response(
        [{"domain_names": ["a.example.com"], "forward_host": "host\x1b[31m", "forward_port": 80}]
    )
    facts = collect(NpmCollector(FakeHttpRunner(routes), secrets))
    assert "\x1b" not in (facts.proxy_hosts[0].forward_host or "")


# --- transport failures ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        TlsFailed("TLS certificate verification failed for the host"),
        ApiTimeout("the request to the host did not finish within 15s"),
        HostUnreachable("cannot reach the host"),
    ],
)
def test_transport_failures_propagate_classified(secrets, exc):
    runner = FakeHttpRunner(good_npm_routes(), raises=exc)
    with pytest.raises(type(exc)):
        collect(NpmCollector(runner, secrets))
    assert len(runner.calls) == 1  # the token exchange; nothing after it


def test_bad_certificate_is_a_tls_failure_not_a_fallback(secrets):
    # The real transport raises TlsFailed for a bad cert; the connector
    # must surface it as-is and never retry over HTTP or insecure TLS.
    runner = FakeHttpRunner(good_npm_routes(), raises=TlsFailed("TLS verification failed"))
    with pytest.raises(TlsFailed):
        collect(NpmCollector(runner, secrets))
    assert len(runner.calls) == 1
    assert runner.calls[0]["url"].startswith("https://")
    assert runner.calls[0]["insecure_tls"] is False


# --- TLS options ------------------------------------------------------------------------------


def test_insecure_tls_is_passed_to_the_transport_and_recorded(collector):
    coll, runner = collector
    facts = collect(coll, allow_insecure_tls=True)
    assert facts.insecure_tls is True
    assert runner.calls and all(c["insecure_tls"] for c in runner.calls)


def test_ca_file_is_passed_to_the_transport(collector, tmp_path):
    ca = tmp_path / "ca.pem"
    ca.write_text("not a real CA; the fake transport never reads it")
    coll, runner = collector
    collect(coll, ca_file=str(ca))
    assert runner.calls and all(c["ca_file"] == str(ca) for c in runner.calls)


def test_missing_ca_file_is_refused(collector):
    coll, runner = collector
    with pytest.raises(ApiRefused, match="CA file"):
        collect(coll, ca_file="/nonexistent/ca.pem")
    assert runner.calls == []


# --- scope and off-limits ------------------------------------------------------------------------


def test_off_limits_target_is_refused_before_connecting(collector):
    coll, runner = collector
    exclusions = Exclusions(networks=(ipaddress.ip_network("192.168.1.5/32"),))
    with pytest.raises(ApiRefused, match="off-limits"):
        collect(coll, exclusions=exclusions)
    assert runner.calls == []


def test_unresolved_exclusions_refuse_unless_allowed(collector):
    coll, runner = collector
    exclusions = Exclusions(unresolved=("the nas",))
    with pytest.raises(ApiRefused, match="could not be mapped"):
        collect(coll, exclusions=exclusions)
    assert runner.calls == []
    facts = collect(coll, exclusions=exclusions, allow_unresolved=True)
    assert len(facts.proxy_hosts) == 2


# --- conflicts ---------------------------------------------------------------------


def _facts(**kw):
    base = {"target": "192.168.1.5", "user": "admin@example.com"}
    base.update(kw)
    return NpmFacts(**base)


def test_duplicate_domain_across_host_kinds_is_a_conflict():
    from it_agent.connectors.npm import DeadHostFact, ProxyHostFact

    facts = _facts(
        proxy_hosts=(ProxyHostFact(("a.example.com",), "192.168.1.10", 80, True, None),),
        dead_hosts=(DeadHostFact(("a.example.com",), False),),
    )
    out = find_conflicts(facts, exclusions=Exclusions())
    assert len(out) == 1 and "domain conflict" in out[0]


def test_forward_into_the_off_limits_list_is_a_conflict():
    from it_agent.connectors.npm import ProxyHostFact

    facts = _facts(proxy_hosts=(ProxyHostFact(("a.example.com",), "192.168.1.10", 80, True, None),))
    exclusions = Exclusions(networks=(ipaddress.ip_network("192.168.1.10/32"),))
    out = find_conflicts(facts, exclusions=exclusions)
    assert len(out) == 1 and "off-limits conflict" in out[0]


def test_forward_to_a_public_host_is_not_a_conflict():
    from it_agent.connectors.npm import ProxyHostFact

    facts = _facts(proxy_hosts=(ProxyHostFact(("a.example.com",), "203.0.113.5", 443, True, None),))
    assert find_conflicts(facts, exclusions=Exclusions()) == ()


# --- through the gate --------------------------------------------------------------


@pytest.fixture
def gate_env(tmp_path):
    runner = FakeHttpRunner(good_npm_routes())
    backend = default_secrets({"IT_AGENT_SECRET_NPM_TEST": "test-password"})
    coll = NpmCollector(runner, backend)
    inv = Inventory(tmp_path / "inventory.db")
    audit = AuditLog(tmp_path / "audit.db")
    gate = Gate(
        connector_registry(
            scope("192.168.1.0/24"), profile_with(), inv, None, "cli:test", npm_collector=coll
        ),
        scope("192.168.1.0/24"),
        audit,
    )
    return gate, runner, inv, audit


def _call(gate, **kw):
    kw.setdefault("target", "192.168.1.5")
    kw.setdefault("user", "admin@example.com")
    kw.setdefault("identity", "env:npm-test")
    return gate.call("npm_collect", actor="cli:test", reason="proxy picture", **kw)


def test_gate_collects_records_and_audits_the_handle_only(gate_env):
    gate, runner, inv, audit = gate_env
    res = _call(gate)
    assert res.ok and len(res.value.proxy_hosts) == 2
    stored = inv.latest_npm_collection("192.168.1.5")
    assert stored is not None and stored.allow_http is False and stored.insecure_tls is False
    proxy_rows = inv.npm_proxy_hosts(stored.id)
    assert len(proxy_rows) == 2
    first = proxy_rows[0]
    assert first.domains == ("cloud.example.com",)
    assert first.forward_host == "192.168.1.10" and first.forward_port == 8080
    assert first.enabled is True and first.certificate_id == 3
    assert proxy_rows[1].certificate_id is None  # 0 stayed "no certificate" in storage
    redir_rows = inv.npm_redirection_hosts(stored.id)
    assert len(redir_rows) == 1
    assert redir_rows[0].forward_domain_name == "cloud.example.com"
    assert redir_rows[0].preserve_path is True and redir_rows[0].enabled is True
    dead_rows = inv.npm_dead_hosts(stored.id)
    assert len(dead_rows) == 1 and dead_rows[0].enabled is False
    text = " ".join(str(e.details) for e in audit.entries())
    assert "env:npm-test" in text  # the handle is auditable
    assert "test-password" not in text  # the resolved secret is not
    assert "test-token" not in text  # neither is the bearer token


def test_gate_out_of_scope_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = _call(gate, target="10.0.0.5")
    assert res.outcome == "denied" and res.code == "out_of_scope"
    assert runner.calls == []


def test_gate_without_a_reason_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = gate.call(
        "npm_collect",
        actor="cli:test",
        target="192.168.1.5",
        reason="",
        user="admin@example.com",
        identity="env:npm-test",
    )
    assert res.outcome == "denied" and res.code == "no_reason"
    assert runner.calls == []


def test_gate_bad_target_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = _call(gate, target="192.168.1.5;id")
    assert not res.ok
    assert runner.calls == []


def test_gate_canary_credentials_appear_nowhere(tmp_path):
    routes = good_npm_routes()
    routes[TOKENS] = HttpResponse(200, {}, json.dumps({"token": CANARY_TOKEN}).encode())
    routes[PROXY] = HttpResponse(500, {}, f"echo {CANARY_PASSWORD} {CANARY_TOKEN}".encode())
    runner = FakeHttpRunner(routes)
    backend = default_secrets({"IT_AGENT_SECRET_NPM_TEST": CANARY_PASSWORD})
    coll = NpmCollector(runner, backend)
    inv = Inventory(tmp_path / "inventory.db")
    audit = AuditLog(tmp_path / "audit.db")
    gate = Gate(
        connector_registry(
            scope("192.168.1.0/24"), profile_with(), inv, None, "cli:test", npm_collector=coll
        ),
        scope("192.168.1.0/24"),
        audit,
    )
    res = _call(gate)
    assert res.ok and res.value.failures == ("proxy_hosts",)  # partial success, nothing echoed
    blob = " ".join(str(e.details) + e.result + res.message for e in audit.entries())
    for canary in (CANARY_PASSWORD, CANARY_TOKEN):
        assert canary not in blob
    inv.close()
    audit.close()
    for canary in (CANARY_PASSWORD, CANARY_TOKEN):
        assert canary.encode() not in (tmp_path / "audit.db").read_bytes()
        assert canary.encode() not in (tmp_path / "inventory.db").read_bytes()
