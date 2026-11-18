"""The UniFi connector: validation, session handling, parsing, gate wiring.

Everything runs against ``FakeHttpRunner`` — no live network. The tests
are organised by how an operator (or the device) could break the
collection: bad input, a hostile or broken server, leaking credentials.
"""

import ipaddress
import json

import pytest

from conftest import FakeHttpRunner, good_unifi_routes, profile_with, scope, unifi_data_response
from it_agent.audit import AuditLog
from it_agent.connectors.tools import connector_registry
from it_agent.connectors.unifi import (
    ClientFact,
    DeviceFact,
    UnifiCollector,
    UnifiFacts,
    find_conflicts,
    parse_site,
)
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
CANARY_COOKIE = "CANARY-COOKIE-12345"
CANARY_CSRF = "CANARY-CSRF-12345"

LOGIN = ("POST", "/api/auth/login")
LOGOUT = ("POST", "/api/auth/logout")
DEVICES = ("GET", "/proxy/network/api/s/default/stat/device")
CLIENTS = ("GET", "/proxy/network/api/s/default/stat/sta")
HEALTH = ("GET", "/proxy/network/api/s/default/stat/health")


@pytest.fixture
def secrets():
    return default_secrets({"IT_AGENT_SECRET_UNIFI_TEST": "test-password"})


@pytest.fixture
def collector(secrets):
    runner = FakeHttpRunner(good_unifi_routes())
    return UnifiCollector(runner, secrets), runner


def collect(collector, target="192.168.1.1", **kw):
    kw.setdefault("user", "admin")
    kw.setdefault("identity_ref", "env:unifi-test")
    return collector.collect(target, **kw)


def collector_with(routes, environ=None):
    runner = FakeHttpRunner(routes)
    if environ is None:
        environ = {"IT_AGENT_SECRET_UNIFI_TEST": "test-password"}
    return UnifiCollector(runner, default_secrets(environ)), runner


# --- secrets backend -------------------------------------------------------


def test_missing_env_var_is_a_clear_error():
    coll, runner = collector_with(good_unifi_routes(), environ={})
    with pytest.raises(SecretError, match="no secret for handle 'env:unifi-test'"):
        collect(coll)
    assert runner.calls == []


@pytest.mark.parametrize("value", ["", "   "])
def test_empty_env_var_is_an_error_not_a_credential(value):
    environ = {"IT_AGENT_SECRET_UNIFI_TEST": value}
    coll, runner = collector_with(good_unifi_routes(), environ=environ)
    with pytest.raises(SecretError, match="set but empty"):
        collect(coll)
    assert runner.calls == []


@pytest.mark.parametrize("value", ["test-password\n", "test-password ", "pass word", "pa\tss"])
def test_password_with_whitespace_is_refused_before_connecting(value):
    coll, runner = collector_with(
        good_unifi_routes(), environ={"IT_AGENT_SECRET_UNIFI_TEST": value}
    )
    with pytest.raises(SecretError, match="whitespace or control"):
        collect(coll)
    assert runner.calls == []


def test_secret_deleted_between_runs_fails_the_second_run():
    environ = {"IT_AGENT_SECRET_UNIFI_TEST": "test-password"}
    coll, runner = collector_with(good_unifi_routes(), environ=environ)
    collect(coll)
    calls_after_first = len(runner.calls)
    del environ["IT_AGENT_SECRET_UNIFI_TEST"]
    with pytest.raises(SecretError):
        collect(coll)
    assert len(runner.calls) == calls_after_first


@pytest.mark.parametrize("ref", ["nocolon", ":name", "env:", "ENV:unifi-test", "env:bad name"])
def test_malformed_secret_refs_are_rejected(ref):
    coll, runner = collector_with(good_unifi_routes())
    with pytest.raises(SecretError):
        collect(coll, identity_ref=ref)
    assert runner.calls == []


def test_unknown_backend_is_rejected():
    coll, runner = collector_with(good_unifi_routes())
    with pytest.raises(SecretError, match="unknown secrets backend"):
        collect(coll, identity_ref="vault:unifi-test")
    assert runner.calls == []


# --- target / user / port / site validation ---------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "192.168.1.1;id",
        "192.168.1.1&&id",
        "192.168.1.1|id",
        "$(id)",
        "`id`",
        "192.168.1.1\n",
        "192.168 .1.1",
        "-oProxyCommand=id",
        "-x",
        "admin@192.168.1.1",
        "192.168.1.1/path",
        "192.168.1.1?x=1",
        "192.168.1.1#frag",
        "192.168.1.1:443",
        "192.168.1.999",
        "fe80::1%eth0",
        "http://192.168.1.1",
        "",
        "   ",
    ],
)
def test_bad_targets_are_refused(collector, raw):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, target=raw)
    assert runner.calls == []


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("192.168.1.1", "192.168.1.1"),
        ("UDM.LAN", "udm.lan"),
        ("2001:db8::10", "2001:db8::10"),
    ],
)
def test_good_targets_are_normalised(collector, raw, expected):
    coll, runner = collector
    facts = collect(coll, target=raw)
    assert facts.target == expected
    login_url = runner.calls[0]["url"]
    assert login_url.startswith("https://")
    if expected.count(":") > 1:
        assert f"[{expected}]" in login_url  # IPv6 hosts are bracketed in URLs


@pytest.mark.parametrize(
    "raw",
    ["ad min", "admin;id", "admin\n", "-admin", "admin@host@evil", "", "a" * 65, "admin name@x"],
)
def test_bad_users_are_refused(collector, raw):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, user=raw)
    assert runner.calls == []


@pytest.mark.parametrize("raw", ["admin", "dylan@example.com", "first.last-tag_1", "admin@udm.lan"])
def test_good_users_pass(collector, raw):
    coll, _ = collector
    assert collect(coll, user=raw).user == raw


@pytest.mark.parametrize("port", [70000, -1, "443", 44.3, True])
def test_bad_ports_are_refused(collector, port):
    coll, runner = collector
    with pytest.raises(ApiRefused):
        collect(coll, port=port)
    assert runner.calls == []


def test_port_zero_uses_the_default(collector):
    coll, runner = collector
    collect(coll, port=0)
    assert ":443/" in runner.calls[0]["url"]


@pytest.mark.parametrize(
    "raw",
    [
        "../",
        "default/../../etc",
        "default?x=1",
        "default/x",
        "def ault",
        "",
        "-default",
        "default\n",
        "default.",
        "a" * 65,
        "default;id",
    ],
)
def test_bad_sites_are_refused(raw):
    with pytest.raises(ApiRefused):
        parse_site(raw)


@pytest.mark.parametrize("raw", ["default", "site-1", "Site_2", "a" * 64])
def test_good_sites_pass(raw):
    assert parse_site(raw) == raw


def test_site_goes_into_the_data_paths(secrets):
    runner = FakeHttpRunner(good_unifi_routes(site="site-1"))
    coll = UnifiCollector(runner, secrets)
    facts = collect(coll, site="site-1")
    assert facts.site == "site-1"
    paths = {c["path"] for c in runner.calls}
    assert "/proxy/network/api/s/site-1/stat/device" in paths


# --- happy path --------------------------------------------------------------


def test_collect_parses_devices_clients_and_health(collector):
    coll, _ = collector
    facts = collect(coll)
    assert facts.failures == () and facts.dropped == 0
    assert len(facts.devices) == 2
    udm = facts.devices[0]
    assert (udm.mac, udm.ip, udm.name, udm.model, udm.version, udm.device_type) == (
        "aa:bb:cc:00:00:01",
        "192.168.1.1",
        "udm",
        "UDMPRO",
        "4.0.6",
        "udm",
    )
    assert len(facts.clients) == 2
    assert facts.clients[0].hostname == "pve1" and facts.clients[0].wired is True
    assert facts.clients[1].wired is False
    assert facts.health == ("wan:ok", "lan:ok")


def test_login_sends_the_password_once_and_the_session_afterwards(collector):
    coll, runner = collector
    collect(coll)
    logins = runner.calls_to(*LOGIN)
    assert len(logins) == 1
    sent = json.loads(logins[0]["body"])
    assert sent["username"] == "admin"
    assert sent["password"] == "test-password"  # noqa: S105 - the fake's password
    for call in runner.calls:
        if (call["method"], call["path"]) == LOGIN:
            continue
        assert "test-password" not in (call["body"] or b"").decode("utf-8", "replace")
        assert "test-password" not in call["url"]
        assert "test-password" not in str(call["headers"])
    for call in runner.calls_to("GET", DEVICES[1]) + runner.calls_to("GET", CLIENTS[1]):
        assert call["headers"]["Cookie"] == "TOKEN=test-cookie"
        assert call["headers"]["X-CSRF-Token"] == "test-csrf"
    assert len(runner.calls_to(*LOGOUT)) == 1  # the session is closed at the end


def test_collect_ipv6_target(collector):
    coll, runner = collector
    facts = collect(coll, target="2001:db8::10")
    assert facts.target == "2001:db8::10"
    assert runner.calls[0]["url"].startswith("https://[2001:db8::10]:443/")


def test_logout_failure_does_not_fail_the_collection(secrets):
    runner = FakeHttpRunner(
        good_unifi_routes(), raise_on={LOGOUT: HostUnreachable("cannot reach the host")}
    )
    facts = collect(UnifiCollector(runner, secrets))
    assert len(facts.devices) == 2


def test_partial_endpoint_failure_keeps_the_other_facts(secrets):
    routes = good_unifi_routes()
    routes[CLIENTS] = HttpResponse(500, {}, b"server boom")
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.devices) == 2 and facts.health == ("wan:ok", "lan:ok")
    assert facts.failures == ("clients",)


def test_all_endpoints_failed_raises_and_still_logs_out(secrets):
    routes = good_unifi_routes()
    for key in (DEVICES, CLIENTS, HEALTH):
        routes[key] = HttpResponse(500, {}, b"server boom")
    runner = FakeHttpRunner(routes)
    with pytest.raises(HttpStatusError, match="HTTP 500"):
        collect(UnifiCollector(runner, secrets))
    assert len(runner.calls_to(*LOGOUT)) == 1


# --- login and session edge cases --------------------------------------------


@pytest.mark.parametrize("status", [401, 403])
def test_login_rejection_is_an_auth_failure(secrets, status):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(status, {}, b"denied")
    runner = FakeHttpRunner(routes)
    with pytest.raises(AuthFailed, match="was rejected"):
        collect(UnifiCollector(runner, secrets))
    assert runner.calls_to("GET", DEVICES[1]) == []
    assert runner.calls_to(*LOGOUT) == []  # never logged in, nothing to log out


def test_login_error_body_echoing_the_password_is_not_surfaced():
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(500, {}, f"bad login for {CANARY_PASSWORD}".encode())
    coll, _ = collector_with(routes, environ={"IT_AGENT_SECRET_UNIFI_TEST": CANARY_PASSWORD})
    with pytest.raises(HttpStatusError) as e:
        collect(coll)
    assert CANARY_PASSWORD not in str(e.value)


def test_login_redirect_is_refused_and_never_followed(secrets):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(302, {"location": "https://evil.example/login"}, b"")
    runner = FakeHttpRunner(routes)
    with pytest.raises(DataError, match="redirected"):
        collect(UnifiCollector(runner, secrets))
    assert len(runner.calls) == 1
    assert all("evil.example" not in c["url"] for c in runner.calls)


def test_login_without_a_cookie_is_a_data_error(secrets):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(200, {"x-csrf-token": "test-csrf"}, b"{}")
    with pytest.raises(DataError, match="session cookie"):
        collect(UnifiCollector(FakeHttpRunner(routes), secrets))


def test_login_without_a_csrf_token_is_a_data_error(secrets):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(200, {"set-cookie": "TOKEN=test-cookie; Path=/"}, b"{}")
    with pytest.raises(DataError, match="CSRF"):
        collect(UnifiCollector(FakeHttpRunner(routes), secrets))


def test_login_with_a_non_json_body_cannot_supply_a_csrf_token(secrets):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(
        200, {"set-cookie": "TOKEN=test-cookie; Path=/"}, b"<html>portal</html>"
    )
    with pytest.raises(DataError):
        collect(UnifiCollector(FakeHttpRunner(routes), secrets))


def test_data_redirect_is_refused_and_the_cookie_is_not_forwarded(secrets):
    routes = good_unifi_routes()
    routes[CLIENTS] = HttpResponse(302, {"location": "https://evil.example/steal"}, b"")
    runner = FakeHttpRunner(routes)
    facts = collect(UnifiCollector(runner, secrets))
    assert facts.failures == ("clients",)
    assert len(facts.devices) == 2
    assert all("evil.example" not in c["url"] for c in runner.calls)


def test_session_expiry_mid_collection_fails_that_endpoint_as_auth(secrets):
    routes = good_unifi_routes()
    routes[CLIENTS] = HttpResponse(401, {}, b"session expired")
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("clients",)
    assert len(facts.devices) == 2


def test_all_data_401_raises_auth_failed_without_relogin(secrets):
    routes = good_unifi_routes()
    for key in (DEVICES, CLIENTS, HEALTH):
        routes[key] = HttpResponse(401, {}, b"session expired")
    runner = FakeHttpRunner(routes)
    with pytest.raises(AuthFailed, match="session was rejected"):
        collect(UnifiCollector(runner, secrets))
    assert len(runner.calls_to(*LOGIN)) == 1  # no silent re-login loop


def test_data_error_body_echoing_session_secrets_is_not_surfaced():
    routes = good_unifi_routes()
    echo = f"cookie {CANARY_COOKIE} csrf {CANARY_CSRF}".encode()
    for key in (DEVICES, CLIENTS, HEALTH):
        routes[key] = HttpResponse(500, {}, echo)
    routes[LOGIN] = HttpResponse(
        200,
        {"set-cookie": f"TOKEN={CANARY_COOKIE}; Path=/", "x-csrf-token": CANARY_CSRF},
        b"{}",
    )
    coll, _ = collector_with(routes)
    with pytest.raises(HttpStatusError) as e:
        collect(coll)
    assert CANARY_COOKIE not in str(e.value) and CANARY_CSRF not in str(e.value)


# --- data shape attacks --------------------------------------------------------


def test_entries_missing_mac_and_ip_are_dropped(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response(
        [{}, {"name": "ghost"}, {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9"}]
    )
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.devices) == 1 and facts.dropped == 2


def test_non_dict_entries_are_dropped(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response(
        ["junk", 42, {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9"}]
    )
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.devices) == 1 and facts.dropped == 2


def test_duplicate_device_mac_is_deduped_with_a_note(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response(
        [
            {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9", "name": "first"},
            {"mac": "AA:BB:CC:00:00:09", "ip": "192.168.1.19", "name": "second"},
        ]
    )
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.devices) == 1 and facts.devices[0].name == "first"
    assert facts.dropped == 1
    assert any("kept the first" in c for c in facts.conflicts)


def test_duplicate_client_mac_is_deduped_with_a_note(secrets):
    routes = good_unifi_routes()
    routes[CLIENTS] = unifi_data_response(
        [
            {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9"},
            {"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.19"},
        ]
    )
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.clients) == 1
    assert any("clients; kept the first" in c for c in facts.conflicts)


@pytest.mark.parametrize(
    "payload",
    [
        {"meta": {"rc": "ok"}, "data": {"not": "a list"}},
        {"meta": {"rc": "ok"}},
        {"meta": {"rc": "error"}, "data": []},
        ["not", "an", "envelope"],
    ],
)
def test_wrong_envelope_shape_is_an_endpoint_failure(secrets, payload):
    routes = good_unifi_routes()
    routes[DEVICES] = HttpResponse(200, {}, json.dumps(payload).encode())
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("devices",)
    assert len(facts.clients) == 2


def test_huge_client_list_parses(secrets):
    routes = good_unifi_routes()
    many = [
        {"mac": f"aa:bb:cc:00:{i // 256:02x}:{i % 256:02x}", "ip": f"10.0.{i // 256}.{i % 256}"}
        for i in range(300)
    ]
    routes[CLIENTS] = unifi_data_response(many)
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert len(facts.clients) == 300


def test_deeply_nested_json_is_an_endpoint_failure(secrets):
    routes = good_unifi_routes()
    depth = 3000
    body = b'{"meta": {"rc": "ok"}, "data": ' + b"[" * depth + b"]" * depth + b"}"
    routes[DEVICES] = HttpResponse(200, {}, body)
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("devices",)


def test_oversized_response_is_an_endpoint_failure(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = HttpResponse(200, {}, b" " * (MAX_RESPONSE_BYTES + 1))
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert facts.failures == ("devices",)


def test_missing_fields_become_none(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response([{"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9"}])
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    device = facts.devices[0]
    assert device.name is None and device.model is None
    assert device.version is None and device.device_type is None


def test_control_characters_are_stripped_from_facts(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response(
        [{"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9", "name": "udm\x1b[31m"}]
    )
    facts = collect(UnifiCollector(FakeHttpRunner(routes), secrets))
    assert "\x1b" not in (facts.devices[0].name or "")


def test_injected_device_name_is_inert_data(secrets):
    routes = good_unifi_routes()
    routes[DEVICES] = unifi_data_response(
        [{"mac": "aa:bb:cc:00:00:09", "ip": "192.168.1.9", "name": "x; rm -rf /"}]
    )
    runner = FakeHttpRunner(routes)
    facts = collect(UnifiCollector(runner, secrets))
    assert ";" not in (facts.devices[0].name or "")
    assert len(runner.calls) == 5  # login, three reads, logout — nothing else ran


# --- transport failures ---------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        TlsFailed("TLS certificate verification failed for the host"),
        ApiTimeout("the request to the host did not finish within 15s"),
        HostUnreachable("cannot reach the host"),
    ],
)
def test_transport_failures_propagate_classified(secrets, exc):
    runner = FakeHttpRunner(good_unifi_routes(), raises=exc)
    with pytest.raises(type(exc)):
        collect(UnifiCollector(runner, secrets))
    assert len(runner.calls) == 1  # the login attempt; nothing after it


# --- TLS options ------------------------------------------------------------------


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


# --- scope and off-limits ------------------------------------------------------------


def test_off_limits_target_is_refused_before_connecting(collector):
    coll, runner = collector
    exclusions = Exclusions(networks=(ipaddress.ip_network("192.168.1.1/32"),))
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
    assert len(facts.devices) == 2


# --- conflicts -------------------------------------------------------------------------


def _facts(**kw):
    base = {"target": "192.168.1.1", "site": "default", "user": "admin"}
    base.update(kw)
    return UnifiFacts(**base)


def test_conflict_when_the_sweep_saw_a_different_mac():
    facts = _facts(clients=(ClientFact("aa:bb:cc:00:00:0a", "192.168.1.10", "pve1", True),))
    out = find_conflicts(
        facts, sightings={"192.168.1.10": ("de:ad:be:ef:00:01", "pve1")}, profile_names={}
    )
    assert len(out) == 1 and "MAC conflict" in out[0]


def test_no_conflict_for_the_same_mac_case_insensitive():
    facts = _facts(clients=(ClientFact("aa:bb:cc:00:00:0a", "192.168.1.10", "pve1", True),))
    out = find_conflicts(
        facts, sightings={"192.168.1.10": ("AA:BB:CC:00:00:0A", "pve1")}, profile_names={}
    )
    assert out == ()


def test_conflict_when_the_profile_lists_the_name_elsewhere():
    facts = _facts(
        devices=(DeviceFact("aa:bb:cc:00:00:01", "192.168.1.1", "udm", "UDMPRO", "4.0.6", "udm"),)
    )
    out = find_conflicts(facts, sightings={}, profile_names={"udm": "192.168.1.99"})
    assert len(out) == 1 and "profile lists udm" in out[0]


def test_no_conflict_when_the_profile_agrees():
    facts = _facts(
        devices=(DeviceFact("aa:bb:cc:00:00:01", "192.168.1.1", "udm", "UDMPRO", "4.0.6", "udm"),)
    )
    assert find_conflicts(facts, sightings={}, profile_names={"udm": "192.168.1.1"}) == ()


# --- through the gate ---------------------------------------------------------------------


@pytest.fixture
def gate_env(tmp_path):
    runner = FakeHttpRunner(good_unifi_routes())
    backend = default_secrets({"IT_AGENT_SECRET_UNIFI_TEST": "test-password"})
    coll = UnifiCollector(runner, backend)
    inv = Inventory(tmp_path / "inventory.db")
    audit = AuditLog(tmp_path / "audit.db")
    gate = Gate(
        connector_registry(
            scope("192.168.1.0/24"), profile_with(), inv, None, "cli:test", unifi_collector=coll
        ),
        scope("192.168.1.0/24"),
        audit,
    )
    return gate, runner, inv, audit


def _call(gate, **kw):
    kw.setdefault("target", "192.168.1.1")
    kw.setdefault("user", "admin")
    kw.setdefault("identity", "env:unifi-test")
    return gate.call("unifi_collect", actor="cli:test", reason="device facts", **kw)


def test_gate_collects_records_and_audits_the_handle_only(gate_env):
    gate, runner, inv, audit = gate_env
    res = _call(gate)
    assert res.ok and len(res.value.devices) == 2
    stored = inv.latest_unifi_collection("192.168.1.1")
    assert stored is not None and stored.site == "default" and stored.insecure_tls is False
    assert len(inv.unifi_devices(stored.id)) == 2
    assert len(inv.unifi_clients(stored.id)) == 2
    text = " ".join(str(e.details) for e in audit.entries())
    assert "env:unifi-test" in text  # the handle is auditable
    assert "test-password" not in text  # the resolved secret is not
    assert "test-cookie" not in text and "test-csrf" not in text


def test_gate_out_of_scope_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = _call(gate, target="10.0.0.1")
    assert res.outcome == "denied" and res.code == "out_of_scope"
    assert runner.calls == []


def test_gate_without_a_reason_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = gate.call(
        "unifi_collect",
        actor="cli:test",
        target="192.168.1.1",
        reason="",
        user="admin",
        identity="env:unifi-test",
    )
    assert res.outcome == "denied" and res.code == "no_reason"
    assert runner.calls == []


def test_gate_bad_target_never_connects(gate_env):
    gate, runner, _, _ = gate_env
    res = _call(gate, target="192.168.1.1;id")
    assert not res.ok
    assert runner.calls == []


def test_gate_canary_credentials_appear_nowhere(tmp_path):
    routes = good_unifi_routes()
    routes[LOGIN] = HttpResponse(
        200,
        {"set-cookie": f"TOKEN={CANARY_COOKIE}; Path=/", "x-csrf-token": CANARY_CSRF},
        b"{}",
    )
    routes[DEVICES] = HttpResponse(
        500, {}, f"echo {CANARY_PASSWORD} {CANARY_COOKIE} {CANARY_CSRF}".encode()
    )
    runner = FakeHttpRunner(routes)
    backend = default_secrets({"IT_AGENT_SECRET_UNIFI_TEST": CANARY_PASSWORD})
    coll = UnifiCollector(runner, backend)
    inv = Inventory(tmp_path / "inventory.db")
    audit = AuditLog(tmp_path / "audit.db")
    gate = Gate(
        connector_registry(
            scope("192.168.1.0/24"), profile_with(), inv, None, "cli:test", unifi_collector=coll
        ),
        scope("192.168.1.0/24"),
        audit,
    )
    res = _call(gate)
    assert res.ok and res.value.failures == ("devices",)  # partial success, nothing echoed
    blob = " ".join(str(e.details) + e.result + res.message for e in audit.entries())
    for canary in (CANARY_PASSWORD, CANARY_COOKIE, CANARY_CSRF):
        assert canary not in blob
    inv.close()
    audit.close()
    for canary in (CANARY_PASSWORD, CANARY_COOKIE, CANARY_CSRF):
        assert canary.encode() not in (tmp_path / "audit.db").read_bytes()
        assert canary.encode() not in (tmp_path / "inventory.db").read_bytes()
