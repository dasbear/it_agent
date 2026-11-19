"""The cert check: targets, severity boundaries, failure-to-coverage.

'now' is pinned so day boundaries are exact; the fake prober stands in for
the network. A separate integration test at the bottom uses a real local
TLS server with certificates generated on the spot.
"""

import shutil
import socket
import ssl
import subprocess
import threading
from datetime import UTC, datetime, timedelta

import pytest

from conftest import FakeTlsProber, cert_info, result_of
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory, NpmProxyHostRow
from it_agent.discovery.sweep import Sighting
from it_agent.monitor.checks import Context, check_cert
from it_agent.monitor.config import THRESHOLDS
from it_agent.monitor.model import Severity
from it_agent.monitor.store import MonitorStore
from it_agent.monitor.tls import SystemTlsProber, TlsError
from it_agent.profile import Profile
from it_agent.scope import parse_scope

NOW = datetime(2026, 11, 19, 12, 0, 0, tzinfo=UTC)
WEB = ("192.168.1.10", 443, "web.example")


@pytest.fixture
def inv(tmp_path):
    with Inventory(tmp_path / "inventory.db") as inv:
        yield inv


@pytest.fixture
def store(tmp_path):
    with MonitorStore(tmp_path / "inventory.db") as s:
        yield s


def ctx(inv, store, prober, profile=None):
    return Context(
        inventory=inv,
        store=store,
        profile=profile or Profile.model_validate({}),
        scope=parse_scope({"version": 1, "networks": ["192.168.1.0/24"]}),
        exclusions=Exclusions(),
        thresholds=THRESHOLDS,
        now=NOW,
        display_name=lambda ip: ip,
        tls_prober=prober,
    )


def seed(inv, *sightings):
    inv.record(result_of("192.168.1.0/24", *sightings, ports=(22, 443, 8443, 8006)), "test")


def one_sighting(ip="192.168.1.10", hostname="web.example", ports=(443,)):
    return Sighting(ip, "aa:bb:cc:00:00:01", hostname, ports, ("tcp",))


def test_expiring_soon_is_crit_with_days_and_date(inv, store):
    seed(inv, one_sighting())
    prober = FakeTlsProber(
        {WEB: cert_info(NOW + timedelta(days=9), not_before=NOW - timedelta(days=90))}
    )
    out = check_cert(ctx(inv, store, prober))
    assert out.coverage == []
    (ev,) = out.evaluations
    assert ev.severity == Severity.CRIT
    assert ev.detail["days_remaining"] == 9
    assert ev.detail["not_after"] == "2026-11-28T12:00:00+00:00"
    assert ev.subject == "web.example:443"
    assert ev.display == "web.example"


@pytest.mark.parametrize(
    "days,expected",
    [
        (-1, Severity.CRIT),  # expired
        (0, Severity.CRIT),  # expires today
        (14, Severity.CRIT),  # exactly the crit boundary
        (15, Severity.WARN),
        (30, Severity.WARN),  # exactly the warn boundary
        (31, None),
        (400, None),
    ],
)
def test_severity_boundaries(inv, store, days, expected):
    seed(inv, one_sighting())
    prober = FakeTlsProber(
        {WEB: cert_info(NOW + timedelta(days=days), not_before=NOW - timedelta(days=90))}
    )
    out = check_cert(ctx(inv, store, prober))
    (ev,) = out.evaluations
    assert ev.severity == expected


def test_expired_and_not_yet_valid_flags(inv, store):
    seed(inv, one_sighting())
    expired = FakeTlsProber(
        {WEB: cert_info(NOW - timedelta(days=2), not_before=NOW - timedelta(days=90))}
    )
    (ev,) = check_cert(ctx(inv, store, expired)).evaluations
    assert ev.severity == Severity.CRIT and ev.detail["expired"] is True

    future = FakeTlsProber(
        {WEB: cert_info(NOW + timedelta(days=400), not_before=NOW + timedelta(days=1))}
    )
    (ev,) = check_cert(ctx(inv, store, future)).evaluations
    assert ev.severity == Severity.CRIT and ev.detail["not_yet_valid"] is True


def test_handshake_failure_is_coverage_not_a_finding(inv, store):
    seed(inv, one_sighting())
    prober = FakeTlsProber(errors={WEB: TlsError("the TLS handshake with 192.168.1.10:443 failed")})
    out = check_cert(ctx(inv, store, prober))
    assert out.evaluations == []
    (cov,) = out.coverage
    assert cov.check == "cert" and cov.target == "192.168.1.10"
    assert "handshake" in cov.reason


def test_sni_falls_back_to_ip_without_hostname(inv, store):
    seed(inv, one_sighting(hostname=None))
    key = ("192.168.1.10", 443, "192.168.1.10")
    prober = FakeTlsProber({key: cert_info(NOW + timedelta(days=90))})
    out = check_cert(ctx(inv, store, prober))
    assert prober.calls == [key]
    (ev,) = out.evaluations
    assert ev.subject == "192.168.1.10:443"


def test_only_tls_ports_are_probed(inv, store):
    seed(inv, one_sighting(ports=(80, 22, 8080, 443, 8443, 8006, 3000)))
    prober = FakeTlsProber(
        {
            ("192.168.1.10", p, "web.example"): cert_info(NOW + timedelta(days=90))
            for p in (443, 8443, 8006)
        }
    )
    out = check_cert(ctx(inv, store, prober))
    assert sorted(c[1] for c in prober.calls) == [443, 8006, 8443]
    assert len(out.evaluations) == 3


def test_duplicate_sightings_across_sweeps_probe_once(inv, store):
    # The same host:port in two sweeps is ONE target (latest sweep wins);
    # a port only in the older sweep is not probed at all.
    seed(inv, one_sighting(ip="192.168.1.10"), one_sighting(ip="192.168.1.11", ports=(443,)))
    seed(inv, one_sighting(ip="192.168.1.10"))
    prober = FakeTlsProber({WEB: cert_info(NOW + timedelta(days=90))})
    out = check_cert(ctx(inv, store, prober))
    assert prober.calls == [WEB]
    assert len(out.evaluations) == 1


def test_npm_domains_are_targets_only_with_a_certificate(inv, store):
    inv.record_npm_collection(
        target="192.168.1.5",
        actor="test",
        allow_http=False,
        insecure_tls=False,
        proxy_hosts=[
            NpmProxyHostRow(("cloud.example",), "192.168.1.10", 8080, True, 3),
            NpmProxyHostRow(("plain.example",), "192.168.1.10", 8080, True, 0),
            NpmProxyHostRow(("off.example",), "192.168.1.10", 8080, False, 3),
        ],
        redirection_hosts=[],
        dead_hosts=[],
    )
    key = ("192.168.1.5", 443, "cloud.example")
    prober = FakeTlsProber({key: cert_info(NOW + timedelta(days=10))})
    out = check_cert(ctx(inv, store, prober))
    assert prober.calls == [key]
    (ev,) = out.evaluations
    assert ev.target == "192.168.1.5" and ev.subject == "cloud.example:443"
    assert ev.severity == Severity.CRIT and ev.display == "cloud.example"


def test_no_inventory_means_no_targets_and_no_noise(inv, store):
    out = check_cert(ctx(inv, store, FakeTlsProber()))
    assert out.evaluations == [] and out.coverage == []


# --- integration: a real TLS server, certificates made on the spot -----------


def _make_cert(tmp_path, days, cn="test.local"):
    key = tmp_path / "k.pem"
    cert = tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            str(days),
            "-nodes",
            "-subj",
            f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class _TlsServer:
    def __init__(self, cert, key):
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(cert, key)
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop:
            try:
                raw, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                raw.settimeout(2)
                self._ctx.wrap_socket(raw, server_side=True).close()
            except (ssl.SSLError, OSError):
                raw.close()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop = True
        self._sock.close()
        self._thread.join(timeout=2)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl needed to mint test certs")
def test_real_self_signed_cert_is_read_but_not_verified(tmp_path):
    cert, key = _make_cert(tmp_path, 5)
    with _TlsServer(cert, key) as server:
        info = SystemTlsProber().fetch("127.0.0.1", server.port, "test.local", 5.0)
    assert info.subject is not None and "test.local" in info.subject
    assert info.verified is False  # self-signed: expiry is read, chain is not trusted
    der = subprocess.run(
        ["openssl", "x509", "-in", str(cert), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    import hashlib

    assert info.fingerprint == hashlib.sha256(der).hexdigest()
    days = (info.not_after - datetime.now(UTC)).days
    assert days in (4, 5)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl needed to mint test certs")
def test_real_stalled_tls_is_a_bounded_tls_error(tmp_path):
    # A host that accepts TCP but never speaks TLS: the fetch must give up
    # inside its timeout as a TlsError, not hang the run.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        with pytest.raises(TlsError):
            SystemTlsProber().fetch("127.0.0.1", port, "test.local", 0.5)
    finally:
        listener.close()
