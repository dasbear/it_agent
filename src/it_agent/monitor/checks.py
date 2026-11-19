"""The health checks. Each takes a ``Context`` and returns a ``CheckOutcome``.

Ground rules every check follows:

* A target it could not evaluate goes to *coverage* with a reason, never to
  an evaluation — an unevaluated target must not resolve (or create)
  findings.
* Every probe is time-bounded, and one bad target never fails the check,
  let alone the run.
* Off-limits addresses (the profile's list) and out-of-scope addresses are
  never probed: the engine filters every target list before checks see it,
  and refuses the SSH checks entirely while any off-limits entry cannot be
  mapped to an address (the same rule the sweep lives by).
* Output from the network is data: it is parsed defensively and anything
  unparseable degrades to coverage, not a crash.
"""

from __future__ import annotations

import ipaddress
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime

from it_agent.connectors.ssh import SshCollector, SshError, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.monitor.config import Thresholds
from it_agent.monitor.model import Coverage, Evaluation, Severity
from it_agent.monitor.resolve import Resolver
from it_agent.monitor.store import MonitorStore
from it_agent.monitor.tls import TlsError, TlsProber
from it_agent.profile import Profile
from it_agent.scope import Scope
from it_agent.secrets import SecretError

CHECKS: tuple[str, ...] = ("cert", "disk", "patches", "backup", "dns", "dhcp", "uptime")

TLS_TIMEOUT = 5.0  # seconds per handshake attempt
SSH_WORKERS = 8

# Ports whose service is expected to present a TLS certificate: 443 is
# HTTPS everywhere; 8443 is the common alternate HTTPS port (Tomcat, UniFi,
# assorted appliance UIs); 8006 is Proxmox VE's web UI. Other web-ish ports
# (80, 8080, 3000, ...) are plain HTTP as often as not, and probing them for
# TLS would manufacture coverage noise, so the set stays deliberately small.
TLS_PORTS: tuple[int, ...] = (443, 8443, 8006)


@dataclass
class CheckOutcome:
    evaluations: list[Evaluation] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)


@dataclass
class Context:
    inventory: Inventory
    store: MonitorStore
    profile: Profile
    scope: Scope
    exclusions: Exclusions
    thresholds: Thresholds
    now: datetime
    display_name: Callable[[str], str]  # ip -> profile name > hostname > ip
    tls_prober: TlsProber | None = None
    resolver: Resolver | None = None
    ssh: SshAccess | None = None  # None when SSH is not configured for this run
    ssh_targets: tuple[str, ...] = ()
    ssh_note: str = ""  # why SSH is unavailable, when it is (set by the engine)
    allowed: Callable[[str], bool] = field(default=lambda ip: True)  # scope + off-limits


class SshAccess:
    """Runs allowlisted commands for the SSH checks, one failure domain per host.

    The identity handle is resolved once, before any host is contacted: a
    bad handle is one coverage note per check, not one per host. Results
    (and failures) are cached per (host, command) for the run, so the disk,
    patches and uptime checks share connections attempts rather than each
    re-discovering that a host is down.
    """

    def __init__(self, collector: SshCollector, user: str, identity_file: str):
        self._collector = collector
        self._user = user
        self._identity_file = identity_file
        self._cache: dict[tuple[str, str], SshOutput | Exception] = {}
        self._lock = threading.Lock()

    def run(self, host: str, name: str) -> SshOutput:
        key = (host, name)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            if isinstance(cached, Exception):
                raise cached
            return cached
        try:
            out = self._collector.run_allowlisted(
                name,
                host=host,
                user=self._user,
                port=22,
                identity_file=self._identity_file,
            )
        except (SshError, SecretError) as e:
            with self._lock:
                self._cache[key] = e
            raise
        with self._lock:
            self._cache[key] = out
        return out


def _ssh_hosts(ctx: Context, check: str, outcome: CheckOutcome) -> tuple[str, ...]:
    """The SSH target list for one check, or () with the coverage recorded."""
    if ctx.ssh is None:
        reason = ctx.ssh_note or (
            "SSH is not configured for this run (pass --ssh-user and --ssh-identity)"
        )
        outcome.coverage.append(Coverage(check, "-", reason))
        return ()
    return ctx.ssh_targets


def _run_ssh_hosts(
    ctx: Context, hosts: tuple[str, ...], fn: Callable[[str], CheckOutcome]
) -> CheckOutcome:
    """Run ``fn(host)`` over hosts in parallel, merging in host order.

    Per-host outcomes are merged in the (sorted) input order, not completion
    order, so a run's output is deterministic even though probing is not.
    """
    merged = CheckOutcome()
    if not hosts:
        return merged
    if len(hosts) == 1:
        parts = [fn(hosts[0])]
    else:
        with ThreadPoolExecutor(max_workers=SSH_WORKERS) as pool:
            parts = list(pool.map(fn, hosts))
    for part in parts:
        merged.evaluations.extend(part.evaluations)
        merged.coverage.extend(part.coverage)
    return merged


# --- cert ---------------------------------------------------------------------


@dataclass(frozen=True)
class CertTarget:
    connect: str  # address or name to connect to
    port: int
    server_name: str  # SNI / what the certificate is expected to be for

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.connect, self.port, self.server_name)


def cert_targets(ctx: Context) -> list[CertTarget]:
    """Every (host, port, name) worth a TLS handshake, deduplicated.

    Sources: the latest sweep's sightings on TLS ports, and the domains of
    NPM proxy hosts that actually have a certificate configured (they are
    served by the NPM host itself, on 443). The same host:port sighted in
    several sweeps still yields one target — the latest sweep only.
    """
    out: dict[tuple[str, int, str], CertTarget] = {}
    latest = ctx.inventory.latest()
    if latest is not None:
        for s in ctx.inventory.sightings(latest.id):
            if not ctx.allowed(s.ip):
                continue  # off-limits or out of scope: never probed, by any check
            for port in s.ports:
                if port in TLS_PORTS:
                    t = CertTarget(s.ip, port, s.hostname or s.ip)
                    out[t.key] = t
    for npm_target, row in ctx.inventory.latest_npm_proxy_hosts():
        if not row.enabled or not row.certificate_id:
            continue  # no certificate configured for this proxy host
        try:
            ipaddress.ip_address(npm_target)
        except ValueError:
            pass  # a name: it was an operator-supplied collection target
        else:
            if not ctx.allowed(npm_target):
                continue
        for domain in row.domains:
            t = CertTarget(npm_target, 443, domain)
            out[t.key] = t
    return [out[k] for k in sorted(out)]


def _cert_severity(info_not_after, info_not_before, now, th: Thresholds) -> Severity | None:
    if info_not_after <= now:
        return Severity.CRIT  # expired
    if info_not_before > now:
        return Severity.CRIT  # not yet valid
    days = int((info_not_after - now).total_seconds() // 86400)
    if days <= th.cert_crit_days:
        return Severity.CRIT
    if days <= th.cert_warn_days:
        return Severity.WARN
    return None


def check_cert(ctx: Context) -> CheckOutcome:
    outcome = CheckOutcome()
    if ctx.tls_prober is None:
        outcome.coverage.append(Coverage("cert", "-", "no TLS prober configured"))
        return outcome
    targets = cert_targets(ctx)
    prober = ctx.tls_prober

    def probe(t: CertTarget) -> CheckOutcome:
        one = CheckOutcome()
        try:
            info = prober.fetch(t.connect, t.port, t.server_name, TLS_TIMEOUT)
        except TlsError as e:
            one.coverage.append(Coverage("cert", t.connect, str(e), ctx.display_name(t.connect)))
            return one
        days = int((info.not_after - ctx.now).total_seconds() // 86400)
        detail = {
            "ip": t.connect,
            "port": t.port,
            "server_name": t.server_name,
            "subject": info.subject,
            "issuer": info.issuer,
            "not_before": info.not_before.isoformat(timespec="seconds"),
            "not_after": info.not_after.isoformat(timespec="seconds"),
            "days_remaining": days,
            "fingerprint": info.fingerprint,
            "verified": info.verified,
            "expired": info.not_after <= ctx.now,
            "not_yet_valid": info.not_before > ctx.now,
        }
        display = t.server_name if t.server_name != t.connect else ctx.display_name(t.connect)
        one.evaluations.append(
            Evaluation(
                check="cert",
                target=t.connect,
                subject=f"{t.server_name}:{t.port}",
                severity=_cert_severity(info.not_after, info.not_before, ctx.now, ctx.thresholds),
                detail=detail,
                display=display,
            )
        )
        return one

    if len(targets) <= 1:
        parts = [probe(t) for t in targets]
    else:
        with ThreadPoolExecutor(max_workers=8) as pool:
            parts = list(pool.map(probe, targets))
    for part in parts:
        outcome.evaluations.extend(part.evaluations)
        outcome.coverage.extend(part.coverage)
    return outcome


# --- uptime -------------------------------------------------------------------


def _parse_uptime(raw: bytes) -> int | None:
    """Seconds from /proc/uptime content ('123456.78 98765.43')."""
    try:
        return int(float(raw.decode("utf-8", errors="replace").split()[0]))
    except (ValueError, IndexError):
        return None


def check_uptime(ctx: Context) -> CheckOutcome:
    outcome = CheckOutcome()
    hosts = _ssh_hosts(ctx, "uptime", outcome)
    ssh = ctx.ssh
    if ssh is None:
        return outcome

    def one(host: str) -> CheckOutcome:
        part = CheckOutcome()
        display = ctx.display_name(host)
        try:
            out = ssh.run(host, "uptime")
        except (SshError, SecretError) as e:
            part.coverage.append(Coverage("uptime", host, str(e), display))
            return part
        current = _parse_uptime(out.stdout) if out.returncode == 0 else None
        if current is None:
            part.coverage.append(
                Coverage("uptime", host, "the uptime command failed or returned no data", display)
            )
            return part
        previous = None
        stored = ctx.store.latest_observation("uptime", host, "")
        if stored is not None:
            previous = stored.get("uptime_seconds")
        if previous is None:
            facts = ctx.inventory.latest_host_facts(host)
            if facts is not None:
                previous = facts.uptime_seconds
        # The plain observation: this is the chain the next run compares
        # against, and its OK evaluation is what resolves the event findings.
        part.evaluations.append(
            Evaluation(
                "uptime",
                host,
                "",
                None,
                {"uptime_seconds": current, "previous_uptime_seconds": previous},
                display,
            )
        )
        rebooted = previous is not None and current < previous
        part.evaluations.append(
            Evaluation(
                "uptime",
                host,
                "rebooted",
                Severity.INFO if rebooted else None,
                {
                    "uptime_seconds": current,
                    "previous_uptime_seconds": previous,
                },
                display,
            )
        )
        recent = current < ctx.thresholds.uptime_recent_seconds
        part.evaluations.append(
            Evaluation(
                "uptime",
                host,
                "recently-rebooted",
                Severity.INFO if recent else None,
                {
                    "uptime_seconds": current,
                    "threshold_seconds": ctx.thresholds.uptime_recent_seconds,
                },
                display,
            )
        )
        return part

    merged = _run_ssh_hosts(ctx, hosts, one)
    outcome.evaluations.extend(merged.evaluations)
    outcome.coverage.extend(merged.coverage)
    return outcome


CHECK_FUNCS: dict[str, Callable[[Context], CheckOutcome]] = {
    "cert": check_cert,
    "uptime": check_uptime,
}
