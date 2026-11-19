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
import re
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
from it_agent.monitor.resolve import ResolutionError, Resolver
from it_agent.monitor.store import MonitorStore
from it_agent.monitor.tls import TlsError, TlsProber
from it_agent.profile import UNKNOWN, Profile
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


# --- disk ---------------------------------------------------------------------


@dataclass(frozen=True)
class DfRow:
    source: str
    total_kb: int
    used_kb: int
    percent: int | None  # None when df reports '-' (it cannot judge)
    mount: str


def parse_df(text: str) -> list[DfRow]:
    """Parse ``df -P -k`` output. Unparseable lines are skipped, never fatal.

    POSIX mode guarantees one line per filesystem (no wrapped device
    names); the mount point is the last field and may itself contain
    spaces, so the split stops after five fields.
    """
    rows: list[DfRow] = []
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 6 or parts[0] == "Filesystem":
            continue
        source, blocks, used, _avail, capacity, mount = parts
        try:
            total_kb, used_kb = int(blocks), int(used)
        except ValueError:
            continue
        percent: int | None = None
        if capacity.endswith("%"):
            try:
                percent = int(capacity[:-1])
            except ValueError:
                percent = None
        rows.append(DfRow(source, total_kb, used_kb, percent, mount.strip()))
    return rows


def is_real_mount(row: DfRow) -> bool:
    """The pinned pseudo-filesystem rule.

    A mount is real storage iff its source is a block device (``/dev/...``)
    or a remote share (``host:/path`` style). Everything else — tmpfs,
    overlay, squashfs, proc, udev, fuse helpers — is pseudo and excluded.
    Snap packages mount squashfs images from /dev/loop* under /snap, so
    /snap mounts are excluded even though their source starts with /dev/.
    """
    if row.mount == "/snap" or row.mount.startswith("/snap/"):
        return False
    return row.source.startswith("/dev/") or ":/" in row.source


def check_disk(ctx: Context) -> CheckOutcome:
    outcome = CheckOutcome()
    hosts = _ssh_hosts(ctx, "disk", outcome)
    ssh = ctx.ssh
    if ssh is not None:

        def one(host: str) -> CheckOutcome:
            part = CheckOutcome()
            display = ctx.display_name(host)
            try:
                out = ssh.run(host, "disk")
            except (SshError, SecretError) as e:
                part.coverage.append(Coverage("disk", host, str(e), display))
                return part
            if out.returncode != 0:
                part.coverage.append(
                    Coverage(
                        "disk",
                        host,
                        f"df failed (exit {out.returncode}); disk usage not checked",
                        display,
                    )
                )
                return part
            rows = parse_df(out.stdout.decode("utf-8", errors="replace"))
            if not rows:
                part.coverage.append(
                    Coverage("disk", host, "df returned no parseable output", display)
                )
                return part
            for row in rows:
                if not is_real_mount(row) or row.percent is None:
                    continue
                if row.percent >= ctx.thresholds.disk_crit_percent:
                    severity: Severity | None = Severity.CRIT
                elif row.percent >= ctx.thresholds.disk_warn_percent:
                    severity = Severity.WARN
                else:
                    severity = None
                part.evaluations.append(
                    Evaluation(
                        "disk",
                        host,
                        row.mount,
                        severity,
                        {
                            "mount": row.mount,
                            "source": row.source,
                            "percent": row.percent,
                            "used_kb": row.used_kb,
                            "total_kb": row.total_kb,
                        },
                        display,
                    )
                )
            return part

        merged = _run_ssh_hosts(ctx, hosts, one)
        outcome.evaluations.extend(merged.evaluations)
        outcome.coverage.extend(merged.coverage)
    # Proxmox storage usage is NOT checked in v1: the connector's API
    # responses carry used/total, but the stored facts (pve_storages) do
    # not record them, and this build does not extend the connector.
    for target in ctx.inventory.proxmox_targets():
        outcome.coverage.append(
            Coverage(
                "disk",
                target,
                "Proxmox storage usage is not checked: the stored Proxmox facts "
                "do not include used/total per storage",
                ctx.display_name(target),
            )
        )
    return outcome


# --- patches ------------------------------------------------------------------

# name/suite version arch [upgradable from: old] — anything else is noise.
_APT_LINE = re.compile(r"^(\S+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: .*\])?\s*$")


def parse_apt(text: str) -> tuple[int, int]:
    """(total upgradable, security upgradable) from ``apt list --upgradable``.

    The 'Listing...' header is skipped; lines that do not match the entry
    shape are garbage and ignored. An entry is a security update when any
    of its suites names a security pocket (bookworm-security,
    jammy-security, ...).
    """
    total = security = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Listing"):
            continue
        m = _APT_LINE.match(line)
        if m is None:
            continue
        total += 1
        if any("security" in suite for suite in m.group(2).split(",")):
            security += 1
    return total, security


def check_patches(ctx: Context) -> CheckOutcome:
    outcome = CheckOutcome()
    hosts = _ssh_hosts(ctx, "patches", outcome)
    ssh = ctx.ssh
    if ssh is None:
        return outcome

    def one(host: str) -> CheckOutcome:
        part = CheckOutcome()
        display = ctx.display_name(host)
        try:
            out = ssh.run(host, "patches")
        except (SshError, SecretError) as e:
            part.coverage.append(Coverage("patches", host, str(e), display))
            return part
        if out.returncode != 0:
            # apt missing or not a Debian-family host: unknown, not a failure.
            part.coverage.append(
                Coverage(
                    "patches",
                    host,
                    "apt is not available on this host (not a Debian-family system?); "
                    "patch status unknown",
                    display,
                )
            )
            return part
        total, security = parse_apt(out.stdout.decode("utf-8", errors="replace"))
        part.evaluations.append(
            Evaluation(
                "patches",
                host,
                "security-updates",
                Severity.WARN if security > 0 else None,
                {"security": security, "upgradable": total},
                display,
            )
        )
        return part

    merged = _run_ssh_hosts(ctx, hosts, one)
    outcome.evaluations.extend(merged.evaluations)
    outcome.coverage.extend(merged.coverage)
    return outcome


# --- backup -------------------------------------------------------------------


def check_backup(ctx: Context) -> CheckOutcome:
    """v1 is expectation-only, and honest about it.

    No collected data source records backup jobs or their results (the
    Proxmox connector stores guests and storages, not backups), so there
    is no freshness to measure and this check never fabricates one. When
    the profile claims backups exist, the standing result is a coverage
    gap — visible in every run and digest — not a per-host alarm.
    """
    outcome = CheckOutcome()
    exists = ctx.profile.backup.exists
    if exists.known and exists.value is True:
        outcome.coverage.append(
            Coverage(
                "backup",
                "profile",
                "the profile says backups exist, but no collected data can verify "
                "backup freshness yet (backup jobs are not collected in v1); "
                "backup status is unverified",
                "backups",
            )
        )
    elif not exists.known and exists.value == UNKNOWN:
        outcome.coverage.append(
            Coverage(
                "backup",
                "profile",
                "the profile does not say whether backups exist, so backup "
                "freshness is not checked",
                "backups",
            )
        )
    # exists is False or NOT_APPLICABLE: nothing claimed, nothing to verify.
    return outcome


# --- dns ----------------------------------------------------------------------

MAX_DNS_NAMES = 256


def dns_expectations(ctx: Context) -> dict[str, set[str]]:
    """name -> expected IPs (empty set: no expectation, observe only)."""
    names: dict[str, set[str]] = {}
    latest = ctx.inventory.latest()
    if latest is not None:
        for s in ctx.inventory.sightings(latest.id):
            if s.hostname:
                names.setdefault(s.hostname, set()).add(s.ip)
    for domain in ctx.profile.network.domains:
        if domain.name.known:
            names.setdefault(str(domain.name.value), set())
    for domain in ctx.inventory.latest_npm_domains():
        names.setdefault(domain, set())
    return names


def check_dns(ctx: Context) -> CheckOutcome:
    outcome = CheckOutcome()
    if ctx.resolver is None:
        outcome.coverage.append(Coverage("dns", "-", "no DNS resolver configured"))
        return outcome
    names = dns_expectations(ctx)
    to_resolve: list[str] = []
    for name in sorted(names):
        expected = names[name]
        if expected and all(not ctx.allowed(ip) for ip in expected):
            outcome.coverage.append(
                Coverage(
                    "dns",
                    name,
                    "belongs to an off-limits or out-of-scope address; not resolved",
                    name,
                )
            )
            continue
        to_resolve.append(name)
    if len(to_resolve) > MAX_DNS_NAMES:
        outcome.coverage.append(
            Coverage(
                "dns",
                "-",
                f"{len(to_resolve) - MAX_DNS_NAMES} name(s) not resolved: "
                f"the per-run cap is {MAX_DNS_NAMES}",
            )
        )
        to_resolve = to_resolve[:MAX_DNS_NAMES]
    results = ctx.resolver.resolve_all(to_resolve)
    for name in to_resolve:
        expected = sorted(names[name])
        result = results.get(name)
        if result is None or isinstance(result, ResolutionError):
            detail = {
                "name": name,
                "error": str(result) if result is not None else "no answer",
                "expected": expected,
            }
            outcome.evaluations.append(
                Evaluation("dns", name, "resolution", Severity.WARN, detail, name)
            )
        elif expected and not set(expected) & set(result):
            detail = {"name": name, "resolved": list(result), "expected": expected}
            outcome.evaluations.append(
                Evaluation("dns", name, "resolution", Severity.WARN, detail, name)
            )
        else:
            detail = {"name": name, "resolved": list(result), "expected": expected}
            outcome.evaluations.append(Evaluation("dns", name, "resolution", None, detail, name))
    return outcome


# --- dhcp ---------------------------------------------------------------------


def check_dhcp(ctx: Context) -> CheckOutcome:
    """Inventory only: MAC conflicts between the last two sweeps, and how
    full the latest sweep's range is. No network traffic at all."""
    outcome = CheckOutcome()
    sweeps = ctx.inventory.sweeps()
    if not sweeps:
        outcome.coverage.append(
            Coverage("dhcp", "-", "no sweeps yet; DHCP checks need discovery data")
        )
        return outcome
    latest = sweeps[-1]
    if latest.probed > 0:
        percent = round(100.0 * latest.up / latest.probed, 1)
        severity = Severity.WARN if percent >= ctx.thresholds.dhcp_pool_warn_percent else None
        outcome.evaluations.append(
            Evaluation(
                "dhcp",
                latest.target,
                "pool-usage",
                severity,
                {
                    "kind": "pool-usage",
                    "up": latest.up,
                    "probed": latest.probed,
                    "percent": percent,
                },
                latest.target,
            )
        )
    if len(sweeps) < 2:
        outcome.coverage.append(
            Coverage(
                "dhcp",
                latest.target,
                "only one sweep so far; the MAC-conflict check needs two",
            )
        )
        return outcome
    prev, current = sweeps[-2], sweeps[-1]
    prev_map = {s.ip: s for s in ctx.inventory.sightings(prev.id)}
    cur_map = {s.ip: s for s in ctx.inventory.sightings(current.id)}
    for ip in sorted(set(prev_map) & set(cur_map), key=lambda x: int(ipaddress.ip_address(x))):
        a, b = prev_map[ip], cur_map[ip]
        if not a.mac or not b.mac:
            continue  # cannot confirm or clear a conflict without both MACs
        conflict = a.mac.lower() != b.mac.lower()
        outcome.evaluations.append(
            Evaluation(
                "dhcp",
                ip,
                "mac-conflict",
                Severity.WARN if conflict else None,
                {
                    "kind": "mac-conflict",
                    "mac_a": a.mac,
                    "mac_b": b.mac,
                    "sweeps": [prev.id, current.id],
                },
                ctx.display_name(ip),
            )
        )
    return outcome


CHECK_FUNCS: dict[str, Callable[[Context], CheckOutcome]] = {
    "cert": check_cert,
    "disk": check_disk,
    "patches": check_patches,
    "backup": check_backup,
    "dns": check_dns,
    "dhcp": check_dhcp,
    "uptime": check_uptime,
}
