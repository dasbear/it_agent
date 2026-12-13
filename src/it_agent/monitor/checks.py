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
* Thread pools never touch sqlite-backed state. ``ctx.display_name``,
  ``ctx.store`` and ``ctx.inventory`` are backed by sqlite connections
  owned by the calling thread (sqlite3 objects are thread-bound and
  raise ProgrammingError from any other thread), so anything a worker
  needs from them is resolved on the calling thread before dispatch and
  handed over as plain data. Workers get strings, numbers and records —
  never the Context's state accessors.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime

from it_agent.connectors.ssh import SshCollector, SshError, SshOutput
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import (
    Inventory,
    PveBackupJobRecord,
    PveBackupRecord,
    PveCollectionRecord,
    PveGuestRecord,
    PveStorageRecord,
)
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
    ctx: Context, hosts: tuple[str, ...], fn: Callable[[str, str], CheckOutcome]
) -> CheckOutcome:
    """Run ``fn(host, display)`` over hosts in parallel, merging in host order.

    Per-host outcomes are merged in the (sorted) input order, not completion
    order, so a run's output is deterministic even though probing is not.

    Display names are resolved here, on the calling thread, before any
    worker starts: display_name reads the profile/inventory (sqlite,
    thread-bound), so a worker must never call it — it receives the
    resolved name as plain data instead.
    """
    merged = CheckOutcome()
    if not hosts:
        return merged
    displays = {h: ctx.display_name(h) for h in hosts}
    if len(hosts) == 1:
        parts = [fn(hosts[0], displays[hosts[0]])]
    else:
        with ThreadPoolExecutor(max_workers=SSH_WORKERS) as pool:
            parts = list(pool.map(lambda h: fn(h, displays[h]), hosts))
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
    # Display name for the connect address, resolved by cert_targets on
    # the calling thread: probes run on pool workers, and display_name
    # reads sqlite state those workers must never touch.
    display: str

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
                    t = CertTarget(s.ip, port, s.hostname or s.ip, ctx.display_name(s.ip))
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
            t = CertTarget(npm_target, 443, domain, ctx.display_name(npm_target))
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
        # Worker thread: plain data only (the target's own fields, the
        # prober, thresholds, now). No ctx.display_name / store /
        # inventory here — they are sqlite-backed and thread-bound.
        one = CheckOutcome()
        try:
            info = prober.fetch(t.connect, t.port, t.server_name, TLS_TIMEOUT)
        except TlsError as e:
            one.coverage.append(Coverage("cert", t.connect, str(e), t.display))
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
        display = t.server_name if t.server_name != t.connect else t.display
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

    # Previous uptimes are read here, on the calling thread: the store
    # and the inventory are sqlite-backed and thread-bound, so the pool
    # workers below receive the values as plain data, never the accessors.
    previous_by_host: dict[str, int | None] = {}
    for host in hosts:
        previous = None
        stored = ctx.store.latest_observation("uptime", host, "")
        if stored is not None:
            previous = stored.get("uptime_seconds")
        if previous is None:
            facts = ctx.inventory.latest_host_facts(host)
            if facts is not None:
                previous = facts.uptime_seconds
        previous_by_host[host] = previous

    def one(host: str, display: str) -> CheckOutcome:
        part = CheckOutcome()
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
        previous = previous_by_host[host]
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

        def one(host: str, display: str) -> CheckOutcome:
            part = CheckOutcome()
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
    _disk_proxmox(ctx, outcome)
    return outcome


def _disk_severity(percent: float, th: Thresholds) -> Severity | None:
    if percent >= th.disk_crit_percent:
        return Severity.CRIT
    if percent >= th.disk_warn_percent:
        return Severity.WARN
    return None


def _disk_proxmox(ctx: Context, outcome: CheckOutcome) -> None:
    """Proxmox storage usage, from the usage stored per storage.

    Node-local storages are evaluated per node (subject ``node/storage``).
    Cluster-shared storages (any node in the collection records
    ``shared=True``) are evaluated once per run, keyed by storage name
    (subject ``storage``), so a shared mount across several nodes produces
    one finding rather than one per node. When nodes report slightly
    different fullness for the same shared storage (e.g. CIFS reporting),
    the maximum reported percentage is used — the conservative reading so
    fullness is never under-reported.

    A storage without recorded usage — its status read failed, or the
    collection predates usage collection — is coverage, never a finding;
    when no storage of a target has usage at all, the standing note says
    so, as it did before usage was collected. A total of zero is not a
    measurement either (a status read that reports no capacity cannot
    judge fullness).
    """
    for target in ctx.inventory.proxmox_targets():
        record = ctx.inventory.latest_proxmox_facts(target)
        if record is None:
            continue
        display = ctx.display_name(target)
        missing: list[str] = []
        evaluated_any = False
        by_storage: dict[str, list[PveStorageRecord]] = {}
        for s in record.storages:
            by_storage.setdefault(s.storage, []).append(s)
        for storage_name in sorted(by_storage):
            entries = by_storage[storage_name]
            if any(e.shared for e in entries):
                measured: list[tuple[float, float, PveStorageRecord]] = [
                    (round(100.0 * e.used / e.total, 1), e.used / e.total, e)
                    for e in entries
                    if e.used is not None and e.total is not None and e.total > 0
                ]
                if not measured:
                    missing.append(storage_name)
                    continue
                # Conservative choice: nodes mounting the same shared storage
                # (e.g. CIFS/NFS) can report slightly different usage figures;
                # take the maximum reported percentage so fullness is never
                # under-reported.
                percent, _ratio, chosen = max(
                    measured, key=lambda item: (item[0], item[1], item[2].node)
                )
                evaluated_any = True
                outcome.evaluations.append(
                    Evaluation(
                        "disk",
                        target,
                        storage_name,
                        _disk_severity(percent, ctx.thresholds),
                        {
                            "kind": "proxmox-storage",
                            "shared": True,
                            "storage": storage_name,
                            "nodes": sorted({e.node for e in entries}),
                            "percent": percent,
                            "used": chosen.used,
                            "total": chosen.total,
                            "avail": chosen.avail,
                        },
                        display,
                    )
                )
                continue
            for s in entries:
                if s.used is None or s.total is None or s.total <= 0:
                    missing.append(f"{s.node}/{s.storage}")
                    continue
                percent = round(100.0 * s.used / s.total, 1)
                evaluated_any = True
                outcome.evaluations.append(
                    Evaluation(
                        "disk",
                        target,
                        f"{s.node}/{s.storage}",
                        _disk_severity(percent, ctx.thresholds),
                        {
                            "kind": "proxmox-storage",
                            "node": s.node,
                            "storage": s.storage,
                            "percent": percent,
                            "used": s.used,
                            "total": s.total,
                            "avail": s.avail,
                        },
                        display,
                    )
                )
        if not record.storages or not evaluated_any:
            outcome.coverage.append(
                Coverage(
                    "disk",
                    target,
                    "Proxmox storage usage is not checked: the stored Proxmox facts "
                    "do not include used/total per storage",
                    display,
                )
            )
        elif missing:
            outcome.coverage.append(
                Coverage(
                    "disk",
                    target,
                    "Proxmox storage usage is not recorded for: " + ", ".join(missing),
                    display,
                )
            )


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

    def one(host: str, display: str) -> CheckOutcome:
        part = CheckOutcome()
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


def _backup_profile_gap(ctx: Context, outcome: CheckOutcome) -> None:
    """The standing gap for when no Proxmox data exists at all.

    Kept exactly as the original v1 behaved: when the profile claims
    backups exist, the standing result is a coverage gap — visible in
    every run and digest — not a per-host alarm, and never a
    fabricated freshness.
    """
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


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat(timespec="seconds")


def _parse_ts(raw: str | None) -> datetime | None:
    """An inventory timestamp as an aware datetime, or None.

    A timestamp that will not parse (or carries no timezone) is not an
    age signal at all — callers treat None as "unknown", never as
    "brand new" or "ancient".
    """
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _job_covers(job: PveBackupJobRecord, vmid: int) -> bool:
    """An enabled job covers a guest when it takes all guests or lists it."""
    return job.enabled and (job.all_guests or vmid in job.vmids)


def _backup_guest(
    ctx: Context,
    target: str,
    record: PveCollectionRecord,
    guest: PveGuestRecord,
    archives: list[PveBackupRecord],
    first_seen: dict[tuple[str, int, str], str],
    display: str,
    outcome: CheckOutcome,
) -> None:
    th = ctx.thresholds
    now = ctx.now
    now_epoch = now.timestamp()
    name = guest.name or f"VMID {guest.vmid}"
    detail: dict = {
        "guest": name,
        "vmid": guest.vmid,
        "node": guest.node,
        "type": guest.type,
    }
    subject = f"vmid-{guest.vmid}"
    if archives:
        future = [b for b in archives if b.ctime > now_epoch]
        past = [b for b in archives if b.ctime <= now_epoch]
        if future:
            detail["clock_skew"] = {
                "future_archives": len(future),
                "newest_future_archive": _iso(max(b.ctime for b in future)),
            }
        if not past:
            # Every archive is dated in the future: the clock that
            # stamped them cannot be trusted, so neither can freshness.
            detail["kind"] = "clock-skew"
            outcome.evaluations.append(
                Evaluation("backup", target, subject, Severity.WARN, detail, display)
            )
            return
        newest = max(past, key=lambda b: b.ctime)
        age_seconds = int(now_epoch - newest.ctime)
        age_hours = age_seconds / 3600.0
        detail.update(
            {
                "kind": "freshness",
                "archives": len(archives),
                "last_backup": _iso(newest.ctime),
                "last_backup_volid": newest.volid,
                "age_seconds": age_seconds,
                "age_hours": round(age_hours, 1),
                "warn_hours": th.backup_warn_hours,
                "crit_hours": th.backup_crit_hours,
            }
        )
        if age_hours >= th.backup_crit_hours:
            severity: Severity | None = Severity.CRIT
        elif age_hours >= th.backup_warn_hours:
            severity = Severity.WARN
        else:
            severity = None
        outcome.evaluations.append(Evaluation("backup", target, subject, severity, detail, display))
        return
    # No archives at all for this guest.
    seen_raw = first_seen.get((guest.node, guest.vmid, guest.type))
    seen_at = _parse_ts(seen_raw)
    age_hours = (now - seen_at).total_seconds() / 3600.0 if seen_at is not None else None
    detail.update(
        {
            "kind": "no-backup",
            "archives": 0,
            "first_seen": seen_raw,
            "guest_age_hours": round(age_hours, 1) if age_hours is not None else None,
            "covered_by_job": any(_job_covers(j, guest.vmid) for j in record.backup_jobs),
            "warn_hours": th.backup_warn_hours,
        }
    )
    # Grace: a guest younger than the warn window may simply not have
    # reached its first scheduled backup yet, so it is observed, not
    # flagged. With no age signal at all there is no basis for grace —
    # warn, rather than silently pass a guest that may never have been
    # backed up.
    severity = Severity.WARN if age_hours is None or age_hours >= th.backup_warn_hours else None
    outcome.evaluations.append(Evaluation("backup", target, subject, severity, detail, display))


# The connector labels a failed archive listing with the cleaned
# node/storage names, in the same shape the storage records carry:
# "storage_content (pve/nas): http 500".
_STORAGE_CONTENT_FAILURE = re.compile(r"^storage_content \(([^/()]+)/([^/()]+)\)")


def _backup_target(ctx: Context, target: str, outcome: CheckOutcome) -> None:
    record = ctx.inventory.latest_proxmox_facts(target)
    if record is None:
        return
    display = ctx.display_name(target)
    if not record.backup_data:
        # The latest collection predates backup collection: its empty
        # backup lists mean "not looked", and must not be read as
        # "looked, and there was nothing".
        outcome.coverage.append(
            Coverage(
                "backup",
                target,
                "the latest Proxmox collection for this target predates backup "
                "collection, so backup status is unverified; re-run the Proxmox "
                "collection to enable backup checks",
                display,
            )
        )
        return
    # Partition the archive-listing failures by the failed storage's
    # status in this same collection. A failure confined to INACTIVE
    # storages does not block the verdict: an inactive storage's
    # archives are not restorable right now anyway, so the newest
    # accessible backup is the honest freshness measure, and the gap
    # is noted per storage below. A failure on an active storage, on
    # one whose status is unknown, or a failed storage list for a node
    # (node_storage — what storages that node has is then unknown)
    # blocks as before: the newest archive might be sitting exactly
    # where we could not look.
    listing_failures = [
        f for f in record.failures if f.startswith(("storage_content", "node_storage"))
    ]
    if listing_failures:
        status_by_storage = {(s.node, s.storage): s.status for s in record.storages}
        inactive_failed: list[str] = []
        blocked = False
        for failure in listing_failures:
            m = _STORAGE_CONTENT_FAILURE.match(failure)
            if m is None:
                blocked = True
                continue
            label = f"{m.group(1)}/{m.group(2)}"
            if status_by_storage.get((m.group(1), m.group(2))) != "inactive":
                blocked = True
            elif label not in inactive_failed:
                inactive_failed.append(label)
        if blocked:
            outcome.coverage.append(
                Coverage(
                    "backup",
                    target,
                    "the backup archive listing for this target is incomplete (part "
                    "of the collection failed); backup freshness is not evaluated",
                    display,
                )
            )
            return
        for label in inactive_failed:
            outcome.coverage.append(
                Coverage(
                    "backup",
                    target,
                    f"backup archives on inactive storage {label} could not be "
                    "listed; freshness is evaluated from the remaining storages",
                    display,
                )
            )
    jobs_failed = any(f.startswith("backup_jobs") for f in record.failures)
    if jobs_failed:
        outcome.coverage.append(
            Coverage(
                "backup",
                target,
                "backup job definitions could not be collected for this target; "
                "the scheduled-jobs evaluation is skipped",
                display,
            )
        )
    guests = [g for g in record.guests if not g.template]
    first_seen = ctx.inventory.proxmox_guest_first_seen(target)
    archives_by_vmid: dict[int, list[PveBackupRecord]] = {}
    for b in record.backups:
        if b.vmid is not None:
            archives_by_vmid.setdefault(b.vmid, []).append(b)
    for guest in guests:
        _backup_guest(
            ctx,
            target,
            record,
            guest,
            archives_by_vmid.get(guest.vmid, []),
            first_seen,
            display,
            outcome,
        )
    # Archives for a VMID no current guest has are history, not a
    # problem: an observation, never a finding.
    known_vmids = {g.vmid for g in record.guests}
    for vmid in sorted(archives_by_vmid):
        if vmid in known_vmids:
            continue
        archs = archives_by_vmid[vmid]
        outcome.evaluations.append(
            Evaluation(
                "backup",
                target,
                f"orphaned-vmid-{vmid}",
                None,
                {
                    "kind": "orphaned-archives",
                    "vmid": vmid,
                    "archives": len(archs),
                    "newest_archive": _iso(max(a.ctime for a in archs)),
                },
                display,
            )
        )
    if not jobs_failed:
        enabled = [j for j in record.backup_jobs if j.enabled]
        severity = Severity.WARN if guests and not enabled else None
        outcome.evaluations.append(
            Evaluation(
                "backup",
                target,
                "backup-jobs",
                severity,
                {
                    "kind": "no-scheduled-jobs" if severity else "jobs-ok",
                    "jobs_defined": len(record.backup_jobs),
                    "jobs_enabled": len(enabled),
                    "guests": len(guests),
                },
                display,
            )
        )


def check_backup(ctx: Context) -> CheckOutcome:
    """Backup freshness, measured from collected Proxmox data.

    Per target (a Proxmox API endpoint), from its latest collection:

    * Each non-template guest is judged by the newest backup archive
      carrying its VMID, across all storages: at or past
      ``backup_warn_hours`` old it warns, at or past
      ``backup_crit_hours`` it is critical.
    * Archives dated in the future are clock skew, not freshness: they
      are recorded in the detail and excluded, freshness is judged by
      the newest archive that is not future-dated, and a guest with
      *only* future-dated archives warns — its freshness cannot be
      verified at all.
    * A guest with no archives warns once it has been in the inventory
      longer than ``backup_warn_hours`` (the grace window for a new
      guest's first scheduled backup), measured from the earliest
      collection that recorded it. With no age signal, it warns: no
      basis for grace.
    * No enabled backup job while guests exist is one cluster-level
      warning (subject ``backup-jobs``), whether the jobs are missing
      entirely or all disabled.
    * Templates need no backups and are excluded; archives whose VMID
      belongs to no current guest are observations only.

    Partial data is partitioned by storage status: archive-listing
    failures confined to storages the same collection recorded as
    inactive do not block the verdict — an inactive storage's archives
    are not restorable right now anyway, so freshness is judged from
    the successfully listed storages and the gap is noted per storage.
    A listing failure on an active storage, on one whose status is
    unknown, or a failed storage list for a node (what storages it has
    is then unknown) blocks freshness for the target: coverage, never
    a guess. Collections that predate backup collection degrade to
    coverage the same way. With no Proxmox data at all, the original
    standing profile gap is reported instead.
    """
    outcome = CheckOutcome()
    targets = ctx.inventory.proxmox_targets()
    if not targets:
        _backup_profile_gap(ctx, outcome)
        return outcome
    for target in targets:
        _backup_target(ctx, target, outcome)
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
