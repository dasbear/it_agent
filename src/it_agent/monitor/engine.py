"""The monitor engine: one run = collect evaluations, apply dedupe, report.

The engine is deliberately boring about safety:

* Every address it might probe is re-checked against the scope and the
  profile's off-limits list here, even though the gate already checked the
  run as a whole — the same defence in depth the sweep uses.
* A check that raises is recorded as coverage for that check, never as a
  failed run: one broken check must not silence the other five.
* Duplicate fingerprints inside one run (the same host reached via two
  sources) collapse to the worst severity before dedupe sees them.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from it_agent.connectors.ssh import SshCollector
from it_agent.discovery.exclusions import Exclusions
from it_agent.discovery.inventory import Inventory
from it_agent.monitor import checks as checks_mod
from it_agent.monitor.config import Thresholds
from it_agent.monitor.model import Coverage, Evaluation, FindingRecord, Severity, Transition
from it_agent.monitor.resolve import Resolver
from it_agent.monitor.store import MonitorStore
from it_agent.monitor.tls import TlsProber
from it_agent.profile import Profile
from it_agent.scope import Scope
from it_agent.secrets import SecretError

SSH_CHECKS: tuple[str, ...] = ("disk", "patches", "uptime")


@dataclass
class RunReport:
    run_id: int
    ts: str
    checks: tuple[str, ...]
    transitions: list[Transition] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)
    stale: list[FindingRecord] = field(default_factory=list)
    active_counts: dict[Severity, int] = field(default_factory=dict)
    evaluated: int = 0
    ssh_ok_hosts: tuple[str, ...] = ()

    @property
    def has_critical(self) -> bool:
        return self.active_counts.get(Severity.CRIT, 0) > 0

    @property
    def exit_code(self) -> int:
        """0 = no critical findings active, 2 = at least one critical active."""
        return 2 if self.has_critical else 0


def _ip_key(ip: str) -> tuple[int, object]:
    try:
        return (0, int(ipaddress.ip_address(ip)))
    except ValueError:
        return (1, ip)


class MonitorEngine:
    def __init__(
        self,
        *,
        inventory: Inventory,
        store: MonitorStore,
        profile: Profile,
        scope: Scope,
        exclusions: Exclusions,
        thresholds: Thresholds,
        actor: str,
        tls_prober: TlsProber | None = None,
        ssh_collector: SshCollector | None = None,
        resolver: Resolver | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ):
        self._inv = inventory
        self._store = store
        self._profile = profile
        self._scope = scope
        self._exclusions = exclusions
        self._thresholds = thresholds
        self._actor = actor
        self._tls = tls_prober
        self._ssh_collector = ssh_collector
        self._resolver = resolver
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    # -- target hygiene -------------------------------------------------------

    def _allowed(self, ip: str) -> bool:
        """In scope and not off-limits. Non-IP targets pass the scope check only."""
        if not self._scope.allows(ip):
            return False
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return True  # a name, not an address: exclusions are address-based
        return not self._exclusions.covers(ip)

    def display_name(self, ip: str) -> str:
        """Profile name, then the recorded hostname, then the address itself."""
        for h in self._profile.systems.hosts:
            if h.address.known and str(h.address.value) == ip:
                return h.id
        for d in self._profile.network.devices:
            if d.address.known and str(d.address.value) == ip:
                return d.id
        sighting = self._inv.latest_sighting(ip)
        if sighting is not None and sighting.hostname:
            return sighting.hostname
        facts = self._inv.latest_host_facts(ip)
        if facts is not None and facts.hostname:
            return facts.hostname
        return ip

    def _ssh_targets(self) -> tuple[str, ...]:
        ips: set[str] = set()
        latest = self._inv.latest()
        if latest is not None:
            for s in self._inv.sightings(latest.id):
                if 22 in s.ports:
                    ips.add(s.ip)
        for h in self._profile.systems.hosts:
            if h.address.known:
                ips.add(str(h.address.value))
        for d in self._profile.network.devices:
            if d.address.known:
                ips.add(str(d.address.value))
        return tuple(sorted((ip for ip in ips if self._allowed(ip)), key=_ip_key))

    # -- the run ---------------------------------------------------------------

    def run(
        self,
        checks: tuple[str, ...],
        *,
        reason: str,
        ssh_user: str | None = None,
        ssh_identity: str | None = None,
    ) -> RunReport:
        now = self._now_fn()
        ts = now.isoformat(timespec="seconds")
        run_id = self._store.start_run(ts=ts, actor=self._actor, reason=reason, checks=checks)

        coverage: list[Coverage] = []
        ssh_access: checks_mod.SshAccess | None = None
        ssh_targets: tuple[str, ...] = ()
        ssh_note = ""
        want_ssh = [c for c in checks if c in SSH_CHECKS]
        if want_ssh:
            ssh_targets = self._ssh_targets()
            if self._ssh_collector is None or not ssh_user or not ssh_identity:
                ssh_note = "SSH is not configured for this run (pass --ssh-user and --ssh-identity)"
            elif self._exclusions.unresolved:
                ssh_note = (
                    "off-limits entries could not be mapped to addresses: "
                    + "; ".join(self._exclusions.unresolved)
                    + "; SSH checks skipped rather than risk connecting to one"
                )
            else:
                try:
                    identity_file = self._ssh_collector.resolve_identity(ssh_identity)
                    ssh_access = checks_mod.SshAccess(self._ssh_collector, ssh_user, identity_file)
                except SecretError as e:
                    ssh_note = str(e)

        ctx = checks_mod.Context(
            inventory=self._inv,
            store=self._store,
            profile=self._profile,
            scope=self._scope,
            exclusions=self._exclusions,
            thresholds=self._thresholds,
            now=now,
            display_name=self.display_name,
            tls_prober=self._tls,
            resolver=self._resolver,
            ssh=ssh_access,
            ssh_targets=ssh_targets,
            ssh_note=ssh_note,
            allowed=self._allowed,
        )

        evaluations: list[Evaluation] = []
        for name in checks:
            fn = checks_mod.CHECK_FUNCS.get(name)
            if fn is None:
                coverage.append(Coverage(name, "-", f"unknown check {name!r}"))
                continue
            try:
                outcome = fn(ctx)
            except Exception as e:  # noqa: BLE001 - one broken check must not silence the rest
                coverage.append(
                    Coverage(name, "-", f"check failed unexpectedly: {type(e).__name__}")
                )
                continue
            evaluations.extend(outcome.evaluations)
            coverage.extend(outcome.coverage)

        evaluations = _collapse(evaluations)
        transitions = self._store.apply_evaluations(run_id, ts, evaluations)
        self._store.record_coverage(run_id, ts, coverage)

        evaluated_fps = {(e.check, e.target, e.subject) for e in evaluations}
        active = self._store.active_findings()
        stale = [
            f
            for f in active
            if f.check in checks and (f.check, f.target, f.subject) not in evaluated_fps
        ]
        counts: dict[Severity, int] = {}
        for f in active:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        ssh_ok_hosts = tuple(
            sorted(
                {
                    ev.target
                    for ev in evaluations
                    if ev.check in SSH_CHECKS
                    and not (ev.check == "disk" and ev.detail.get("kind") == "proxmox-storage")
                },
                key=_ip_key,
            )
        )
        return RunReport(
            run_id=run_id,
            ts=ts,
            checks=checks,
            transitions=transitions,
            coverage=coverage,
            stale=stale,
            active_counts=counts,
            evaluated=len(evaluations),
            ssh_ok_hosts=ssh_ok_hosts,
        )


def _collapse(evaluations: list[Evaluation]) -> list[Evaluation]:
    """One entry per fingerprint, worst severity wins (None is lowest)."""
    best: dict[tuple[str, str, str], Evaluation] = {}
    for ev in evaluations:
        key = (ev.check, ev.target, ev.subject)
        current = best.get(key)
        if current is None:
            best[key] = ev
            continue
        cur_rank = current.severity.rank if current.severity else -1
        new_rank = ev.severity.rank if ev.severity else -1
        if new_rank > cur_rank:
            best[key] = ev
    return [best[k] for k in sorted(best)]
