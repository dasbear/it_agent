"""Command line interface.

Exit codes: 0 ok, 1 error or failed verification, 2 usage, 3 denied by the gate,
4 tool raised an error.

Anyone who can run this CLI is "the operator": ``--approved-by`` is a plain
name, not authentication. Real approval flows arrive with runbooks (Phase 4).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.connectors.npm import NpmCollector
from it_agent.connectors.proxmox import PveCollector, SystemPveTransport
from it_agent.connectors.ssh import SshCollector, SystemSshRunner
from it_agent.connectors.tools import connector_registry
from it_agent.connectors.unifi import UnifiCollector
from it_agent.connectors.web import UrllibRunner
from it_agent.discovery import (
    Exclusions,
    Inventory,
    drift_between,
    drift_findings_for_report,
    latest_drift,
    reconcile,
)
from it_agent.discovery.probe import SystemProber
from it_agent.discovery.tools import discovery_registry
from it_agent.enroll import (
    CandidateHost,
    EnrollWizard,
    ScopeEnrollWizard,
    SystemEnrollOps,
    enroll_registry,
)
from it_agent.gate import Gate
from it_agent.interview import Interview, InterviewState
from it_agent.interview.session import run_session
from it_agent.killswitch import KillSwitch
from it_agent.monitor import MonitorConfigError, MonitorEngine, MonitorStore, load_thresholds
from it_agent.monitor.checks import CHECKS as MONITOR_CHECKS
from it_agent.monitor.render import render_digest, render_findings, render_run
from it_agent.monitor.resolve import SystemResolver
from it_agent.monitor.tls import SystemTlsProber
from it_agent.monitor.tools import monitor_registry
from it_agent.profile import Profile, ProfileError, ProfileStore
from it_agent.report import build_report, render_json, render_text
from it_agent.report.render import clean
from it_agent.runbooks import (
    RunbookEngine,
    RunbookError,
    RunbookRefused,
    RunbookStore,
    load_catalog,
    load_preapproved,
    render_catalog,
    render_execution,
    render_plan,
    render_plan_json,
    render_plans_table,
    render_runbook,
)
from it_agent.scope import Scope, ScopeError, load_scope
from it_agent.secrets import default_secrets
from it_agent.setup import (
    DigestScheduleWizard,
    ScopeSetupWizard,
    SystemScheduleOps,
    SystemScopeOps,
)
from it_agent.tools.builtin import registry

EXIT_OK, EXIT_ERROR, EXIT_DENIED, EXIT_TOOL_ERROR = 0, 1, 3, 4


def _home(arg: str | None) -> Path:
    home = Path(arg or os.environ.get("IT_AGENT_HOME") or Path.home() / ".it-agent")
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    return home


def _operator() -> str:
    return f"cli:{getpass.getuser()}"


def _parse_kv(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        key, sep, value = item.partition("=")
        if not sep or not key:
            raise argparse.ArgumentTypeError(f"--arg expects key=value, got {item!r}")
        out[key] = value
    return out


def _interview(args: argparse.Namespace, home: Path, audit: AuditLog) -> int:
    store = ProfileStore(args.profile or home / "profile")
    state_path = home / "interview.json"
    try:
        if args.status:
            state = (
                InterviewState.from_json(state_path.read_text()) if state_path.exists() else None
            )
            iv = Interview(store.load(), state)
            known, total = iv.profile.completeness()
            nxt = iv.next()
            print(f"profile facts known: {known}/{total}")
            print(f"gaps (asked, left unknown): {len(iv.gaps())}")
            print(f"next question: {nxt.text if nxt else 'none: interview complete'}")
            return EXIT_OK
        res = run_session(store, state_path, audit, _operator(), revisit=args.revisit)
    except (ProfileError, ValueError) as e:
        print(f"interview: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(
        f"{res.answered} answer(s), {res.saved_commits} save(s)"
        + (f", profile at {res.commit[:10]}" if res.commit else "")
        + ("" if res.finished else "; resume with the same command")
    )
    return EXIT_OK


def _discover_sweep(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        exclusions = Exclusions.from_profile(store.load())
    except ProfileError as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    who = _operator()
    if args.backend == "nmap" and ks.engaged():
        # The gate only enforces the kill switch for tier 1+, but a frozen
        # agent does not launch an external scanner either: refuse here,
        # audited, before any runner exists (same rule as discover ssh).
        audit.append(
            actor=who,
            action="net_sweep",
            tier=0,
            target=args.target,
            reason=args.reason,
            result="denied:kill_switch",
            details={"message": "kill switch is engaged", "backend": "nmap"},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    with Inventory(home / "inventory.db") as inv:
        gate = Gate(
            discovery_registry(scope, inv, exclusions, SystemProber(), who),
            scope,
            audit,
            killswitch=ks,
        )
        res = gate.call(
            "net_sweep",
            actor=who,
            target=args.target,
            reason=args.reason,
            ports=args.ports,
            max_hosts=args.max_hosts,
            resolve_names=args.resolve_names,
            allow_unresolved=args.allow_unresolved,
            backend=args.backend,
        )
    if res.ok:
        print(res.value)
        print("next: it-agent discover diff")
        return EXIT_OK
    print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
    if res.outcome == "denied":
        return EXIT_DENIED
    return EXIT_ERROR if res.code == "SweepRefused" else EXIT_TOOL_ERROR


def _discover_ssh(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    who = _operator()
    if ks.engaged():
        # The gate only enforces the kill switch for tier 1+, but a frozen
        # agent does not open new connections either: refuse here, audited,
        # before any transport exists.
        audit.append(
            actor=who,
            action="ssh_collect",
            tier=0,
            target=args.target,
            reason=args.reason,
            result="denied:kill_switch",
            details={"message": "kill switch is engaged"},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    collector = SshCollector(SystemSshRunner(), default_secrets())
    with Inventory(home / "inventory.db") as inv:
        gate = Gate(
            connector_registry(scope, profile, inv, collector, who),
            scope,
            audit,
            killswitch=ks,
        )
        res = gate.call(
            "ssh_collect",
            actor=who,
            target=args.target,
            reason=args.reason,
            user=args.user,
            identity=args.identity,
            port=args.port,
            allow_unresolved=args.allow_unresolved,
        )
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        if res.outcome == "denied":
            return EXIT_DENIED
        return EXIT_ERROR if res.code in ("SshRefused", "SecretError") else EXIT_TOOL_ERROR
    facts = res.value
    if args.format == "json":
        print(
            json.dumps(
                {
                    "target": facts.target,
                    "user": facts.user,
                    "hostname": facts.hostname,
                    "os": facts.os,
                    "kernel": facts.kernel,
                    "arch": facts.arch,
                    "uptime_seconds": facts.uptime_seconds,
                    "failures": list(facts.failures),
                    "truncated": list(facts.truncated),
                    "conflicts": list(facts.conflicts),
                },
                indent=2,
            )
        )
        return EXIT_OK
    uptime = "-"
    if facts.uptime_seconds is not None:
        d, rem = divmod(facts.uptime_seconds, 86400)
        h, rem = divmod(rem, 3600)
        uptime = f"{d}d {h}h {rem // 60}m" if d else f"{h}h {rem // 60}m"
    print(
        f"ssh {facts.target} as {clean(facts.user)}: hostname {clean(facts.hostname or '-')}, "
        f"os {clean(facts.os or '-')}, kernel {clean(facts.kernel or '-')}, "
        f"arch {clean(facts.arch or '-')}, uptime {uptime}"
    )
    if facts.failures:
        print(f"commands failed: {', '.join(facts.failures)}")
    if facts.truncated:
        print(f"output truncated: {', '.join(facts.truncated)}")
    for conflict in facts.conflicts:
        print(f"CONFLICT  {clean(conflict)}")
    print("host facts recorded in the inventory")
    return EXIT_OK


def _discover_proxmox(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    who = _operator()
    if ks.engaged():
        # Mirror discover ssh: the gate only enforces the kill switch for
        # tier 1+, but a frozen agent opens no new connections either.
        audit.append(
            actor=who,
            action="proxmox_collect",
            tier=0,
            target=args.target,
            reason=args.reason,
            result="denied:kill_switch",
            details={"message": "kill switch is engaged"},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    collector = PveCollector(SystemPveTransport(), default_secrets())
    ssh_collector = SshCollector(SystemSshRunner(), default_secrets())
    with Inventory(home / "inventory.db") as inv:
        gate = Gate(
            connector_registry(
                scope, profile, inv, ssh_collector, who, proxmox_collector=collector
            ),
            scope,
            audit,
            killswitch=ks,
        )
        res = gate.call(
            "proxmox_collect",
            actor=who,
            target=args.target,
            reason=args.reason,
            token_id=args.token_id,
            identity=args.identity,
            port=args.port,
            ca_file=args.ca_file or "",
            allow_insecure_tls=args.allow_insecure_tls,
            allow_unresolved=args.allow_unresolved,
        )
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        if res.outcome == "denied":
            return EXIT_DENIED
        return EXIT_ERROR if res.code in ("PveRefused", "SecretError") else EXIT_TOOL_ERROR
    facts = res.value
    if args.format == "json":
        print(
            json.dumps(
                {
                    "target": facts.target,
                    "port": facts.port,
                    "token_id": facts.token_id,
                    "version": facts.version,
                    "tls_insecure": facts.tls_insecure,
                    "nodes": [
                        {
                            "node": n.name,
                            "status": n.status,
                            "cpu": n.cpu,
                            "maxcpu": n.maxcpu,
                            "mem": n.mem,
                            "maxmem": n.maxmem,
                            "uptime": n.uptime,
                        }
                        for n in facts.nodes
                    ],
                    "guests": [
                        {
                            "node": g.node,
                            "vmid": g.vmid,
                            "type": g.type,
                            "name": g.name,
                            "status": g.status,
                            "template": g.template,
                        }
                        for g in facts.guests
                    ],
                    "storages": [
                        {
                            "node": s.node,
                            "storage": s.storage,
                            "type": s.type,
                            "status": s.status,
                            "used": s.used,
                            "total": s.total,
                            "avail": s.avail,
                        }
                        for s in facts.storages
                    ],
                    "backups": [
                        {
                            "node": b.node,
                            "storage": b.storage,
                            "volid": b.volid,
                            "vmid": b.vmid,
                            "ctime": b.ctime,
                            "size": b.size,
                        }
                        for b in facts.backups
                    ],
                    "backup_jobs": [
                        {
                            "id": j.id,
                            "enabled": j.enabled,
                            "schedule": j.schedule,
                            "storage": j.storage,
                            "all_guests": j.all_guests,
                            "vmids": list(j.vmids),
                            "mode": j.mode,
                        }
                        for j in facts.backup_jobs
                    ],
                    "backup_data": facts.backup_data,
                    "failures": list(facts.failures),
                    "truncated": list(facts.truncated),
                    "conflicts": list(facts.conflicts),
                },
                indent=2,
            )
        )
        return EXIT_OK
    if facts.tls_insecure:
        print(
            "WARNING: TLS verification is DISABLED for this connection "
            "(--allow-insecure-tls); the API token could be intercepted"
        )
    print(
        f"proxmox {facts.target}: version {clean(facts.version or '-')}, "
        f"{len(facts.nodes)} node(s), {len(facts.guests)} guest(s), "
        f"{len(facts.storages)} storage(s), "
        f"{len(facts.backups)} backup archive(s), {len(facts.backup_jobs)} backup job(s)"
    )
    for n in facts.nodes:
        print(f"node {clean(n.name)}  status {clean(n.status or '-')}")
    for g in facts.guests:
        print(
            f"guest {g.type}/{g.vmid}  {clean(g.name or '-')}  "
            f"on {clean(g.node)}  ({clean(g.status or '-')})"
        )
    for s in facts.storages:
        print(
            f"storage {clean(s.storage)}  on {clean(s.node)}  "
            f"type {clean(s.type or '-')}  ({clean(s.status or '-')})"
        )
    if facts.failures:
        print(f"endpoints failed: {'; '.join(facts.failures)}")
    if facts.truncated:
        print(f"responses too large: {', '.join(facts.truncated)}")
    for conflict in facts.conflicts:
        print(f"CONFLICT  {clean(conflict)}")
    print("proxmox facts recorded in the inventory")
    return EXIT_OK


def _kill_switch_refusal(
    args: argparse.Namespace, audit: AuditLog, ks: KillSwitch, action: str
) -> int | None:
    """Refuse a connector run while the kill switch is engaged.

    The gate only enforces the kill switch for tier 1+, but a frozen agent
    does not open new connections either: refuse here, audited, before any
    transport exists. Returns the exit code, or None to carry on.
    """
    if not ks.engaged():
        return None
    audit.append(
        actor=_operator(),
        action=action,
        tier=0,
        target=args.target,
        reason=args.reason,
        result="denied:kill_switch",
        details={"message": "kill switch is engaged"},
    )
    print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
    return EXIT_DENIED


def _discover_unifi(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    who = _operator()
    refused = _kill_switch_refusal(args, audit, ks, "unifi_collect")
    if refused is not None:
        return refused
    if args.allow_insecure_tls:
        print(
            "WARNING: TLS verification is DISABLED for this UniFi connection "
            "(--allow-insecure-tls); the password and session could be intercepted",
            file=sys.stderr,
        )
    collector = UnifiCollector(UrllibRunner(), default_secrets())
    with Inventory(home / "inventory.db") as inv:
        gate = Gate(
            connector_registry(scope, profile, inv, None, who, unifi_collector=collector),
            scope,
            audit,
            killswitch=ks,
        )
        res = gate.call(
            "unifi_collect",
            actor=who,
            target=args.target,
            reason=args.reason,
            user=args.user,
            identity=args.identity,
            port=args.port,
            site=args.site,
            ca_file=args.ca_file or "",
            allow_insecure_tls=args.allow_insecure_tls,
            allow_unresolved=args.allow_unresolved,
        )
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        if res.outcome == "denied":
            return EXIT_DENIED
        refused = ("UnifiRefused", "ApiRefused", "SecretError")
        return EXIT_ERROR if res.code in refused else EXIT_TOOL_ERROR
    facts = res.value
    if args.format == "json":
        print(
            json.dumps(
                {
                    "target": facts.target,
                    "site": facts.site,
                    "user": facts.user,
                    "devices": [vars(d) for d in facts.devices],
                    "clients": [vars(c) for c in facts.clients],
                    "health": list(facts.health),
                    "failures": list(facts.failures),
                    "dropped": facts.dropped,
                    "insecure_tls": facts.insecure_tls,
                    "conflicts": list(facts.conflicts),
                },
                indent=2,
            )
        )
        return EXIT_OK
    health = ", ".join(facts.health) or "-"
    print(
        f"unifi {facts.target} site {clean(facts.site)}: {len(facts.devices)} device(s), "
        f"{len(facts.clients)} client(s), health {clean(health)}"
    )
    for d in facts.devices:
        print(
            f"DEVICE  {d.ip or '-'}  mac {d.mac or '-'}  name {clean(d.name or '-')}  "
            f"model {clean(d.model or '-')}  version {clean(d.version or '-')}"
        )
    if facts.failures:
        print(f"endpoints failed: {', '.join(facts.failures)}")
    if facts.dropped:
        print(f"entries dropped as unusable: {facts.dropped}")
    for conflict in facts.conflicts:
        print(f"CONFLICT  {clean(conflict)}")
    print("facts recorded in the inventory")
    return EXIT_OK


def _discover_npm(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    who = _operator()
    refused = _kill_switch_refusal(args, audit, ks, "npm_collect")
    if refused is not None:
        return refused
    if args.allow_http:
        print(
            "WARNING: plain HTTP for this NPM connection (--allow-http); "
            "the secret and token travel unencrypted",
            file=sys.stderr,
        )
    if args.allow_insecure_tls:
        print(
            "WARNING: TLS verification is DISABLED for this NPM connection "
            "(--allow-insecure-tls); the secret and token could be intercepted",
            file=sys.stderr,
        )
    collector = NpmCollector(UrllibRunner(), default_secrets())
    with Inventory(home / "inventory.db") as inv:
        gate = Gate(
            connector_registry(scope, profile, inv, None, who, npm_collector=collector),
            scope,
            audit,
            killswitch=ks,
        )
        res = gate.call(
            "npm_collect",
            actor=who,
            target=args.target,
            reason=args.reason,
            user=args.user,
            identity=args.identity,
            port=args.port,
            allow_http=args.allow_http,
            ca_file=args.ca_file or "",
            allow_insecure_tls=args.allow_insecure_tls,
            allow_unresolved=args.allow_unresolved,
        )
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        if res.outcome == "denied":
            return EXIT_DENIED
        refused = ("NpmRefused", "ApiRefused", "SecretError")
        return EXIT_ERROR if res.code in refused else EXIT_TOOL_ERROR
    facts = res.value
    if args.format == "json":
        print(
            json.dumps(
                {
                    "target": facts.target,
                    "user": facts.user,
                    "allow_http": facts.allow_http,
                    "proxy_hosts": [
                        {**vars(h), "domains": list(h.domains)} for h in facts.proxy_hosts
                    ],
                    "redirection_hosts": [
                        {**vars(h), "domains": list(h.domains)} for h in facts.redirection_hosts
                    ],
                    "dead_hosts": [
                        {**vars(h), "domains": list(h.domains)} for h in facts.dead_hosts
                    ],
                    "failures": list(facts.failures),
                    "dropped": facts.dropped,
                    "insecure_tls": facts.insecure_tls,
                    "conflicts": list(facts.conflicts),
                },
                indent=2,
            )
        )
        return EXIT_OK
    print(
        f"npm {facts.target}: {len(facts.proxy_hosts)} proxy host(s), "
        f"{len(facts.redirection_hosts)} redirection host(s), "
        f"{len(facts.dead_hosts)} dead host(s)"
    )
    for h in facts.proxy_hosts:
        state = "enabled" if h.enabled else "disabled"
        cert = f"cert {h.certificate_id}" if h.certificate_id else "no cert"
        print(
            f"PROXY  {clean(', '.join(h.domains))}  -> {clean(h.forward_host or '-')}:"
            f"{h.forward_port or '-'}  {state}, {cert}"
        )
    if facts.failures:
        print(f"endpoints failed: {', '.join(facts.failures)}")
    if facts.dropped:
        print(f"entries dropped as unusable: {facts.dropped}")
    for conflict in facts.conflicts:
        print(f"CONFLICT  {clean(conflict)}")
    print("facts recorded in the inventory")
    return EXIT_OK


def _discover_read(args: argparse.Namespace, home: Path) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        with Inventory(home / "inventory.db") as inv:
            latest = inv.latest()
            if latest is None:
                print("no sweeps yet: run `it-agent discover sweep <range> --reason ...`")
                return EXIT_OK
            profile = store.load()
            sightings = inv.sightings(latest.id)
            firsts = {s.ip: inv.first_seen(s.ip) for s in sightings}
    except (ProfileError, ValueError, sqlite3.Error) as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    print(f"sweep {latest.id}: {latest.target} at {latest.ts} by {latest.actor}")
    if args.discover_cmd == "list":
        for s in sightings:
            ports = ",".join(map(str, s.ports)) or "-"
            name = clean(s.hostname or "-")
            print(f"{s.ip}\t{s.mac or '-'}\t{name}\tports {ports}\tvia {'+'.join(s.via)}")
        return EXIT_OK
    rec = reconcile(profile, sightings, latest.target, latest.ts, Exclusions.from_profile(profile))
    print(f"{len(rec.matched)} matched the profile")
    for s in rec.unrecognised:
        ports = ",".join(map(str, s.ports)) or "none"
        print(
            f"NOT IN PROFILE  {s.ip}  mac {s.mac or '-'}  name {clean(s.hostname or '-')}"
            f"  ports {ports}  first seen {firsts.get(s.ip, '-')}"
        )
    for k in rec.not_seen:
        print(f"NOT SEEN        {k.ip}  ({k.entity})")
    for s, port in rec.risky:
        print(f"RISKY SERVICE   {s.ip}  port {port}")
    return EXIT_OK


def _discover_drift(args: argparse.Namespace, home: Path) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        with Inventory(home / "inventory.db") as inv:
            if args.from_id is not None or args.to_id is not None:
                if args.from_id is None or args.to_id is None:
                    print("discover drift: --from and --to go together", file=sys.stderr)
                    return EXIT_ERROR
                try:
                    drift = drift_between(inv, args.from_id, args.to_id)
                except ValueError as e:
                    print(f"discover: {e}", file=sys.stderr)
                    return EXIT_ERROR
            else:
                drift = latest_drift(inv)
                if drift is None:
                    latest = inv.latest()
                    if latest is None:
                        print("no sweeps yet: run `it-agent discover sweep <range> --reason ...`")
                    else:
                        print(
                            f"only one sweep of {latest.target} so far (sweep {latest.id}); "
                            "run another sweep of the same range to compare"
                        )
                    return EXIT_OK
            profile = store.load()
    except (ProfileError, ValueError, sqlite3.Error) as e:
        print(f"discover: {e}", file=sys.stderr)
        return EXIT_ERROR
    summary = (
        f"drift sweep {drift.old_id} ({drift.old_ts}) -> sweep {drift.new_id} "
        f"({drift.new_ts}) of {drift.target}: {len(drift.new_devices)} new, "
        f"{len(drift.vanished)} vanished, {len(drift.port_changes)} host(s) changed ports"
    )
    if drift.possibly_vanished:
        summary += f", {len(drift.possibly_vanished)} possibly vanished"
    if drift.returned:
        summary += f", {len(drift.returned)} returned"
    if drift.moved:
        summary += f", {len(drift.moved)} moved"
    if drift.mac_changes:
        summary += f", {len(drift.mac_changes)} MAC changed"
    print(summary)
    if drift.uncompared_ports:
        print(
            "note: ports "
            + ",".join(map(str, drift.uncompared_ports))
            + " were probed in only one sweep and are not compared; "
            "run both sweeps with the same --ports to compare them"
        )
    if drift.is_empty() and not drift.not_probed:
        print("no drift: the latest sweep matches the previous one")
        return EXIT_OK
    for s in drift.new_devices:
        ports = ",".join(map(str, s.ports)) or "none"
        print(
            f"NEW         {s.ip}  mac {s.mac or '-'}  name {clean(s.hostname or '-')}"
            f"  ports {ports}"
        )
    for s in drift.vanished:
        ports = ",".join(map(str, s.ports)) or "none"
        print(
            f"VANISHED    {s.ip}  mac {s.mac or '-'}  name {clean(s.hostname or '-')}"
            f"  ports {ports}"
        )
    for s in drift.possibly_vanished:
        print(
            f"POSSIBLY VANISHED  {s.ip}  mac {s.mac or '-'}  "
            f"name {clean(s.hostname or '-')}  (missed only the latest sweep)"
        )
    for s in drift.returned:
        print(
            f"RETURNED    {s.ip}  mac {s.mac or '-'}  name {clean(s.hostname or '-')}"
            "  (seen before, missed a sweep)"
        )
    for m in drift.moved:
        print(f"MOVED       {clean(m.mac)}  {m.old_ip} -> {m.new_ip}")
    for c in drift.mac_changes:
        print(f"MAC CHANGED {c.ip}  {clean(c.old_mac)} -> {clean(c.new_mac)}")
    for c in drift.port_changes:
        if c.opened:
            print(f"PORT OPENED {c.ip}  ports {','.join(map(str, c.opened))}")
        if c.closed:
            print(f"PORT CLOSED {c.ip}  ports {','.join(map(str, c.closed))}")
    for ip in drift.not_probed:
        print(f"NOT PROBED  {ip}  skipped in one sweep (off-limits or out of scope)")
    for conflict in drift.conflicts(profile):
        print(f"PROFILE CONFLICT  {clean(conflict)}")
    return EXIT_OK


def _report(args: argparse.Namespace, home: Path, audit: AuditLog) -> int:
    store = ProfileStore(args.profile or home / "profile")
    try:
        state = InterviewState.load(home / "interview.json")
        profile = store.load()
        extra: list = []
        inv_path = home / "inventory.db"
        if inv_path.exists():
            with Inventory(inv_path) as inv:
                latest = inv.latest()
                if latest is not None:
                    rec_findings = reconcile(
                        profile,
                        inv.sightings(latest.id),
                        latest.target,
                        latest.ts,
                        Exclusions.from_profile(profile),
                    ).findings()
                    extra = rec_findings
                    drift = latest_drift(inv)
                    if drift is not None:
                        # Drift findings fully covered by reconcile add nothing
                        # to the report; only the change-over-time ones stay.
                        extra = extra + drift_findings_for_report(drift, profile, rec_findings)
        rep = build_report(profile, state, extra_risks=extra)
    except (ProfileError, ValueError, sqlite3.Error) as e:
        print(f"report: {e}", file=sys.stderr)
        return EXIT_ERROR
    audit.append(
        actor=_operator(),
        action="report.generate",
        tier=0,
        target=str(store.path),
        reason="operator requested risk and gaps report",
        result="ok",
        details={"profile_commit": store.head(), "counts": rep.counts()},
    )
    print(render_json(rep) if args.format == "json" else render_text(rep))
    return EXIT_OK


def _enroll_candidates(inv: Inventory, profile) -> list[CandidateHost]:
    """Computers enrollment can offer: the latest sweep's sightings with
    port 22 open, plus the profile's hosts. The profile's name wins for
    display, matching the monitor's naming order."""
    by_address: dict[str, str] = {}
    latest = inv.latest()
    if latest is not None:
        for s in inv.sightings(latest.id):
            if 22 in s.ports:
                by_address[s.ip] = s.hostname or s.ip
    for h in profile.systems.hosts:
        if h.address.known:
            by_address[str(h.address.value)] = h.id
    return [CandidateHost(address=a, display=d) for a, d in by_address.items()]


def _enroll_ssh(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    who = _operator()
    reason = args.reason or "setting up health-check access"
    if not sys.stdin.isatty():
        # Refused before anything is touched — but still audited, like
        # every other denial. Enrollment needs a person at the keyboard:
        # each computer asks them for its password directly.
        audit.append(
            actor=who,
            action="ssh_enroll",
            tier=1,
            target="enroll",
            reason=reason,
            result="denied:non_interactive",
            details={"message": "enrollment needs an interactive terminal"},
        )
        print(
            "This setup needs a person at the keyboard: each computer has to "
            "ask you for its password, and that only works in a terminal "
            "window. Run `it-agent enroll ssh` in a terminal window to use it.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    approved_by = args.approved_by
    if not approved_by:
        try:
            approved_by = input(
                "Before we start: who is approving this setup? "
                "Type your name — it goes in the record.\n> "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nStopped — nothing was changed.")
            return EXIT_ERROR
        if not approved_by:
            print(
                "I need a name for the record before we start. Nothing was changed.",
                file=sys.stderr,
            )
            return EXIT_ERROR
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"enroll: {e}", file=sys.stderr)
        return EXIT_ERROR
    with Inventory(home / "inventory.db") as inv:
        target = _monitor_gate_target(scope, inv)
        candidates = _enroll_candidates(inv, profile)
    wizard = EnrollWizard(
        home=home,
        ops=SystemEnrollOps(Path.home() / ".ssh"),
        scope=scope,
        exclusions=Exclusions.from_profile(profile),
        candidates=candidates,
        audit=audit,
        actor=who,
        reason=reason,
        get_secret=getpass.getpass,
    )
    gate = Gate(enroll_registry(wizard), scope, audit, killswitch=ks)
    res = gate.call("ssh_enroll", actor=who, target=target, reason=reason, approved_by=approved_by)
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        return EXIT_DENIED if res.outcome == "denied" else EXIT_ERROR
    result = res.value
    if result.monitor_requested:
        mon_args = argparse.Namespace(
            only=None,
            ssh_user=result.user,
            ssh_identity="env:SSH_KEY",
            reason=reason,
            profile=args.profile,
        )
        return _monitor_run(mon_args, home, scope, audit, ks)
    return EXIT_OK


def _enroll_scope(args: argparse.Namespace, home: Path, audit: AuditLog, ks: KillSwitch) -> int:
    who = _operator()
    scope_path = Path(args.scope) if args.scope else home / "scope.yaml"
    reason = args.reason or "setting up the network boundary list"
    if ks.engaged():
        audit.append(
            actor=who,
            action="scope_enroll",
            tier=1,
            target=str(scope_path),
            reason=reason,
            result="denied:kill_switch",
            details={"message": "kill switch is engaged"},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    if not sys.stdin.isatty():
        audit.append(
            actor=who,
            action="scope_enroll",
            tier=1,
            target=str(scope_path),
            reason=reason,
            result="denied:non_interactive",
            details={"message": "scope setup needs an interactive terminal"},
        )
        print(
            "This setup needs a person at the keyboard to review and confirm the boundary list. "
            "Run `it-agent enroll scope` in a terminal window.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    approved_by = args.approved_by
    if not approved_by:
        try:
            approved_by = input(
                "Before we start: who is approving this boundary list? "
                "Type your name — it goes in the record.\n> "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print("\nStopped — nothing was changed.")
            return EXIT_ERROR
        if not approved_by:
            print(
                "I need a name for the record before we start. Nothing was changed.",
                file=sys.stderr,
            )
            return EXIT_ERROR
    if approved_by == who:
        audit.append(
            actor=who,
            action="scope_enroll",
            tier=1,
            target=str(scope_path),
            reason=reason,
            result="denied:self_approval",
            details={"approved_by": approved_by, "message": "actor cannot approve its own action"},
        )
        print("denied: self_approval: the actor cannot approve its own action", file=sys.stderr)
        return EXIT_DENIED

    existing = None
    if scope_path.exists():
        try:
            existing = load_scope(scope_path)
        except (OSError, ScopeError):
            print(
                f"Note: the existing file at {scope_path} couldn't be read, "
                "so we'll build a fresh one."
            )

    profile = None
    profile_dir = Path(args.profile) if args.profile else home / "profile"
    if profile_dir.exists():
        try:
            profile = ProfileStore(profile_dir).load()
        except ProfileError:
            profile = None

    wizard = ScopeEnrollWizard(
        scope_path=scope_path,
        audit=audit,
        actor=who,
        approved_by=approved_by,
        reason=reason,
        existing=existing,
        profile=profile,
    )
    try:
        wizard.run()
    except (OSError, ScopeError) as e:
        print(f"enroll scope: {e}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _setup_scope(args: argparse.Namespace, home: Path, audit: AuditLog, ks: KillSwitch) -> int:
    who = _operator()
    scope_path = Path(args.scope) if args.scope else home / "scope.yaml"
    reason = args.reason or "creating initial network boundary"
    if ks.engaged():
        audit.append(
            actor=who,
            action="setup_scope",
            tier=1,
            target=str(scope_path),
            reason=reason,
            result="denied:kill_switch",
            details={},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    if not sys.stdin.isatty():
        audit.append(
            actor=who,
            action="setup_scope",
            tier=1,
            target=str(scope_path),
            reason=reason,
            result="denied:non_interactive",
            details={},
        )
        print(
            "This setup needs a person at the keyboard to review and confirm the network "
            "boundary. Run `it-agent setup scope` in a terminal window.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    wizard = ScopeSetupWizard(
        scope_path=scope_path,
        audit=audit,
        actor=who,
        reason=reason,
        ops=SystemScopeOps(),
    )
    result = wizard.run()
    if result.status in ("created", "cancelled"):
        return EXIT_OK
    return EXIT_ERROR


def _setup_schedule_digest(
    args: argparse.Namespace, home: Path, audit: AuditLog, ks: KillSwitch
) -> int:
    who = _operator()
    reason = args.reason or "scheduling weekly health summary"
    if ks.engaged():
        audit.append(
            actor=who,
            action="setup_schedule_digest",
            tier=1,
            target="digest_schedule",
            reason=reason,
            result="denied:kill_switch",
            details={},
        )
        print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
        return EXIT_DENIED
    if not sys.stdin.isatty():
        audit.append(
            actor=who,
            action="setup_schedule_digest",
            tier=1,
            target="digest_schedule",
            reason=reason,
            result="denied:non_interactive",
            details={},
        )
        print(
            "This setup needs a person at the keyboard to choose when your weekly "
            "summary runs. Run `it-agent setup schedule digest` in a terminal window.",
            file=sys.stderr,
        )
        return EXIT_ERROR
    wizard = DigestScheduleWizard(
        home=home,
        audit=audit,
        actor=who,
        reason=reason,
        ops=SystemScheduleOps(),
    )
    result = wizard.run()
    if result.status in ("scheduled", "changed", "kept", "disabled", "cancelled"):
        return EXIT_OK
    return EXIT_ERROR


def _monitor_gate_target(scope: Scope, inv: Inventory) -> str:
    """What a monitor run is 'about' for the gate's scope check.

    The network discovery most recently swept; failing that, the first
    network (or host) the scope authorises. An empty scope yields a target
    the gate will deny, which is the correct answer.
    """
    latest = inv.latest()
    if latest is not None:
        return latest.target
    if scope.networks:
        return str(scope.networks[0])
    if scope.hosts:
        return sorted(scope.hosts)[0]
    return "monitor"


def _monitor_run(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    who = _operator()
    try:
        thresholds = load_thresholds(home / "monitor.yaml")
    except MonitorConfigError as e:
        print(f"monitor: {e}", file=sys.stderr)
        return EXIT_ERROR
    if args.only:
        checks = tuple(c.strip() for c in args.only.split(",") if c.strip())
        unknown = [c for c in checks if c not in MONITOR_CHECKS]
        if unknown:
            print(
                f"monitor: unknown check(s): {', '.join(unknown)} "
                f"(choose from {', '.join(MONITOR_CHECKS)})",
                file=sys.stderr,
            )
            return EXIT_ERROR
    else:
        checks = MONITOR_CHECKS
    if bool(args.ssh_user) != bool(args.ssh_identity):
        print("monitor: --ssh-user and --ssh-identity go together", file=sys.stderr)
        return EXIT_ERROR
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
    except ProfileError as e:
        print(f"monitor: {e}", file=sys.stderr)
        return EXIT_ERROR
    with Inventory(home / "inventory.db") as inv, MonitorStore(home / "inventory.db") as mstore:
        target = _monitor_gate_target(scope, inv)
        if ks.engaged():
            # Mirror the connector commands: the gate enforces the kill
            # switch for tier 1+ only, but a frozen agent starts no
            # monitoring run either. Refuse here, audited.
            audit.append(
                actor=who,
                action="monitor_run",
                tier=0,
                target=target,
                reason=args.reason,
                result="denied:kill_switch",
                details={"message": "kill switch is engaged"},
            )
            print("denied: kill_switch: kill switch is engaged", file=sys.stderr)
            return EXIT_DENIED
        engine = MonitorEngine(
            inventory=inv,
            store=mstore,
            profile=profile,
            scope=scope,
            exclusions=Exclusions.from_profile(profile),
            thresholds=thresholds,
            actor=who,
            tls_prober=SystemTlsProber(),
            ssh_collector=SshCollector(SystemSshRunner(), default_secrets()),
            resolver=SystemResolver(),
        )
        gate = Gate(monitor_registry(engine, args.reason), scope, audit, killswitch=ks)
        res = gate.call(
            "monitor_run",
            actor=who,
            target=target,
            reason=args.reason,
            checks=",".join(checks),
            ssh_user=args.ssh_user or "",
            ssh_identity=args.ssh_identity or "",
        )
    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        return EXIT_DENIED if res.outcome == "denied" else EXIT_ERROR
    report = res.value
    print(render_run(report))
    # Monitor's own contract: 0 = no critical findings, 2 = a critical
    # finding is active, 1 = the run itself failed (above).
    return report.exit_code


def _monitor_read(args: argparse.Namespace, home: Path) -> int:
    if args.monitor_cmd == "digest" and args.days < 1:
        print("monitor: --days must be at least 1", file=sys.stderr)
        return EXIT_ERROR
    title = "network"
    store = ProfileStore(args.profile or home / "profile")
    try:
        profile = store.load()
        title = str(profile.org.name.value) if profile.org.name.known else profile.meta.name
    except ProfileError:
        pass  # findings and digests render from stored data; names are already on them
    try:
        with MonitorStore(home / "inventory.db") as mstore:
            if args.monitor_cmd == "findings":
                active = mstore.active_findings()
                stale = {f.id for f in active if mstore.is_stale(f)}
                print(render_findings(active, stale))
            else:
                now = datetime.now(UTC)
                digest_text = render_digest(mstore, days=args.days, now=now, title=title)
                if args.output:
                    date_str = datetime.now().astimezone().strftime("%Y-%m-%d")
                    out_path = Path(args.output.replace("{date}", date_str))
                    try:
                        out_path.parent.mkdir(parents=True, exist_ok=True)
                        out_path.write_text(digest_text + "\n", encoding="utf-8")
                    except OSError as e:
                        print(f"monitor: cannot write digest to {out_path}: {e}", file=sys.stderr)
                        return EXIT_ERROR
                else:
                    print(digest_text)
    except sqlite3.Error as e:
        print(f"monitor: {e}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _load_runbook_catalog_and_preapproved(home: Path):
    catalog = load_catalog(home / "runbooks")
    preapproved = load_preapproved(home / "runbooks.yaml", catalog)
    return catalog, preapproved


def _runbook_read(args: argparse.Namespace, home: Path, audit: AuditLog, ks: KillSwitch) -> int:
    try:
        catalog, preapproved = _load_runbook_catalog_and_preapproved(home)
    except RunbookError as e:
        print(f"runbook: {e}", file=sys.stderr)
        return EXIT_ERROR

    cmd = args.runbook_cmd
    if cmd == "list":
        print(render_catalog(catalog, preapproved))
        return EXIT_OK
    if cmd == "show":
        rb = catalog.get(args.runbook_id)
        if rb is None:
            print(f"runbook: unknown runbook {args.runbook_id!r}", file=sys.stderr)
            return EXIT_ERROR
        print(render_runbook(rb, preapproved=rb.id in preapproved))
        return EXIT_OK

    try:
        with RunbookStore(home / "runbooks.db") as rstore:
            if cmd == "plans":
                plans = rstore.list_plans(status=args.status)
                print(render_plans_table(plans))
                return EXIT_OK
            if cmd == "inspect":
                plan = rstore.get_plan(args.plan_id)
                if plan is None:
                    print(f"runbook: no change plan with id {args.plan_id}", file=sys.stderr)
                    return EXIT_ERROR
                execs = rstore.executions_for(plan.id)
                print(
                    render_plan_json(plan, execs)
                    if args.format == "json"
                    else render_plan(plan, execs)
                )
                return EXIT_OK
            if cmd in ("approve", "reject"):
                # Approval and rejection operate on an already-persisted plan.
                engine = RunbookEngine(
                    catalog=catalog,
                    store=rstore,
                    scope=Scope(),
                    profile=Profile(),
                    audit=audit,
                    ssh_runner=SystemSshRunner(),
                    secrets=default_secrets(),
                    killswitch=ks,
                    preapproved=preapproved,
                )
                if cmd == "approve":
                    plan = engine.approve(
                        args.plan_id,
                        approved_by=args.approved_by,
                        actor=_operator(),
                        reason=args.reason,
                    )
                    print(render_plan(plan))
                    return EXIT_OK
                plan = engine.reject(args.plan_id, actor=_operator(), reason=args.reason)
                print(render_plan(plan))
                return EXIT_OK
    except RunbookRefused as e:
        print(f"denied: {e}", file=sys.stderr)
        return EXIT_DENIED
    except (RunbookError, ProfileError, sqlite3.Error) as e:
        print(f"runbook: {e}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def _runbook_scoped(
    args: argparse.Namespace, home: Path, scope: Scope, audit: AuditLog, ks: KillSwitch
) -> int:
    try:
        catalog, preapproved = _load_runbook_catalog_and_preapproved(home)
        profile = ProfileStore(args.profile or home / "profile").load()
    except (RunbookError, ProfileError) as e:
        print(f"runbook: {e}", file=sys.stderr)
        return EXIT_ERROR

    who = _operator()
    inv_path = home / "inventory.db"
    inv_ctx = Inventory(inv_path) if inv_path.exists() else None
    try:
        with RunbookStore(home / "runbooks.db") as rstore:
            engine = RunbookEngine(
                catalog=catalog,
                store=rstore,
                scope=scope,
                profile=profile,
                audit=audit,
                ssh_runner=SystemSshRunner(),
                secrets=default_secrets(),
                killswitch=ks,
                inventory=inv_ctx,
                preapproved=preapproved,
            )
            cmd = args.runbook_cmd
            if cmd == "plan":
                try:
                    params = _parse_kv(args.param)
                except argparse.ArgumentTypeError as e:
                    print(e, file=sys.stderr)
                    return EXIT_ERROR
                plan = engine.propose(
                    args.runbook_id,
                    target=args.target,
                    params=params,
                    reason=args.reason,
                    actor=who,
                    urgent=args.urgent,
                    allow_unresolved=args.allow_unresolved,
                )
                print(render_plan_json(plan) if args.format == "json" else render_plan(plan))
                return EXIT_OK

            if cmd == "apply":
                res = engine.apply(
                    args.plan_id,
                    actor=who,
                    ssh_user=args.ssh_user,
                    ssh_identity=args.ssh_identity,
                    port=args.port,
                    dry_run=args.dry_run,
                    auto_rollback=not args.no_auto_rollback,
                    allow_unresolved=args.allow_unresolved,
                )
            else:  # rollback
                res = engine.rollback(
                    args.plan_id,
                    actor=who,
                    approved_by=args.approved_by,
                    reason=args.reason,
                    ssh_user=args.ssh_user,
                    ssh_identity=args.ssh_identity,
                    port=args.port,
                    allow_unresolved=args.allow_unresolved,
                )
    except RunbookRefused as e:
        print(f"denied: {e}", file=sys.stderr)
        return EXIT_DENIED
    except (RunbookError, sqlite3.Error) as e:
        print(f"runbook: {e}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if inv_ctx is not None:
            inv_ctx.close()

    if not res.ok:
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        if res.outcome == "denied":
            return EXIT_DENIED
        if res.code == "RunbookRefused":
            return EXIT_DENIED
        return EXIT_ERROR if res.code in ("SecretError", "SshRefused") else EXIT_TOOL_ERROR

    exec_res = res.value
    if args.format == "json":
        print(json.dumps(exec_res.to_dict(), indent=2))
    else:
        print(render_execution(exec_res))
    return EXIT_OK if exec_res.ok else EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="it-agent", description="IT_Agent control CLI")
    p.add_argument("--home", help="state directory (default: $IT_AGENT_HOME or ~/.it-agent)")
    p.add_argument("--scope", help="scope file (default: <home>/scope.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="call a tool through the gate")
    run.add_argument("tool")
    run.add_argument("--target", required=True)
    run.add_argument("--reason", required=True)
    run.add_argument("--approved-by")
    run.add_argument("--actor", help="default: cli:<user>")
    run.add_argument("--arg", action="append", default=[], metavar="K=V")

    sub.add_parser("tools", help="list registered tools")

    kill = sub.add_parser("kill", help="kill switch")
    ksub = kill.add_subparsers(dest="kill_cmd", required=True)
    eng = ksub.add_parser("engage", help="freeze all tier 1 and 2 actions")
    eng.add_argument("--reason", required=True)
    ksub.add_parser("release", help="resume tier 1 and 2 actions")
    ksub.add_parser("status")

    audit = sub.add_parser("audit", help="inspect the audit log")
    asub = audit.add_subparsers(dest="audit_cmd", required=True)
    asub.add_parser("verify", help="check the hash chain")
    tail = asub.add_parser("tail", help="show recent entries")
    tail.add_argument("-n", type=int, default=10)

    iv = sub.add_parser("interview", help="interview the operator and build the network profile")
    iv.add_argument("--profile", help="profile directory (default: <home>/profile)")
    iv.add_argument(
        "--revisit", action="store_true", help="ask again the questions answered '?' before"
    )
    iv.add_argument("--status", action="store_true", help="show completeness and gaps, then exit")

    dp = sub.add_parser("discover", help="read-only network discovery")
    dsub = dp.add_subparsers(dest="discover_cmd", required=True)
    sw = dsub.add_parser("sweep", help="sweep a range that is inside the scope")
    sw.add_argument("target", help="CIDR range, e.g. 192.168.1.0/24")
    sw.add_argument("--reason", required=True)
    sw.add_argument("--profile", help="profile directory (default: <home>/profile)")
    sw.add_argument("--ports", help="comma separated TCP ports (default: a short common list)")
    sw.add_argument(
        "--backend",
        choices=("stdlib", "nmap"),
        default="stdlib",
        help="probe backend (default: stdlib; nmap needs the nmap binary installed)",
    )
    sw.add_argument("--max-hosts", type=int, default=512)
    sw.add_argument("--resolve-names", action="store_true", help="reverse DNS for live hosts")
    sw.add_argument(
        "--allow-unresolved",
        action="store_true",
        help="sweep even if some off-limits entries could not be mapped to addresses",
    )
    for name, text in (("list", "show what the latest sweep saw"), ("diff", "compare to profile")):
        dd = dsub.add_parser(name, help=text)
        dd.add_argument("--profile", help="profile directory (default: <home>/profile)")
    dr = dsub.add_parser("drift", help="what changed since the previous sweep of the same range")
    dr.add_argument("--profile", help="profile directory (default: <home>/profile)")
    dr.add_argument("--from", dest="from_id", type=int, help="earlier sweep id (with --to)")
    dr.add_argument("--to", dest="to_id", type=int, help="later sweep id (with --from)")
    sh = dsub.add_parser("ssh", help="collect read-only host facts from one host over SSH")
    sh.add_argument("target", help="IP address or hostname, inside the scope")
    sh.add_argument("--user", required=True, help="login name on the host")
    sh.add_argument(
        "--identity",
        required=True,
        help="secrets handle for the key file, e.g. env:ssh-pve1 (never the key itself)",
    )
    sh.add_argument("--port", type=int, default=22)
    sh.add_argument("--reason", required=True)
    sh.add_argument("--profile", help="profile directory (default: <home>/profile)")
    sh.add_argument("--format", choices=("text", "json"), default="text")
    sh.add_argument(
        "--allow-unresolved",
        action="store_true",
        help="connect even if some off-limits entries could not be mapped to addresses",
    )
    px = dsub.add_parser("proxmox", help="collect read-only facts from a Proxmox VE API")
    px.add_argument("target", help="IP address or hostname, inside the scope")
    px.add_argument(
        "--token-id",
        required=True,
        help="API token id, user@realm!tokenname (not a secret)",
    )
    px.add_argument(
        "--identity",
        required=True,
        help="secrets handle for the token secret, e.g. env:pve1 (never the secret itself)",
    )
    px.add_argument("--port", type=int, default=8006)
    px.add_argument(
        "--ca-file",
        help="CA/cert file to verify the API TLS certificate (self-signed homelab certs)",
    )
    px.add_argument(
        "--allow-insecure-tls",
        action="store_true",
        help="DANGER: do not verify the API TLS certificate; recorded in the audit log",
    )
    px.add_argument("--reason", required=True)
    px.add_argument("--profile", help="profile directory (default: <home>/profile)")
    px.add_argument("--format", choices=("text", "json"), default="text")
    px.add_argument(
        "--allow-unresolved",
        action="store_true",
        help="connect even if some off-limits entries could not be mapped to addresses",
    )

    un = dsub.add_parser("unifi", help="collect devices and clients from a UniFi OS device")
    un.add_argument("target", help="IP address or hostname, inside the scope")
    un.add_argument("--user", required=True, help="UniFi login name or email")
    un.add_argument(
        "--identity",
        required=True,
        help="secrets handle for the password, e.g. env:unifi-udm (never the password itself)",
    )
    un.add_argument("--port", type=int, default=443)
    un.add_argument("--site", default="default", help="UniFi site name (default: default)")
    un.add_argument("--ca-file", help="CA bundle to verify the device certificate against")
    un.add_argument(
        "--allow-insecure-tls",
        action="store_true",
        help="DANGER: do not verify the TLS certificate (recorded in the audit log)",
    )
    un.add_argument("--reason", required=True)
    un.add_argument("--profile", help="profile directory (default: <home>/profile)")
    un.add_argument("--format", choices=("text", "json"), default="text")
    un.add_argument(
        "--allow-unresolved",
        action="store_true",
        help="connect even if some off-limits entries could not be mapped to addresses",
    )
    nm = dsub.add_parser("npm", help="collect proxy hosts from Nginx Proxy Manager")
    nm.add_argument("target", help="IP address or hostname, inside the scope")
    nm.add_argument("--user", required=True, help="NPM login identity (email)")
    nm.add_argument(
        "--identity",
        required=True,
        help="secrets handle for the password, e.g. env:npm-admin (never the password itself)",
    )
    nm.add_argument(
        "--port", type=int, default=0, help="port (default: 443, or 81 with --allow-http)"
    )
    nm.add_argument(
        "--allow-http",
        action="store_true",
        help="DANGER: use plain HTTP; the secret and token travel unencrypted "
        "(recorded in the audit log)",
    )
    nm.add_argument("--ca-file", help="CA bundle to verify the server certificate against")
    nm.add_argument(
        "--allow-insecure-tls",
        action="store_true",
        help="DANGER: do not verify the TLS certificate (recorded in the audit log)",
    )
    nm.add_argument("--reason", required=True)
    nm.add_argument("--profile", help="profile directory (default: <home>/profile)")
    nm.add_argument("--format", choices=("text", "json"), default="text")
    nm.add_argument(
        "--allow-unresolved",
        action="store_true",
        help="connect even if some off-limits entries could not be mapped to addresses",
    )

    rp = sub.add_parser("report", help="risk and gaps report from the profile")
    rp.add_argument("--profile", help="profile directory (default: <home>/profile)")
    rp.add_argument("--format", choices=("text", "json"), default="text")

    mon = sub.add_parser("monitor", help="health monitoring: checks, findings, weekly digest")
    msub = mon.add_subparsers(dest="monitor_cmd", required=True)
    mrun = msub.add_parser(
        "run",
        help="run the health checks through the gate (Tier 0); "
        "exit 0 = no critical findings, 2 = a critical finding is active, 1 = run failed",
    )
    mrun.add_argument(
        "--only",
        help="comma-separated subset of checks: cert,disk,patches,backup,dns,dhcp,uptime",
    )
    mrun.add_argument("--ssh-user", help="login name for the SSH checks (with --ssh-identity)")
    mrun.add_argument(
        "--ssh-identity",
        help="secrets handle for the SSH key, e.g. env:ssh-monitor (with --ssh-user)",
    )
    mrun.add_argument("--reason", required=True)
    mrun.add_argument("--profile", help="profile directory (default: <home>/profile)")
    mfind = msub.add_parser("findings", help="list currently active findings, grouped by severity")
    mfind.add_argument("--profile", help="profile directory (default: <home>/profile)")
    mdig = msub.add_parser("digest", help="weekly digest as Markdown")
    mdig.add_argument("--days", type=int, default=7, help="period to cover (default: 7)")
    mdig.add_argument("--profile", help="profile directory (default: <home>/profile)")
    mdig.add_argument(
        "--output",
        help=(
            "write the digest to this file instead of stdout "
            "(creates parent folder; {date} expands to YYYY-MM-DD)"
        ),
    )

    en = sub.add_parser(
        "enroll", help="guided setup a non-technical operator can run, step by step"
    )
    esub = en.add_subparsers(dest="enroll_cmd", required=True)
    es = esub.add_parser(
        "ssh",
        help="set up health-check access to your computers: the wizard makes "
        "the key and adds it to each computer with you",
    )
    es.add_argument("--reason", help="why this setup is happening (goes in the record)")
    es.add_argument(
        "--approved-by",
        help="name of the person approving this setup (goes in the record; asked for if not given)",
    )
    es.add_argument("--profile", help="profile directory (default: <home>/profile)")
    esc = esub.add_parser(
        "scope",
        help="set up the boundary list of networks and computers the agent may touch, "
        "in plain language",
    )
    esc.add_argument("--reason", help="why this boundary list is being set up (goes in the record)")
    esc.add_argument(
        "--approved-by",
        help="name of the person approving this boundary list "
        "(goes in the record; asked for if not given)",
    )
    esc.add_argument("--profile", help="profile directory (default: <home>/profile)")

    sp = sub.add_parser(
        "setup",
        help="first-time setup flows a non-technical operator can run, step by step",
    )
    ssub = sp.add_subparsers(dest="setup_cmd", required=True)
    ssc = ssub.add_parser(
        "scope",
        help="create the initial network boundary list in plain language",
    )
    ssc.add_argument(
        "--reason", help="why this boundary list is being created (goes in the record)"
    )
    ssch = ssub.add_parser(
        "schedule",
        help="set up automatic recurring schedules in plain language",
    )
    ssch_sub = ssch.add_subparsers(dest="schedule_cmd", required=True)
    sdig = ssch_sub.add_parser(
        "digest",
        help="schedule the weekly health summary in plain language",
    )
    sdig.add_argument(
        "--reason", help="why this weekly summary schedule is being changed (goes in the record)"
    )

    chk = sub.add_parser("scope", help="scope helpers")
    csub = chk.add_subparsers(dest="scope_cmd", required=True)
    cc = csub.add_parser("check", help="is a target in scope?")
    cc.add_argument("target")

    rb = sub.add_parser(
        "runbook", help="declarative runbooks: plan, approve, dry-run, apply, rollback"
    )
    rsub = rb.add_subparsers(dest="runbook_cmd", required=True)
    rsub.add_parser("list", help="list available runbooks")
    rshow = rsub.add_parser(
        "show", help="show a runbook's preconditions, steps, verify and rollback"
    )
    rshow.add_argument("runbook_id")
    rplans = rsub.add_parser("plans", help="list staged change plans")
    rplans.add_argument(
        "--status",
        choices=(
            "proposed",
            "approved",
            "rejected",
            "applied",
            "failed",
            "rolled_back",
            "rollback_failed",
        ),
    )
    rinsp = rsub.add_parser("inspect", help="inspect a change plan and its execution history")
    rinsp.add_argument("plan_id", type=int)
    rinsp.add_argument("--format", choices=("text", "json"), default="text")

    rplan = rsub.add_parser("plan", help="propose a change plan with blast radius and window check")
    rplan.add_argument("runbook_id")
    rplan.add_argument("target", help="IP address or hostname inside the scope")
    rplan.add_argument("--reason", required=True)
    rplan.add_argument("--param", action="append", default=[], metavar="K=V")
    rplan.add_argument(
        "--urgent",
        action="store_true",
        help="override maintenance-window enforcement (recorded in the plan and audit log)",
    )
    rplan.add_argument("--allow-unresolved", action="store_true")
    rplan.add_argument("--profile", help="profile directory (default: <home>/profile)")
    rplan.add_argument("--format", choices=("text", "json"), default="text")

    rappr = rsub.add_parser("approve", help="approve a proposed change plan (separate approver)")
    rappr.add_argument("plan_id", type=int)
    rappr.add_argument("--approved-by", required=True, help="human approver name (never the actor)")
    rappr.add_argument("--reason", default="operator approved change plan")

    rrej = rsub.add_parser("reject", help="reject a proposed or approved change plan")
    rrej.add_argument("plan_id", type=int)
    rrej.add_argument("--reason", required=True)

    rapply = rsub.add_parser(
        "apply", help="execute an approved (or pre-approved Tier 2) plan, or --dry-run any plan"
    )
    rapply.add_argument("plan_id", type=int)
    rapply.add_argument("--ssh-user", required=True)
    rapply.add_argument("--ssh-identity", required=True, help="secrets handle, e.g. env:SSH_KEY")
    rapply.add_argument("--port", type=int, default=22)
    rapply.add_argument(
        "--dry-run",
        action="store_true",
        help="run preconditions and dry-run previews only; make no changes",
    )
    rapply.add_argument(
        "--no-auto-rollback",
        action="store_true",
        help="do not automatically run rollback steps if execution or verification fails",
    )
    rapply.add_argument("--allow-unresolved", action="store_true")
    rapply.add_argument("--profile", help="profile directory (default: <home>/profile)")
    rapply.add_argument("--format", choices=("text", "json"), default="text")

    rback = rsub.add_parser("rollback", help="manually execute a plan's rollback steps (Tier 1)")
    rback.add_argument("plan_id", type=int)
    rback.add_argument("--approved-by", required=True)
    rback.add_argument("--reason", required=True)
    rback.add_argument("--ssh-user", required=True)
    rback.add_argument("--ssh-identity", required=True)
    rback.add_argument("--port", type=int, default=22)
    rback.add_argument("--allow-unresolved", action="store_true")
    rback.add_argument("--profile", help="profile directory (default: <home>/profile)")
    rback.add_argument("--format", choices=("text", "json"), default="text")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    home = _home(args.home)
    ks = KillSwitch(home / "KILL")

    if args.cmd == "tools":
        for name in registry.names():
            t = registry.get(name)
            print(f"{name}\ttier {int(t.tier)}\t{t.description}")  # type: ignore[union-attr]
        return EXIT_OK

    if args.cmd == "kill" and args.kill_cmd == "status":
        info = ks.info()
        if info is None:
            print("kill switch: released")
        else:
            detail = ", ".join(f"{k}={v}" for k, v in info.items())
            print(f"kill switch: ENGAGED ({detail})" if detail else "kill switch: ENGAGED")
        return EXIT_OK

    with AuditLog(home / "audit.db") as audit:
        if args.cmd == "kill":
            who = _operator()
            if args.kill_cmd == "engage":
                changed = ks.engage(who, args.reason)
                audit.append(
                    actor=who,
                    action="killswitch.engage",
                    tier=0,
                    target="local",
                    reason=args.reason,
                    result="ok" if changed else "noop:already_engaged",
                )
                print("kill switch engaged" if changed else "already engaged (unchanged)")
            else:
                changed = ks.release()
                audit.append(
                    actor=who,
                    action="killswitch.release",
                    tier=1,
                    target="local",
                    reason="operator release",
                    result="ok" if changed else "noop:not_engaged",
                )
                print("kill switch released" if changed else "was not engaged")
            return EXIT_OK

        if args.cmd == "audit":
            if args.audit_cmd == "verify":
                res = audit.verify()
                if res.ok:
                    print(f"audit log OK ({res.entries} entries), head {audit.head_hash()[:16]}")
                    return EXIT_OK
                print(f"AUDIT LOG TAMPERED at id {res.first_bad_id}: {res.problem}")
                return EXIT_ERROR
            for e in audit.entries()[-args.n :]:
                print(
                    f"{e.id}\t{e.ts}\t{e.actor}\t{e.action}\ttier{e.tier}\t{e.target}\t{e.result}"
                )
            return EXIT_OK

        if args.cmd == "interview":
            return _interview(args, home, audit)
        if args.cmd == "report":
            return _report(args, home, audit)
        if args.cmd == "enroll" and args.enroll_cmd == "scope":
            return _enroll_scope(args, home, audit, ks)
        if args.cmd == "setup" and args.setup_cmd == "scope":
            return _setup_scope(args, home, audit, ks)
        if args.cmd == "setup" and args.setup_cmd == "schedule" and args.schedule_cmd == "digest":
            return _setup_schedule_digest(args, home, audit, ks)
        if args.cmd == "monitor" and args.monitor_cmd in ("findings", "digest"):
            return _monitor_read(args, home)
        if args.cmd == "runbook" and args.runbook_cmd in (
            "list",
            "show",
            "plans",
            "inspect",
            "approve",
            "reject",
        ):
            return _runbook_read(args, home, audit, ks)
        if args.cmd == "discover" and args.discover_cmd == "drift":
            return _discover_drift(args, home)
        if args.cmd == "discover" and args.discover_cmd not in (
            "sweep",
            "ssh",
            "proxmox",
            "unifi",
            "npm",
        ):
            return _discover_read(args, home)

        scope_path = Path(args.scope) if args.scope else home / "scope.yaml"
        try:
            scope = load_scope(scope_path)
        except (OSError, ScopeError) as e:
            print(
                f"cannot load scope {scope_path}: {e}\n"
                "copy scope.example.yaml to that path and edit it",
                file=sys.stderr,
            )
            return EXIT_ERROR

        if args.cmd == "scope":
            ok = scope.allows(args.target)
            print(f"{args.target}: {'in scope' if ok else 'OUT of scope'}")
            return EXIT_OK if ok else EXIT_DENIED

        if args.cmd == "enroll":
            return _enroll_ssh(args, home, scope, audit, ks)

        if args.cmd == "discover" and args.discover_cmd == "ssh":
            return _discover_ssh(args, home, scope, audit, ks)

        if args.cmd == "discover" and args.discover_cmd == "proxmox":
            return _discover_proxmox(args, home, scope, audit, ks)

        if args.cmd == "discover" and args.discover_cmd == "unifi":
            return _discover_unifi(args, home, scope, audit, ks)

        if args.cmd == "discover" and args.discover_cmd == "npm":
            return _discover_npm(args, home, scope, audit, ks)

        if args.cmd == "discover":
            return _discover_sweep(args, home, scope, audit, ks)

        if args.cmd == "monitor":
            return _monitor_run(args, home, scope, audit, ks)

        if args.cmd == "runbook":
            return _runbook_scoped(args, home, scope, audit, ks)

        # run
        try:
            kwargs = _parse_kv(args.arg)
        except argparse.ArgumentTypeError as e:
            print(e, file=sys.stderr)
            return EXIT_ERROR
        gate = Gate(registry, scope, audit, killswitch=ks)
        res = gate.call(
            args.tool,
            actor=args.actor or _operator(),
            target=args.target,
            reason=args.reason,
            approved_by=args.approved_by,
            **kwargs,
        )
        if res.ok:
            print(res.value)
            return EXIT_OK
        print(f"{res.outcome}: {res.code}: {res.message}", file=sys.stderr)
        return EXIT_DENIED if res.outcome == "denied" else EXIT_TOOL_ERROR


if __name__ == "__main__":
    sys.exit(main())
