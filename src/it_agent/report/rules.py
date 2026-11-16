"""Risk rules over a profile. Pure functions: profile and a date in, findings out.

Rule of thumb: a *risk* needs a known value that is bad. An unknown value is a
*gap* (see build.py), never silently treated as either good or bad. The one
deliberate exception is "not_applicable" on a question like "when did you last
test a restore?": the interview records "none"/"never" that way, and for those
questions it means the thing does not happen.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import date
from typing import Any

from it_agent.profile import Profile
from it_agent.profile.facts import NOT_APPLICABLE, Fact, iter_facts
from it_agent.report.model import Finding, Kind, Severity

H, M, L = Severity.HIGH, Severity.MEDIUM, Severity.LOW

_ABSENT = re.compile(r"^\W*(none|nothing|no|nope|nada|nil|n/?a|not (really|yet))\b", re.I)
_NO_CADENCE = re.compile(r"\b(never|none|no schedule|ad[ -]?hoc|whenever|manual|irregular)\b", re.I)
STALE_DAYS = 365


def _true(f: Fact) -> bool:
    return f.known and f.value is True


def _false(f: Fact) -> bool:
    return f.known and f.value is False


def _na(f: Fact) -> bool:
    return f.value == NOT_APPLICABLE


def _absent(f: Fact) -> bool:
    """Not applicable, or free text that says there is nothing ("nothing", "no", "none yet")."""
    return _na(f) or (f.known and bool(_ABSENT.match(str(f.value))))


def _poor_cadence(f: Fact) -> bool:
    """Patch/firmware cadence that is explicitly none, or free text that says so."""
    return _na(f) or (f.known and bool(_NO_CADENCE.search(str(f.value))))


def _name(entity: Any) -> str:
    return entity.id


def _risk(rule: str, sev: Severity, title: str, why: str, fix: str, subjects=()) -> Finding:
    return Finding(rule, Kind.RISK, sev, title, why, fix, tuple(subjects))


def _age(f: Fact, today: date) -> int | None:
    return (today - f.value).days if f.known and isinstance(f.value, date) else None


# --- backup -------------------------------------------------------------------
def backup(p: Profile, today: date) -> Iterator[Finding]:
    b = p.backup
    if _false(b.exists):
        yield _risk(
            "backup.none",
            H,
            "There are no backups",
            "Any disk failure, ransomware or mistake can mean permanent data loss.",
            "Set up automated backups for the hosts that matter, with one off-site copy.",
        )
        return
    if not _true(b.exists):
        return
    if _na(b.last_restore_test):
        yield _risk(
            "backup.never-restored",
            M,
            "Backups have never been restore-tested",
            "An untested backup may not be restorable when it is needed.",
            "Restore one VM or dataset to a scratch location and record the date.",
        )
    elif (age := _age(b.last_restore_test, today)) is not None and age > STALE_DAYS:
        yield _risk(
            "backup.restore-test-old",
            M,
            f"Last restore test was {age} days ago",
            "Backup tooling and data change; old tests say little about today.",
            "Run a restore test at least yearly, ideally every quarter.",
        )
    if (age := _age(b.last_successful, today)) is not None and age > 7:
        yield _risk(
            "backup.stale",
            H if age > 30 else M,
            f"Last successful backup was {age} days ago",
            "Recent changes are not protected.",
            "Check the backup job and its alerts; add a failure notification.",
        )
    if _false(b.offsite):
        yield _risk(
            "backup.no-offsite",
            M,
            "No off-site backup copy",
            "Fire, theft or ransomware that reaches the backup target loses everything.",
            "Add an off-site or cloud copy that the main network cannot delete.",
        )
    uncovered = [_name(h) for h in p.systems.hosts if _false(h.backup_covered)]
    if uncovered:
        yield _risk(
            "backup.uncovered-hosts",
            M,
            f"{len(uncovered)} host(s) are not backed up",
            "These hosts would be lost or rebuilt by hand after a failure.",
            "Add them to the backup job or record why they are disposable.",
            uncovered,
        )


# --- identity and email ---------------------------------------------------------
def identity(p: Profile, today: date) -> Iterator[Finding]:
    i = p.identity
    if _false(i.mfa_enforced):
        yield _risk(
            "identity.no-mfa",
            H,
            "Multi-factor authentication is not enforced",
            "A single stolen password is enough to take over an account.",
            "Enforce MFA for admins first, then everyone.",
        )
    if _absent(i.offboarding_process):
        yield _risk(
            "identity.no-offboarding",
            M,
            "No process for removing leavers' access",
            "Old accounts stay live and are a common way in.",
            "Write a short offboarding checklist covering accounts, email and devices.",
        )
    e = p.email
    unauth = [
        d.id for d in p.network.domains if _true(d.handles_email) and _false(d.mail_auth_configured)
    ]
    if unauth:
        yield _risk(
            "email.no-mail-auth",
            M,
            f"{len(unauth)} mail domain(s) lack SPF, DKIM or DMARC",
            "Others can spoof these domains and your own mail may be marked as spam.",
            "Publish SPF and DKIM records, then DMARC in monitoring mode.",
            unauth,
        )
    if _absent(e.filtering):
        yield _risk(
            "email.no-filtering",
            L,
            "No spam or phishing filtering in front of mailboxes",
            "Phishing is the most common first step of an attack.",
            "Turn on the provider's filtering or add a filtering service.",
        )


# --- exposure and patching ------------------------------------------------------
def exposure(p: Profile, today: date) -> Iterator[Finding]:
    exposed_hosts = [h for h in p.systems.hosts if _true(h.internet_exposed)]
    exposed_services = [s for s in p.systems.services if _true(s.internet_exposed)]
    poor = [h for h in p.systems.hosts if _poor_cadence(h.patch_cadence)]
    bad_exposed = [_name(h) for h in poor if h in exposed_hosts]
    if bad_exposed:
        yield _risk(
            "patch.exposed-unpatched",
            H,
            f"{len(bad_exposed)} internet-facing host(s) have no patch routine",
            "Exposed and unpatched is how most breaches start.",
            "Set a patch cadence (weekly for exposed hosts) and automate security updates.",
            bad_exposed,
        )
    rest = [_name(h) for h in poor if h not in exposed_hosts]
    if rest:
        yield _risk(
            "patch.no-routine",
            M,
            f"{len(rest)} host(s) have no patch routine",
            "Known vulnerabilities stay open until someone remembers.",
            "Pick a cadence per host and put it in the profile.",
            rest,
        )
    subnets = [s for s in p.network.subnets if s.cidr.known]
    if (exposed_hosts or exposed_services) and len(subnets) == 1:
        yield _risk(
            "network.flat",
            M,
            "Internet-facing systems share one flat network",
            "A compromised exposed system can reach everything else.",
            "Put exposed systems on their own VLAN with firewall rules to the rest.",
            [f"host {h.id}" for h in exposed_hosts] + [f"service {s.id}" for s in exposed_services],
        )
    fw = [_name(d) for d in p.network.devices if _poor_cadence(d.firmware_cadence)]
    if fw:
        yield _risk(
            "network.firmware",
            L,
            f"{len(fw)} network device(s) have no firmware update routine",
            "Routers and firewalls are prime targets and often go years without updates.",
            "Check for firmware updates on a schedule and subscribe to vendor advisories.",
            fw,
        )
    guests: dict[str, list[str]] = {}
    for h in p.systems.hosts:
        if h.runs_on:
            guests.setdefault(h.runs_on, []).append(h.id)
    hypervisors = [h for h in p.systems.hosts if h.kind.known and h.kind.value == "hypervisor"]
    for hv, g in guests.items():
        if len(g) >= 3 and len(hypervisors) == 1:
            yield _risk(
                "systems.single-hypervisor",
                L,
                f"{len(g)} guests depend on a single hypervisor ({hv})",
                "If it fails, everything on it goes down together.",
                "Know the recovery plan for this host and keep its backups current.",
                [hv, *g],
            )
    if p.org.contacts and any(h.owner is None for h in p.systems.hosts):
        owners = [_name(h) for h in p.systems.hosts if h.owner is None]
        yield _risk(
            "systems.no-owner",
            L,
            f"{len(owners)} host(s) have no owner",
            "Nobody is accountable when they break or need patching.",
            "Assign an owner to each host.",
            owners,
        )


# --- resilience and operations --------------------------------------------------
def operations(p: Profile, today: date) -> Iterator[Finding]:
    high = [s for s in p.systems.services if s.criticality.known and s.criticality.value == "high"]
    wan = p.network.wan
    if high and wan and all(_false(w.failover) for w in wan):
        yield _risk(
            "network.single-wan",
            M,
            "No internet failover for critical services",
            "One ISP outage takes critical services offline.",
            "Add a second link (even LTE) or accept and document the risk.",
            [_name(s) for s in high],
        )
    if len(p.org.contacts) == 1:
        yield _risk(
            "ops.single-admin",
            M,
            "Only one person is listed as responsible for IT",
            "Knowledge and access live in one head; illness or departure stops everything.",
            "Name a backup person and keep recovery notes and credentials accessible to them.",
            [p.org.contacts[0].id],
        )
    if high and _absent(p.ops.on_call_process):
        yield _risk(
            "ops.no-on-call",
            M,
            "Critical services but no out-of-hours process",
            "Outages at night or weekends go unnoticed until someone complains.",
            "Define who is contacted, how, and who is next.",
            [_name(s) for s in high],
        )
    if _absent(p.ops.monitoring):
        yield _risk(
            "ops.no-monitoring",
            M,
            "No monitoring is in place",
            "Failures, full disks and expiring certificates are found by users instead.",
            "Start with uptime and disk and certificate checks; this agent can do them.",
        )
    if _absent(p.ops.change_policy):
        yield _risk(
            "ops.no-change-policy",
            L,
            "No agreed way to approve changes",
            "Untracked changes are a leading cause of outages and hard to roll back.",
            "Agree who approves what, and where changes are recorded.",
        )


# --- compliance ------------------------------------------------------------------
def compliance(p: Profile, today: date) -> Iterator[Finding]:
    c = p.compliance
    applies = c.frameworks.known and str(c.frameworks.value).lower() != "none"
    if not applies:
        return
    if (age := _age(c.last_audit, today)) is not None and age > STALE_DAYS:
        yield _risk(
            "compliance.audit-old",
            M,
            f"Last audit or review was {age} days ago",
            f"{c.frameworks.value} generally expects at least an annual review.",
            "Schedule the next review and collect evidence beforehand.",
        )
    if _false(c.cyber_insurance):
        yield _risk(
            "compliance.no-insurance",
            L,
            "No cyber insurance while holding regulated data",
            "A breach could cost far more than the business can absorb.",
            "Get a quote; insurers also tell you which controls they require.",
        )


# --- facts that disagree or have aged -----------------------------------------------
def data_quality(p: Profile, today: date) -> Iterator[Finding]:
    stale: list[str] = []
    for path, f in iter_facts(p):
        if f.conflict is not None:
            yield _risk(
                "profile.conflict",
                M,
                f"{path}: told one thing, saw another",
                f"Interview says {f.value!r}; {f.conflict.other_source.value} says "
                f"{f.conflict.other_value!r}.",
                "Check which is right and correct the profile or the system.",
                [path],
            )
        if f.as_of and f.known and (today - f.as_of).days > STALE_DAYS:
            stale.append(path)
    if stale:
        yield _risk(
            "profile.stale",
            L,
            f"{len(stale)} fact(s) are over a year old",
            "The network changes; old answers quietly stop being true.",
            "Re-run the interview or discovery to refresh them.",
            sorted(stale)[:10],
        )


RULES: tuple[Callable[[Profile, date], Iterator[Finding]], ...] = (
    backup,
    identity,
    exposure,
    operations,
    compliance,
    data_quality,
)
