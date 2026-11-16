"""Profile schema, one model per domain file.

Every field that holds a value about the network is a ``Fact`` defaulting to
unknown. Entities (hosts, subnets, ...) are keyed by a stable slug ``id`` so
facts and cross-references survive edits.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from it_agent.profile.facts import Address, Cidr, Clock, Fact, SecretRef, Slug, unknown

SCHEMA_VERSION = 2


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --- profile.yaml -----------------------------------------------------------
class Meta(_Model):
    schema_version: int = SCHEMA_VERSION
    name: str = "unnamed"
    created: date | None = None
    last_interview: date | None = None


# --- org.yaml ---------------------------------------------------------------
class Site(_Model):
    id: Slug
    name: Fact[str] = unknown()
    kind: Fact[str] = unknown()  # office, home, datacenter, colo, cloud


class Contact(_Model):
    id: Slug
    name: Fact[str] = unknown()
    role: Fact[str] = unknown()
    on_call: Fact[bool] = unknown()
    reach: Fact[str] = unknown()  # how to reach them; keep to a channel, not a secret


class Org(_Model):
    name: Fact[str] = unknown()
    user_count: Fact[int] = unknown()
    sites: list[Site] = Field(default_factory=list)
    contacts: list[Contact] = Field(default_factory=list)


# --- network.yaml -----------------------------------------------------------
class WanLink(_Model):
    id: Slug
    isp: Fact[str] = unknown()
    link_type: Fact[str] = unknown()  # fibre, cable, dsl, lte, ...
    static_ip: Fact[bool] = unknown()
    failover: Fact[bool] = unknown()


class Subnet(_Model):
    id: Slug
    cidr: Fact[Cidr] = unknown()
    purpose: Fact[str] = unknown()
    vlan_id: Fact[int] = unknown()
    site: Slug | None = None


class NetDevice(_Model):
    id: Slug
    role: Fact[str] = unknown()  # router, firewall, switch, ap, modem
    vendor: Fact[str] = unknown()
    model: Fact[str] = unknown()
    address: Fact[Address] = unknown()
    firmware_cadence: Fact[str] = unknown()
    managed_via: Fact[str] = unknown()  # web ui, ssh, api, cloud controller
    secret_ref: SecretRef | None = None
    site: Slug | None = None


class Domain(_Model):
    id: Slug
    name: Fact[str] = unknown()  # the domain name itself, e.g. example.com
    registrar: Fact[str] = unknown()
    dns_provider: Fact[str] = unknown()  # where its DNS records are managed
    handles_email: Fact[bool] = unknown()
    mail_auth_configured: Fact[bool] = unknown()  # SPF, DKIM and DMARC


class Network(_Model):
    domains: list[Domain] = Field(default_factory=list)
    wan: list[WanLink] = Field(default_factory=list)
    subnets: list[Subnet] = Field(default_factory=list)
    devices: list[NetDevice] = Field(default_factory=list)
    dns: Fact[str] = unknown()
    dhcp: Fact[str] = unknown()


# --- systems.yaml -----------------------------------------------------------
class Host(_Model):
    id: Slug
    kind: Fact[str] = unknown()  # physical, vm, container, hypervisor
    os: Fact[str] = unknown()
    address: Fact[Address] = unknown()
    role: Fact[str] = unknown()
    owner: Slug | None = None  # a contact id
    runs_on: Slug | None = None  # another host id (vm -> hypervisor)
    patch_cadence: Fact[str] = unknown()
    backup_covered: Fact[bool] = unknown()
    internet_exposed: Fact[bool] = unknown()
    managed_via: Fact[str] = unknown()
    secret_ref: SecretRef | None = None
    site: Slug | None = None


class Service(_Model):
    id: Slug
    name: Fact[str] = unknown()
    host: Slug | None = None
    internet_exposed: Fact[bool] = unknown()
    owner: Slug | None = None
    criticality: Fact[str] = unknown()  # low, medium, high


class Systems(_Model):
    hosts: list[Host] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)


# --- identity.yaml ----------------------------------------------------------
class Identity(_Model):
    provider: Fact[str] = unknown()  # ad, entra, google, local, none
    sso: Fact[bool] = unknown()
    mfa_enforced: Fact[bool] = unknown()
    account_count: Fact[int] = unknown()
    offboarding_process: Fact[str] = unknown()


# --- backup.yaml ------------------------------------------------------------
class Backup(_Model):
    exists: Fact[bool] = unknown()
    tooling: Fact[str] = unknown()
    offsite: Fact[bool] = unknown()
    last_successful: Fact[date] = unknown()
    last_restore_test: Fact[date] = unknown()
    retention: Fact[str] = unknown()


# --- access.yaml ------------------------------------------------------------
class Access(_Model):
    vpn: Fact[str] = unknown()
    remote_admin: Fact[str] = unknown()  # how admins reach systems remotely
    reverse_proxy: Fact[str] = unknown()
    tunnel_or_cdn: Fact[str] = unknown()  # cloudflare, tailscale, ...


# --- email.yaml -------------------------------------------------------------
class Email(_Model):
    provider: Fact[str] = unknown()  # google, m365, self-hosted, isp, none
    filtering: Fact[str] = unknown()  # spam/phishing filtering in front of mail
    mailbox_count: Fact[int] = unknown()


# --- compliance.yaml --------------------------------------------------------
class Compliance(_Model):
    frameworks: Fact[str] = unknown()  # CIS, SOC 2, HIPAA, PCI, none
    regulated_data: Fact[str] = unknown()  # what sensitive data is held, in words
    cyber_insurance: Fact[bool] = unknown()
    last_audit: Fact[date] = unknown()
    data_retention_policy: Fact[str] = unknown()


# --- ops.yaml ---------------------------------------------------------------
class MaintenanceWindow(_Model):
    id: Slug
    days: list[str] = Field(default_factory=list)
    start: Clock
    end: Clock
    timezone: str = "UTC"


class OffLimits(_Model):
    id: Slug
    target: Fact[str] = unknown()  # host id, subnet, or description
    reason: Fact[str] = unknown()


class Ops(_Model):
    maintenance_windows: list[MaintenanceWindow] = Field(default_factory=list)
    off_limits: list[OffLimits] = Field(default_factory=list)
    change_policy: Fact[str] = unknown()
    on_call_process: Fact[str] = unknown()  # who is paged, how, in what order
    escalation_contact: Slug | None = None  # a contact id
    outage_notification: Fact[str] = unknown()  # how users hear about an outage
    monitoring: Fact[str] = unknown()
    ticketing: Fact[str] = unknown()


# --- the whole profile ------------------------------------------------------
# domain file name -> (attribute, model class)
DOMAINS: dict[str, tuple[str, type[_Model]]] = {
    "profile.yaml": ("meta", Meta),
    "org.yaml": ("org", Org),
    "network.yaml": ("network", Network),
    "systems.yaml": ("systems", Systems),
    "identity.yaml": ("identity", Identity),
    "backup.yaml": ("backup", Backup),
    "access.yaml": ("access", Access),
    "email.yaml": ("email", Email),
    "compliance.yaml": ("compliance", Compliance),
    "ops.yaml": ("ops", Ops),
}


class ProfileRefError(ValueError):
    """Cross-references or ids in the profile are inconsistent."""


class Profile(_Model):
    meta: Meta = Field(default_factory=Meta)
    org: Org = Field(default_factory=Org)
    network: Network = Field(default_factory=Network)
    systems: Systems = Field(default_factory=Systems)
    identity: Identity = Field(default_factory=Identity)
    backup: Backup = Field(default_factory=Backup)
    access: Access = Field(default_factory=Access)
    email: Email = Field(default_factory=Email)
    compliance: Compliance = Field(default_factory=Compliance)
    ops: Ops = Field(default_factory=Ops)

    def check_refs(self) -> None:
        """Ids unique within each list; every reference points at something real."""
        problems: list[str] = []

        def ids(label: str, items: list[Any]) -> set[str]:
            seen: set[str] = set()
            for it in items:
                if it.id in seen:
                    problems.append(f"duplicate {label} id {it.id!r}")
                seen.add(it.id)
            return seen

        sites = ids("site", self.org.sites)
        contacts = ids("contact", self.org.contacts)
        ids("wan link", self.network.wan)
        ids("subnet", self.network.subnets)
        ids("domain", self.network.domains)
        ids("device", self.network.devices)
        hosts = ids("host", self.systems.hosts)
        ids("service", self.systems.services)
        ids("maintenance window", self.ops.maintenance_windows)
        ids("off-limits", self.ops.off_limits)

        def ref(kind: str, owner: str, value: str | None, valid: set[str]) -> None:
            if value is not None and value not in valid:
                problems.append(f"{owner}: unknown {kind} {value!r}")

        for s in self.network.subnets:
            ref("site", f"subnet {s.id}", s.site, sites)
        for d in self.network.devices:
            ref("site", f"device {d.id}", d.site, sites)
        for h in self.systems.hosts:
            ref("site", f"host {h.id}", h.site, sites)
            ref("contact", f"host {h.id}", h.owner, contacts)
            ref("host", f"host {h.id}", h.runs_on, hosts)
            if h.runs_on == h.id:
                problems.append(f"host {h.id}: cannot run on itself")
        ref("contact", "ops escalation_contact", self.ops.escalation_contact, contacts)
        for sv in self.systems.services:
            ref("host", f"service {sv.id}", sv.host, hosts)
            ref("contact", f"service {sv.id}", sv.owner, contacts)
        if problems:
            raise ProfileRefError("; ".join(problems))

    def completeness(self) -> tuple[int, int]:
        """(known facts, total facts). Entities with no facts yet do not count."""
        from it_agent.profile.facts import iter_facts

        facts = [f for _, f in iter_facts(self)]
        return sum(f.known for f in facts), len(facts)
