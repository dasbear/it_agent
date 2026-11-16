"""The question banks.

Adaptivity lives in the ``when`` predicates: an answer to an early question
(no backups, no directory, a VM rather than a hypervisor) removes or adds later
questions. Order matters: sections run top to bottom.
"""

from __future__ import annotations

from it_agent.interview.questions import Kind, Question, Section
from it_agent.profile.facts import NOT_APPLICABLE, Fact
from it_agent.profile.models import Profile


def _is(fact: Fact, *values: object) -> bool:
    return fact.known and fact.value in values


def _backups_exist(p: Profile, _e: object) -> bool:
    return _is(p.backup.exists, True)


def _has_identity(p: Profile, _e: object) -> bool:
    return not _is(p.identity.provider, "none")


def _has_email(p: Profile, _e: object) -> bool:
    return not _is(p.email.provider, "none")


def _domain_has_email(p: Profile, domain) -> bool:
    return _is(domain.handles_email, True)


def _regulated(p: Profile, _e: object) -> bool:
    f = p.compliance.frameworks
    return f.value != NOT_APPLICABLE and not _is(f, "none")


def _host_is_guest(p: Profile, host) -> bool:
    return _is(host.kind, "vm", "container")


SITES = Section(
    "sites",
    "Sites and organisation",
    (
        Question(
            "org.name",
            "What is the organisation or household called?",
            "org.name",
            why="Names the profile and the reports.",
        ),
        Question(
            "org.user_count",
            "Roughly how many people use this network?",
            "org.user_count",
            Kind.INT,
            why="Sizes the identity and support questions that follow.",
        ),
        Question(
            "org.sites",
            "Which sites or locations are there? (comma separated, e.g. home, garage)",
            "org.sites",
            Kind.ENTITIES,
        ),
        Question(
            "site.kind",
            "What kind of place is {entity}?",
            "org.sites[].kind",
            Kind.CHOICE,
            ("office", "home", "datacenter", "colo", "cloud"),
            allow_other=True,
        ),
        Question(
            "org.contacts",
            "Who administers or is called when something breaks? (names, comma separated)",
            "org.contacts",
            Kind.ENTITIES,
            why="Hosts and services can then be given an owner, and on-call is known.",
        ),
        Question(
            "contact.role",
            "What is {entity}'s role?",
            "org.contacts[].role",
        ),
        Question(
            "contact.on_call",
            "Is {entity} on call for outages?",
            "org.contacts[].on_call",
            Kind.BOOL,
        ),
    ),
)

WAN = Section(
    "wan",
    "Internet and network",
    (
        Question(
            "wan.links",
            "Which internet connections do you have? (e.g. comcast, starlink)",
            "network.wan",
            Kind.ENTITIES,
        ),
        Question(
            "wan.link_type",
            "What type of connection is {entity}?",
            "network.wan[].link_type",
            Kind.CHOICE,
            ("fibre", "cable", "dsl", "lte", "satellite"),
            allow_other=True,
        ),
        Question(
            "wan.static_ip",
            "Does {entity} give you a static public IP?",
            "network.wan[].static_ip",
            Kind.BOOL,
            why="Decides whether remote access needs dynamic DNS or a tunnel.",
        ),
        Question(
            "wan.failover",
            "Does traffic fail over to another connection if {entity} goes down?",
            "network.wan[].failover",
            Kind.BOOL,
        ),
        Question(
            "net.subnets",
            "Which subnets or VLANs exist? Name them, e.g. lan, iot, servers",
            "network.subnets",
            Kind.ENTITIES,
        ),
        Question(
            "subnet.cidr",
            "What is the address range of {entity}? (CIDR, e.g. 192.168.1.0/24)",
            "network.subnets[].cidr",
        ),
        Question(
            "subnet.purpose",
            "What is {entity} used for?",
            "network.subnets[].purpose",
        ),
        Question(
            "net.devices",
            "Which network devices are there? (router, firewall, switches, APs)",
            "network.devices",
            Kind.ENTITIES,
        ),
        Question(
            "device.role",
            "What does {entity} do?",
            "network.devices[].role",
            Kind.CHOICE,
            ("router", "firewall", "switch", "ap", "modem"),
            allow_other=True,
        ),
        Question(
            "device.vendor",
            "Who makes {entity}?",
            "network.devices[].vendor",
        ),
        Question(
            "device.address",
            "What is the management IP of {entity}?",
            "network.devices[].address",
        ),
        Question(
            "device.managed_via",
            "How do you manage {entity}?",
            "network.devices[].managed_via",
            Kind.CHOICE,
            ("web ui", "ssh", "api", "cloud controller"),
            allow_other=True,
        ),
        Question(
            "net.dns",
            "What provides DNS for the network?",
            "network.dns",
        ),
        Question(
            "net.dhcp",
            "What provides DHCP?",
            "network.dhcp",
        ),
    ),
)

SYSTEMS = Section(
    "systems",
    "Servers and services",
    (
        Question(
            "sys.hosts",
            "Which servers, hypervisors and other hosts do you run? (comma separated)",
            "systems.hosts",
            Kind.ENTITIES,
        ),
        Question(
            "host.kind",
            "Is {entity} physical, a VM, a container or a hypervisor?",
            "systems.hosts[].kind",
            Kind.CHOICE,
            ("physical", "vm", "container", "hypervisor"),
        ),
        Question(
            "host.runs_on",
            "Which host does {entity} run on?",
            "systems.hosts[].runs_on",
            Kind.REF,
            ref_to="systems.hosts",
            when=_host_is_guest,
            why="Lets the agent work out what breaks when a hypervisor goes down.",
        ),
        Question(
            "host.os",
            "What does {entity} run? (OS and version)",
            "systems.hosts[].os",
        ),
        Question(
            "host.address",
            "What is the IP address of {entity}?",
            "systems.hosts[].address",
        ),
        Question(
            "host.role",
            "What is {entity} for?",
            "systems.hosts[].role",
        ),
        Question(
            "host.owner",
            "Who owns or looks after {entity}?",
            "systems.hosts[].owner",
            Kind.REF,
            ref_to="org.contacts",
        ),
        Question(
            "host.patch_cadence",
            "How often is {entity} patched?",
            "systems.hosts[].patch_cadence",
            why="Patch gaps are one of the most common findings in the risk report.",
        ),
        Question(
            "host.backup_covered",
            "Is {entity} included in your backups?",
            "systems.hosts[].backup_covered",
            Kind.BOOL,
        ),
        Question(
            "host.internet_exposed",
            "Is {entity} reachable from the internet?",
            "systems.hosts[].internet_exposed",
            Kind.BOOL,
        ),
        Question(
            "host.managed_via",
            "How do you administer {entity}?",
            "systems.hosts[].managed_via",
            Kind.CHOICE,
            ("ssh", "rdp", "web ui", "api", "console"),
            allow_other=True,
        ),
        Question(
            "sys.services",
            "Which services run on these hosts? (e.g. gitlab, nginx-proxy-manager)",
            "systems.services",
            Kind.ENTITIES,
        ),
        Question(
            "service.host",
            "Which host runs {entity}?",
            "systems.services[].host",
            Kind.REF,
            ref_to="systems.hosts",
        ),
        Question(
            "service.criticality",
            "How bad is it if {entity} is down?",
            "systems.services[].criticality",
            Kind.CHOICE,
            ("low", "medium", "high"),
        ),
        Question(
            "service.internet_exposed",
            "Is {entity} reachable from the internet?",
            "systems.services[].internet_exposed",
            Kind.BOOL,
        ),
    ),
)

IDENTITY = Section(
    "identity",
    "Identity and access",
    (
        Question(
            "id.provider",
            "Where do user accounts live?",
            "identity.provider",
            Kind.CHOICE,
            ("ad", "entra", "google", "local", "none"),
            allow_other=True,
        ),
        Question(
            "id.sso",
            "Is single sign-on in use?",
            "identity.sso",
            Kind.BOOL,
            when=_has_identity,
        ),
        Question(
            "id.mfa",
            "Is multi-factor authentication enforced for everyone?",
            "identity.mfa_enforced",
            Kind.BOOL,
            when=_has_identity,
        ),
        Question(
            "id.accounts",
            "About how many accounts exist?",
            "identity.account_count",
            Kind.INT,
            when=_has_identity,
        ),
        Question(
            "id.offboarding",
            "What happens to accounts when someone leaves?",
            "identity.offboarding_process",
            when=_has_identity,
        ),
        Question(
            "access.vpn",
            "How do people connect remotely? (VPN product, or none)",
            "access.vpn",
        ),
        Question(
            "access.remote_admin",
            "How do admins reach systems from outside?",
            "access.remote_admin",
        ),
        Question(
            "access.reverse_proxy",
            "Is there a reverse proxy in front of internal services?",
            "access.reverse_proxy",
        ),
        Question(
            "access.tunnel",
            "Do you use a tunnel or CDN (Cloudflare, Tailscale, ...)?",
            "access.tunnel_or_cdn",
        ),
    ),
)

EMAIL = Section(
    "email",
    "Email and domains",
    (
        Question(
            "email.provider",
            "Who hosts your email?",
            "email.provider",
            Kind.CHOICE,
            ("google", "m365", "self-hosted", "isp", "none"),
            allow_other=True,
        ),
        Question(
            "net.domains",
            "Which domain names do you own or manage? List all of them, "
            "even ones that don't handle email.",
            "network.domains",
            Kind.ENTITIES,
            why="Domains expire and their DNS is a quiet single point of failure.",
        ),
        Question(
            "domain.registrar",
            "Where is {entity} registered?",
            "network.domains[].registrar",
        ),
        Question(
            "domain.dns_provider",
            "Where is the DNS for {entity} managed? (Cloudflare, registrar, ...)",
            "network.domains[].dns_provider",
        ),
        Question(
            "domain.handles_email",
            "Is {entity} used for email?",
            "network.domains[].handles_email",
            Kind.BOOL,
            when=_has_email,
        ),
        Question(
            "domain.mail_auth",
            "Are SPF, DKIM and DMARC set up for {entity}?",
            "network.domains[].mail_auth_configured",
            Kind.BOOL,
            when=_domain_has_email,
            why="Without them your mail is easy to spoof and may land in spam.",
        ),
        Question(
            "email.filtering",
            "What filters spam and phishing before it reaches mailboxes?",
            "email.filtering",
            when=_has_email,
        ),
        Question(
            "email.mailboxes",
            "About how many mailboxes are there?",
            "email.mailbox_count",
            Kind.INT,
            when=_has_email,
        ),
    ),
)

BACKUP = Section(
    "backup",
    "Backups",
    (
        Question(
            "backup.exists",
            "Do you have backups?",
            "backup.exists",
            Kind.BOOL,
        ),
        Question(
            "backup.tooling",
            "What do you use for backups?",
            "backup.tooling",
            when=_backups_exist,
        ),
        Question(
            "backup.offsite",
            "Is there a copy stored off-site or in the cloud?",
            "backup.offsite",
            Kind.BOOL,
            when=_backups_exist,
        ),
        Question(
            "backup.last_successful",
            "When did a backup last succeed? (YYYY-MM-DD)",
            "backup.last_successful",
            Kind.DATE,
            when=_backups_exist,
        ),
        Question(
            "backup.last_restore_test",
            "When did you last test restoring from backup? (YYYY-MM-DD)",
            "backup.last_restore_test",
            Kind.DATE,
            when=_backups_exist,
            why="An untested backup is a hope, not a backup.",
        ),
        Question(
            "backup.retention",
            "How long are backups kept?",
            "backup.retention",
            when=_backups_exist,
        ),
    ),
)

OPS = Section(
    "ops",
    "Operations and limits",
    (
        Question(
            "ops.windows",
            "When are changes allowed? e.g. 'sat,sun 02:00-06:00 America/Chicago'. "
            "Separate several with ';'. Answer 'none' if there is no window.",
            "ops.maintenance_windows",
            Kind.WINDOWS,
        ),
        Question(
            "ops.off_limits",
            "What must the agent never touch? (hosts, subnets or systems, comma separated)",
            "ops.off_limits",
            Kind.ENTITIES,
            why="Becomes a hard exclusion list, checked alongside the scope file.",
        ),
        Question(
            "off_limits.reason",
            "Why is {entity} off limits?",
            "ops.off_limits[].reason",
        ),
        Question(
            "ops.on_call_process",
            "When something breaks out of hours, who is contacted and how?",
            "ops.on_call_process",
        ),
        Question(
            "ops.escalation",
            "If that person can't be reached, who is next?",
            "ops.escalation_contact",
            Kind.REF,
            ref_to="org.contacts",
        ),
        Question(
            "ops.outage_notification",
            "How do users find out about an outage or planned downtime?",
            "ops.outage_notification",
        ),
        Question(
            "ops.change_policy",
            "How are changes approved today?",
            "ops.change_policy",
        ),
        Question(
            "ops.monitoring",
            "What monitoring is in place?",
            "ops.monitoring",
        ),
        Question(
            "ops.ticketing",
            "Where are issues tracked?",
            "ops.ticketing",
        ),
    ),
)

COMPLIANCE = Section(
    "compliance",
    "Compliance and data",
    (
        Question(
            "compliance.frameworks",
            "Which standards or regulations apply? (CIS, SOC 2, HIPAA, PCI, or none)",
            "compliance.frameworks",
        ),
        Question(
            "compliance.regulated_data",
            "What sensitive data do you hold? (customer records, health, payment, ...)",
            "compliance.regulated_data",
            when=_regulated,
        ),
        Question(
            "compliance.last_audit",
            "When was the last audit or formal review? (YYYY-MM-DD)",
            "compliance.last_audit",
            Kind.DATE,
            when=_regulated,
        ),
        Question(
            "compliance.retention",
            "Is there a written data retention policy?",
            "compliance.data_retention_policy",
            when=_regulated,
        ),
        Question(
            "compliance.insurance",
            "Do you carry cyber insurance?",
            "compliance.cyber_insurance",
            Kind.BOOL,
        ),
    ),
)

BANKS: tuple[Section, ...] = (SITES, WAN, SYSTEMS, IDENTITY, EMAIL, BACKUP, COMPLIANCE, OPS)
