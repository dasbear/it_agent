"""The question banks.

Adaptivity lives in the ``when`` predicates: an answer to an early question
(no backups, no directory, a VM rather than a hypervisor) removes or adds later
questions. Order matters: sections run top to bottom.

Question text is written for a non-technical operator (see docs/PRD.md,
"Who the interview is for"): plain words, everyday examples, and any
unavoidable technical term explained in the question itself. The ids, kinds
and profile fields are the contract — the wording is not.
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
            "What's the name of your business? (For a home, use the household's name.)",
            "org.name",
            why="So the reports we make for you have your name on them.",
        ),
        Question(
            "org.user_count",
            "About how many people use the computers and wifi here? A rough guess is fine.",
            "org.user_count",
            Kind.INT,
            why="So we ask the right follow-up questions for a place your size.",
        ),
        Question(
            "org.sites",
            "What places do you have? For example the shop, an office, a warehouse, "
            "your home. You can list more than one — separate them with commas.",
            "org.sites",
            Kind.ENTITIES,
        ),
        Question(
            "site.kind",
            "What kind of place is {entity}? For example an office, a shop, or a home.",
            "org.sites[].kind",
            Kind.CHOICE,
            ("office", "home", "datacenter", "colo", "cloud"),
            allow_other=True,
        ),
        Question(
            "org.contacts",
            "Who should we call when something breaks? Give me their names — "
            "you can list more than one, separated with commas.",
            "org.contacts",
            Kind.ENTITIES,
            why="So every computer and program can have a person attached to it, "
            "and we know who gets called when things go wrong.",
        ),
        Question(
            "contact.role",
            "What does {entity} do there? For example the owner, the manager, "
            "or the person who fixes the computers.",
            "org.contacts[].role",
        ),
        Question(
            "contact.on_call",
            "If something breaks at night or on a weekend, is {entity} the person who gets called?",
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
            "Who do you pay for your internet? For example Comcast, Spectrum, or "
            "Starlink. You can list more than one, separated with commas.",
            "network.wan",
            Kind.ENTITIES,
        ),
        Question(
            "wan.link_type",
            "What kind of connection is {entity} — cable, fiber, DSL (the kind that "
            "comes over a phone line), mobile data (LTE), or satellite?",
            "network.wan[].link_type",
            Kind.CHOICE,
            ("fibre", "cable", "dsl", "lte", "satellite"),
            allow_other=True,
        ),
        Question(
            "wan.static_ip",
            "Does {entity} give you an address number on the internet that never "
            "changes? That's called a static IP. Most small businesses don't have "
            "one, so 'no' is the usual answer.",
            "network.wan[].static_ip",
            Kind.BOOL,
            why="A number that never changes makes it simpler to reach your network from outside.",
        ),
        Question(
            "wan.failover",
            "If {entity} stops working, does your internet switch over to another "
            "connection on its own?",
            "network.wan[].failover",
            Kind.BOOL,
        ),
        Question(
            "net.subnets",
            "Is your network split into separate areas — for example one area for "
            "the office computers and a separate one for cameras and gadgets? If "
            "so, what do you call each area? List them separated with commas. "
            "If it's all one network, say 'none'.",
            "network.subnets",
            Kind.ENTITIES,
        ),
        Question(
            "subnet.cidr",
            "What numbers does {entity} use? This is the range written like "
            "192.168.1.0/24. You'll find it in your router's settings, in a spot "
            "labelled something like 'LAN' or 'DHCP'. If you can't find it, say "
            "'not sure' — please don't guess this one.",
            "network.subnets[].cidr",
        ),
        Question(
            "subnet.purpose",
            "What's {entity} for — what plugs into it or connects to it?",
            "network.subnets[].purpose",
        ),
        Question(
            "net.devices",
            "What boxes run your network? For example the router (the box your "
            "internet comes into), any wifi boxes, and any box with lots of "
            "network cables plugged into it. List them separated with commas.",
            "network.devices",
            Kind.ENTITIES,
        ),
        Question(
            "device.role",
            "What job does {entity} do? A router brings the internet in, a switch "
            "splits one cable into many plugs, an AP makes the wifi, a modem talks "
            "to the internet company, and a firewall is a guard that watches what "
            "comes in.",
            "network.devices[].role",
            Kind.CHOICE,
            ("router", "firewall", "switch", "ap", "modem"),
            allow_other=True,
        ),
        Question(
            "device.vendor",
            "Who makes {entity}? It's the name on the front of the box — for "
            "example Netgear, TP-Link, or Cisco.",
            "network.devices[].vendor",
        ),
        Question(
            "device.address",
            "What's the address number of {entity} — the one you'd type into a "
            "web browser to open its settings? It looks like 192.168.1.1, and "
            "it's often printed on a sticker on the box.",
            "network.devices[].address",
        ),
        Question(
            "device.managed_via",
            "How do you change the settings on {entity}? For example on its web "
            "page, in the maker's phone app or website, or some other way.",
            "network.devices[].managed_via",
            Kind.CHOICE,
            ("web ui", "ssh", "api", "cloud controller"),
            allow_other=True,
        ),
        Question(
            "net.dns",
            "Do you know what looks up website names for your network? That's "
            "called DNS — it turns names like google.com into numbers so "
            "computers can find them. Most people never change it, so 'not "
            "sure' is a fine answer here.",
            "network.dns",
        ),
        Question(
            "net.dhcp",
            "What hands out address numbers to computers when they join the "
            "network? That's called DHCP, and it's usually your router. Name "
            "it, or say 'not sure'.",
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
            "Which computers are always on, doing a job for the business — like "
            "the one that runs the till software or stores everyone's files? "
            "List them separated with commas. Laptops and phones that come and "
            "go don't count.",
            "systems.hosts",
            Kind.ENTITIES,
        ),
        Question(
            "host.kind",
            "Is {entity} a real computer you can touch? Answer 'physical' for a "
            "real box. If it's a pretend computer that runs inside another "
            "computer, answer 'vm'. A lighter kind of pretend computer is a "
            "'container'. If it's the machine that runs the pretend ones, "
            "answer 'hypervisor'.",
            "systems.hosts[].kind",
            Kind.CHOICE,
            ("physical", "vm", "container", "hypervisor"),
        ),
        Question(
            "host.runs_on",
            "Which computer does {entity} run inside? Pick one from the list.",
            "systems.hosts[].runs_on",
            Kind.REF,
            ref_to="systems.hosts",
            when=_host_is_guest,
            why="So we know what else stops working if that computer goes down.",
        ),
        Question(
            "host.os",
            "What system runs on {entity} — for example Windows 11, Windows "
            "Server, or Linux? Add the version if you know it.",
            "systems.hosts[].os",
        ),
        Question(
            "host.address",
            "What's the address number of {entity}? It looks like 192.168.1.50 — "
            "four numbers with dots between them. You might find it on a "
            "sticker, or in its settings under 'network'.",
            "systems.hosts[].address",
        ),
        Question(
            "host.role",
            "What's {entity} for? What job does it do for the business?",
            "systems.hosts[].role",
        ),
        Question(
            "host.owner",
            "Who looks after {entity}? Pick one from the people you've named.",
            "systems.hosts[].owner",
            Kind.REF,
            ref_to="org.contacts",
        ),
        Question(
            "host.patch_cadence",
            "How often does {entity} get its updates installed — the Windows "
            "updates and security fixes? For example 'every month', 'whenever "
            "it asks', or 'never'.",
            "systems.hosts[].patch_cadence",
            why="Computers that miss their updates are one of the most common "
            "problems we find, so this goes in your report.",
        ),
        Question(
            "host.backup_covered",
            "If {entity} died tomorrow, is what it holds included in your backups?",
            "systems.hosts[].backup_covered",
            Kind.BOOL,
        ),
        Question(
            "host.internet_exposed",
            "Can {entity} be reached from outside the building, over the "
            "internet — like from your house?",
            "systems.hosts[].internet_exposed",
            Kind.BOOL,
        ),
        Question(
            "host.managed_via",
            "When you need to change something on {entity}, how do you get into "
            "it? For example by opening its web page, or with a program that "
            "shows you its screen or a black typing window.",
            "systems.hosts[].managed_via",
            Kind.CHOICE,
            ("ssh", "rdp", "web ui", "api", "console"),
            allow_other=True,
        ),
        Question(
            "sys.services",
            "What programs do the work on those computers — the things people "
            "would miss if they stopped? For example the till software, the "
            "camera recording program, or the program that runs your website. "
            "List them separated with commas.",
            "systems.services",
            Kind.ENTITIES,
        ),
        Question(
            "service.host",
            "Which computer does {entity} run on? Pick one from the list.",
            "systems.services[].host",
            Kind.REF,
            ref_to="systems.hosts",
        ),
        Question(
            "service.criticality",
            "If {entity} stopped working, how bad would it be? Answer 'high' if "
            "the business basically stops, 'medium' if it's a real pain, or "
            "'low' if nobody would notice for a while.",
            "systems.services[].criticality",
            Kind.CHOICE,
            ("low", "medium", "high"),
        ),
        Question(
            "service.internet_exposed",
            "Can people reach {entity} from outside the building, over the internet?",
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
            "When someone logs in, where are their accounts kept? Answer "
            "'google' for Google accounts, 'entra' or 'ad' for a Microsoft-style "
            "office setup, 'local' if each computer has its own logins, or "
            "'none' if there are no real accounts.",
            "identity.provider",
            Kind.CHOICE,
            ("ad", "entra", "google", "local", "none"),
            allow_other=True,
        ),
        Question(
            "id.sso",
            "Can people sign in once and get into everything — that's called "
            "single sign-on — instead of typing a password for each program?",
            "identity.sso",
            Kind.BOOL,
            when=_has_identity,
        ),
        Question(
            "id.mfa",
            "When people log in, do they also need a code from their phone or "
            "an app, not just a password? That's called multi-factor "
            "authentication.",
            "identity.mfa_enforced",
            Kind.BOOL,
            when=_has_identity,
        ),
        Question(
            "id.accounts",
            "About how many user accounts are there — roughly how many people have a login?",
            "identity.account_count",
            Kind.INT,
            when=_has_identity,
        ),
        Question(
            "id.offboarding",
            "When someone leaves the business, what happens to their logins? "
            "For example, is there a list someone works through to turn them off?",
            "identity.offboarding_process",
            when=_has_identity,
        ),
        Question(
            "access.vpn",
            "How do you connect to the business computers from home or on the "
            "road? Name the program if you use one — for example a VPN app — "
            "or say 'none' if you can't.",
            "access.vpn",
        ),
        Question(
            "access.remote_admin",
            "How does the person who fixes your computers get into them from "
            "outside when something breaks?",
            "access.remote_admin",
        ),
        Question(
            "access.reverse_proxy",
            "Is there a gatekeeper program that stands in front of your "
            "internal programs and passes visitors through? It's called a "
            "reverse proxy. Most small businesses don't have one, so 'no' or "
            "'not sure' are fine answers.",
            "access.reverse_proxy",
        ),
        Question(
            "access.tunnel",
            "Do you use anything like Cloudflare or Tailscale to reach your "
            "network safely from outside? Name it, or say 'none'.",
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
            "Who do you get your email from? For example Google (Gmail), "
            "Microsoft (Outlook or Microsoft 365), or the company that "
            "provides your internet. Say 'none' if the business has no email.",
            "email.provider",
            Kind.CHOICE,
            ("google", "m365", "self-hosted", "isp", "none"),
            allow_other=True,
        ),
        Question(
            "net.domains",
            "What website names do you own — like yourbusiness.com? List them "
            "all, separated with commas, even ones you don't use for email.",
            "network.domains",
            Kind.ENTITIES,
            why="Website names expire if nobody renews them, and if one lapses "
            "your website and email can stop working.",
        ),
        Question(
            "domain.registrar",
            "Where did you buy {entity} — which company do you pay to keep it? "
            "For example GoDaddy, Cloudflare, or Google.",
            "network.domains[].registrar",
        ),
        Question(
            "domain.dns_provider",
            "Who looks after the settings that point {entity} at your website "
            "and email? That's often the same company you bought it from, or "
            "Cloudflare. If you don't know, say 'not sure'.",
            "network.domains[].dns_provider",
        ),
        Question(
            "domain.handles_email",
            "Is {entity} used for email addresses — like you@{entity}?",
            "network.domains[].handles_email",
            Kind.BOOL,
            when=_has_email,
        ),
        Question(
            "domain.mail_auth",
            "Are the anti-fake-email settings turned on for {entity}? They're "
            "called SPF, DKIM and DMARC, and they stop strangers sending email "
            "pretending to be you. If you've never heard of them, say 'not "
            "sure' — that's useful to know too.",
            "network.domains[].mail_auth_configured",
            Kind.BOOL,
            when=_domain_has_email,
            why="Without them, anyone can send email that looks like it came "
            "from you, and your real email is more likely to land in spam.",
        ),
        Question(
            "email.filtering",
            "What stops junk and scam emails before they reach people's "
            "inboxes? If your email company just handles it, say that — or "
            "say 'not sure'.",
            "email.filtering",
            when=_has_email,
        ),
        Question(
            "email.mailboxes",
            "About how many email addresses or mailboxes are there?",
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
            "Do you have backups — copies of your important files kept "
            "somewhere, so you could get them back if a computer died or was "
            "locked by criminals?",
            "backup.exists",
            Kind.BOOL,
        ),
        Question(
            "backup.tooling",
            "What makes those backups? For example a program, a plug-in drive, "
            "or a service you pay for.",
            "backup.tooling",
            when=_backups_exist,
        ),
        Question(
            "backup.offsite",
            "Is a copy of the backups kept somewhere away from this building — "
            "or online, in the cloud — so a fire or a theft here wouldn't take "
            "them too?",
            "backup.offsite",
            Kind.BOOL,
            when=_backups_exist,
        ),
        Question(
            "backup.last_successful",
            "When did a backup last finish properly? Give the date like "
            "2026-03-15 if you know it — or say 'not sure'.",
            "backup.last_successful",
            Kind.DATE,
            when=_backups_exist,
        ),
        Question(
            "backup.last_restore_test",
            "When did anyone last test getting files back from the backups — "
            "actually pulling a file out to check it works? Give the date "
            "like 2026-03-15, or say 'not sure'.",
            "backup.last_restore_test",
            Kind.DATE,
            when=_backups_exist,
            why="A backup nobody has tested is a hope, not a backup — plenty "
            "of businesses only find out theirs doesn't work on the worst "
            "possible day.",
        ),
        Question(
            "backup.retention",
            "How far back do your backups go? For example, could you get a "
            "file back from last week, last month, or last year?",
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
            "Are there set times when it's OK to restart things or make "
            "changes — like Saturday night when the shop is shut? Write each "
            "one like this: sat,sun 20:00-23:00. Or say 'none' if changes can "
            "happen any time.",
            "ops.maintenance_windows",
            Kind.WINDOWS,
        ),
        Question(
            "ops.off_limits",
            "Is there anything I should never touch, change, or restart — for "
            "example the camera recorder, or the computer that runs the till? "
            "Give me its address number (like 192.168.1.50), a whole range of "
            "numbers (like 192.168.1.0/24), or the name of a computer or "
            "device you've already told me about. You can list more than "
            "one, separated with commas. If there's nothing, say 'nothing'.",
            "ops.off_limits",
            Kind.TARGETS,
            why="Anything on this list is treated as hands-off, always — it's "
            "checked before anything is done on your network.",
        ),
        Question(
            "off_limits.reason",
            "Why should {entity} be left alone? What would happen if it was restarted or changed?",
            "ops.off_limits[].reason",
        ),
        Question(
            "ops.on_call_process",
            "If something breaks in the middle of the night, who gets "
            "contacted, and how — a phone call, a text?",
            "ops.on_call_process",
        ),
        Question(
            "ops.escalation",
            "If that person can't be reached, who's next? Pick one from the people you've named.",
            "ops.escalation_contact",
            Kind.REF,
            ref_to="org.contacts",
        ),
        Question(
            "ops.outage_notification",
            "If the computers or the internet go down, how do your staff or customers find out?",
            "ops.outage_notification",
        ),
        Question(
            "ops.change_policy",
            "Before someone changes something on the computers, who has to "
            "say it's OK? Or can anyone just go ahead?",
            "ops.change_policy",
        ),
        Question(
            "ops.monitoring",
            "Is anything keeping an eye on your computers and warning you when "
            "something's wrong? Name it, or say 'none'.",
            "ops.monitoring",
        ),
        Question(
            "ops.ticketing",
            "When something breaks, where is it written down — a program, an "
            "email, a notebook by the register, or nowhere at all?",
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
            "Do any rules or standards apply to your business — like HIPAA "
            "for medical records, PCI for card payments, or SOC 2? Name "
            "them, or say 'none' if there aren't any.",
            "compliance.frameworks",
        ),
        Question(
            "compliance.regulated_data",
            "What private information do you keep? For example customer "
            "details, card numbers, medical records, or children's information.",
            "compliance.regulated_data",
            when=_regulated,
        ),
        Question(
            "compliance.last_audit",
            "When was the last time someone from outside checked how you "
            "handle that — an audit or a formal review? Give the date like "
            "2026-03-15, or say 'not sure'.",
            "compliance.last_audit",
            Kind.DATE,
            when=_regulated,
        ),
        Question(
            "compliance.retention",
            "Is there a written rule for how long you keep information and when you delete it?",
            "compliance.data_retention_policy",
            when=_regulated,
        ),
        Question(
            "compliance.insurance",
            "Do you have cyber insurance — insurance that helps pay if you're "
            "hacked, or if your computers get locked and held for ransom?",
            "compliance.cyber_insurance",
            Kind.BOOL,
        ),
    ),
)

BANKS: tuple[Section, ...] = (SITES, WAN, SYSTEMS, IDENTITY, EMAIL, BACKUP, COMPLIANCE, OPS)
