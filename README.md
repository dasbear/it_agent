# IT_Agent

An agent you drop into a network. Through an adaptive questionnaire and
read-only discovery it builds a living model of that network, then helps
maintain and run day-to-day IT operations: monitoring, reporting, and
approved changes via runbooks.

**Status:** Phases 0–3 (foundation, interview/profile, read-only discovery,
monitoring & digests) and guided SSH enrollment (`enroll ssh`) are implemented.
Phase 4 (runbooks & approved actions), Phase 5 (chat & ticketing), and remaining
deployment wizards are next. First deployment target is the home lab; eventual
target customer is the small/medium business (SMB).

## Docs

- `docs/PRD.md` — problem, users, scope in/out, trust model
- `docs/ROADMAP.md` — phased plan with exit criteria
- `docs/IDEAS.md` — feature brainstorm and open questions
- `docs/decisions/` — architecture decision records (0001: scanning and CMDB — build vs use existing tools)

## Stack

Python 3.11+ (`pydantic`, `pyyaml`); Claude Agent SDK planned for chat/planning
phases (Phases 0–3 run deterministically with no model calls yet). SQLite for
inventory, monitoring state, and hash-chained audit log; git-backed YAML/Markdown
for the network profile.

## Principles

1. **Observe, propose, then act.** Read-only by default; changes need approval
   unless a runbook is explicitly pre-approved.
2. **One audited tool layer.** The model never gets a raw shell or raw secrets.
3. **Scope is an explicit boundary.** The agent cannot touch anything outside
   `scope.yaml` (cryptographic signing planned; schema and CIDR bounds are
   enforced today).
4. **Network text is data, never instructions.** Hostnames, SNMP strings and
   logs are attacker-controllable.

## Quick try

```bash
mkdir -p ~/.it-agent && cp scope.example.yaml ~/.it-agent/scope.yaml
uv run it-agent run hello --target 192.168.1.10 --reason "smoke test"
uv run it-agent kill engage --reason "drill"   # freezes tier 1/2 actions
uv run it-agent audit verify
uv run it-agent interview            # build the network profile; q saves and quits
uv run it-agent interview --status   # completeness, gaps, next question
uv run it-agent report               # risks and gaps from the profile (--format json)
uv run it-agent discover sweep 192.168.1.0/24 --reason "weekly inventory"   # needs scope.yaml
uv run it-agent discover sweep 192.168.1.0/24 --reason "weekly inventory" --backend nmap   # same sweep via nmap (needs the nmap binary)
uv run it-agent discover ssh 192.168.1.10 --user itagent --identity env:ssh-pve1 --reason "host facts"   # read-only SSH fact collection
uv run it-agent discover proxmox 192.168.1.10 --token-id itagent@pve!agent --identity env:pve1 --reason "cluster inventory"   # read-only Proxmox API collection
uv run it-agent discover unifi 192.168.1.1 --user admin --identity env:unifi-udm --reason "network picture"   # UniFi devices + clients
uv run it-agent discover npm 192.168.1.5 --user admin@example.com --identity env:npm-admin --reason "proxy picture"   # NPM proxy hosts (HTTPS; --allow-http opts in)
uv run it-agent discover diff        # what the sweep found vs what the profile says
uv run it-agent discover drift       # what changed since the previous sweep of the same range
uv run it-agent enroll ssh           # guided SSH key setup for health checks (Tier 1)
uv run it-agent monitor run --reason "daily health check"   # cert, disk, patches, backup, dns, dhcp, uptime
uv run it-agent monitor findings     # currently active findings grouped by severity
uv run it-agent monitor digest --days 7   # Markdown weekly digest
```

## Sweep backends

`discover sweep` has two probe backends (decision 0001). The default,
`--backend stdlib`, probes with ping, a plain TCP connect and the ARP
table — no dependencies, and it works with no scanner installed. The
opt-in `--backend nmap` runs the same sweep through nmap: a fixed
connect-scan (`-sT`) invocation behind the same gate, with the same
scope, off-limits, port-list and recording rules. There is no way to
pass extra nmap options through the CLI; excluded addresses are both
passed to nmap with `--exclude` and filtered out of its output, and
the XML is treated as untrusted data (size-capped, no DTDs, hostnames
sanitised before they are stored). Each sweep records which backend
produced it, and drift compares sweeps by their probed port lists, so
stdlib and nmap sweeps of the same range can be mixed freely. If nmap
is not installed, the nmap backend fails with a clear error and the
stdlib backend is unaffected. While the kill switch is engaged, the
CLI refuses to launch nmap at all.

## Drift: what counts as a change

`discover drift` compares stored sweeps only — no new probes — and guards
against false drift:

- **Ports** are compared only in the intersection of the two sweeps' probed
  lists. Run both sweeps with the same `--ports` to compare all of them;
  ports probed in only one sweep are listed as not compared.
- **Skipped addresses** (off-limits or out of scope in one sweep) are
  reported as not probed, never as new or vanished.
- **`--from N --to M`** requires both sweeps to cover the same range and
  `N < M`; anything else is refused with an error.
- **MACs** are tracked: a changed MAC at one IP is a finding, and the same
  MAC at a new IP is a moved device, not a vanished plus a new one. A host
  that changes both IP and MAC cannot be recognised, and is reported as one
  vanished plus one new device.
- **Flapping:** a device counts as vanished only after missing 2 consecutive
  sweeps; missing just the latest sweep is "possibly vanished". A device
  that was seen before, missed a sweep, and is back is "returned", not new.
- **Profile conflicts** cover only what the profile asserts (addresses):
  a listed device confirmed vanished. Port changes are not conflicts — the
  profile records no ports — and new devices are reconcile's finding. In
  `report`, drift findings already covered by reconcile are dropped, so
  each change is reported once.

## SSH connector and secrets

`discover ssh` collects host facts (hostname, OS, kernel, uptime) from one
host in scope, through the gate, Tier 0. What it can do on the host is
fixed: an allowlist of four read-only commands (`hostname`,
`cat /etc/os-release`, `uname -srm`, `cat /proc/uptime`), always run as
fixed argument lists — there is no way to ask for another command.
Facts land in the inventory (`host_facts`); a hostname that disagrees
with the latest sweep or the profile is printed as a conflict, never
silently overwritten.

Credentials are handles, never secrets. `--identity env:ssh-pve1` tells
the connector to read the key file's *path* from the environment
variable `IT_AGENT_SECRET_SSH_PVE1`:

```bash
export IT_AGENT_SECRET_SSH_PVE1=~/.ssh/it-agent-pve1   # path to the key file
```

The key itself is read only by the ssh client. Handles resolve through
a secrets-backend interface (`it_agent/secrets.py`), so Vaultwarden can
replace env later without touching the connector. A missing or empty
variable is an error — there is no fallback to your default keys. Host
keys are verified against your `known_hosts` with
`StrictHostKeyChecking=yes`: an unknown or changed key fails the
collection. Use a dedicated, least-privilege account and key per host.

## Proxmox connector and API tokens

`discover proxmox` collects an inventory picture from one Proxmox VE
host (version, nodes, VMs, LXCs, storages) in scope, through the gate,
Tier 0. What it can ask the API is fixed: a GET-only allowlist
(`/version`, `/nodes`, `/cluster/resources`, and per-node
`status`/`storage`) — there is no way to name another endpoint, and
node names taken from API responses are validated before they can
become part of a path. Facts land in the inventory (`pve_*` tables);
a node the profile lists at a different address, or a name that
disagrees with the latest sweep, is printed as a conflict, never
silently overwritten. One endpoint failing is recorded and the rest
of the picture is kept.

Authentication is a Proxmox API token. The token *id*
(`user@realm!tokenname`) is passed in the open with `--token-id`; the
token *secret* is a secrets handle, like SSH — but note the
difference: for SSH the `env:` value is a key *file path*, while for
Proxmox the `env:` value *is* the token secret itself:

```bash
export IT_AGENT_SECRET_PVE1='<the token secret>'   # the secret itself
```

The secret is sent only in the `Authorization` header — never in a
URL — and never appears in output, the audit log, or the inventory.
Redirects from the API are refused, so the header can never be
forwarded to another host.

TLS is verified by default. A homelab Proxmox usually has a
self-signed certificate: export the node's certificate/CA and pass
`--ca-file <path>` to verify properly. `--allow-insecure-tls` skips
verification entirely; it is off by default, prints a loud warning,
and is recorded in the audit log and the inventory. Prefer
`--ca-file`, and use a dedicated least-privilege token (read-only
role) for the agent.

## UniFi and Nginx Proxy Manager connectors

`discover unifi` and `discover npm` collect from the lab's UniFi Dream
Machine Pro (UniFi OS) and Nginx Proxy Manager, both Tier 0 through the
gate like SSH. Each login is a single auth exchange — a `POST` that
trades the password for a session (UniFi cookie + CSRF token, NPM
bearer token) — after which every data request is a `GET` on a fixed
allowlist; the UniFi session is logged out at the end. Unlike SSH, the
`env:` handle here resolves to the password itself:

```bash
export IT_AGENT_SECRET_UNIFI_UDM='…'        # the UniFi password
export IT_AGENT_SECRET_NPM_ADMIN='…'        # the NPM password
```

Passwords, session cookies, CSRF tokens and bearer tokens are never
printed, logged or stored: error messages carry a status and fixed
text, never a response body. Redirects are refused, so a session is
never forwarded to another origin. TLS is verified by default
(`--ca-file` for a private CA); `--allow-insecure-tls` disables
verification, warns loudly, and is recorded in the audit log and the
inventory row. NPM is HTTPS by default — plain HTTP needs the explicit
`--allow-http` flag (also warned and recorded); asking for port 81
alone never downgrades. Facts land in the inventory (`unifi_*`,
`npm_*` tables); disagreements with the sweep or profile are printed
as conflicts, never silently overwritten.

## Monitoring and digests

`it-agent monitor run` runs seven Tier 0 health checks through the gate:
`cert` (TLS expiry + chain verification), `disk` (SSH `df -P -k` and Proxmox
storage fullness), `patches` (SSH `apt list --upgradable`), `backup`
(Proxmox backup archive freshness), `dns` (recorded expectations vs live
resolution), `dhcp` (MAC conflicts and pool usage from inventory), and
`uptime` (reboot detection). Findings are persisted and deduplicated in
SQLite; alerts fire on activation, escalation, resolution, and reactivation,
and targets that cannot be evaluated degrade to stated coverage gaps rather
than clearing active findings. Thresholds can be overridden in
`~/.it-agent/monitor.yaml`. Exit code `2` indicates at least one critical
finding is active. Use `it-agent monitor findings` for current active issues
and `it-agent monitor digest --days 7` for a Markdown weekly digest.

## Guided enrollment

`it-agent enroll ssh` is a Tier 1 interactive wizard written in plain
language for a non-technical operator. It generates an Ed25519 key in
`~/.it-agent/keys/`, records its handle in `~/.it-agent/secrets.env`,
verifies host keys (refusing changed fingerprints), and authorizes the key
on selected in-scope, non-off-limits hosts — either letting each host prompt
directly or accepting a single shared password kept in a wiped memory buffer
and never saved anywhere.

## Development

```bash
uv sync                # install deps
uv run pytest -q       # tests
uv run ruff check . && uv run ruff format --check .
```

Work happens on branches and merges via merge request so CI (lint, tests,
SAST, secret detection) runs first.
