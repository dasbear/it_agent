# Roadmap

Stack (decided): Python + Claude Agent SDK, SQLite for state/audit,
YAML/Markdown for the network profile.

First network: the home lab (Proxmox, Nginx Proxy Manager, Cloudflare, GitLab).
Eventual customer: SMB.

## Phase 0 — Foundation (1–2 wks)
- [x] Repo skeleton, packaging, lint + test CI alongside SAST/secret detection
- [x] Tool-wrapper layer: every tool declares a tier (0/1/2); layer enforces it
- [x] Append-only audit log
- [x] Scope file format + enforcement
- [x] Kill switch
- [x] CLI: `it-agent run|tools|kill|audit|scope`
- **Done when:** a "hello" tool runs through tier check, scope check and audit log. ✅

## Phase 1 — Questionnaire and profile (2 wks)
- [x] Adaptive interview engine (follow-ups driven by earlier answers): deterministic,
      resumable, `it-agent interview`; no model calls yet
- [x] Question banks: sites/WAN, network gear, servers/hypervisors, identity, email,
      backup, remote access, compliance, on-call, maintenance windows, off-limits systems
- [x] Versioned network profile (human-readable, diffable): schema, loader, secret lint, git-backed store.
      Schema v2: multiple domains; v1 profiles migrate automatically on load
- [x] Risk and gaps report ("backups exist — when was the last restore test?"):
      `it-agent report [--format json]`; rules in `src/it_agent/report/rules.py`
- **Done when:** a 20-minute lab interview yields a profile rated ~80% right.

## Phase 2 — Discovery, read-only (2–3 wks)
- [x] Network sweep within scope (ping, TCP connect, ARP table; stdlib only, nmap can plug in later):
      `it-agent discover sweep`; honours the profile's off-limits list and refuses if it can't
      Nmap backend is done (decision 0001): `it-agent discover sweep --backend nmap`
      runs a fixed connect scan (`-sT`, no UDP/OS-detection/scripts, no option
      passthrough) through the same gate and range partitioning, parses the
      XML as untrusted data into the same sightings, and records the backend
      per sweep; excluded addresses are enforced via `--exclude` and by
      post-filtering. The stdlib backend remains the default fallback and
      needs no nmap binary.
- [x] Connectors: SSH (Linux, read-only), Proxmox API, firewall/router API,
      reverse proxy
      SSH is done: `it-agent discover ssh` (Tier 0, through the gate) collects
      hostname, OS, kernel and uptime with a fixed allowlist of read-only
      commands — no arbitrary command execution. Key auth only, the key file
      resolved from a secrets handle (`env:` backend for the lab, see
      docs/IDEAS.md), host keys verified strictly against known_hosts, facts
      recorded in the inventory, disagreements with the sweep/profile
      surfaced as conflicts.
      Proxmox is done: `it-agent discover proxmox` (Tier 0, through the gate)
      collects version, nodes, VMs, LXCs and storages with a fixed GET-only
      endpoint allowlist — no user-supplied endpoints, API-returned node
      names validated before they reach a path. The API token secret comes
      from a secrets handle (`env:` backend; the value is the secret itself,
      sent only in the Authorization header), redirects are refused, TLS is
      verified by default with a `--ca-file` option for self-signed homelab
      certs (an explicit `--allow-insecure-tls` opt-in is audited), facts
      recorded in the inventory, disagreements with the sweep/profile
      surfaced as conflicts.
      UniFi (firewall/router) and Nginx Proxy Manager (reverse proxy) are
      done: `it-agent discover unifi` and
      `it-agent discover npm` (both Tier 0, through the gate). Each login
      is a single auth-exchange POST (UniFi session cookie + CSRF token;
      NPM bearer token); every data request is a GET on a fixed allowlist.
      Passwords resolve from `env:` handles (the value is the password
      itself here, not a key path) and never reach output, audit or the
      inventory; redirects are refused; TLS is verified by default with
      `--ca-file` and a warned, recorded `--allow-insecure-tls` opt-in;
      NPM is HTTPS by default and plain HTTP needs the recorded
      `--allow-http` opt-in. Facts land in the inventory (`unifi_*`,
      `npm_*` tables); disagreements surface as conflicts. With SSH,
      Proxmox, UniFi and NPM all landed, this box is ticked.
- [x] Asset inventory (SQLite) and reconcile against profile: unlisted devices, listed-but-silent
      systems, risky services (`discover list|diff`, and merged into `report`)
- [x] Drift over time: new/vanished devices between sweeps, port changes, conflicts written to the profile
      (`discover drift [--from N --to M]`, merged into `report`). Conflicts are surfaced as
      findings, not auto-edits: the profile file is never changed by drift.
      False drift guarded against: ports compared only in the intersection of
      the probed lists, skipped addresses reported as not probed, `--from/--to`
      must cover the same range in order, MAC changes and moves detected,
      vanished only after 2 consecutive misses (1 miss is "possibly vanished",
      a return after a miss is "returned"), conflicts limited to what the
      profile asserts (addresses, not ports), and report findings de-duplicated
      against reconcile.
- **Done when:** it finds a device/service the operator forgot about.

## Phase 3 — Monitoring and reporting (2 wks)
- [x] Health checks: disk, cert expiry, patches, backup status, DNS/DHCP, uptime
      `it-agent monitor run [--only ...] [--ssh-user ... --ssh-identity ...]`
      (Tier 0, through the gate). Cert: TLS sightings + NPM domains, expiry
      read via an unverified handshake, chain verification recorded. Disk and
      patches ride the SSH allowlist (`df -P -k`, `apt list --upgradable` —
      two new pinned entries; `discover ssh` fact collection is unchanged).
      DNS resolves sighting/profile/NPM names against recorded expectations.
      DHCP is inventory-only (MAC conflicts across the last two sweeps, pool
      usage). Uptime spots reboots against the previous observation.
      Proxmox storage usage and backup status are measured from collected
      data: the connector records per-storage used/total and every backup
      archive and job definition, and the monitor judges storage fullness
      against the disk thresholds and per-guest backup freshness against
      `backup_warn_hours`/`backup_crit_hours` (48/96 by default). Where the
      data cannot support a judgement — a collection that predates backup
      collection, a partially failed archive listing on an active storage
      — the checks degrade to a stated coverage gap, never an invented
      measurement. (Listing failures confined to storages recorded as
      inactive are noted per storage instead, and freshness is judged
      from the listed storages: an inactive storage's archives are not
      restorable right now anyway.)
- [x] Alert dedupe and plain-English explanation
      Findings persist by (check, target, subject) in the inventory DB and
      alert only on activation, escalation, resolution and reactivation;
      severity drops update quietly. A target a run could not evaluate never
      resolves its findings — it goes stale. Explanations are rendered from
      structured detail at print time. Thresholds live in one place with
      validated overrides in `monitor.yaml`. Exit code: 2 while any critical
      finding is active.
- [x] Weekly digest
      `it-agent monitor digest [--days 7]`: active findings by severity,
      the period's transitions, and the latest run's coverage, as Markdown.
      Scheduling it (cron/systemd) is an operator step, not part of the tool.
- **Done when:** it flags a real expiring cert or full disk before the operator.
  The code satisfies this (checks, dedupe and digest are built and tested);
  the live proof — flagging a real cert or disk on the lab — happens on the
  first post-merge `monitor run` against the real inventory.

## Phase 4 — Runbooks and approved actions (3 wks)
- [x] Runbook format: trigger, preconditions, steps, verify, rollback
      Declarative models and strict YAML loader (`src/it_agent/runbooks/model.py`):
      parameterized fixed-argv templates (never a shell), strict parameter
      validators (`service`, `domain`, `user`, `ipv4`, `mac`, `hostname`, `path`,
      `slug`), and custom operator runbooks under `~/.it-agent/runbooks/*.yaml`.
- [x] Propose -> approve -> execute -> verify -> log, with dry-run for all
      Staged CLI workflow (`it-agent runbook list|show|plan|plans|inspect|approve|reject|apply|rollback`)
      persisted in SQLite (`runbooks.db`), executed through `Gate` (Tier 0 dry-run,
      Tier 1 approval-gated apply/rollback, Tier 2 pre-approved allowlist via
      `runbooks.yaml`), with automatic rollback on step or verification failure
      and manual rollback support.
- [x] Blast-radius estimate from the dependency map
      Walks `profile.systems.hosts` (`runs_on` hierarchy), `profile.systems.services`
      (criticality, internet exposure), and inventory Proxmox guests / NPM proxy
      forwards before approval (`src/it_agent/runbooks/blast_radius.py`).
- [x] Maintenance-window enforcement
      Evaluates `profile.ops.maintenance_windows` (including timezones and
      overnight wrap-around windows); non-urgent changes are blocked outside a
      window unless explicitly planned with `--urgent` (recorded in the plan and
      audit log).
- [x] First 5–10 runbooks: restart service, renew cert, DHCP reservation,
      patch host, add/remove user, rotate logs, etc.
      7 built-in runbooks in `src/it_agent/runbooks/catalog.py`:
      `restart-service`, `renew-cert`, `rotate-logs`, `patch-host`, `add-user`,
      `lock-user`, `dhcp-reservation`.
- **Done when:** a full approve/execute/verify/rollback cycle works on a lab VM.
  Code and end-to-end tests are complete; live proof happens on the first lab
  VM run (`add-user` or `restart-service`).

## Phase 5 — Chat and ticketing (2 wks)
- [ ] Chat interface ("why is wifi slow in building B?") backed by read tools
- [ ] Internal ticket/change log
- **Done when:** a question in chat produces a correct investigation with sources.

## Lab gate
Run the agent on the lab for two weeks against the PRD success criteria
before starting any SMB work.

## Deployment
The setup wizard: guided flows that take the same non-technical operator
from a fresh install to a working agent (PRD, "Deployment is for the same
person").
- [x] `enroll ssh` — guided SSH key enrollment: key generation, secrets
  wiring, host-key trust, per-host authorization, verification
- [ ] Guided install (no terminal steps for the operator)
- [x] Scope creation in plain language — `it-agent enroll scope`: plain-language
  wizard that turns everyday addresses, shorthand ranges, profile suggestions,
  and named computers into a validated `scope.yaml` with review, confirmation,
  and audit logging
- [ ] Credential walkthroughs (Proxmox token)
- [ ] Digest scheduling
**Done when:** a non-technical operator can complete setup unaided.

## SMB phase (after lab gate)
- Windows/AD/Entra/Google Workspace connectors
- Onboarding/offboarding checklists across identity, email, devices
- Living documentation: auto-generated diagram, IP plan, runbook docs
- Compliance baselines (CIS, basic SOC 2 evidence)
- Config backup with diffing; multi-site; MSP multi-client view
- Optional local/offline model
