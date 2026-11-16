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
- [ ] Question banks (done: sites, WAN/devices, hosts/services, identity, access, backup,
      maintenance windows, off-limits, ops tooling; still to add: email, compliance, on-call detail):
      sites/WAN, network gear, servers/hypervisors, identity,
      email, backup, remote access, compliance, on-call, maintenance windows,
      off-limits systems
- [x] Versioned network profile (human-readable, diffable): schema, loader, secret lint, git-backed store
- [ ] Risk and gaps report ("backups exist — when was the last restore test?")
- **Done when:** a 20-minute lab interview yields a profile rated ~80% right.

## Phase 2 — Discovery, read-only (2–3 wks)
- [ ] Network sweep within scope (ping/ARP, nmap)
- [ ] Connectors: SSH (Linux, read-only), Proxmox API, firewall/router API,
      reverse proxy
- [ ] Asset inventory; reconcile against profile; drift detection
- **Done when:** it finds a device/service the operator forgot about.

## Phase 3 — Monitoring and reporting (2 wks)
- [ ] Health checks: disk, cert expiry, patches, backup status, DNS/DHCP, uptime
- [ ] Alert dedupe and plain-English explanation
- [ ] Weekly digest
- **Done when:** it flags a real expiring cert or full disk before the operator.

## Phase 4 — Runbooks and approved actions (3 wks)
- [ ] Runbook format: trigger, preconditions, steps, verify, rollback
- [ ] Propose -> approve -> execute -> verify -> log, with dry-run for all
- [ ] Blast-radius estimate from the dependency map
- [ ] Maintenance-window enforcement
- [ ] First 5–10 runbooks: restart service, renew cert, DHCP reservation,
      patch host, add/remove user, rotate logs, etc.
- **Done when:** a full approve/execute/verify/rollback cycle works on a lab VM.

## Phase 5 — Chat and ticketing (2 wks)
- [ ] Chat interface ("why is wifi slow in building B?") backed by read tools
- [ ] Internal ticket/change log
- **Done when:** a question in chat produces a correct investigation with sources.

## Lab gate
Run the agent on the lab for two weeks against the PRD success criteria
before starting any SMB work.

## SMB phase (after lab gate)
- Windows/AD/Entra/Google Workspace connectors
- Onboarding/offboarding checklists across identity, email, devices
- Living documentation: auto-generated diagram, IP plan, runbook docs
- Compliance baselines (CIS, basic SOC 2 evidence)
- Config backup with diffing; multi-site; MSP multi-client view
- Optional local/offline model
