# Product Requirements — IT_Agent

## Problem

Small networks are run by people who are not full-time IT: a single admin,
an MSP juggling many clients, or a hobbyist with a serious lab. Knowledge
lives in someone's head, documentation is stale, patching and backups slip,
and nobody notices the expiring certificate until it breaks.

## Product

An agent that can be dropped into a network and:

1. **Interviews** the operator (adaptive questionnaire) to learn the
   environment, constraints and priorities.
2. **Discovers** the network read-only and reconciles findings against the
   interview (drift, forgotten devices, wrong assumptions).
3. **Maintains a network profile**: versioned, human-readable source of truth.
4. **Monitors and reports**: health checks, alert triage, plain-English digests.
5. **Acts safely**: proposes changes as plans with diff, rollback and risk;
   executes only after approval, or for pre-approved low-risk runbooks.

## Users

- **v1 user:** the lab operator (Dylan). Single operator, single network.
- **Eventual user:** SMB admin or MSP technician. Not in scope until the lab
  deployment is proven (see ROADMAP).

### Who the interview is for

The interview is written for a non-technical SMB operator — the owner who
runs the business, with no IT staff to ask. That sets the bar for every
question:

- Plain language and everyday examples (the till, the camera recorder, the
  box the internet comes into). A technical term may only appear if the
  question itself explains it in a clause.
- "Not sure" is always an acceptable answer, in the operator's own words —
  it records a gap and moves on, never a dead end.
- No answer a normal person would give may break anything downstream: an
  answer is interpreted into a sane fact, validated with a plain-language
  re-ask that says what to type instead, or recorded as a gap. It is never
  recorded verbatim into a field that machinery later has to resolve.

### Deployment is for the same person

Deployment is held to the same standard as the interview: the person
setting the agent up is the same non-technical operator — Rob, who runs a
car wash — possibly working alone, with no engineer to hand steps to. The
operator answers plain questions and does only the things only a human
can do, like typing a password when a computer asks for it. When several
computers share one password, the operator may type it once: the wizard
keeps it only in its own memory while the setup runs, tries it once per
computer, and wipes it when done — it is never saved anywhere. Everything
else is the agent's job: generating keys, editing config files, setting
permissions, remembering ID codes, scheduling. A setup step that needs a
manual command is a defect in the wizard, not homework for the operator.

## Trust model (core requirement)

| Tier | Name | Behaviour |
|---|---|---|
| 0 | Observe | Read-only: discovery, monitoring, reports |
| 1 | Propose | Drafts a change plan (diff, rollback, risk). Human approves |
| 2 | Act | Pre-approved low-risk runbooks run unattended; all else stays Tier 1 |

Rules:
- Every tool has a declared tier. The tool layer enforces it, not the prompt.
- Every action is written to an append-only audit log.
- A global kill switch freezes all Tier 1/2 activity.
- Non-urgent changes respect maintenance windows from the interview.

## Scope — v1 IN

| Area | v1 behaviour |
|---|---|
| Questionnaire | Adaptive interview producing a versioned profile and a risk/gaps report |
| Discovery | Read-only: ping/ARP, nmap on authorized ranges, SSH to Linux, Proxmox and firewall/reverse-proxy APIs |
| Monitoring | Disk, cert expiry, patch level, backup status, DNS/DHCP sanity, uptime |
| Reporting | Weekly digest, drift report, alert dedupe and explanation |
| Runbooks | Declarative (trigger, preconditions, steps, verify, rollback); 5–10 basics |
| Interface | CLI first; chat (Slack or similar) after |
| Safety | Scope file, tiers, audit log, kill switch, secrets kept out of the model |

## Scope — v1 OUT (do not build yet)

- Multi-tenancy, MSP multi-client dashboard, billing.
- Windows/AD/Entra/Google Workspace connectors (SMB phase, post-lab).
- Compliance reporting (CIS, SOC 2).
- Autonomous Tier 2 beyond a short allowlist of boring runbooks.
- Local/offline model support.
- Anything that scans or changes systems outside the signed scope file.

## Security requirements

- **Authorization:** a scope file lists permitted ranges, hosts and systems.
  The tool layer rejects anything outside it.
- **Prompt injection:** all tool output (hostnames, banners, SNMP strings,
  logs) is untrusted data. It can never widen permissions or alter the scope.
- **Credentials:** per-connector least-privilege accounts, held in a secrets
  backend. The model sees handles, never raw secrets.
- **Auditability:** who/what/when/why for every action, tamper-evident.

## Success criteria (lab)

Run the agent on the home lab for two weeks and have it:
1. Produce a profile the operator rates ~80% accurate after a 20-minute interview.
2. Find at least one device or service the operator had forgotten.
3. Catch a real expiring cert or filling disk before the operator does.
4. Complete one approved change end to end, including a verified rollback.
