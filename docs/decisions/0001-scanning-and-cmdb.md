# Decision 0001 — Scanning and CMDB: build vs use existing tools

Date: 2026-11-17
Status: Accepted (implemented — Nmap backend merged in Phase 2)

## Context

Phase 2 built network discovery by hand: a stdlib-only sweep (ping, TCP
connect, ARP table) writing sightings to a SQLite inventory, reconciled
against the YAML/Markdown network profile, with drift tracked between
sweeps.

That raises an obvious question: scanning and CMDBs are solved problems.
Nmap has done discovery for 25+ years, and NetBox / GLPI / iTop are
mature configuration management databases. Is there a good reason to
keep building these parts manually instead of using something already
made?

Scanning and CMDB are two separate decisions, and they have different
answers.

## Decision

### 1. Scanning: freeze the hand-built probe, plug in Nmap next

The manual sweep stays as the zero-dependency fallback and as the
test harness for the gate. No further feature work goes into making
the probe itself smarter (no home-grown OS fingerprinting, service
detection, UDP probing, or timing/retry logic).

The next discovery investment is a pluggable probe backend: Nmap run
behind the existing tool gate, its XML output parsed into the same
Sighting / inventory model the stdlib sweep produces today.
Reconcile, drift, and report must not care which backend produced a
sighting.

### 2. CMDB: keep the internal inventory and profile for v1; integrate, don't compete

The SQLite inventory is the agent's working memory, not a system of
record, and it is not trying to be NetBox. The network profile
(YAML/Markdown, git-backed, diffable, built from the interview) is
the operator-owned source of truth for v1.

We do not adopt an external CMDB for v1, and we do not build CMDB
features (UI, relationship modelling, IPAM/DCIM, multi-user
permissions) into the agent.

If a site already runs NetBox (or another CMDB), that is a connector:
export / sync in the SMB phase, after the lab gate. The agent
integrates with an existing CMDB; it does not replace one, and an
external CMDB does not replace the profile. When the two disagree,
the disagreement is a finding, not a silent overwrite in either
direction — the same rule drift already applies to the profile.

## Why the manual build was justified to get here

- **Trust model first.** Every address is checked against the scope
  file and the profile's off-limits list *before* it is probed, with a
  stated reason and an append-only audit entry. A general-purpose
  scanner will happily scan whatever it is pointed at; the gate has
  to constrain the scanner, never trust it. Proving that plumbing
  needed a probe we fully controlled.
- **Zero dependencies, deterministic tests.** Stdlib-only probing let
  Phase 0–2 land with no credentials, no external services, and
  fixture-based tests (FakeNet) that run anywhere.
- **Lab scale.** The first network is one home lab, roughly a /24.
  At that size the limits of ping + TCP connect + ARP were not the
  bottleneck; the interview, reconcile, and drift logic were.

## Why not keep building manually

- **Diminishing returns, solved problems.** UDP, service/version
  detection, OS fingerprinting, IPv6, and host-down detection on
  flaky hosts are exactly what Nmap is good at. Several drift false
  positives fixed after the Phase 2 code review (flapping hosts,
  stale ARP) are symptoms of re-solving scanner problems by hand.
- **The value is above the probe.** Interview → profile → reconcile →
  drift → plain-English report is the product. Sightings are an
  input to that pipeline, not the product itself.
- **Maintenance.** Every scanner behaviour we own is one we have to
  test against every network quirk. Wrapping a maintained scanner
  shrinks that surface to one parser.

## Why not adopt the existing tools wholesale

- **Commercial discovery (Lansweeper, Auvik, PDQ, etc.):** licensing
  that cannot be redistributed in an SMB product, privileged agents
  or broad credentials, and access models that conflict with this
  project's tiers, scope file, and least-privilege secrets handling.
- **External CMDB for v1:** another service to deploy and secure,
  another credential for the agent to hold, and an unresolved
  sync-conflict question (profile vs CMDB — which wins?) — burden
  with no payoff for a single-operator lab.
- **Scanner output is untrusted data.** Whatever backend is used,
  hostnames, banners, and service strings are attacker-controllable
  network text. They go through the existing tool layer and are
  never instructions, never a reason to widen scope.

## Consequences

- `discover sweep` keeps working with no Nmap installed.
- A future Nmap backend must: take its target list only from the
  gate-approved, scope-checked set; record which backend and which
  probed port list produced each sweep (drift already depends on
  this); and be covered by parser tests against captured XML
  fixtures, not live scans.
- No CMDB-shaped work enters the roadmap before the SMB phase.
  Phase 3 (monitoring/reporting) consumes the existing inventory
  and profile as they are.
- This decision is revisited if: the lab gate shows the stdlib
  sweep missing real devices a scanner would have found; a target
  SMB site requires NetBox integration; or a network larger than
  roughly a /24 makes the manual sweep too slow to be the fallback.

## Alternatives considered

- **Keep building the scanner and inventory into a full CMDB.**
  Rejected: competes with mature tools, delays the agent features
  that are the actual product, and grows the maintenance surface.
- **Replace the sweep with Nmap and the inventory/profile with
  NetBox now.** Rejected for v1: loses the git-diffable,
  interview-built profile, adds deployment and credential burden,
  and still leaves the gate/audit work — the part that is actually
  ours — to build anyway.
