# IT_Agent

An agent you drop into a network. Through an adaptive questionnaire and
read-only discovery it builds a living model of that network, then helps
maintain and run day-to-day IT operations: monitoring, reporting, and
approved changes via runbooks.

**Status:** planning. No code yet. First deployment target is the home lab;
eventual target customer is the small/medium business (SMB).

## Docs

- `docs/PRD.md` — problem, users, scope in/out, trust model
- `docs/ROADMAP.md` — phased plan with exit criteria
- `docs/IDEAS.md` — feature brainstorm and open questions
- `docs/decisions/` — architecture decision records (0001: scanning and CMDB — build vs use existing tools)

## Stack

Python + Claude Agent SDK. SQLite for state and audit log; YAML/Markdown for
the network profile.

## Principles

1. **Observe, propose, then act.** Read-only by default; changes need approval
   unless a runbook is explicitly pre-approved.
2. **One audited tool layer.** The model never gets a raw shell or raw secrets.
3. **Scope is a signed file.** The agent cannot touch anything outside it.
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
uv run it-agent discover diff        # what the sweep found vs what the profile says
uv run it-agent discover drift       # what changed since the previous sweep of the same range
```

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

## Development

```bash
uv sync                # install deps
uv run pytest -q       # tests
uv run ruff check . && uv run ruff format --check .
```

Work happens on branches and merges via merge request so CI (lint, tests,
SAST, secret detection) runs first.
