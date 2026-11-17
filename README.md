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

## Development

```bash
uv sync                # install deps
uv run pytest -q       # tests
uv run ruff check . && uv run ruff format --check .
```

Work happens on branches and merges via merge request so CI (lint, tests,
SAST, secret detection) runs first.
