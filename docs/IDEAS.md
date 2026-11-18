# Ideas and open questions

## Feature ideas
- Dry-run for every action showing exactly what would change
- Blast-radius estimate from the dependency map
- Maintenance-window awareness; refuses non-urgent changes outside it
- "Explain it to me" mode: every finding says why it matters and what to do
- Living docs: diagram, IP plan, runbooks regenerated from discovery
- Onboarding/offboarding checklists (identity, email, devices)
- Break-glass kill switch
- Config backup with diffing
- Local/offline model option for security-conscious customers

## Risks
1. **Authorization** — scope file the agent cannot exceed.
2. **Prompt injection from the network** — tool output is data only.
3. **Scope creep** — v1 is Linux + one firewall + lab services only.

## Resolved questions
- Where do secrets live in the lab? **Resolved 2026-11-17:** environment
  variables, behind the secrets-backend interface in `it_agent/secrets.py`.
  Connectors resolve a handle (`env:<name>` -> `IT_AGENT_SECRET_<NAME>`)
  and never see a backend; Vaultwarden can replace env later by adding a
  backend, with no connector changes. GitLab CI vars were rejected for the
  agent itself: they only exist inside CI runs, and the agent runs on the
  operator's hosts.

## Open questions
- Approval UX: CLI prompt, chat button, or MR-style review?
- Should the network profile live in git so changes are reviewable as diffs?
