#!/usr/bin/env bash
# scripts/verify.sh — it_agent
#
# FUNCTIONAL-FIRST (Dec 27, 2026): stages are labelled and reported in
# priority order — FUNCTIONAL before UNIT. A change is verified when its
# functional scenarios pass; unit tests support edge-case logic and
# regressions, they are not the headline gate.
#
# Functional coverage in this repo (audited Dec 27, 2026):
#   - The *_cli.py pytest files + test_cli.py drive the REAL CLI
#     entrypoint (it_agent.cli:main) against a real temporary
#     IT_AGENT_HOME with a real scope.yaml, SQLite audit log and profile
#     store — no mocking of the gate/audit/store collaborators. Those
#     files are run first, as their own FUNCTIONAL stage.
#   - FUNCTIONAL entrypoint smoke (below): runs the installed `it-agent`
#     binary as a subprocess against a throwaway home + scope fixture —
#     in-scope `run hello` must exit 0 and print its greeting, `audit
#     verify` must pass on the resulting real audit log, and an
#     out-of-scope target must be denied with exit 3. No network, no
#     production data, nothing written outside the temp dir.
#
# Mirrors .github/workflows/ci.yml exactly (all CI steps still run):
#   setup (both jobs): setup-python 3.12 + setup-uv, then `uv sync`
#   FUNCTIONAL job: the CLI/integration pytest subset, then the smoke
#   UNIT job:   uv run ruff check .
#               uv run ruff format --check .
#               uv run pytest -q        (full suite)
#
# NOT run locally (CI-only, cannot be faked): SAST and secret
# detection. On GitHub those are CodeQL (.github/workflows/codeql.yml)
# and native secret scanning + push protection — the successors to
# the GitLab Security/SAST and Security/Secret-Detection template
# jobs this repo used before the move to GitHub. They run on
# GitHub's side and have no local equivalent — this script only
# notes them; a green local run does not mean they passed.
#
# Worktree PYTHONPATH quirk: this project's venv is an editable install
# whose .pth may point at the MAIN checkout's src/. `uv sync` inside a
# worktree creates a worktree-local venv pointing at the worktree, but
# to be safe against a reused/shared venv, PYTHONPATH is pinned to THIS
# checkout's src/ for every `uv run` below.
#
# Usage: scripts/verify.sh   (runnable from any cwd)
# Exit:  0 = all steps passed, non-zero = first failing step.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# uv lives in ~/.local/bin on devbox1, which non-interactive shells do
# not put on PATH — pick it up there before declaring it missing.
if ! command -v uv >/dev/null 2>&1 && [[ -x "$HOME/.local/bin/uv" ]]; then
  export PATH="$HOME/.local/bin:$PATH"
fi
if ! command -v uv >/dev/null 2>&1; then
  echo "ERROR: 'uv' not found on PATH (checked \$HOME/.local/bin too)." >&2
  echo "Install uv (https://docs.astral.sh/uv/) or fix PATH, then re-run." >&2
  exit 2
fi

export PYTHONPATH="$REPO_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

declare -a RESULTS=()
run_step() {
  local name="$1"; shift
  echo
  echo "=== $name ==="
  echo "\$ $*"
  if "$@"; then
    RESULTS+=("PASS  $name")
    echo "--- PASS: $name"
  else
    local rc=$?
    RESULTS+=("FAIL  $name (exit $rc)")
    echo "--- FAIL: $name (exit $rc)"
    echo
    echo "=== verify.sh summary (functional first) ==="
    printf '%s\n' "${RESULTS[@]}"
    echo "RESULT: FAIL — stopped at '$name'."
    exit "$rc"
  fi
}

# Real-entrypoint smoke: subprocess, throwaway home, fixture scope.
functional_smoke() {
  local tmp rc_oos=0
  tmp="$(mktemp -d)"
  mkdir -p "$tmp/home"
  printf 'version: 1\nname: verify-smoke\nnetworks:\n  - 192.168.1.0/24\n' > "$tmp/home/scope.yaml"
  export IT_AGENT_HOME="$tmp/home"
  uv run it-agent --help >/dev/null
  uv run it-agent run hello --target 192.168.1.5 --reason verify-smoke \
    | grep -q "hello from the gate, target=192.168.1.5"
  uv run it-agent audit verify | grep -q "audit log OK"
  uv run it-agent run hello --target 10.0.0.1 --reason verify-smoke \
    >/dev/null 2>&1 || rc_oos=$?
  unset IT_AGENT_HOME
  rm -rf "$tmp"
  if [[ "$rc_oos" -ne 3 ]]; then
    echo "smoke: out-of-scope target not denied with exit 3 (got $rc_oos)" >&2
    return 1
  fi
  echo "smoke: in-scope run OK, audit verify OK, out-of-scope denied (exit 3)"
}

echo "verify.sh — it_agent — repo: $REPO_ROOT"
echo "NOTE: CI also runs GitLab SAST + Secret-Detection templates; those are CI-only and are NOT run here."

run_step "SETUP: uv sync (CI before_script)" uv sync

echo
echo "######## FUNCTIONAL STAGE (primary gate) ########"
run_step "FUNCTIONAL: pytest CLI/integration tests (real entrypoint, real state)" \
  uv run pytest -q \
    tests/test_cli.py tests/test_discovery_cli.py tests/test_enroll_cli.py \
    tests/test_enroll_scope_cli.py tests/test_monitor_cli.py \
    tests/test_nmap_cli.py tests/test_npm_cli.py tests/test_proxmox_cli.py \
    tests/test_runbooks_cli.py tests/test_ssh_cli.py tests/test_unifi_cli.py
run_step "FUNCTIONAL: it-agent entrypoint smoke (fixture home + scope)" functional_smoke

echo
echo "######## UNIT + LINT STAGE (supporting; full CI suite) ########"
run_step "UNIT/LINT: ruff check (CI lint job)" uv run ruff check .
run_step "UNIT/LINT: ruff format --check (CI lint job)" uv run ruff format --check .
run_step "UNIT: pytest -q full suite (CI pytest job)" uv run pytest -q

echo
echo "=== verify.sh summary (functional first) ==="
printf '%s\n' "${RESULTS[@]}"
echo "SKIP  GitLab SAST / Secret-Detection (CI-only, not run locally)"
echo "RESULT: PASS"
