#!/usr/bin/env bash
# scripts/verify.sh — it_agent
#
# Mirrors .gitlab-ci.yml exactly:
#   before_script (all jobs): pip install uv (CI image only) + `uv sync`
#   lint job:   uv run ruff check .
#               uv run ruff format --check .
#   pytest job: uv run pytest -q
#
# NOT run locally (CI-only, cannot be faked): the GitLab-managed
# Security/SAST and Security/Secret-Detection template jobs. They run on
# GitLab's runners/scanners and have no local equivalent — this script
# only notes them; a green local run does not mean they passed.
#
# Worktree PYTHONPATH quirk: this project's venv is an editable install
# whose .pth points at the MAIN checkout's src/ (verified Dec 27, 2026:
# .venv/.../_editable_impl_it_agent.pth -> ~/projects/security/it_agent/src).
# `uv sync` inside a worktree creates a worktree-local venv pointing at
# the worktree, but to be safe against a reused/shared venv, PYTHONPATH
# is pinned to THIS checkout's src/ for every `uv run` below, so tests
# and lint always exercise the code in the tree the script was run from.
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
    echo "=== verify.sh summary ==="
    printf '%s\n' "${RESULTS[@]}"
    echo "RESULT: FAIL — stopped at '$name' (CI would fail here too)."
    exit "$rc"
  fi
}

echo "verify.sh — it_agent — repo: $REPO_ROOT"
echo "NOTE: CI also runs GitLab SAST + Secret-Detection templates; those are CI-only and are NOT run here."

run_step "uv sync (CI before_script)" uv sync
run_step "ruff check (CI lint job)" uv run ruff check .
run_step "ruff format --check (CI lint job)" uv run ruff format --check .
run_step "pytest -q (CI pytest job)" uv run pytest -q

echo
echo "=== verify.sh summary ==="
printf '%s\n' "${RESULTS[@]}"
echo "SKIP  GitLab SAST / Secret-Detection (CI-only, not run locally)"
echo "RESULT: PASS"
