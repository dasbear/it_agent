"""Declarative runbook models, strict parameter validation, and YAML loading.

Every runbook declares:
* ``trigger`` — when the operator (or monitoring finding) invokes it
* ``preconditions`` — read-only checks that must pass before any mutation
* ``steps`` — ordered mutating commands (fixed argv templates, never a shell)
* ``verify`` — checks proving the change succeeded
* ``rollback`` — steps to restore state if execution or verification fails

Safety rules:
* Commands are rendered as argument tuples (``tuple[str, ...]``), never shell
  strings. Placeholders (``{param}``) are substituted only after each
  parameter passes its strict ``ParamKind`` validator.
* Custom YAML runbooks cannot invoke interactive shells or script interpreters
  (``sh``, ``bash``, ``zsh``, ``dash``, ``ksh``, ``python``, ``perl``, ``ruby``)
  and cannot embed shell metacharacters in literal argv tokens.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from it_agent.gate import Tier

ParamKind = Literal["service", "domain", "user", "ipv4", "mac", "hostname", "path", "slug"]
RiskLevel = Literal["low", "medium", "high"]
PlanStatus = Literal[
    "proposed",
    "approved",
    "rejected",
    "applied",
    "failed",
    "rolled_back",
    "rollback_failed",
]

_PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]*)\}")
_SLUG_OK = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SERVICE_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}$")
_DOMAIN_OK = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_USER_OK = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_MAC_OK = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_HOST_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_OK = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")
_PATH_OK = re.compile(r"^/[A-Za-z0-9_./-]{1,255}$")

_FORBIDDEN_BINARIES = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "eval",
        "exec",
        "python",
        "python3",
        "perl",
        "ruby",
        "awk",
        "nc",
        "netcat",
    }
)
_SHELL_META = frozenset(";|&$`<>\\\n\r\x00")


class RunbookError(ValueError):
    """Invalid runbook definition, configuration, or parameter value."""


class RunbookRefused(RunbookError):
    """Runbook action refused by safety rails (scope, off-limits, window, status)."""


@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: ParamKind
    description: str
    required: bool = True
    default: str | None = None


def validate_param(spec: ParamSpec, raw: str) -> str:
    """Validate and normalize a single runbook parameter value."""
    value = raw.strip()
    if not value or any(c in _SHELL_META for c in value):
        raise RunbookError(f"invalid value for parameter {spec.name!r}")

    if spec.kind == "service":
        if not _SERVICE_OK.fullmatch(value) or ".." in value:
            raise RunbookError(f"parameter {spec.name!r} must be a systemd unit name (got {raw!r})")
        return value
    if spec.kind == "domain":
        if len(value) > 253 or not _DOMAIN_OK.fullmatch(value):
            raise RunbookError(f"parameter {spec.name!r} must be a domain name (got {raw!r})")
        return value.lower()
    if spec.kind == "user":
        if not _USER_OK.fullmatch(value) or value == "root":
            raise RunbookError(
                f"parameter {spec.name!r} must be a non-root Linux username (got {raw!r})"
            )
        return value
    if spec.kind == "ipv4":
        try:
            addr = ipaddress.IPv4Address(value)
        except ValueError:
            raise RunbookError(
                f"parameter {spec.name!r} must be an IPv4 address (got {raw!r})"
            ) from None
        return str(addr)
    if spec.kind == "mac":
        if not _MAC_OK.fullmatch(value):
            raise RunbookError(
                f"parameter {spec.name!r} must be a colon-separated MAC address (got {raw!r})"
            )
        return value.lower()
    if spec.kind == "hostname":
        if len(value) > 253 or not _HOSTNAME_OK.fullmatch(value):
            raise RunbookError(f"parameter {spec.name!r} must be a plain hostname (got {raw!r})")
        return value.lower()
    if spec.kind == "path":
        if not _PATH_OK.fullmatch(value) or ".." in value:
            raise RunbookError(
                f"parameter {spec.name!r} must be a safe absolute path (got {raw!r})"
            )
        return value
    if spec.kind == "slug":
        if not _SLUG_OK.fullmatch(value):
            raise RunbookError(f"parameter {spec.name!r} must be a lowercase slug (got {raw!r})")
        return value
    raise RunbookError(f"unknown parameter kind {spec.kind!r}")


@dataclass(frozen=True)
class CommandStep:
    id: str
    description: str
    argv_template: tuple[str, ...]
    timeout: float = 30.0
    expect_rc: tuple[int, ...] = (0,)
    dry_run_argv_template: tuple[str, ...] | None = None

    def render(self, params: Mapping[str, str]) -> tuple[str, ...]:
        return _render_argv(self.argv_template, params)

    def render_dry_run(self, params: Mapping[str, str]) -> tuple[str, ...] | None:
        if self.dry_run_argv_template is None:
            return None
        return _render_argv(self.dry_run_argv_template, params)


def _render_argv(template: tuple[str, ...], params: Mapping[str, str]) -> tuple[str, ...]:
    rendered: list[str] = []
    for token in template:

        def repl(m: re.Match[str]) -> str:
            key = m.group(1)
            if key not in params:
                raise RunbookError(f"missing parameter {key!r} while rendering command")
            return params[key]

        out = _PLACEHOLDER.sub(repl, token)
        if "{" in out or "}" in out:
            raise RunbookError(f"unmatched placeholder in command token {token!r}")
        rendered.append(out)
    return tuple(rendered)


@dataclass(frozen=True)
class Runbook:
    id: str
    title: str
    description: str
    tier: Tier
    risk: RiskLevel
    trigger: str
    params: tuple[ParamSpec, ...] = ()
    preconditions: tuple[CommandStep, ...] = ()
    steps: tuple[CommandStep, ...] = ()
    verify: tuple[CommandStep, ...] = ()
    rollback: tuple[CommandStep, ...] = ()
    respects_maintenance_window: bool = True

    def resolve_params(self, raw_params: Mapping[str, str]) -> dict[str, str]:
        known = {p.name: p for p in self.params}
        unknown = sorted(set(raw_params) - set(known))
        if unknown:
            raise RunbookError(f"runbook {self.id!r}: unknown parameter(s): {', '.join(unknown)}")
        resolved: dict[str, str] = {}
        for spec in self.params:
            if spec.name in raw_params and raw_params[spec.name] != "":
                resolved[spec.name] = validate_param(spec, raw_params[spec.name])
            elif spec.default is not None:
                resolved[spec.name] = validate_param(spec, spec.default)
            elif spec.required:
                raise RunbookError(
                    f"runbook {self.id!r}: missing required parameter {spec.name!r} "
                    f"({spec.description})"
                )
        return resolved


@dataclass(frozen=True)
class ResolvedStep:
    id: str
    description: str
    argv: tuple[str, ...]
    expect_rc: tuple[int, ...] = (0,)
    timeout: float = 30.0
    dry_run_argv: tuple[str, ...] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "description": self.description,
            "argv": list(self.argv),
            "expect_rc": list(self.expect_rc),
            "timeout": self.timeout,
            "dry_run_argv": list(self.dry_run_argv) if self.dry_run_argv is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ResolvedStep:
        dry = data.get("dry_run_argv")
        return cls(
            id=str(data["id"]),
            description=str(data["description"]),
            argv=tuple(str(x) for x in data["argv"]),
            expect_rc=tuple(int(x) for x in data.get("expect_rc", [0])),
            timeout=float(data.get("timeout", 30.0)),
            dry_run_argv=tuple(str(x) for x in dry) if dry is not None else None,
        )


@dataclass(frozen=True)
class BlastRadius:
    level: RiskLevel
    target_host_id: str | None = None
    hosted_guests: tuple[str, ...] = ()
    dependent_services: tuple[str, ...] = ()
    critical_services: tuple[str, ...] = ()
    internet_exposed: bool = False
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "target_host_id": self.target_host_id,
            "hosted_guests": list(self.hosted_guests),
            "dependent_services": list(self.dependent_services),
            "critical_services": list(self.critical_services),
            "internet_exposed": self.internet_exposed,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BlastRadius:
        return cls(
            level=data["level"],
            target_host_id=data.get("target_host_id"),
            hosted_guests=tuple(data.get("hosted_guests", ())),
            dependent_services=tuple(data.get("dependent_services", ())),
            critical_services=tuple(data.get("critical_services", ())),
            internet_exposed=bool(data.get("internet_exposed", False)),
            summary=str(data.get("summary", "")),
        )


@dataclass(frozen=True)
class WindowCheck:
    allowed: bool
    in_window: bool
    has_windows: bool
    urgent: bool = False
    active_window: str | None = None
    next_window: str | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "in_window": self.in_window,
            "has_windows": self.has_windows,
            "urgent": self.urgent,
            "active_window": self.active_window,
            "next_window": self.next_window,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WindowCheck:
        return cls(
            allowed=bool(data["allowed"]),
            in_window=bool(data["in_window"]),
            has_windows=bool(data["has_windows"]),
            urgent=bool(data.get("urgent", False)),
            active_window=data.get("active_window"),
            next_window=data.get("next_window"),
            reason=str(data.get("reason", "")),
        )


@dataclass(frozen=True)
class StepResult:
    phase: Literal["precondition", "dry_run", "step", "verify", "rollback"]
    step_id: str
    description: str
    argv: tuple[str, ...]
    ok: bool
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    simulated: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "step_id": self.step_id,
            "description": self.description,
            "argv": list(self.argv),
            "ok": self.ok,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "simulated": self.simulated,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepResult:
        return cls(
            phase=data["phase"],
            step_id=str(data["step_id"]),
            description=str(data["description"]),
            argv=tuple(str(x) for x in data["argv"]),
            ok=bool(data["ok"]),
            returncode=data.get("returncode"),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            simulated=bool(data.get("simulated", False)),
            error=str(data.get("error", "")),
        )


@dataclass(frozen=True)
class ExecutionResult:
    plan_id: int
    runbook_id: str
    target: str
    mode: Literal["dry_run", "apply", "rollback"]
    ok: bool
    status: PlanStatus
    started_at: str
    finished_at: str
    actor: str
    rolled_back: bool = False
    rollback_ok: bool | None = None
    summary: str = ""
    steps: tuple[StepResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "runbook_id": self.runbook_id,
            "target": self.target,
            "mode": self.mode,
            "ok": self.ok,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "actor": self.actor,
            "rolled_back": self.rolled_back,
            "rollback_ok": self.rollback_ok,
            "summary": self.summary,
            "steps": [s.to_dict() for s in self.steps],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ExecutionResult:
        return cls(
            plan_id=int(data["plan_id"]),
            runbook_id=str(data["runbook_id"]),
            target=str(data["target"]),
            mode=data["mode"],
            ok=bool(data["ok"]),
            status=data["status"],
            started_at=str(data["started_at"]),
            finished_at=str(data["finished_at"]),
            actor=str(data["actor"]),
            rolled_back=bool(data.get("rolled_back", False)),
            rollback_ok=data.get("rollback_ok"),
            summary=str(data.get("summary", "")),
            steps=tuple(StepResult.from_dict(s) for s in data.get("steps", ())),
        )


@dataclass(frozen=True)
class ChangePlan:
    id: int
    runbook_id: str
    runbook_title: str
    target: str
    params: dict[str, str]
    reason: str
    tier: Tier
    risk: RiskLevel
    status: PlanStatus
    proposed_by: str
    proposed_at: str
    urgent: bool
    preapproved: bool
    blast_radius: BlastRadius
    window_check: WindowCheck
    preconditions: tuple[ResolvedStep, ...] = ()
    steps: tuple[ResolvedStep, ...] = ()
    verify: tuple[ResolvedStep, ...] = ()
    rollback: tuple[ResolvedStep, ...] = ()
    approved_by: str | None = None
    approved_at: str | None = None
    rejected_by: str | None = None
    rejected_reason: str | None = None
    last_summary: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _validate_argv_template(argv: list[Any], label: str) -> tuple[str, ...]:
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
        raise RunbookError(f"{label}: argv must be a non-empty list of non-empty strings")
    binary = Path(argv[0]).name
    if binary in _FORBIDDEN_BINARIES:
        raise RunbookError(
            f"{label}: forbidden binary {binary!r} — declarative runbooks never invoke a shell"
        )
    for tok in argv:
        if any(c in _SHELL_META for c in tok):
            raise RunbookError(f"{label}: forbidden shell metacharacter in token {tok!r}")
    return tuple(argv)


def _parse_step(raw: Any, label: str) -> CommandStep:
    if not isinstance(raw, dict):
        raise RunbookError(f"{label}: step must be a mapping")
    sid = str(raw.get("id", "")).strip()
    if not _SLUG_OK.fullmatch(sid):
        raise RunbookError(f"{label}: bad step id {sid!r}")
    desc = str(raw.get("description", "")).strip()
    if not desc:
        raise RunbookError(f"{label} ({sid}): description is required")
    argv = _validate_argv_template(raw.get("argv"), f"{label} ({sid})")
    dry = raw.get("dry_run_argv")
    dry_tpl = _validate_argv_template(dry, f"{label} ({sid}) dry_run") if dry is not None else None
    raw_rc = raw.get("expect_rc", [0])
    if not isinstance(raw_rc, list) or not raw_rc or not all(isinstance(x, int) for x in raw_rc):
        raise RunbookError(f"{label} ({sid}): expect_rc must be a list of integers")
    timeout = float(raw.get("timeout", 30.0))
    if timeout <= 0 or timeout > 600:
        raise RunbookError(f"{label} ({sid}): timeout must be between 0 and 600 seconds")
    return CommandStep(
        id=sid,
        description=desc,
        argv_template=argv,
        timeout=timeout,
        expect_rc=tuple(raw_rc),
        dry_run_argv_template=dry_tpl,
    )


def load_runbook_yaml(path: Path) -> Runbook:
    """Load and strictly validate a declarative YAML runbook file."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise RunbookError(f"cannot read runbook {path}: {e}") from e
    if not isinstance(data, dict):
        raise RunbookError(f"{path}: runbook must be a YAML mapping")
    rid = str(data.get("id", "")).strip()
    if not _SLUG_OK.fullmatch(rid):
        raise RunbookError(f"{path}: bad runbook id {rid!r}")
    title = str(data.get("title", "")).strip()
    desc = str(data.get("description", "")).strip()
    trigger = str(data.get("trigger", "")).strip()
    if not title or not desc or not trigger:
        raise RunbookError(f"{path}: title, description and trigger are required")
    raw_tier = data.get("tier", 1)
    if raw_tier not in (1, 2):
        raise RunbookError(f"{path}: tier must be 1 (propose) or 2 (act), got {raw_tier!r}")
    risk = data.get("risk", "medium")
    if risk not in ("low", "medium", "high"):
        raise RunbookError(f"{path}: risk must be low, medium or high")

    params: list[ParamSpec] = []
    valid_kinds = {"service", "domain", "user", "ipv4", "mac", "hostname", "path", "slug"}
    for idx, p in enumerate(data.get("params") or []):
        if not isinstance(p, dict):
            raise RunbookError(f"{path}: param #{idx + 1} must be a mapping")
        pname = str(p.get("name", "")).strip()
        pkind = str(p.get("kind", "")).strip()
        pdesc = str(p.get("description", "")).strip()
        if not re.fullmatch(r"[a-z][a-z0-9_]*", pname):
            raise RunbookError(f"{path}: invalid param name {pname!r}")
        if pkind not in valid_kinds:
            raise RunbookError(f"{path}: invalid param kind {pkind!r}")
        params.append(
            ParamSpec(
                name=pname,
                kind=pkind,  # type: ignore[arg-type]
                description=pdesc or pname,
                required=bool(p.get("required", True)),
                default=str(p["default"]) if p.get("default") is not None else None,
            )
        )

    pre = tuple(_parse_step(s, f"{rid}.preconditions") for s in data.get("preconditions") or [])
    steps = tuple(_parse_step(s, f"{rid}.steps") for s in data.get("steps") or [])
    verify = tuple(_parse_step(s, f"{rid}.verify") for s in data.get("verify") or [])
    rollback = tuple(_parse_step(s, f"{rid}.rollback") for s in data.get("rollback") or [])
    if not steps:
        raise RunbookError(f"{path}: runbook must define at least one step")

    return Runbook(
        id=rid,
        title=title,
        description=desc,
        tier=Tier(raw_tier),
        risk=risk,
        trigger=trigger,
        params=tuple(params),
        preconditions=pre,
        steps=steps,
        verify=verify,
        rollback=rollback,
        respects_maintenance_window=bool(data.get("respects_maintenance_window", True)),
    )


def load_preapproved(path: Path, catalog: Mapping[str, Runbook]) -> frozenset[str]:
    """Load pre-approved Tier 2 runbook IDs from ``runbooks.yaml``.

    Only Tier 2 (``Tier.ACT``) runbooks may appear in ``preapproved``;
    attempting to pre-approve a Tier 1 runbook fails loudly.
    """
    if not path.exists():
        return frozenset()
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise RunbookError(f"cannot read {path}: {e}") from e
    if data is None:
        return frozenset()
    if not isinstance(data, dict):
        raise RunbookError(f"{path}: expected a YAML mapping")
    unknown = set(data) - {"preapproved"}
    if unknown:
        raise RunbookError(f"{path}: unknown keys: {sorted(unknown)}")
    raw_list = data.get("preapproved") or []
    if not isinstance(raw_list, list) or not all(isinstance(x, str) for x in raw_list):
        raise RunbookError(f"{path}: preapproved must be a list of runbook ids")
    out: set[str] = set()
    for rid in raw_list:
        rb = catalog.get(rid)
        if rb is None:
            raise RunbookError(f"{path}: unknown runbook id {rid!r} in preapproved")
        if rb.tier != Tier.ACT:
            raise RunbookError(
                f"{path}: runbook {rid!r} is tier {int(rb.tier)} and cannot be pre-approved "
                "(only tier 2 runbooks may run unattended)"
            )
        out.add(rid)
    return frozenset(out)
