"""Plain-language scope wizard: ``it-agent enroll scope``.

Creates or updates ``scope.yaml`` — the boundary list of networks and
computers the agent is allowed to touch — through a short, plain-language
conversation aimed at the same non-technical operator the interview and SSH
wizard are written for (Rob, who runs a car wash).

Design & safety rules:
* Every operator-facing literal avoids unexplained networking jargon (a test
  enforces a blocklist over this module's string literals, matching
  ``enroll.wizard``).
* Plain addresses (``192.168.1.15``), shorthand groups (``192.168.1.*`` or
  ``192.168.1``), standard address ranges (``192.168.1.0/24``), and plain
  computer names (``till.local``) are all accepted and turned into strict
  ``scope.yaml`` entries.
* Every candidate scope is validated through ``parse_scope`` before anything
  is written, so the wizard can never produce an invalid or overly broad
  scope (e.g. wider than ``/16`` for IPv4 or ``/48`` for IPv6).
* Writes are atomic (temp file in the same directory, ``0600`` mode, then
  replace) and happen only after the operator reviews the summary and
  confirms.
* Every decision — start, save, cancel, or error — is written to the
  append-only audit log with the approver's name.
"""

from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from it_agent.audit import AuditLog
from it_agent.profile import Profile
from it_agent.scope import MIN_PREFIX_V4, MIN_PREFIX_V6, Scope, ScopeError, parse_scope

# -- operator-facing wording -------------------------------------------------
# Every string the operator sees lives in plain words. A test enforces a
# jargon blocklist across all non-docstring string literals in this module.

_OPENING = (
    "Let's set the boundary for what I'm allowed to look at on your network.",
    "Nothing outside this list can ever be contacted or changed by me.",
    "You don't need to know any technical codes — an example address from your "
    "router or one of your computers (like 192.168.1.10) is plenty.",
)

_EXISTING_NOTE = (
    "You already have a boundary list saved ({name}): {summary}. "
    "We can start from it or build a fresh one."
)
_KEEP_EXISTING_PROMPT = (
    "Keep what's already on the list and add to it? (yes/no, or 'q' to stop)\n> "
)

_OFF_LIMITS_NOTE = (
    "Good to know: your notes mark {count} item(s) as off-limits. "
    "Even if they sit inside an address group below, I'll still leave them alone."
)

_NAME_PROMPT = (
    "First, what would you like to call this network? "
    "(Press Enter to use '{default}', or 'q' to stop)\n> "
)
_NAME_BAD = "Please type a short plain name (letters, numbers, spaces or dashes), or press Enter."

_SUGGESTIONS_HEADER = "From your notes, these address groups look like parts of your network:"
_SUGGESTIONS_PROMPT = (
    "Type 'all' to include every one, numbers for just some (like 1,2), "
    "'none' to skip them, or 'q' to stop.\n> "
)
_SUGGESTIONS_REASK = "I didn't catch that. Type 'all', numbers like 1,2, 'none', or 'q' to stop."

_ADD_FIRST_PROMPT = (
    "Type an address from your network (like 192.168.1.10 or 192.168.1.0/24), "
    "a computer's name (like till.local), '?' for help, or 'q' to stop.\n> "
)
_ADD_MORE_PROMPT = (
    "Add another address group or computer name? Type one to add it, "
    "'done' when that's everything, '?' for help, or 'q' to stop.\n> "
)
_HELP_TEXT = (
    "A computer address is usually four numbers separated by dots, like "
    "192.168.1.15 or 10.0.0.20. You can often see it in your Wi-Fi or network "
    "settings, or on the sticker on your internet box. Type one address and "
    "I'll ask whether you mean just that computer or the whole group sharing "
    "the same first three numbers."
)

_SINGLE_OR_GROUP_PROMPT = (
    "For {ip}, do you mean:\n"
    "  1. The whole group of addresses starting with {prefix} ({group})\n"
    "  2. Just that one computer ({single})\n"
    "Type 1 or 2 (or 'cancel' to skip it).\n> "
)
_SINGLE_OR_GROUP_REASK = (
    "Please type 1 for the whole group, 2 for just that one computer, or 'cancel'."
)

_TOO_BROAD = (
    "That covers far too many addresses — more than a single business network — "
    "so I won't allow it as a safety guardrail. Try a smaller group, like {example}."
)
_BAD_ENTRY = (
    "I couldn't recognize '{raw}' as an address or computer name. "
    "Try something like 192.168.1.10, 192.168.1.0/24, or till.local — "
    "or type '?' for a hint."
)
_HOST_WILDCARD = (
    "Wildcards like '*' aren't allowed in computer names so the boundary stays exact. "
    "Type the exact computer name instead (like till.local)."
)
_NORMALIZED_NOTE = "I rounded {raw} to the start of its address group: {norm}."
_ADDED_NET = "Added address group: {value}"
_ADDED_HOST = "Added computer name: {value}"
_ALREADY_INCLUDED = "{value} is already on the list."
_NOTHING_ADDED = "Nothing was added yet, so I haven't saved a boundary list."

_SUMMARY_HEADER = "Here is the boundary list ready to save:"
_DIFF_ADDED = "  New on this list: {items}"
_DIFF_REMOVED = "  Removed from the old list: {items}"
_CONFIRM_PROMPT = "Save this boundary list? (yes/no)\n> "
_YES_NO_REASK = "Please type 'yes' or 'no'."
_SAVED = "Saved! Your boundary list is ready."
_NEXT_HINT = 'Next you can run `it-agent discover sweep <address-group> --reason "first look"`.'
_CANCELLED = "Stopped — nothing was changed."

_SHORTHAND_V4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\.\*)?$")
_NAME_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,63}$")
_NOT_SURE = {"?", "help", "not sure", "unsure", "idk", "i don't know", "i dont know"}
_YES = {"y", "yes", "yeah", "yep", "sure", "ok"}
_NO = {"n", "no", "nope"}
_DONE = {"done", "finish", "finished", "no", "n", ""}
_QUIT = {"q", "quit", "exit"}


@dataclass(frozen=True)
class ScopeWizardResult:
    """Outcome of one ``enroll scope`` session."""

    saved: bool
    path: Path
    name: str = ""
    networks: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    cancelled: bool = False


def suggest_networks_from_profile(profile: Profile | None) -> list[str]:
    """Derive suggested address groups from a loaded profile.

    Explicit known subnets come first; known IPv4 addresses on hosts or
    network devices contribute their enclosing /24 group (if not already
    covered by a listed subnet). Duplicates are dropped while preserving
    order.
    """
    if profile is None:
        return []
    suggested: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []

    def add_net(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
        floor = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
        if net.prefixlen < floor:
            return
        if net not in suggested:
            suggested.append(net)

    for sub in profile.network.subnets:
        if sub.cidr.known:
            try:
                add_net(ipaddress.ip_network(str(sub.cidr.value), strict=False))
            except ValueError:
                continue

    addresses: list[str] = []
    for dev in profile.network.devices:
        if dev.address.known:
            addresses.append(str(dev.address.value))
    for host in profile.systems.hosts:
        if host.address.known:
            addresses.append(str(host.address.value))

    for raw in addresses:
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if isinstance(addr, ipaddress.IPv4Address):
            if any(isinstance(n, ipaddress.IPv4Network) and addr in n for n in suggested):
                continue
            add_net(ipaddress.ip_network(f"{addr}/24", strict=False))
        elif isinstance(addr, ipaddress.IPv6Address):
            if any(isinstance(n, ipaddress.IPv6Network) and addr in n for n in suggested):
                continue
            add_net(ipaddress.ip_network(f"{addr}/64", strict=False))

    return [str(n) for n in suggested]


def _default_network_name(existing: Scope | None, profile: Profile | None) -> str:
    if existing is not None and existing.name and existing.name != "unnamed":
        return existing.name
    if profile is not None:
        if profile.org.name.known and str(profile.org.name.value).strip():
            return str(profile.org.name.value).strip()[:64]
        if profile.meta.name and profile.meta.name != "unnamed":
            return profile.meta.name[:64]
    return "my-network"


def _describe_scope(networks: Sequence[str], hosts: Sequence[str]) -> str:
    parts: list[str] = []
    if networks:
        parts.append(f"{len(networks)} address group(s)")
    if hosts:
        parts.append(f"{len(hosts)} named computer(s)")
    return ", ".join(parts) or "nothing listed"


def _parse_selection(raw: str, count: int) -> list[int] | None:
    """Parse 'all', 'none', or 1-based comma/space-separated numbers."""
    text = raw.strip().lower()
    if text == "all":
        return list(range(count))
    if text in ("none", "skip", "no", "n"):
        return []
    tokens = [t for t in re.split(r"[,\s]+", text) if t]
    if not tokens:
        return None
    picked: list[int] = []
    for tok in tokens:
        if not tok.isdigit():
            return None
        idx = int(tok) - 1
        if not 0 <= idx < count:
            return None
        if idx not in picked:
            picked.append(idx)
    return picked


def _write_scope_atomic(
    path: Path, name: str, networks: Sequence[str], hosts: Sequence[str]
) -> Scope:
    """Validate via ``parse_scope`` and atomically write ``scope.yaml``."""
    payload = {
        "version": 1,
        "name": name,
        "networks": list(networks),
        "hosts": list(hosts),
    }
    validated = parse_scope(payload)
    header = (
        "# Authorized boundary list for IT_Agent (created by `it-agent enroll scope`).\n"
        "# The agent may only touch what is listed here. Anything else is refused and logged.\n"
    )
    rendered = header + yaml.safe_dump(payload, sort_keys=False)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=".scope-", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return validated


@dataclass
class ScopeEnrollWizard:
    """Interactive plain-language wizard for creating or updating ``scope.yaml``."""

    scope_path: Path
    audit: AuditLog
    actor: str
    approved_by: str
    reason: str
    existing: Scope | None = None
    profile: Profile | None = None
    ask: Callable[[str], str] | None = None
    say: Callable[[str], None] | None = None
    _networks: list[str] = field(default_factory=list, init=False)
    _hosts: list[str] = field(default_factory=list, init=False)

    def _say(self, text: str) -> None:
        (self.say or print)(text)

    def _prompt(self, text: str) -> str | None:
        try:
            return (self.ask or input)(text).strip()
        except (EOFError, KeyboardInterrupt):
            return None

    def _yes_no(self, prompt: str) -> bool | None:
        """Returns True, False, or None if the operator chose to stop."""
        while True:
            ans = self._prompt(prompt)
            if ans is None or ans.lower() in _QUIT:
                return None
            low = ans.lower()
            if low in _YES:
                return True
            if low in _NO:
                return False
            self._say(_YES_NO_REASK)

    def _add_network(self, net_str: str) -> None:
        if net_str in self._networks:
            self._say(_ALREADY_INCLUDED.format(value=net_str))
            return
        self._networks.append(net_str)
        self._say(_ADDED_NET.format(value=net_str))

    def _add_host(self, host_str: str) -> None:
        if host_str in self._hosts:
            self._say(_ALREADY_INCLUDED.format(value=host_str))
            return
        self._hosts.append(host_str)
        self._say(_ADDED_HOST.format(value=host_str))

    def _handle_entry(self, raw: str) -> bool:
        """Interpret one operator entry. Returns False if the operator stopped."""
        low = raw.lower()
        if low in _NOT_SURE:
            self._say(_HELP_TEXT)
            return True

        # Shorthand IPv4 group like "192.168.1" or "192.168.1.*"
        m = _SHORTHAND_V4.match(raw)
        if m:
            octets = [int(g) for g in m.groups()]
            if all(0 <= o <= 255 for o in octets):
                net = ipaddress.ip_network(f"{octets[0]}.{octets[1]}.{octets[2]}.0/24", strict=True)
                self._add_network(str(net))
                return True
            self._say(_BAD_ENTRY.format(raw=raw))
            return True

        # Single IP address (no slash) -> ask whether whole /24 group or single computer
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            addr = None

        if addr is not None:
            if isinstance(addr, ipaddress.IPv4Address):
                group = str(ipaddress.ip_network(f"{addr}/24", strict=False))
                single = f"{addr}/32"
                prefix = ".".join(str(addr).split(".")[:3]) + "."
            else:
                group = str(ipaddress.ip_network(f"{addr}/64", strict=False))
                single = f"{addr}/128"
                prefix = str(group).split("/")[0]
            prompt = _SINGLE_OR_GROUP_PROMPT.format(
                ip=str(addr), prefix=prefix, group=group, single=single
            )
            while True:
                choice = self._prompt(prompt)
                if choice is None or choice.lower() in _QUIT:
                    return False
                c = choice.lower()
                if c in ("1", "group", "whole", "all"):
                    self._add_network(group)
                    return True
                if c in ("2", "one", "just", "single", "computer"):
                    self._add_network(single)
                    return True
                if c in ("cancel", "skip"):
                    return True
                self._say(_SINGLE_OR_GROUP_REASK)

        # Range with a slash (e.g. 192.168.1.0/24 or 192.168.1.5/24)
        if "/" in raw:
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                self._say(_BAD_ENTRY.format(raw=raw))
                return True
            floor = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
            if net.prefixlen < floor:
                example = "192.168.1.0/24" if net.version == 4 else "fd00:1:2::/64"
                self._say(_TOO_BROAD.format(example=example))
                return True
            norm = str(net)
            if norm != raw:
                self._say(_NORMALIZED_NOTE.format(raw=raw, norm=norm))
            self._add_network(norm)
            return True

        # Plain computer name
        if "*" in raw:
            self._say(_HOST_WILDCARD)
            return True
        try:
            parsed = parse_scope({"version": 1, "name": "check", "networks": [], "hosts": [raw]})
        except ScopeError:
            self._say(_BAD_ENTRY.format(raw=raw))
            return True
        host = next(iter(parsed.hosts))
        self._add_host(host)
        return True

    def _audit(self, result: str, **details: object) -> None:
        self.audit.append(
            actor=self.actor,
            action="scope_enroll",
            tier=1,
            target=str(self.scope_path),
            reason=self.reason,
            result=result,
            details={"approved_by": self.approved_by, **details},
        )

    def _cancel(self) -> ScopeWizardResult:
        self._say(_CANCELLED)
        self._audit("cancelled")
        return ScopeWizardResult(saved=False, path=self.scope_path, cancelled=True)

    def run(self) -> ScopeWizardResult:
        self._audit("started")
        for line in _OPENING:
            self._say(line)

        if self.profile is not None and self.profile.ops.off_limits:
            self._say(_OFF_LIMITS_NOTE.format(count=len(self.profile.ops.off_limits)))

        old_networks: list[str] = []
        old_hosts: list[str] = []
        if self.existing is not None:
            old_networks = [str(n) for n in self.existing.networks]
            old_hosts = sorted(self.existing.hosts)
            self._say(
                _EXISTING_NOTE.format(
                    name=self.existing.name,
                    summary=_describe_scope(old_networks, old_hosts),
                )
            )
            keep = self._yes_no(_KEEP_EXISTING_PROMPT)
            if keep is None:
                return self._cancel()
            if keep:
                self._networks.extend(old_networks)
                self._hosts.extend(old_hosts)

        # Step 1: network name
        default_name = _default_network_name(self.existing, self.profile)
        while True:
            ans = self._prompt(_NAME_PROMPT.format(default=default_name))
            if ans is None or ans.lower() in _QUIT:
                return self._cancel()
            if not ans:
                name = default_name
                break
            if _NAME_OK.match(ans):
                name = ans
                break
            self._say(_NAME_BAD)

        # Step 2: suggestions from the profile (skip any already kept)
        suggestions = [
            s for s in suggest_networks_from_profile(self.profile) if s not in self._networks
        ]
        if suggestions:
            self._say(_SUGGESTIONS_HEADER)
            for idx, net in enumerate(suggestions, 1):
                self._say(f"  {idx}. {net}")
            while True:
                ans = self._prompt(_SUGGESTIONS_PROMPT)
                if ans is None or ans.lower() in _QUIT:
                    return self._cancel()
                picked = _parse_selection(ans, len(suggestions))
                if picked is None:
                    self._say(_SUGGESTIONS_REASK)
                    continue
                for idx in picked:
                    self._add_network(suggestions[idx])
                break

        # Step 3: add address groups or named computers in plain language
        while True:
            prompt = _ADD_MORE_PROMPT if (self._networks or self._hosts) else _ADD_FIRST_PROMPT
            ans = self._prompt(prompt)
            if ans is None or ans.lower() in _QUIT:
                return self._cancel()
            if (self._networks or self._hosts) and ans.lower() in _DONE:
                break
            if not ans:
                self._say(_HELP_TEXT)
                continue
            if not self._handle_entry(ans):
                return self._cancel()

        if not self._networks and not self._hosts:
            self._say(_NOTHING_ADDED)
            self._audit("cancelled", note="empty_scope")
            return ScopeWizardResult(saved=False, path=self.scope_path, cancelled=True)

        # Step 4: plain-language summary + diff (if updating) + confirmation
        self._say(_SUMMARY_HEADER)
        self._say(f"  Name: {name}")
        if self._networks:
            self._say("  Address groups:")
            for n in self._networks:
                self._say(f"    - {n}")
        if self._hosts:
            self._say("  Named computers:")
            for h in self._hosts:
                self._say(f"    - {h}")
        if self.existing is not None:
            old_all = set(old_networks) | set(old_hosts)
            new_all = set(self._networks) | set(self._hosts)
            added = sorted(new_all - old_all)
            removed = sorted(old_all - new_all)
            if added:
                self._say(_DIFF_ADDED.format(items=", ".join(added)))
            if removed:
                self._say(_DIFF_REMOVED.format(items=", ".join(removed)))

        confirmed = self._yes_no(_CONFIRM_PROMPT)
        if not confirmed:
            return self._cancel()

        try:
            _write_scope_atomic(self.scope_path, name, self._networks, self._hosts)
        except (OSError, ScopeError) as e:
            self._audit("error", error=type(e).__name__, message=str(e))
            raise

        self._audit(
            "ok",
            name=name,
            networks=list(self._networks),
            hosts=list(self._hosts),
        )
        self._say(_SAVED)
        self._say(_NEXT_HINT)
        return ScopeWizardResult(
            saved=True,
            path=self.scope_path,
            name=name,
            networks=tuple(self._networks),
            hosts=tuple(self._hosts),
        )
