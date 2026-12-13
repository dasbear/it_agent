"""Plain-language first-time scope setup: ``it-agent setup scope``.

Creates ``~/.it-agent/scope.yaml`` when none exists, through a short,
plain-language conversation aimed at a non-technical operator.

Safety invariants:
* Creates a scope file ONLY when none exists. If a scope file already
  exists (valid or malformed), this flow shows what is there in plain
  words (or explains that it could not be read) and stops without ever
  editing, extending, or replacing the file.
* Nothing is written until the operator has seen the exact final result
  (including any normalization of host bits) and confirmed it explicitly.
* Every range is validated through ``it_agent.scope.parse_scope``, and
  after writing atomically (mode 0600) the file is loaded back through
  the real scope loader and compared to what was confirmed; if
  verification fails, the file is removed immediately.
* Audit entries record start, confirmed name+range, and outcome, and
  never store anything beyond name, range, and actor.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import yaml

from it_agent.audit import AuditLog
from it_agent.scope import IPNetwork, Scope, ScopeError, parse_scope
from it_agent.setup.ops import ScopeOps, SystemScopeOps

DEFAULT_NETWORK_NAME = "My network"
_MAX_NAME_LEN = 100
_MAX_INVALID_ATTEMPTS = 2

# -- operator-facing wording -------------------------------------------------
# Every string shown to the operator is kept in plain words. A test scans
# every non-docstring literal in this package against a jargon blocklist.

_OPENING = (
    "This list is the fence: I will only ever look at computers on your own "
    "network, and this is where you tell me which network that is.",
    "Once saved, it can only be changed later by editing the file by hand, on purpose.",
)

_EXISTING_HEADER = "A network boundary list already exists, so I won't change or replace it:"
_EXISTING_FOOTER = (
    "To change or widen an existing boundary list, edit the boundary file by hand on purpose."
)
_EXISTING_MALFORMED = (
    "A boundary file already exists, but I couldn't read it as a valid boundary list. "
    "I left the file untouched — please check or fix it by hand before trying again."
)

_NAME_PROMPT = (
    "What would you like to call this network (for example, 'the shop' or 'home')? "
    "Press Enter to use '{default}', or type 'q' to stop.\n> "
)
_NAME_BAD = (
    "That name had characters I can't use or was too long. "
    "Try a short plain name like 'the shop' or 'home', or press Enter for '{default}'."
)

_PROPOSAL_INTRO = (
    "This computer looks like it is on this network:\n"
    "  Computers numbered {first} to {last} — that's the usual size for a home "
    "or small shop network ({range_str})."
)
_PROPOSAL_PROMPT = (
    "Use this network range? Type 'yes' to use it, 'no' to enter a different one, "
    "or type your own range (like 192.168.1.0/24). Type 'q' to stop.\n> "
)
_PROPOSAL_BLANK = (
    "Please type 'yes' to use {range_str}, 'no' to type your own, "
    "or enter a range like 192.168.1.0/24."
)

_NO_DETECT_NOTE = (
    "I couldn't tell automatically which network this computer is on, "
    "so please type your network range."
)
_RANGE_PROMPT = (
    "What is your network range? For example, 192.168.1.0/24 covers computers "
    "numbered 192.168.1.1 to 192.168.1.254. Type 'q' to stop.\n> "
)
_RANGE_BAD = (
    "I couldn't use that as a network range. Try something like 192.168.1.0/24 "
    "(computers numbered 192.168.1.1 to 192.168.1.254)."
)
_RANGE_TOO_BROAD = (
    "That range covers too many addresses — more than a single home or shop "
    "network — so I won't allow it as a safety guardrail. "
    "Try a smaller range like 192.168.1.0/24."
)
_IPV6_REFUSED = "For now I work with the older style of addresses, like 192.168.1.0/24."
_NORMALIZED_NOTE = (
    "{raw} points inside a range, so I adjusted it to the full network range: "
    "{norm} ({description})."
)

_SUMMARY_HEADER = "Here is the network boundary ready to save:"
_CONFIRM_PROMPT = "Save this network boundary? Type 'yes' or 'no'.\n> "
_CONFIRM_REASK = "Please type 'yes' to save it, or 'no' to stop without saving."

_TOO_MANY_INVALID = (
    "No problem — we can stop here for now. Nothing was written, and you can "
    "run `it-agent setup scope` again whenever you're ready."
)
_STOPPED = "Stopped — nothing was written."
_WRITE_FAILED = (
    "I couldn't save the boundary file on this computer, so nothing was written. "
    "Please check folder permissions and try again."
)
_VERIFY_FAILED = (
    "I saved the boundary file and checked that I could read it back, but it "
    "didn't match what you confirmed. I've removed the file so nothing broken "
    "is left behind."
)
_SAVED = "Saved! Your network boundary is in place."
_NEXT_STEP = (
    "Next, you can tell me about your setup with `it-agent interview` or "
    "connect your computers with `it-agent enroll ssh`."
)

_FILE_HEADER = (
    "# Authorized network boundary for IT_Agent (created by `it-agent setup scope`).\n"
    "# The agent may only touch what is listed here. Edit this file by hand to change it.\n"
)

_YES = {"yes", "y"}
_NO = {"no", "n"}
_QUIT = {"q", "quit", "exit"}


@dataclass(frozen=True)
class ScopeSetupResult:
    """Outcome of one ``setup scope`` session."""

    created: bool
    path: Path
    status: str
    name: str = ""
    network: str = ""


def describe_network(net: IPNetwork) -> str:
    """Describe an address range and its address count in plain words."""
    if isinstance(net, ipaddress.IPv4Network):
        if net.num_addresses == 1:
            return f"just the one computer at {net.network_address} — 1 address"
        if net.num_addresses == 2:
            return (
                f"computers numbered {net.network_address} to {net.broadcast_address} — 2 addresses"
            )
        first = net.network_address + 1
        last = net.broadcast_address - 1
        count = net.num_addresses - 2
        return f"computers numbered {first} to {last} — {count:,} addresses"
    return f"{net.num_addresses:,} addresses"


def _usable_v4_bounds(net: ipaddress.IPv4Network) -> tuple[str, str]:
    if net.num_addresses <= 2:
        return str(net.network_address), str(net.broadcast_address)
    return str(net.network_address + 1), str(net.broadcast_address - 1)


def _name_is_usable(text: str) -> bool:
    if not text or len(text) > _MAX_NAME_LEN:
        return False
    return all(ch.isprintable() for ch in text)


def _is_ipv6_input(raw: str) -> bool:
    try:
        if isinstance(ipaddress.ip_address(raw), ipaddress.IPv6Address):
            return True
    except ValueError:
        pass
    try:
        if ipaddress.ip_network(raw, strict=False).version == 6:
            return True
    except ValueError:
        pass
    return False


def _validate_range(
    raw: str, name: str
) -> tuple[ipaddress.IPv4Network | None, str | None, str | None]:
    """Validate operator-typed network range via ``parse_scope``.

    Returns ``(network, normalized_from, error_message)``.
    """
    if not raw:
        return None, None, _RANGE_BAD
    if _is_ipv6_input(raw):
        return None, None, _IPV6_REFUSED
    if "/" not in raw:
        return None, None, _RANGE_BAD

    try:
        parsed = parse_scope({"version": 1, "name": name, "networks": [raw], "hosts": []})
    except ScopeError:
        try:
            loose = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return None, None, _RANGE_BAD
        if not isinstance(loose, ipaddress.IPv4Network):
            return None, None, _IPV6_REFUSED
        norm = str(loose)
        try:
            parsed_norm = parse_scope({"version": 1, "name": name, "networks": [norm], "hosts": []})
        except ScopeError:
            return None, None, _RANGE_TOO_BROAD
        validated = parsed_norm.networks[0]
        if not isinstance(validated, ipaddress.IPv4Network):
            return None, None, _IPV6_REFUSED
        normalized_from = raw if str(validated) != raw else None
        return validated, normalized_from, None

    validated = parsed.networks[0]
    if not isinstance(validated, ipaddress.IPv4Network):
        return None, None, _IPV6_REFUSED
    return validated, None, None


class ScopeSetupWizard:
    """Interactive plain-language wizard for creating ``scope.yaml``."""

    def __init__(
        self,
        *,
        scope_path: Path,
        audit: AuditLog,
        actor: str,
        reason: str = "creating initial network boundary",
        ops: ScopeOps | None = None,
        ask: Callable[[str], str] | None = None,
        say: Callable[[str], None] = print,
    ):
        self._scope_path = scope_path
        self._audit_log = audit
        self._actor = actor
        self._reason = reason
        self._ops: ScopeOps = ops or SystemScopeOps()
        self._ask_fn = ask or input
        self._say = say

    # -- helpers -------------------------------------------------------------

    def _prompt(self, text: str) -> str | None:
        try:
            return self._ask_fn(text).strip()
        except (EOFError, KeyboardInterrupt):
            return None

    def _audit(self, result: str, *, name: str | None = None, range_str: str | None = None) -> None:
        details: dict[str, str] = {}
        if name is not None:
            details["name"] = name
        if range_str is not None:
            details["range"] = range_str
        self._audit_log.append(
            actor=self._actor,
            action="setup_scope",
            tier=1,
            target=str(self._scope_path),
            reason=self._reason,
            result=result,
            details=details,
        )

    def _cancel(self) -> ScopeSetupResult:
        self._say(_STOPPED)
        self._audit("cancelled")
        return ScopeSetupResult(created=False, path=self._scope_path, status="cancelled")

    def _invalid_stop(self) -> ScopeSetupResult:
        self._say(_TOO_MANY_INVALID)
        self._audit("stopped:invalid_input")
        return ScopeSetupResult(created=False, path=self._scope_path, status="invalid_input")

    def _detect_proposed_range(self) -> ipaddress.IPv4Network | None:
        try:
            raw_ip = self._ops.detect_local_ipv4()
        except OSError:
            return None
        if not raw_ip:
            return None
        try:
            addr = ipaddress.IPv4Address(raw_ip.strip())
        except ValueError:
            return None
        if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
            return None
        return ipaddress.IPv4Network(f"{addr}/24", strict=False)

    # -- flow steps ----------------------------------------------------------

    def _handle_existing(self) -> ScopeSetupResult | None:
        if not (self._scope_path.exists() or self._scope_path.is_symlink()):
            return None
        try:
            existing = self._ops.load_scope(self._scope_path)
        except (OSError, ScopeError):
            self._say(_EXISTING_MALFORMED)
            self._audit("refused:malformed_existing")
            return ScopeSetupResult(
                created=False,
                path=self._scope_path,
                status="malformed_existing",
            )
        self._say(_EXISTING_HEADER)
        self._say(f"  Name: {existing.name}")
        if existing.networks:
            for net in existing.networks:
                self._say(f"  Range: {net} ({describe_network(net)})")
        else:
            self._say("  Ranges: none listed")
        if existing.hosts:
            self._say(f"  Named computers: {', '.join(sorted(existing.hosts))}")
        self._say(_EXISTING_FOOTER)
        self._audit("refused:already_exists")
        return ScopeSetupResult(
            created=False,
            path=self._scope_path,
            status="already_exists",
            name=existing.name,
        )

    def _ask_name(self) -> tuple[str | None, ScopeSetupResult | None]:
        invalid = 0
        prompt = _NAME_PROMPT.format(default=DEFAULT_NETWORK_NAME)
        while True:
            ans = self._prompt(prompt)
            if ans is None or ans.lower() in _QUIT:
                return None, self._cancel()
            if not ans:
                return DEFAULT_NETWORK_NAME, None
            if _name_is_usable(ans):
                return ans, None
            invalid += 1
            if invalid >= _MAX_INVALID_ATTEMPTS:
                return None, self._invalid_stop()
            self._say(_NAME_BAD.format(default=DEFAULT_NETWORK_NAME))

    def _ask_range(self, name: str) -> tuple[ipaddress.IPv4Network | None, ScopeSetupResult | None]:
        proposed = self._detect_proposed_range()
        invalid = 0

        if proposed is not None:
            first, last = _usable_v4_bounds(proposed)
            self._say(_PROPOSAL_INTRO.format(first=first, last=last, range_str=str(proposed)))
            blanks = 0
            while True:
                ans = self._prompt(_PROPOSAL_PROMPT)
                if ans is None or ans.lower() in _QUIT:
                    return None, self._cancel()
                low = ans.lower()
                if low in _YES:
                    return proposed, None
                if low in _NO:
                    break
                if not ans:
                    blanks += 1
                    if blanks >= _MAX_INVALID_ATTEMPTS:
                        return None, self._invalid_stop()
                    self._say(_PROPOSAL_BLANK.format(range_str=str(proposed)))
                    continue
                net, norm_from, err = _validate_range(ans, name)
                if net is not None:
                    if norm_from is not None:
                        self._say(
                            _NORMALIZED_NOTE.format(
                                raw=norm_from,
                                norm=str(net),
                                description=describe_network(net),
                            )
                        )
                    return net, None
                invalid += 1
                if invalid >= _MAX_INVALID_ATTEMPTS:
                    return None, self._invalid_stop()
                self._say(err or _RANGE_BAD)
                break
        else:
            self._say(_NO_DETECT_NOTE)

        while True:
            ans = self._prompt(_RANGE_PROMPT)
            if ans is None or ans.lower() in _QUIT:
                return None, self._cancel()
            net, norm_from, err = _validate_range(ans, name)
            if net is not None:
                if norm_from is not None:
                    self._say(
                        _NORMALIZED_NOTE.format(
                            raw=norm_from,
                            norm=str(net),
                            description=describe_network(net),
                        )
                    )
                return net, None
            invalid += 1
            if invalid >= _MAX_INVALID_ATTEMPTS:
                return None, self._invalid_stop()
            self._say(err or _RANGE_BAD)

    def _confirm_final(
        self, name: str, net: ipaddress.IPv4Network
    ) -> tuple[bool, ScopeSetupResult | None]:
        self._say(_SUMMARY_HEADER)
        self._say(f"  Name: {name}")
        self._say(f"  Range: {net} ({describe_network(net)})")
        invalid = 0
        while True:
            ans = self._prompt(_CONFIRM_PROMPT)
            if ans is None or ans.lower() in _QUIT or ans.lower() in _NO:
                return False, self._cancel()
            if ans.lower() in _YES:
                return True, None
            invalid += 1
            if invalid >= _MAX_INVALID_ATTEMPTS:
                return False, self._invalid_stop()
            self._say(_CONFIRM_REASK)

    def _write_and_verify(self, name: str, net: ipaddress.IPv4Network) -> ScopeSetupResult:
        net_str = str(net)
        payload = {
            "version": 1,
            "name": name,
            "networks": [net_str],
            "hosts": [],
        }
        expected: Scope = parse_scope(payload)
        rendered = _FILE_HEADER + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)

        self._audit("confirmed", name=name, range_str=net_str)

        try:
            self._ops.write_scope_atomic(self._scope_path, rendered)
        except OSError:
            self._say(_WRITE_FAILED)
            self._audit("error:write_failed", name=name, range_str=net_str)
            return ScopeSetupResult(
                created=False,
                path=self._scope_path,
                status="write_failed",
                name=name,
                network=net_str,
            )

        try:
            loaded = self._ops.load_scope(self._scope_path)
        except (OSError, ScopeError):
            loaded = None

        if loaded != expected:
            try:
                self._ops.remove_file(self._scope_path)
            except OSError:
                pass
            self._say(_VERIFY_FAILED)
            self._audit("error:verify_failed", name=name, range_str=net_str)
            return ScopeSetupResult(
                created=False,
                path=self._scope_path,
                status="verify_failed",
                name=name,
                network=net_str,
            )

        self._audit("ok", name=name, range_str=net_str)
        self._say(_SAVED)
        self._say(_NEXT_STEP)
        return ScopeSetupResult(
            created=True,
            path=self._scope_path,
            status="created",
            name=name,
            network=net_str,
        )

    def run(self) -> ScopeSetupResult:
        """Run one interactive scope-setup session."""
        self._audit("started")

        existing_outcome = self._handle_existing()
        if existing_outcome is not None:
            return existing_outcome

        for line in _OPENING:
            self._say(line)

        name, early = self._ask_name()
        if early is not None or name is None:
            return early or self._cancel()

        net, early = self._ask_range(name)
        if early is not None or net is None:
            return early or self._cancel()

        confirmed, early = self._confirm_final(name, net)
        if early is not None or not confirmed:
            return early or self._cancel()

        return self._write_and_verify(name, net)
