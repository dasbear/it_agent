"""The guided enrollment wizard: ``it-agent enroll ssh``.

Deployment is for the same person the interview is for — a non-technical
operator. So this wizard follows the interview's rules: the operator answers
plain questions, and the wizard does every mechanic itself (making the key,
filing it where the health checks look, remembering each computer's ID code,
adding the key to each computer, proving it works). The steps left to the
human are the ones only a human can do: answering the questions, and typing
passwords.

Passwords, stated precisely — the wizard runs in two phases so it knows
how many computers need one before anyone is asked for anything:

* Per computer (the default, and the only flow when one computer needs a
  password): the password is typed into the system tool's own prompt on
  inherited stdio (see ``enroll.system``). No variable in this package
  ever holds one.
* Shared (the operator's choice, when several computers need a password):
  the operator types the password once, into this wizard's own hidden
  prompt. It is held in a single bytearray in this process's memory —
  moved into a ``PasswordHolder`` the moment it is typed — and it is
  never written to a file, never placed in a spawned tool's arguments or
  environment, never in an audit entry, an error or a message. It is fed
  to each computer's login exactly once (a second try could lock the
  account), and the buffer is overwritten when the authorization phase
  ends, however it ends. A computer that rejects it falls back to its
  own prompt, or is skipped — the operator chooses, per computer.
* The hidden prompt is reached through exactly one seam (``_ask_secret``),
  bound by the CLI to the standard hidden-input call; nothing else in
  this package can ask for a secret. Every other question this wizard
  asks (a name, a username, a choice, yes/no) is answered in the clear
  and is never a secret.
* The audit entries written below contain only host addresses, display
  names and outcome classes — never anything derived from a password.

Non-interactive runs are refused outright, before anything is touched: a
verify-only fast path was considered and rejected, because enrollment
needs a username and a choice of computers that only exist in conversation
— guessing either would be worse than refusing. (The refusal itself lives
in the CLI handler, which also audits it.)

Safety rails, mirroring the rest of the agent: only computers inside the
scope are ever contacted; anything on the profile's off-limits list is
refused even when typed by hand; if an off-limits entry cannot be mapped
to an address the wizard stops rather than guess; a computer whose ID code
has changed is never connected to and never overwritten; one computer
failing never stops the others.
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from it_agent.audit import AuditLog
from it_agent.connectors.ssh import (
    AuthFailed,
    HostKeyChanged,
    HostKeyUnknown,
    HostUnreachable,
    SshError,
    SshRefused,
    SshTimeout,
    parse_target,
    parse_user,
)
from it_agent.discovery.exclusions import Exclusions
from it_agent.enroll.system import EnrollSystemError, PasswordHolder, SystemEnrollOps
from it_agent.scope import Scope
from it_agent.secrets import env_var_name

HANDLE = "env:SSH_KEY"
KEY_NAME = "id_itagent"

# -- operator-facing wording -------------------------------------------------
# Every string the operator can see lives in this module, in plain words.
# A test keeps a blocklist of unexplained jargon out of these literals.

_OPENING = (
    "Let's set up the health checks on your computers.",
    "The checks use a key — a file that works like a spare house key — so "
    "they can look at each computer without anyone typing a password "
    "every time.",
    "I'll do all the setting up. The only typing left is passwords — "
    "and if several computers share one password, I'll give you the "
    "chance to type it just once.",
)

_KEY_MADE = "I've made the key and put it somewhere safe on this computer."
_KEY_REUSED = "The key is already made, so I'll use the one that's there."
_KEY_TIGHTENED = "I've also tightened who can read the key file, so only you can use it."
_KEY_FAILED = (
    "I couldn't set up the key file on this computer, so I have to stop. "
    "Nothing was changed on any of your computers."
)
_ENV_NOTED = "I've noted where the key lives, so the health checks can find it."

_UNRESOLVED_STOP = (
    "Your notes say some computers are off-limits, but I can't tell which "
    "addresses they are: {names}. I won't guess with something marked "
    "off-limits, so I have to stop here. Whoever looks after the list of "
    "computers can sort that out, and then this setup can run again."
)

_NO_COMPUTERS = (
    "I don't know of any computers to set up yet. If you'd like, type the "
    "address of one (like 192.168.1.20), or 'q' to stop."
)
_LIST_HEADER = "Here are the computers I know about:"
_CHOOSE_PROMPT = (
    "Type 'all' to set up every one, numbers for just some of them (like "
    "1,3), or an address to use a computer that isn't listed. Type 'q' to stop.\n> "
)
_CHOOSE_ADDRESS_PROMPT = "Type an address (like 192.168.1.20), or 'q' to stop.\n> "
_CHOOSE_REASK = "I didn't catch that. Type 'all', numbers like 1,3, or an address — or 'q' to stop."
_ADD_MORE_PROMPT = "Type another number or address to add more, or 'done' to carry on.\n> "
_ADDED_TO_LIST = "Added {names} to the setup list."
_BAD_NUMBER = "That number isn't in the list. The list runs from 1 to {count}."
_BAD_ADDRESS = (
    "That doesn't look like an address I can use. Addresses look like "
    "192.168.1.20, or a name like till-computer. Let's try again."
)
_OUT_OF_SCOPE = (
    "{address} is outside the area I'm allowed to work in, so I can't set "
    "it up. Let's pick a different one."
)
_OFF_LIMITS = (
    "{address} is on your off-limits list, so I won't contact it at all. "
    "Let's pick a different one."
)
_LEFT_OUT = "I've left out {detail}. I won't contact those."

_USERNAME_PROMPT = (
    "What username do you log into these computers with? It's the name "
    "you type when a computer asks who's logging in.\n> "
)
_USERNAME_BLANK = "I need that username to continue — without one I can't set anything up."
_USERNAME_BAD = (
    "That doesn't look like a login name. It's usually one short word "
    "with no spaces, like 'rob'. Let's try again."
)
_GIVE_UP = "No problem — we can stop here. Nothing was changed on any computer."
_STOPPED_EARLY = "Stopping here. Nothing was changed on any computer."
_STOPPED_LATER = (
    "Stopping here. Computers that are already set up stay set up; the "
    "rest can be finished another time."
)

_ALREADY = "{display}: already set up — nothing to do."
_TRUST_SAVED = (
    "{display}: I've saved its ID code (called a fingerprint: {fp}) so "
    "we can be sure it's the same computer every time."
)
_ID_CHANGED = (
    "Stop on {display}: its ID code doesn't match the one I saved "
    "before. That can happen if the computer was rebuilt — or if "
    "something is wrong. I won't connect to it. If you weren't expecting "
    "a change, please ask whoever looks after your computers to check it."
)
_UNREACHABLE = (
    "{display}: I couldn't reach it. It may be switched off, or not "
    "connected to the network. I'll skip it for now."
)
_ADD_INTRO = (
    "{display} doesn't know the key yet, so I'll add it now. When it "
    "asks for {user}'s password, type it once — the computer asks you "
    "directly, so I can't see it and it isn't saved."
)
_ADDED = "{display}: ready. The health checks can now look at it."
_LOGIN_NOT_ACCEPTED = (
    "{display}: the password wasn't accepted, so the key couldn't be "
    "added. If caps lock was on, that would do it. I'll skip it for now."
)
_SHARED_ASK = (
    "That's {count} computers that need a password. If they all use the "
    "same password, you can type it once and I'll use it for each of "
    "them. Is it the same password for all of them? Type yes or no.\n> "
)
_SHARED_EXPLAIN = (
    "It stays in this program's memory only while the setup runs — it "
    "is never saved anywhere, and it's wiped from memory when we're done."
)
_SHARED_PROMPT = "Type the password now (nothing will show as you type): "
_SHARED_EMPTY_ONCE = "That came out empty — let's try once more."
_SHARED_FALLBACK = (
    "Still empty, so each computer will ask you for its password itself, one at a time."
)
_SHARED_REJECTED = (
    "{display}: the password you typed wasn't accepted, so the key "
    "couldn't be added. If caps lock was on, that would do it."
)
_SHARED_NOT_FED = "{display}: I couldn't get the password typed in for it."
_OWN_PROMPT_ASK = "Would you like to type {display}'s own password instead? Type yes or no.\n> "
_KEY_REFUSED = (
    "{display}: the key was added, but the computer still won't let the "
    "checks in. It may be set to not allow key logins, which needs a "
    "change on that computer itself. I'll skip it for now."
)
_WENT_WRONG = (
    "{display}: something went wrong while setting it up ({detail}). I'll skip it for now."
)
_ID_SAVE_FAILED = (
    "I couldn't save a computer's ID code on this computer, so I have to "
    "stop. The computers already done stay set up."
)

_SUMMARY_DONE = "All done."
_SUMMARY_READY = "{count} computer(s) are ready for the health checks: {names}."
_SUMMARY_NONE = "No computers are ready yet."
_RERUN = (
    "You can run `it-agent enroll ssh` again any time — computers that "
    "are already set up will be skipped."
)
_OFFER = "Would you like me to run the health checks on these computers now? Type yes or no.\n> "
_OFFER_NO = "No problem. The setup is saved, and the checks can be run whenever you're ready."

_SKIP_REASONS = {
    "password_rejected": "the password wasn't accepted",
    "password_not_delivered": "I couldn't get the password typed in for it",
    "unreachable": "I couldn't reach it — it may be switched off",
    "host_key_changed": (
        "its ID code has changed, so I didn't connect — please ask someone to check it"
    ),
    "key_refused": "it accepted the key but still won't let the checks in",
    "error": "something went wrong while setting it up",
}

_QUIT = {"q", "quit", "exit"}
_MAX_TRIES = 10


class EnrollError(Exception):
    """The wizard must stop. The message is plain and safe to show."""


class EnrollAborted(Exception):
    """The operator chose to stop. Not an error."""


@dataclass(frozen=True)
class CandidateHost:
    address: str
    display: str


@dataclass(frozen=True)
class HostOutcome:
    address: str
    display: str
    status: str  # "ready" | "added" | "skipped"
    reason_class: str = ""  # for skipped: a key of _SKIP_REASONS


@dataclass
class EnrollResult:
    user: str = ""
    outcomes: list[HostOutcome] = field(default_factory=list)
    key_created: bool = False
    monitor_requested: bool = False

    @property
    def ready(self) -> list[HostOutcome]:
        return [o for o in self.outcomes if o.status in ("ready", "added")]

    @property
    def skipped(self) -> list[HostOutcome]:
        return [o for o in self.outcomes if o.status == "skipped"]


def _is_ip(address: str) -> bool:
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


def _short(detail: str, limit: int = 120) -> str:
    text = " ".join(str(detail).split())
    return text if len(text) <= limit else text[:limit] + "…"


class EnrollWizard:
    """One enrollment session. All interaction and all system effects are
    injected, so the whole flow is scriptable in tests."""

    def __init__(
        self,
        *,
        home: Path,
        ops: SystemEnrollOps,
        scope: Scope,
        exclusions: Exclusions,
        candidates: Sequence[CandidateHost],
        audit: AuditLog,
        actor: str,
        reason: str,
        ask: Callable[[str], str] | None = None,
        get_secret: Callable[[str], str] | None = None,
        say: Callable[[str], None] = print,
    ):
        self._home = home
        self._ops = ops
        self._scope = scope
        self._exclusions = exclusions
        self._candidates = list(candidates)
        self._audit = audit
        self._actor = actor
        self._reason = reason
        self._ask_fn = ask or input
        self._get_secret_fn = get_secret
        self._say = say

    # -- plumbing -------------------------------------------------------------

    def _ask(self, prompt: str) -> str:
        try:
            return self._ask_fn(prompt)
        except (EOFError, KeyboardInterrupt):
            raise EnrollAborted from None

    def _ask_secret(self, prompt: str) -> str:
        """The one place a secret is ever asked for in this package.

        The callable is injected; the CLI binds it to the standard
        hidden-input call, so the typed password is never echoed and
        never passes through the clear-text question seam. Returns ""
        when no secret seam is bound (the CLI always binds one) — the
        caller treats that as an empty typing and falls back to asking
        at each computer.
        """
        if self._get_secret_fn is None:
            return ""
        try:
            return self._get_secret_fn(prompt)
        except (EOFError, KeyboardInterrupt):
            raise EnrollAborted from None

    def _audit_host(self, outcome: HostOutcome) -> None:
        result = (
            f"ok:{outcome.status}"
            if outcome.status in ("ready", "added")
            else f"skipped:{outcome.reason_class}"
        )
        self._audit.append(
            actor=self._actor,
            action="ssh_enroll.host",
            tier=1,
            target=outcome.address,
            reason=self._reason,
            result=result,
            details={"display": outcome.display},
        )

    @property
    def _key_path(self) -> Path:
        return self._home / "keys" / KEY_NAME

    @property
    def _public_key_path(self) -> Path:
        return self._home / "keys" / (KEY_NAME + ".pub")

    # -- the flow ---------------------------------------------------------------

    def run(self) -> EnrollResult:
        result = EnrollResult()
        if self._exclusions.unresolved:
            raise EnrollError(_UNRESOLVED_STOP.format(names="; ".join(self._exclusions.unresolved)))
        for line in _OPENING:
            self._say(line)
        result.key_created = self._setup_key()
        kept, left_out = self._filter_candidates()
        if left_out:
            self._say(_LEFT_OUT.format(detail=left_out))
        chosen: list[CandidateHost] = []
        by_address: dict[str, HostOutcome] = {}
        try:
            chosen = self._choose(kept)
            result.user = self._ask_username()
            # Phase A: check every computer and settle its ID code. The
            # ones that answer, are trusted, and still refuse the key are
            # collected — only then does anyone get asked for a password,
            # and only once it is known how many computers need one.
            pending: list[CandidateHost] = []
            for cand in chosen:
                outcome = self._check(cand, result.user)
                if outcome is None:
                    pending.append(cand)
                else:
                    by_address[cand.address] = outcome
                    self._audit_host(outcome)
            # Phase B: passwords, for the collected computers only.
            if pending:
                self._authorize_phase(pending, result.user, by_address)
        except EnrollAborted:
            result.outcomes = [by_address[c.address] for c in chosen if c.address in by_address]
            self._say(_STOPPED_LATER if result.outcomes else _STOPPED_EARLY)
            return result
        result.outcomes = [by_address[c.address] for c in chosen if c.address in by_address]
        self._summary(result)
        return result

    # -- step 1: the key ---------------------------------------------------------

    def _setup_key(self) -> bool:
        key = self._key_path
        pub = self._public_key_path
        created = False
        if key.is_file():
            self._say(_KEY_REUSED)
            if not pub.is_file():
                try:
                    self._ops.derive_public(key)
                except EnrollSystemError:
                    raise EnrollError(_KEY_FAILED) from None
        else:
            key.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(key.parent, 0o700)
            try:
                self._ops.generate_key(key)
            except EnrollSystemError:
                raise EnrollError(_KEY_FAILED) from None
            created = True
            self._say(_KEY_MADE)
        tightened = False
        if stat.S_IMODE(key.stat().st_mode) != 0o600:
            os.chmod(key, 0o600)
            tightened = True
        if pub.is_file() and stat.S_IMODE(pub.stat().st_mode) != 0o644:
            os.chmod(pub, 0o644)
        if tightened and not created:
            self._say(_KEY_TIGHTENED)
        if self._wire_env(key):
            self._say(_ENV_NOTED)
        return created

    def _wire_env(self, key: Path) -> bool:
        """Make sure the secrets file names the key's location.

        One line is added or corrected; every other line is preserved
        byte-for-byte, and the file's contents are never shown to anyone.
        Returns True if the file changed.
        """
        env_path = self._home / "secrets.env"
        var = env_var_name("SSH_KEY")
        wanted = f"export {var}={key}"
        line_re = re.compile(rf"^(?:export\s+)?{re.escape(var)}\s*=\s*(.*?)\s*$")
        if not env_path.is_file():
            fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(wanted + "\n")
            return True
        raw = env_path.read_bytes()
        lines = raw.split(b"\n")
        changed = False
        for i, raw_line in enumerate(lines):
            match = line_re.match(raw_line.decode("utf-8", errors="replace").rstrip("\r"))
            if match is None:
                continue
            value = match.group(1).strip("'\"")
            if value != str(key):
                lines[i] = wanted.encode()
                changed = True
            break
        if changed:
            env_path.write_bytes(b"\n".join(lines))
            return True
        if any(line_re.match(ln.decode("utf-8", errors="replace")) for ln in lines):
            return False  # already wired, with the right value
        out = raw
        if out and not out.endswith(b"\n"):
            out += b"\n"
        out += wanted.encode() + b"\n"
        env_path.write_bytes(out)
        return True

    # -- step 2: choosing computers ------------------------------------------------

    def _filter_candidates(self) -> tuple[list[CandidateHost], str]:
        kept: list[CandidateHost] = []
        seen: set[str] = set()
        off_limits = 0
        outside = 0
        for cand in self._candidates:
            if cand.address in seen:
                continue
            seen.add(cand.address)
            if not self._scope.allows(cand.address):
                outside += 1
                continue
            if _is_ip(cand.address) and self._exclusions.covers(cand.address):
                off_limits += 1
                continue
            kept.append(cand)
        parts: list[str] = []
        if off_limits:
            parts.append(f"{off_limits} marked as off-limits")
        if outside:
            parts.append(f"{outside} outside the area I'm allowed to work in")
        return kept, " and ".join(parts)

    def _choose(self, kept: list[CandidateHost]) -> list[CandidateHost]:
        if kept:
            self._say(_LIST_HEADER)
            for i, cand in enumerate(kept, 1):
                self._say(f"  {i}. {cand.display} ({cand.address})")
            prompt = _CHOOSE_PROMPT
        else:
            self._say(_NO_COMPUTERS)
            prompt = _CHOOSE_ADDRESS_PROMPT
        selection: list[CandidateHost] = []
        for _ in range(_MAX_TRIES):
            raw = self._ask(prompt).strip()
            low = raw.lower()
            if low in _QUIT:
                raise EnrollAborted
            if kept and low == "all":
                return kept
            if low == "done" or (not raw and selection):
                if selection:
                    return selection
                self._say(_CHOOSE_REASK)
                continue
            picked = self._parse_numbers(raw, kept) if raw and kept else None
            if picked:
                for cand in picked:
                    if cand not in selection:
                        selection.append(cand)
                self._say(_ADDED_TO_LIST.format(names=", ".join(c.display for c in picked)))
                prompt = _ADD_MORE_PROMPT
                continue
            if picked == []:
                continue  # numbers, but wrong ones; the message was already said
            if raw:
                host = self._typed_host(raw)
                if host is not None:
                    if host not in selection:
                        selection.append(host)
                    self._say(_ADDED_TO_LIST.format(names=host.display))
                    prompt = _ADD_MORE_PROMPT
                continue
            self._say(_CHOOSE_REASK)
        raise EnrollAborted

    def _parse_numbers(self, raw: str, kept: list[CandidateHost]) -> list[CandidateHost] | None:
        tokens = [t for t in re.split(r"[,\s]+", raw) if t]
        if not tokens or not all(t.isdigit() for t in tokens):
            return None
        picked: list[CandidateHost] = []
        for token in tokens:
            n = int(token)
            if not 1 <= n <= len(kept):
                self._say(_BAD_NUMBER.format(count=len(kept)))
                return []  # understood as numbers, but wrong ones: re-ask
            cand = kept[n - 1]
            if cand not in picked:
                picked.append(cand)
        return picked

    def _typed_host(self, raw: str) -> CandidateHost | None:
        try:
            address = parse_target(raw)
        except SshRefused:
            self._say(_BAD_ADDRESS)
            return None
        for cand in self._candidates:
            if cand.address == address:
                display = cand.display
                break
        else:
            display = address
        outcome: HostOutcome | None = None
        if not self._scope.allows(address):
            self._say(_OUT_OF_SCOPE.format(address=address))
            outcome = HostOutcome(address, display, "skipped", "out_of_scope")
        elif _is_ip(address) and self._exclusions.covers(address):
            self._say(_OFF_LIMITS.format(address=address))
            outcome = HostOutcome(address, display, "skipped", "off_limits")
        if outcome is not None:
            self._audit.append(
                actor=self._actor,
                action="ssh_enroll.host",
                tier=1,
                target=address,
                reason=self._reason,
                result=f"skipped:{outcome.reason_class}",
                details={"display": display},
            )
            return None
        return CandidateHost(address, display)

    # -- step 3: the username -------------------------------------------------------

    def _ask_username(self) -> str:
        blanks = 0
        bad = 0
        for _ in range(_MAX_TRIES):
            raw = self._ask(_USERNAME_PROMPT)
            if raw.strip().lower() in _QUIT:
                raise EnrollAborted
            if not raw.strip():
                blanks += 1
                if blanks >= 2:
                    self._say(_GIVE_UP)
                    raise EnrollAborted
                self._say(_USERNAME_BLANK)
                continue
            try:
                return parse_user(raw.strip())
            except SshRefused:
                bad += 1
                if bad >= 2:
                    self._say(_GIVE_UP)
                    raise EnrollAborted from None
                self._say(_USERNAME_BAD)
        raise EnrollAborted

    # -- step 4, phase A: check one computer -----------------------------------
    #
    # Everything except the password: prove the key, or settle the ID code,
    # or record why this computer cannot be set up. A computer that answers,
    # is trusted, and still refuses the key returns None — it needs the
    # password, which is phase B's business.

    def _check(self, cand: CandidateHost, user: str) -> HostOutcome | None:
        try:
            return self._check_inner(cand, user)
        except EnrollError:
            raise
        except Exception as e:  # noqa: BLE001 - one computer must never stop the rest
            self._say(_WENT_WRONG.format(display=cand.display, detail=_short(str(e))))
            return HostOutcome(cand.address, cand.display, "skipped", "error")

    def _check_inner(self, cand: CandidateHost, user: str) -> HostOutcome | None:
        host, display = cand.address, cand.display
        needs_trust = False
        try:
            self._ops.verify(host=host, user=user, identity_path=self._key_path)
            self._say(_ALREADY.format(display=display))
            return HostOutcome(host, display, "ready")
        except HostKeyChanged:
            self._say(_ID_CHANGED.format(display=display))
            return HostOutcome(host, display, "skipped", "host_key_changed")
        except HostKeyUnknown:
            needs_trust = True
        except AuthFailed:
            pass  # the computer answered and its ID is known; it just lacks the key
        except (HostUnreachable, SshTimeout):
            self._say(_UNREACHABLE.format(display=display))
            return HostOutcome(host, display, "skipped", "unreachable")
        except SshError as e:
            self._say(_WENT_WRONG.format(display=display, detail=_short(str(e))))
            return HostOutcome(host, display, "skipped", "error")

        if needs_trust:
            scanned = self._ops.scan_host_key(host)
            if scanned is None:
                self._say(_UNREACHABLE.format(display=display))
                return HostOutcome(host, display, "skipped", "unreachable")
            stored = self._ops.stored_fingerprint(host)
            if stored is not None and stored not in scanned.fingerprints:
                self._say(_ID_CHANGED.format(display=display))
                return HostOutcome(host, display, "skipped", "host_key_changed")
            try:
                self._ops.append_known_key(scanned)
            except (OSError, EnrollSystemError):
                raise EnrollError(_ID_SAVE_FAILED) from None
            self._say(_TRUST_SAVED.format(display=display, fp=scanned.display_fingerprint))

        return None  # answered and trusted, but the key is not on it yet

    # -- step 4, phase B: passwords ---------------------------------------------
    #
    # One computer waiting: its own prompt, exactly as it has always been.
    # Several waiting: the operator may type one shared password once. The
    # holder is wiped in a finally block, so success, failure, a stopped
    # run and an interrupted run all end with the buffer overwritten.

    def _authorize_phase(
        self,
        pending: list[CandidateHost],
        user: str,
        by_address: dict[str, HostOutcome],
    ) -> None:
        def record(cand: CandidateHost, outcome: HostOutcome) -> None:
            by_address[cand.address] = outcome
            self._audit_host(outcome)

        if len(pending) == 1:
            cand = pending[0]
            record(cand, self._authorize_guarded(cand, user, shared=None))
            return
        answer = self._ask(_SHARED_ASK.format(count=len(pending))).strip().lower()
        if answer not in ("yes", "y"):
            for cand in pending:
                record(cand, self._authorize_guarded(cand, user, shared=None))
            return
        self._say(_SHARED_EXPLAIN)
        holder = PasswordHolder()
        try:
            typed = self._prompt_shared_secret()
            if typed is None:
                for cand in pending:
                    record(cand, self._authorize_guarded(cand, user, shared=None))
                return
            holder.store(typed)
            del typed  # the holder's buffer is the only copy we keep
            for cand in pending:
                record(cand, self._authorize_guarded(cand, user, shared=holder))
        finally:
            holder.wipe()

    def _prompt_shared_secret(self) -> str | None:
        """Ask for the shared password, once, with one re-ask on empty.

        None means "no password was typed" — the caller falls back to
        asking at each computer rather than looping here.
        """
        typed = self._ask_secret(_SHARED_PROMPT)
        if typed:
            return typed
        self._say(_SHARED_EMPTY_ONCE)
        typed = self._ask_secret(_SHARED_PROMPT)
        if typed:
            return typed
        self._say(_SHARED_FALLBACK)
        return None

    def _authorize_guarded(
        self, cand: CandidateHost, user: str, *, shared: PasswordHolder | None
    ) -> HostOutcome:
        try:
            if shared is not None:
                return self._authorize_with_shared(cand, user, shared)
            return self._authorize_with_prompt(cand, user)
        except EnrollError:
            raise
        except Exception as e:  # noqa: BLE001 - one computer must never stop the rest
            self._say(_WENT_WRONG.format(display=cand.display, detail=_short(str(e))))
            return HostOutcome(cand.address, cand.display, "skipped", "error")

    def _authorize_with_prompt(self, cand: CandidateHost, user: str) -> HostOutcome:
        """The per-computer flow: the computer asks for its own password,
        on its own prompt, and this wizard never sees it."""
        host, display = cand.address, cand.display
        self._say(_ADD_INTRO.format(display=display, user=user))
        try:
            rc = self._ops.copy_key(host=host, user=user, public_key_path=self._public_key_path)
        except EnrollSystemError as e:
            self._say(_WENT_WRONG.format(display=display, detail=_short(str(e))))
            return HostOutcome(host, display, "skipped", "error")
        return self._classify_after_copy(
            cand, user, rc, rejected_line=_LOGIN_NOT_ACCEPTED.format(display=display)
        )

    def _authorize_with_shared(
        self, cand: CandidateHost, user: str, holder: PasswordHolder
    ) -> HostOutcome:
        """Feed this computer the shared password — once — and classify
        what happened. A rejection, or a password that never reached the
        computer, offers the computer's own prompt as the way out."""
        host, display = cand.address, cand.display
        try:
            res = self._ops.copy_key_with_password(
                host=host, user=user, public_key_path=self._public_key_path, password=holder
            )
        except EnrollSystemError as e:
            self._say(_WENT_WRONG.format(display=display, detail=_short(str(e))))
            return HostOutcome(host, display, "skipped", "error")
        if res.returncode is None or (not res.fed and res.returncode != 0):
            # The password was never accepted as an answer: the computer
            # never asked, or stopped asking. Not a rejection — but the
            # way forward is the same offer.
            self._say(_SHARED_NOT_FED.format(display=display))
            fallback = HostOutcome(host, display, "skipped", "password_not_delivered")
            return self._offer_own_prompt(cand, user, fallback)
        outcome = self._classify_after_copy(
            cand, user, res.returncode, rejected_line=_SHARED_REJECTED.format(display=display)
        )
        if outcome.reason_class == "password_rejected":
            return self._offer_own_prompt(cand, user, outcome)
        return outcome

    def _offer_own_prompt(
        self, cand: CandidateHost, user: str, fallback: HostOutcome
    ) -> HostOutcome:
        answer = self._ask(_OWN_PROMPT_ASK.format(display=cand.display)).strip().lower()
        if answer in ("yes", "y"):
            return self._authorize_with_prompt(cand, user)
        return fallback

    def _classify_after_copy(
        self, cand: CandidateHost, user: str, rc: int, *, rejected_line: str
    ) -> HostOutcome:
        """Prove the key now works, and say plainly what the answer means.
        ``rejected_line`` is the only wording that differs between the
        per-computer prompt and the shared password: whose typing failed."""
        host, display = cand.address, cand.display
        try:
            self._ops.verify(host=host, user=user, identity_path=self._key_path)
        except AuthFailed:
            if rc != 0:
                self._say(rejected_line)
                return HostOutcome(host, display, "skipped", "password_rejected")
            self._say(_KEY_REFUSED.format(display=display))
            return HostOutcome(host, display, "skipped", "key_refused")
        except HostKeyChanged:
            self._say(_ID_CHANGED.format(display=display))
            return HostOutcome(host, display, "skipped", "host_key_changed")
        except (HostUnreachable, SshTimeout):
            self._say(_UNREACHABLE.format(display=display))
            return HostOutcome(host, display, "skipped", "unreachable")
        except SshError as e:
            self._say(_WENT_WRONG.format(display=display, detail=_short(str(e))))
            return HostOutcome(host, display, "skipped", "error")
        self._say(_ADDED.format(display=display))
        return HostOutcome(host, display, "added")

    # -- step 5: the summary -----------------------------------------------------------

    def _summary(self, result: EnrollResult) -> None:
        self._say(_SUMMARY_DONE)
        if result.ready:
            names = ", ".join(o.display for o in result.ready)
            self._say(_SUMMARY_READY.format(count=len(result.ready), names=names))
        else:
            self._say(_SUMMARY_NONE)
        for outcome in result.skipped:
            reason = _SKIP_REASONS.get(outcome.reason_class, _SKIP_REASONS["error"])
            self._say(f"Skipped {outcome.display}: {reason}.")
        self._say(_RERUN)
        if not result.ready:
            return
        answer = self._ask(_OFFER).strip().lower()
        if answer in ("yes", "y"):
            result.monitor_requested = True
        else:
            self._say(_OFFER_NO)
