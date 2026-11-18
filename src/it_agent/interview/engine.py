"""The interview engine: decides what to ask next and records the answers.

Deterministic and model-free. It reads and writes a ``Profile`` and never
touches disk or the network; the CLI owns persistence. Operator answers are
data: they are parsed into typed values, validated through the profile schema
(and its secret lint when saved) and never interpreted as instructions.

What counts as "still to ask":
  * a fact that is ``unknown`` and not yet asked this interview;
  * a reference field that is unset and not yet asked;
  * a collection (hosts, sites, ...) that is empty and not yet asked.
Anything the profile already knows is never re-asked, so re-running the
interview later only fills gaps. ``not_applicable`` closes a question for good.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from it_agent.interview.banks import BANKS
from it_agent.interview.questions import Kind, Question, Section
from it_agent.profile.facts import NOT_APPLICABLE, Confidence, Fact, Source, slugify
from it_agent.profile.models import MaintenanceWindow, Profile, ProfileRefError

_DONT_KNOW = {"?", "dk", "idk", "unknown", "dont know", "don't know", "do not know"}
_SKIP = {"skip", "later", "pass"}
_NOT_APPLICABLE = {"n/a", "na", "not applicable", "none"}
_TRUE = {"y", "yes", "true", "1"}
_FALSE = {"n", "no", "false", "0"}
_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_DAY_GROUPS = {
    "daily": _DAYS,
    "weekdays": _DAYS[:5],
    "weekends": _DAYS[5:],
}
_WINDOW_RE = re.compile(
    r"^(?P<days>[a-z, ]+?)\s+(?P<start>\d{1,2}:\d{2})\s*-\s*(?P<end>\d{1,2}:\d{2})"
    r"(?:\s+(?P<tz>[A-Za-z_]+(?:/[A-Za-z_+-]+)*))?$",
    re.IGNORECASE,
)

# Free-form ways of saying "there are none" to a list question. The exact set
# in _NOT_APPLICABLE alone is not enough: an operator who answers "nothing"
# means an empty list, and recording the word itself as a list entry once put
# a host called "nothing" on the off-limits list and blocked every sweep.
_NEGATIVE_EXACT = _NOT_APPLICABLE | {
    "nothing",
    "no",
    "nope",
    "nowhere",
    "no one",
    "no-one",
    "nothing at all",
    "none at all",
    "no one at all",
    "no hosts",
    "no sites",
    "no devices",
    "no services",
    "no contacts",
    "no domains",
    "no subnets",
    "no links",
    "no windows",
}
_NEGATIVE_WORDS = frozenset(
    {"nothing", "none", "no", "nope", "nowhere", "no one", "na", "n/a", "not applicable"}
)
_NEGATIVE_SENTENCE_RE = re.compile(
    r"^(?:nothing|none|no one|nowhere)\s+(?:is|are)\b", re.IGNORECASE
)
_NEGATIVE_EXCEPT_RES = (
    re.compile(r"^(?:nothing|none|no one|nowhere|nope)\b[^,;]*?\bexcept\b\s*(.+)$", re.IGNORECASE),
    re.compile(r"^(?:nothing|none|no one|nowhere|nope)\s*,\s*except\b\s*(.+)$", re.IGNORECASE),
)
_NEGATIVE_HEAD_COMMA_RE = re.compile(
    r"^\s*(?:nothing|none|nope|nowhere|no one)\s*,\s*(.+)$", re.IGNORECASE
)

_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
_HOSTNAME_RE = re.compile(rf"^{_HOST_LABEL}(?:\.{_HOST_LABEL})*$")


def _normalize_answer(text: str) -> str:
    """Lowercased, whitespace-collapsed, trailing punctuation removed."""
    return " ".join(text.lower().split()).strip(" .!?")


def _negative_form(text: str) -> tuple[str, str | None] | None:
    """Classify a whole list answer as a negative, or return None.

    ("empty", None) means the operator said there are none, however they
    phrased it. ("except", tail) means "none except <tail>": the tail still
    has to parse as real entries before anything is recorded.
    """
    t = _normalize_answer(text)
    if t in _NEGATIVE_EXACT:
        return ("empty", None)
    # "except" is checked before the sentence form: "nothing is off-limits
    # except the NAS" is an exception, not an empty list.
    for pattern in _NEGATIVE_EXCEPT_RES:
        m = pattern.match(text.strip())
        if m:
            return ("except", m.group(1).strip())
    if _NEGATIVE_SENTENCE_RE.match(t):
        return ("empty", None)
    return None


class AnswerError(ValueError):
    """The answer could not be used. The same question should be asked again."""


@dataclass(frozen=True)
class Ask:
    question: Question
    entity_id: str | None
    text: str  # prompt with the entity name filled in
    section: str
    options: tuple[str, ...] = ()  # choices, or valid ids for a reference
    allow_other: bool = False  # a typed value outside ``options`` is accepted


@dataclass
class InterviewState:
    """What has been asked but left unknown. Kept outside the profile repo."""

    asked: set[str] = field(default_factory=set)

    def to_json(self) -> str:
        return json.dumps({"asked": sorted(self.asked)})

    @classmethod
    def load(cls, path: Path) -> InterviewState:
        return cls.from_json(path.read_text()) if path.exists() else cls()

    @classmethod
    def from_json(cls, text: str) -> InterviewState:
        try:
            data = json.loads(text)
            return cls(asked={str(x) for x in data["asked"]})
        except (ValueError, KeyError, TypeError) as e:
            raise ValueError(f"bad interview state: {e}") from e


def _key(q: Question, entity_id: str | None) -> str:
    return f"{q.id}|{entity_id or ''}"


def _resolve_list(profile: Profile, path: str) -> list[Any]:
    obj: Any = profile
    for part in path.split("."):
        obj = getattr(obj, part)
    return obj


def _split_field(field_path: str) -> tuple[list[str], str]:
    """'systems.hosts[].os' -> (['systems','hosts'], 'os'); scalar path -> parent parts, attr."""
    if "[]" in field_path:
        head, _, attr = field_path.partition("[].")
        return head.split("."), attr
    *parent, attr = field_path.split(".")
    return parent, attr


def _label(entity: Any) -> str:
    for attr in ("name", "target"):
        f = getattr(entity, attr, None)
        if isinstance(f, Fact) and f.known:
            return str(f.value)
    return entity.id


class Interview:
    def __init__(
        self,
        profile: Profile,
        state: InterviewState | None = None,
        banks: tuple[Section, ...] = BANKS,
        today: date | None = None,
    ):
        self.profile = profile
        self.state = state or InterviewState()
        self.banks = banks
        self.today = today or date.today()
        self.changed = False

    # -- what to ask -----------------------------------------------------------
    def next(self) -> Ask | None:
        for section in self.banks:
            for q, entity_id in self._candidates(section):
                if self._pending(q, entity_id):
                    return self._ask(section, q, entity_id)
        return None

    def pending(self) -> list[Ask]:
        """Everything still to be asked right now (entities added later will add more)."""
        return [
            self._ask(section, q, entity_id)
            for section in self.banks
            for q, entity_id in self._candidates(section)
            if self._pending(q, entity_id)
        ]

    def _candidates(self, section: Section):
        """Questions in order; per-entity ones are grouped so each entity is finished in turn."""
        seen: set[str] = set()
        for q in section.questions:
            coll = q.collection
            if coll is None:
                yield q, None
            elif coll not in seen:
                seen.add(coll)
                for entity in list(_resolve_list(self.profile, coll)):
                    for q2 in section.questions:
                        if q2.collection == coll:
                            yield q2, entity.id

    def _entity(self, q: Question, entity_id: str | None) -> Any:
        if q.collection is None or entity_id is None:
            return None
        return next(e for e in _resolve_list(self.profile, q.collection) if e.id == entity_id)

    def _target(self, q: Question, entity_id: str | None) -> tuple[Any, str]:
        """(object holding the field, attribute name)."""
        if q.kind in (Kind.ENTITIES, Kind.TARGETS, Kind.WINDOWS):
            parent, attr = _split_field(q.field)
            obj: Any = self.profile
            for part in parent:
                obj = getattr(obj, part)
            return obj, attr
        entity = self._entity(q, entity_id)
        if entity is not None:
            return entity, q.field.partition("[].")[2]
        parent, attr = _split_field(q.field)
        obj = self.profile
        for part in parent:
            obj = getattr(obj, part)
        return obj, attr

    def _pending(self, q: Question, entity_id: str | None) -> bool:
        if _key(q, entity_id) in self.state.asked:
            return False
        if q.when is not None and not q.when(self.profile, self._entity(q, entity_id)):
            return False
        if q.kind is Kind.REF and not _resolve_list(self.profile, q.ref_to or ""):
            return False  # nothing to point at yet
        obj, attr = self._target(q, entity_id)
        current = getattr(obj, attr)
        if q.kind in (Kind.ENTITIES, Kind.TARGETS, Kind.WINDOWS):
            return not current
        if isinstance(current, Fact):
            return not current.known and current.value != NOT_APPLICABLE
        return current is None

    def _ask(self, section: Section, q: Question, entity_id: str | None) -> Ask:
        entity = self._entity(q, entity_id)
        text = q.prompt.replace("{entity}", _label(entity) if entity else "")
        options: tuple[str, ...] = q.choices
        if q.kind is Kind.REF:
            options = tuple(e.id for e in _resolve_list(self.profile, q.ref_to or ""))
        return Ask(q, entity_id, text, section.id, options, q.allow_other)

    # -- recording an answer ---------------------------------------------------
    def answer(self, ask: Ask, raw: str) -> str:
        """Apply an answer. Returns a short confirmation; raises AnswerError to re-ask."""
        text = raw.strip()
        if not text:
            raise AnswerError("empty answer: type a value, '?' if you don't know, or 'skip'")
        low = text.lower()
        q = ask.question

        if low in _SKIP | _DONT_KNOW:
            self.state.asked.add(_key(q, ask.entity_id))
            return "left unknown" if low in _DONT_KNOW else "skipped"

        if q.kind is Kind.ENTITIES:
            return self._answer_entities(ask, text)
        if q.kind is Kind.TARGETS:
            return self._answer_targets(ask, text)
        if q.kind is Kind.WINDOWS:
            return self._answer_windows(ask, text)

        attr = self._target(q, ask.entity_id)[1]
        # an exact choice wins over the generic "none" shorthand (identity provider "none")
        exact_choice = q.kind is Kind.CHOICE and low in {c.lower() for c in q.choices}
        candidate = copy.deepcopy(self.profile)
        c_obj = self._rebind(candidate, q, ask.entity_id)

        if q.kind is Kind.REF:
            if low in _NOT_APPLICABLE:
                self.state.asked.add(_key(q, ask.entity_id))
                return "noted: none"
            valid = ask.options
            if low not in valid:
                raise AnswerError(f"unknown id {text!r}; choose one of: {', '.join(valid)}")
            setattr(c_obj, attr, low)
            msg = f"set to {low}"
        elif low in _NOT_APPLICABLE and not exact_choice:
            setattr(c_obj, attr, self._fact(NOT_APPLICABLE))
            msg = "noted as not applicable"
        else:
            value = self._parse(q, text)
            setattr(c_obj, attr, self._fact(value))
            msg = f"recorded {value}"

        self._commit(candidate)
        self.state.asked.add(_key(q, ask.entity_id))
        return msg

    def _rebind(self, candidate: Profile, q: Question, entity_id: str | None) -> Any:
        saved = self.profile
        self.profile = candidate
        try:
            return self._target(q, entity_id)[0]
        finally:
            self.profile = saved

    def _fact(self, value: Any) -> Fact:
        if value == NOT_APPLICABLE:
            return Fact(value=NOT_APPLICABLE)
        return Fact(
            value=value,
            source=Source.INTERVIEW,
            confidence=Confidence.STATED,
            as_of=self.today,
        )

    def _parse(self, q: Question, text: str) -> Any:
        low = text.lower()
        if q.kind is Kind.BOOL:
            if low in _TRUE:
                return True
            if low in _FALSE:
                return False
            raise AnswerError("please answer yes or no")
        if q.kind is Kind.INT:
            try:
                n = int(text.replace(",", ""))
            except ValueError:
                raise AnswerError("please give a whole number") from None
            if n < 0:
                raise AnswerError("please give a number that is 0 or more")
            return n
        if q.kind is Kind.DATE:
            try:
                return date.fromisoformat(text)
            except ValueError:
                raise AnswerError("please give a date as YYYY-MM-DD") from None
        if q.kind is Kind.CHOICE and q.allow_other:
            # exact match only: a prefix could silently turn "go-daddy" into "google"
            exact = [c for c in q.choices if c.lower() == low]
            return exact[0] if exact else text
        if q.kind is Kind.CHOICE:
            hits = [c for c in q.choices if c.lower() == low] or [
                c for c in q.choices if c.lower().startswith(low)
            ]
            if len(hits) != 1:
                raise AnswerError(f"please choose one of: {', '.join(q.choices)}")
            return hits[0]
        return text

    def _commit(self, candidate: Profile) -> None:
        """Adopt the candidate only if the whole profile still validates."""
        try:
            checked = Profile.model_validate(candidate.model_dump())
            checked.check_refs()
        except ValidationError as e:
            first = e.errors()[0]
            raise AnswerError(f"not valid here: {first['msg']}") from None
        except ProfileRefError as e:
            raise AnswerError(str(e)) from None
        checked.meta.last_interview = self.today
        if checked.meta.created is None:
            checked.meta.created = self.today
        self.profile = checked
        self.changed = True

    def _answer_entities(self, ask: Ask, text: str) -> str:
        q = ask.question
        key = _key(q, None)
        form = _negative_form(text)
        if form is not None and form[0] == "empty":
            self.state.asked.add(key)
            return "noted: none"
        if form is not None:  # "none except X": only the exceptions are entries
            text = form[1] or ""
        names = [n.strip() for n in re.split(r"[,\n]", text) if n.strip()]
        if not names:
            raise AnswerError("give at least one name, or 'none'")
        for name in names:
            if _normalize_answer(name) in _NEGATIVE_WORDS:
                raise AnswerError(
                    f"{name!r} is not a name; if you mean there are none, answer 'none' on its own"
                )
        candidate = copy.deepcopy(self.profile)
        added = self._append_items(candidate, q.field, names)
        self._commit(candidate)
        self.state.asked.add(key)
        return "added " + ", ".join(added)

    def _append_items(self, candidate: Profile, field: str, names: list[str]) -> list[str]:
        """Append one entity per name to the collection at ``field``; returns the new ids."""
        items = _resolve_list(candidate, field)
        item_type = self._item_type(field)
        label_attr = next((a for a in ("name", "target") if a in item_type.model_fields), None)
        taken = {i.id for i in items}
        added: list[str] = []
        for name in names:
            base = slugify(name)
            if not base:
                raise AnswerError(f"{name!r} cannot be turned into an id; use letters or digits")
            sid, n = base, 2
            while sid in taken:
                sid, n = f"{base[:58]}-{n}", n + 1
            taken.add(sid)
            item = item_type(id=sid)
            if label_attr:
                setattr(item, label_attr, self._fact(name))
            items.append(item)
            added.append(sid)
        return added

    # -- target lists (off-limits and anything else discovery must resolve) ----

    def _answer_targets(self, ask: Ask, text: str) -> str:
        """Record a list of network targets, forcing each one to be resolvable.

        Every entry must be an IP, a CIDR, a full hostname, or the name of a
        host/device already in the profile — the only shapes discovery's
        exclusions can map to addresses. Anything else is re-asked, never
        recorded: a nonsense entry here used to sit in the profile until it
        blocked every sweep as an unresolvable exclusion.
        """
        q = ask.question
        key = _key(q, None)
        form = _negative_form(text)
        if form is not None and form[0] == "empty":
            self.state.asked.add(key)
            return "noted: none"
        if form is not None:  # "nothing except X": X alone becomes the list
            names = self._split_targets(form[1] or "")
            bad = [n for n in names if self._valid_target(n) is None]
            if not names or bad:
                raise AnswerError(
                    "after 'except' I need entries I can map to an address; "
                    f"{(bad or names)[0]!r} is not one — {self._target_guidance()}"
                )
            return self._record_targets(ask, names)
        head = _NEGATIVE_HEAD_COMMA_RE.match(text)
        if head:  # "nothing, I trust the agent": commentary after a negative
            segments = self._split_targets(head.group(1))
            valid = [s for s in segments if self._valid_target(s) is not None]
            if valid:
                raise AnswerError(
                    f"you said 'nothing' but also listed {valid[0]!r}; "
                    "if it belongs on the list, name it without the 'nothing'"
                )
            self.state.asked.add(key)
            return "noted: none"
        names = self._split_targets(text)
        if not names:
            raise AnswerError(f"give at least one entry, or 'none' — {self._target_guidance()}")
        bad = [n for n in names if self._valid_target(n) is None]
        if bad:
            raise AnswerError(
                f"{bad[0]!r} cannot be mapped to an address — {self._target_guidance()}"
            )
        return self._record_targets(ask, names)

    @staticmethod
    def _target_guidance() -> str:
        return (
            "use an IP address, a CIDR (e.g. 10.0.5.0/24), a full hostname "
            "(e.g. nas.example.com), or the name of a host or device already "
            "in the profile"
        )

    @staticmethod
    def _split_targets(text: str) -> list[str]:
        parts = re.split(r"[,;\n]|\s+and\s+", text, flags=re.IGNORECASE)
        return [p.strip() for p in parts if p.strip()]

    def _record_targets(self, ask: Ask, names: list[str]) -> str:
        q = ask.question
        normalized = [self._valid_target(n) for n in names]
        candidate = copy.deepcopy(self.profile)
        added = self._append_items(candidate, q.field, [n for n in normalized if n is not None])
        self._commit(candidate)
        self.state.asked.add(_key(q, None))
        return "added " + ", ".join(added)

    def _known_target_ids(self) -> set[str]:
        """Ids an off-limits name can resolve through: hosts and network devices."""
        return {h.id for h in self.profile.systems.hosts} | {
            d.id for d in self.profile.network.devices
        }

    def _valid_target(self, raw: str) -> str | None:
        """The value to record for a target entry, or None if it can never resolve."""
        t = raw.strip().rstrip(".,;!").strip()
        if not t or any(ch.isspace() for ch in t):
            return None
        try:
            return str(ipaddress.ip_address(t))
        except ValueError:
            pass
        if "/" in t:
            try:
                return str(ipaddress.ip_network(t, strict=False))
            except ValueError:
                return None
        if len(t) > 253 or not _HOSTNAME_RE.match(t):
            return None
        labels = t.split(".")
        if all(label.isdigit() for label in labels):
            return None  # a dotted quad that is not an IP is a typo, not a hostname
        if len(labels) > 1:
            return t  # a full hostname
        # A bare word is only a target if it names a host/device in the profile;
        # that id lookup is the one way discovery can ever resolve it.
        return t if slugify(t) in self._known_target_ids() else None

    @staticmethod
    def _item_type(path: str) -> Any:
        cls: Any = Profile
        for part in path.split("."):
            ann = cls.model_fields[part].annotation
            args = getattr(ann, "__args__", None)
            cls = args[0] if args else ann
        return cls

    def _answer_windows(self, ask: Ask, text: str) -> str:
        q = ask.question
        key = _key(q, None)
        form = _negative_form(text)
        if form is not None and form[0] == "empty":
            self.state.asked.add(key)
            return "noted: no maintenance window"
        windows = []
        for i, part in enumerate(p.strip() for p in text.split(";") if p.strip()):
            m = _WINDOW_RE.match(part)
            if not m:
                raise AnswerError(
                    f"cannot read {part!r}; use 'sat,sun 02:00-06:00 America/Chicago'"
                )
            windows.append(
                {
                    "id": f"window-{i + 1}",
                    "days": self._days(m["days"]),
                    "start": self._clock(m["start"]),
                    "end": self._clock(m["end"]),
                    "timezone": m["tz"] or "UTC",
                }
            )
        candidate = copy.deepcopy(self.profile)
        try:
            candidate.ops.maintenance_windows = [MaintenanceWindow(**w) for w in windows]
        except ValidationError as e:
            raise AnswerError(f"not valid here: {e.errors()[0]['msg']}") from None
        self._commit(candidate)
        self.state.asked.add(key)
        return f"recorded {len(windows)} window(s)"

    @staticmethod
    def _days(text: str) -> list[str]:
        out: list[str] = []
        for tok in (t.strip().lower() for t in text.split(",") if t.strip()):
            if tok in _DAY_GROUPS:
                out.extend(_DAY_GROUPS[tok])
            elif tok[:3] in _DAYS:
                out.append(tok[:3])
            else:
                raise AnswerError(f"unknown day {tok!r}")
        return list(dict.fromkeys(out))

    @staticmethod
    def _clock(text: str) -> str:
        h, m = text.split(":")
        return f"{int(h):02d}:{m}"

    def reopen_gaps(self) -> int:
        """Forget that unknowns were asked, so they are asked again. Returns how many."""
        keys = {_key(a.question, a.entity_id) for a in self.gaps()}
        self.state.asked -= keys
        return len(keys)

    # -- progress ------------------------------------------------------------
    def gaps(self) -> list[Ask]:
        """Questions asked but left unknown: input for the risk and gaps report."""
        out: list[Ask] = []
        for section in self.banks:
            for q, entity_id in self._candidates(section):
                if _key(q, entity_id) in self.state.asked and self._unanswered(q, entity_id):
                    out.append(self._ask(section, q, entity_id))
        return out

    def _unanswered(self, q: Question, entity_id: str | None) -> bool:
        if q.when is not None and not q.when(self.profile, self._entity(q, entity_id)):
            return False
        obj, attr = self._target(q, entity_id)
        current = getattr(obj, attr)
        if q.kind in (Kind.ENTITIES, Kind.TARGETS, Kind.WINDOWS):
            return not current
        if isinstance(current, Fact):
            return not current.known and current.value != NOT_APPLICABLE
        return current is None


__all__ = ["AnswerError", "Ask", "Interview", "InterviewState", "slugify"]
