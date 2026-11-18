"""Question definitions. Pure data: no I/O, no profile mutation.

A question targets one profile field by dotted path. ``systems.hosts[].os``
means "the ``os`` fact of each host": the engine asks it once per host. A
``Kind.ENTITIES`` question defines the collection itself ("which hosts do you
have?") and is what makes the later per-entity questions exist at all.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from it_agent.profile.models import Profile


class Kind(StrEnum):
    TEXT = "text"
    BOOL = "bool"
    INT = "int"
    DATE = "date"
    CHOICE = "choice"
    ENTITIES = "entities"  # comma/newline separated names -> new list items
    TARGETS = "targets"  # like ENTITIES, but every entry must be a network target
    REF = "ref"  # id of an existing entity in ``ref_to``
    WINDOWS = "windows"  # maintenance windows: "sat,sun 02:00-06:00 America/Chicago; ..."


# (profile, entity_or_None) -> should this question be asked right now?
When = Callable[[Profile, Any], bool]


@dataclass(frozen=True)
class Question:
    id: str
    prompt: str
    field: str
    kind: Kind = Kind.TEXT
    choices: tuple[str, ...] = ()
    allow_other: bool = False  # CHOICE only: any other text is accepted as typed
    ref_to: str | None = None  # collection path for Kind.REF
    when: When | None = None
    why: str = ""  # shown on request ("explain it to me")

    def __post_init__(self) -> None:
        if self.kind is Kind.CHOICE and not self.choices:
            raise ValueError(f"{self.id}: choice question needs choices")
        if self.allow_other and self.kind is not Kind.CHOICE:
            raise ValueError(f"{self.id}: allow_other only applies to choice questions")
        if self.kind is Kind.REF and not self.ref_to:
            raise ValueError(f"{self.id}: ref question needs ref_to")

    @property
    def collection(self) -> str | None:
        """Collection path if this asks about each entity, else None."""
        head, sep, _ = self.field.partition("[]")
        return head if sep else None


@dataclass(frozen=True)
class Section:
    id: str
    title: str
    questions: tuple[Question, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        ids = [q.id for q in self.questions]
        if len(ids) != len(set(ids)):
            raise ValueError(f"section {self.id}: duplicate question ids")
