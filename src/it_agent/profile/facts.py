"""A Fact is a value plus where it came from.

Plain values would not let discovery later say "you told me X but I see Y", so
every profile value records its source, confidence and date. ``unknown`` and
``not_applicable`` are first-class values: unknown drives follow-up questions
and gaps, not_applicable ("we have no AD") closes a branch of questions.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from datetime import date
from enum import StrEnum
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"
_SENTINELS = (UNKNOWN, NOT_APPLICABLE)


class Source(StrEnum):
    INTERVIEW = "interview"
    DISCOVERY = "discovery"
    OPERATOR_EDIT = "operator-edit"
    INFERRED = "inferred"


class Confidence(StrEnum):
    STATED = "stated"  # the operator said it
    OBSERVED = "observed"  # a tool saw it
    GUESSED = "guessed"


def slugify(name: str) -> str:
    """Turn a display name into an entity id; '' if nothing usable is left."""
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:63].strip("-")


def _check_address(v: str) -> str:
    return str(ipaddress.ip_address(v))


def _check_cidr(v: str) -> str:
    return str(ipaddress.ip_network(v, strict=True))


Address = Annotated[str, AfterValidator(_check_address)]
Cidr = Annotated[str, AfterValidator(_check_cidr)]
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")]
# A pointer into a secrets backend, e.g. "vaultwarden:proxmox-api". Never the secret itself.
SecretRef = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]+:[A-Za-z0-9_./-]{1,200}$")]
Clock = Annotated[str, StringConstraints(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]

T = TypeVar("T")


class Conflict(BaseModel):
    """The other side of a disagreement, kept rather than overwritten."""

    model_config = ConfigDict(extra="forbid")
    other_value: Any
    other_source: Source
    other_as_of: date | None = None


class Fact(BaseModel, Generic[T]):
    model_config = ConfigDict(extra="forbid")

    value: T | Literal["unknown", "not_applicable"]
    source: Source | None = None
    confidence: Confidence | None = None
    as_of: date | None = None
    note: str | None = None
    conflict: Conflict | None = None

    @property
    def known(self) -> bool:
        return self.value not in _SENTINELS

    @model_validator(mode="after")
    def _provenance(self) -> Fact[T]:
        if self.known:
            if self.source is None or self.confidence is None:
                raise ValueError("a known value needs both source and confidence")
            if self.confidence == Confidence.OBSERVED and self.source != Source.DISCOVERY:
                raise ValueError("confidence 'observed' requires source 'discovery'")
        elif self.conflict is not None:
            raise ValueError("an unknown value cannot be in conflict")
        return self


def unknown() -> Any:
    """Default for every fact field: nothing is known until someone says so."""
    return Field(default_factory=lambda: Fact(value=UNKNOWN))


def iter_facts(obj: Any, path: str = "") -> Iterator[tuple[str, Fact]]:
    """Walk any model/list and yield (dotted.path, Fact). Basis for gaps and completeness."""
    if isinstance(obj, Fact):
        yield path, obj
    elif isinstance(obj, BaseModel):
        for name in type(obj).model_fields:
            yield from iter_facts(getattr(obj, name), f"{path}.{name}" if path else name)
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            key = getattr(item, "id", None) or str(i)
            yield from iter_facts(item, f"{path}[{key}]")
