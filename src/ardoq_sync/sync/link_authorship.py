"""Whether the sync made a reference, or a person or another tool did (ADR 0086).

A component that another source's component now stands for goes like any
orphan, and its references with it, once the component that stands for it is
there. One that carries a reference the sync did not make is kept, so that a
person can move the reference first. ``StoodFor`` is what each environment is
told of such a component, to judge both by what it holds itself.

A reference is the sync's when it says what the sync writes and, where Ardoq
says who made it and who made the component, the same user made both. Every
doubt keeps the component.
"""

from dataclasses import dataclass, fields
from typing import Any, Collection, FrozenSet, Iterable, Mapping, Optional, Set

from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils.json_types import is_json_object

# What each link between two trees says it is: the text its link step gives it.
LINK_TEXTS: FrozenSet[str] = frozenset(
    {
        "Admits",
        "Designs",
        "Discovered as",
        "Implemented by repository",
        "Is identity of",
        "Is the identity of",
        "Manages",
        "Realized by runtime resource",
        "Runs on",
        "Standardized on",
        "Supported by",
        "Threat-modelled by",
        "Threatens",
    }
)
# What a reference inside a tree says it is, beside its own type.
TREE_TEXTS: FrozenSet[str] = frozenset({"Contains", "Connects", "ConformsTo"})


@dataclass(frozen=True)
class HomeComponent:
    """Where the component is that stands for another: its workspace, the names it
    may have there, none when the sync does not know that it was ever made, and
    its source."""

    workspace_id: str
    names: FrozenSet[str]
    source: str


@dataclass(frozen=True)
class StoodFor:
    """A component another source's component stands for: the ID of its record,
    empty when that is not known, and its home; None when its record stands behind
    none any more, as one its source gave up."""

    record_id: str = ""
    home: Optional[HomeComponent] = None


def sync_texts(settings: EngineSettings) -> FrozenSet[str]:
    """The first line of every reference the sync writes: the texts above, and the
    types a tree may declare a relationship with, each of which is a setting."""
    types = {
        str(value)
        for name in (setting.name for setting in fields(settings))
        if "reference_type" in name and (value := getattr(settings, name)) is not None
    }
    return LINK_TEXTS | TREE_TEXTS | types


def linked_by_others(
    makers: Mapping[str, object],
    references: Iterable[Mapping[str, Any]],
    texts: Collection[str],
) -> Set[str]:
    """The components a reference not made by the sync reaches or leaves, of those
    ``makers`` holds by ID, each with who made it, None where Ardoq does not say."""
    found: Set[str] = set()
    for reference in references:
        for end in (str(reference.get("source")), str(reference.get("target"))):
            if end in makers and not _is_the_syncs(reference, makers[end], texts):
                found.add(end)
    return found


def maker_of(record: Mapping[str, Any]) -> object:
    """Who made a component or a reference, as Ardoq says; None when it does not."""
    meta: object = record.get("_meta")
    return meta.get("createdBy") if is_json_object(meta) else None


def _is_the_syncs(
    reference: Mapping[str, Any], component_maker: object, texts: Collection[str]
) -> bool:
    description: object = reference.get("description")
    if not isinstance(description, str) or description.split("\n", 1)[0].strip() not in texts:
        return False
    maker = maker_of(reference)
    return maker is None or component_maker is None or maker == component_maker
