"""The references a source owns between components of its own tree, and which
of them a tree that was read whole no longer states.

A model tree's references are upserted, so one that stops holding (a peering
that ended) would stay in Ardoq for ever. A source may name reference types as
its own (``ReadReport.owned_reference_types``); after its tree is pushed,
a reference of one of those types between two of its components that the tree
does not state is removed. Everything here errs towards leaving a reference:

- Only a reference the sync itself wrote is ever removed. The mapper ends the
  description of each reference of an owned type with a line of the sync's own
  (``owned_description``); a reference without that line was drawn by a person
  or another tool, is left, and is counted.
- A reference must go unstated in two whole runs in a row. The first run that
  finds it unstated has it say so (``unstated_description``) and deletes
  nothing; a later run that still finds it unstated deletes it. A tree that
  states it again writes its description anew, and the line is gone.
- What the tree states is every reference the mapper pushes for it: parents,
  connections, conformance and relationships. A type that is also the type of
  one of those is therefore never taken for stale.
- Only a reference whose two ends are components the tree states this run,
  each matched to exactly one component of the source, is looked at.

The settings whose values are such types are named in
``OWNED_REFERENCE_SETTINGS``, each with the sources that may own it; a source
that owns a reference type of its own adds its setting and its name there, so
that the mapper marks what it writes for that source and for no other. It is
said there, once, and not read off a run's ``owned_reference_types``: a run
with a gap owns nothing, and must still write the line on the references it
does state, or they would be the sync's no longer.

Limits. A description that Ardoq or a person cuts short loses the line, and
the reference is then left as one drawn by hand. A person who copies the line
exactly to the end of a reference drawn by hand makes it the sync's to remove.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Protocol, Sequence, Set, Tuple

from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_REFERENCE_SETTINGS
from ardoq_sync.feature_manifest import OWNED_REFERENCES
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with
from ardoq_sync.sync.unread_kinds import is_carried

# The most references one run deletes because the trees that own them no
# longer state them; what is over is left for the next run.
MAX_TREE_REFERENCE_DELETIONS = 1000

# The settings that hold a reference type some source owns inside its own
# tree, each with the names of the sources that may own it. The network
# model's five, of the four clouds (ADR 0060), and each one a feature's row
# of the feature manifest names (``owned_reference``): the dependencies
# between VMware servers that Azure Migrate exports (ADR 0064). Another
# source adds its own there.
NETWORK_SOURCES: Tuple[str, ...] = tuple(sorted(sources_with(TRAIT_CLOUD)))
OWNED_REFERENCE_SETTINGS: Mapping[str, Tuple[str, ...]] = {
    **{setting: NETWORK_SOURCES for setting in NETWORK_REFERENCE_SETTINGS.values()},
    **{owned.setting: owned.sources for _, owned in OWNED_REFERENCES},
}

_UNSTATED_START = "Not stated since "
# Ends the description of a reference made for a component that stands for the
# records of several sources, in place of one to a record behind it (ADR 0086).
_MERGED_MARK = " | Merged record"


def owned_types(settings: object, source: str) -> FrozenSet[ReferenceType]:
    """The reference types ``settings`` holds that ``source`` may own."""
    found: Set[ReferenceType] = set()
    for name, sources in OWNED_REFERENCE_SETTINGS.items():
        value: object = getattr(settings, name, None)
        if source not in sources:
            continue
        if isinstance(value, (int, str)) and not isinstance(value, bool) and value != "":
            found.add(value)
    return frozenset(found)


def _owner_line(source: str) -> str:
    return f"Source: {source} | Synced reference"


def owned_description(text: str, source: str) -> str:
    """The description the sync writes on a reference of an owned type that
    ``source``'s tree states: ``text``, then the line that says who wrote it."""
    return f"{text}\n\n{_owner_line(source)}"


def is_owned(description: object, source: str) -> bool:
    """Whether a reference's description ends with the line the sync writes
    for ``source``: nothing else may be removed on the sync's word."""
    if not isinstance(description, str):
        return False
    return description.rstrip().endswith(f"\n{_owner_line(source)}")


def merged_description(text: str, source: str) -> str:
    """The description of a reference that ``source`` stated of a record behind a
    component, made for that component."""
    return f"{text}\n\nSource: {source}{_MERGED_MARK}"


def is_merged(description: object) -> bool:
    """Whether a reference was made for a component in place of a record behind it:
    only the step that makes those removes one."""
    return isinstance(description, str) and description.endswith(_MERGED_MARK)


def says_unstated(description: object) -> bool:
    """Whether an earlier run already found the reference unstated."""
    return isinstance(description, str) and any(
        row.startswith(_UNSTATED_START) for row in description.split("\n")
    )


def unstated_description(description: str, source: str, day: str) -> str:
    """``description``, of a reference the sync wrote, saying that the tree of
    ``source`` did not state it on ``day``: before the line that says who
    wrote it, which stays last."""
    owner = _owner_line(source)
    body = description.rstrip()
    body = body[: -len(owner)].rstrip() if body.endswith(owner) else body
    line = (
        f"{_UNSTATED_START}{day}: the tree of {source} no longer states this reference; "
        "it is removed if the next whole read does not state it either."
    )
    return f"{body}\n{line}\n\n{owner}"


class TreeMapper(Protocol):
    """What is asked of the workspace's mapper."""

    def type_id_for(self, node: ResourceNode) -> str: ...

    def reference_type_for(self, reference_type: ReferenceType) -> Optional[ReferenceType]: ...

    def stated_references(self, nodes: Sequence[ResourceNode]) -> Set[Tuple[str, str, str]]: ...


@dataclass
class TreeReferences:
    """What one environment did with the references a tree no longer states:
    how many it ``deleted``, how many were found unstated for the first time
    and made to say so (``marked``), how many the tree still states (``kept``),
    how many unstated ones were not the sync's and were left (``by_hand``),
    how many were ``left`` for a later run by the run's bound, and how many
    nodes matched no one component (``unresolved``)."""

    deleted: int = 0
    marked: int = 0
    kept: int = 0
    by_hand: int = 0
    left: int = 0
    unresolved: int = 0


@dataclass
class UnstatedPlan:
    """The references to delete, by ID, and those to give a new description,
    with what was counted on the way."""

    delete: List[str] = field(default_factory=list[str])
    mark: List[Tuple[str, str]] = field(default_factory=list[Tuple[str, str]])
    result: TreeReferences = field(default_factory=TreeReferences)


def _index(components: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, str], List[str]]:
    index: Dict[Tuple[str, str], List[str]] = {}
    for component in components:
        name, type_id, oid = component.get("name"), component.get("typeId"), component.get("_id")
        if isinstance(name, str) and type_id and oid:
            index.setdefault((name.strip().lower(), str(type_id)), []).append(str(oid))
    return index


def plan_unstated(
    nodes: Sequence[ResourceNode],
    source: str,
    components: Sequence[Dict[str, Any]],
    references: Sequence[Dict[str, Any]],
    mapper: TreeMapper,
    reference_types: Sequence[ReferenceType],
    day: str,
    limit: int,
) -> UnstatedPlan:
    """What to do with the references of ``reference_types`` among
    ``references`` of the workspace that ``nodes``, the tree of ``source`` as
    it was pushed, does not state. ``components`` are that source's own in the
    workspace; ``day`` is said by a reference found unstated for the first
    time; at most ``limit`` are deleted.

    A reference is looked at only when its two ends are components the tree
    states this run, each matched by name and mapped type to exactly one
    component. A node that matches none or several is counted as unresolved
    and its references are left, as are those of a node carried from an
    earlier read, of a component of another source, and of any other type."""
    plan = UnstatedPlan()
    result = plan.result
    wanted = {
        str(found)
        for found in (mapper.reference_type_for(kind) for kind in reference_types)
        if found is not None
    }
    if not wanted:
        return plan
    index = _index(components)
    ids: Dict[str, str] = {}
    for node in nodes:
        if is_carried(node):
            continue
        found = index.get((node.name.strip().lower(), mapper.type_id_for(node)), [])
        if len(found) == 1:
            ids[node.id] = found[0]
        else:
            result.unresolved += 1
    desired = {
        (ids[start], ids[end], kind)
        for start, end, kind in mapper.stated_references(nodes)
        if start in ids and end in ids
    }
    stated = set(ids.values())
    due: List[str] = []
    for reference in sorted(references, key=lambda held: str(held.get("_id"))):
        key = (
            str(reference.get("source")),
            str(reference.get("target")),
            str(reference.get("type")),
        )
        if not reference.get("_id") or key[2] not in wanted:
            continue
        if key[0] not in stated or key[1] not in stated:
            continue
        description: object = reference.get("description")
        if is_merged(description):
            continue
        if key in desired:
            result.kept += 1
        elif not is_owned(description, source) or not isinstance(description, str):
            result.by_hand += 1
        elif says_unstated(description):
            due.append(str(reference["_id"]))
        else:
            plan.mark.append(
                (str(reference["_id"]), unstated_description(description, source, day))
            )
    plan.delete = due[: max(limit, 0)]
    result.deleted, result.left = len(plan.delete), len(due) - len(plan.delete)
    result.marked = len(plan.mark)
    return plan
