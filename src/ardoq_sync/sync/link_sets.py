"""The links between two workspaces: what a caller asks for, and which of them
each environment's components can carry."""

from dataclasses import dataclass, field
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.mapper import ArdoqModelMapper


@dataclass(frozen=True)
class CrossWorkspaceLink:
    """A reference between components pushed to two different workspaces.

    Both ends are the ResourceNodes their sources pushed; each environment finds
    them by name and by the component type the mapper gives them there.
    """

    source: ResourceNode
    target: ResourceNode


@dataclass(frozen=True)
class LinkSet:
    """The links of one reference type between two workspaces. ``known_unresolved``
    names declarations the caller could not turn into links; ``target_template``
    and ``target_owners`` narrow the references the set speaks for.
    ``kept_target_types`` names, by owner, the resource types the owner could
    not list this run: a reference to one of its components of such a type is
    kept whatever the links say, as the component is. The type is matched in
    any case for an owner ``case_folded_owners`` names, as it is otherwise."""

    links: List[CrossWorkspaceLink]
    reference_type: int
    description: str
    target_template: Optional[ResourceNode] = None
    known_unresolved: Sequence[str] = ()
    target_owners: Optional[Sequence[str]] = None
    kept_target_types: Mapping[str, Collection[str]] = field(
        default_factory=dict[str, Collection[str]]
    )
    case_folded_owners: Collection[str] = ()


# A target workspace and the link sets that reach it.
LinkTarget = Tuple[str, Sequence[LinkSet]]


@dataclass
class LinkReconciliation:
    created: int = 0
    kept: int = 0
    deleted: int = 0
    unresolved: List[str] = field(default_factory=list[str])


def component_index(
    components: List[Dict[str, Any]],
) -> Dict[Tuple[str, str], List[str]]:
    index: Dict[Tuple[str, str], List[str]] = {}
    for component in components:
        name, type_id, oid = component.get("name"), component.get("typeId"), component.get("_id")
        if isinstance(name, str) and type_id and oid:
            index.setdefault((name.strip().lower(), str(type_id)), []).append(str(oid))
    return index


def resolve_links(
    links: Sequence[CrossWorkspaceLink],
    source: Tuple[ArdoqModelMapper, Dict[Tuple[str, str], List[str]]],
    target: Tuple[ArdoqModelMapper, Dict[Tuple[str, str], List[str]]],
    unresolved: List[str],
) -> Set[Tuple[str, str]]:
    """``(source id, target id)`` for each link whose ends each match exactly one
    component by name and mapped type, in the mapper and component index of each
    workspace; the others are appended to ``unresolved``."""
    (source_mapper, source_index), (target_mapper, target_index) = source, target
    desired: Set[Tuple[str, str]] = set()
    for link in links:
        sources = source_index.get(
            (link.source.name.strip().lower(), source_mapper.type_id_for(link.source)), []
        )
        targets = target_index.get(
            (link.target.name.strip().lower(), target_mapper.type_id_for(link.target)), []
        )
        if len(sources) == 1 and len(targets) == 1:
            desired.add((sources[0], targets[0]))
        else:
            unresolved.append(
                f"{link.source.name} -> {link.target.name} "
                f"({len(sources)} source and {len(targets)} target matches)"
            )
    return desired
