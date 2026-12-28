"""The links between two workspaces: what a caller asks for, and which of them
each environment's components can carry."""

from dataclasses import dataclass, field
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.tree_references import is_merged
from ardoq_sync.sync.unread_kinds import (
    folded_kinds,
    kind_among,
    marked_description,
    unmarked_description,
)

# A reference's ends by component ID: (source id, target id).
Pair = Tuple[str, str]
# What a link set reads of a target component: the source that pushed it, the
# resource type it was pushed as and its name, each None when it does not say.
LinkEnd = Tuple[Optional[str], Optional[str], Optional[str]]


@dataclass(frozen=True)
class CrossWorkspaceLink:
    """A reference between components pushed to two different workspaces.

    Both ends are the ResourceNodes their sources pushed; each environment finds
    them by name and by the component type the mapper gives them there.
    """

    source: ResourceNode
    target: ResourceNode


@dataclass(frozen=True)
class UnreadKinds:
    """What the sources whose components a link set reaches could not list this
    run (sync/unread_kinds.py), by source. ``lines`` gives, by kind, the line a
    reference kept to a component of that kind is to say. ``listed_whole``
    narrows a kind a source could not list under some of its trees alone: the
    names known to have stood in a tree that listed it whole, which may be taken
    for gone. Any other component of the kind may stand where it was not listed,
    or cannot be placed, and the references to it are kept. A source ``folded``
    names its kinds in no set case (``unread_kinds.folds_case``): a component's
    kind is matched to one of them whatever the case of either. ``every`` gives,
    by source whose read held something it named no type for, the line a
    reference kept to any of its components is to say: what was read may lack
    a component of any kind, whatever the last copy of the tree held."""

    lines: Mapping[str, Mapping[str, str]] = field(default_factory=dict[str, Mapping[str, str]])
    listed_whole: Mapping[str, Mapping[str, Collection[str]]] = field(
        default_factory=dict[str, Mapping[str, Collection[str]]]
    )
    folded: Collection[str] = ()
    every: Mapping[str, str] = field(default_factory=dict[str, str])

    def line_for(self, end: LinkEnd) -> Optional[str]:
        """The line a reference to the component ``end`` is to say when it is
        kept for want of a read of its kind; None when its kind was read, or the
        component stood where it was."""
        owner, kind, name = end
        if owner is None:
            return None
        lines = self.lines.get(owner, {})
        fold = owner in self.folded
        unread = kind_among(folded_kinds(lines, fold), kind, fold) if kind is not None else None
        every = self.every.get(owner)
        if every is not None:
            return lines[unread] if unread is not None else every
        if unread is None:
            return None
        whole = self.listed_whole.get(owner, {}).get(unread)
        return None if whole is not None and name in whole else lines[unread]


@dataclass(frozen=True)
class LinkSet:
    """The links of one reference type between two workspaces. ``known_unresolved``
    names declarations the caller could not turn into links; ``target_template``
    and ``target_owners`` narrow the references the set speaks for.
    ``kept_target_types`` names, by owner, the resource types the owner could
    not list this run: a reference to one of its components of such a type is
    kept whatever the links say, as the component is. The type is matched in
    any case for an owner ``case_folded_owners`` names, as it is otherwise.
    ``unread``, when given, keeps each reference to a component of a kind its
    source could not list this run, and has it say so (``keep_unread``).
    ``kept_records`` is how many records the run keeps though their source did
    not give them, whose links cannot be told: while there is one, no reference
    is stale, and none is unresolved for it. A set that is ``by_description``
    speaks for the references with its own description alone: any other of the
    type is neither stale nor made again."""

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
    unread: Optional[UnreadKinds] = None
    kept_records: int = 0
    by_description: bool = False

    def speaks_for(self, description: object) -> bool:
        """Whether a reference with ``description`` is one this set may remove."""
        if self.by_description:
            return description == self.description
        return not is_merged(description)


# A target workspace and the link sets that reach it.
LinkTarget = Tuple[str, Sequence[LinkSet]]


@dataclass
class LinkReconciliation:
    created: int = 0
    kept: int = 0
    deleted: int = 0
    unresolved: List[str] = field(default_factory=list[str])
    # Kept, and saying so, because the kind of the component it reaches was not read.
    spared: int = 0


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


def keep_unread(
    existing: Mapping[Pair, str],
    desired: Collection[Pair],
    stale: Set[Pair],
    descriptions: Mapping[str, object],
    ends: Mapping[str, LinkEnd],
    unread: UnreadKinds,
) -> Tuple[Set[Pair], Set[Pair], List[Tuple[str, str]]]:
    """``stale`` without the references, of ``existing``, that this run does not
    link and that reach a component of a kind its source could not list: a read
    that failed says nothing of what is gone. Then those references, and, by
    reference ID, each description to write: such a reference says ``unread``'s line for the kind,
    and one this run links again no longer says one. ``descriptions`` holds each
    reference's description by its ID, and ``ends`` each target component's
    owner, resource type and name by its ID."""
    kept: Set[Pair] = set()
    described: List[Tuple[str, str]] = []
    for pair, reference_id in sorted(existing.items()):
        description = descriptions.get(reference_id)
        if pair in desired:
            if isinstance(description, str):
                wanted = unmarked_description(description)
                if wanted != description:
                    described.append((reference_id, wanted))
            continue
        line = unread.line_for(ends.get(pair[1], (None, None, None)))
        if line is None:
            continue
        kept.add(pair)
        marked = marked_description(description, line)
        if marked != description:
            described.append((reference_id, marked))
    return stale - kept, kept, described
