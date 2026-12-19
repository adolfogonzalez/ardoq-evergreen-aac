"""Keeps a person's Ardoq component when the name it is shown under changes (ADR 0058).

The tree is upserted by ``(rootWorkspace, name)``, so a node pushed under a new
name would make a new component and leave the old one to age out as an orphan,
with its name logged, kept in the run's state and, when many change at once,
held back by the deletion breaker. That is what switching
``feature.identity_hide_names.enabled`` does to every person of an identity
source, and what renaming a user in a cloud does to one.

A person's node carries a key in its description (``utils/identity_names.py``):
a digest of the cloud's identifier, which names nobody and never changes. The
mapper writes the description on every push, so the component a node was last
pushed as carries the same key. Before the upsert, each environment renames, by
its own ``_id``, the component of the node's source that carries the node's key
when exactly one does, its name differs from the node's, and once every rename
of the plan is made no other component of the workspace holds the node's name.
The renames go in atomic batches, target first, as a CALM element's do.

With names hidden the tree's root says so, and names the resource types that
are people. A component of the source of one of those types that carries a key
as the sync writes it and has no node, a person the cloud no longer holds, is
renamed to its stable label too, which is read off its own description. It then
ages out as an orphan under that label, not under the person's name. A key line
someone added by hand, to a component of another type or in another place,
gives no label and renames nothing.

A key two components of one source carry names no one component. Neither is
renamed, neither is treated as an orphan (``conflicting_holders``), and one
warning and one audit event say how many, with no name.

Nothing here logs a name, old or new: only how many components were renamed.
"""

import logging
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.calm_identity import (
    Component,
    Rename,
    RenamePlan,
    RenameTarget,
    holders_by_name,
    settle,
)
from ardoq_sync.utils.identity_names import (
    NAMES_HIDDEN_FIELD,
    PERSON_TYPES_FIELD,
    description_key,
    label_of,
)
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

# The source a component's description names, or None for one made by hand.
OwnerOf = Callable[[Any], Optional[str]]


def node_identity_key(node: ResourceNode) -> Optional[str]:
    """The key ``node``'s description carries, or None."""
    return description_key(node.description)


def _identified(component: Component) -> Optional[Tuple[str, str]]:
    """(``_id``, name) of a component that has both."""
    component_id, name = component.get("_id"), component.get("name")
    if isinstance(component_id, str) and component_id and isinstance(name, str):
        return component_id, name
    return None


def hides_names(nodes: Sequence[ResourceNode]) -> List[str]:
    """The sources whose tree says it was read with names hidden."""
    return sorted(
        {node.source for node in nodes if node.extra_fields.get(NAMES_HIDDEN_FIELD) is True}
    )


def person_types(nodes: Sequence[ResourceNode]) -> Dict[str, Set[str]]:
    """By source, the resource types its tree says are people."""
    found: Dict[str, Set[str]] = {}
    for node in nodes:
        named: object = node.extra_fields.get(PERSON_TYPES_FIELD)
        if is_json_array(named):
            found.setdefault(node.source, set()).update(
                item for item in named if isinstance(item, str) and item
            )
    return found


def carries_identities(nodes: Sequence[ResourceNode]) -> bool:
    """Whether the tree holds anything this module renames for."""
    return any(node_identity_key(node) for node in nodes) or bool(hides_names(nodes))


def _holders(
    nodes: Sequence[ResourceNode], components: Sequence[Component], owner_of: OwnerOf
) -> Dict[Tuple[str, str], List[Component]]:
    """The components of each of the tree's sources, by the key each carries."""
    sources = {node.source for node in nodes}
    held: Dict[Tuple[str, str], List[Component]] = {}
    for component in components:
        description = component.get("description")
        key = description_key(description)
        owner = owner_of(description)
        if key is not None and owner in sources:
            held.setdefault((str(owner), key), []).append(component)
    return held


def conflicting_holders(
    nodes: Sequence[ResourceNode], components: Sequence[Component], owner_of: OwnerOf
) -> List[str]:
    """The names of the components that share a key with another component of
    their source. No one of them is a person's own, so none is renamed, and the
    caller treats none as an orphan: its name is not marked, counted or logged."""
    if not carries_identities(nodes):
        return []
    return sorted(
        {
            str(component["name"])
            for found in _holders(nodes, components, owner_of).values()
            if len(found) > 1
            for component in found
            if isinstance(component.get("name"), str)
        }
    )


def plan_identity_renames(
    nodes: Sequence[ResourceNode],
    components: Sequence[Component],
    owner_of: OwnerOf,
    type_of: Optional[OwnerOf] = None,
) -> List[Rename]:
    """The renames one environment's components need. A key two nodes of a source
    carry, or two of its components, names no one component and renames none.
    ``type_of`` reads the resource type a component was pushed as; without it no
    component is taken for a person who has left."""
    wanted: Dict[Tuple[str, str], Optional[ResourceNode]] = {}
    for node in nodes:
        key = node_identity_key(node)
        if key is not None:
            place = (node.source, key)
            wanted[place] = None if place in wanted else node
    hidden = set(hides_names(nodes))
    if not hidden and not any(node is not None for node in wanted.values()):
        return []
    people = person_types(nodes)
    moves: List[Rename] = []
    for place, found in sorted(_holders(nodes, components, owner_of).items()):
        if len(found) != 1:
            continue
        owner, component = place[0], found[0]
        identified = _identified(component)
        if identified is None:
            continue
        if place in wanted:
            target = wanted[place]
            if target is not None and identified[1] != target.name:
                moves.append(Rename(identified[0], identified[1], target.name, personal=True))
        elif owner in hidden and type_of is not None:
            # A person the source no longer holds: no node says its name.
            description = component.get("description")
            label = label_of(description)
            if label and identified[1] != label and type_of(description) in people.get(owner, ()):
                moves.append(Rename(identified[0], identified[1], label, personal=True))
    return settle(moves, holders_by_name(components))


def rename_identities_in_place(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Optional[Sequence[Component]] = None,
    type_of: Optional[OwnerOf] = None,
) -> List[Rename]:
    """Renames the components of ``target`` the plan names and returns those
    renames. ``components`` are the workspace's when the caller has just read
    them; otherwise they are read here. Reads nothing when no node carries a key."""
    if not carries_identities(nodes):
        return []
    read = target.fetch_components(workspace_id) if components is None else components
    log = logging.getLogger(__name__)
    shared = [found for found in _holders(nodes, read, owner_of).values() if len(found) > 1]
    if shared:
        log.warning(
            "Workspace '%s': %d identity key(s) are each carried by more than one "
            "component (%d in all); none of them is renamed or removed until one "
            "component carries each key.",
            sanitize_for_log(workspace_id, 64),
            len(shared),
            sum(len(found) for found in shared),
        )
        AuditLogger("IdentityRename").log(
            "ardoq.identity.key_conflict",
            environment=target.host,
            workspace_id=workspace_id,
            keys=len(shared),
            components=sum(len(found) for found in shared),
        )
    renames = plan_identity_renames(nodes, read, owner_of, type_of)
    if not renames:
        return []
    for batch in RenamePlan(renames=renames).operation_batches():
        target.push_batch(batch, workspace_id=workspace_id, atomic=True)
    log.info(
        "Workspace '%s': renamed %d identity component(s) in place.",
        sanitize_for_log(workspace_id, 64),
        len(renames),
    )
    AuditLogger("IdentityRename").log(
        "ardoq.identity.renamed",
        environment=target.host,
        workspace_id=workspace_id,
        count=len(renames),
    )
    return renames
