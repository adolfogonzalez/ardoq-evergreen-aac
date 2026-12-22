"""What a component last said of one part of itself that its source could not
read this run.

``unread_kinds`` keeps a whole kind of component a source could not list. Here
the component was listed and one part of it was not: a virtual machine is in
the tree, and the export that says whom it talks to was refused, timed out or
could not be read. Without this the part would look empty for a run: its
fields in Ardoq, and the read model, which is built from the tree of each run
and holds nothing a run does not hand it.

A connector names such a part as a ``CarriedFacet``: the fields and the
connections that belong to it, or its relationships of one type, and a marker
it puts on each node whose part it could not read. Each run keeps, beside the
last read of the unread kinds, what every node whose part was read says of it,
with the day. A node that carries the marker is given back what was kept for
it: its fields, its references to nodes the tree still holds, and the day they
were read in a field of their own. What a marked node says this run, a part
others read of it such as the calls to a server whose own analysis is off,
joins what was kept, and the two are kept as one with the older day: neither
says the other has ended. A facet that names a join shows such a node the
fields its join makes of the two, recounted from what they hold together, in
place of the kept fields filling in what the node lacks.
A field the connector wrote this run, such as a status that says the part was
not reported, is left as written. Only a run that reads the part and finds it
changed takes anything out of what is kept and shown.

A connector may also mark a node that no read of the part could name this
run, as a server no export can name: every node read this run keeps its
references to it as last kept, since whether they have ended cannot be told.
A facet that names a join shows a node that kept such a reference the fields
its join makes of what it read and of what was kept of those references, so
that its fields count what its references draw.
And while the source cannot list a facet's kind everywhere, what was kept of a
node its tree lacks this run is kept for the run that reads it again.

This keeps the tree whole; it deletes nothing. A reference a node is given
back is one the tree states this run, so a source that removes the references
of a type its tree no longer states (sync/tree_references.py) keeps it.

What was kept is used only when it is the text whose digest the state holds. A
node of which nothing was kept is given nothing.
"""

import hashlib
import json
from typing import Any, Collection, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.models import CarriedFacet, FacetJoiner, ResourceNode
from ardoq_sync.sync.unread_kinds import (
    DIGEST,
    FACETS,
    KindStore,
    delete_kept,
    facet_file,
    is_carried,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object

DAY = "day"
FIELDS = "fields"
CONNECTIONS = "connections"
KEPT = "kept"
SHOWN = "carried"

# By node ID: the day the facet was read, its fields and its connections.
Kept = Dict[str, Dict[str, Any]]


def facets_of(value: object) -> Tuple[CarriedFacet, ...]:
    """The facets a connector names, or none when it names none as a tuple."""
    if not isinstance(value, tuple):
        return ()
    return tuple(item for item in value if isinstance(item, CarriedFacet))  # pyright: ignore[reportUnknownVariableType]


def drop_markers(nodes: Sequence[ResourceNode], facets: Sequence[CarriedFacet]) -> None:
    """Takes every facet's marker off ``nodes`` and gives nothing back: for a run
    that carries nothing, as when a breaker holds the source's read back. The
    marker is the run's own and is no field of Ardoq or of the read model."""
    for facet in facets:
        for node in nodes:
            if node.resource_type == facet.resource_type:
                node.extra_fields.pop(facet.unread_field, None)
                if facet.unnamed_field is not None:
                    node.extra_fields.pop(facet.unnamed_field, None)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _as_text(kept: Kept) -> str:
    return json.dumps(kept, default=str, sort_keys=True, separators=(",", ":"))


def _entry(found: object) -> Optional[Dict[str, Any]]:
    """One node's kept facet, or None when it is not one."""
    if not is_json_object(found):
        return None
    day, fields, connections = found.get(DAY), found.get(FIELDS), found.get(CONNECTIONS)
    if not isinstance(day, str) or not is_json_object(fields) or not is_json_array(connections):
        return None
    if not all(isinstance(item, str) for item in connections):
        return None
    return {DAY: day, FIELDS: dict(fields), CONNECTIONS: list(connections)}


def _load(state: Mapping[str, Any], name: str, store: KindStore) -> Kept:
    """What was last kept of a facet, or nothing when the store does not hold
    the text the state knows."""
    digest: object = state.get(DIGEST)
    if not isinstance(digest, str):
        return {}
    try:
        text: object = store.load_carried_kind(name)
    except (IntegrationError, OSError, TypeError, ValueError):
        return {}
    if not isinstance(text, str) or _digest(text) != digest:
        return {}
    try:
        held: object = json.loads(text)
    except ValueError:
        return {}
    if not is_json_object(held):
        return {}
    kept: Kept = {}
    for node_id, found in held.items():
        entry = _entry(found)
        if entry is None:
            return {}
        kept[str(node_id)] = entry
    return kept


def _peers(node: ResourceNode, facet: CarriedFacet) -> List[str]:
    """The nodes the facet's references of ``node`` reach: its connections, or
    its relationships of the facet's type."""
    if facet.reference_type is None:
        reached = list(node.connections)
    else:
        reached = [peer for peer, kind in node.relationships if kind == facet.reference_type]
    return [peer for peer in reached if peer.startswith(facet.connection_prefix)]


def _read(node: ResourceNode, facet: CarriedFacet, day: str) -> Optional[Dict[str, Any]]:
    """What ``node`` says of the facet this run, or None when it says nothing."""
    fields = {name: node.extra_fields[name] for name in facet.fields if name in node.extra_fields}
    connections = sorted(set(_peers(node, facet)))
    if not fields and not connections:
        return None
    return {DAY: day, FIELDS: fields, CONNECTIONS: connections}


def _give_back(
    node: ResourceNode,
    facet: CarriedFacet,
    entry: Mapping[str, Any],
    held: Collection[str],
    dated: bool = True,
) -> None:
    for name, value in entry[FIELDS].items():
        if name in facet.fields:
            # What the connector wrote this run stands: the status says the
            # facet was not reported.
            node.extra_fields.setdefault(name, value)
    reached = set(_peers(node, facet))
    for other in entry[CONNECTIONS]:
        if other in held and other != node.id and other not in reached:
            reached.add(other)
            if facet.reference_type is None:
                node.connections.append(other)
            else:
                node.relationships.append((other, facet.reference_type))
    if dated:
        node.extra_fields[facet.since_field] = entry[DAY]


def _give_back_to(
    node: ResourceNode, facet: CarriedFacet, entry: Mapping[str, Any], held: Collection[str]
) -> None:
    """Gives ``node`` back the references ``entry`` kept to the nodes ``held``
    names, and nothing else of it."""
    _give_back(node, facet, {**entry, FIELDS: {}}, held, dated=False)


def _unnamed(nodes: Sequence[ResourceNode], facet: CarriedFacet) -> FrozenSet[str]:
    """The nodes the connector says no read of the facet could name this run,
    each with its marker taken off."""
    if facet.unnamed_field is None:
        return frozenset()
    field = facet.unnamed_field
    return frozenset(node.id for node in nodes if node.extra_fields.pop(field, None))


def _joined(
    last: Optional[Mapping[str, Any]], read: Optional[Mapping[str, Any]]
) -> Optional[Dict[str, Any]]:
    """What was kept of a node and what it says this run, as one: the day of
    the older, the fields of this run over the kept ones, and the references
    of both."""
    if last is None:
        return None if read is None else dict(read)
    if read is None:
        return dict(last)
    return {
        DAY: last[DAY],
        FIELDS: {**last[FIELDS], **read[FIELDS]},
        CONNECTIONS: sorted({*last[CONNECTIONS], *read[CONNECTIONS]}),
    }


# A node to show as its facet's join makes it: what was kept of it, what it
# says this run, and, for a node read whole, the nodes no read could name to
# which it kept references.
Joining = Tuple[
    ResourceNode, Mapping[str, Any], Optional[Mapping[str, Any]], Optional[FrozenSet[str]]
]


def _show_joined(
    facet: CarriedFacet, joiner: FacetJoiner, joining: Sequence[Joining], after: Kept
) -> None:
    """Shows each node of ``joining`` the facet's fields as its join makes them
    of what was kept of it and what it says this run, in place of all the
    facet's fields it holds, and keeps the fields the join keeps."""
    for node, last, read, only in joining:
        said: Mapping[str, Any] = read[FIELDS] if read is not None else {}
        keep, show = joiner(node, last[FIELDS], last[DAY], said, only)
        for name in facet.fields:
            if name in show:
                node.extra_fields[name] = show[name]
            else:
                node.extra_fields.pop(name, None)
        after[node.id] = {**after[node.id], FIELDS: keep}


def carry_facets(
    entry: Dict[str, Any],
    key: str,
    nodes: Sequence[ResourceNode],
    facets: Sequence[CarriedFacet],
    day: str,
    store: KindStore,
    unlisted: Collection[str] = (),
) -> Tuple[Dict[str, int], List[str]]:
    """Gives each node that says a facet of it was not read what was last kept
    of that facet, and keeps what every other node says of it this run. Takes
    the markers off every node. Records on ``entry`` how many nodes are kept and
    how many are shown as last read. Returns that last count by facet, and the
    facets that could not be kept: a later run that cannot read one of them
    then has nothing to give back. ``unlisted`` names the kinds the source
    could not list everywhere this run: what was kept of a node of such a kind
    that this run's tree lacks is kept for the run that reads it again."""
    held: object = entry.get(FACETS)
    states: Dict[str, Any] = held if is_json_object(held) else {}
    named = {facet.name for facet in facets}
    for name in sorted(states):
        if name not in named:
            del states[name]
            delete_kept(store, facet_file(key, name))
    if states or facets:
        entry[FACETS] = states
    else:
        entry.pop(FACETS, None)
    ids = frozenset(node.id for node in nodes)
    shown: Dict[str, int] = {}
    unkept: List[str] = []
    for facet in facets:
        known: object = states.get(facet.name)
        state: Dict[str, Any] = known if is_json_object(known) else {}
        states[facet.name] = state
        name = facet_file(key, facet.name)
        before = _load(state, name, store)
        own = [
            node
            for node in nodes
            if node.resource_type == facet.resource_type and not is_carried(node)
        ]
        unnamed = _unnamed(own, facet)
        after: Kept = {}
        if facet.resource_type in unlisted:
            # Not listed whole: a node the tree lacks may only be unread.
            read_here = {node.id for node in own}
            after = {node_id: kept for node_id, kept in before.items() if node_id not in read_here}
        count = 0
        joining: List[Joining] = []
        for node in own:
            last = before.get(node.id)
            if not node.extra_fields.pop(facet.unread_field, None):
                kept_to: FrozenSet[str] = frozenset()
                if last is not None and unnamed:
                    # A reference to a node no read could name this run cannot
                    # be told ended: it stays as last kept.
                    kept_to = frozenset(last[CONNECTIONS]) & ids & unnamed - {node.id}
                    _give_back_to(node, facet, last, kept_to)
                read = _read(node, facet, day)
                if read is not None:
                    after[node.id] = read
                    if last is not None and kept_to:
                        joining.append((node, last, read, kept_to))
                continue
            # What it says this run, a part others read of it, joins what was
            # kept: neither tells that the other has ended.
            read = _read(node, facet, day)
            if last is not None:
                _give_back(node, facet, last, ids)
                count += 1
                joining.append((node, last, read, None))
            kept = _joined(last, read)
            if kept is not None:
                after[node.id] = kept
        if facet.join is not None and joining:
            _show_joined(facet, facet.join(nodes), joining, after)
        text = _as_text(after)
        state[KEPT], state[SHOWN] = len(after), count
        shown[facet.name] = count
        if state.get(DIGEST) == _digest(text):
            continue
        try:
            store.save_carried_kind(name, text)
            state[DIGEST] = _digest(text)
        except (IntegrationError, OSError, TypeError, ValueError):
            state.pop(DIGEST, None)
            unkept.append(facet.name)
    return shown, unkept
