"""What a source's tree holds of a kind of component it could not list this run.

Some listings are optional: a source that is refused one goes on without it
(Microsoft Entra ID's Conditional Access policies; Oracle Cloud's dynamic
groups, policies and identity domains). A refusal says nothing of what is
there, and it may last: a reader that never holds the permission is refused on
every run. So the read of the kinds that were listed must go on reaching Ardoq,
the canonical model and the links, and the kind that was not must neither
vanish nor pass for current, however many components it has.

Each run that lists an optional kind whole keeps its nodes, whole, in a file of
their own beside the run's state: one per workspace, source and kind, written
as the text it was made from, so no value in it is taken for a secret and
replaced. The state keeps the digest of that text. A run that is refused the
kind reads the file back, and only a text with that digest is used: what was
kept is put back into the tree, parents before children, each node saying since
when it was not read: in its description, which Ardoq shows on the component,
and in ``not_read_since``, which Bronze and the canonical model keep. The tree
is then whole again, with what was read this run and the last read of what was
not; it is stamped, pushed and published as any other. A carried node takes no
part in making or removing links: the links it had stay.

A carried node that is a person takes the name this run would give it: with
names hidden its stable label, read off its key, and the file is written again
with the label, so no name stays at rest.

A kind whose last read cannot be used (the file is gone, is not the text the
state knows, or no read was ever kept) is lost, and is not carried. Its
components in Ardoq are then spared by the aligner and given the same line,
with the day when the state knows it and ``an unknown date`` when not. The
caller keeps Bronze and the canonical model from losing the kind
(``lost_records``): the records Bronze last held of it are kept, and where
those cannot be used either, the source's Bronze copy and canonical records
keep what they had for the run.

A kind that was never listed and of which nothing is held anywhere has nothing
to carry or to spare, and nothing is held back for it.

The state, by ``<workspace>|<source>``, is what an operator reads to see which
kinds are not being read, since when, whether each is carried, spared or held
back, and how many components that is, as the deletion breaker's is.
"""

import dataclasses
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import (
    Any,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.identity_names import label_of
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import REDACTED

# State key: {"<workspace>|<source>": {"kinds": {<resource type>: {...}}}}.
UNREAD_STATE_KEY = "unread_kinds"
KINDS = "kinds"
LAST_READ = "last_read"
UNREAD_SINCE = "unread_since"
DIGEST = "digest"
KEPT = "kept"
STATE = "state"
COUNT = "count"
# What became of an unread kind this run.
CARRIED = "carried"
SPARED = "spared"
WITHHELD = "withheld"
ABSENT = "absent"
_RUN_KEYS = (UNREAD_SINCE, STATE, COUNT)
# On a carried node: the day its kind was last read. No Ardoq field has this
# name, so it is not pushed; Bronze and the canonical model keep it with the record.
NOT_READ_SINCE_FIELD = "not_read_since"
UNKNOWN_DAY = "unknown"
_LINE_START = "Not read since "
_PROVENANCE_START = "\n\nSource: "


class KindStore(Protocol):
    """Where the last read of a kind is kept: a text by name, as it was given."""

    def save_carried_kind(self, name: str, text: str) -> None: ...

    def load_carried_kind(self, name: str) -> Optional[str]: ...

    def delete_carried_kind(self, name: str) -> None: ...


@dataclass
class Carry:
    """What one run puts back of the kinds it could not list: the nodes to add to
    the tree, and the kinds whose last read could not be used, each with the day
    it was last read, or no day when the state does not know one."""

    nodes: List[ResourceNode] = field(default_factory=list[ResourceNode])
    lost: Dict[str, str] = field(default_factory=dict[str, str])


def kinds_of(value: object) -> FrozenSet[str]:
    """The resource types a connector names, or none when it names them in no
    collection of texts."""
    if not isinstance(value, (frozenset, set, tuple, list)):
        return frozenset()
    items = cast(Collection[object], value)
    return frozenset(item for item in items if isinstance(item, str) and item)


def file_name(key: str, kind: str) -> str:
    """The name the last read of ``kind`` is kept under, for one workspace and source."""
    return f"{key}|{kind}"


def is_carried(node: ResourceNode) -> bool:
    """Whether ``node`` is the last read of a kind that was not listed this run."""
    return NOT_READ_SINCE_FIELD in node.extra_fields


def _kinds(entry: Dict[str, Any]) -> Dict[str, Any]:
    held: object = entry.get(KINDS)
    if not is_json_object(held):
        held = entry[KINDS] = {}
    return held


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _as_text(nodes: Sequence[ResourceNode]) -> str:
    # A value JSON cannot hold is kept as its text.
    records = [dataclasses.asdict(node) for node in nodes]
    return json.dumps(records, default=str, sort_keys=True, separators=(",", ":"))


_FIELDS = tuple(item.name for item in dataclasses.fields(ResourceNode))


def _restored(record: object) -> Optional[ResourceNode]:
    """A node as it was kept, with every field it had, or None when it is not one."""
    if not is_json_object(record):
        return None
    values: Dict[str, Any] = {name: record[name] for name in _FIELDS if name in record}
    identifier, name, depth, source = (
        values.get("id"),
        values.get("name"),
        values.get("depth"),
        values.get("source"),
    )
    if not (isinstance(identifier, str) and identifier and isinstance(name, str)):
        return None
    if type(depth) is not int or not isinstance(source, str):
        return None
    parent: object = values.get("parent_id")
    if parent is not None and not isinstance(parent, str):
        return None
    if not isinstance(values.get("description", ""), str):
        return None
    if not isinstance(values.get("resource_type", ""), str):
        return None
    if not is_json_object(values.get("extra_fields", {})):
        return None
    connections: object = values.get("connections", [])
    if not is_json_array(connections) or not all(isinstance(item, str) for item in connections):
        return None
    relationships: object = values.get("relationships", [])
    if not is_json_array(relationships):
        return None
    pairs: List[Tuple[str, Any]] = []
    for pair in relationships:
        if not (is_json_array(pair) and len(pair) == 2 and isinstance(pair[0], str)):
            return None
        pairs.append((pair[0], pair[1]))
    values["relationships"] = pairs
    try:
        return ResourceNode(**values)
    except (TypeError, ValueError):
        return None


def _day(moment: object) -> str:
    return moment[:10] if isinstance(moment, str) else ""


def not_read_line(last_read: str) -> str:
    """The line the description of a component of an unread kind ends with.
    ``last_read`` is the day its kind was last read, or nothing when no state
    says which day that was."""
    since = last_read if last_read and last_read != UNKNOWN_DAY else "an unknown date"
    return (
        f"{_LINE_START}{since}: the source could not list components of this "
        "kind, and this is what it last read."
    )


def marked_description(description: object, line: str) -> str:
    """``description``, as Ardoq holds a component's, saying ``line``: before the
    provenance the sync wrote, and in place of an earlier such line."""
    text = description if isinstance(description, str) else ""
    body, mark, provenance = text.rpartition(_PROVENANCE_START)
    if not mark:
        body, provenance = text, ""
    kept = [row for row in body.split("\n") if not row.startswith(_LINE_START)]
    marked = "\n".join([*kept, line]).strip()
    return f"{marked}{mark}{provenance}"


def remember(
    entry: Dict[str, Any],
    key: str,
    nodes: Sequence[ResourceNode],
    read: Collection[str],
    now: datetime,
    store: KindStore,
) -> List[str]:
    """Keeps the nodes of each kind in ``read``, which this run listed whole, as
    the last read of that kind, and forgets that it was ever unread. Returns the
    kinds whose nodes could not be kept: each is recorded as read with nothing
    kept, so a later run that cannot list it finds it lost."""
    kinds = _kinds(entry)
    unkept: List[str] = []
    for kind in sorted(read):
        fresh = [node for node in nodes if node.resource_type == kind and not is_carried(node)]
        text = _as_text(fresh)
        state: Dict[str, Any] = {LAST_READ: now.isoformat(), KEPT: len(fresh)}
        try:
            store.save_carried_kind(file_name(key, kind), text)
            state[DIGEST] = _digest(text)
        except (IntegrationError, OSError, TypeError, ValueError):
            unkept.append(kind)
        kinds[kind] = state
    return unkept


def _load(
    state: Dict[str, Any], name: str, kind: str, store: KindStore, hidden: bool
) -> Optional[List[ResourceNode]]:
    """The nodes last kept of ``kind``, or None when what the store holds is not
    the text the state knows. With names hidden a person is given its label, and
    the text is kept again under it."""
    digest: object = state.get(DIGEST)
    if not isinstance(digest, str) or not _day(state.get(LAST_READ)):
        return None
    try:
        text: object = store.load_carried_kind(name)
    except (IntegrationError, OSError, TypeError, ValueError):
        return None
    if not isinstance(text, str) or _digest(text) != digest:
        return None
    try:
        records: object = json.loads(text)
    except ValueError:
        return None
    if not is_json_array(records):
        return None
    nodes: List[ResourceNode] = []
    for record in records:
        node = _restored(record)
        if node is None or node.resource_type != kind:
            return None
        nodes.append(node)
    if _as_text(nodes) != text:
        # What would be pushed is not what was kept.
        return None
    if hidden:
        renamed = False
        for node in nodes:
            label = label_of(node.description)
            if label and node.name != label:
                node.name, renamed = label, True
        if renamed:
            relabelled = _as_text(nodes)
            try:
                store.save_carried_kind(name, relabelled)
                state[DIGEST] = _digest(relabelled)
            except (IntegrationError, OSError, TypeError, ValueError):
                # The file keeps the names until it can be written; the tree does not.
                return None
    return nodes


def carry_forward(
    entry: Dict[str, Any],
    key: str,
    nodes: Sequence[ResourceNode],
    unread: Collection[str],
    now: datetime,
    store: KindStore,
    hidden: bool = False,
) -> Carry:
    """The nodes last read of each kind in ``unread`` that the tree lacks, each
    saying since when it was not read, for the caller to add to the tree: a
    parent before its children, whatever their kinds. A node whose parent neither
    the tree nor the carried nodes hold is left out, as is a connection to a node
    that is gone. Records on ``entry`` since when each kind is unread, what
    became of it and how many nodes were carried; a kind whose last read cannot
    be used is named in the result's ``lost``."""
    kinds = _kinds(entry)
    held: Set[str] = {node.id for node in nodes}
    result = Carry()
    waiting: List[Tuple[ResourceNode, str]] = []
    for kind in sorted(unread):
        known: object = kinds.get(kind)
        state: Dict[str, Any] = known if is_json_object(known) else {}
        kinds[kind] = state
        if not isinstance(state.get(UNREAD_SINCE), str):
            state[UNREAD_SINCE] = now.isoformat()
        last_read = _day(state.get(LAST_READ))
        restored = _load(state, file_name(key, kind), kind, store, hidden)
        state[COUNT] = 0
        if restored is None:
            state[STATE] = ABSENT
            result.lost[kind] = last_read
            continue
        state[STATE] = CARRIED
        waiting.extend((node, last_read) for node in restored)
    placed = True
    while waiting and placed:
        placed = False
        rest: List[Tuple[ResourceNode, str]] = []
        for node, last_read in waiting:
            if node.id in held:
                continue
            if node.parent_id is not None and node.parent_id not in held:
                rest.append((node, last_read))
                continue
            node.extra_fields[NOT_READ_SINCE_FIELD] = last_read
            node.description = marked_description(node.description, not_read_line(last_read))
            held.add(node.id)
            result.nodes.append(node)
            kinds[node.resource_type][COUNT] += 1
            placed = True
        waiting = rest
    for node in result.nodes:
        node.connections = [other for other in node.connections if other in held]
        node.relationships = [pair for pair in node.relationships if pair[0] in held]
    return result


def settle(
    entry: Dict[str, Any],
    key: str,
    optional: Collection[str],
    unread: Collection[str],
    store: KindStore,
) -> None:
    """Forgets what no longer holds: a kind that was listed this run is unread no
    more, whether or not it is optional, and a kind that is neither optional nor
    unread is dropped with its file."""
    kinds = _kinds(entry)
    for kind in sorted(kinds):
        state: object = kinds[kind]
        if kind in unread and is_json_object(state):
            continue
        if kind in optional and is_json_object(state):
            for name in _RUN_KEYS:
                state.pop(name, None)
            continue
        del kinds[kind]
        _delete(store, file_name(key, kind))


def forget(unread_state: Dict[str, Any], live: Collection[str], store: KindStore) -> List[str]:
    """Removes the entries of ``unread_state`` whose ``<workspace>|<source>`` is
    not in ``live``, the sources this run is set to read, with their files; a
    source that is switched off or gone would otherwise be said to be unread for
    ever. Returns the keys removed."""
    gone = sorted(key for key in unread_state if key not in live)
    for key in gone:
        entry: object = unread_state.pop(key)
        kinds: object = entry.get(KINDS) if is_json_object(entry) else None
        for kind in sorted(kinds) if is_json_object(kinds) else ():
            _delete(store, file_name(key, str(kind)))
    return gone


def _delete(store: KindStore, name: str) -> None:
    try:
        store.delete_carried_kind(name)
    except (IntegrationError, OSError, TypeError, ValueError):
        # Left behind, the file is used by nobody: no state names its digest.
        return


def record_outcome(entry: Dict[str, Any], kind: str, state: str, count: int) -> None:
    """Says on ``entry`` what became of the unread ``kind`` this run."""
    held: object = _kinds(entry).get(kind)
    if is_json_object(held):
        held[STATE], held[COUNT] = state, count


def lost_records(
    previous: object, lost: Mapping[str, str]
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    """What Bronze last held of the kinds in ``lost``, for the caller to keep in
    this run's Bronze copy and canonical records, each record saying it was not
    read; and the kinds whose records cannot be kept, because one holds a value
    Bronze replaced, so it is no longer what the source said. ``previous`` is the
    source's last Bronze copy, or anything else when there is none."""
    kept: List[Dict[str, Any]] = []
    altered: Set[str] = set()
    for record in previous if is_json_array(previous) else ():
        if not is_json_object(record):
            continue
        kind: object = record.get("resource_type")
        if not isinstance(kind, str) or kind not in lost:
            continue
        if REDACTED in json.dumps(record, default=str):
            altered.add(kind)
            continue
        copy: Dict[str, Any] = json.loads(json.dumps(record, default=str))
        extra: object = copy.get("extra_fields")
        fields: Dict[str, Any] = extra if is_json_object(extra) else {}
        day = lost[kind] or UNKNOWN_DAY
        fields.setdefault(NOT_READ_SINCE_FIELD, day)
        copy["extra_fields"] = fields
        copy["description"] = marked_description(
            copy.get("description"), not_read_line(str(fields[NOT_READ_SINCE_FIELD]))
        )
        kept.append(copy)
    return [record for record in kept if record.get("resource_type") not in altered], altered


def unread_summary(entry: Mapping[str, Any]) -> Dict[str, str]:
    """Each kind ``entry`` says is unread, with since when."""
    kinds: object = entry.get(KINDS)
    found: Dict[str, str] = {}
    for kind, state in kinds.items() if is_json_object(kinds) else ():
        since: object = state.get(UNREAD_SINCE) if is_json_object(state) else None
        if isinstance(since, str):
            found[str(kind)] = since
    return found


def unread_rows(unread_state: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Every unread kind the state names, for the run's summary: the workspace,
    the source, the kind, since when it is unread, the day it was last read,
    what became of it and how many components that is."""
    rows: List[Dict[str, Any]] = []
    for key in sorted(unread_state):
        entry: object = unread_state[key]
        found: object = entry.get(KINDS) if is_json_object(entry) else None
        kinds: Dict[str, Any] = found if is_json_object(found) else {}
        workspace, _, source = str(key).partition("|")
        for kind in sorted(kinds):
            state: object = kinds[kind]
            since: object = state.get(UNREAD_SINCE) if is_json_object(state) else None
            if not is_json_object(state) or not isinstance(since, str):
                continue
            count: object = state.get(COUNT)
            rows.append(
                {
                    "workspace_id": workspace,
                    "source": source,
                    "kind": str(kind),
                    "since": since,
                    "last_read": _day(state.get(LAST_READ)) or UNKNOWN_DAY,
                    "state": str(state.get(STATE) or ABSENT),
                    "count": count if type(count) is int else 0,
                }
            )
    return rows
