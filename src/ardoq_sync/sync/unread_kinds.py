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

A source that reads several trees, as a cloud's regions, may say that a kind
is unread under some of their roots alone. What is said above then holds of
those roots only: under any other root this run read, the kind was listed,
and a component the tree lacks there is gone (``stated_unread``, ``in_scope``).
Which root a component stood under is read from the records the sync kept, by
their own ids (``root_of``, ``listed_whole``), never from Ardoq's hierarchy;
and whatever cannot be placed that way is spared. A component found gone so
keeps its record in Bronze, saying so, until Ardoq has deleted it, so a run
that could not tell what is gone does not leave it spared for good
(``lost_records``).

The state, by ``<workspace>|<source>``, is what an operator reads to see which
kinds are not being read, since when, whether each is carried, spared or held
back, and how many components that is, as the deletion breaker's is. A source
that read something it could name no type for holds every type it has for
unread (``sync/manager_tree_gaps.py``); its state then also says so once, with
how many such resources the read held and since when it has held one
(``note_held``), and the kinds it names for that reason alone are said there
and not one by one.
"""

import dataclasses
import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import (
    TYPE_CHECKING,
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

from ardoq_sync.models import FOUND_GONE_FIELD, ResourceNode, is_found_gone
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.identity_names import label_of
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import REDACTED, sanitize_for_log
from ardoq_sync.utils.tree_roots import Scopes, root_of

if TYPE_CHECKING:
    # Not at run time: the read model's readers load this module without the engine.
    from ardoq_sync.connectors.base import SourceConnector

# State key: {"<workspace>|<source>": {"kinds": {<resource type>: {...}}}}.
UNREAD_STATE_KEY = "unread_kinds"
KINDS = "kinds"
# Beside the kinds, by name: the parts of listed components that are kept and
# shown as last read when they cannot be read (carried_facets.py).
FACETS = "facets"
LAST_READ = "last_read"
UNREAD_SINCE = "unread_since"
# On a kind unread because its source held records of it back and counted them.
HELD_BACK = "held_back"
DIGEST = "digest"
KEPT = "kept"
STATE = "state"
COUNT = "count"
# What became of an unread kind this run.
CARRIED = "carried"
SPARED = "spared"
WITHHELD = "withheld"
ABSENT = "absent"
# By name, the root of each component a run found gone under a root that
# listed the kind whole, while it was unread under another.
LISTED_GONE = "listed_gone"
_RUN_KEYS = (UNREAD_SINCE, STATE, COUNT, LISTED_GONE, HELD_BACK)
# On a source's entry while its reads hold something of no type: how many such
# resources the last read held, since when a read has held one, the kinds held
# unread for that alone, and how many components of those the read lacks are kept.
# And whether the source names its types in no set case, so that those kinds
# are matched whatever their case.
HELD = "held"
SINCE = "since"
UNTYPED = "untyped"
FOLDED = "folded"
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


@dataclass(frozen=True)
class FoundGone:
    """What one run does with the records Bronze keeps of components found
    gone (``lost_records``). ``day``: the day this run finds one. ``stated``:
    by kind and name, the roots this run's tree holds a component under: a
    record of that name under one of those roots goes, as the component is
    back. ``kept``: by kind, the names of the records an earlier run kept as
    found gone that the sync still vouches for: Ardoq was given no component
    of that name since. Any other such record is kept as not read.
    ``deleted``: by kind, the names of the components Ardoq no longer holds,
    whose records go. ``anew``: whether a record this run finds gone is kept
    so; when no deletion can follow it, as with the deletion of orphans off,
    it goes, as a record Ardoq has no component of does, and Bronze does not
    grow with what goes while the gap lasts."""

    day: str
    stated: Mapping[str, Mapping[str, Collection[str]]] = field(
        default_factory=dict[str, Mapping[str, Collection[str]]]
    )
    kept: Mapping[str, Collection[str]] = field(default_factory=dict[str, Collection[str]])
    deleted: Mapping[str, Collection[str]] = field(default_factory=dict[str, Collection[str]])
    anew: bool = True

    def is_back(self, kind: str, name: object, root: Optional[str]) -> bool:
        """Whether the tree holds a component of ``kind`` and ``name`` under
        ``root``, or anywhere when the root is not known."""
        roots = self.stated.get(kind, {}).get(name) if isinstance(name, str) else None
        if not roots:
            return False
        return root is None or root in roots


def stated_roots(records: object) -> Dict[str, Dict[str, Set[str]]]:
    """By kind and name, the roots ``records``, a Bronze copy, holds a
    component under; a record whose root cannot be told counts under none."""
    parents = _parents(records)
    stated: Dict[str, Dict[str, Set[str]]] = {}
    for record in records if is_json_array(records) else ():
        if not is_json_object(record):
            continue
        kind: object = record.get("resource_type")
        name: object = record.get("name")
        root = root_of(record.get("id"), parents)
        if isinstance(kind, str) and isinstance(name, str) and root is not None:
            stated.setdefault(kind, {}).setdefault(name, set()).add(root)
    return stated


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


def folds_case(connector: "SourceConnector") -> bool:
    """Whether ``connector`` says its source names a resource type in no set
    case (``case_insensitive_types``), as Resource Graph does: two types that
    differ in case alone are then one type. For any other source they are two."""
    return connector.read_report().case_insensitive_types is True


def _key(kind: str, fold: bool) -> str:
    return kind.casefold() if fold else kind


def folded_kinds(kinds: Collection[str], fold: bool = False) -> Dict[str, str]:
    """By the form ``kind_among`` looks a kind up by, the kind of ``kinds``
    that stands for it. With ``fold``, the form is case-folded and stands for
    every kind of that form: the last of them in sorted order, whatever order
    they come in. Without, each kind stands for itself alone."""
    return {_key(kind, fold): kind for kind in sorted(kinds)}


def kind_among(kinds: Mapping[str, str], kind: object, fold: bool = False) -> Optional[str]:
    """The kind ``kinds``, as ``folded_kinds`` gives it with the same ``fold``,
    has for ``kind``, whatever its case with ``fold``; None when it has none or
    ``kind`` is no text."""
    return kinds.get(_key(kind, fold)) if isinstance(kind, str) else None


def _held_as(found: Mapping[str, Any], kind: str, fold: bool) -> str:
    """The key ``found`` holds ``kind`` under: itself, or with ``fold`` the
    first of those in another case, or ``kind`` when it holds none."""
    if kind in found or not fold:
        return kind
    folded = kind.casefold()
    return next((held for held in sorted(found) if held.casefold() == folded), kind)


def kinds_by_root(value: object) -> Dict[str, FrozenSet[str]]:
    """The resource types a connector names by the id of a tree's root, or none
    when it names them in no mapping of ids to collections of texts."""
    if not isinstance(value, Mapping):
        return {}
    found: Dict[str, FrozenSet[str]] = {}
    for root, kinds in cast(Mapping[object, object], value).items():
        named = kinds_of(kinds)
        if isinstance(root, str) and root and named:
            found[root] = named
    return found


def named_roots(value: object) -> FrozenSet[str]:
    """The ids of the roots a connector says, by root, what it could not
    read under, a root read whole among them; none when it says nothing so."""
    if not isinstance(value, Mapping):
        return frozenset()
    roots = cast(Mapping[object, object], value)
    return frozenset(root for root in roots if isinstance(root, str) and root)


def stated_unread(
    everywhere: object, by_root: object
) -> Tuple[FrozenSet[str], Dict[str, Set[str]]]:
    """What a connector says it could not read: every resource type it names,
    and for each it names under some roots alone, those roots. ``everywhere``
    is what it names for the whole source and ``by_root`` by the id of a tree's
    root; a type named both ways is unread everywhere."""
    whole = kinds_of(everywhere)
    scopes: Dict[str, Set[str]] = {}
    for root, kinds in kinds_by_root(by_root).items():
        for kind in kinds - whole:
            scopes.setdefault(kind, set()).add(root)
    return whole | frozenset(scopes), scopes


def in_scope(
    kind: str,
    root: Optional[str],
    scopes: Optional[Scopes],
    roots: Optional[Collection[str]] = None,
) -> bool:
    """Whether ``kind`` is to be held unread under ``root``. It is where
    ``scopes`` does not name the kind, where the root is not known, and where
    the root is not among ``roots``, the roots of the tree this run read:
    nothing then says the kind was listed there. Only under a root this run
    read, which ``scopes`` does not name for the kind, was it listed whole."""
    if not scopes or kind not in scopes or root is None:
        return True
    if roots is not None and root not in roots:
        return True
    return root in scopes[kind]


def _parents(records: object) -> Dict[str, Optional[str]]:
    parents: Dict[str, Optional[str]] = {}
    for record in records if is_json_array(records) else ():
        identifier: object = record.get("id") if is_json_object(record) else None
        above: object = record.get("parent_id") if is_json_object(record) else None
        if isinstance(identifier, str):
            parents[identifier] = above if isinstance(above, str) else None
    return parents


def listed_whole(
    previous: object,
    scopes: Scopes,
    roots: Collection[str],
    entry: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Dict[str, str]]:
    """By each resource type ``scopes`` names, the components that may be taken
    for gone when this run's tree lacks them, by name, each with the id of the
    root it stood under: those the source's last Bronze copy held of the type
    that stood, every one of that name, under a root this run read and listed
    the type under whole; and those an earlier run found gone in that way
    (``remember_gone`` on ``entry``), under a root that is still so. Any other
    is to be spared: one neither knows, one whose root cannot be established
    from the records' own ids, one under a root that is unread or was not read
    at all, one the copy holds only as kept from an earlier read, and one
    whose name a component under such a root shares. A record the copy holds
    as found gone by an earlier run (``lost_records``) is placed as one that
    was read: it stood where it says. ``previous`` is that
    copy, or anything else when there is none or it is not to be trusted; the
    caller then also drops what earlier runs found (``forget_gone``).

    Which tree a component belongs to is read from what the sync itself
    recorded, never from where the component stands in Ardoq, where a person
    or another tree may have moved or renamed what is above it."""
    parents = _parents(previous)
    whole: Dict[str, Dict[str, str]] = {kind: {} for kind in scopes}
    elsewhere: Dict[str, Set[str]] = {kind: set() for kind in scopes}
    kinds: object = entry.get(KINDS) if entry is not None else None
    for kind in scopes:
        state: object = kinds.get(kind) if is_json_object(kinds) else None
        gone: object = state.get(LISTED_GONE) if is_json_object(state) else None
        for name, root in gone.items() if is_json_object(gone) else ():
            if isinstance(root, str) and not in_scope(kind, root, scopes, roots):
                whole[kind][str(name)] = root
    for record in previous if is_json_array(previous) else ():
        if not is_json_object(record):
            continue
        kind_held: object = record.get("resource_type")
        name_held: object = record.get("name")
        if not isinstance(kind_held, str) or kind_held not in scopes:
            continue
        if not isinstance(name_held, str):
            continue
        root_held = root_of(record.get("id"), parents)
        if (
            root_held is None
            or _says_not_read(record)
            or in_scope(kind_held, root_held, scopes, roots)
        ):
            elsewhere[kind_held].add(name_held)
        else:
            whole[kind_held][name_held] = root_held
    return {
        kind: {name: root for name, root in whole[kind].items() if name not in elsewhere[kind]}
        for kind in scopes
    }


def _says_not_read(record: Mapping[str, Any]) -> bool:
    extra: object = record.get("extra_fields")
    return is_json_object(extra) and NOT_READ_SINCE_FIELD in extra


def found_gone_names(records: object) -> Dict[str, List[str]]:
    """By kind, the names of the records ``records`` keeps as found gone."""
    found: Dict[str, Set[str]] = {}
    for record in records if is_json_array(records) else ():
        if not is_found_gone(record):
            continue
        kind: object = record.get("resource_type")
        name: object = record.get("name")
        if isinstance(kind, str) and isinstance(name, str):
            found.setdefault(kind, set()).add(name)
    return {kind: sorted(found[kind]) for kind in sorted(found)}


def copy_digest(records: object) -> Optional[str]:
    """A digest of what a Bronze copy says of where each record stands: its
    id, its parent, its name, its type, whether it was read and whether it
    was found gone. Two copies
    with one digest place every component alike, so the copy a run reads back
    can be told from the one the last push wrote. Each value is taken as JSON
    holds it, so no two values read alike (a missing parent and one named
    "None", a number and its digits), and the order of the records, which
    places nothing, does not count. None for a copy that cannot say where its
    records stand: one that holds something other than a record, or an id
    twice, where which of the two is meant would depend on their order."""
    places: List[str] = []
    seen: Set[str] = set()
    for record in records if is_json_array(records) else ():
        if not is_json_object(record):
            return None
        place: List[object] = [
            record.get("id"),
            record.get("parent_id"),
            record.get("name"),
            record.get("resource_type"),
            _says_not_read(record),
            is_found_gone(record),
        ]
        identity = json.dumps(place[0], default=str)
        if identity in seen:
            return None
        seen.add(identity)
        places.append(json.dumps(place, separators=(",", ":"), default=str))
    return _digest(json.dumps(sorted(places), separators=(",", ":")))


def forget_gone(entry: Dict[str, Any]) -> None:
    """Drops what earlier runs found gone under a root that listed its kind
    whole: a tree was pushed since that the sync's records do not hold, and
    what they place may stand elsewhere now."""
    for state in _kinds(entry).values():
        if is_json_object(state):
            state.pop(LISTED_GONE, None)


def remember_gone(
    entry: Dict[str, Any],
    listed: Mapping[str, Mapping[str, str]],
    found: Mapping[str, Collection[str]],
) -> None:
    """Keeps on ``entry``, by resource type, the components of ``listed`` that
    a run ``found`` in Ardoq and gone from a tree that listed their type
    whole, each with its root: the runs of their grace period must go on
    telling them from what was not read. One
    that is back in the tree, or deleted, is in ``found`` no more and is
    forgotten."""
    kinds = _kinds(entry)
    for kind, names in listed.items():
        state: object = kinds.get(kind)
        if not is_json_object(state):
            continue
        kept = {name: names[name] for name in sorted(found.get(kind, ())) if name in names}
        if kept:
            state[LISTED_GONE] = kept
        else:
            state.pop(LISTED_GONE, None)


def file_name(key: str, kind: str) -> str:
    """The name the last read of ``kind`` is kept under, for one workspace and source."""
    return f"{key}|{kind}"


def facet_file(key: str, facet: str) -> str:
    """The name what was last read of ``facet`` is kept under. No resource type
    holds a colon, so it is no kind's file."""
    return f"{key}|facet:{facet}"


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


def _is_day(text: str) -> bool:
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def unread_day(state: Mapping[str, Any]) -> str:
    """Since which day a kind was not read, by its entry in the run's state: the
    day of its last read where one was kept, or that of the first run its source
    held records of it back. Nothing for any other: when it was read is not known."""
    since = state.get(UNREAD_SINCE) if state.get(HELD_BACK) is True else None
    return _day(state.get(LAST_READ)) or _day(since)


def not_read_line(last_read: str, cause: str = "") -> str:
    """The line the description of a component of an unread kind ends with.
    ``last_read`` is the day its kind was last read, or nothing when no state
    says which day that was. ``cause`` names what was not read where it is not
    the source's own listing of the kind (``causes_of``)."""
    since = last_read if last_read and last_read != UNKNOWN_DAY else "an unknown date"
    if cause:
        return f"{_LINE_START}{since}: {cause}, and this is what was last read."
    return (
        f"{_LINE_START}{since}: the source could not list components of this "
        "kind, and this is what it last read."
    )


def causes_of(value: object) -> Dict[str, str]:
    """A connector's ``unread_causes``: by kind, the clause that says why it was
    not read, each kind and clause a text that is not empty."""
    if not isinstance(value, Mapping):
        return {}
    named = cast(Mapping[object, object], value)
    return {
        kind: cause
        for kind, cause in named.items()
        if isinstance(kind, str) and kind and isinstance(cause, str) and cause
    }


def not_read_link_line(last_read: str) -> str:
    """The line the description of a reference ends with while the component it
    reaches is of a kind its source could not list: nothing read this run says
    the component is gone, so the reference is kept as it was. ``last_read`` is
    as for ``not_read_line``."""
    since = last_read if last_read and last_read != UNKNOWN_DAY else "an unknown date"
    return (
        f"{_LINE_START}{since}: the source of the component this reaches could not "
        "list components of its kind, and this reference is kept as it was."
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


def unmarked_description(description: str) -> str:
    """``description`` without the line ``marked_description`` gave it: what it
    said before its kind was not read. One that says no such line is returned
    as it is."""
    body, mark, provenance = description.rpartition(_PROVENANCE_START)
    if not mark:
        body, provenance = description, ""
    rows = body.split("\n")
    kept = [row for row in rows if not row.startswith(_LINE_START)]
    if len(kept) == len(rows):
        return description
    return "\n".join(kept).strip() + f"{mark}{provenance}"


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
    gone: Optional[Mapping[str, Collection[str]]] = None,
    fold: bool = False,
    held_back: bool = False,
) -> Carry:
    """The nodes last read of each kind in ``unread`` that the tree lacks, each
    saying since when it was not read, for the caller to add to the tree: a
    parent before its children, whatever their kinds. A node whose parent neither
    the tree nor the carried nodes hold is left out, as is a connection to a node
    that is gone. Records on ``entry`` since when each kind is unread, what
    became of it and how many nodes were carried; a kind whose last read cannot
    be used is named in the result's ``lost``. A kind ``gone`` names is
    unread under some roots alone: a node of it whose name ``gone`` holds
    stood under a root that listed the kind whole and is not carried
    (``listed_whole``); every other is, as the aligner spares it.

    With ``fold`` (``folds_case``), kinds that differ in case alone are one
    kind: its state stays under the case it was first kept in, and ``lost``
    names it as ``folded_kinds`` does. ``held_back``: the kinds are unread
    because the source held records back (``unread_day``)."""
    kinds = _kinds(entry)
    held: Set[str] = {node.id for node in nodes}
    result = Carry()
    waiting: List[Tuple[ResourceNode, str]] = []
    for kind in sorted(folded_kinds(unread, fold).values()):
        kept_as = _held_as(kinds, kind, fold)
        state = _noted(kinds, kept_as, now, held_back)
        last_read = unread_day(state)
        restored = _load(state, file_name(key, kept_as), kept_as, store, hidden)
        if restored is None:
            state[STATE] = ABSENT
            result.lost[kind] = last_read
            continue
        state[STATE] = CARRIED
        if gone is not None and kind in gone:
            restored = [node for node in restored if node.name not in gone[kind]]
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


def note_unread(
    entry: Dict[str, Any],
    unread: Collection[str],
    now: datetime,
    fold: bool = False,
    held_back: bool = False,
) -> Dict[str, str]:
    """For a source that returned no tree: records on ``entry`` since when each
    kind in ``unread`` is unread, as ``carry_forward`` does, with nothing carried,
    as there is no tree to carry the last read into. Returns each kind's last
    read day, as ``carry_forward`` names a lost kind; the caller records what
    became of it (``record_outcome``). With ``fold`` (``folds_case``), kinds
    that differ in case alone are one kind, kept as ``carry_forward`` keeps it."""
    kinds = _kinds(entry)
    lost: Dict[str, str] = {}
    for kind in sorted(folded_kinds(unread, fold).values()):
        state = _noted(kinds, _held_as(kinds, kind, fold), now, held_back)
        state[STATE] = ABSENT
        lost[kind] = unread_day(state)
    return lost


def _noted(kinds: Dict[str, Any], kind: str, now: datetime, held_back: bool) -> Dict[str, Any]:
    """``kind``'s state on ``kinds``, saying since when it is unread, with no
    node counted yet."""
    known: object = kinds.get(kind)
    state: Dict[str, Any] = known if is_json_object(known) else {}
    kinds[kind] = state
    if not isinstance(state.get(UNREAD_SINCE), str):
        state[UNREAD_SINCE] = now.isoformat()
        if held_back:
            state[HELD_BACK] = True
    state[COUNT] = 0
    return state


def settle(
    entry: Dict[str, Any],
    key: str,
    optional: Collection[str],
    unread: Collection[str],
    store: KindStore,
    fold: bool = False,
) -> None:
    """Forgets what no longer holds: a kind that was listed this run is unread no
    more, whether or not it is optional, and a kind that is neither optional nor
    unread, in any case with ``fold``, is dropped with its file."""
    kinds = _kinds(entry)
    folded = folded_kinds(unread, fold)
    for kind in sorted(kinds):
        state: object = kinds[kind]
        if kind_among(folded, kind, fold) is not None and is_json_object(state):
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
        facets: object = entry.get(FACETS) if is_json_object(entry) else None
        for facet in sorted(facets) if is_json_object(facets) else ():
            _delete(store, facet_file(key, str(facet)))
    return gone


def delete_kept(store: KindStore, name: str) -> None:
    """Removes what is kept under ``name``; a failure leaves a file nobody uses."""
    _delete(store, name)


def _delete(store: KindStore, name: str) -> None:
    try:
        store.delete_carried_kind(name)
    except (IntegrationError, OSError, TypeError, ValueError):
        # Left behind, the file is used by nobody: no state names its digest.
        return


def state_of(entry: object, kind: str, fold: bool = False) -> Optional[Dict[str, Any]]:
    """What ``entry`` holds of ``kind``, with ``fold`` in whatever case it was
    kept; None when it holds nothing of it."""
    kinds: object = entry.get(KINDS) if is_json_object(entry) else None
    held: object = kinds.get(_held_as(kinds, kind, fold)) if is_json_object(kinds) else None
    return held if is_json_object(held) else None


def held_back_kinds(entry: object) -> Set[str]:
    """The kinds ``entry`` says its source held records of back at its last run,
    of which something was kept."""
    kinds: object = entry.get(KINDS) if is_json_object(entry) else None
    return {
        str(kind)
        for kind, state in (kinds.items() if is_json_object(kinds) else ())
        if is_json_object(state)
        and state.get(HELD_BACK) is True
        and isinstance(state.get(UNREAD_SINCE), str)
        and type(state.get(COUNT)) is int
        and state[COUNT] > 0
    }


def take_first_days(
    entry: object, lost: Dict[str, str], previous: object, fold: bool = False
) -> None:
    """Takes the first day the records of the last Bronze copy, ``previous``, say a
    kind of ``lost`` was not read, where the source held records of it back and
    that day is before the one ``entry`` says: the run's state was lost since, and
    Ardoq and Bronze are to say one day. Changes ``lost`` and ``entry``."""
    folded = folded_kinds(lost, fold)
    first: Dict[str, str] = {}
    for record in previous if is_json_array(previous) else ():
        extra: object = record.get("extra_fields") if is_json_object(record) else None
        day = _day(extra.get(NOT_READ_SINCE_FIELD)) if is_json_object(extra) else ""
        kind = kind_among(folded, record.get("resource_type"), fold) if day else None
        if kind is not None and _is_day(day):
            first[kind] = min(day, first.get(kind, day))
    for kind, day in first.items():
        state = state_of(entry, kind, fold)
        if state is None or state.get(HELD_BACK) is not True or _day(state.get(LAST_READ)):
            continue
        if day < unread_day(state):
            state[UNREAD_SINCE] = f"{day}T00:00:00+00:00"
            lost[kind] = day


def record_outcome(
    entry: Dict[str, Any], kind: str, state: str, count: int, fold: bool = False
) -> None:
    """Says on ``entry`` what became of the unread ``kind`` this run, kept
    under that kind, with ``fold`` in whatever case."""
    held = state_of(entry, kind, fold)
    if held is not None:
        held[STATE], held[COUNT] = state, count


def lost_records(
    previous: object,
    lost: Mapping[str, str],
    gone: Optional[Mapping[str, Collection[str]]] = None,
    found: Optional[FoundGone] = None,
    read: Collection[str] = (),
    fold: bool = False,
) -> Tuple[List[Dict[str, Any]], Set[str]]:
    """What Bronze last held of the kinds in ``lost``, for the caller to keep in
    this run's Bronze copy and canonical records, each record saying it was not
    read; and the kinds whose records cannot be kept, because one holds a value
    Bronze replaced, so it is no longer what the source said. ``previous`` is the
    source's last Bronze copy, or anything else when there is none. With
    ``fold``, a record is of a lost kind whatever the case of its type, and the
    kinds are named as ``lost`` names them. A record whose id is in ``read``,
    the ids of this run's records, is of no account: this run's read of it
    stands.

    A kind ``gone`` names is unread under some roots alone: a record of it whose
    name ``gone`` holds stood under a root that listed the kind whole and this
    run's tree lacks it (``listed_whole``), so Ardoq marks that component and
    deletes it after the grace period. With ``found``, the record is kept,
    saying it was found gone, until Ardoq no longer holds a component of its
    kind and name or a tree states them again under its root, so a later run
    can still place it; without, or when ``found`` keeps none anew, it is not
    kept. A record kept as found gone by an earlier run stays so while
    ``found`` vouches for it, and is kept as not read when it does not.
    Bronze then keeps every component the aligner spares in Ardoq. A record
    kept as found gone never reaches the canonical model (``is_found_gone``),
    so a value Bronze replaced in one holds nothing back."""
    kept: List[Tuple[str, Dict[str, Any]]] = []
    altered: Set[str] = set()
    parents = _parents(previous) if found is not None else {}
    folded = folded_kinds(lost, fold)
    for record in previous if is_json_array(previous) else ():
        if not is_json_object(record):
            continue
        kind: object = record.get("resource_type")
        stated = kind if isinstance(kind, str) and kind in lost else kind_among(folded, kind, fold)
        if not isinstance(kind, str) or stated is None:
            continue
        identifier: object = record.get("id")
        if isinstance(identifier, str) and identifier in read:
            continue
        name: object = record.get("name")
        placed = gone is not None and kind in gone and name in gone[kind]
        if placed or is_found_gone(record):
            if found is None:
                if placed:
                    continue
            elif name in found.deleted.get(kind, ()) or found.is_back(
                kind, name, root_of(record.get("id"), parents)
            ):
                continue
            elif name in found.kept.get(kind, ()) or (placed and found.anew):
                kept.append((stated, _as_found_gone(record, found.day)))
                continue
            elif placed:
                continue
        if REDACTED in json.dumps(record, default=str):
            altered.add(stated)
            continue
        copy: Dict[str, Any] = json.loads(json.dumps(record, default=str))
        extra: object = copy.get("extra_fields")
        fields: Dict[str, Any] = extra if is_json_object(extra) else {}
        fields.pop(FOUND_GONE_FIELD, None)
        day = lost[stated] or UNKNOWN_DAY
        fields.setdefault(NOT_READ_SINCE_FIELD, day)
        copy["extra_fields"] = fields
        copy["description"] = marked_description(
            copy.get("description"), not_read_line(str(fields[NOT_READ_SINCE_FIELD]))
        )
        kept.append((stated, copy))
    return [record for stated, record in kept if stated not in altered], altered


# The fields by which a record names a resource or an owner in another workspace.
_NAMING_FIELDS = (
    "runtime_bindings",
    "serial_number",
    DOG_TAG_APM_FIELD,
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
)


def kept_nodes(records: Sequence[object]) -> List[ResourceNode]:
    """Of ``records``, those a run keeps of kinds that were not read
    (``lost_records``), the nodes that name software, a vulnerability, the
    resource they are or a dog-tag. What is worked out from a tree takes them
    into account, so that a component the run keeps does not lose what hangs on
    it. One found gone is not among them."""
    nodes: List[ResourceNode] = []
    for record in records:
        if not is_json_object(record) or is_found_gone(record):
            continue
        node = _restored(record)
        if node is not None and (
            node.technologies
            or node.known_vulnerabilities
            or any(node.extra_fields.get(name) for name in _NAMING_FIELDS)
        ):
            nodes.append(node)
    return nodes


def _as_found_gone(record: Mapping[str, Any], day: str) -> Dict[str, Any]:
    """``record`` saying it was found gone: on ``day``, or on the day it says."""
    copy: Dict[str, Any] = json.loads(json.dumps(record, default=str))
    extra: object = copy.get("extra_fields")
    fields: Dict[str, Any] = extra if is_json_object(extra) else {}
    fields.setdefault(FOUND_GONE_FIELD, day)
    copy["extra_fields"] = fields
    return copy


def note_held(
    entry: Dict[str, Any], untyped: int, kinds: Collection[str], now: datetime, fold: bool = False
) -> None:
    """Says on ``entry`` that this run's read held ``untyped`` resources it
    could name no type for, so ``kinds`` are unread for that alone, in any
    case with ``fold`` (``folds_case``); since when is kept from the run that
    began it."""
    held: object = entry.get(HELD)
    since: object = held.get(SINCE) if is_json_object(held) else None
    entry[HELD] = {
        SINCE: since if isinstance(since, str) else now.isoformat(),
        UNTYPED: untyped,
        KINDS: sorted(kinds),
        FOLDED: fold,
        COUNT: 0,
    }


def held_only(entry: object, kind: str) -> bool:
    """Whether ``entry`` holds ``kind`` unread only because its source read
    something it could name no type for: in any case when ``note_held`` was
    told the source names its types so, and as it is otherwise."""
    held: object = entry.get(HELD) if is_json_object(entry) else None
    kinds: object = held.get(KINDS) if is_json_object(held) else None
    found = [item for item in kinds if isinstance(item, str)] if is_json_array(kinds) else []
    fold = is_json_object(held) and held.get(FOLDED) is True
    return kind_among(folded_kinds(found, fold), kind, fold) is not None


def record_held(entry: object, count: int) -> None:
    """Says on ``entry`` how many components of the kinds it holds unread for
    a read of something of no type alone are kept this run."""
    held: object = entry.get(HELD) if is_json_object(entry) else None
    if is_json_object(held):
        held[COUNT] = count


def held_rows(unread_state: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Every source the state says read something it could name no type for,
    for the run's summary: the workspace, the source, how many such resources
    the last read held, since when a read has held one, and how many
    components the read lacks are kept for it."""
    rows: List[Dict[str, Any]] = []
    for key in sorted(unread_state):
        entry: object = unread_state[key]
        held: object = entry.get(HELD) if is_json_object(entry) else None
        if not is_json_object(held) or not isinstance(held.get(SINCE), str):
            continue
        workspace, _, source = str(key).partition("|")
        untyped: object = held.get(UNTYPED)
        count: object = held.get(COUNT)
        rows.append(
            {
                "workspace_id": workspace,
                "source": source,
                "untyped": untyped if type(untyped) is int else 0,
                "since": held[SINCE],
                "count": count if type(count) is int else 0,
            }
        )
    return rows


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
    what became of it and how many components that is. A kind unread only for
    a read of something of no type is said in ``held_rows`` instead."""
    rows: List[Dict[str, Any]] = []
    for key in sorted(unread_state):
        entry: object = unread_state[key]
        found: object = entry.get(KINDS) if is_json_object(entry) else None
        kinds: Dict[str, Any] = found if is_json_object(found) else {}
        workspace, _, source = str(key).partition("|")
        for kind in sorted(kinds):
            state: object = kinds[kind]
            if held_only(entry, kind):
                continue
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


_OUTCOMES = {
    CARRIED: "component(s) from the last read are kept in the tree, marked as not read",
    SPARED: "component(s) are kept as Ardoq and Bronze last held them, marked as not read",
    WITHHELD: "component(s) are kept in Ardoq, marked as not read, and Bronze and "
    "the canonical model keep what they had of the whole source",
    ABSENT: "component(s): nothing is held of this kind",
}
# The same of a run that publishes to no Ardoq environment (ADR 0072): what
# is kept is kept in Bronze, and nothing is said to be in Ardoq.
_OUTCOMES_UNPUBLISHED = {
    **_OUTCOMES,
    SPARED: "record(s) are kept as Bronze last held them, marked as not read",
    WITHHELD: "record(s) are kept, marked as not read, and Bronze and the canonical "
    "model keep what they had of the whole source",
}


def report_unread(
    unread_state: Mapping[str, Any],
    causes: Mapping[str, Mapping[str, str]],
    log: logging.Logger,
    audit: AuditLogger,
    publishes: bool = True,
) -> None:
    """The run's summary of the kinds no source could list, through the
    manager's ``log`` and ``audit``: one warning and one audit event a kind,
    where the deletion breaker's are, on every run for as long as the kind
    stays unread; and for a source that read something it could name no type
    for, one of each for the source. ``causes`` gives, by
    ``<workspace>|<source>``, why a kind was not read where that is not the
    source's own listing of it (``causes_of``). Without ``publishes`` the run
    publishes to no Ardoq environment, and no line says what Ardoq keeps."""
    outcomes = _OUTCOMES if publishes else _OUTCOMES_UNPUBLISHED
    for held in held_rows(unread_state):
        log.warning(
            "[%s] %d resource(s) were read with neither an ID nor a type, as on "
            "every run since %s; until a read names a type for every resource, "
            "every type the source holds is taken for unread and none of its "
            "deletions is made; %d component(s) the read lacks are kept, marked as "
            "not read.",
            sanitize_for_log(held["source"], 64),
            held["untyped"],
            sanitize_for_log(held["since"], 40),
            held["count"],
        )
        audit.log("sync.read.held", **held)
    for row in unread_rows(unread_state):
        cause = causes.get(f"{row['workspace_id']}|{row['source']}", {}).get(row["kind"], "")
        outcome = outcomes.get(row[STATE], outcomes[ABSENT])
        if cause:
            # The source listed what it could: what it did not read decides
            # whether the kind's components are still there.
            log.warning(
                "[%s] Components of the kind '%s' could not be confirmed because %s, "
                "and have not been since %s (last read: %s); %d %s.",
                sanitize_for_log(row["source"], 64),
                sanitize_for_log(row["kind"], 64),
                sanitize_for_log(cause, 200),
                sanitize_for_log(row["since"], 40),
                sanitize_for_log(row["last_read"], 40),
                row["count"],
                outcome,
            )
            audit.log("sync.kind.unread", **row, cause=cause)
            continue
        log.warning(
            "[%s] Components of the kind '%s' could not be listed, and have not been "
            "since %s (last read: %s); %d %s.",
            sanitize_for_log(row["source"], 64),
            sanitize_for_log(row["kind"], 64),
            sanitize_for_log(row["since"], 40),
            sanitize_for_log(row["last_read"], 40),
            row["count"],
            outcome,
        )
        audit.log("sync.kind.unread", **row)
