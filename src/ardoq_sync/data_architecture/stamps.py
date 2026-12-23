"""Says on each data store of a tree what a data architect acts on (ADR 0051).

A data store is a resource whose type the rules name: a bucket, a database, a
lakehouse schema, a catalogued data set. Each says what kind of store it is, how
sensitive its data is and where that was read, whether an owner is named, which
region and jurisdiction hold it, and the one thing most in need of attention.
What holds data stores, an account, a region, a catalogue, says the most
sensitive classification among them and the jurisdictions they are in, and a
store says the same of the stores of its application in the same tree. A store
connected to a store in another jurisdiction names it.

Everything is read from what the tree already carries: its tags and labels, the
fields its source stamped and its place in the tree. No request is made, and
stamping a tree twice gives the same fields. A tree is stamped alone, so what is
said of an application's stores covers the stores of one source; Ardoq's reports
group across sources by the application's dog-tag.

Three rules keep a stamp from saying more than is known. Where a store states
several classifications the most sensitive is believed and the disagreement is
said. A store whose region the rules do not name has no jurisdiction, and
neither it nor anything it is counted with is said to be in one. And no value
of a tag is copied beyond the classification it names: every node the stamps
judge carries each of its fields, with a value or with none, and a tag named
like a field is covered on any node, so the mapper never reads one from a tag.

The same care is taken with what a source's tree only appears to say. A node
that groups the resources of its own type, as the AWS source's type level does,
is no store. A bucket is in the region its own host name states and never in
the region of the client that listed it. A resource a source filed under
``global`` for want of a location is in no known place, and a service that says
it is global is in no jurisdiction. A level that is negated or is part of a
longer word (``Not Public``, ``public-facing``) states no classification. And
what a store says of its own owner, a placeholder included, is not overridden
by a tag it inherits.

A store that keeps a copy of itself elsewhere is in both places. Azure says
where a geo-redundant storage account keeps its copy; the store names that
region, and is counted in the jurisdiction of each: a copy in another
jurisdiction is a gap, and a copy in a region the rules do not name makes the
store's whereabouts not all known. What no source carries is not said: where
the replicas of an AWS, Google Cloud or OCI store are.
"""

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.data_architecture.model import (
    APPLICATION_SPREAD_FIELD,
    ATTENTION_FIELD,
    CLASSIFICATION_DISAGREES,
    CLASSIFICATION_FIELD,
    CLASSIFICATION_ORIGIN_FIELD,
    CROSS_BORDER_FIELD,
    GAPS_FIELD,
    GLOBAL,
    HIGHEST_FIELD,
    HOLDER_FIELDS,
    JURISDICTIONS_FIELD,
    LEVELS,
    LINEAGE_FIELDS,
    NO_OWNER,
    NOT_ALL_KNOWN,
    NOT_CLASSIFIED,
    NOTHING,
    ONE_JURISDICTION,
    OWNER_NAMED,
    OWNER_STATUS_FIELD,
    REGION_FIELD,
    REPLICATED_ABROAD,
    RESIDENCY_FIELD,
    RESIDENCY_UNKNOWN,
    SECONDARY_REGION_FIELD,
    SENSITIVE_RANK,
    SENSITIVE_UNOWNED,
    SEVERAL_JURISDICTIONS,
    SPREAD_FIELD,
    STORE_COUNT_FIELD,
    STORE_FIELDS,
    STORE_KIND_FIELD,
    UNCLASSIFIED_COUNT_FIELD,
    UNKNOWN,
    UNRECOGNISED,
)
from ardoq_sync.data_architecture.rules import DataRules, region_of_host
from ardoq_sync.data_architecture.sensitivity import sensitivity_rank
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD
from ardoq_sync.utils.text import bounded

MAX_LIST_LENGTH = 50
MAX_TEXT_LENGTH = 128
MAX_ANCESTORS = 64
_ALL_FIELDS: Tuple[str, ...] = (*STORE_FIELDS, *HOLDER_FIELDS, *LINEAGE_FIELDS)
PROPERTIES_FIELD = "properties"


@dataclass(frozen=True)
class DataStamp:
    """What one stamping found: the data stores, and of them how many are
    classified, how many name an owner and how many are in a known jurisdiction."""

    stores: int = 0
    classified: int = 0
    owned: int = 0
    located: int = 0


@dataclass
class _Store:
    node: ResourceNode
    rank: int
    owned: bool
    # None for a store whose jurisdiction is unknown, and for one that is global.
    jurisdiction: Optional[str]
    # What the store says of its residency: the jurisdiction, Global or Unknown.
    residency: str
    # Every jurisdiction that holds it: its own and, where it keeps a copy
    # elsewhere, the copy's. None among them for one that is unknown.
    places: FrozenSet[Optional[str]]


def _text(value: object) -> str:
    return bounded(value, MAX_TEXT_LENGTH)


def _inherited_keys(node: ResourceNode, field_name: str, rules: DataRules) -> Set[str]:
    """The keys of the tag field ``field_name`` the node inherits and does not
    state itself, as its source lists them."""
    listing = dict(rules.inherited_tags).get(field_name)
    listed: object = node.extra_fields.get(listing) if listing else None
    if not isinstance(listed, (list, tuple)):
        return set()
    return {key.lower() for key in listed if isinstance(key, str)}  # pyright: ignore[reportUnknownVariableType]


def _tags(
    node: ResourceNode, rules: DataRules, inherited: Optional[bool] = None
) -> Dict[str, List[str]]:
    """Every value the node's tags and labels state, by lower-case key: all of
    them, or only those it inherits or only those of its own. A tag set kept by
    namespace, as OCI keeps its defined tags, is read one level down."""
    tags: Dict[str, List[str]] = {}

    def keep(held: Mapping[Any, Any], deeper: bool, passed_down: Set[str]) -> None:
        for key, value in held.items():
            if isinstance(key, str) and isinstance(value, str) and value.strip():
                if inherited is None or inherited == (key.lower() in passed_down):
                    tags.setdefault(key.lower(), []).append(value)
            elif deeper and isinstance(value, Mapping):
                keep(value, False, passed_down)  # pyright: ignore[reportUnknownArgumentType]

    for name in rules.tag_fields:
        held: object = node.extra_fields.get(name)
        if isinstance(held, Mapping):
            keep(held, True, _inherited_keys(node, name, rules))  # pyright: ignore[reportUnknownArgumentType]
    return tags


def _classification(
    node: ResourceNode, tags: Mapping[str, Sequence[str]], rules: DataRules
) -> Tuple[int, str, bool]:
    """The rank of the node's classification, where it was read and whether what
    was stated disagrees; -1 and no origin when nothing states one. Of several
    stated levels the most sensitive is believed: a store is never said to be
    less sensitive than something says it is. A value that names no level is
    said to be unrecognised and is not copied."""
    stated: List[Tuple[str, str]] = [
        (f"tag {key}", value) for key in rules.classification_tags for value in tags.get(key, ())
    ]
    stated.extend(
        (f"field {name}", value)
        for name in rules.classification_fields
        if (value := _text(node.extra_fields.get(name)))
    )
    levelled = [(origin, value) for origin, value in stated if sensitivity_rank(value) >= 0]
    if not levelled:
        return -1, (f"{stated[0][0]} ({UNRECOGNISED})" if stated else ""), False
    levels = {sensitivity_rank(value) for _, value in levelled}
    rank = max(levels)
    origin = next(origin for origin, value in levelled if sensitivity_rank(value) == rank)
    if len(levels) > 1:
        return rank, f"{origin} (the highest of {len(levels)} levels stated)", True
    return rank, origin, False


def _owned(node: ResourceNode, rules: DataRules) -> bool:
    """Whether the store names an owner. What the store states itself, in a
    field or a tag of its own, decides: a placeholder there is the store saying
    it has no owner, and a tag it inherits does not override that. Only a store
    that states nothing of its owner takes one from an inherited tag."""
    own = _tags(node, rules, inherited=False)
    stated: List[str] = [_text(node.extra_fields.get(name)) for name in rules.owner_fields]
    stated.extend(value for key in rules.owner_tags for value in own.get(key, ()))
    stated = [value for value in stated if value.strip()]
    if not stated:
        passed_down = _tags(node, rules, inherited=True)
        stated = [value for key in rules.owner_tags for value in passed_down.get(key, ())]
    return any(rules.names_an_owner(value) for value in stated)


def _ancestors(node: ResourceNode, by_id: Mapping[str, ResourceNode]) -> List[ResourceNode]:
    """The node's ancestors, nearest first; a parent chain that loops ends."""
    found: List[ResourceNode] = []
    seen: Set[str] = {node.id}
    parent_id = node.parent_id
    while parent_id and parent_id not in seen and len(found) < MAX_ANCESTORS:
        parent = by_id.get(parent_id)
        if parent is None:
            break
        seen.add(parent_id)
        found.append(parent)
        parent_id = parent.parent_id
    return found


def _location(
    node: ResourceNode, ancestors: Sequence[ResourceNode], rules: DataRules
) -> Tuple[str, Optional[str]]:
    """The region the store is in and its jurisdiction. The store's own location
    is believed first; without one, the nearest ancestor that states a location
    the rules know, or that is itself a region of its provider. The name of
    anything else is a name: a catalog called ``users`` is not in the United
    States. A store of a type that says its region in a host name, a bucket, is
    where that name says and nowhere else: the region it was listed from is the
    client's. ``global`` is believed of the store itself and never of the level
    a source files a resource without a location under."""
    host_property = rules.region_host_property(node.resource_type)
    if host_property is not None:
        properties: object = node.extra_fields.get(PROPERTIES_FIELD)
        host: object = properties.get(host_property) if isinstance(properties, Mapping) else None  # pyright: ignore[reportUnknownVariableType,reportUnknownMemberType]
        region = region_of_host(host) if isinstance(host, str) else ""
        return region, (rules.jurisdiction(region, node.source) if region else None)
    for name in rules.location_fields:
        own = _text(node.extra_fields.get(name))
        if own:
            return own, rules.jurisdiction(own, node.source)
    for ancestor in ancestors:
        candidates = [_text(ancestor.extra_fields.get(name)) for name in rules.location_fields]
        if rules.is_region(ancestor.resource_type):
            candidates.append(_text(ancestor.name))
        for candidate in candidates:
            jurisdiction = rules.jurisdiction(candidate, node.source) if candidate else None
            if jurisdiction is not None:
                return candidate, jurisdiction
    return "", None


def _secondary(node: ResourceNode, rules: DataRules) -> Tuple[str, Optional[str]]:
    """The region the store keeps a copy of itself in, as its source says, and
    that region's jurisdiction; no region when the source says none."""
    for name in rules.secondary_location_fields:
        region = _text(node.extra_fields.get(name))
        if region:
            return region, rules.jurisdiction(region, node.source)
    return "", None


def _attention(
    rank: int, disagrees: bool, owned: bool, places: FrozenSet[Optional[str]]
) -> Tuple[str, List[str]]:
    gaps: List[str] = []
    if rank < 0:
        gaps.append(NOT_CLASSIFIED)
    if disagrees:
        gaps.append(CLASSIFICATION_DISAGREES)
    if not owned:
        gaps.append(NO_OWNER)
    if None in places:
        gaps.append(RESIDENCY_UNKNOWN)
    if len(places - {None}) > 1:
        gaps.append(REPLICATED_ABROAD)
    if rank >= SENSITIVE_RANK and not owned:
        return SENSITIVE_UNOWNED, gaps
    return (gaps[0] if gaps else NOTHING), gaps


def _stamp_store(
    node: ResourceNode, kind: str, by_id: Mapping[str, ResourceNode], rules: DataRules
) -> _Store:
    tags = _tags(node, rules)
    rank, origin, disagrees = _classification(node, tags, rules)
    owned = _owned(node, rules)
    region, jurisdiction = _location(node, _ancestors(node, by_id), rules)
    residency = jurisdiction or (GLOBAL if rules.is_global(region) else UNKNOWN)
    copy_region, copy_jurisdiction = _secondary(node, rules)
    places = frozenset({jurisdiction, copy_jurisdiction} if copy_region else {jurisdiction})
    attention, gaps = _attention(rank, disagrees, owned, places)
    # Every field of a store, with a value or with none.
    node.extra_fields.update(
        {
            STORE_KIND_FIELD: kind,
            CLASSIFICATION_FIELD: LEVELS[rank] if rank >= 0 else NOT_CLASSIFIED,
            CLASSIFICATION_ORIGIN_FIELD: origin or None,
            OWNER_STATUS_FIELD: OWNER_NAMED if owned else NO_OWNER,
            REGION_FIELD: region or None,
            SECONDARY_REGION_FIELD: copy_region or None,
            RESIDENCY_FIELD: residency,
            ATTENTION_FIELD: attention,
            GAPS_FIELD: gaps or None,
            APPLICATION_SPREAD_FIELD: None,
            CROSS_BORDER_FIELD: None,
        }
    )
    return _Store(node, rank, owned, jurisdiction, residency, places)


def _spread(places: Iterable[Optional[str]]) -> str:
    """Whether stores in ``places`` are in one jurisdiction or several. A store
    whose jurisdiction is unknown may be anywhere, so one is never claimed with
    it; several known ones are several whatever the rest are."""
    held = set(places)
    known = held - {None}
    if len(known) > 1:
        return SEVERAL_JURISDICTIONS
    return NOT_ALL_KNOWN if None in held else ONE_JURISDICTION


def _stamp_holders(stores: Sequence[_Store], by_id: Mapping[str, ResourceNode]) -> None:
    """On everything that holds a data store: how many, how many of them state no
    classification, the most sensitive classification among the rest and the
    jurisdictions they are in. Every store below is counted, each once, a store
    inside another store too: a schema and the catalog that holds it are two
    stores, so the count and the count of what is not classified are over the
    same stores and a classified store hides none beside or above it."""
    held: Dict[str, List[_Store]] = {}
    for store in stores:
        for ancestor in _ancestors(store.node, by_id):
            held.setdefault(ancestor.id, []).append(store)
    for holder_id, below in held.items():
        holder = by_id[holder_id]
        ranks = [store.rank for store in below]
        own = holder.extra_fields.get(CLASSIFICATION_FIELD)
        if own in LEVELS:
            ranks.append(LEVELS.index(own))
        highest = max(ranks)
        places = {place for store in below for place in store.places}
        known = sorted(place for place in places if place is not None)
        holder.extra_fields.update(
            {
                STORE_COUNT_FIELD: len(below),
                UNCLASSIFIED_COUNT_FIELD: sum(1 for store in below if store.rank < 0),
                HIGHEST_FIELD: LEVELS[highest] if highest >= 0 else NOT_CLASSIFIED,
                JURISDICTIONS_FIELD: known[:MAX_LIST_LENGTH] or None,
                SPREAD_FIELD: _spread(places),
            }
        )


def _stamp_applications(stores: Sequence[_Store]) -> None:
    """On each store that names its application: whether that application's
    stores in this tree are in one jurisdiction or several. A store that names
    none and keeps a copy of itself elsewhere says the same of itself and its
    copy, so that no store in two places is without the word."""
    by_application: Dict[str, Set[Optional[str]]] = {}
    for store in stores:
        application = _text(store.node.extra_fields.get(DOG_TAG_APM_FIELD))
        if application:
            by_application.setdefault(application, set()).update(store.places)
    for store in stores:
        application = _text(store.node.extra_fields.get(DOG_TAG_APM_FIELD))
        if application:
            store.node.extra_fields[APPLICATION_SPREAD_FIELD] = _spread(by_application[application])
        elif len(store.places) > 1:
            store.node.extra_fields[APPLICATION_SPREAD_FIELD] = _spread(store.places)


def _stamp_flows(stores: Sequence[_Store]) -> None:
    """On both ends of a connection between stores that are not known to be in
    one jurisdiction: the other store's name and its jurisdiction. A connection
    is said on the store that names it and on the store it names."""
    by_id = {store.node.id: store for store in stores}
    crossing: Dict[str, Set[str]] = {}
    for store in stores:
        for target_id in store.node.connections:
            target = by_id.get(target_id)
            if target is None or target is store:
                continue
            between = store.places | target.places
            if len(between) == 1 and None not in between:
                continue
            for one, other in ((store, target), (target, store)):
                said = f"{other.node.name} ({other.residency})"
                crossing.setdefault(one.node.id, set()).add(said[:MAX_TEXT_LENGTH])
    for node_id, names in crossing.items():
        by_id[node_id].node.extra_fields[CROSS_BORDER_FIELD] = sorted(names)[:MAX_LIST_LENGTH]


def _cover_tags(nodes: Sequence[ResourceNode]) -> None:
    """Says nothing, explicitly, for a field of the stamps that a node does not
    carry while one of its tags is named like it. The mapper reads a tag's bare
    key where no field of that name is set, so without this a tag called
    ``data_residency`` would be published as the store's residency."""
    for node in nodes:
        nested: Set[object] = set()
        for value in node.extra_fields.values():
            if isinstance(value, Mapping):
                nested.update(value)  # pyright: ignore[reportUnknownArgumentType]
        for name in _ALL_FIELDS:
            if name in nested and name not in node.extra_fields:
                node.extra_fields[name] = None


def _type_groups(nodes: Sequence[ResourceNode], by_id: Mapping[str, ResourceNode]) -> Set[str]:
    """The nodes that group the resources of their own type: a node directly
    above a node of the same resource type. The AWS source files its buckets
    under a level typed as a bucket; that level is no bucket."""
    groups: Set[str] = set()
    for node in nodes:
        parent = by_id.get(node.parent_id) if node.parent_id else None
        if parent is not None and parent.resource_type == node.resource_type:
            groups.add(parent.id)
    return groups


def cover_data_fields(nodes: Sequence[ResourceNode]) -> None:
    """For the tree of a source that holds no data store: nothing is judged, and
    no tag named like a field of the stamps is published as one."""
    _cover_tags(nodes)


def stamp_data_architecture(nodes: Sequence[ResourceNode], rules: DataRules) -> DataStamp:
    """Stamps the data stores of one tree and what holds them; returns what it
    found."""
    by_id = {node.id: node for node in nodes}
    for node in nodes:
        for name in (*STORE_FIELDS, *HOLDER_FIELDS):
            node.extra_fields.pop(name, None)
    groups = _type_groups(nodes, by_id)
    stores: List[_Store] = []
    for node in nodes:
        kind = rules.store_kind(node.resource_type) if node.id not in groups else None
        if kind is not None:
            stores.append(_stamp_store(node, kind, by_id, rules))
    _stamp_holders(stores, by_id)
    _stamp_applications(stores)
    _stamp_flows(stores)
    _cover_tags(nodes)
    return DataStamp(
        stores=len(stores),
        classified=sum(1 for store in stores if store.rank >= 0),
        owned=sum(1 for store in stores if store.owned),
        located=sum(1 for store in stores if store.jurisdiction is not None),
    )
