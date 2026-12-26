"""Connects the messaging resources of one tree and says what needs attention
(ADR 0062).

A source says on each messaging node what its document names: the stream a
consumer takes from, the bucket a delivery stream writes to, the topic dead
letters go to. Here those names are matched to the nodes of the same tree, by
the IDs the inventory already keys its resources with, and become references
drawn the way messages pass. A name the tree does not hold stays a name in a
field, and makes no reference.

Nothing here makes a request. Stamping a tree twice leaves it as the first
time: the working fields are removed once they are read.
"""

from dataclasses import dataclass, replace
from typing import Any, Collection, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.data_flows.rules import DELIVERS_TO, state_flow
from ardoq_sync.messaging.model import (
    ATTENTION_FIELD,
    CONSUMER_COUNT_FIELD,
    CONSUMERS_RECORDED_FIELD,
    DEAD_LETTER_FIELD,
    DEAD_LETTER_TARGET_FIELD,
    DEFAULT_CONSUMER_FIELD,
    DELIVERY_TARGET_FIELD,
    KEYS_FIELD,
    KIND_FIELD,
    LINK_CONSUMES,
    LINK_DEAD_LETTER,
    LINK_DELIVERS,
    LINK_HELD_BY,
    LINK_SCHEMA,
    LINK_SOURCE,
    LINKS_FIELD,
    MESSAGING_ATTRIBUTES,
    NO_CONSUMER,
    NO_CONSUMER_RECORDED,
    NO_DEAD_LETTER,
    NOT_REPORTED,
    NOTHING,
    PARENT_FIELD,
    READ,
    READ_STATUS_FIELD,
    ROLE_CHANNEL,
    ROLE_CONSUMER,
    ROLE_FIELD,
    SERVICE_FIELD,
    SOURCE_FIELD,
    WORKING_FIELDS,
)
from ardoq_sync.messaging.rules import (
    CONSUMERS_ALL,
    CONSUMERS_SCOPE,
    CONSUMERS_SOME,
    KindRule,
    MessagingRules,
)
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.tree_roots import Scopes, root_of

MAX_NAMES = 20
MAX_FIELD_CHARS = 512
LINK_PARTS = 3
# Where each cloud's inventory keeps the ID others name a resource by.
_NATIVE_KEYS = ("azure_id", "full_name", "identifier")
_PROPERTIES = "properties"
_ARN = "Arn"
# The field a link's target is named in, by what the link says.
_TARGET_FIELDS: Mapping[str, str] = {
    LINK_HELD_BY: PARENT_FIELD,
    LINK_CONSUMES: SOURCE_FIELD,
    LINK_SOURCE: SOURCE_FIELD,
    LINK_DELIVERS: DELIVERY_TARGET_FIELD,
    LINK_DEAD_LETTER: DEAD_LETTER_TARGET_FIELD,
}
# The links whose reference starts at the target: it holds or feeds the node.
_INBOUND = frozenset({LINK_HELD_BY, LINK_CONSUMES, LINK_SOURCE})
_TAKES_FROM = frozenset({LINK_CONSUMES, LINK_SOURCE})
_NAMES_DEAD_LETTER = frozenset({LINK_DEAD_LETTER})
_JUDGED = (CONSUMERS_ALL, CONSUMERS_SCOPE, CONSUMERS_SOME)
# The kinds whose every consumer is a resource of the channel's own service.
_OWN_SERVICE = (CONSUMERS_ALL, CONSUMERS_SCOPE)


@dataclass(frozen=True)
class MessagingStamp:
    """What one tree held: its messaging resources, the references made, the
    names no node answered to and the resources that need attention."""

    resources: int = 0
    references: int = 0
    unmatched: int = 0
    attention: int = 0


@dataclass
class _Found:
    """What the links of a tree say, gathered before any field is written."""

    names: Dict[str, Dict[str, Set[str]]]
    consumers: Dict[str, Set[str]]
    delivering: Set[str]
    dead_letter_targets: Set[str]
    references: int = 0
    unmatched: int = 0


def cover_messaging_fields(nodes: Sequence[ResourceNode]) -> None:
    """Says nothing, explicitly, for a messaging field that a node does not carry
    while one of its tags is named like it: the mapper reads a tag's bare key
    where no field of that name is set."""
    for node in nodes:
        nested: Set[object] = set()
        for value in node.extra_fields.values():
            if is_json_object(value):
                nested.update(value)
        for name in MESSAGING_ATTRIBUTES:
            if name in nested and name not in node.extra_fields:
                node.extra_fields[name] = None


def _index(nodes: Sequence[ResourceNode], lower: bool) -> Dict[str, str]:
    """Each name a node of the tree answers to, with the node's ID. The first
    node to claim a name keeps it."""
    index: Dict[str, str] = {}
    for node in nodes:
        fields = node.extra_fields
        names: List[object] = [fields.get(key) for key in _NATIVE_KEYS]
        properties = fields.get(_PROPERTIES)
        if is_json_object(properties):
            names.append(properties.get(_ARN))
        keys = fields.get(KEYS_FIELD)
        if is_json_array(keys):
            names.extend(keys)
        for name in names:
            if isinstance(name, str) and name:
                index.setdefault(name.lower() if lower else name, node.id)
    return index


def _links_of(node: ResourceNode) -> List[List[str]]:
    held = node.extra_fields.get(LINKS_FIELD)
    if not is_json_array(held):
        return []
    return [
        [str(part) for part in link]
        for link in held
        if is_json_array(link) and len(link) == LINK_PARTS
    ]


def _connect(source: ResourceNode, target: ResourceNode) -> bool:
    if source.id == target.id or target.id in source.connections:
        return False
    source.connections.append(target.id)
    return True


def _final_names(nodes: Sequence[ResourceNode]) -> Dict[str, str]:
    """The name each node is pushed under: nodes of one tree that share a name
    are renamed before the push, and a field that names another node says the
    name Ardoq will hold. Worked out on copies; no node is renamed here."""
    copies = [replace(node, extra_fields={}, connections=[], relationships=[]) for node in nodes]
    qualify_duplicate_names(copies)
    return {copy.id: copy.name for copy in copies}


def _gather(
    messaging: Sequence[ResourceNode],
    by_id: Mapping[str, ResourceNode],
    index: Mapping[str, str],
    names: Mapping[str, str],
) -> _Found:
    found = _Found({}, {}, set(), set())
    for node in messaging:
        default = node.extra_fields.get(DEFAULT_CONSUMER_FIELD) is True
        for role, key, shown in _links_of(node):
            target = by_id.get(index.get(key, "")) if key else None
            if role in _TARGET_FIELDS:
                name = names.get(target.id, target.name) if target is not None else shown
                if name:
                    found.names.setdefault(node.id, {}).setdefault(_TARGET_FIELDS[role], set()).add(
                        name
                    )
            if role == LINK_DELIVERS:
                found.delivering.add(node.id)
            if target is None:
                found.unmatched += 1
                continue
            if role in _INBOUND:
                found.references += _connect(target, node)
            elif role in (LINK_DELIVERS, LINK_DEAD_LETTER, LINK_SCHEMA):
                found.references += _connect(node, target)
            # What a channel takes from and what it delivers to is messages
            # moving, and the canonical model keeps the connection as that
            # (ADR 0074). Who holds a channel, where its dead letters go and
            # the schema it names stay plain connections.
            if role in _TAKES_FROM and target.id != node.id:
                state_flow(target.extra_fields, node.id, DELIVERS_TO)
            elif role == LINK_DELIVERS and target.id != node.id:
                state_flow(node.extra_fields, target.id, DELIVERS_TO)
            if role in _TAKES_FROM and not default:
                found.consumers.setdefault(target.id, set()).add(node.id)
            if role == LINK_DEAD_LETTER:
                found.dead_letter_targets.add(target.id)
    return found


@dataclass(frozen=True)
class _Unread:
    """What of a tree was not read, by what it could have said: the services
    whose takers were not all read and whether any taker was not, and whether a
    kind that names dead-letter targets was not. Each by the root of the tree
    it was not read under; ``None`` is under every root. A node whose root is
    not known is under any of them."""

    taker_services: FrozenSet[Tuple[Optional[str], str]]
    takers: FrozenSet[Optional[str]]
    dead_letter_namers: FrozenSet[Optional[str]]

    def takers_of(self, service: object, root: Optional[str]) -> bool:
        """Whether a taker of ``service`` may be missing under ``root``."""
        return any(held == service and _under(where, root) for where, held in self.taker_services)

    def any_taker(self, root: Optional[str]) -> bool:
        return any(_under(where, root) for where in self.takers)

    def dead_letter_namer(self, root: Optional[str]) -> bool:
        return any(_under(where, root) for where in self.dead_letter_namers)


def _under(where: Optional[str], root: Optional[str]) -> bool:
    """Whether what was not read under ``where`` may hold what a node under
    ``root`` is judged by."""
    return where is None or root is None or where == root


def _roles_of(kind: KindRule) -> Set[str]:
    return {link.role for link in kind.links}


def _reach(kind: Optional[KindRule], roles: FrozenSet[str], root: Optional[str]) -> Optional[str]:
    """The root what ``kind`` names by a link of ``roles`` is under: ``root``,
    or every root (``None``) where such a link may name a resource of another
    region."""
    if kind is not None and any(link.any_region for link in kind.links if link.role in roles):
        return None
    return root


def _unread(
    rules: MessagingRules,
    source: str,
    messaging: Sequence[ResourceNode],
    unread_types: Collection[str],
    unread_scopes: Scopes,
    roots: Mapping[str, Optional[str]],
) -> _Unread:
    """What the kinds that were not listed, and the resources that were listed
    without their document, could have said, under the root each was not read
    under, or under every root where a link of it may name another region's
    resource. ``roots`` gives each node's root."""
    unread = {kind.lower() for kind in unread_types}
    scopes = {kind.lower(): held for kind, held in unread_scopes.items()}
    services: Set[Tuple[Optional[str], str]] = set()
    takers: Set[Optional[str]] = set()
    namers: Set[Optional[str]] = set()
    for kind in rules.kinds(source):
        if kind.resource_type.lower() not in unread:
            continue
        # A kind unread under some roots alone is unread under those; else
        # under every root.
        where: Collection[Optional[str]] = scopes.get(kind.resource_type.lower()) or (None,)
        roles = _roles_of(kind)
        for root in where:
            # A delivery stream takes from a stream as a consumer does.
            if kind.role == ROLE_CONSUMER or roles & _TAKES_FROM:
                reach = _reach(kind, _TAKES_FROM, root)
                services.add((reach, kind.service))
                takers.add(reach)
            if LINK_DEAD_LETTER in roles:
                namers.add(_reach(kind, _NAMES_DEAD_LETTER, root))
    for node in messaging:
        fields = node.extra_fields
        if fields.get(READ_STATUS_FIELD) == READ:
            continue
        # Listed, and its document not read: what it takes from, and the
        # dead-letter target it names, are not known under its own root, or
        # under every root where it has none or may name another region's.
        root = roots.get(node.id)
        rule = rules.kind(source, node.resource_type)
        if fields.get(ROLE_FIELD) == ROLE_CONSUMER:
            reach = _reach(rule, _TAKES_FROM, root)
            service = fields.get(SERVICE_FIELD)
            if isinstance(service, str):
                services.add((reach, service))
            takers.add(reach)
        if rule is not None and LINK_DEAD_LETTER in _roles_of(rule):
            namers.add(_reach(rule, _NAMES_DEAD_LETTER, root))
    return _Unread(frozenset(services), frozenset(takers), frozenset(namers))


def _roots_of(nodes: Sequence[ResourceNode]) -> Dict[str, Optional[str]]:
    """The id of the root above each node of the tree; None for one whose way
    up leaves the tree."""
    parents = {node.id: node.parent_id or None for node in nodes}
    return {node.id: root_of(node.id, parents) for node in nodes}


def _attention(
    node: ResourceNode, found: _Found, consumers_read: bool, targets_read: bool
) -> Optional[str]:
    """What a channel or a consumer needs looked at first; None for a node that
    is neither."""
    fields = node.extra_fields
    role = fields.get(ROLE_FIELD)
    if role not in (ROLE_CHANNEL, ROLE_CONSUMER):
        return None
    if fields.get(READ_STATUS_FIELD) == NOT_REPORTED:
        # Nothing of it was read, so nothing of it was judged.
        return NOT_REPORTED
    recorded = fields.get(CONSUMERS_RECORDED_FIELD)
    if (
        role == ROLE_CHANNEL
        and recorded in _JUDGED
        and not found.consumers.get(node.id)
        and node.id not in found.delivering
    ):
        if not consumers_read or fields.get(READ_STATUS_FIELD) != READ:
            # A listing that was not read may hold the consumer.
            return NOT_REPORTED
        return NO_CONSUMER if recorded == CONSUMERS_ALL else NO_CONSUMER_RECORDED
    if fields.get(DEAD_LETTER_FIELD) == NOTHING and node.id not in found.dead_letter_targets:
        if role == ROLE_CHANNEL and not targets_read:
            # A kind that was not read may name it as its dead-letter target.
            return NOT_REPORTED
        return NO_DEAD_LETTER
    return NOTHING


def _joined(names: Collection[str]) -> str:
    """The names as one field: each whole, no more than are kept, and the
    count of the rest (ADR 0067)."""
    return joined_within(sorted(names), MAX_FIELD_CHARS, most=MAX_NAMES)


def stamp_messaging(
    nodes: Sequence[ResourceNode],
    source: str,
    rules: MessagingRules,
    unread_types: Collection[str] = (),
    unread_scopes: Optional[Scopes] = None,
) -> MessagingStamp:
    """Connects the messaging resources of ``source``'s tree and says on each
    what it takes from, where it sends and what needs attention. ``unread_types``
    are the resource types the source could not list this run, and
    ``unread_scopes`` the ids of the roots each that was unread under some
    roots alone was unread under, as ``sync.unread_kinds.stated_unread`` gives
    them. Under a root where a kind that could take from a channel is unread,
    or a consumer was listed without its document, the channel is not said to
    have none, and where a kind that names dead-letter targets is, no channel is
    said to lack one. A channel whose every consumer is a resource of its own
    service looks only at that service's kinds; any other, at every kind."""
    messaging = [node for node in nodes if ROLE_FIELD in node.extra_fields]
    if not messaging:
        cover_messaging_fields(nodes)
        return MessagingStamp()
    lower = any(kind.key_case == "lower" for kind in rules.kinds(source))
    by_id = {node.id: node for node in nodes}
    found = _gather(messaging, by_id, _index(nodes, lower), _final_names(nodes))
    roots = _roots_of(nodes)
    unread = _unread(rules, source, messaging, unread_types, unread_scopes or {}, roots)
    attention = 0
    for node in messaging:
        fields: Dict[str, Any] = node.extra_fields
        root = roots.get(node.id)
        recorded = fields.get(CONSUMERS_RECORDED_FIELD)
        consumers_read = not (
            unread.takers_of(fields.get(SERVICE_FIELD), root)
            if recorded in _OWN_SERVICE
            else unread.any_taker(root)
        )
        for name, names in found.names.get(node.id, {}).items():
            fields[name] = _joined(names)
        taken = found.consumers.get(node.id)
        # A count is said only when it is the count: the channel was read whole
        # and so was every kind that could take from it. What was found while
        # something was not read is a lower bound, and is no count.
        if (
            fields.get(ROLE_FIELD) == ROLE_CHANNEL
            and fields.get(READ_STATUS_FIELD) == READ
            and consumers_read
            and (taken or recorded in _JUDGED)
        ):
            fields[CONSUMER_COUNT_FIELD] = len(taken or ())
        said = _attention(node, found, consumers_read, not unread.dead_letter_namer(root))
        if said is not None:
            fields[ATTENTION_FIELD] = said
            attention += said in (NO_CONSUMER, NO_CONSUMER_RECORDED, NO_DEAD_LETTER)
    for node in messaging:
        for name in WORKING_FIELDS:
            node.extra_fields.pop(name, None)
    cover_messaging_fields(nodes)
    return MessagingStamp(
        resources=sum(1 for node in messaging if KIND_FIELD in node.extra_fields),
        references=found.references,
        unmatched=found.unmatched,
        attention=attention,
    )
