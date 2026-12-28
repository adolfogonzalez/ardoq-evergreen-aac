"""The CMDB first: what a configuration item and the resource discovered for it
say of each other (ADR 0045).

ServiceNow's configuration items name the cloud, VMware and Ansible resources
they are, by the identifiers Discovery records (ADR 0022). With
``feature.cmdb_first.enabled`` on, the trees of those sources are read before
any tree is pushed, so that:

- each configuration item that should be discovered says whether it was
  (``cmdb_status``), by which sources, what the discovered resource holds that
  the item does not, and where the two disagree;
- each discovered resource says whether the CMDB holds it, the item that does,
  what the item holds that the resource does not, and the same disagreements.

Nothing either side read is changed. What the other side holds is written to
fields of this module's own (``cmdb_enriched_fields``, ``cmdb_supplied_fields``),
never into the field the source's own value lives in: a tag the CMDB knows is
not a tag the resource carries. Which fields are compared, and where a
discovered resource holds each, is the map of data elements
(``ardoq_sync/cmdb_first/data_elements.json``), not this module.

One identifier names one thing. An identifier two configuration items claim,
or two resources of one source carry, matches nothing: each says so.
"""

import ipaddress
from dataclasses import dataclass
from typing import Dict, Generic, List, Mapping, Optional, Sequence, Set, Tuple, TypeVar

from ardoq_sync.cmdb_first.attributes import (
    CMDB_STAMPED_ATTRIBUTES,
)
from ardoq_sync.cmdb_first.elements import NAME_PLACE, DataElements, Enrichment
from ardoq_sync.csdm import INFRASTRUCTURE_CLASSES
from ardoq_sync.default_registries import (
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import SOURCES_BY_NAME, TRAIT_CMDB_NAMED, bound_first
from ardoq_sync.sync.runtime_resources import (
    ANSIBLE_PROVIDER,
    binding_names,
)
from ardoq_sync.utils.json_types import is_json_array, is_mapping
from ardoq_sync.utils.serial_numbers import serial_key
from ardoq_sync.utils.text import clipped_words

# The sources whose resources a configuration item names, and the provider
# token it names each one's by.
DISCOVERY_SOURCES: Tuple[str, ...] = bound_first(TRAIT_CMDB_NAMED)
_SOURCE_PROVIDERS: Mapping[str, str] = {
    source: SOURCES_BY_NAME[source].provider for source in DISCOVERY_SOURCES
}

STATUS_FIELD = "cmdb_status"
CI_NAME_FIELD = "cmdb_ci_name"
CI_CLASS_FIELD = "cmdb_ci_class"
DISCOVERED_BY_FIELD = "cmdb_discovered_by"
ENRICHED_FIELD = "cmdb_enriched_fields"
SUPPLIED_FIELD = "cmdb_supplied_fields"
DIFFERENCES_FIELD = "cmdb_differences"
DIFFERENCE_COUNT_FIELD = "cmdb_difference_count"

IN_CMDB = "In CMDB"
NOT_IN_CMDB = "Not in CMDB"
CMDB_ONLY = "CMDB only, not discovered"
SOURCE_NOT_READ = "Source not read this run"
NO_IDENTIFIER = "No identifier to match"
AMBIGUOUS = "More than one match"

MAX_DIFFERENCES = 20
MAX_VALUE_LENGTH = 80
_BINDINGS_FIELD = "runtime_bindings"
_SERIAL_FIELD = "serial_number"
_CLASS_FIELD = "sys_class_name"
_HOST_PREFIX = f"{ANSIBLE_PROVIDER}|"

T = TypeVar("T")
# A value read at a place: its text, and whether the place holds something that
# is no single value, such as a list. That is neither blank nor comparable.
Held = Tuple[Optional[str], bool]
_NOTHING: Held = (None, False)
_OPAQUE: Held = (None, True)


def _held(value: object, elements: DataElements) -> Held:
    if value is None:
        return _NOTHING
    if isinstance(value, bool):
        return ("true" if value else "false"), False
    if isinstance(value, int):
        return str(value), False
    if isinstance(value, float):
        # 1001.0 and "1001" are one cost centre.
        return (str(int(value)) if value.is_integer() else repr(value)), False
    if isinstance(value, str):
        return (None if elements.is_blank(value) else value.strip()), False
    return _OPAQUE


def value_at(node: ResourceNode, place: str, elements: DataElements) -> Held:
    """What ``node`` holds at ``place``: its name, a field, or a key of a field
    that is a mapping, such as ``tags.Environment``. A word the map lists as
    standing for no value is no value."""
    if place == NAME_PLACE:
        return _held(node.name, elements)
    current: object = node.extra_fields
    for part in place.split("."):
        if not is_mapping(current):
            return _NOTHING
        current = current.get(part)
    return _held(current, elements)


def _first(node: ResourceNode, enrich: Enrichment, elements: DataElements) -> Held:
    """The first value ``node`` holds at one of the rule's places."""
    for place in enrich.places:
        text, opaque = value_at(node, place, elements)
        if opaque:
            return _OPAQUE
        if text is not None and enrich.usable(text):
            return text, False
    return _NOTHING


def _clip(value: str) -> str:
    return clipped_words(value, MAX_VALUE_LENGTH)


def _host_label(name: str) -> Optional[Tuple[str, bool]]:
    """A host name's first label and whether the name is qualified; None for an
    address, whose first number names no host."""
    host = name.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    label, dot, _ = host.partition(".")
    return (label, bool(dot)) if label else None


class _Index(Generic[T]):
    """Things by the identifiers they are known by. Every claimant of an
    identifier is kept, so that an identifier two things claim is seen to name
    neither. A host is also found by its first label when it, or the name asked
    for, is written without a domain."""

    def __init__(self) -> None:
        self._by_key: Dict[str, List[T]] = {}
        self._by_serial: Dict[str, List[T]] = {}
        self._hosts: Dict[str, List[Tuple[str, bool, T]]] = {}

    @staticmethod
    def _claim(claims: List[T], value: T) -> None:
        if not any(held is value for held in claims):
            claims.append(value)

    def add(self, keys: Sequence[str], serial: Optional[str], value: T) -> None:
        for key in keys:
            self._claim(self._by_key.setdefault(key, []), value)
            label = _host_label(key[len(_HOST_PREFIX) :]) if key.startswith(_HOST_PREFIX) else None
            if label is not None:
                self._hosts.setdefault(label[0], []).append((key, label[1], value))
        if serial is not None:
            self._claim(self._by_serial.setdefault(serial, []), value)

    def find(self, key: str) -> Tuple[T, ...]:
        """Every claimant of ``key``; of a host name with none, every claimant of
        the same first label where one of the two names has no domain."""
        exact = self._by_key.get(key)
        if exact:
            return tuple(exact)
        label = _host_label(key[len(_HOST_PREFIX) :]) if key.startswith(_HOST_PREFIX) else None
        if label is None:
            return ()
        found: List[T] = []
        for _, qualified, value in self._hosts.get(label[0], ()):
            if not (qualified and label[1]):
                self._claim(found, value)
        return tuple(found)

    def by_serial(self, serial: Optional[str]) -> Tuple[T, ...]:
        return tuple(self._by_serial.get(serial, ())) if serial is not None else ()

    def claimants(self, keys: Sequence[str], serial: Optional[str]) -> Tuple[T, ...]:
        """Every distinct thing known by one of ``keys`` or by ``serial``."""
        found: List[T] = []
        for key in keys:
            for value in self.find(key):
                self._claim(found, value)
        for value in self.by_serial(serial):
            self._claim(found, value)
        return tuple(found)


class Discovered(_Index[ResourceNode]):
    """The resources of the discovery sources read whole ahead of this run's
    pushes, by the names a configuration item's runtime bindings give them."""

    def __init__(self) -> None:
        super().__init__()
        self._providers: Set[str] = set()

    @property
    def providers(self) -> Set[str]:
        """The providers whose tree was read whole this run."""
        return self._providers

    def add_tree(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Indexes a discovery source's tree; any other source is ignored."""
        provider = _SOURCE_PROVIDERS.get(source)
        if provider is None:
            return
        self._providers.add(provider)
        for node in nodes:
            names, serial = binding_names(source, node)
            self.add(names, serial, node)


@dataclass(frozen=True, eq=False)
class CmdbItem:
    """What a configuration item said of itself: its name, class, the identifiers
    it names resources by, the value of each compared element it holds, and the
    elements it holds as something that is no single value."""

    name: str
    class_name: str
    keys: Tuple[str, ...]
    serial: Optional[str]
    values: Mapping[str, str]
    opaque: Tuple[str, ...]

    @classmethod
    def of(cls, node: ResourceNode, elements: DataElements) -> "CmdbItem":
        values: Dict[str, str] = {}
        opaque: List[str] = []
        for element, enrich in elements.enriched:
            text, is_opaque = value_at(node, enrich.field, elements)
            if is_opaque:
                opaque.append(element.name)
            elif text is not None and enrich.usable(text):
                values[element.name] = text
        bindings: object = node.extra_fields.get(_BINDINGS_FIELD)
        keys = tuple(
            dict.fromkeys(
                str(binding).strip().lower()
                for binding in (bindings if is_json_array(bindings) else ())
                if str(binding).partition("|")[2].strip()
            )
        )
        return cls(
            node.name,
            str(node.extra_fields.get(_CLASS_FIELD) or node.resource_type),
            keys,
            serial_key(node.extra_fields.get(_SERIAL_FIELD)),
            values,
            tuple(opaque),
        )


@dataclass(frozen=True)
class Comparison:
    """A configuration item beside the resource discovered for it: the elements
    only the resource holds, those only the item holds, each with its value, and
    where they differ."""

    from_resource: Tuple[Tuple[str, str], ...]
    from_item: Tuple[Tuple[str, str], ...]
    differences: Tuple[str, ...]


def compare(item: CmdbItem, resource: ResourceNode, elements: DataElements) -> Comparison:
    """What ``item`` and ``resource`` say of each element the map compares."""
    from_resource: List[Tuple[str, str]] = []
    from_item: List[Tuple[str, str]] = []
    differences: List[str] = []
    for element, enrich in elements.enriched:
        held = item.values.get(element.name)
        found, opaque = _first(resource, enrich, elements)
        if opaque or element.name in item.opaque:
            continue
        if held is not None and found is not None:
            if enrich.compare and not enrich.agree(held, found):
                differences.append(
                    f"{element.name}: CMDB '{_clip(held)}', {resource.source} '{_clip(found)}'"
                )
        elif not enrich.offer:
            continue
        elif found is not None:
            from_resource.append((element.name, found))
        elif held is not None:
            from_item.append((element.name, held))
    return Comparison(tuple(from_resource), tuple(from_item), tuple(differences))


def _say_differences(fields: Dict[str, object], differences: Sequence[str]) -> None:
    fields[DIFFERENCE_COUNT_FIELD] = len(differences)
    if differences:
        fields[DIFFERENCES_FIELD] = list(differences[:MAX_DIFFERENCES])


class CmdbRecords(_Index[CmdbItem]):
    """The configuration items of this run's ServiceNow tree, by the names their
    runtime bindings give the resources they are, and by serial number.
    ``whole`` is False when ServiceNow held items back: a resource none of these
    names may then be one of the others, so it is no item's only as far as this
    run knows. Those are kept in ``unsettled``, for the run to say nothing of."""

    def __init__(self, whole: bool = True) -> None:
        super().__init__()
        self.whole = whole
        self.unsettled: List[ResourceNode] = []

    def shared(self, item: CmdbItem) -> bool:
        """Whether another item claims an identifier ``item`` names."""
        return any(
            len(claims) > 1
            for claims in (*(self.find(key) for key in item.keys), self.by_serial(item.serial))
        )


def _resources_for(
    item: CmdbItem, discovered: Discovered
) -> Tuple[Tuple[ResourceNode, ...], bool, bool]:
    """The resources ``item`` names, one for each identifier that names exactly
    one; whether an identifier names more than one; and whether a source it
    names was not read whole this run."""
    found: List[ResourceNode] = []
    ambiguous = False
    unread = False

    def take(claims: Tuple[ResourceNode, ...]) -> bool:
        if len(claims) == 1 and not any(held is claims[0] for held in found):
            found.append(claims[0])
        return len(claims) > 1

    for key in item.keys:
        if key.partition("|")[0] not in discovered.providers:
            unread = True
        elif take(discovered.find(key)):
            ambiguous = True
    if item.serial is not None:
        if ANSIBLE_PROVIDER in discovered.providers:
            ambiguous = take(discovered.by_serial(item.serial)) or ambiguous
        elif not item.keys:
            # Named by its serial number alone, it is a host only Ansible would know.
            unread = True
    return tuple(found), ambiguous, unread


def stamp_cmdb_items(
    nodes: Sequence[ResourceNode],
    discovered: Discovered,
    elements: DataElements,
    whole: bool = True,
) -> CmdbRecords:
    """Says on each configuration item that names a resource, or is of a class
    Discovery fills, whether this run discovered it and by which sources; lists
    what the discovered resources hold that the item does not; and lists where
    they disagree. No field the item was read with is changed. An item says
    ``CMDB only, not discovered`` only when every source it names was read
    whole. Returns the items, for the discovered resources to be judged against
    in their turn; ``whole`` says whether ServiceNow gave every one it holds."""
    records = CmdbRecords(whole)
    eligible: List[Tuple[ResourceNode, CmdbItem]] = []
    for node in nodes:
        item = CmdbItem.of(node, elements)
        named = bool(item.keys) or item.serial is not None
        if not named and node.extra_fields.get(_CLASS_FIELD) not in INFRASTRUCTURE_CLASSES:
            continue
        records.add(item.keys, item.serial, item)
        eligible.append((node, item))
    for node, item in eligible:
        fields = node.extra_fields
        if not item.keys and item.serial is None:
            fields[STATUS_FIELD] = NO_IDENTIFIER
            continue
        if records.shared(item):
            fields[STATUS_FIELD] = AMBIGUOUS
            continue
        resources, ambiguous, unread = _resources_for(item, discovered)
        if not resources:
            fields[STATUS_FIELD] = (
                AMBIGUOUS if ambiguous else SOURCE_NOT_READ if unread else CMDB_ONLY
            )
            continue
        fields[STATUS_FIELD] = IN_CMDB
        fields[DISCOVERED_BY_FIELD] = ", ".join(
            dict.fromkeys(resource.source for resource in resources)
        )
        offered: Dict[str, str] = {}
        differences: List[str] = []
        for resource in resources:
            comparison = compare(item, resource, elements)
            for element, value in comparison.from_resource:
                offered.setdefault(element, f"{element}: {_clip(value)} ({resource.source})")
            differences.extend(comparison.differences)
        if offered:
            fields[ENRICHED_FIELD] = list(offered.values())
        _say_differences(fields, differences)
    return records


def stamp_discovered(
    source: str, nodes: Sequence[ResourceNode], records: CmdbRecords, elements: DataElements
) -> int:
    """Says on each resource of a discovery source's tree whether the CMDB holds
    it and which item does; lists what the item holds that the resource does
    not; and lists where the two disagree. No field the resource was read with
    is changed. Nothing is said on a node that is no resource, such as a region,
    or of another source, nor on a resource no item names while ServiceNow held
    items back. Returns how many resources the CMDB holds."""
    if source not in DISCOVERY_SOURCES:
        return 0
    tree: _Index[ResourceNode] = _Index()
    resources: List[Tuple[ResourceNode, Tuple[str, ...], Optional[str]]] = []
    for node in nodes:
        names, serial = binding_names(source, node)
        if names or serial is not None:
            tree.add(names, serial, node)
            resources.append((node, names, serial))
    held = 0
    for node, names, serial in resources:
        fields = node.extra_fields
        items = records.claimants(names, serial)
        if not items:
            if records.whole:
                fields[STATUS_FIELD] = NOT_IN_CMDB
            else:
                records.unsettled.append(node)
            continue
        item = items[0]
        if (
            len(items) > 1
            or records.shared(item)
            or len(tree.claimants(item.keys, item.serial)) > 1
        ):
            # Two items claim it, or the item's identifier is on two resources.
            fields[STATUS_FIELD] = AMBIGUOUS
            continue
        held += 1
        fields[STATUS_FIELD] = IN_CMDB
        fields[CI_NAME_FIELD] = item.name
        fields[CI_CLASS_FIELD] = item.class_name
        comparison = compare(item, node, elements)
        if comparison.from_item:
            fields[SUPPLIED_FIELD] = [
                f"{element}: {_clip(value)}" for element, value in comparison.from_item
            ]
        _say_differences(fields, comparison.differences)
    return held


def clear_stamps(nodes: Sequence[ResourceNode]) -> None:
    """Takes this module's fields off ``nodes``: a comparison that stopped part
    way says nothing, on any node."""
    for node in nodes:
        for name in CMDB_STAMPED_ATTRIBUTES:
            node.extra_fields.pop(name, None)


def keep_unsettled(nodes: Sequence[ResourceNode]) -> None:
    """Marks the fields this module stamps as unknown this run on each node, so
    that the mapper keeps what Ardoq holds for them rather than empty them: a
    run that could not compare has no value for them, not an empty one."""
    for node in nodes:
        held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
        known = {str(name) for name in held} if is_json_array(held) else set[str]()
        node.extra_fields[UNSETTLED_POSTURE_FIELDS] = sorted(known | set(CMDB_STAMPED_ATTRIBUTES))
