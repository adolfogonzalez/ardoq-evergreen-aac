"""What Collibra's relations say of the assets of the tree (ADR 0073).

The connector reads tables, data sets and systems, and Collibra records most
of what joins them one level away: a table is in a schema that belongs to a
system, and lineage runs between columns. This module holds the relations
that were read, by what their type means, and answers two questions of them:
which system an asset of the tree is under, and which assets of the tree a
recorded flow runs between.

Nothing here asks Collibra anything. A relation is told by the ID of its
type, which the relations endpoint returns, and never by a name of the type,
which it does not.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.collibra_relation_rules import HEAD, RelationRule
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_object

# How many relations away an asset of the tree is looked for, and how many of
# the assets one step leads to are followed further: a catalogue that nests
# deeper, or wider, is counted as not placed instead of being walked forever.
MAX_STEPS = 8
MAX_HOLDERS = 50
MAX_ID_LENGTH = 100
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def uuid_of(value: object) -> Optional[str]:
    """A resource ID in lower case, or None for anything that is not the UUID
    Collibra documents: the only form of an ID a request is made with."""
    if not isinstance(value, str):
        return None
    lowered = value.strip().lower()
    return lowered if _UUID.fullmatch(lowered) else None


def resolve_rules(
    rules: Sequence[RelationRule], relation_types: Sequence[object]
) -> Tuple[Dict[str, RelationRule], List[str]]:
    """The rules by the resource ID of the relation type each names, and the
    types of ``rules`` that Collibra does not hold.

    A type is found by its ``publicId`` or by its ``id``, as the rule names it.
    Of two rules that name one type, the first is kept.
    """
    by_public: Dict[str, str] = {}
    held: Set[str] = set()
    for relation_type in relation_types:
        if not is_json_object(relation_type):
            continue
        type_id = uuid_of(relation_type.get("id"))
        if type_id is None:
            continue
        held.add(type_id)
        public_id = relation_type.get("publicId")
        if isinstance(public_id, str) and public_id:
            by_public.setdefault(public_id, type_id)
    resolved: Dict[str, RelationRule] = {}
    missing: List[str] = []
    for rule in rules:
        if rule.by_resource_id:
            type_id = rule.type_ref if rule.type_ref in held else None
        else:
            type_id = by_public.get(rule.type_ref)
        if type_id is None:
            missing.append(rule.type_ref)
        else:
            resolved.setdefault(type_id, rule)
    return resolved, missing


def _end(relation: Mapping[str, Any], name: str) -> Optional[str]:
    value = (relation.get(name) or EMPTY_OBJECT).get("id")
    if isinstance(value, str) and 0 < len(value) <= MAX_ID_LENGTH:
        return value
    return None


def ends_of(relation: object, type_id: str, rule: RelationRule) -> Optional[Tuple[str, str]]:
    """The two assets a relation of ``rule`` joins, the end the rule names
    first; None when the relation is not of the type ``type_id``, or lacks an
    end. The type is the relation's own ``type.id``: a server that answers
    with relations of another type gives none."""
    if not is_json_object(relation):
        return None
    stated = relation.get("type")
    if not is_json_object(stated) or uuid_of(stated.get("id")) != type_id:
        return None
    source, target = _end(relation, "source"), _end(relation, "target")
    if source is None or target is None or source == target:
        return None
    return (source, target) if rule.end == HEAD else (target, source)


@dataclass
class Relations:
    """The relations read, by what their type means.

    holders: asset -> the assets that contain it. element_holders: data
    element -> the tables and data sets it belongs to, kept only for the ends
    of a flow. flows: (sender, receiver).
    """

    holders: Dict[str, Set[str]] = field(default_factory=dict[str, Set[str]])
    element_holders: Dict[str, Set[str]] = field(default_factory=dict[str, Set[str]])
    flows: Set[Tuple[str, str]] = field(default_factory=set[Tuple[str, str]])

    def add_containment(self, holder: str, held: str) -> None:
        self.holders.setdefault(held, set()).add(holder)

    def add_element(self, holder: str, element: str) -> None:
        self.element_holders.setdefault(element, set()).add(holder)

    def _above(self, asset: str, elements: bool) -> Set[str]:
        found = self.holders.get(asset, set())
        if elements:
            found = found | self.element_holders.get(asset, set())
        return found

    def nearest(self, asset: str, wanted: FrozenSet[str], elements: bool = False) -> List[str]:
        """The assets of ``wanted`` nearest above ``asset``, sorted; the asset
        itself when it is one. Empty when none is within ``MAX_STEPS``, which
        also ends a ring. Of the assets one step leads to, the first
        ``MAX_HOLDERS`` by ID are followed further. With ``elements`` the way
        up also leads from a data element to the table or data set it belongs
        to."""
        if asset in wanted:
            return [asset]
        level: List[str] = [asset]
        for _ in range(MAX_STEPS):
            above = sorted({holder for held in level for holder in self._above(held, elements)})
            if not above:
                return []
            hits = [holder for holder in above if holder in wanted]
            if hits:
                return hits
            level = above[:MAX_HOLDERS]
        return []

    def flow_ends(self, tree: FrozenSet[str]) -> Set[str]:
        """The ends of the flows that are no asset of the tree: the data
        elements whose table or data set is still to be found."""
        return {end for flow in self.flows for end in flow if end not in tree}
