"""Clustering and stable enterprise IDs for identity resolution.

Pure functions over the records that matter in a run: every record a candidate
touches, and every record that shares its enterprise ID with another. Records
outside that set keep their ID, or have one minted the same way in SQL, so they
never reach the driver.

Candidates are applied in a fixed order with a union-find. A candidate is
skipped when applying it would place a steward-excluded pair in one entity,
directly or through other records, or two records of one source system in one
entity. The result therefore does not depend on the order rows were read in.

IDs then follow claims. Each existing ID goes to exactly one of the entities
holding it: the one with the ID's anchor (the record whose key minted it), or
else the one with the least member key. An entity keeps the least ID it was
given and retires the others (MERGE). An entity given none mints one from its
least member key (SPLIT when its records left an ID another entity kept), so a
record separated after a false merge gets back the ID it had before.
"""

import hashlib
from dataclasses import dataclass, field
from typing import (
    AbstractSet,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Set,
    Tuple,
)

from ardoq_sync.utils.exceptions import ValidationError

ID_PREFIX = "ENT-"
ID_DIGEST_HEX = 16
# Minting tries the plain key, then "<key>#1" onwards, when an ID is taken.
MAX_MINT_SEQUENCE = 8

SINGLETON_RULE = "SINGLETON"
ACCEPTED = "ACCEPTED"
SKIPPED_EXCLUSION = "SKIPPED_EXCLUSION"
SKIPPED_SOURCE_CONFLICT = "SKIPPED_SOURCE_CONFLICT"

MERGE = "MERGE"
SPLIT = "SPLIT"
# Why records left an entity, recorded as a SPLIT event's reason_rule.
STEWARD_EXCLUSION = "STEWARD_EXCLUSION"
SOURCE_CONFLICT = "SOURCE_CONFLICT"
KEY_REMOVED = "KEY_REMOVED"

CandidateKey = Tuple[str, str, str]


class MintExhausted(ValidationError):
    """Every ID of a key's minting sequence is taken; the run must not guess one."""


def node_id(source_system: str, source_record_id: str) -> str:
    """A record's key. Source names hold no colon, so the first colon splits it."""
    return f"{source_system}:{source_record_id}"


def split_node_id(node: str) -> Tuple[str, str]:
    source_system, _, record_id = node.partition(":")
    return source_system, record_id


def mint_enterprise_id(node: str, sequence: int = 0) -> str:
    """``ENT-`` and 16 hex digits of the SHA-256 of the key (``<key>#<n>`` after the
    first). The SQL that mints singletons computes the same for ``sequence`` 0."""
    text = node if sequence == 0 else f"{node}#{sequence}"
    return ID_PREFIX + hashlib.sha256(text.encode("utf-8")).hexdigest()[:ID_DIGEST_HEX]


def _minting_sequence(node: str) -> Tuple[str, ...]:
    return tuple(mint_enterprise_id(node, n) for n in range(MAX_MINT_SEQUENCE + 1))


@dataclass(frozen=True)
class Candidate:
    node_a: str
    node_b: str
    rule: str
    score: float = 1.0

    @property
    def key(self) -> CandidateKey:
        return self.node_a, self.node_b, self.rule


@dataclass(frozen=True)
class Assignment:
    node: str
    enterprise_id: str
    match_rule: str


@dataclass(frozen=True)
class IdentityEvent:
    event_type: str
    retired_enterprise_id: str
    surviving_enterprise_id: str
    reason_rule: str


@dataclass
class Resolution:
    assignments: List[Assignment] = field(default_factory=list[Assignment])
    events: List[IdentityEvent] = field(default_factory=list[IdentityEvent])
    outcomes: Dict[CandidateKey, str] = field(default_factory=dict[CandidateKey, str])
    minted: Set[str] = field(default_factory=set[str])
    # Minted for a component none of whose records held an ID before. Such an ID
    # may be no ID the history names; a split side, whose records held one, may
    # restore its own earlier ID, which history names as retired.
    fresh_minted: Set[str] = field(default_factory=set[str])
    # After a split: (an ID a record's key mints and no entity holds, the entity the
    # record is in now, its rule). Where history names such an ID as retired, its
    # last merge may point at the side the record did not go with.
    reanchors: List[Tuple[str, str, str]] = field(default_factory=list[Tuple[str, str, str]])
    entities: int = 0

    def count(self, event_type: str) -> int:
        return sum(1 for event in self.events if event.event_type == event_type)


class _UnionFind:
    """Components of records, each with its members, its source systems and the
    records a steward excluded from any member. Iterative: no recursion limit."""

    def __init__(self, nodes: Iterable[str], exclusions: Mapping[str, Set[str]]) -> None:
        self._parent: Dict[str, str] = {}
        self._members: Dict[str, Set[str]] = {}
        self._sources: Dict[str, Set[str]] = {}
        self._excluded: Dict[str, Set[str]] = {}
        for node in nodes:
            self._parent[node] = node
            self._members[node] = {node}
            self._sources[node] = {split_node_id(node)[0]}
            self._excluded[node] = set(exclusions.get(node, ()))

    def find(self, node: str) -> str:
        parent = self._parent
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(self, a: str, b: str) -> Optional[str]:
        """Joins the components of ``a`` and ``b``; returns why it refused, if it did."""
        root_a, root_b = self.find(a), self.find(b)
        if root_a == root_b:
            return None
        if not self._excluded[root_a].isdisjoint(self._members[root_b]):
            return SKIPPED_EXCLUSION
        if not self._sources[root_a].isdisjoint(self._sources[root_b]):
            return SKIPPED_SOURCE_CONFLICT
        if len(self._members[root_a]) < len(self._members[root_b]):
            root_a, root_b = root_b, root_a
        self._parent[root_b] = root_a
        for table in (self._members, self._sources, self._excluded):
            table[root_a] |= table.pop(root_b)
        return None

    def components(self) -> List[List[str]]:
        """Members of each component, sorted, in order of their least member."""
        return sorted(sorted(members) for members in self._members.values())


def _exclusion_partners(exclusions: Iterable[Tuple[str, str]]) -> Dict[str, Set[str]]:
    partners: Dict[str, Set[str]] = {}
    for a, b in exclusions:
        if a != b:
            partners.setdefault(a, set()).add(b)
            partners.setdefault(b, set()).add(a)
    return partners


def _anchor_holder(
    enterprise_id: str, claimants: List[int], components: List[List[str]]
) -> Optional[int]:
    for index in claimants:
        if any(enterprise_id in _minting_sequence(n) for n in components[index]):
            return index
    return None


def _split_reason(
    component: List[str],
    other: List[str],
    partners: Mapping[str, Set[str]],
    conflicts: Iterable[Tuple[str, str]],
) -> str:
    members = set(other)
    if any(not partners.get(n, set()).isdisjoint(members) for n in component):
        return STEWARD_EXCLUSION
    mine = set(component)
    for a, b in conflicts:
        if (a in mine and b in members) or (b in mine and a in members):
            return SOURCE_CONFLICT
    return KEY_REMOVED


def _held_ids(members: Iterable[str], existing: Mapping[str, Optional[str]]) -> Set[str]:
    ids: Set[str] = set()
    for n in members:
        current = existing.get(n)
        if current is not None:
            ids.add(current)
    return ids


def _winner(enterprise_id: str, claimants: List[int], components: List[List[str]]) -> int:
    """The one entity that keeps a contested ID: its anchor's, else the least key's."""
    if len(claimants) == 1:
        return claimants[0]
    anchor = _anchor_holder(enterprise_id, claimants, components)
    if anchor is not None:
        return anchor
    return min(claimants, key=lambda i: components[i][0])


def _mint(node: str, unavailable: AbstractSet[str]) -> str:
    for candidate in _minting_sequence(node):
        if candidate not in unavailable:
            return candidate
    raise MintExhausted(f"Every ID minted from {node} is taken.")


def resolve_identities(
    candidates: Iterable[Candidate],
    exclusions: Iterable[Tuple[str, str]],
    existing: Mapping[str, Optional[str]],
    priorities: Mapping[str, int],
    reserved: AbstractSet[str] = frozenset(),
) -> Resolution:
    """Assigns an enterprise ID to every record of ``existing`` (record key to its
    current ID, or None) and every record a candidate names.

    ``priorities`` gives each enabled rule its order (1 first). ``reserved`` holds
    IDs that records outside this set hold, which minting must avoid.
    """
    ordered = sorted(
        candidates, key=lambda c: (priorities[c.rule], -c.score, c.node_a, c.node_b, c.rule)
    )
    nodes = set(existing) | {n for c in ordered for n in (c.node_a, c.node_b)}
    partners = _exclusion_partners(exclusions)
    graph = _UnionFind(nodes, partners)
    resolution = Resolution()
    conflicts: List[Tuple[str, str]] = []
    best_rule: Dict[str, str] = {}
    for candidate in ordered:
        refused = graph.union(candidate.node_a, candidate.node_b)
        resolution.outcomes[candidate.key] = refused or ACCEPTED
        if refused == SKIPPED_SOURCE_CONFLICT:
            conflicts.append((candidate.node_a, candidate.node_b))
        if refused is None:
            for n in (candidate.node_a, candidate.node_b):
                # Candidates are in priority order, so the first rule is the best.
                best_rule.setdefault(n, candidate.rule)

    components = graph.components()
    resolution.entities = len(components)
    held: Dict[str, List[int]] = {}
    for index, members in enumerate(components):
        for current in sorted(_held_ids(members, existing)):
            held.setdefault(current, []).append(index)

    won: Dict[int, List[str]] = {}
    winner: Dict[str, int] = {}
    for enterprise_id, claimants in sorted(held.items()):
        chosen = _winner(enterprise_id, claimants, components)
        winner[enterprise_id] = chosen
        won.setdefault(chosen, []).append(enterprise_id)

    final: Dict[int, str] = {i: min(ids) for i, ids in won.items()}
    unavailable = set(held) | set(final.values()) | set(reserved)
    for index, members in enumerate(components):
        if index not in final:
            final[index] = _mint(members[0], unavailable)
            unavailable.add(final[index])
            resolution.minted.add(final[index])
            if all(existing.get(member) is None for member in members):
                resolution.fresh_minted.add(final[index])

    rules: Dict[int, str] = {}
    parted: Set[int] = set()
    for index, members in enumerate(components):
        surviving = final[index]
        merge_rule = min(
            (best_rule[n] for n in members if n in best_rule),
            key=lambda rule: priorities[rule],
            default=SINGLETON_RULE,
        )
        rules[index] = merge_rule
        for retired in won.get(index, []):
            if retired != surviving:
                resolution.events.append(IdentityEvent(MERGE, retired, surviving, merge_rule))
        for left in sorted(_held_ids(members, existing) - set(won.get(index, []))):
            reason = _split_reason(members, components[winner[left]], partners, conflicts)
            resolution.events.append(IdentityEvent(SPLIT, left, surviving, reason))
            parted.update((index, winner[left]))
        for n in members:
            resolution.assignments.append(
                Assignment(n, surviving, best_rule.get(n, SINGLETON_RULE))
            )
    # Both sides of a split: a record's earlier ID, retired into an entity that has
    # now parted, must follow the record and not the entity its last merge named.
    kept = set(final.values())
    for index in sorted(parted):
        for n in components[index]:
            for own in _minting_sequence(n):
                if own not in kept:
                    resolution.reanchors.append((own, final[index], rules[index]))
    resolution.reanchors.sort()
    resolution.assignments.sort(key=lambda a: a.node)
    resolution.events.sort(
        key=lambda e: (e.event_type, e.retired_enterprise_id, e.surviving_enterprise_id)
    )
    return resolution
