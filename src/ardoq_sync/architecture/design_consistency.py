"""The architects' designs against what runs (ADR 0065).

A design element is a Lucidchart shape at a C4 level. It names what it designs in
one of two ways: by the dog-tag of an application or a technology product, or by
a binding to one discovered resource, as a deployment node of the architecture
repository binds one. This module compares the elements of one run's design tree
with what the run's running sources hold:

- designed, not running: a dog-tag key no running record carries, or a binding
  the drift engine reports as phantom;
- running, not designed: a key running records carry that no element names;
- relationships that differ: two keys joined by a line in the design and by no
  connection in the running estate, or the other way round, for keys that are
  both designed and running.

A relationship is compared without its direction: the sources do not agree on
which end a connection starts at. When a running source of the run was not read
whole, nothing is called not running: what is not known is not observable. A
source that could not list a kind of resource, under every root or some (ADR
0060), was not read whole: the comparison names the kinds not read, and what the
source kept of them from an earlier read is not taken as running.

The comparison is a pure function of its arguments. Bindings are judged by the
drift engine itself (``sync.posture.drift_postures``), whose statuses are passed
in, so one engine decides what a binding to a resource means.
"""

import hashlib
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.lucid_design_attributes import (
    BINDING_PROVIDER_FIELD,
    BINDING_RESOURCE_FIELD,
    COMPARED_IN_PART,
    COMPARED_WHOLE,
    COMPARISON_FAILED,
    COMPARISON_STATUS_FIELD,
    CONSISTENCY_NODE_ID,
    CONSISTENCY_NODE_NAME,
    CONSISTENCY_TYPE,
    DESIGN_RESOURCE_TYPES,
    DESIGNED_NOT_RUNNING,
    ELEMENTS_COMPARED_FIELD,
    FINDING_COUNTERPART_FIELD,
    FINDING_DETAIL_FIELD,
    FINDING_KIND_FIELD,
    FINDING_KINDS,
    FINDING_SUBJECT_FIELD,
    FINDING_TYPE,
    NO_KEY,
    NOT_OBSERVABLE,
    NOT_RUNNING,
    RELATIONSHIP_NOT_DESIGNED,
    RELATIONSHIP_NOT_RUNNING,
    RUNNING,
    RUNNING_COUNT_FIELD,
    RUNNING_NOT_DESIGNED,
    RUNNING_STATUS_FIELD,
    SOURCE,
    TOTAL_FIELDS,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.dog_tag import (
    APM_PATTERN,
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_RAW_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.text import words_within

# The differences of one kind listed as records; the totals count them all.
MAX_FINDINGS_PER_KIND = 500
MAX_NAMES_LISTED = 3
MAX_NAMES_TEXT = 1024
# A finding's name; its subject and counterpart stand whole in their fields.
MAX_NAME = 250
_DESIGN_TYPES: FrozenSet[str] = frozenset(DESIGN_RESOURCE_TYPES.values())
_FINDING_ID_HEX = 32
# What the drift engine calls a binding with no discovered resource, and one whose
# provider was not read (sync.posture).
DRIFT_PHANTOM = "Phantom"
DRIFT_NOT_OBSERVABLE = "Not Observable"

Pair = Tuple[str, str]


def is_design_element(node: ResourceNode) -> bool:
    return node.source == SOURCE and node.resource_type in _DESIGN_TYPES


def keys_of(fields: Mapping[str, Any]) -> Tuple[str, ...]:
    """Every dog-tag key ``fields`` carry, the application keys first."""
    found: List[str] = []
    for primary, every in (
        (DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD),
        (DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD),
    ):
        listed = fields.get(every)
        values = listed if is_json_array(listed) else [fields.get(primary)]
        found.extend(value for value in values if isinstance(value, str) and value)
    return tuple(dict.fromkeys(found))


def primary_key(fields: Mapping[str, Any]) -> Optional[str]:
    """The one key a record's relationships are compared under: its first
    application key, or its first product key when it names no application."""
    keys = keys_of(fields)
    return keys[0] if keys else None


def binding_of(node: ResourceNode) -> Optional[Tuple[str, str]]:
    """The provider and resource ID a design element is bound to, if it is."""
    provider = node.extra_fields.get(BINDING_PROVIDER_FIELD)
    resource_id = node.extra_fields.get(BINDING_RESOURCE_FIELD)
    if isinstance(provider, str) and provider and isinstance(resource_id, str) and resource_id:
        return provider, resource_id
    return None


def pair(first: str, second: str) -> Pair:
    return (first, second) if first <= second else (second, first)


@dataclass
class RunningEstate:
    """What the running sources of one run hold, by dog-tag key.

    ``missing`` names the running sources of the run that were not read;
    ``held_back``, those whose read the run holds back as one that may be
    partial, as a deletion breaker or an empty read it could not confirm does;
    ``unanswered``, those whose orphans the aligner withheld at an earlier push,
    a word no run has answered since; ``unread``, by source, the kinds of
    resource a source that was read could not list. While any names one,
    nothing is called not running.
    """

    counts: Dict[str, int] = field(default_factory=dict[str, int])
    names: Dict[str, str] = field(default_factory=dict[str, str])
    relationships: Set[Pair] = field(default_factory=set[Pair])
    missing: Tuple[str, ...] = ()
    held_back: Tuple[str, ...] = ()
    unanswered: Tuple[str, ...] = ()
    unread: Dict[str, Tuple[str, ...]] = field(default_factory=dict[str, Tuple[str, ...]])

    @property
    def whole(self) -> bool:
        return not (self.missing or self.held_back or self.unanswered or self.unread)


DESIGN_HELD_BACK = "the read of the designs was held back and may be partial"


@dataclass(frozen=True)
class Finding:
    """One difference between the design and the running estate."""

    kind: str
    subject: str
    counterpart: str = ""
    detail: str = ""
    key: str = ""
    # What tells two differences of one subject and counterpart apart: the
    # provider of a binding.
    scope: str = ""


@dataclass
class Comparison:
    """Each design element's status and count, the differences listed, and how many
    of each kind there are in all."""

    statuses: Dict[str, Tuple[str, int]] = field(default_factory=dict[str, Tuple[str, int]])
    findings: List[Finding] = field(default_factory=list[Finding])
    totals: Dict[str, int] = field(default_factory=dict[str, int])
    whole: bool = True
    missing: Tuple[str, ...] = ()
    held_back: Tuple[str, ...] = ()
    unanswered: Tuple[str, ...] = ()
    unread: Dict[str, Tuple[str, ...]] = field(default_factory=dict[str, Tuple[str, ...]])
    # What else the reader of the summary is told, such as documents left out.
    notes: Tuple[str, ...] = ()
    _seen: Set[str] = field(default_factory=set[str], repr=False)

    def add(self, finding: Finding) -> None:
        """Counts ``finding`` and lists it while its kind has room. The same
        difference found twice, as from one element drawn on two pages, is one."""
        identity = _finding_id(finding)
        if identity in self._seen:
            return
        self._seen.add(identity)
        total = self.totals.get(finding.kind, 0) + 1
        self.totals[finding.kind] = total
        if total <= MAX_FINDINGS_PER_KIND:
            self.findings.append(finding)

    def summary(self) -> str:
        parts = [f"{self.totals.get(kind, 0)} {kind.lower()}" for kind in FINDING_KINDS]
        if self.missing:
            parts.append("not read this run: " + ", ".join(self.missing))
        if self.held_back:
            parts.append(
                "held back this run as a read that may be partial: " + ", ".join(self.held_back)
            )
        if self.unanswered:
            parts.append(
                "withheld at an earlier push and not answered: " + ", ".join(self.unanswered)
            )
        for source in sorted(self.unread):
            parts.append(f"{source} kinds not read this run: {_names(self.unread[source])}")
        parts.extend(self.notes)
        return "; ".join(parts)


def _names(names: Sequence[str]) -> str:
    """Up to ``MAX_NAMES_LISTED`` of ``names``, sorted and each whole, and the
    count of the rest."""
    return joined_within(sorted(set(names)), MAX_NAMES_TEXT, most=MAX_NAMES_LISTED)


def _bound_status(drift_status: Optional[str]) -> Tuple[str, int]:
    if drift_status is None or drift_status == DRIFT_NOT_OBSERVABLE:
        return NOT_OBSERVABLE, 0
    if drift_status == DRIFT_PHANTOM:
        return NOT_RUNNING, 0
    # In sync, or drifted in its configuration: the resource is there.
    return RUNNING, 1


def compare(
    design: Sequence[ResourceNode],
    running: RunningEstate,
    bound: Optional[Mapping[str, str]] = None,
    design_whole: bool = True,
) -> Comparison:
    """``design``'s elements against ``running``. ``bound`` is the drift engine's
    status of each bound element, by node ID. With ``design_whole`` false the
    read of the designs may lack some of them: the comparison is in part, and
    nothing is said to run without a design, since its design may only not
    have been read. What the elements that were read prove is still listed."""
    bound = bound or {}
    result = Comparison(
        whole=running.whole and design_whole,
        missing=running.missing,
        held_back=running.held_back,
        unanswered=running.unanswered,
        unread=dict(running.unread),
        notes=() if design_whole else (DESIGN_HELD_BACK,),
    )
    elements = sorted((node for node in design if is_design_element(node)), key=lambda n: n.id)
    designed: Dict[str, List[str]] = {}
    primary: Dict[str, str] = {}
    # The keys an element names that is not itself bound to a resource that is
    # there: a key every element of which is bound and running is running.
    unaccounted: Set[str] = set()
    for node in elements:
        binding = binding_of(node)
        keys = keys_of(node.extra_fields)
        for key in keys:
            designed.setdefault(key, []).append(node.name)
        if keys:
            primary[node.id] = keys[0]
        if binding is not None:
            status, count = _bound_status(bound.get(node.id))
            if status == NOT_RUNNING:
                result.add(
                    Finding(
                        DESIGNED_NOT_RUNNING,
                        node.name,
                        binding[1],
                        f"No {binding[0]} resource of this run has the ID the shape is bound to.",
                        keys[0] if keys else "",
                        binding[0],
                    )
                )
            if status != RUNNING:
                unaccounted.update(keys)
        elif keys:
            unaccounted.update(keys)
            count = sum(running.counts.get(key, 0) for key in keys)
            status = RUNNING if count else (NOT_RUNNING if running.whole else NOT_OBSERVABLE)
        else:
            status, count = NO_KEY, 0
        result.statuses[node.id] = (status, count)

    for key in sorted(designed):
        if running.whole and not running.counts.get(key) and key in unaccounted:
            result.add(
                Finding(
                    DESIGNED_NOT_RUNNING,
                    key,
                    _names(designed[key]),
                    "No record of a running source carries this key.",
                    key,
                )
            )
    for key in sorted(running.counts):
        if design_whole and key not in designed:
            result.add(
                Finding(
                    RUNNING_NOT_DESIGNED,
                    key,
                    running.names.get(key, ""),
                    f"{running.counts[key]} running record(s) carry this key; no design "
                    "element names it.",
                    key,
                )
            )

    drawn: Set[Pair] = set()
    for node in elements:
        start = primary.get(node.id)
        for target in node.connections:
            end = primary.get(target)
            if start and end and start != end:
                drawn.add(pair(start, end))
    # A relationship is compared between keys a running record carries: a key
    # that only a bound element vouches for has no connection to compare with.
    both = {key for key in designed if running.counts.get(key)}

    def comparable(joined: Pair) -> bool:
        return joined[0] in both and joined[1] in both

    if running.whole:
        for first, second in sorted(filter(comparable, drawn - running.relationships)):
            result.add(
                Finding(
                    RELATIONSHIP_NOT_RUNNING,
                    first,
                    second,
                    "The design joins the two; no connection of a running source does.",
                    first,
                )
            )
    undrawn = running.relationships - drawn if design_whole else set[Pair]()
    for first, second in sorted(filter(comparable, undrawn)):
        result.add(
            Finding(
                RELATIONSHIP_NOT_DESIGNED,
                first,
                second,
                "A running source connects the two; no line of the design does.",
                first,
            )
        )
    return result


def _finding_id(finding: Finding) -> str:
    parts = [finding.kind, finding.subject, finding.counterpart, finding.key]
    if finding.scope:
        parts.append(finding.scope)
    text = "\x1f".join(parts)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:_FINDING_ID_HEX]
    return f"lucidchart-design-finding-{digest}"


def _key_fields(key: str) -> Dict[str, Any]:
    if not key:
        return {}
    if APM_PATTERN.match(key):
        return {DOG_TAG_RAW_FIELD: key, DOG_TAG_APM_FIELD: key, DOG_TAG_APM_ALL_FIELD: [key]}
    return {DOG_TAG_RAW_FIELD: key, DOG_TAG_TRMP_FIELD: key, DOG_TAG_TRMP_ALL_FIELD: [key]}


def _finding_name(kind: str, subject: str) -> str:
    """A finding's name: its kind and subject, the subject cut between two words
    when the two do not fit in ``MAX_NAME`` characters, or the kind alone."""
    head = f"{kind}: "
    subject = words_within(subject, MAX_NAME - len(head))
    return f"{head}{subject}" if subject else kind


def finding_nodes(comparison: Comparison) -> List[ResourceNode]:
    """The comparison as records of the design tree: one that says how whole the
    comparison was and counts each kind of difference, and under it one for each
    difference listed."""
    status = COMPARED_WHOLE if comparison.whole else COMPARED_IN_PART
    nodes = [
        ResourceNode(
            id=CONSISTENCY_NODE_ID,
            name=CONSISTENCY_NODE_NAME,
            depth=0,
            source=SOURCE,
            description="The differences between the designs and what runs",
            resource_type=CONSISTENCY_TYPE,
            extra_fields={
                COMPARISON_STATUS_FIELD: status,
                FINDING_DETAIL_FIELD: comparison.summary(),
                ELEMENTS_COMPARED_FIELD: len(comparison.statuses),
                **{name: comparison.totals.get(kind, 0) for kind, name in TOTAL_FIELDS.items()},
            },
        )
    ]
    for finding in comparison.findings:
        subject = finding.subject
        if finding.kind in (RELATIONSHIP_NOT_RUNNING, RELATIONSHIP_NOT_DESIGNED):
            subject = f"{finding.subject} - {finding.counterpart}"
        nodes.append(
            ResourceNode(
                id=_finding_id(finding),
                name=_finding_name(finding.kind, subject),
                depth=1,
                source=SOURCE,
                parent_id=CONSISTENCY_NODE_ID,
                description="A difference between the designs and what runs",
                resource_type=FINDING_TYPE,
                extra_fields={
                    FINDING_KIND_FIELD: finding.kind,
                    FINDING_SUBJECT_FIELD: finding.subject,
                    FINDING_COUNTERPART_FIELD: finding.counterpart,
                    FINDING_DETAIL_FIELD: finding.detail,
                    COMPARISON_STATUS_FIELD: status,
                    **_key_fields(finding.key),
                },
            )
        )
    return nodes


def failure_node() -> ResourceNode:
    """The record of a comparison that could not be made: it says so, and carries
    no count, so a reader never takes the absence of differences for agreement."""
    return ResourceNode(
        id=CONSISTENCY_NODE_ID,
        name=CONSISTENCY_NODE_NAME,
        depth=0,
        source=SOURCE,
        description="The differences between the designs and what runs",
        resource_type=CONSISTENCY_TYPE,
        extra_fields={
            COMPARISON_STATUS_FIELD: COMPARISON_FAILED,
            FINDING_DETAIL_FIELD: (
                "The designs could not be compared with what runs in this run; "
                "no difference is listed."
            ),
        },
    )


def stamp_statuses(design: Sequence[ResourceNode], comparison: Comparison) -> None:
    """Writes each design element's status and count on its fields."""
    for node in design:
        held = comparison.statuses.get(node.id)
        if held is not None:
            node.extra_fields[RUNNING_STATUS_FIELD] = held[0]
            node.extra_fields[RUNNING_COUNT_FIELD] = held[1]
