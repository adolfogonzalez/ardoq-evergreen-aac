"""The rules that grade a flow or a connection, read from ``rules.json`` (ADR 0074).

One data file says how each thing the platform reads is known: which canonical
relationship types state a flow, a lineage, a dependency or a permission, which
end of each a row starts from, what leads from an application to its parts,
and which connections are to a shared service. The Gold views, their comments
and the architecture files' vocabulary are built from it, so a change of the
file changes all of them together.

Every value of the file ends in the text of a statement or of a check, so each
is held to a closed vocabulary or to a strict pattern when the file is read.
The module reads no configuration and no network.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

RULES_FILE = "rules.json"

RECORDED = "RECORDED"
LINEAGE = "LINEAGE"
OBSERVED_CONNECTION = "OBSERVED CONNECTION"
DECLARED_CONNECTION = "DECLARED CONNECTION"
DEPENDENCY = "DEPENDENCY"
PERMITTED = "PERMITTED"
# The closed vocabulary of evidence, strongest statement of a flow first.
GRADES: Tuple[str, ...] = (
    RECORDED,
    LINEAGE,
    OBSERVED_CONNECTION,
    DECLARED_CONNECTION,
    DEPENDENCY,
    PERMITTED,
)

# What a row rests on: a person or a catalogue said so, a platform recorded data
# moving, or traffic was seen.
BASIS_DECLARED = "declared"
BASIS_LINEAGE = "lineage"
BASIS_OBSERVED = "observed"
BASIS_PERMISSION = "permission"
GRADE_BASIS: Mapping[str, str] = {
    RECORDED: BASIS_DECLARED,
    LINEAGE: BASIS_LINEAGE,
    OBSERVED_CONNECTION: BASIS_OBSERVED,
    DECLARED_CONNECTION: BASIS_DECLARED,
    DEPENDENCY: BASIS_DECLARED,
    PERMITTED: BASIS_PERMISSION,
}

FROM_SOURCE = "source"
FROM_TARGET = "target"
DATA_FROM_TO = "from to"
DATA_BOTH_WAYS = "both ways"
DATA_NOT_REPORTED = "not reported"
DATA_DIRECTIONS: Tuple[str, ...] = (DATA_FROM_TO, DATA_BOTH_WAYS, DATA_NOT_REPORTED)

NOT_REPORTED = "Not reported"

# The canonical relationship types this model adds to those the sources already
# gave: a schema whose tables feed another's, and a channel that delivers to
# what takes from it or a consumer that delivers on.
FEEDS = "FEEDS"
DELIVERS_TO = "DELIVERS_TO"
# A connection the virtual machines were seen to make is no canonical
# relationship; the views name it so.
OBSERVED_TYPE = "OBSERVED_CONNECTION"

# On a record of a source: its connections that state a flow, [target record
# ID, type] each. The connections repeat them untyped for Ardoq.
FLOW_RELATIONSHIPS_FIELD = "flow_relationships"
# On an architecture element: the flows declared on its relationships, an
# object each (FLOW_KEYS, with the target record ID and the relationship type).
DECLARED_FLOWS_FIELD = "declared_flows"
# On an element of a CALM file: the connections it declares that no flow of the
# file crosses, an object each: the target record ID, the relationship type and
# the protocol where it is stated (ADR 0083). What they carry is not known.
DECLARED_CONNECTIONS_FIELD = "declared_connections"
FLOW_PROTOCOL_KEY = "protocol"
FLOW_TARGET_KEY = "target"
FLOW_TYPE_KEY = "type"
# The keys of a flow block, as an architecture file writes them.
FLOW_KEYS: Tuple[str, ...] = (
    "data",
    "sensitivity",
    "style",
    FLOW_PROTOCOL_KEY,
    "authentication",
    "purpose",
    "direction",
)
# Which way the data of a declared flow moves, between the element that
# declares it and the target of its relationship. Left out, the relationship's
# type decides, and a type that states no direction runs the way it points.
FLOW_DIRECTION_KEY = "direction"
FLOW_FROM_TO = "from_to"
FLOW_TO_FROM = "to_from"
FLOW_BOTH = "both"
FLOW_DIRECTIONS: Tuple[str, ...] = (FLOW_FROM_TO, FLOW_TO_FROM, FLOW_BOTH)
MAX_FLOW_TEXT_LENGTH = 200
# What the view shows for a declared protocol outside the closed list.
OTHER_PROTOCOL = "Other"

# On a record of an identity source: the record IDs its connections reach by a
# grant the source read. A connection that is not listed is no grant: what an
# application asks for, or what a policy is scoped to, permits nothing.
ACCESS_GRANTS_FIELD = "access_grants"
# On a ServiceNow record, when the CMDB's flow relationship types were read:
# whether one of them starts at the record.
CMDB_FLOWS_FIELD = "cmdb_flows"
# The address a ServiceNow record holds, as the CMDB wrote it and in the one
# writing every source's addresses are compared in.
CMDB_ADDRESS_FIELD = "ip_address"
CMDB_CANONICAL_ADDRESS_FIELD = "ip_address_canonical"
# How a state a source writes on a record begins when it says less than a
# finding: the read was not made, or the source held nothing it could report.
STATE_NOT_READ = "Not read"
STATE_NOT_REPORTED = NOT_REPORTED
STATE_REPORTED = "Reported"
STATE_FOUND = "Found"
STATE_NONE_FOUND = "None found"
STATE_READ = "Read"
STATE_PARTLY_READ = "Partly read"
# The only states that say a record's flows were read whole. Any other word,
# one this list does not know included, is never taken for a read.
READ_STATES: Tuple[str, ...] = (STATE_REPORTED, STATE_FOUND, STATE_NONE_FOUND, STATE_READ)

MAX_RULES_BYTES = 256 * 1024
MAX_SHARED_SERVICES = 50
MAX_PORTS = 50
MAX_APPLICATIONS = 200
MAX_PORT = 65535
MAX_SOURCES = 20
MAX_PROTOCOLS = 100
MAX_APPLICATIONS_PER_END = 50
_KEYS = frozenset(
    {
        "$comment",
        "grades",
        "relationshipTypes",
        "declaredFlowGrade",
        "observedGrade",
        "permittedGrade",
        "permittedSources",
        "permittedTypes",
        "applicationLinks",
        "styles",
        "sensitivities",
        "suggestFromClasses",
        "sharedServices",
        "protocols",
        "recordingSources",
        "observingSources",
        "hostClasses",
        "maxApplicationsPerEnd",
    }
)
_SOURCE_KEYS = frozenset({"source", "stateField"})
# The name of a field of a record, which a statement reads by its path.
_FIELD = re.compile(r"[a-z][a-z0-9_]{0,63}")
_TYPE_KEYS = frozenset({"type", "grade", "from", "data"})
_SHARED_KEYS = frozenset({"category", "ports", "applications"})
# What may stand in the text of a statement between quotes: no quote, no
# backslash and nothing a pattern reads as more than itself.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}")


class FlowRulesError(ValueError):
    """The rules file does not say what it must."""


@dataclass(frozen=True)
class TypeRule:
    """One canonical relationship type: its grade, the end a row starts from and
    which way the data moves between the row's two ends."""

    relationship_type: str
    grade: str
    starts_from: str
    data: str


@dataclass(frozen=True)
class SharedService:
    """One kind of shared service: the ports that are its alone, and the
    applications, by name or key and lower-cased, that provide it."""

    category: str
    ports: Tuple[int, ...]
    applications: Tuple[str, ...]


@dataclass(frozen=True)
class StatedSource:
    """A source that records flows or observes connections, and the field of
    its records that says whether it did for that record. Without a field,
    every record of the source says so by being read."""

    source: str
    state_field: str


@dataclass(frozen=True)
class FlowRules:
    """The rules file, checked."""

    types: Tuple[TypeRule, ...]
    declared_flow_grade: str
    observed_grade: str
    permitted_grade: str
    permitted_sources: Tuple[str, ...]
    permitted_types: Tuple[str, ...]
    application_links: Tuple[str, ...]
    styles: Tuple[str, ...]
    sensitivities: Tuple[str, ...]
    suggest_from_classes: Tuple[str, ...]
    shared_services: Tuple[SharedService, ...]
    protocols: Tuple[str, ...]
    recording_sources: Tuple[StatedSource, ...]
    observing_sources: Tuple[StatedSource, ...]
    host_classes: Tuple[str, ...]
    max_applications_per_end: int

    @property
    def graded_types(self) -> Tuple[str, ...]:
        return tuple(rule.relationship_type for rule in self.types)

    def types_of(self, grade: str) -> Tuple[str, ...]:
        return tuple(rule.relationship_type for rule in self.types if rule.grade == grade)


def _words(raw: object, where: str, allowed: Optional[Sequence[str]] = None) -> Tuple[str, ...]:
    """A list of distinct words of the file, each one a statement may quote."""
    if not is_json_array(raw):
        raise FlowRulesError(f"{where} must be a list.")
    found: List[str] = []
    for item in raw:
        found.append(_word(item, where, allowed))
    if len(set(found)) != len(found):
        raise FlowRulesError(f"{where} names a value twice.")
    return tuple(found)


def _word(raw: object, where: str, allowed: Optional[Sequence[str]] = None) -> str:
    if not isinstance(raw, str) or not _WORD.fullmatch(raw):
        raise FlowRulesError(
            f"{where} must hold letters, digits, spaces, hyphens and underscores, at most 80."
        )
    if allowed is not None and raw not in allowed:
        raise FlowRulesError(f"{where} must be one of {', '.join(allowed)}.")
    return raw


def _type_rule(raw: object, where: str) -> TypeRule:
    if not is_json_object(raw) or frozenset(raw) != _TYPE_KEYS:
        raise FlowRulesError(f"{where} must hold exactly {', '.join(sorted(_TYPE_KEYS))}.")
    grade = _word(raw["grade"], f"{where}.grade", (RECORDED, LINEAGE, DEPENDENCY))
    return TypeRule(
        _word(raw["type"], f"{where}.type"),
        grade,
        _word(raw["from"], f"{where}.from", (FROM_SOURCE, FROM_TARGET)),
        _word(raw["data"], f"{where}.data", DATA_DIRECTIONS),
    )


def _port(raw: object, where: str) -> int:
    # A bool is an int to Python and no port to anyone.
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= MAX_PORT:
        raise FlowRulesError(f"{where} must be a port, 1 to {MAX_PORT}.")
    return raw


def _shared(raw: object, where: str) -> SharedService:
    if not is_json_object(raw) or frozenset(raw) != _SHARED_KEYS:
        raise FlowRulesError(f"{where} must hold exactly {', '.join(sorted(_SHARED_KEYS))}.")
    ports, applications = raw["ports"], raw["applications"]
    if not is_json_array(ports) or len(ports) > MAX_PORTS:
        raise FlowRulesError(f"{where}.ports must be a list of at most {MAX_PORTS} ports.")
    if not is_json_array(applications) or len(applications) > MAX_APPLICATIONS:
        raise FlowRulesError(
            f"{where}.applications must be a list of at most {MAX_APPLICATIONS} names."
        )
    return SharedService(
        _word(raw["category"], f"{where}.category"),
        tuple(sorted({_port(port, f"{where}.ports") for port in ports})),
        tuple(sorted({_word(name, f"{where}.applications").lower() for name in applications})),
    )


def _sources(raw: object, where: str) -> Tuple[StatedSource, ...]:
    if not is_json_array(raw) or len(raw) > MAX_SOURCES:
        raise FlowRulesError(f"{where} must be a list of at most {MAX_SOURCES} sources.")
    found: List[StatedSource] = []
    for number, item in enumerate(raw):
        here = f"{where}[{number}]"
        if not is_json_object(item) or frozenset(item) != _SOURCE_KEYS:
            raise FlowRulesError(f"{here} must hold exactly {', '.join(sorted(_SOURCE_KEYS))}.")
        field = item["stateField"]
        if not isinstance(field, str) or (field and not _FIELD.fullmatch(field)):
            raise FlowRulesError(
                f"{here}.stateField must be empty or a field name of lower-case letters, "
                "digits and underscores, at most 64."
            )
        found.append(StatedSource(_word(item["source"], f"{here}.source"), field))
    names = [source.source for source in found]
    if len(set(names)) != len(names):
        raise FlowRulesError(f"{where} names a source twice.")
    return tuple(found)


def _protocols(raw: object) -> Tuple[str, ...]:
    if not is_json_array(raw) or len(raw) > MAX_PROTOCOLS:
        raise FlowRulesError(f"protocols must be a list of at most {MAX_PROTOCOLS}.")
    found = _words(raw, "protocols")
    lowered = [name.lower() for name in found]
    if len(set(lowered)) != len(lowered) or OTHER_PROTOCOL.lower() in lowered:
        raise FlowRulesError(
            f"protocols names a protocol twice, case ignored, or names {OTHER_PROTOCOL}."
        )
    return found


def _limit(raw: object) -> int:
    if (
        isinstance(raw, bool)
        or not isinstance(raw, int)
        or not 1 <= raw <= MAX_APPLICATIONS_PER_END
    ):
        raise FlowRulesError(
            f"maxApplicationsPerEnd must be a whole number, 1 to {MAX_APPLICATIONS_PER_END}."
        )
    return raw


def parse_rules(text: str) -> FlowRules:
    """The rules ``text`` states, or FlowRulesError saying what is wrong with it."""
    if len(text.encode("utf-8")) > MAX_RULES_BYTES:
        raise FlowRulesError(f"The flow rules are larger than {MAX_RULES_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise FlowRulesError("The flow rules are not valid JSON.") from error
    if not is_json_object(raw) or frozenset(raw) != _KEYS:
        raise FlowRulesError(f"The flow rules must hold exactly {', '.join(sorted(_KEYS))}.")
    held: Dict[str, Any] = dict(raw)
    if _words(held["grades"], "grades") != GRADES:
        raise FlowRulesError(f"grades must be {', '.join(GRADES)}, in that order.")
    listed = held["relationshipTypes"]
    if not is_json_array(listed) or not listed:
        raise FlowRulesError("relationshipTypes must be a list that is not empty.")
    types = tuple(
        _type_rule(item, f"relationshipTypes[{number}]") for number, item in enumerate(listed)
    )
    names = [rule.relationship_type for rule in types]
    if len(set(names)) != len(names):
        raise FlowRulesError("relationshipTypes names a type twice.")
    permitted_types = _words(held["permittedTypes"], "permittedTypes")
    if set(permitted_types) & set(names):
        # A type cannot be a flow and a permission: a permission is never a flow.
        raise FlowRulesError("A permitted type may not be a relationship type of a flow.")
    shared = held["sharedServices"]
    if not is_json_array(shared) or len(shared) > MAX_SHARED_SERVICES:
        raise FlowRulesError(f"sharedServices must be a list of at most {MAX_SHARED_SERVICES}.")
    services = tuple(
        _shared(item, f"sharedServices[{number}]") for number, item in enumerate(shared)
    )
    categories = [service.category for service in services]
    if len(set(categories)) != len(categories):
        raise FlowRulesError("sharedServices names a category twice.")
    return FlowRules(
        types=types,
        declared_flow_grade=_word(held["declaredFlowGrade"], "declaredFlowGrade", (RECORDED,)),
        observed_grade=_word(held["observedGrade"], "observedGrade", (OBSERVED_CONNECTION,)),
        permitted_grade=_word(held["permittedGrade"], "permittedGrade", (PERMITTED,)),
        permitted_sources=_words(held["permittedSources"], "permittedSources"),
        permitted_types=permitted_types,
        application_links=_words(held["applicationLinks"], "applicationLinks"),
        styles=_words(held["styles"], "styles"),
        sensitivities=_words(held["sensitivities"], "sensitivities"),
        suggest_from_classes=_words(held["suggestFromClasses"], "suggestFromClasses"),
        shared_services=services,
        protocols=_protocols(held["protocols"]),
        recording_sources=_sources(held["recordingSources"], "recordingSources"),
        observing_sources=_sources(held["observingSources"], "observingSources"),
        host_classes=_words(held["hostClasses"], "hostClasses"),
        max_applications_per_end=_limit(held["maxApplicationsPerEnd"]),
    )


@lru_cache(maxsize=1)
def load_rules() -> FlowRules:
    """The rules that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.data_flows").joinpath(RULES_FILE)
    return parse_rules(text.read_text(encoding="utf-8"))


def flow_block(raw: object, where: str, rules: Optional[FlowRules] = None) -> Dict[str, str]:
    """A flow block of an architecture file, checked: its keys are FLOW_KEYS, a
    style, a sensitivity and a direction are of their vocabularies, and every
    other value is a short line of text. Raises FlowRulesError naming ``where``."""
    known = rules or load_rules()
    if not is_json_object(raw) or not raw:
        raise FlowRulesError(f"{where} must be an object that is not empty.")
    unknown = sorted(set(raw) - set(FLOW_KEYS))
    if unknown:
        raise FlowRulesError(
            f"{where} has unsupported keys: {unknown}; expected {sorted(FLOW_KEYS)}."
        )
    closed: Mapping[str, FrozenSet[str]] = {
        "style": frozenset(known.styles),
        "sensitivity": frozenset(known.sensitivities),
        FLOW_DIRECTION_KEY: frozenset(FLOW_DIRECTIONS),
    }
    block: Dict[str, str] = {}
    for key in FLOW_KEYS:
        if key not in raw:
            continue
        value = raw[key]
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > MAX_FLOW_TEXT_LENGTH
            or not value.isprintable()
        ):
            raise FlowRulesError(
                f"{where}.{key} must be a line of text of at most {MAX_FLOW_TEXT_LENGTH} "
                "characters."
            )
        if key in closed and value not in closed[key]:
            raise FlowRulesError(f"{where}.{key} must be one of {sorted(closed[key])}.")
        block[key] = value.strip()
    return block


def state_flow(extra_fields: Dict[str, Any], target_id: str, relationship_type: str) -> None:
    """Says on a record that its connection to ``target_id`` is a flow of
    ``relationship_type``, once. The canonical model reads the list beside the
    record's connections and keeps the pair as the flow alone; nothing of it
    is pushed to Ardoq, where the connection stays the reference it was."""
    held = extra_fields.get(FLOW_RELATIONSHIPS_FIELD)
    stated: List[List[str]] = (
        [list(pair) for pair in held if is_json_array(pair)] if is_json_array(held) else []
    )
    pair = [target_id, relationship_type]
    if pair not in stated:
        stated.append(pair)
    extra_fields[FLOW_RELATIONSHIPS_FIELD] = stated


def state_grants(extra_fields: Dict[str, Any], target_ids: Sequence[str]) -> None:
    """Says on a record of an identity source which of its connections are
    grants the source read: the records it may reach. A record that holds no
    grant is left as it was, and a connection that is not listed is none: what
    an application asks for, what a policy is scoped to and the group a user is
    a member of permit nothing. Nothing of the list is pushed to Ardoq."""
    granted = sorted(set(target_ids))
    if granted:
        extra_fields[ACCESS_GRANTS_FIELD] = granted
