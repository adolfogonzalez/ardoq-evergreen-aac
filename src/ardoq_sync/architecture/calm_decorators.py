"""CALM decorators: what ardoq-sync adds to plain CALM architectures.

A decorator names the architecture documents it targets and the ``unique-id``s it
applies to, and carries ``data`` of its ``type``. Five types are read, each with a
closed ``data`` key list that maps onto the schema version 2 keys the validator
already checks (ADR 0029):

- ``ardoq-sync/governance``: dog-tag, owner, criticality, sensitivity, fields, C4
  level, component type, external, exposure, NFRs and repositories of nodes, or
  the reference type of relationships;
- ``ardoq-sync/runtime``: one runtime binding for one deployment or
  infrastructure node;
- ``ardoq-sync/security``: technologies, known vulnerabilities, threat-model
  components, risks, policy exceptions and interface settings of nodes;
- ``ardoq-sync/pattern-binding``: one solution's ``implementsPattern``;
- ``ardoq-sync/ai-governance``: the AI governance declaration of nodes, whose
  keys the manifest validator checks (ADR 0030).

A decorator of another type is skipped and logged: only its ``unique-id``, its
``type`` and any ``$schema`` (a pinned CALM release's) are checked, so another
tool's decorator cannot fail the source. Two decorators that set one key on one
element fail, naming both. A decorator sets at most 100 fields and 100 NFRs, and
the decorators of a source set at most 1,000,000 element keys in all.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Sequence, Set, Tuple

from ardoq_sync.architecture.ai_governance import AI_GOVERNANCE_KEYS, COMPONENT_KEY
from ardoq_sync.architecture.c4 import FLOW_KEY, MAX_DECLARATIONS, C4Error, is_reference_type
from ardoq_sync.architecture.c4 import closed_object as closed
from ardoq_sync.architecture.calm_model import (
    CALM_1_3,
    CONNECTS,
    FLOW,
    INTERACTS,
    MAX_URI_LENGTH,
    RELATIONSHIP,
    CalmDecorator,
    CalmDocument,
    declared_ids,
    shown,
    text,
    unique_id,
)
from ardoq_sync.architecture.rotation_policy import COMPONENT_KEY as ROTATION_KEY
from ardoq_sync.data_flows.rules import FlowRulesError, flow_block
from ardoq_sync.models import (
    CALM_UNIQUE_ID_FIELD,
    CRITICALITY_KEYS,
    OWNER_EMAIL_KEYS,
    SENSITIVITY_KEYS,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log

logger = logging.getLogger(__name__)

TYPE_PREFIX = "ardoq-sync/"
GOVERNANCE = "ardoq-sync/governance"
RUNTIME = "ardoq-sync/runtime"
SECURITY = "ardoq-sync/security"
PATTERN_BINDING = "ardoq-sync/pattern-binding"
AI_GOVERNANCE = "ardoq-sync/ai-governance"
DECORATOR_TYPES = (GOVERNANCE, RUNTIME, SECURITY, PATTERN_BINDING, AI_GOVERNANCE)
DECORATOR_SCHEMA_PREFIX = "https://ardoq-sync.internal/calm/decorator/v1/"
# The published schema defines a decorator under ``defs``; the ``$defs`` pointer is
# kept for bundles written against an earlier copy.
FINOS_DECORATOR_SCHEMAS_1_3 = (
    "https://calm.finos.org/release/1.3/meta/decorators.json",
    "https://calm.finos.org/release/1.3/meta/decorators.json#/defs/decorator",
    "https://calm.finos.org/release/1.3/meta/decorators.json#/$defs/decorator",
)
TARGET_TYPES = ("architecture",)
MAX_TARGETS = 100
MAX_APPLIES_TO = 10000
MAX_TYPE_LENGTH = 128
# Keys one decorator may set in data.fields or data.nfr, and element keys all the
# decorators of a source may set: applies-to times keys is otherwise unbounded.
MAX_DECORATOR_KEYS = 100
MAX_CLAIMS = 1_000_000
# A decorator of another type may name the CALM release it follows.
FOREIGN_SCHEMA_PREFIXES = (
    "https://calm.finos.org/release/1.2/",
    "https://calm.finos.org/release/1.3/",
)

_KEYS_1_2 = frozenset({"unique-id", "type", "target", "applies-to", "data"})
_KEYS_1_3 = _KEYS_1_2 | {"$schema", "target-type"}

DOG_TAG_FIELD = "dog_tag"
# Governance data key -> the field it sets: the first key each list the mapper and
# the canonical model read.
_GOVERNANCE_FIELDS: Mapping[str, str] = {
    "dogTag": DOG_TAG_FIELD,
    "owner": OWNER_EMAIL_KEYS[0],
    "criticality": CRITICALITY_KEYS[0],
    "sensitivity": SENSITIVITY_KEYS[0],
}
# Governance data key -> the schema version 2 component key it sets.
_GOVERNANCE_RECORD: Mapping[str, str] = {
    "c4Level": "c4Level",
    "componentType": "type",
    "external": "external",
    "exposure": "exposure",
    "nfr": "nfr",
    "repositories": "repositories",
    # The node's rotation declaration, checked as a manifest's is (ADR 0033).
    ROTATION_KEY: ROTATION_KEY,
}
GOVERNANCE_NODE_KEYS = frozenset({*_GOVERNANCE_FIELDS, *_GOVERNANCE_RECORD, "fields"})
# On a relationship or a flow: the Ardoq reference type it is published as, and
# what it carries, as a relationship of a manifest says it (ADR 0074).
GOVERNANCE_RELATIONSHIP_KEYS = frozenset({"referenceType", FLOW_KEY})
RUNTIME_KEYS = frozenset({"provider", "resourceId", "resourceType", "properties"})
_SECURITY_RECORD_KEYS = ("technologies", "knownVulnerabilities", "threatModelComponents")
SECURITY_KEYS = frozenset({*_SECURITY_RECORD_KEYS, "risks", "policyExceptions", "interfaces"})
PATTERN_BINDING_KEYS = frozenset({"id", "roleBindings"})
INTERFACE_SETTING_KEYS = frozenset({"kind", "exposure", "authentication", "protocol", "tlp"})

# A target resolver: (url, where) -> the architecture document it names.
TargetResolver = Callable[[str, str], str]


@dataclass
class DecoratorEffects:
    """What the decorators of a source add, in schema version 2 terms."""

    # Node unique-id -> component keys (c4Level, type, nfr, runtime, ...).
    records: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])
    # Node unique-id -> its declared fields.
    fields: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])
    # Relationship unique-id -> the Ardoq reference type it is published as.
    reference_types: Dict[str, Any] = field(default_factory=dict[str, Any])
    # Relationship or flow unique-id -> what it is declared to carry.
    flows: Dict[str, Dict[str, str]] = field(default_factory=dict[str, Dict[str, str]])
    risks: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    policy_exceptions: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    # Interface unique-id -> the declaration keys a security decorator sets.
    interface_settings: Dict[str, Dict[str, Any]] = field(default_factory=dict[str, Dict[str, Any]])


def _foreign(document: Mapping[str, Any], path: str, where: str) -> CalmDecorator:
    """A decorator of a type this platform does not read: only its identity is checked."""
    decorator_id = unique_id(document.get("unique-id"), where)
    decorator_type = text(document.get("type"), f"{where}.type", MAX_TYPE_LENGTH)
    if "$schema" in document:
        schema = document["$schema"]
        if (
            not isinstance(schema, str)
            or len(schema) > MAX_URI_LENGTH
            or not schema.startswith(FOREIGN_SCHEMA_PREFIXES)
        ):
            raise C4Error(
                f"{where}.$schema {shown(schema)} is not pinned; a decorator of another type "
                f"may name only a schema under {list(FOREIGN_SCHEMA_PREFIXES)}."
            )
    return CalmDecorator(decorator_id, decorator_type, (), (), {}, path, read=False)


MAX_DECORATORS_PER_FILE = 1000


def parse_decorators(
    document: Any,
    path: str,
    resolve_target: TargetResolver,
    versions: Mapping[str, str],
) -> List[CalmDecorator]:
    """The decorators of one file: a decorator object, as CALM defines it, or an
    array of them, which this platform accepts so one file can carry several. An
    empty array holds none."""
    if is_json_array(document):
        if len(document) > MAX_DECORATORS_PER_FILE:
            raise C4Error(
                f"{path} decorator array holds more than {MAX_DECORATORS_PER_FILE} decorators."
            )
        return [
            parse_decorator(item, f"{path}[{index}]", resolve_target, versions)
            for index, item in enumerate(document)
        ]
    return [parse_decorator(document, path, resolve_target, versions)]


def parse_decorator(
    document: Any,
    path: str,
    resolve_target: TargetResolver,
    versions: Mapping[str, str],
) -> CalmDecorator:
    """One decorator file, its targets resolved to architecture documents."""
    if not is_json_object(document):
        raise C4Error(f"{path} must be a decorator object.")
    where = f"{path} decorator"
    if "unique-id" in document:
        where = f"{path} decorator {shown(document['unique-id'])}"
    raw_type = document.get("type")
    if isinstance(raw_type, str) and not raw_type.startswith(TYPE_PREFIX):
        return _foreign(document, path, where)
    record = closed(document, _KEYS_1_3, where)
    decorator_id = unique_id(record.get("unique-id"), where)
    decorator_type = text(record.get("type"), f"{where}.type", MAX_TYPE_LENGTH)
    raw_targets = record.get("target")
    if not is_json_array(raw_targets) or not 1 <= len(raw_targets) <= MAX_TARGETS:
        raise C4Error(f"{where}.target must be a list of 1-{MAX_TARGETS} architecture documents.")
    targets: List[str] = []
    for index, raw in enumerate(raw_targets):
        target_where = f"{where}.target[{index}]"
        targets.append(resolve_target(text(raw, target_where, MAX_URI_LENGTH), target_where))
    if len(set(targets)) != len(targets):
        raise C4Error(f"{where}.target names one architecture document twice.")
    newer = set(record) - _KEYS_1_2
    if newer and any(versions[target] != CALM_1_3 for target in targets):
        raise C4Error(
            f"{where} uses {sorted(newer)}, which CALM allows only on decorators whose "
            "targets are all CALM 1.3 architectures."
        )
    if "$schema" in record:
        expected = f"{DECORATOR_SCHEMA_PREFIX}{decorator_type[len(TYPE_PREFIX) :]}.json"
        if record["$schema"] not in (expected, *FINOS_DECORATOR_SCHEMAS_1_3):
            raise C4Error(
                f"{where}.$schema must be {expected!r} or {list(FINOS_DECORATOR_SCHEMAS_1_3)}"
            )
    if "target-type" in record and record["target-type"] != list(TARGET_TYPES):
        raise C4Error(f"{where}.target-type must be {list(TARGET_TYPES)}.")
    raw_applies = record.get("applies-to")
    if not is_json_array(raw_applies) or not 1 <= len(raw_applies) <= MAX_APPLIES_TO:
        raise C4Error(f"{where}.applies-to must be a list of 1-{MAX_APPLIES_TO} unique-ids.")
    applies_to = tuple(
        unique_id(item, f"{where}.applies-to[{n}]") for n, item in enumerate(raw_applies)
    )
    if len(set(applies_to)) != len(applies_to):
        raise C4Error(f"{where}.applies-to names a unique-id twice.")
    data = record.get("data")
    if not is_json_object(data) or not data:
        raise C4Error(f"{where}.data must be an object with at least one key.")
    if decorator_type not in DECORATOR_TYPES:
        raise C4Error(f"{where}.type must be one of {list(DECORATOR_TYPES)}.")
    return CalmDecorator(
        unique_id=decorator_id,
        type=decorator_type,
        targets=tuple(targets),
        applies_to=applies_to,
        data=dict(data),
        path=path,
    )


class _Claims:
    """Which decorator set each key of each element, so a second one fails; more than
    ``MAX_CLAIMS`` keys set across the source fail too."""

    def __init__(self) -> None:
        self._by: Dict[Tuple[str, str], str] = {}
        self._count = 0

    def claim(self, element_id: str, key: str, decorator: CalmDecorator) -> None:
        self._count += 1
        if self._count > MAX_CLAIMS:
            raise C4Error(
                f"{_where(decorator)}: the decorators of the source set more than "
                f"{MAX_CLAIMS} element keys."
            )
        held = self._by.get((element_id, key))
        if held is not None and held != decorator.unique_id:
            raise C4Error(
                f"Decorators {held!r} and {decorator.unique_id!r} both set {key} on "
                f"{element_id!r}; keep one."
            )
        self._by[(element_id, key)] = decorator.unique_id


def _where(decorator: CalmDecorator) -> str:
    return f"{decorator.path} decorator {decorator.unique_id!r}"


def _closed_data(decorator: CalmDecorator, allowed: frozenset[str]) -> Dict[str, Any]:
    return closed(dict(decorator.data), allowed, f"{_where(decorator)}.data")


def _governance_nodes(decorator: CalmDecorator, effects: DecoratorEffects, claims: _Claims) -> None:
    data = _closed_data(decorator, GOVERNANCE_NODE_KEYS)
    where = _where(decorator)
    # Checked once here, not once for each node the decorator applies to.
    for key in ("fields", "nfr"):
        if key in data and (not is_json_object(data[key]) or len(data[key]) > MAX_DECORATOR_KEYS):
            raise C4Error(
                f"{where}.data.{key} must be an object of at most {MAX_DECORATOR_KEYS} keys."
            )
    extra = data.get("fields", {})
    reserved = {CALM_UNIQUE_ID_FIELD, *_GOVERNANCE_FIELDS.values()} & set(extra)
    if reserved:
        raise C4Error(
            f"{where}.data.fields sets {sorted(reserved)}; use the decorator's own keys "
            f"(calm_unique_id is the node's unique-id)."
        )
    for key, value in data.items():
        if key in (*_GOVERNANCE_FIELDS, "c4Level", "componentType") and (
            not isinstance(value, str) or not value.strip()
        ):
            raise C4Error(f"{where}.data.{key} must be a non-empty string.")
    for element_id in decorator.applies_to:
        fields = effects.fields.setdefault(element_id, {})
        for key, value in extra.items():
            claims.claim(element_id, f"fields.{key}", decorator)
            fields[key] = value
        for key, field_name in _GOVERNANCE_FIELDS.items():
            if key in data:
                claims.claim(element_id, f"fields.{field_name}", decorator)
                fields[field_name] = data[key]
        record = effects.records.setdefault(element_id, {})
        for key, record_key in _GOVERNANCE_RECORD.items():
            if key in data:
                claims.claim(element_id, record_key, decorator)
                record[record_key] = data[key]


def _governance_relationships(
    decorator: CalmDecorator,
    effects: DecoratorEffects,
    claims: _Claims,
    kinds: Mapping[str, str],
) -> None:
    data = _closed_data(decorator, GOVERNANCE_RELATIONSHIP_KEYS)
    where = _where(decorator)
    reference_type = data.get("referenceType")
    if "referenceType" in data and not is_reference_type(reference_type):
        raise C4Error(f"{where}.data.referenceType must be an Ardoq reference type.")
    flow: Dict[str, str] = {}
    if FLOW_KEY in data:
        try:
            flow = flow_block(data[FLOW_KEY], f"{where}.data.{FLOW_KEY}")
        except FlowRulesError as error:
            raise C4Error(str(error)) from error
    # composed-of and deployed-in become parents and deployments, never references, so
    # a reference type or a flow on one would be dropped without a word.
    structural = sorted(
        r for r in decorator.applies_to if r in kinds and kinds[r] not in (CONNECTS, INTERACTS)
    )
    if structural:
        raise C4Error(
            f"{_where(decorator)}.applies-to names {structural}; a reference type applies only "
            f"to {CONNECTS} and {INTERACTS} relationships or flows."
        )
    for relationship_id in decorator.applies_to:
        if "referenceType" in data:
            claims.claim(relationship_id, "referenceType", decorator)
            effects.reference_types[relationship_id] = reference_type
        if flow:
            claims.claim(relationship_id, FLOW_KEY, decorator)
            effects.flows[relationship_id] = dict(flow)


def _single(decorator: CalmDecorator) -> str:
    if len(decorator.applies_to) != 1:
        raise C4Error(f"{_where(decorator)} must apply to exactly one node.")
    return decorator.applies_to[0]


def _runtime(decorator: CalmDecorator, effects: DecoratorEffects, claims: _Claims) -> None:
    data = _closed_data(decorator, RUNTIME_KEYS)
    element_id = _single(decorator)
    claims.claim(element_id, "runtime", decorator)
    effects.records.setdefault(element_id, {})["runtime"] = data


def _pattern_binding(decorator: CalmDecorator, effects: DecoratorEffects, claims: _Claims) -> None:
    data = _closed_data(decorator, PATTERN_BINDING_KEYS)
    element_id = _single(decorator)
    claims.claim(element_id, "implementsPattern", decorator)
    effects.records.setdefault(element_id, {})["implementsPattern"] = data


def _ai_governance(decorator: CalmDecorator, effects: DecoratorEffects, claims: _Claims) -> None:
    """Folds the declaration into each node's ``aiGovernance``; two decorators may
    each set different keys of it, never the same one."""
    data = _closed_data(decorator, AI_GOVERNANCE_KEYS)
    for element_id in decorator.applies_to:
        record = effects.records.setdefault(element_id, {}).setdefault(COMPONENT_KEY, {})
        for key, value in data.items():
            claims.claim(element_id, f"{COMPONENT_KEY}.{key}", decorator)
            record[key] = value


def _security(
    decorator: CalmDecorator,
    effects: DecoratorEffects,
    claims: _Claims,
    interfaces_of: Mapping[str, str],
) -> None:
    data = _closed_data(decorator, SECURITY_KEYS)
    where = _where(decorator)
    nodes = list(decorator.applies_to)
    members = frozenset(nodes)
    for element_id in nodes:
        record = effects.records.setdefault(element_id, {})
        for key in _SECURITY_RECORD_KEYS:
            if key in data:
                claims.claim(element_id, key, decorator)
                record[key] = data[key]
    for key in ("risks", "policyExceptions"):
        if key in data and not is_json_array(data[key]):
            raise C4Error(f"{where}.data.{key} must be a list.")
    for index, risk in enumerate(data.get("risks", [])):
        if not is_json_object(risk):
            raise C4Error(f"{where}.data.risks[{index}] must be an object.")
        effects.risks.append(
            {**risk} if "componentIds" in risk else {**risk, "componentIds": nodes}
        )
    for index, exception in enumerate(data.get("policyExceptions", [])):
        if not is_json_object(exception):
            raise C4Error(f"{where}.data.policyExceptions[{index}] must be an object.")
        named = exception.get("elementId")
        if named is not None and not isinstance(named, str):
            raise C4Error(f"{where}.data.policyExceptions[{index}].elementId must be a string.")
        if named is None:
            if len(effects.policy_exceptions) + len(nodes) > MAX_DECLARATIONS:
                raise C4Error(
                    f"{where}.data.policyExceptions gives the source more than "
                    f"{MAX_DECLARATIONS} exceptions."
                )
            effects.policy_exceptions.extend({**exception, "elementId": n} for n in nodes)
        elif named in members:
            effects.policy_exceptions.append(dict(exception))
        else:
            raise C4Error(
                f"{where}.data.policyExceptions[{index}].elementId must name a node the "
                "decorator applies to."
            )
    settings = data.get("interfaces", {})
    if not is_json_object(settings):
        raise C4Error(f"{where}.data.interfaces must be an object of interface unique-ids.")
    for interface_id, values in settings.items():
        at = f"{where}.data.interfaces.{interface_id[:200]}"
        if interfaces_of.get(interface_id) not in members:
            raise C4Error(f"{at} is not an interface of a node the decorator applies to.")
        chosen = closed(values, INTERFACE_SETTING_KEYS, at)
        held = effects.interface_settings.setdefault(interface_id, {})
        for key, value in chosen.items():
            claims.claim(interface_id, key, decorator)
            held[key] = value


def apply_decorators(
    decorators: Sequence[CalmDecorator],
    documents: Sequence[CalmDocument],
) -> DecoratorEffects:
    """The effects of every decorator read; each one's ``applies-to`` must be declared
    by the documents it targets."""
    effects = DecoratorEffects()
    claims = _Claims()
    interfaces_of = {
        interface.unique_id: node.unique_id
        for document in documents
        for node in document.nodes
        for interface in node.interfaces
    }
    relationship_kinds = {
        relationship.unique_id: relationship.kind
        for document in documents
        for relationship in document.relationships
    }
    skipped: Set[str] = set()
    # Built once: each applies-to ID is looked up, so the work is linear in the source.
    declared = declared_ids(documents)
    for decorator in sorted(decorators, key=lambda d: d.unique_id):
        if not decorator.read:
            if decorator.type not in skipped:
                skipped.add(decorator.type)
                logger.info(
                    "CALM decorators of type %s are skipped: only ardoq-sync types are read.",
                    sanitize_for_log(decorator.type, 128),
                )
            continue
        targets = frozenset(decorator.targets)
        kinds: Dict[str, str] = {}
        unknown: List[str] = []
        for applied in decorator.applies_to:
            found = declared.get(applied)
            if found is None or found[0] not in targets:
                unknown.append(applied)
            else:
                kinds[applied] = found[1]
        if unknown:
            raise C4Error(
                f"{_where(decorator)}.applies-to names {sorted(unknown)}, which its targets do not "
                "declare as nodes, relationships or flows."
            )
        on_edges = {applied for applied, kind in kinds.items() if kind in (RELATIONSHIP, FLOW)}
        if on_edges and len(on_edges) != len(kinds):
            raise C4Error(
                f"{_where(decorator)}.applies-to mixes nodes and relationships; use one "
                "decorator for each."
            )
        if on_edges and decorator.type != GOVERNANCE:
            raise C4Error(f"{_where(decorator)}: a {decorator.type} decorator applies to nodes.")
        if decorator.type == GOVERNANCE:
            if on_edges:
                _governance_relationships(decorator, effects, claims, relationship_kinds)
            else:
                _governance_nodes(decorator, effects, claims)
        elif decorator.type == RUNTIME:
            _runtime(decorator, effects, claims)
        elif decorator.type == SECURITY:
            _security(decorator, effects, claims, interfaces_of)
        elif decorator.type == AI_GOVERNANCE:
            _ai_governance(decorator, effects, claims)
        else:
            _pattern_binding(decorator, effects, claims)
    return effects
