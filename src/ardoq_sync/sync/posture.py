"""The posture a sync works out for a component: drift, dog-tag and AI governance.

Each posture is a field stamped on a node's extra fields after the tree was copied
to Bronze and for the canonical model, so the source's record is unchanged. The
mapper offers the field to the attribute registry like any other, so it reaches a
component only where the workspace has the field on the component's type, and is
cleared there once it no longer applies (ADR 0024, ADR 0031). A field the node
already carries is never replaced.

- ``drift_status`` and ``drift_summary``: a runtime-bound architecture node,
  compared with this run's own cloud and VMware trees by the drift engine.
- ``dog_tag_status``: a node of a type that carries an APMnnnnn or TRMPnnnnn tag.
- ``ai_governance_posture``: an AI component. A discovered cloud AI resource is a
  shadow candidate only in a run whose ServiceNow tree holds AI records. In a run
  whose ServiceNow tree was not pushed, or holds none, no resource is one, so a
  candidate an earlier run marked is emptied until a run pushes the inventory
  again: what is not known this run is never reported as shadow AI.
- ``vr_exposure_posture``: a node that carries a Vulnerability Response
  remediation status; and ``lifecycle_posture``: a node that carries an end of
  life or end of support date (ADR 0032). Both are read from the node alone.

Evaluation is a pure function of the run's trees. A posture that cannot be worked
out is logged and audited and left unset, and Ardoq keeps the values it holds for
its fields; it never fails a source.
"""

import logging
from dataclasses import dataclass
from datetime import date, timedelta
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)

from ardoq_sync.architecture.ai_governance import (
    APPROVAL_STATUS_FIELD,
    APPROVED,
    HIGH,
    RISK_TIER_FIELD,
    UNACCEPTABLE,
    AiGovernance,
)
from ardoq_sync.architecture.ai_products import ai_product
from ardoq_sync.architecture.drift import GROUPING_RESOURCE_TYPES, DriftReport, detect_drift
from ardoq_sync.architecture.manifest_parser import ParsedManifest
from ardoq_sync.architecture.patterns import ReferencePattern
from ardoq_sync.csdm import (
    AI_CI_CLASSES,
    AI_DIGITAL_ASSET_TYPE,
    AI_PRODUCT_MODEL_TYPE,
    APPROACHING_TTR,
    CLEAN,
    DEFERRED,
    DISPOSED,
    EXPIRED_DEFERRAL,
    PAST_DUE_TTR,
    RETIRED,
    WITHIN_TTR,
)
from ardoq_sync.default_registries import (
    AI_GOVERNANCE_POSTURE,
    AI_GUARDRAILS_REQUIRED,
    AI_HUMAN_IN_THE_LOOP,
    CLOUD_TAGGED_SOURCES,
    DECLARED_AIGF_CONTROLS,
    DOG_TAG_STATUS,
    DOG_TAGGED_TYPES,
    DRIFT_STATUS,
    DRIFT_SUMMARY,
    LIFECYCLE_POSTURE,
    UNSETTLED_POSTURE_FIELDS,
    VR_EXPOSURE_POSTURE,
)
from ardoq_sync.models import ELEMENT_NODE_ID_PREFIX, ResourceNode
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES, resource_keys
from ardoq_sync.utils.bounded_lists import words_within
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_FIELD,
    DOG_TAG_INVALID_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

logger = logging.getLogger(__name__)
_audit = AuditLogger("posture")

IN_SYNC = "In Sync"
PHANTOM = "Phantom"
CONFIGURATION_DRIFT = "Configuration Drift"
RESILIENCY_DRIFT = "Resiliency Drift"
NOT_OBSERVABLE = "Not Observable"
DRIFT_STATUSES: Tuple[str, ...] = (
    IN_SYNC,
    PHANTOM,
    CONFIGURATION_DRIFT,
    RESILIENCY_DRIFT,
    NOT_OBSERVABLE,
)
MAX_DRIFT_SUMMARY = 500

TAG_VALID = "Valid"
TAG_MISSING = "Missing"
TAG_MALFORMED = "Malformed"
DOG_TAG_STATUSES: Tuple[str, ...] = (TAG_VALID, TAG_MISSING, TAG_MALFORMED)

GOVERNED = "Governed"
SHADOW_AI_CANDIDATE = "Shadow AI Candidate"
UNAPPROVED_AI = "Unapproved AI"
HIGH_RISK_REVIEW = "High Risk Review"
AI_POSTURES: Tuple[str, ...] = (GOVERNED, SHADOW_AI_CANDIDATE, UNAPPROVED_AI, HIGH_RISK_REVIEW)

EXPOSURE_CLEAN = "Clean"
MANAGED_WITHIN_SLA = "Managed Within SLA"
SLA_BREACHED = "SLA Breached"
DEFERRED_RISK = "Deferred Risk"
CRITICAL_UNPATCHED_EXPOSURE = "Critical Unpatched Exposure"
VR_EXPOSURE_POSTURES: Tuple[str, ...] = (
    EXPOSURE_CLEAN,
    MANAGED_WITHIN_SLA,
    SLA_BREACHED,
    DEFERRED_RISK,
    CRITICAL_UNPATCHED_EXPOSURE,
)
_STATUS_EXPOSURE: Mapping[str, str] = {
    PAST_DUE_TTR: SLA_BREACHED,
    EXPIRED_DEFERRAL: SLA_BREACHED,
    DEFERRED: DEFERRED_RISK,
    WITHIN_TTR: MANAGED_WITHIN_SLA,
    APPROACHING_TTR: MANAGED_WITHIN_SLA,
    CLEAN: EXPOSURE_CLEAN,
}

SUPPORTED = "Supported"
APPROACHING_END_OF_SUPPORT = "Approaching End of Support"
PAST_END_OF_SUPPORT = "Past End of Support"
PAST_END_OF_LIFE = "Past End of Life"
LIFECYCLE_DISPOSED = "Disposed"
LIFECYCLE_POSTURES: Tuple[str, ...] = (
    SUPPORTED,
    APPROACHING_END_OF_SUPPORT,
    PAST_END_OF_SUPPORT,
    PAST_END_OF_LIFE,
    LIFECYCLE_DISPOSED,
)
APPROACHING_SUPPORT_DAYS = 180
_GONE_STATES: FrozenSet[str] = frozenset({DISPOSED, RETIRED})
_END_OF_LIFE_FIELD = "end_of_life_date"
_END_OF_SUPPORT_FIELD = "end_of_support_date"

SERVICENOW_SOURCE = "ServiceNow"
# The cloud sources' resources sit at one depth, below their grouping tiers.
CLOUD_RESOURCE_DEPTH = 2
_SERVICENOW_AI_TYPES: FrozenSet[str] = frozenset(
    {AI_DIGITAL_ASSET_TYPE, AI_PRODUCT_MODEL_TYPE, *AI_CI_CLASSES}
)
_UNAPPROVED_STATUSES: FrozenSet[str] = frozenset({"REJECTED", "UNAPPROVED"})
_RUNTIME_BINDINGS_FIELD = "runtime_bindings"
_SOURCE_PROVIDERS: Mapping[str, str] = {
    source: provider for provider, source in PROVIDER_SOURCES.items()
}


def carries_dog_tag(node: ResourceNode) -> bool:
    """Whether ``node`` is of a type that is tagged with the application or
    technology product it belongs to. A grouping, a tier, a pattern, a risk or a
    drawing's shape is not."""
    if node.source in CLOUD_TAGGED_SOURCES:
        return (
            node.depth == CLOUD_RESOURCE_DEPTH
            and (node.resource_type or "") not in GROUPING_RESOURCE_TYPES
        )
    return (node.resource_type or "") in DOG_TAGGED_TYPES.get(node.source, frozenset())


def dog_tag_status(node: ResourceNode) -> Optional[str]:
    """``Malformed`` when any token of the node's tag is no key, ``Valid`` when it
    names at least one key, ``Missing`` otherwise; None for a type that carries no
    tag."""
    if not carries_dog_tag(node):
        return None
    fields = node.extra_fields
    if fields.get(DOG_TAG_INVALID_FIELD):
        return TAG_MALFORMED
    if fields.get(DOG_TAG_APM_FIELD) or fields.get(DOG_TAG_TRMP_FIELD):
        return TAG_VALID
    return TAG_MISSING


@dataclass(frozen=True)
class AiInventory:
    """The runtime resources this run's ServiceNow AI records name, as
    ``provider|id`` in lower case."""

    named: FrozenSet[str]

    def names(self, provider: str, node: ResourceNode) -> bool:
        return any(f"{provider}|{key}" in self.named for key in resource_keys(provider, node))


def _is_servicenow_ai(node: ResourceNode) -> bool:
    return node.source == SERVICENOW_SOURCE and (node.resource_type or "") in _SERVICENOW_AI_TYPES


def ai_inventory(servicenow_tree: Optional[Iterable[ResourceNode]]) -> Optional[AiInventory]:
    """What the ServiceNow tree pushed this run says of AI, or None when no tree
    was pushed or it holds no AI record: then nothing can be called shadow AI."""
    if servicenow_tree is None:
        return None
    named: List[str] = []
    seen = False
    for node in servicenow_tree:
        if not _is_servicenow_ai(node):
            continue
        seen = True
        bindings: object = node.extra_fields.get(_RUNTIME_BINDINGS_FIELD)
        if is_json_array(bindings):
            named.extend(str(binding).lower() for binding in bindings)
    return AiInventory(frozenset(named)) if seen else None


def _upper(value: object) -> str:
    return value.strip().upper() if isinstance(value, str) else ""


def ai_governance_posture(node: ResourceNode, inventory: Optional[AiInventory]) -> Optional[str]:
    """The node's AI posture, or None when it is no AI component or nothing can
    be said of it. Its own approval status and risk tier decide first."""
    status = _upper(node.extra_fields.get(APPROVAL_STATUS_FIELD))
    tier = _upper(node.extra_fields.get(RISK_TIER_FIELD))
    if status in _UNAPPROVED_STATUSES or tier == UNACCEPTABLE.upper():
        return UNAPPROVED_AI
    if status == APPROVED.upper():
        return HIGH_RISK_REVIEW if tier == HIGH.upper() else GOVERNED
    provider = _SOURCE_PROVIDERS.get(node.source)
    if status or tier or inventory is None or provider is None:
        return None
    if node.depth != CLOUD_RESOURCE_DEPTH:
        return None
    product = ai_product(
        node.source, (node.resource_type or "").lower(), node.extra_fields.get("kind")
    )
    if product is None or inventory.names(provider, node):
        return None
    return SHADOW_AI_CANDIDATE


def _date(value: object) -> Optional[date]:
    """The day a node's date field names, or None when it names none."""
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value.strip()[:10])
    except ValueError:
        return None


def _whole(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    return (ascii_int(value.strip()) or 0) if isinstance(value, str) else 0


def vr_exposure_posture(node: ResourceNode, today: date) -> Optional[str]:
    """What a node's open vulnerable items mean for whoever owns it, or None for
    a node with no remediation status. A critical item on a product or on hardware
    whose vendor support has ended comes first: no patch will be issued for it."""
    fields = node.extra_fields
    posture = _STATUS_EXPOSURE.get(_upper(fields.get("vr_remediation_status")))
    if posture is None:
        return None
    ended = [_date(fields.get(name)) for name in (_END_OF_LIFE_FIELD, _END_OF_SUPPORT_FIELD)]
    if _whole(fields.get("vr_critical_vit_count")) > 0 and any(
        day is not None and day < today for day in ended
    ):
        return CRITICAL_UNPATCHED_EXPOSURE
    return posture


def lifecycle_posture(node: ResourceNode, today: date) -> Optional[str]:
    """Where a node is in its vendor's support, or None for a node with neither
    an end of life nor an end of support date."""
    fields = node.extra_fields
    end_of_life = _date(fields.get(_END_OF_LIFE_FIELD))
    end_of_support = _date(fields.get(_END_OF_SUPPORT_FIELD))
    if end_of_life is None and end_of_support is None:
        return None
    if _upper(fields.get("asset_lifecycle_state")) in _GONE_STATES:
        return LIFECYCLE_DISPOSED
    if end_of_life is not None and end_of_life < today:
        return PAST_END_OF_LIFE
    if end_of_support is None:
        return SUPPORTED
    if end_of_support < today:
        return PAST_END_OF_SUPPORT
    if end_of_support <= today + timedelta(days=APPROACHING_SUPPORT_DAYS):
        return APPROACHING_END_OF_SUPPORT
    return SUPPORTED


def _text(value: object) -> str:
    return sanitize_for_log(value, 120)


def _value_of(path: object, value: object) -> str:
    """``value`` as a summary shows it: redacted where the property at ``path``
    has a credential's name."""
    name = str(path).rsplit(".", 1)[-1]
    return _text(redact_sensitive_fields({name: value})[name])


def _summaries(report: DriftReport) -> Dict[str, Tuple[str, List[str]]]:
    """Element ID -> its status and what differs, most severe status first."""
    found: Dict[str, Tuple[str, List[str]]] = {}

    def note(element_id: str, status: str, text: str) -> None:
        current = found.get(element_id)
        if current is None:
            found[element_id] = (status, [text])
        elif current[0] == status:
            current[1].append(text)

    for entry in report.not_evaluated:
        note(entry["elementId"], NOT_OBSERVABLE, _text(entry.get("reason", "")))
    for entry in report.phantom:
        note(
            entry["elementId"],
            PHANTOM,
            f"{_text(entry['provider'])} resource {_text(entry['resourceId'])} was not found",
        )
    for entry in report.configuration:
        note(
            entry["elementId"],
            CONFIGURATION_DRIFT,
            f"{_text(entry['attribute'])}: "
            f"declared {_value_of(entry['attribute'], entry['declared'])}, "
            f"actual {_value_of(entry['attribute'], entry['actual'])}",
        )
    for entry in report.resiliency_drift:
        note(
            entry["elementId"],
            RESILIENCY_DRIFT,
            f"{_text(entry['property'])}: "
            f"expected {_value_of(entry['property'], entry['expected'])}, "
            f"actual {_value_of(entry['property'], entry['actual'])}",
        )
    return found


def _bounded(parts: Sequence[str]) -> str:
    """``parts`` as one summary, cut between two words: it is masked as text,
    which finds an address or a host only whole (ADR 0061)."""
    text = "; ".join(parts)
    if len(text) <= MAX_DRIFT_SUMMARY:
        return text
    return f"{words_within(text, MAX_DRIFT_SUMMARY - 4)} ...".lstrip()


def drift_postures(
    parsed: ParsedManifest,
    patterns: Optional[Mapping[str, ReferencePattern]],
    pushed_trees: Mapping[str, Sequence[ResourceNode]],
) -> Dict[str, Tuple[str, str]]:
    """Element ID -> (status, summary) for every runtime-bound element of
    ``parsed``, from the comparison the drift report makes, run on the provider
    trees pushed this run. A provider whose tree was not pushed is not observable,
    never phantom."""
    # Each provider's nodes are read once, as the index is built, and never copied;
    # the resources no binding claims are not listed, as no posture reads them.
    inventory: Dict[str, Iterator[Dict[str, Any]]] = {
        provider: (
            {
                "name": node.name,
                "resource_type": node.resource_type,
                "extra_fields": node.extra_fields,
            }
            for node in pushed_trees[source]
        )
        for provider, source in PROVIDER_SOURCES.items()
        if source in pushed_trees
    }
    # What the CMDB holds for the same resources, when its tree was pushed this run.
    servicenow = pushed_trees.get(SERVICENOW_SOURCE)
    items = (
        ({"name": node.name, "extra_fields": node.extra_fields} for node in servicenow)
        if servicenow is not None
        else None
    )
    report = detect_drift(
        parsed, inventory, utc_now(), patterns, list_unclaimed=False, servicenow=items
    )
    summaries = _summaries(report)
    postures: Dict[str, Tuple[str, str]] = {}
    for element_id in parsed.runtime:
        status, parts = summaries.get(element_id, (IN_SYNC, []))
        postures[element_id] = (status, _bounded(parts))
    return postures


# A field one posture step sets on a node, with its value.
Stamp = Tuple[ResourceNode, str, object]


def _drift_stamps(
    nodes: Sequence[ResourceNode],
    parsed: ParsedManifest,
    patterns: Optional[Mapping[str, ReferencePattern]],
    pushed_trees: Mapping[str, Sequence[ResourceNode]],
) -> List[Stamp]:
    postures = drift_postures(parsed, patterns, pushed_trees)
    by_id = {node.id: node for node in nodes}
    stamps: List[Stamp] = []
    for element_id, (status, summary) in postures.items():
        node = by_id.get(f"{ELEMENT_NODE_ID_PREFIX}{element_id}")
        if node is not None:
            stamps += [(node, DRIFT_STATUS, status), (node, DRIFT_SUMMARY, summary)]
    return stamps


def _declaration_stamps(nodes: Sequence[ResourceNode], parsed: ParsedManifest) -> List[Stamp]:
    """What an element's AI governance declaration requires, and the AIGF
    mitigations the model's controls cite, as registry sources."""
    declared: Mapping[str, AiGovernance] = parsed.ai_governance
    if not declared:
        return []
    controls = ", ".join(parsed.calm.aigf_control_ids) if parsed.calm is not None else ""
    by_id = {node.id: node for node in nodes}
    stamps: List[Stamp] = []
    for element_id, declaration in declared.items():
        node = by_id.get(f"{ELEMENT_NODE_ID_PREFIX}{element_id}")
        if node is None:
            continue
        if declaration.guardrails_required is not None:
            stamps.append((node, AI_GUARDRAILS_REQUIRED, declaration.guardrails_required))
        if declaration.human_in_the_loop is not None:
            stamps.append((node, AI_HUMAN_IN_THE_LOOP, declaration.human_in_the_loop))
        if controls:
            stamps.append((node, DECLARED_AIGF_CONTROLS, controls))
    return stamps


@dataclass(frozen=True)
class ArchitectureRun:
    """What the architecture source read this run, for its nodes' drift status."""

    parsed: ParsedManifest
    patterns: Optional[Mapping[str, ReferencePattern]] = None


@dataclass(frozen=True)
class _Step:
    name: str
    fields: Tuple[str, ...]
    stamps: Callable[[], List[Stamp]]


def stamp_posture(
    source: str,
    nodes: Sequence[ResourceNode],
    pushed_trees: Mapping[str, Sequence[ResourceNode]],
    architecture: Optional[ArchitectureRun] = None,
) -> None:
    """Stamps every posture ``nodes`` have. ``pushed_trees`` are the trees pushed
    earlier in the run, by source; ``architecture`` is given for the architecture
    source's own tree.

    Each posture is worked out for the whole tree before any node is given it, so
    one that fails leaves every node as it was: it is logged and audited, and each
    node is marked so that the mapper keeps the values Ardoq holds for its fields
    rather than empty them as no longer sourced. A mark a node arrives with is
    dropped first: only a step of this run may set one."""
    for node in nodes:
        node.extra_fields.pop(UNSETTLED_POSTURE_FIELDS, None)
    today = utc_now().date()
    steps = [
        _Step(
            "vulnerability exposure posture",
            (VR_EXPOSURE_POSTURE,),
            lambda: _each(
                nodes, VR_EXPOSURE_POSTURE, lambda node: vr_exposure_posture(node, today)
            ),
        ),
        _Step(
            "life cycle posture",
            (LIFECYCLE_POSTURE,),
            lambda: _each(nodes, LIFECYCLE_POSTURE, lambda node: lifecycle_posture(node, today)),
        ),
        _Step(
            "dog-tag status",
            (DOG_TAG_STATUS,),
            lambda: _each(nodes, DOG_TAG_STATUS, dog_tag_status),
        ),
        _Step(
            "AI governance posture",
            (AI_GOVERNANCE_POSTURE,),
            lambda: _ai_stamps(nodes, pushed_trees),
        ),
    ]
    if architecture is not None:
        run = architecture
        steps += [
            _Step(
                "AI declarations",
                (AI_GUARDRAILS_REQUIRED, AI_HUMAN_IN_THE_LOOP, DECLARED_AIGF_CONTROLS),
                lambda: _declaration_stamps(nodes, run.parsed),
            ),
            _Step(
                "drift status",
                (DRIFT_STATUS, DRIFT_SUMMARY),
                lambda: _drift_stamps(nodes, run.parsed, run.patterns, pushed_trees),
            ),
        ]
    for step in steps:
        try:
            stamps = step.stamps()
        except Exception as error:
            logger.error(
                "[%s] The %s could not be worked out; no node is given one, and Ardoq "
                "keeps the values it holds: %s",
                sanitize_for_log(source, 64),
                step.name,
                sanitize_for_log(error),
                exc_info=True,
            )
            _audit.log(
                "posture.failed",
                tree_source=sanitize_for_log(source, 64),
                posture=step.name,
                error=type(error).__name__,
            )
            _keep_unsettled(nodes, step.fields)
            continue
        for node, name, value in stamps:
            node.extra_fields.setdefault(name, value)


def _keep_unsettled(nodes: Sequence[ResourceNode], fields: Sequence[str]) -> None:
    """Marks each node's ``fields`` as unsettled this run (UNSETTLED_POSTURE_FIELDS)."""
    for node in nodes:
        held: object = node.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
        known = {str(name) for name in held} if is_json_array(held) else set[str]()
        node.extra_fields[UNSETTLED_POSTURE_FIELDS] = sorted(known | set(fields))


def _each(
    nodes: Sequence[ResourceNode],
    field_name: str,
    evaluate: Callable[[ResourceNode], Optional[str]],
) -> List[Stamp]:
    stamps: List[Stamp] = []
    for node in nodes:
        value = evaluate(node)
        if value is not None:
            stamps.append((node, field_name, value))
    return stamps


def _ai_stamps(
    nodes: Sequence[ResourceNode], pushed_trees: Mapping[str, Sequence[ResourceNode]]
) -> List[Stamp]:
    servicenow = nodes if nodes and nodes[0].source == SERVICENOW_SOURCE else None
    inventory = ai_inventory(servicenow or pushed_trees.get(SERVICENOW_SOURCE))

    def posture(node: ResourceNode) -> Optional[str]:
        return ai_governance_posture(node, inventory)

    return _each(nodes, AI_GOVERNANCE_POSTURE, posture)
