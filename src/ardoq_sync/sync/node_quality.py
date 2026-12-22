"""How complete each node the sync pushes to Ardoq is.

A scored node offers ``data_quality_score`` (0 to 100, the share of its expected
attributes present and valid), ``data_quality_status`` (``Complete``,
``Incomplete`` below 100, ``Critical Gap`` below 50) and ``missing_required_fields``
as ATTRIBUTE_REGISTRY sources, so an Ardoq Broadcast can ask its owner for what is
missing. A default is no answer: an UNSPECIFIED criticality or an UNCLASSIFIED
sensitivity counts as missing, as the canonical model's scorecard counts it.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

from ardoq_sync.csdm import (
    BUSINESS_APPLICATION_TYPE,
    INFRASTRUCTURE_CLASSES,
    TECHNOLOGY_PRODUCT_TYPE,
)
from ardoq_sync.models import (
    ARCHITECTURE_METADATA_TYPES,
    CRITICALITY_KEYS,
    REGION_KEYS,
    SENSITIVITY_KEYS,
    C4Level,
    ResourceNode,
)
from ardoq_sync.security_findings.catalog import FINDING_TYPE
from ardoq_sync.source_descriptors import (
    ANSIBLE_SOURCE,
    KUBERNETES_SOURCE,
    SERVICENOW_SOURCE,
    TRAIT_DRAWING,
    TRAIT_WORK,
    sources_with,
)
from ardoq_sync.source_descriptors import ARCHITECTURE_SOURCE as ARCHITECTURE_SOURCE
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_INVALID_FIELD, DOG_TAG_TRMP_FIELD

COMPLETE_SCORE = 100
# At or above this a record is Incomplete; below it, a Critical Gap.
PARTIAL_FLOOR = 50
STATUS_COMPLETE = "Complete"
STATUS_INCOMPLETE = "Incomplete"
STATUS_CRITICAL_GAP = "Critical Gap"

SCORE_FIELD = "data_quality_score"
STATUS_FIELD = "data_quality_status"
MISSING_FIELD = "missing_required_fields"

# The attributes a node may lack, as Ardoq readers know them.
OWNER = "Owner"
CRITICALITY = "Application_Criticality"
SENSITIVITY = "Data_Sensitivity"
REGION = "Region"
C4_LEVEL = "C4_Level"
TECHNOLOGIES = "Technologies"
# The dog-tag every discovered resource should carry, and the keys a ServiceNow
# Business Application or Technology Product holds itself (ADR 0022).
DOG_TAG = "Dog_Tag"
INVALID_DOG_TAG = "Invalid_Dog_Tag"
DOG_TAG_APM = "Dog_Tag_APM"
DOG_TAG_TRMP = "Dog_Tag_TRMP"
CSDM_LIFECYCLE_STAGE = "CSDM_Lifecycle_Stage"
CSDM_LIFECYCLE_STATUS = "CSDM_Lifecycle_Status"
TBM_TOWER = "TBM_Tower"
_DEFAULTS = {CRITICALITY: "unspecified", SENSITIVITY: "unclassified"}

# Sources whose nodes are drawings of the estate, not part of it.
DRAWING_SOURCES = frozenset(sources_with(TRAIT_DRAWING))
# Work on the estate, such as a Jira epic: it has no estate owner to ask (ADR 0034).
WORK_SOURCES = frozenset(sources_with(TRAIT_WORK))
# Sources that discover running resources: each of their nodes runs somewhere.
RUNTIME_SOURCES: Tuple[str, ...] = tuple(sorted(PROVIDER_SOURCES.values()))
_HOSTING_LEVELS = frozenset({C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value})
# Below their accounts, regions, datacenters and groups, these sources' nodes are
# resources, and a resource should carry a dog-tag.
_TAGGED_SOURCES = frozenset({*RUNTIME_SOURCES, ANSIBLE_SOURCE, KUBERNETES_SOURCE})
_RESOURCE_DEPTH = 2
_EXPECTED_BY_TYPE: Mapping[str, Tuple[str, ...]] = {
    BUSINESS_APPLICATION_TYPE: (
        DOG_TAG_APM,
        CSDM_LIFECYCLE_STAGE,
        CSDM_LIFECYCLE_STATUS,
        TBM_TOWER,
    ),
    TECHNOLOGY_PRODUCT_TYPE: (DOG_TAG_TRMP, CSDM_LIFECYCLE_STAGE, TBM_TOWER),
}


def status(score: int) -> str:
    if score >= COMPLETE_SCORE:
        return STATUS_COMPLETE
    if score >= PARTIAL_FLOOR:
        return STATUS_INCOMPLETE
    return STATUS_CRITICAL_GAP


def percentage(present: int, expected: int) -> int:
    """``present`` of ``expected`` as a whole percentage, halves rounded up as SQL
    ``round`` rounds them."""
    return (200 * present + expected) // (2 * expected)


@dataclass(frozen=True)
class NodeQuality:
    score: int
    status: str
    missing: Tuple[str, ...]

    def fields(self) -> Dict[str, Any]:
        return {
            SCORE_FIELD: self.score,
            STATUS_FIELD: self.status,
            MISSING_FIELD: ", ".join(self.missing),
        }


def _value(flat_extras: Mapping[str, Any], keys: Iterable[str]) -> Optional[str]:
    for key in keys:
        value = flat_extras.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
            return str(value).strip()
    return None


def _absent(name: str, value: Optional[str]) -> bool:
    """No value, or the default that stands for none."""
    return value is None or value.lower() == _DEFAULTS.get(name)


def _needs_dog_tag(node: ResourceNode) -> bool:
    """A discovered resource: a cloud, VMware or Ansible resource, or a CI ServiceNow
    discovered."""
    if node.source == SERVICENOW_SOURCE:
        return node.resource_type in INFRASTRUCTURE_CLASSES
    return node.source in _TAGGED_SOURCES and node.depth >= _RESOURCE_DEPTH


def _expected(node: ResourceNode) -> Tuple[str, ...]:
    expected = [OWNER, CRITICALITY, SENSITIVITY]
    hosted = node.c4_level in _HOSTING_LEVELS and node.source not in DRAWING_SOURCES
    if node.source in RUNTIME_SOURCES or hosted:
        expected.append(REGION)
    if node.source == ARCHITECTURE_SOURCE:
        expected += [C4_LEVEL, TECHNOLOGIES]
    if _needs_dog_tag(node):
        expected.append(DOG_TAG)
    if node.source == SERVICENOW_SOURCE:
        expected += _EXPECTED_BY_TYPE.get(node.resource_type, ())
    # A malformed tag is a defect of its own, whether or not a valid key sits beside it.
    if node.extra_fields.get(DOG_TAG_INVALID_FIELD):
        expected.append(INVALID_DOG_TAG)
    return tuple(expected)


def node_quality(
    node: ResourceNode, flat_extras: Mapping[str, Any], owner_email: Optional[str]
) -> Optional[NodeQuality]:
    """How complete a node is, from its flattened extra fields and its valid owner
    address. None for what an architecture repository publishes about other things
    (risks, patterns, the technology catalogue), which has no estate owner to ask,
    for a drawing's documents, pages, groups and shapes without a C4 level, and for
    work on the estate, such as a project or an epic. A shape drawn at a C4 level is
    scored, without the region a drawing does not say."""
    if node.source == ARCHITECTURE_SOURCE and node.resource_type in ARCHITECTURE_METADATA_TYPES:
        return None
    if node.resource_type == FINDING_TYPE:
        # A security finding is said of a resource; it has no owner or region to ask.
        return None
    if node.source in DRAWING_SOURCES and node.c4_level is None:
        return None
    if node.source in WORK_SOURCES:
        return None
    criticality = _value(flat_extras, CRITICALITY_KEYS)
    if criticality is None and node.nfr_requirements.get("tier") is not None:
        criticality = str(node.nfr_requirements["tier"])
    values: Dict[str, Optional[str]] = {
        OWNER: owner_email,
        CRITICALITY: criticality,
        SENSITIVITY: _value(flat_extras, SENSITIVITY_KEYS),
        REGION: _value(flat_extras, REGION_KEYS),
        C4_LEVEL: node.c4_level,
        TECHNOLOGIES: "declared" if any(t.get("name") for t in node.technologies) else None,
        DOG_TAG: _value(flat_extras, (DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD)),
        DOG_TAG_APM: _value(flat_extras, (DOG_TAG_APM_FIELD,)),
        DOG_TAG_TRMP: _value(flat_extras, (DOG_TAG_TRMP_FIELD,)),
        CSDM_LIFECYCLE_STAGE: _value(flat_extras, ("csdm_lifecycle_stage",)),
        CSDM_LIFECYCLE_STATUS: _value(flat_extras, ("csdm_lifecycle_status",)),
        TBM_TOWER: _value(flat_extras, ("tbm_tower",)),
        INVALID_DOG_TAG: None,
    }
    expected = _expected(node)
    missing = tuple(sorted(name for name in expected if _absent(name, values[name])))
    score = percentage(len(expected) - len(missing), len(expected))
    return NodeQuality(score, status(score), missing)


@dataclass
class SourceQuality:
    """One source's scored nodes in one run."""

    source: str
    nodes: int = 0
    score_total: int = 0
    statuses: Dict[str, int] = field(default_factory=dict[str, int])
    missing: Dict[str, int] = field(default_factory=dict[str, int])

    def add(self, quality: NodeQuality) -> None:
        self.nodes += 1
        self.score_total += quality.score
        self.statuses[quality.status] = self.statuses.get(quality.status, 0) + 1
        for name in quality.missing:
            self.missing[name] = self.missing.get(name, 0) + 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "scoredNodes": self.nodes,
            "averageScore": round(self.score_total / self.nodes, 1) if self.nodes else None,
            "completeNodes": self.statuses.get(STATUS_COMPLETE, 0),
            "incompleteNodes": self.statuses.get(STATUS_INCOMPLETE, 0),
            "criticalGapNodes": self.statuses.get(STATUS_CRITICAL_GAP, 0),
            "missingOwner": self.missing.get(OWNER, 0),
            "unclassifiedSensitivity": self.missing.get(SENSITIVITY, 0),
            "missing": dict(sorted(self.missing.items())),
        }
