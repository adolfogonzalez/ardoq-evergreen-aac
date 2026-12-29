"""Entity classes of cleansed records.

Every cleansed record falls into one class, decided from what its row holds:
its source, its tree depth (``depth`` in the record), its record ID, its
cleansed entity type and its C4 level. Each source has an ordered list of
rules, the first that holds wins, and a default for the rest.

The rules are data: ``class_sql`` renders them as a ``CASE`` expression over a
cleansed row, which identity resolution uses to leave unmatched classes out of
its match keys.

``KNOWLEDGE_BASE``, ``RISK``, ``REFERENCE_PATTERN`` and ``TECHNOLOGY_STANDARD``
records are never matched by the keys they share with the estate, only a
technology standard by its TRMPnnnnn dog-tag to the ServiceNow Technology Product
Model of that number (ADR 0022). They are what a source publishes about other things,
such as the IriusRisk library, an architecture's risk register, its reference
patterns or its technology catalogue, not things the estate holds. A record ID
is compared by its prefix, so an architecture element whose own ID merely starts
with ``risk`` is not taken for a risk: a rule needs both the prefix and the type
its connector gives.

Lucidchart records are drawings of the estate (ADR 0026): a document is a
``DIAGRAM``, a page a ``DIAGRAM_PAGE``, a shape declared at a C4 level that level's
class, as declared architecture is, and any other shape or group a
``DIAGRAM_ELEMENT``.

A person of a design stands at the C4 level of the systems and is none: a
``PERSON`` is told by its type, or on a drawing by the kind its shape states,
before its level is looked at (ADR 0083). It stands for nothing in CSDM, so no
view that counts applications counts it.
"""

from dataclasses import dataclass
from typing import FrozenSet, List, Mapping, Optional, Tuple

from ardoq_sync.architecture.scorecard_fields import (
    FINDING_TYPE as SCORECARD_FINDING_TYPE,
)
from ardoq_sync.architecture.scorecard_fields import (
    ROOT_TYPE as SCORECARD_SET_TYPE,
)
from ardoq_sync.architecture.scorecard_fields import (
    SCORECARD_TYPE,
)
from ardoq_sync.architecture_decisions import DESIGN_DECISION_ID_PREFIX, DESIGN_DECISION_TYPE
from ardoq_sync.architecture_findings import EVALUATION_TYPE, FINDING_TYPE, RECORD_ID_PREFIX
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.csdm import (
    AI_APPLICATION_CLASS,
    AI_DIGITAL_ASSET_TYPE,
    AI_FUNCTION_CLASS,
    AI_PRODUCT_MODEL_TYPE,
    ARCHITECTURE_DECISION_TYPE,
    BUSINESS_APPLICATION_TYPE,
    BUSINESS_OFFERING_TYPE,
    HARDWARE_ASSET_TYPE,
    HARDWARE_PRODUCT_MODEL_TYPE,
    SAAS_SUBSCRIPTION_TYPE,
    SOFTWARE_ENTITLEMENT_TYPE,
    TECHNICAL_OFFERING_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
    VALUE_STREAM_STAGE_TYPE,
    VALUE_STREAM_TYPE,
)
from ardoq_sync.lucid_design_attributes import KIND_FIELD as DESIGN_KIND_FIELD
from ardoq_sync.models import ARCHITECTURE_METADATA_TYPES
from ardoq_sync.source_descriptors import (
    TRAIT_DRAWING,
    TRAIT_STATEMENT,
    TRAIT_WORK,
    sources_with,
    table_tokens_with,
)

CLOUD_ACCOUNT = "CLOUD_ACCOUNT"
CLOUD_GROUPING = "CLOUD_GROUPING"
CLOUD_RESOURCE = "CLOUD_RESOURCE"
PERSON = "PERSON"
SOFTWARE_SYSTEM = "SOFTWARE_SYSTEM"
CONTAINER = "CONTAINER"
COMPONENT = "COMPONENT"
CODE_ELEMENT = "CODE_ELEMENT"
DEPLOYMENT_NODE = "DEPLOYMENT_NODE"
INFRASTRUCTURE_NODE = "INFRASTRUCTURE_NODE"
INFRASTRUCTURE_GROUPING = "INFRASTRUCTURE_GROUPING"
RISK = "RISK"
REFERENCE_PATTERN = "REFERENCE_PATTERN"
TECHNOLOGY_STANDARD = "TECHNOLOGY_STANDARD"
REPOSITORY = "REPOSITORY"
DATA_DOMAIN = "DATA_DOMAIN"
DATA_ASSET = "DATA_ASSET"
THREAT_MODEL = "THREAT_MODEL"
THREAT_MODEL_COMPONENT = "THREAT_MODEL_COMPONENT"
THREAT_MODEL_ITEM = "THREAT_MODEL_ITEM"
KNOWLEDGE_BASE = "KNOWLEDGE_BASE"
INTEGRATION = "INTEGRATION"
ORGANIZATION = "ORGANIZATION"
# The CSDM 5.0 classes of ServiceNow records (ADR 0022).
BUSINESS_CAPABILITY = "BUSINESS_CAPABILITY"
BUSINESS_APPLICATION = "BUSINESS_APPLICATION"
INFORMATION_OBJECT = "INFORMATION_OBJECT"
SDLC_COMPONENT = "SDLC_COMPONENT"
APPLICATION_SERVICE = "APPLICATION_SERVICE"
TECHNICAL_SERVICE = "TECHNICAL_SERVICE"
TECHNICAL_SERVICE_OFFERING = "TECHNICAL_SERVICE_OFFERING"
BUSINESS_SERVICE = "BUSINESS_SERVICE"
BUSINESS_SERVICE_OFFERING = "BUSINESS_SERVICE_OFFERING"
TECHNOLOGY_PRODUCT = "TECHNOLOGY_PRODUCT"
CMDB_GROUPING = "CMDB_GROUPING"
# The AI Control Tower classes of ServiceNow records (ADR 0030).
AI_PRODUCT_MODEL = "AI_PRODUCT_MODEL"
AI_DIGITAL_ASSET = "AI_DIGITAL_ASSET"
AI_FUNCTION = "AI_FUNCTION"
AI_APPLICATION = "AI_APPLICATION"
# The asset classes of ServiceNow Hardware and Software Asset Management (ADR 0032).
HARDWARE_PRODUCT_MODEL = "HARDWARE_PRODUCT_MODEL"
HARDWARE_ASSET = "HARDWARE_ASSET"
SOFTWARE_ENTITLEMENT = "SOFTWARE_ENTITLEMENT"
SAAS_SUBSCRIPTION = "SAAS_SUBSCRIPTION"
# The business architecture records of ServiceNow (ADR 0046).
VALUE_STREAM = "VALUE_STREAM"
VALUE_STREAM_STAGE = "VALUE_STREAM_STAGE"
# Lucidchart documents, pages and the shapes on them that declare no C4 level.
DIAGRAM = "DIAGRAM"
DIAGRAM_PAGE = "DIAGRAM_PAGE"
DIAGRAM_ELEMENT = "DIAGRAM_ELEMENT"
# A Jira site, its projects and their epics: work on the estate, tied to an
# application by its dog-tag (ADR 0034).
DELIVERY_TOOL = "DELIVERY_TOOL"
DELIVERY_PROJECT = "DELIVERY_PROJECT"
DELIVERY_EPIC = "DELIVERY_EPIC"
# What a cloud's own security service says is wrong with a resource (ADR 0048):
# a record under the resource, never a resource of the estate itself.
SECURITY_FINDING = "SECURITY_FINDING"
# What the policy engine and the drift comparison say of an architecture
# (ADR 0079): a record of the architecture source's batch, never an element of
# a design and never a resource of the estate.
ARCHITECTURE_FINDING = "ARCHITECTURE_FINDING"
# A decision of an architecture that ServiceNow or a design holds (ADR 0084): it
# says something of what it governs and is no part of the estate.
ARCHITECTURE_DECISION = "ARCHITECTURE_DECISION"
# How an application scored and each rule it fails (ADR 0090): a statement of an
# application, read from the records of the estate and no part of it.
ARCHITECTURE_SCORECARD = "ARCHITECTURE_SCORECARD"
OTHER = "OTHER"

# Classes whose records identity resolution never matches.
UNMATCHED_CLASSES: Tuple[str, ...] = (
    KNOWLEDGE_BASE,
    RISK,
    REFERENCE_PATTERN,
    TECHNOLOGY_STANDARD,
    SECURITY_FINDING,
    ARCHITECTURE_FINDING,
    ARCHITECTURE_DECISION,
    ARCHITECTURE_SCORECARD,
)
# The type the cloud connectors give a finding's record
# (ardoq_sync.security_findings.catalog.FINDING_TYPE), cleansed.
SECURITY_FINDING_TYPE = "securityfinding"
# The types the sync gives the comparison of the architects' designs with what
# runs, and each difference it lists
# (ardoq_sync.lucid_design_attributes.CONSISTENCY_TYPE and FINDING_TYPE), cleansed.
DESIGN_CONSISTENCY_TYPE = "luciddesignconsistency"
DESIGN_FINDING_TYPE = "luciddesignfinding"
DESIGN_CONSISTENCY_TYPES: Tuple[str, ...] = (DESIGN_CONSISTENCY_TYPE, DESIGN_FINDING_TYPE)
# The types the sync gives the record of a policy or drift evaluation and each
# finding of one (ardoq_sync.architecture_findings), cleansed.
ARCHITECTURE_EVALUATION_TYPE = EVALUATION_TYPE.lower()
ARCHITECTURE_FINDING_TYPE = FINDING_TYPE.lower()
ARCHITECTURE_FINDING_TYPES: Tuple[str, ...] = (
    ARCHITECTURE_EVALUATION_TYPE,
    ARCHITECTURE_FINDING_TYPE,
)
# The types of a decision of ServiceNow and of a design (ADR 0084), cleansed.
ARCHITECTURE_DECISION_TYPES: Tuple[str, ...] = (
    ARCHITECTURE_DECISION_TYPE.lower(),
    DESIGN_DECISION_TYPE.lower(),
)
# The types of the set of scorecards, of a scorecard and of a rule an application
# fails (ADR 0090), cleansed.
SCORECARD_TYPES: Tuple[str, ...] = (
    SCORECARD_SET_TYPE.lower(),
    SCORECARD_TYPE.lower(),
    SCORECARD_FINDING_TYPE.lower(),
)
# Every type of a record that says something of the estate and is no part of it.
FINDING_TYPES: Tuple[str, ...] = (
    SECURITY_FINDING_TYPE,
    *ARCHITECTURE_FINDING_TYPES,
    *ARCHITECTURE_DECISION_TYPES,
    *SCORECARD_TYPES,
)

# Record ID prefixes and types as the connectors write them: architecture_as_code
# (NODE_ID_PREFIX, RISK_REGISTER_TYPE, RISK_TYPE, PATTERN_TYPE,
# PATTERN_BUILDING_BLOCK_TYPE, TECHNOLOGY_CATALOGUE_TYPE, TECHNOLOGY_STANDARD_TYPE),
# models.PATTERN_NODE_ID_PREFIX, models.TECHNOLOGY_NODE_ID_PREFIX, github, iriusrisk,
# collibra and ansible. Types are compared cleansed: case-folded, single-spaced.
ARCHITECTURE_RISK_PREFIX = "architecture-as-code-risk"
ARCHITECTURE_PATTERN_PREFIX = "architecture-as-code-pattern-"
# What starts the ID of an evaluation's record and of a finding's.
ARCHITECTURE_FINDING_PREFIX = f"{RECORD_ID_PREFIX}_"
ARCHITECTURE_TECHNOLOGY_PREFIX = "architecture-as-code-technology-"
GITHUB_REPOSITORY_PREFIX = "github-repo-"
IRIUSRISK_PROJECT_PREFIX = "iriusrisk-project-"
JIRA_PROJECT_PREFIX = "jira-project-"
JIRA_EPIC_PREFIX = "jira-epic-"
IRIUSRISK_COMPONENT_PREFIX = "iriusrisk-component-"
# ServiceNow types as the connector writes them (ardoq_sync.csdm), cleansed, to their
# classes. A Discovery CI is in the class the cloud, VMware or Ansible record of the
# same resource is in: a virtual machine, database or volume is a cloud resource, a
# server or an application instance an infrastructure node.
SERVICENOW_TYPE_CLASSES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (BUSINESS_APPLICATION, (BUSINESS_APPLICATION_TYPE.lower(),)),
    (TECHNOLOGY_PRODUCT, (TECHNOLOGY_PRODUCT_TYPE.lower(),)),
    (ARCHITECTURE_DECISION, (ARCHITECTURE_DECISION_TYPE.lower(),)),
    (AI_PRODUCT_MODEL, (AI_PRODUCT_MODEL_TYPE.lower(),)),
    (AI_DIGITAL_ASSET, (AI_DIGITAL_ASSET_TYPE.lower(),)),
    (AI_FUNCTION, (AI_FUNCTION_CLASS,)),
    (AI_APPLICATION, (AI_APPLICATION_CLASS,)),
    (HARDWARE_PRODUCT_MODEL, (HARDWARE_PRODUCT_MODEL_TYPE.lower(),)),
    (HARDWARE_ASSET, (HARDWARE_ASSET_TYPE.lower(),)),
    (SOFTWARE_ENTITLEMENT, (SOFTWARE_ENTITLEMENT_TYPE.lower(),)),
    (SAAS_SUBSCRIPTION, (SAAS_SUBSCRIPTION_TYPE.lower(),)),
    (VALUE_STREAM, (VALUE_STREAM_TYPE.lower(),)),
    (VALUE_STREAM_STAGE, (VALUE_STREAM_STAGE_TYPE.lower(),)),
    (BUSINESS_CAPABILITY, ("cmdb_ci_business_capability",)),
    (INFORMATION_OBJECT, ("cmdb_ci_information_object",)),
    (SDLC_COMPONENT, ("cmdb_ci_sdlc_component",)),
    (APPLICATION_SERVICE, ("cmdb_ci_service_discovered", "cmdb_ci_service_auto")),
    (TECHNICAL_SERVICE, ("cmdb_ci_service_technical",)),
    (TECHNICAL_SERVICE_OFFERING, (TECHNICAL_OFFERING_TYPE.lower(),)),
    (BUSINESS_SERVICE, ("cmdb_ci_service_business",)),
    (BUSINESS_SERVICE_OFFERING, (BUSINESS_OFFERING_TYPE.lower(),)),
    (CLOUD_RESOURCE, ("cmdb_ci_vm_instance", "cmdb_ci_db_instance", "cmdb_ci_storage_volume")),
    (
        INFRASTRUCTURE_NODE,
        (
            "cmdb_ci_server",
            "cmdb_ci_linux_server",
            "cmdb_ci_win_server",
            "cmdb_ci_appl",
            # Hardware the connector reads only with hardware assets on (ADR 0032).
            "cmdb_ci_esx_server",
            "cmdb_ci_rack",
            "cmdb_ci_chassis_server",
        ),
    ),
)


@dataclass(frozen=True)
class ClassRule:
    """A class and the conditions, all of which must hold, that give it."""

    entity_class: str
    min_depth: Optional[int] = None
    max_depth: Optional[int] = None
    id_prefix: Optional[str] = None
    types: Tuple[str, ...] = ()
    c4_level: Optional[str] = None
    design_kind: Optional[str] = None


def _cloud() -> Tuple[ClassRule, ...]:
    return (
        ClassRule(CLOUD_ACCOUNT, 0, 0),
        ClassRule(CLOUD_GROUPING, 1, 1),
        ClassRule(CLOUD_RESOURCE, min_depth=2),
    )


# What a design calls a person: the type of an element, which a CALM actor gets
# too, and the kind of a shape. Both as a cleansed record holds them.
_PERSON_TYPE = "person"
_PERSON_KIND = "person"

_C4_CLASSES = (
    ("Context", SOFTWARE_SYSTEM),
    ("Container", CONTAINER),
    ("Component", COMPONENT),
    ("Code", CODE_ELEMENT),
    ("DeploymentNode", DEPLOYMENT_NODE),
    ("InfrastructureNode", INFRASTRUCTURE_NODE),
)


def _cloud_with_findings() -> Tuple[ClassRule, ...]:
    """A cloud whose connector also reads its security findings: a finding sits
    under its resource, deeper than any resource, and is told apart by its type."""
    return (ClassRule(SECURITY_FINDING, types=(SECURITY_FINDING_TYPE,)), *_cloud())


CLASS_RULES: Mapping[str, Tuple[ClassRule, ...]] = {
    "aws": _cloud_with_findings(),
    "azure": _cloud_with_findings(),
    "gcp": _cloud_with_findings(),
    "oci": _cloud_with_findings(),
    # Datacenter, then cluster or standalone group, then the virtual infrastructure.
    "vmware": _cloud(),
    "architectureascode": (
        # No element's ID starts as these do, so the prefix and the type agree.
        ClassRule(
            ARCHITECTURE_FINDING,
            id_prefix=ARCHITECTURE_FINDING_PREFIX,
            types=ARCHITECTURE_FINDING_TYPES,
        ),
        ClassRule(
            ARCHITECTURE_DECISION,
            id_prefix=DESIGN_DECISION_ID_PREFIX,
            types=(DESIGN_DECISION_TYPE.lower(),),
        ),
        ClassRule(RISK, id_prefix=ARCHITECTURE_RISK_PREFIX, types=("risk register", "risk")),
        ClassRule(
            REFERENCE_PATTERN,
            id_prefix=ARCHITECTURE_PATTERN_PREFIX,
            types=("reference pattern", "pattern building block"),
        ),
        ClassRule(
            TECHNOLOGY_STANDARD,
            id_prefix=ARCHITECTURE_TECHNOLOGY_PREFIX,
            types=("technology catalogue", "technology standard"),
        ),
        ClassRule(PERSON, types=(_PERSON_TYPE,)),
        *(ClassRule(entity_class, c4_level=level) for level, entity_class in _C4_CLASSES),
    ),
    "github": (ClassRule(REPOSITORY, id_prefix=GITHUB_REPOSITORY_PREFIX),),
    "collibra": (
        ClassRule(DATA_DOMAIN, types=("collibracommunity", "collibradomain")),
        # A system Collibra registers is an application, as a declared one is.
        ClassRule(SOFTWARE_SYSTEM, types=("collibrasystem",)),
    ),
    "iriusrisk": (
        ClassRule(THREAT_MODEL, id_prefix=IRIUSRISK_PROJECT_PREFIX),
        ClassRule(THREAT_MODEL_COMPONENT, id_prefix=IRIUSRISK_COMPONENT_PREFIX),
    ),
    "ansible": (
        ClassRule(INFRASTRUCTURE_GROUPING, max_depth=1),
        ClassRule(INFRASTRUCTURE_NODE, min_depth=2, types=("awxhost",)),
    ),
    # The workspace, then its catalogs and resource groups, then what they hold: a
    # schema is data, a warehouse, cluster, job, pipeline or endpoint a resource.
    "databricks": (
        ClassRule(CLOUD_ACCOUNT, 0, 0),
        ClassRule(CLOUD_GROUPING, 1, 1),
        ClassRule(DATA_ASSET, min_depth=2, types=("databricksschema",)),
        ClassRule(CLOUD_RESOURCE, min_depth=2),
    ),
    # The cluster, then its namespaces, then the workloads, Services and Ingresses.
    "kubernetes": _cloud(),
    "jira": (
        ClassRule(DELIVERY_PROJECT, id_prefix=JIRA_PROJECT_PREFIX),
        ClassRule(DELIVERY_EPIC, id_prefix=JIRA_EPIC_PREFIX),
    ),
    # The document, its pages, then the shapes and groups on them.
    "lucidchart": (
        # What the sync says of the designs against what runs is no drawing's page.
        ClassRule(DIAGRAM_ELEMENT, types=DESIGN_CONSISTENCY_TYPES),
        ClassRule(DIAGRAM, 0, 0),
        ClassRule(DIAGRAM_PAGE, 1, 1),
        ClassRule(PERSON, min_depth=2, design_kind=_PERSON_KIND),
        *(
            ClassRule(entity_class, min_depth=2, c4_level=level)
            for level, entity_class in _C4_CLASSES
        ),
    ),
    # The instance and its groups, then the CSDM records.
    "servicenow": (
        ClassRule(CMDB_GROUPING, max_depth=1),
        *(
            ClassRule(entity_class, min_depth=2, types=types)
            for entity_class, types in SERVICENOW_TYPE_CLASSES
        ),
    ),
}
# Sources whose records are drawings of the estate, and their table tokens. A
# drawing is its own entity: never matched to the estate, and not scored as it.
DRAWING_SOURCES: Tuple[str, ...] = sources_with(TRAIT_DRAWING)
DRAWING_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_DRAWING)
# Sources whose records are work on the estate, and their table tokens: related to
# an application by a dog-tag, never matched to it and never part of it.
WORK_SOURCES: Tuple[str, ...] = sources_with(TRAIT_WORK)
WORK_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_WORK)
# Sources whose records are statements about applications, and their table tokens:
# never matched, never related to anything and never part of the estate (ADR 0090).
STATEMENT_SOURCES: Tuple[str, ...] = sources_with(TRAIT_STATEMENT)
STATEMENT_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_STATEMENT)
NON_ESTATE_SOURCES: Tuple[str, ...] = (
    *DRAWING_SOURCES,
    "IriusRiskLibrary",
    *WORK_SOURCES,
    *STATEMENT_SOURCES,
)
METADATA_TYPES: Tuple[str, ...] = tuple(
    sorted(name.lower() for name in ARCHITECTURE_METADATA_TYPES)
)


def not_a_drawing_sql(sources: str = "contributing_sources") -> str:
    """A predicate true of an entity that has a source besides a drawing; ``sources``
    is its ARRAY<STRING> of contributing sources. A drawing's records are never
    matched, so an entity of one is an entity of that drawing alone."""
    return " AND ".join(
        f"NOT (size({sources}) = 1 AND array_contains({sources}, '{source}'))"
        for source in DRAWING_SOURCES
    )


def not_a_finding_sql(entity_type: str = "entity_type") -> str:
    """A predicate true of an entity that is no finding: no security finding
    (ADR 0048), no policy or drift finding or evaluation of an architecture
    (ADR 0079), no decision of one (ADR 0084) and no scorecard or rule failed of
    an application (ADR 0090). Each is an entity of its own,
    many to a resource or to a design: counted with the estate it would
    outnumber it."""
    types = ", ".join(_text(name) for name in FINDING_TYPES)
    return f"lower(coalesce({entity_type}, '')) NOT IN ({types})"


def estate_entity_sql(
    sources: str = "contributing_sources",
    c4_level: str = "c4_level",
    entity_type: str = "entity_type",
) -> str:
    """A predicate true of a real estate entity: excludes drawings, threat-library
    items, unmatched ArchitectureAsCode metadata singletons (risk registers,
    risks, reference patterns, building blocks, and unmerged technology standards)
    and security findings, which are never matched and so are entities of their own."""
    non_estate = " AND ".join(
        f"NOT (size({sources}) = 1 AND array_contains({sources}, {_text(source)}))"
        for source in NON_ESTATE_SOURCES
    )
    metadata_types = ", ".join(_text(name) for name in METADATA_TYPES)
    not_metadata = (
        f"NOT (size({sources}) = 1 AND array_contains({sources}, 'ArchitectureAsCode') "
        f"AND {c4_level} IS NULL AND lower(coalesce({entity_type}, '')) IN ({metadata_types}))"
    )
    return f"{non_estate} AND {not_metadata} AND {not_a_finding_sql(entity_type)}"


DEFAULT_CLASSES: Mapping[str, str] = {
    "collibra": DATA_ASSET,
    "iriusrisk": THREAT_MODEL_ITEM,
    "iriusrisklibrary": KNOWLEDGE_BASE,
    "ibm_ace": INTEGRATION,
    "ibm_b2bi": INTEGRATION,
    "entrio": ORGANIZATION,
    "lucidchart": DIAGRAM_ELEMENT,
    "jira": DELIVERY_TOOL,
    "architecturescorecard": ARCHITECTURE_SCORECARD,
}


def rules_of(token: str) -> Tuple[ClassRule, ...]:
    if token not in SOURCE_TABLE_TOKENS.values():
        raise ValueError(f"Unknown source token: {token}")
    return CLASS_RULES.get(token, ())


def default_of(token: str) -> str:
    return DEFAULT_CLASSES.get(token, OTHER)


def classes_of(token: str) -> FrozenSet[str]:
    """Every class a record of this source can fall in."""
    return frozenset(rule.entity_class for rule in rules_of(token)) | {default_of(token)}


def has_unmatched_classes(token: str) -> bool:
    """Whether some record of this source can fall in a class that is never matched."""
    return bool(classes_of(token) & set(UNMATCHED_CLASSES))


# --- SQL -----------------------------------------------------------------------

# try_cast: a record's JSON is the source's, and ANSI mode fails the statement on text.
_DEPTH_SQL = "try_cast(get_json_object(attributes_json, '$.depth') AS INT)"
_DESIGN_KIND_SQL = f"trim(get_json_object(attributes_json, '$.extra_fields.{DESIGN_KIND_FIELD}'))"


def _text(value: str) -> str:
    if "'" in value or "\\" in value:
        raise ValueError(f"Class literal {value!r} may not hold a quote or a backslash.")
    return f"'{value}'"


def _condition_sql(rule: ClassRule) -> str:
    parts: List[str] = []
    if rule.min_depth is not None:
        parts.append(f"{_DEPTH_SQL} >= {int(rule.min_depth)}")
    if rule.max_depth is not None:
        parts.append(f"{_DEPTH_SQL} <= {int(rule.max_depth)}")
    if rule.id_prefix is not None:
        # left() compares the prefix exactly; LIKE would read "_" as a wildcard.
        parts.append(f"left(source_record_id, {len(rule.id_prefix)}) = {_text(rule.id_prefix)}")
    if rule.types:
        parts.append(f"entity_type IN ({', '.join(_text(t) for t in rule.types)})")
    if rule.c4_level is not None:
        parts.append(f"c4_level = {_text(rule.c4_level)}")
    if rule.design_kind is not None:
        parts.append(f"{_DESIGN_KIND_SQL} = {_text(rule.design_kind)}")
    return " AND ".join(parts) if parts else "true"


def class_sql(token: str) -> str:
    """The class of a row of ``<token>_clean``, as SQL that is never null."""
    branches = " ".join(
        f"WHEN coalesce({_condition_sql(rule)}, false) THEN {_text(rule.entity_class)}"
        for rule in rules_of(token)
    )
    default = _text(default_of(token))
    return f"CASE {branches} ELSE {default} END" if branches else default


def matchable_sql(token: str) -> Optional[str]:
    """A predicate true for the rows of ``<token>_clean`` that may be matched, or
    None when every row of the source may."""
    if not has_unmatched_classes(token):
        return None
    unmatched = ", ".join(_text(c) for c in UNMATCHED_CLASSES)
    return f"{class_sql(token)} NOT IN ({unmatched})"
