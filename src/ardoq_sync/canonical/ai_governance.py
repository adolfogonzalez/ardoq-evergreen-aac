"""AI governance in the canonical model (ADR 0030).

What makes a record or an entity an AI one, the vocabulary its four survived
attributes hold, the relationship types restricted data reaches an AI system by,
and the Gold view ``vw_ai_governance_current`` the posture metric view reads.
Statement text is built only from constants; every relation name is quoted and
validated by its caller.
"""

from typing import Mapping, Tuple

from ardoq_sync.architecture.ai_products import (
    AI_RESOURCE_TYPE_KEYS,
    AZURE_AI_ACCOUNT_KINDS,
    AZURE_COGNITIVE_ACCOUNT,
)
from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS
from ardoq_sync.csdm import AI_CSDM_CLASSES, AI_RUNTIME_CLASSES
from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with
from ardoq_sync.store.uc_semantics import Semantics, semantics_for

AI_RISK_TIER = "ai_risk_tier"
AI_APPROVAL_STATUS = "ai_approval_status"
AI_MODEL_FAMILY = "ai_model_family"
AI_HOSTING_TYPE = "ai_hosting_type"
AI_ATTRIBUTES: Tuple[str, ...] = (
    AI_RISK_TIER,
    AI_APPROVAL_STATUS,
    AI_MODEL_FAMILY,
    AI_HOSTING_TYPE,
)
UNACCEPTABLE = "UNACCEPTABLE"
AI_RISK_TIERS: Tuple[str, ...] = (UNACCEPTABLE, "HIGH", "MEDIUM", "LOW")
HIGH_RISK_TIERS: Tuple[str, ...] = (UNACCEPTABLE, "HIGH")
UNAPPROVED_STATUSES: Tuple[str, ...] = ("REJECTED", "UNAPPROVED")
EXTERNAL = "EXTERNAL"
RESTRICTED_SENSITIVITIES: Tuple[str, ...] = ("RESTRICTED", "SECRET")
# What turns either word into its opposite, and how it may be joined to the word.
_NEGATIONS: Tuple[str, ...] = ("UN", "NON", "NOT")
SENSITIVITY_LABEL_LENGTH = 100
GROUNDED_ON = "GROUNDED_ON"
# The relationships by which an AI system reads the data of what it points at.
DATA_FLOW_TYPES: Tuple[str, ...] = (GROUNDED_ON, "CONSUMES", "DEPENDS_ON")
# Where an architecture element's canonical record lists its grounding datasets.
GROUNDED_ON_PATH = "$.groundedOn"
SERVICENOW = "ServiceNow"
AI_RUNTIME_ENTITY_CLASSES: Tuple[str, ...] = (classes.AI_FUNCTION, classes.AI_APPLICATION)
# The sources whose discovered resources may be AI ones.
AI_CLOUD_TOKENS: Tuple[str, ...] = tuple(
    SOURCE_TABLE_TOKENS[source] for source in sources_with(TRAIT_CLOUD)
)
_UNCONDITIONAL_TYPE_KEYS: Tuple[str, ...] = tuple(
    key for key in AI_RESOURCE_TYPE_KEYS if key != AZURE_COGNITIVE_ACCOUNT
)

SHADOW_AI_RESOURCE = "SHADOW_AI_RESOURCE"
UNAPPROVED_AI_IN_PROD = "UNAPPROVED_AI_IN_PROD"
RESTRICTED_DATA_TO_EXTERNAL_AI = "RESTRICTED_DATA_TO_EXTERNAL_AI"
AI_ANOMALY_CODES: Tuple[str, ...] = (
    SHADOW_AI_RESOURCE,
    UNAPPROVED_AI_IN_PROD,
    RESTRICTED_DATA_TO_EXTERNAL_AI,
)


def sql_list(values: Tuple[str, ...]) -> str:
    """Literals of this module's vocabulary, which holds no quote or backslash."""
    for value in values:
        if "'" in value or "\\" in value:
            raise ValueError(f"AI literal {value!r} may not hold a quote or a backslash.")
    return ", ".join(f"'{value}'" for value in values)


def _type_key(entity_type: str) -> str:
    # The classifier keys an AWS type with hyphens; a cleansed type keeps its colons.
    return f"replace(lower({entity_type}), '::', '-')"


_KIND_SQL = (
    "lower(coalesce(nullif(trim(get_json_object(attributes_json, '$.extra_fields.kind')), ''), "
    "nullif(trim(get_json_object(attributes_json, '$.kind')), '')))"
)
# The kind of an Azure Cognitive Services account that makes it an AI product.
AZURE_AI_KIND_SQL = (
    f"CASE WHEN {_type_key('entity_type')} = '{AZURE_COGNITIVE_ACCOUNT}' "
    f"AND {_KIND_SQL} IN ({sql_list(AZURE_AI_ACCOUNT_KINDS)}) THEN {_KIND_SQL} END"
)


def ai_runtime_record_sql(token: str) -> str:
    """A predicate, never null, true of a cleansed row of ``<token>_clean`` that is a
    running AI system: a ServiceNow AI Function or AI Application, or a cloud
    resource of an AI resource type."""
    if token == SOURCE_TABLE_TOKENS[SERVICENOW]:
        runtime = sql_list(AI_RUNTIME_ENTITY_CLASSES)
        return f"coalesce({classes.class_sql(token)} IN ({runtime}), false)"
    if token not in AI_CLOUD_TOKENS:
        return "false"
    return (
        f"coalesce({_type_key('entity_type')} IN ({sql_list(_UNCONDITIONAL_TYPE_KEYS)}) "
        f"OR {AZURE_AI_KIND_SQL} IS NOT NULL, false)"
    )


def ai_entity_sql(prefix: str = "") -> str:
    """A predicate, never null, true of a canonical entity that is an AI one: an AI
    attribute is set, its CSDM class is an AI class, or its type is an AI resource
    type. An Azure Cognitive Services account is one by its model family, which
    survivorship takes from the account's kind."""
    attributes = " OR ".join(f"{prefix}{name} IS NOT NULL" for name in AI_ATTRIBUTES)
    return (
        f"coalesce({attributes} OR {prefix}csdm_class IN ({sql_list(AI_CSDM_CLASSES)}) "
        f"OR {_type_key(prefix + 'entity_type')} IN ({sql_list(_UNCONDITIONAL_TYPE_KEYS)}), false)"
    )


def ai_discovered_entity_sql(prefix: str = "") -> str:
    """A predicate, never null, true of an entity whose type is a cloud AI resource
    type: what discovery finds running, whoever else holds a record of it."""
    return (
        f"coalesce({_type_key(prefix + 'entity_type')} IN ({sql_list(_UNCONDITIONAL_TYPE_KEYS)}) "
        f"OR ({_type_key(prefix + 'entity_type')} = '{AZURE_COGNITIVE_ACCOUNT}' "
        f"AND {prefix}{AI_MODEL_FAMILY} IS NOT NULL), false)"
    )


def ai_runtime_entity_sql(prefix: str = "") -> str:
    """A predicate, never null, true of an entity that is a running AI system: a
    ServiceNow AI Function or AI Application, or a discovered AI resource."""
    return (
        f"(coalesce({prefix}csdm_class IN ({sql_list(AI_RUNTIME_CLASSES)}), false) "
        f"OR {ai_discovered_entity_sql(prefix)})"
    )


def restricted_sensitivity_sql(prefix: str = "") -> str:
    """A predicate, never null, true of a sensitivity label whose first hundred
    characters hold RESTRICTED or SECRET as the end of a word with nothing negating
    that occurrence, as the policy gate reads one."""
    words = "|".join(RESTRICTED_SENSITIVITIES)
    label = f"upper(substr({prefix}data_sensitivity, 1, {SENSITIVITY_LABEL_LENGTH}))"
    negated = f"({'|'.join(_NEGATIONS)})[ _-]?({words})"
    kept = f"regexp_replace({label}, '{negated}', '#')"
    return f"coalesce({kept} RLIKE '({words})([^A-Z0-9]|$)', false)"


def unapproved_sql(prefix: str = "") -> str:
    """A predicate, never null, true of an entity that may not run: rejected,
    unapproved, or of the unacceptable tier."""
    return (
        f"coalesce({prefix}{AI_APPROVAL_STATUS} IN ({sql_list(UNAPPROVED_STATUSES)}), false) "
        f"OR coalesce({prefix}{AI_RISK_TIER} = '{UNACCEPTABLE}', false)"
    )


KNOWN_AI_RISK_TIER_RULE = (
    f"coalesce({AI_RISK_TIER} IS NULL OR {AI_RISK_TIER} IN ({sql_list(AI_RISK_TIERS)}), false)"
)

VIEW_AI_GOVERNANCE_CURRENT = "vw_ai_governance_current"
_ENTITY_COLUMNS: Tuple[str, ...] = (
    "enterprise_entity_id",
    "canonical_name",
    "entity_type",
    "csdm_class",
    "owner_email",
    "dog_tag_apm",
    "dog_tag_trmp",
    *AI_ATTRIBUTES,
)
VIEW_AI_GOVERNANCE_COLUMNS: Tuple[str, ...] = (
    *_ENTITY_COLUMNS,
    "has_servicenow_source",
    "is_ai_runtime",
    "is_shadow_ai",
    "fiscal_period",
    "currency_code",
    "actual_cost",
)
AI_ATTRIBUTE_COMMENTS: Mapping[str, str] = {
    AI_RISK_TIER: (
        "AI risk tier, upper-cased: UNACCEPTABLE, HIGH, MEDIUM or LOW, from ServiceNow AI "
        "Control Tower, else the declared architecture. Empty for an entity that is no AI system."
    ),
    AI_APPROVAL_STATUS: (
        "AI approval status, upper-cased, such as APPROVED, PENDING, REJECTED or UNAPPROVED, "
        "from ServiceNow AI Control Tower, else the declared architecture."
    ),
    AI_MODEL_FAMILY: (
        "The model family behind the AI system, such as its foundation model or the kind "
        "of its Azure AI account."
    ),
    AI_HOSTING_TYPE: (
        "EXTERNAL for an AI system a third party hosts, SELF_HOSTED for one the estate runs."
    ),
}
_VIEW_COLUMN_COMMENTS: Mapping[str, str] = {
    "has_servicenow_source": (
        "Whether ServiceNow holds a record of the entity; false marks shadow AI."
    ),
    "is_ai_runtime": (
        "Whether the entity is a running AI system: a ServiceNow AI Function or AI "
        "Application, or a discovered cloud AI resource."
    ),
    "is_shadow_ai": (
        "Whether the entity is a discovered cloud AI resource ServiceNow holds no record "
        "of; false for every entity until ServiceNow has records, as the finding is."
    ),
    "actual_cost": (
        "Actual cost allocated to the entity in the fiscal period, in currency_code; empty "
        "when no cost is allocated to it."
    ),
}


def ai_governance_view_body(entity_body: str, finops_body: str) -> str:
    """``vw_ai_governance_current``: each active AI entity once per fiscal period and
    currency of the cost allocated to it, or once with no cost. The arguments are the
    bodies of the current-entity and current-cost views, read as subqueries. Cost rows
    are narrowed to the AI entities before they are summed, so the view never
    aggregates the cost of the whole estate."""
    columns = ", ".join(f"e.{name}" for name in _ENTITY_COLUMNS)
    has_servicenow = f"coalesce(array_contains(e.contributing_sources, '{SERVICENOW}'), false)"
    current = (
        f"SELECT * FROM ({entity_body}) e "  # noqa: S608
        "WHERE e.enterprise_entity_id = e.current_enterprise_entity_id "
        f"AND e.current_record_status = '{ACTIVE}'"
    )
    ai = (
        f"SELECT {columns}, {has_servicenow} AS has_servicenow_source, "  # noqa: S608
        f"{ai_runtime_entity_sql('e.')} AS is_ai_runtime, "
        f"{ai_discovered_entity_sql('e.')} AND NOT {has_servicenow} AND EXISTS ("
        f"SELECT 1 FROM current s WHERE array_contains(s.contributing_sources, '{SERVICENOW}')"
        f") AS is_shadow_ai FROM current e WHERE {ai_entity_sql('e.')}"
    )
    costs = (
        "SELECT enterprise_entity_id, fiscal_period, currency_code, "  # noqa: S608
        f"sum(actual_cost) AS actual_cost FROM ({finops_body}) f "
        "WHERE NOT is_unallocated "
        "AND enterprise_entity_id IN (SELECT enterprise_entity_id FROM ai) "
        "GROUP BY enterprise_entity_id, fiscal_period, currency_code"
    )
    return (
        f"WITH current AS ({current}), ai AS ({ai}) "  # noqa: S608
        "SELECT ai.*, c.fiscal_period, c.currency_code, c.actual_cost "
        f"FROM ai LEFT JOIN ({costs}) c ON c.enterprise_entity_id = ai.enterprise_entity_id"
    )


def ai_governance_view_semantics(column_comments: Mapping[str, str]) -> Semantics:
    return semantics_for(
        "Each active AI entity once per fiscal period and currency of the cost allocated "
        "to it. Count entities as distinct enterprise_entity_id; sum actual_cost per "
        "currency_code.",
        VIEW_AI_GOVERNANCE_COLUMNS,
        {**column_comments, **AI_ATTRIBUTE_COMMENTS, **_VIEW_COLUMN_COMMENTS},
    )
