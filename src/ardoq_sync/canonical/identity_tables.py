"""The tables identity resolution keeps (Task 2): their names, columns and DDL.

``identity_resolution`` writes them and offers these names as its own, so the
other tasks and the tests name them there.
"""

from typing import Tuple

from ardoq_sync.canonical.csdm import CSDM_DOMAIN
from ardoq_sync.canonical.exposure_and_assets import ATTRIBUTE_TYPES, EXPOSURE_AND_ASSET_ATTRIBUTES
from ardoq_sync.canonical.site_rotation_views import ATTRIBUTE_TYPES as ROTATION_ATTRIBUTE_TYPES
from ardoq_sync.canonical.site_rotation_views import ROTATION_ATTRIBUTES
from ardoq_sync.canonical.statements import Columns, create_table

CANONICAL_ENTITY_TABLE = "canonical_entity"
RISK_SCORE = "inherent_risk_score"
# The canonical columns in order; inherent_risk_score is derived, the rest survive.
ENTITY_ATTRIBUTES: Tuple[str, ...] = (
    "canonical_name",
    "entity_type",
    "c4_level",
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
    RISK_SCORE,
    "pattern_id",
    "pattern_role",
    "pattern_conformance",
    "exploitation_state",
    "dog_tag_apm",
    "dog_tag_trmp",
    "csdm_class",
    CSDM_DOMAIN,
    "csdm_lifecycle_stage",
    "csdm_lifecycle_status",
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "cost_center",
    # The AI governance of the entity (ADR 0030).
    "ai_risk_tier",
    "ai_approval_status",
    "ai_model_family",
    "ai_hosting_type",
    # The asset life cycle and vulnerability exposure of the entity (ADR 0032).
    *EXPOSURE_AND_ASSET_ATTRIBUTES,
    # Where the entity is active and how often it must move (ADR 0033).
    *ROTATION_ATTRIBUTES,
)
_ENTITY_ATTRIBUTE_TYPES = {RISK_SCORE: "BIGINT", **ATTRIBUTE_TYPES, **ROTATION_ATTRIBUTE_TYPES}
# Attributes added after the first release (ADR 0022, 0023, 0030, 0032, 0033). Each is
# nullable, so a table created before them gains them by ALTER TABLE (statements.evolve_table).
EVOLVED_ATTRIBUTES: Tuple[str, ...] = ENTITY_ATTRIBUTES[ENTITY_ATTRIBUTES.index("dog_tag_apm") :]
CANONICAL_ENTITY_COLUMNS: Columns = (
    ("enterprise_entity_id", "STRING"),
    ("record_status", "STRING"),
    ("surviving_enterprise_id", "STRING"),
    *((name, _ENTITY_ATTRIBUTE_TYPES.get(name, "STRING")) for name in ENTITY_ATTRIBUTES),
    ("contributing_sources", "ARRAY<STRING>"),
    ("_attr_provenance", "MAP<STRING, STRING>"),
    ("first_seen_at", "TIMESTAMP"),
    ("last_seen_batch_id", "STRING"),
    ("updated_at", "TIMESTAMP"),
)
CREATE_CANONICAL_ENTITY = create_table(
    CANONICAL_ENTITY_COLUMNS,
    frozenset({"enterprise_entity_id", "record_status"}),
    change_data_feed=True,
)

CANDIDATES_TABLE = "entity_match_candidates"
EXCLUSIONS_TABLE = "entity_match_exclusions"
KEYS_TABLE = "entity_match_keys"
# The records a run resolves, written once a run so paging them reads one table.
SCOPE_TABLE = "entity_match_scope"
XREF_TABLE = "entity_xref"
HISTORY_TABLE = "entity_merge_history"

CANDIDATE_COLUMNS: Columns = (
    ("node_id_a", "STRING"),
    ("node_id_b", "STRING"),
    ("match_rule", "STRING"),
    ("confidence_score", "DOUBLE"),
    ("evaluated_batch_id", "STRING"),
    ("evaluated_at", "TIMESTAMP"),
    ("outcome", "STRING"),
)
EXCLUSION_COLUMNS: Columns = (
    ("node_id_a", "STRING"),
    ("node_id_b", "STRING"),
    ("reason", "STRING"),
    ("excluded_by", "STRING"),
    ("excluded_at", "TIMESTAMP"),
)
KEY_COLUMNS: Columns = (
    ("node_id", "STRING"),
    ("source_system", "STRING"),
    ("match_rule", "STRING"),
    ("match_key", "STRING"),
    ("cleansed_name", "STRING"),
)
XREF_COLUMNS: Columns = (
    ("source_system", "STRING"),
    ("source_record_id", "STRING"),
    ("enterprise_entity_id", "STRING"),
    ("match_rule", "STRING"),
    ("first_seen_batch_id", "STRING"),
    ("last_seen_batch_id", "STRING"),
    ("source_updated_at", "TIMESTAMP"),
    ("updated_at", "TIMESTAMP"),
)
HISTORY_COLUMNS: Columns = (
    ("event_id", "STRING"),
    ("retired_enterprise_id", "STRING"),
    ("surviving_enterprise_id", "STRING"),
    ("event_type", "STRING"),
    ("reason_rule", "STRING"),
    ("run_id", "STRING"),
    ("event_timestamp", "TIMESTAMP"),
)
OUTCOME_COLUMNS: Columns = (
    ("node_id_a", "STRING"),
    ("node_id_b", "STRING"),
    ("match_rule", "STRING"),
    ("outcome", "STRING"),
)
ASSIGNMENT_COLUMNS: Columns = (
    ("source_system", "STRING"),
    ("source_record_id", "STRING"),
    ("enterprise_entity_id", "STRING"),
    ("match_rule", "STRING"),
)
MINTED_COLUMNS: Columns = (("enterprise_entity_id", "STRING"), ("fresh", "BOOLEAN"))
_NOT_NULL = frozenset(
    {
        "node_id_a",
        "node_id_b",
        "match_rule",
        "evaluated_batch_id",
        "evaluated_at",
        "outcome",
        "reason",
        "excluded_by",
        "excluded_at",
        "node_id",
        "source_system",
        "match_key",
        "source_record_id",
        "enterprise_entity_id",
        "updated_at",
        "event_id",
        "retired_enterprise_id",
        "surviving_enterprise_id",
        "event_type",
        "reason_rule",
        "run_id",
        "event_timestamp",
    }
)

CREATE_CANDIDATES = create_table(CANDIDATE_COLUMNS, _NOT_NULL)
CREATE_EXCLUSIONS = create_table(EXCLUSION_COLUMNS, _NOT_NULL)
CREATE_KEYS = create_table(KEY_COLUMNS, _NOT_NULL)
SCOPE_COLUMNS: Columns = (("node_id", "STRING"), ("enterprise_entity_id", "STRING"))
CREATE_SCOPE = create_table(SCOPE_COLUMNS, frozenset({"node_id"}))
CREATE_XREF = create_table(XREF_COLUMNS, _NOT_NULL, change_data_feed=True)
CREATE_HISTORY = create_table(HISTORY_COLUMNS, _NOT_NULL, change_data_feed=True)
