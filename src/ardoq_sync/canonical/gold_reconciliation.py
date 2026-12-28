"""Task 5: Gold tables, foreign key reconciliation and redirect views (ADR 0015).

``GoldReconciler.reconcile`` keeps ``<gold>`` in step with the canonical layer:

- ``dim_entity`` is a type 2 dimension of ``canonical_entity``. A row whose
  content changed is closed (``__END_AT``) and a new version opened, in one
  ``MERGE``. An unchanged row is not written.
- ``fact_entity_exposures`` gains the exposures of each batch it lacks, once.
  ``fact_entity_relationships`` is upserted from ``canonical_relationship``.
  Both keep the enterprise IDs a row first named (``original_...``) and the
  current ones.
- The current IDs are then reconciled. Every fact row that names an ID one of
  the recent ``entity_merge_history`` events touched has its current ID set to
  ``coalesce(m.surviving_enterprise_id, original)``.
- The three ``vw_`` views compute the same expression when queried, so a reader
  never meets a retired ID, even before this task's ``MERGE`` has run.
- Every Gold relation, and ``canonical_entity``, carries table and column comments,
  and the facts' informational foreign keys name ``canonical_entity``'s primary
  key, so Unity Catalog and Genie know what each column means and how the
  relations join (``ardoq_sync.store.uc_semantics``). Comments and keys never fail
  the task.

``m`` is the merge history as Task 3 collapsed it. It holds each ID a ``MERGE``
event retired, with the final survivor its ``MERGED`` row in
``canonical_entity`` names. The raw history is not one-to-one: an ID may have
several events, a chain A to B to C needs every hop, and a split restores an ID
that a merge once retired.

No canonical row is changed. A fact row is never deleted before its retention
window ends.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    runtime_checkable,
)

from ardoq_sync.canonical.ai_governance import (
    VIEW_AI_GOVERNANCE_COLUMNS,
    VIEW_AI_GOVERNANCE_CURRENT,
    ai_governance_view_body,
    ai_governance_view_semantics,
)
from ardoq_sync.canonical.bronze_silver import (
    CREATE_BATCH_LOG,
    CREATE_CLEAN,
    CREATE_EXPOSURES,
    CREATE_QUARANTINE,
    EXPOSURE_COLUMNS,
    QUARANTINE_TABLE,
    clean_table,
    exposures_table,
    validate_run_id,
)
from ardoq_sync.canonical.exposure_and_assets import (
    VIEW_IT_ASSET_LIFECYCLE_COLUMNS,
    VIEW_IT_ASSET_LIFECYCLE_CURRENT,
    VIEW_VR_EXPOSURE_COLUMNS,
    VIEW_VR_EXPOSURE_CURRENT,
    VR_ATTRIBUTES,
    asset_lifecycle_view_body,
    asset_lifecycle_view_semantics,
    vr_exposure_view_body,
    vr_exposure_view_semantics,
)
from ardoq_sync.canonical.finops import (
    ALLOCATED_RECORD_COLUMNS,
    CREATE_FINOPS_CLEAN,
    CREATE_FINOPS_FACT,
    FINOPS_BACKFILL,
    FINOPS_COLUMN_COMMENTS,
    FINOPS_DERIVED_CURRENT,
    FINOPS_FACT_SEMANTICS,
    FINOPS_FACT_TABLE,
    FINOPS_RECONCILE,
    FINOPS_RETENTION,
    FINOPS_UPSERT,
    FINOPS_VIEW_SEMANTICS,
    VIEW_FINOPS_COLUMNS,
    VIEW_FINOPS_CURRENT,
    finops_gold_values,
    finops_view_body,
)
from ardoq_sync.canonical.identity_resolution import (
    CREATE_HISTORY,
    CREATE_XREF,
    HISTORY_TABLE,
    XREF_TABLE,
)
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.masking_agreement import SyncMasking
from ardoq_sync.canonical.redirects import REDIRECTS, TOUCHED, redirects
from ardoq_sync.canonical.relationships import (
    CANONICAL_RELATIONSHIP_TABLE,
    CREATE_CANONICAL_RELATIONSHIP,
)
from ardoq_sync.canonical.site_rotation_views import PLACEMENT_ATTRIBUTES, versioned_provenance_sql
from ardoq_sync.canonical.statements import (
    COLUMN_COMMENTS,
    Columns,
    CreatedTables,
    bind,
    column_list,
    create_table,
    evolve_table,
    quoted,
    validated_names,
)
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_COLUMNS,
    CANONICAL_ENTITY_PRIMARY_KEY,
    CANONICAL_ENTITY_SEMANTICS,
    CANONICAL_ENTITY_TABLE,
    CREATE_CANONICAL_ENTITY,
    ENTITY_ATTRIBUTES,
    EVOLVED_ATTRIBUTES,
)
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.store.masking_record import TABLE_MASKING_RECORD, MaskingRecord, MaskingSetting
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    ForeignKey,
    Key,
    MetricView,
    Relation,
    Semantics,
    UnityCatalogSemantics,
    semantics_for,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

DIM_ENTITY_TABLE = "dim_entity"
EXPOSURES_FACT_TABLE = "fact_entity_exposures"
RELATIONSHIPS_FACT_TABLE = "fact_entity_relationships"
RECONCILIATION_LOG_TABLE = "gold_reconciliation_log"
VIEW_ENTITY_CURRENT = "vw_canonical_entity_current"
VIEW_EXPOSURES_CURRENT = "vw_fact_entity_exposures_current"
VIEW_RELATIONSHIPS_CURRENT = "vw_fact_entity_relationships_current"
GOLD_VIEWS: Tuple[str, ...] = (
    VIEW_ENTITY_CURRENT,
    VIEW_EXPOSURES_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
    VIEW_FINOPS_CURRENT,
    VIEW_AI_GOVERNANCE_CURRENT,
    VIEW_IT_ASSET_LIFECYCLE_CURRENT,
    VIEW_VR_EXPOSURE_CURRENT,
)
# Facts, and relationships no source asserts, are kept this long.
FACT_RETENTION_DAYS = 400

# The dimension versions what an entity is, not when its records were last seen:
# last_seen_batch_id moves on every run and updated_at on every write.
_DIM_SOURCE: Columns = tuple(
    column
    for column in CANONICAL_ENTITY_COLUMNS
    if column[0] not in ("last_seen_batch_id", "updated_at")
)
DIM_ENTITY_COLUMNS: Columns = _DIM_SOURCE + (
    ("_row_hash", "STRING"),
    ("__START_AT", "TIMESTAMP"),
    ("__END_AT", "TIMESTAMP"),
)
EXPOSURES_FACT_COLUMNS: Columns = (
    ("exposure_fact_id", "STRING"),
    ("batch_id", "STRING"),
    ("observed_at", "TIMESTAMP"),
    ("original_enterprise_entity_id", "STRING"),
    ("enterprise_entity_id", "STRING"),
    ("source_system", "STRING"),
    ("source_record_id", "STRING"),
    ("provider", "STRING"),
    ("intel_key", "STRING"),
    ("intel_kind", "STRING"),
    ("cve_id", "STRING"),
    ("exploitation_state", "STRING"),
    ("match_method", "STRING"),
    ("matched_on", "STRING"),
    ("reconciled_at", "TIMESTAMP"),
)
RELATIONSHIPS_FACT_COLUMNS: Columns = (
    ("relationship_id", "STRING"),
    ("relationship_type", "STRING"),
    ("original_source_enterprise_entity_id", "STRING"),
    ("original_target_enterprise_entity_id", "STRING"),
    ("source_enterprise_entity_id", "STRING"),
    ("target_enterprise_entity_id", "STRING"),
    ("record_status", "STRING"),
    ("contributing_sources", "ARRAY<STRING>"),
    ("first_seen_at", "TIMESTAMP"),
    ("last_seen_batch_id", "STRING"),
    ("updated_at", "TIMESTAMP"),
    ("reconciled_at", "TIMESTAMP"),
)
RECONCILIATION_LOG_COLUMNS: Columns = (
    ("run_id", "STRING"),
    ("history_watermark", "STRING"),
    ("reconciled_at", "TIMESTAMP"),
)
CREATE_DIM_ENTITY = create_table(
    DIM_ENTITY_COLUMNS,
    frozenset({"enterprise_entity_id", "record_status", "_row_hash", "__START_AT"}),
)
CREATE_EXPOSURES_FACT = create_table(
    EXPOSURES_FACT_COLUMNS,
    frozenset(
        {
            "exposure_fact_id",
            "batch_id",
            "observed_at",
            "source_system",
            "source_record_id",
            "provider",
            "intel_key",
        }
    ),
)
CREATE_RELATIONSHIPS_FACT = create_table(
    RELATIONSHIPS_FACT_COLUMNS,
    frozenset(
        {
            "relationship_id",
            "relationship_type",
            "original_source_enterprise_entity_id",
            "original_target_enterprise_entity_id",
            "source_enterprise_entity_id",
            "target_enterprise_entity_id",
            "record_status",
        }
    ),
)
CREATE_RECONCILIATION_LOG = create_table(
    RECONCILIATION_LOG_COLUMNS, frozenset({"run_id", "reconciled_at"})
)


def _row_hash() -> str:
    def part(name: str) -> str:
        return versioned_provenance_sql() if name == "_attr_provenance" else name

    # Vulnerability counts move with every scan and the remediation status with the
    # calendar. Hashed, each would open a version a run; a version keeps them as
    # they stood when it opened, and the current views hold them as they are.
    # Where an entity is active moves as often; the placement ledger keeps it (ADR 0033).
    unversioned = ("enterprise_entity_id", *VR_ATTRIBUTES, *PLACEMENT_ATTRIBUTES)
    tracked = [name for name, _ in _DIM_SOURCE if name not in unversioned]
    return (
        "sha2(to_json(named_struct("
        + ", ".join(f"'{name}', {part(name)}" for name in tracked)
        + ")), 256)"
    )


def _dim_merge() -> str:
    names = [name for name, _ in _DIM_SOURCE]
    hashed = f"SELECT {', '.join(names)}, {_row_hash()} AS _row_hash FROM IDENTIFIER(:canonical)"  # noqa: S608
    # The classic type 2 MERGE: every entity once under its key, which closes a
    # changed current row, and each changed entity again under a null key, which
    # matches nothing and so inserts its new version.
    return (
        "MERGE INTO IDENTIFIER(:dim) t USING ("  # noqa: S608
        f"SELECT h.enterprise_entity_id AS _merge_key, h.* FROM ({hashed}) h UNION ALL "
        f"SELECT CAST(NULL AS STRING) AS _merge_key, h.* FROM ({hashed}) h "
        "JOIN IDENTIFIER(:dim) d ON d.enterprise_entity_id = h.enterprise_entity_id "
        "AND d.__END_AT IS NULL AND d._row_hash <> h._row_hash) s "
        "ON t.enterprise_entity_id = s._merge_key AND t.__END_AT IS NULL "
        "WHEN MATCHED AND t._row_hash <> s._row_hash THEN UPDATE SET "
        "__END_AT = CAST(:valid_at AS TIMESTAMP) "
        f"WHEN NOT MATCHED THEN INSERT ({column_list(DIM_ENTITY_COLUMNS)}) VALUES ("
        f"{column_list(_DIM_SOURCE, 's.')}, s._row_hash, CAST(:valid_at AS TIMESTAMP), "
        "CAST(NULL AS TIMESTAMP))"
    )


DIM_MERGE = _dim_merge()


def _exposures_append() -> str:
    source = [name for name, _ in EXPOSURE_COLUMNS]
    fact_id = (
        "sha2(to_json(named_struct("
        + ", ".join(f"'{name}', ex.{name}" for name in source)
        + ")), 256)"
    )
    # A run ID begins with its UTC start, YYYYMMDDThhmmssZ: when the batch was observed.
    observed = (
        "to_timestamp(concat(substr(ex._ingest_batch_id, 1, 8), "
        "substr(ex._ingest_batch_id, 10, 6)), 'yyyyMMddHHmmss')"
    )
    values = {
        "exposure_fact_id": fact_id,
        "batch_id": "ex._ingest_batch_id",
        "observed_at": observed,
        "original_enterprise_entity_id": "x.enterprise_entity_id",
        "enterprise_entity_id": "coalesce(m.surviving_enterprise_id, x.enterprise_entity_id)",
        "reconciled_at": "CAST(NULL AS TIMESTAMP)",
    }
    select = ", ".join(values.get(name, f"ex.{name}") for name, _ in EXPOSURES_FACT_COLUMNS)
    return (
        f"INSERT INTO IDENTIFIER(:exposures_fact) ({column_list(EXPOSURES_FACT_COLUMNS)}) "  # noqa: S608
        # A run stages each source's exposures as its own batch, and they may be loaded
        # by different runs of this task: a batch is seen per source.
        f"SELECT DISTINCT {select} FROM (SELECT e.* FROM IDENTIFIER(:exposures) e "
        "LEFT ANTI JOIN (SELECT DISTINCT batch_id, source_system "
        "FROM IDENTIFIER(:exposures_fact)) seen "
        "ON seen.batch_id = e._ingest_batch_id AND seen.source_system = e.source_system) ex "
        "LEFT JOIN IDENTIFIER(:xref) x ON x.source_system = ex.source_system "
        "AND x.source_record_id = ex.source_record_id "
        f"LEFT JOIN ({REDIRECTS}) m ON m.retired_enterprise_id = x.enterprise_entity_id"
    )


EXPOSURES_APPEND = _exposures_append()

_FACT_UPDATED = ("record_status", "contributing_sources", "last_seen_batch_id")


def _relationships_upsert() -> str:
    resolved = (
        "SELECT r.relationship_id, r.relationship_type, "  # noqa: S608
        "r.source_enterprise_entity_id AS original_source_enterprise_entity_id, "
        "r.target_enterprise_entity_id AS original_target_enterprise_entity_id, "
        "coalesce(ms.surviving_enterprise_id, r.source_enterprise_entity_id) "
        "AS source_enterprise_entity_id, "
        "coalesce(mt.surviving_enterprise_id, r.target_enterprise_entity_id) "
        "AS target_enterprise_entity_id, r.record_status, r.contributing_sources, "
        "r.first_seen_at, r.last_seen_batch_id FROM IDENTIFIER(:relationships) r "
        f"LEFT JOIN ({REDIRECTS}) ms ON ms.retired_enterprise_id = r.source_enterprise_entity_id "
        f"LEFT JOIN ({REDIRECTS}) mt ON mt.retired_enterprise_id = r.target_enterprise_entity_id"
    )
    inserted = ", ".join(
        "CAST(:updated_at AS TIMESTAMP)"
        if name == "updated_at"
        else "CAST(NULL AS TIMESTAMP)"
        if name == "reconciled_at"
        else f"s.{name}"
        for name, _ in RELATIONSHIPS_FACT_COLUMNS
    )
    changed = " OR ".join(f"NOT (t.{name} <=> s.{name})" for name in _FACT_UPDATED)
    # The original endpoints are written once; the reconcile step owns the current ones.
    return (
        f"MERGE INTO IDENTIFIER(:relationships_fact) t USING ({resolved}) s "  # noqa: S608
        f"ON t.relationship_id = s.relationship_id WHEN MATCHED AND ({changed}) THEN UPDATE SET "
        + ", ".join(f"{name} = s.{name}" for name in _FACT_UPDATED)
        + ", updated_at = CAST(:updated_at AS TIMESTAMP) "  # noqa: S608
        f"WHEN NOT MATCHED THEN INSERT ({column_list(RELATIONSHIPS_FACT_COLUMNS)}) "
        f"VALUES ({inserted})"
    )


RELATIONSHIPS_UPSERT = _relationships_upsert()

# An exposure is of a record, so it belongs to the entity that record is now: the
# crosswalk says, after a split as after a merge. A record the crosswalk no longer
# holds follows its original entity's redirect.
_EXPOSURE_ENTITY = (
    "coalesce(cx.enterprise_entity_id, m.surviving_enterprise_id, f.original_enterprise_entity_id)"
)
_EXPOSURE_RECORD = (
    "LEFT JOIN {xref} cx ON cx.source_system = f.source_system "
    "AND cx.source_record_id = f.source_record_id"
)

# Incremental FK reconciliation: only rows naming an ID a recent event touched are
# read, and only those whose current ID differs from the one resolved are written.
EXPOSURES_RECONCILE = (
    "MERGE INTO IDENTIFIER(:exposures_fact) t USING ("  # noqa: S608
    f"SELECT f.exposure_fact_id, {_EXPOSURE_ENTITY} AS enterprise_entity_id FROM ("
    "SELECT f.* FROM IDENTIFIER(:exposures_fact) f "
    f"LEFT SEMI JOIN ({TOUCHED}) x ON x.enterprise_entity_id "
    "IN (f.original_enterprise_entity_id, f.enterprise_entity_id) "
    "UNION ALL "
    "SELECT f.* FROM IDENTIFIER(:exposures_fact) f "
    "WHERE f.enterprise_entity_id IS NULL AND f.original_enterprise_entity_id IS NULL "
    "AND EXISTS (SELECT 1 FROM IDENTIFIER(:xref) ux "
    "WHERE ux.source_system = f.source_system AND ux.source_record_id = f.source_record_id)"
    ") f "
    f"{_EXPOSURE_RECORD.format(xref='IDENTIFIER(:xref)')} "
    f"LEFT JOIN ({REDIRECTS}) m ON m.retired_enterprise_id = f.original_enterprise_entity_id"
    ") s ON t.exposure_fact_id = s.exposure_fact_id "
    "WHEN MATCHED AND NOT (t.enterprise_entity_id <=> s.enterprise_entity_id) THEN UPDATE SET "
    "enterprise_entity_id = s.enterprise_entity_id, "
    "reconciled_at = CAST(:reconciled_at AS TIMESTAMP)"
)
RELATIONSHIPS_RECONCILE = (
    "MERGE INTO IDENTIFIER(:relationships_fact) t USING ("  # noqa: S608
    "SELECT f.relationship_id, "
    "coalesce(ms.surviving_enterprise_id, f.original_source_enterprise_entity_id) "
    "AS source_enterprise_entity_id, "
    "coalesce(mt.surviving_enterprise_id, f.original_target_enterprise_entity_id) "
    "AS target_enterprise_entity_id FROM ("
    "SELECT f.* FROM IDENTIFIER(:relationships_fact) f "
    f"LEFT SEMI JOIN ({TOUCHED}) x ON x.enterprise_entity_id IN ("
    "f.original_source_enterprise_entity_id, f.original_target_enterprise_entity_id, "
    "f.source_enterprise_entity_id, f.target_enterprise_entity_id)) f "
    f"LEFT JOIN ({REDIRECTS}) ms "
    "ON ms.retired_enterprise_id = f.original_source_enterprise_entity_id "
    f"LEFT JOIN ({REDIRECTS}) mt "
    "ON mt.retired_enterprise_id = f.original_target_enterprise_entity_id"
    ") s ON t.relationship_id = s.relationship_id "
    "WHEN MATCHED AND (NOT (t.source_enterprise_entity_id <=> s.source_enterprise_entity_id) "
    "OR NOT (t.target_enterprise_entity_id <=> s.target_enterprise_entity_id)) THEN UPDATE SET "
    "source_enterprise_entity_id = s.source_enterprise_entity_id, "
    "target_enterprise_entity_id = s.target_enterprise_entity_id, "
    "reconciled_at = CAST(:reconciled_at AS TIMESTAMP)"
)
EXPOSURES_RETENTION = (
    "DELETE FROM IDENTIFIER(:exposures_fact) WHERE observed_at < CAST(:retain_after AS TIMESTAMP)"
)
RELATIONSHIPS_RETENTION = (
    f"DELETE FROM IDENTIFIER(:relationships_fact) WHERE record_status <> '{ACTIVE}' "  # noqa: S608
    "AND updated_at < CAST(:retain_after AS TIMESTAMP)"
)
WATERMARK_READ = "SELECT max(history_watermark) FROM IDENTIFIER(:log)"
LAST_RECONCILED = "SELECT max(run_id) FROM IDENTIFIER(:log)"
HISTORY_HIGH = "SELECT max(run_id) FROM IDENTIFIER(:history)"
LOG_MERGE = (
    "MERGE INTO IDENTIFIER(:log) t USING (SELECT CAST(:run_id AS STRING) AS run_id, "  # noqa: S608
    "CAST(:high_watermark AS STRING) AS history_watermark, "
    "CAST(:reconciled_at AS TIMESTAMP) AS reconciled_at) s ON t.run_id = s.run_id "
    "WHEN MATCHED THEN UPDATE SET history_watermark = s.history_watermark, "
    "reconciled_at = s.reconciled_at "
    f"WHEN NOT MATCHED THEN INSERT ({column_list(RECONCILIATION_LOG_COLUMNS)}) "
    f"VALUES ({column_list(RECONCILIATION_LOG_COLUMNS, 's.')})"
)


# The exposure fact columns the exposures view passes through unchanged.
_EXPOSURE_VIEW_PASSTHROUGH: Tuple[str, ...] = tuple(
    name
    for name, _ in EXPOSURES_FACT_COLUMNS
    if name
    not in (
        "exposure_fact_id",
        "batch_id",
        "observed_at",
        "enterprise_entity_id",
        "original_enterprise_entity_id",
        "reconciled_at",
    )
)
# Each view's columns, in order, as its body selects them.
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_ENTITY_CURRENT: (
        "enterprise_entity_id",
        "current_enterprise_entity_id",
        "current_record_status",
        *ENTITY_ATTRIBUTES,
        "contributing_sources",
        "_attr_provenance",
    ),
    VIEW_EXPOSURES_CURRENT: (
        "exposure_fact_id",
        "batch_id",
        "observed_at",
        "enterprise_entity_id",
        "original_enterprise_entity_id",
        *_EXPOSURE_VIEW_PASSTHROUGH,
    ),
    VIEW_RELATIONSHIPS_CURRENT: (
        "relationship_id",
        "relationship_type",
        "source_enterprise_entity_id",
        "target_enterprise_entity_id",
        "original_source_enterprise_entity_id",
        "original_target_enterprise_entity_id",
        "contributing_sources",
        "first_seen_at",
        "last_seen_batch_id",
    ),
    VIEW_FINOPS_CURRENT: VIEW_FINOPS_COLUMNS,
    VIEW_AI_GOVERNANCE_CURRENT: VIEW_AI_GOVERNANCE_COLUMNS,
    VIEW_IT_ASSET_LIFECYCLE_CURRENT: VIEW_IT_ASSET_LIFECYCLE_COLUMNS,
    VIEW_VR_EXPOSURE_CURRENT: VIEW_VR_EXPOSURE_COLUMNS,
}
VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_ENTITY_CURRENT: semantics_for(
        "One row per enterprise ID ever issued, with the entity it resolves to now and the "
        "attributes of that entity. Count entities as distinct current_enterprise_entity_id where "
        "current_record_status is ACTIVE; a retired ID repeats its survivor.",
        VIEW_COLUMNS[VIEW_ENTITY_CURRENT],
        COLUMN_COMMENTS,
    ),
    VIEW_EXPOSURES_CURRENT: semantics_for(
        "Each threat intelligence exposure once, attributed to the entity its record is "
        "now. Join to vw_canonical_entity_current on enterprise_entity_id.",
        VIEW_COLUMNS[VIEW_EXPOSURES_CURRENT],
        COLUMN_COMMENTS,
    ),
    VIEW_RELATIONSHIPS_CURRENT: semantics_for(
        "Relationships a source asserts now, between the entities their ends are now. Join "
        "each end to vw_canonical_entity_current on enterprise_entity_id.",
        VIEW_COLUMNS[VIEW_RELATIONSHIPS_CURRENT],
        COLUMN_COMMENTS,
    ),
    VIEW_FINOPS_CURRENT: FINOPS_VIEW_SEMANTICS,
    VIEW_AI_GOVERNANCE_CURRENT: ai_governance_view_semantics(
        {**FINOPS_COLUMN_COMMENTS, **COLUMN_COMMENTS}
    ),
    VIEW_IT_ASSET_LIFECYCLE_CURRENT: asset_lifecycle_view_semantics(COLUMN_COMMENTS),
    VIEW_VR_EXPOSURE_CURRENT: vr_exposure_view_semantics(COLUMN_COMMENTS),
}
TABLE_SEMANTICS: Mapping[str, Semantics] = {
    DIM_ENTITY_TABLE: semantics_for(
        "Type 2 history of canonical entities: one row per version, the current one with an "
        "empty __END_AT.",
        [name for name, _ in DIM_ENTITY_COLUMNS],
        COLUMN_COMMENTS,
    ),
    EXPOSURES_FACT_TABLE: semantics_for(
        "Threat intelligence exposures of entities, appended once per batch, keeping the ID "
        "first recorded. Query vw_fact_entity_exposures_current.",
        [name for name, _ in EXPOSURES_FACT_COLUMNS],
        COLUMN_COMMENTS,
    ),
    RELATIONSHIPS_FACT_TABLE: semantics_for(
        "Relationships between entities, keeping the IDs first recorded. Query "
        "vw_fact_entity_relationships_current.",
        [name for name, _ in RELATIONSHIPS_FACT_COLUMNS],
        COLUMN_COMMENTS,
    ),
    RECONCILIATION_LOG_TABLE: semantics_for(
        "One row per run that reconciled Gold, with the merge history it applied.",
        [name for name, _ in RECONCILIATION_LOG_COLUMNS],
        COLUMN_COMMENTS,
    ),
    FINOPS_FACT_TABLE: FINOPS_FACT_SEMANTICS,
}


def gold_keys(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, Tuple[Key, ...]]:
    """The facts' informational foreign keys to ``canonical_entity``.

    NORELY: an entity Task 4 quarantines has no ``canonical_entity`` row, yet facts
    may name it, so the optimizer must not drop a join on the strength of these keys.
    """
    entity = Relation(catalog, schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
    key = ("enterprise_entity_id",)
    return {
        EXPOSURES_FACT_TABLE: (ForeignKey("fact_entity_exposures_entity_fk", key, entity, key),),
        RELATIONSHIPS_FACT_TABLE: (
            ForeignKey(
                "fact_entity_relationships_source_fk",
                ("source_enterprise_entity_id",),
                entity,
                key,
            ),
            ForeignKey(
                "fact_entity_relationships_target_fk",
                ("target_enterprise_entity_id",),
                entity,
                key,
            ),
        ),
        # An unallocated cost row names no entity; the key holds for the others.
        FINOPS_FACT_TABLE: (ForeignKey("fact_entity_finops_costs_entity_fk", key, entity, key),),
    }


def view_definitions(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """The Gold views' bodies. A view cannot take parameters, so its body names
    tables by quoted names built only from the validated catalog and schemas."""
    canonical = quoted(catalog, schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
    m = redirects(quoted(catalog, schemas.silver_canonical, HISTORY_TABLE), canonical)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    exposures = quoted(catalog, schemas.gold, EXPOSURES_FACT_TABLE)
    relationships = quoted(catalog, schemas.gold, RELATIONSHIPS_FACT_TABLE)
    attributes = ", ".join(
        f"c.{name}" for name in (*ENTITY_ATTRIBUTES, "contributing_sources", "_attr_provenance")
    )
    exposure_columns = ", ".join(f"f.{name}" for name in _EXPOSURE_VIEW_PASSTHROUGH)
    bodies = {
        # One row per ID ever issued, with the entity it is now.
        VIEW_ENTITY_CURRENT: (
            "SELECT e.enterprise_entity_id, "  # noqa: S608
            "coalesce(m.surviving_enterprise_id, e.enterprise_entity_id) "
            "AS current_enterprise_entity_id, c.record_status AS current_record_status, "
            f"{attributes} FROM {canonical} e "
            f"LEFT JOIN ({m}) m ON m.retired_enterprise_id = e.enterprise_entity_id "
            f"JOIN {canonical} c ON c.enterprise_entity_id = "
            "coalesce(m.surviving_enterprise_id, e.enterprise_entity_id)"
        ),
        # Each fact row once, attributed to the entity its record is now.
        VIEW_EXPOSURES_CURRENT: (
            "SELECT f.exposure_fact_id, f.batch_id, f.observed_at, "  # noqa: S608
            f"{_EXPOSURE_ENTITY} AS enterprise_entity_id, f.original_enterprise_entity_id, "
            f"{exposure_columns} FROM {exposures} f {_EXPOSURE_RECORD.format(xref=xref)} "
            f"LEFT JOIN ({m}) m ON m.retired_enterprise_id = f.original_enterprise_entity_id"
        ),
        # Relationships some source asserts now, between the entities their ends are now.
        VIEW_RELATIONSHIPS_CURRENT: (
            "SELECT f.relationship_id, f.relationship_type, "  # noqa: S608
            "coalesce(ms.surviving_enterprise_id, f.original_source_enterprise_entity_id) "
            "AS source_enterprise_entity_id, "
            "coalesce(mt.surviving_enterprise_id, f.original_target_enterprise_entity_id) "
            "AS target_enterprise_entity_id, f.original_source_enterprise_entity_id, "
            "f.original_target_enterprise_entity_id, f.contributing_sources, f.first_seen_at, "
            f"f.last_seen_batch_id FROM {relationships} f "
            f"LEFT JOIN ({m}) ms "
            "ON ms.retired_enterprise_id = f.original_source_enterprise_entity_id "
            f"LEFT JOIN ({m}) mt "
            "ON mt.retired_enterprise_id = f.original_target_enterprise_entity_id "
            f"WHERE f.record_status = '{ACTIVE}'"
        ),
        VIEW_FINOPS_CURRENT: finops_view_body(catalog, schemas),
    }
    # The active AI entities with their allocated cost, over the two bodies above: it
    # resolves merges itself, so it never waits on another view being refreshed.
    bodies[VIEW_AI_GOVERNANCE_CURRENT] = ai_governance_view_body(
        bodies[VIEW_ENTITY_CURRENT], bodies[VIEW_FINOPS_CURRENT]
    )
    # The asset and exposure postures of the current entities (ADR 0032), likewise.
    bodies[VIEW_IT_ASSET_LIFECYCLE_CURRENT] = asset_lifecycle_view_body(bodies[VIEW_ENTITY_CURRENT])
    bodies[VIEW_VR_EXPOSURE_CURRENT] = vr_exposure_view_body(bodies[VIEW_ENTITY_CURRENT])
    return bodies


class GoldTables(NamedTuple):
    dim: str
    exposures_fact: str
    relationships_fact: str
    log: str
    canonical: str
    relationships: str
    history: str
    xref: str
    exposures: str
    # The FinOps tables and the cleansed tables its allocation reads, by parameter.
    finops: Mapping[str, str]

    def values(self) -> Dict[str, str]:
        names = {name: value for name, value in self._asdict().items() if name != "finops"}
        return {**names, **self.finops}


def gold_tables(catalog: str, schemas: CanonicalSchemas) -> GoldTables:
    canonical, gold = schemas.silver_canonical, schemas.gold
    return GoldTables(
        dim=quoted(catalog, gold, DIM_ENTITY_TABLE),
        exposures_fact=quoted(catalog, gold, EXPOSURES_FACT_TABLE),
        relationships_fact=quoted(catalog, gold, RELATIONSHIPS_FACT_TABLE),
        log=quoted(catalog, gold, RECONCILIATION_LOG_TABLE),
        canonical=quoted(catalog, canonical, CANONICAL_ENTITY_TABLE),
        relationships=quoted(catalog, canonical, CANONICAL_RELATIONSHIP_TABLE),
        history=quoted(catalog, canonical, HISTORY_TABLE),
        xref=quoted(catalog, canonical, XREF_TABLE),
        exposures=exposures_table(catalog, schemas),
        finops=finops_gold_values(catalog, schemas),
    )


@dataclass
class GoldResult:
    run_id: str
    history_watermark: Optional[str] = None
    failed_stage: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


# The statements of each stage, in the order they run.
STAGES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("dimension", (DIM_MERGE,)),
    ("exposures", (EXPOSURES_APPEND,)),
    ("relationships", (RELATIONSHIPS_UPSERT,)),
    ("finops", (FINOPS_UPSERT, FINOPS_BACKFILL, FINOPS_DERIVED_CURRENT)),
    ("reconcile", (EXPOSURES_RECONCILE, RELATIONSHIPS_RECONCILE, FINOPS_RECONCILE)),
    ("retention", (EXPOSURES_RETENTION, RELATIONSHIPS_RETENTION, FINOPS_RETENTION)),
)


def _first_value(rows: Sequence[Sequence[Any]]) -> Optional[str]:
    if not rows or not rows[0] or rows[0][0] is None:
        return None
    return str(rows[0][0])


class StoredRowsOfViews(Protocol):
    """The rows of the heavy views, written by each pass
    (``ardoq_sync.canonical.stored_rows``)."""

    @property
    def failure(self) -> Optional[IntegrationError]: ...

    def tables(self) -> Sequence[Tuple[Relation, str, Semantics]]: ...

    def begin(self, run_id: str, reconciled_at: str) -> None: ...

    def refresh(
        self, views: UnityCatalogSemantics, relation: Relation, body: str, semantics: Semantics
    ) -> None: ...


class DerivedViews(Protocol):
    """Views over the redirect views (``ardoq_sync.canonical.data_quality``), refreshed
    after them in order, the tables they read, written once the views are refreshed,
    and what they say, read once Task 5 has published."""

    def tables(self) -> Sequence[Tuple[Relation, str, Semantics]]: ...

    def views(self) -> Sequence[Tuple[Relation, str, Semantics]]: ...

    def materialise(self) -> None: ...

    def evaluate(self, run_id: str) -> None: ...


@runtime_checkable
class EvolvedTables(Protocol):
    """Derived views whose tables gain columns between releases. ``evolve`` adds
    the columns a table made by an earlier release lacks, before any view that
    selects them is refreshed: a view cannot name a column its table has not."""

    def evolve(self) -> None: ...


@runtime_checkable
class LateTables(Protocol):
    """Derived tables Task 5 writes last of all, once the run is logged: a table
    that is costly to write and that nothing else of the task reads, so its
    failure stops nothing but itself. ``late_stage`` is the stage the task
    names when the write fails; ``late_views`` are the views that read the
    table, which ``write_late`` returns and whose masked rows are then written
    again, also when the write failed: the run is logged by then, and a view
    that compares the table with the log answers otherwise than before it.
    ``write_late`` is handed the time the pass began as the log holds it,
    which tells two passes as of one batch apart."""

    @property
    def late_stage(self) -> str: ...

    @property
    def late_views(self) -> Collection[str]: ...

    def write_late(self, run_id: str, reconciled_at: str) -> Collection[str]: ...


@runtime_checkable
class LateChain(Protocol):
    """Several sets of derived views, of which some write a table last."""

    def late(self) -> Sequence[LateTables]: ...


class Ledger(Protocol):
    """What Task 5 records of a batch once its facts are reconciled (ADR 0033)."""

    def reconcile(self, run_id: str, now: datetime) -> None: ...


class GoldReconciler:
    """Runs Task 5 against the SQL warehouse."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        catalog: str,
        schemas: CanonicalSchemas,
        clock: Callable[[], datetime] = utc_now,
        metric_views: Optional[
            Callable[[str, CanonicalSchemas], Sequence[Tuple[Relation, MetricView]]]
        ] = None,
        derived: Optional[DerivedViews] = None,
        created: Optional[CreatedTables] = None,
        ledger: Optional[Ledger] = None,
        masking: Optional[ViewMasking] = None,
        sync_masking: Optional[SyncMasking] = None,
        stored: Optional[StoredRowsOfViews] = None,
    ) -> None:
        """``sync_masking`` is given by a job that runs on its own, which checks
        its masking against the sync's (ADR 0061).
        ``metric_views`` gives the governed metric views over the Gold views
        (``ardoq_sync.canonical.genie_ontology``); they are refreshed after the views
        and never fail the task. ``derived`` views are refreshed after the redirect
        views and evaluated after the metric views; evaluating never fails the task.
        ``stored`` writes the rows of the views it names as they are refreshed; a
        view whose rows it cannot write fails the task once the run is logged."""
        self._log = logging.getLogger(f"{__name__}.GoldReconciler")
        self._audit = AuditLogger("GoldReconciler")
        self.catalog, self.schemas = validated_names(catalog, schemas)
        self._client = client
        self._created = created or CreatedTables()
        self._masks = masking is not None
        self._sync_masking = sync_masking
        self._semantics = UnityCatalogSemantics(client, masking, self._unmasking)
        self._masking_record = MaskingRecord(
            client, Relation(self.catalog, self.schemas.gold, TABLE_MASKING_RECORD)
        )
        self._metric_views = metric_views
        self._derived = derived
        self._stored = stored
        self._ledger = ledger
        self._clock = clock
        self._ready = False

    def tables(self) -> GoldTables:
        return gold_tables(self.catalog, self.schemas)

    def last_reconciled(self) -> Optional[str]:
        """The newest batch Task 5 reconciled, or None before the first. Raises
        IntegrationError for a warehouse failure."""
        log = self.tables().log
        self._created.create(self._client, CREATE_RECONCILIATION_LOG, log)
        rows = self._client.execute(LAST_RECONCILED, {"log": log})
        value = rows[0][0] if rows and rows[0] else None
        return str(value) if value is not None else None

    def reconcile(self, run_id: str) -> GoldResult:
        """Task 5 as of ``run_id``. Never raises for warehouse or validation errors:
        they are logged, audited and returned. Each stage is one or two statements,
        and a stage that failed is safe to run again. Once the rows of a stored view
        could not be written, that is the stage a failure is reported at: a view after
        it may read one that was never made."""
        result = GoldResult(run_id=run_id)
        stage = "validate"
        begun: Optional[StoredRowsOfViews] = None
        try:
            validate_run_id(run_id)
            now = self._clock()
            values = {
                **self.tables().values(),
                "run_id": run_id,
                "valid_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "reconciled_at": now.isoformat(),
                "retain_after": (now - timedelta(days=FACT_RETENTION_DAYS)).isoformat(),
            }
            stage = "setup"
            self._ensure_objects()
            stage = "masking_record"
            self._record_masking()
            stage = "watermark"
            values["watermark"] = _first_value(self._execute(WATERMARK_READ, values)) or ""
            high = _first_value(self._execute(HISTORY_HIGH, values)) or values["watermark"]
            if self._stored is not None:
                stage = "stored_rows"
                self._stored.begin(run_id, values["reconciled_at"])
                begun = self._stored
            for name, statements in STAGES:
                stage = name
                for statement in statements:
                    self._execute(statement, values)
            if self._ledger is not None:
                stage = "rotation"
                self._ledger.reconcile(run_id, now)
            stage = "views"
            self._refresh_views()
            stage = "semantics"
            self._describe_tables()
            self._refresh_metric_views()
            if self._derived is not None:
                stage = "data_quality"
                self._derived.materialise()
                self._derived.evaluate(run_id)
            # The masked rows are of the tables as this run leaves them; those of
            # a view that reads a table written last are written again with it.
            stage = "masked_rows"
            self._semantics.materialise_masked()
            stage = "log"
            self._execute(LOG_MERGE, {**values, "high_watermark": high})
            result.history_watermark = high
            # Last of all, each under a stage of its own: a table that fails
            # here leaves the run logged and every other view as this run made
            # it, and the task still says that it failed.
            unwritten = begun.failure if begun is not None else None
            for late in self._late():
                stage = late.late_stage
                try:
                    # A late table is made of stored rows, and would pass older
                    # ones on as this run's.
                    if unwritten is None:
                        late.write_late(run_id, values["reconciled_at"])
                finally:
                    self._semantics.materialise_masked(late.late_views)
            stage = "stored_rows"
            if unwritten is not None:
                raise unwritten
        except IntegrationError as error:
            if begun is not None and begun.failure is not None and stage != "stored_rows":
                self._log.error(
                    "Gold reconciliation for run %s went on without stored rows and stopped at %s.",
                    sanitize_for_log(run_id, 64),
                    stage,
                )
                stage = "stored_rows"
            self._log.error(
                "Gold reconciliation for run %s failed at %s: %s",
                sanitize_for_log(run_id, 64),
                stage,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.gold.failure", run_id=run_id, stage=stage, reason=type(error).__name__
            )
            result.failed_stage = stage
            return result
        self._audit.log(
            "canonical.gold.success", run_id=run_id, history_watermark=result.history_watermark
        )
        self._log.info("Gold reconciliation for run %s complete.", run_id)
        return result

    def _late(self) -> Sequence[LateTables]:
        derived = self._derived
        if isinstance(derived, LateChain):
            return derived.late()
        return (derived,) if isinstance(derived, LateTables) else ()

    def _execute(self, statement: str, values: Mapping[str, str]) -> List[List[Any]]:
        return self._client.execute(statement, bind(statement, values))

    def _ensure_objects(self) -> None:
        if self._ready:
            return
        tables = self.tables()
        for statement, table in (
            (CREATE_CANONICAL_ENTITY, tables.canonical),
            (CREATE_CANONICAL_RELATIONSHIP, tables.relationships),
            (CREATE_HISTORY, tables.history),
            (CREATE_XREF, tables.xref),
            (CREATE_EXPOSURES, tables.exposures),
            (CREATE_DIM_ENTITY, tables.dim),
            (CREATE_EXPOSURES_FACT, tables.exposures_fact),
            (CREATE_RELATIONSHIPS_FACT, tables.relationships_fact),
            (CREATE_RECONCILIATION_LOG, tables.log),
            (CREATE_FINOPS_FACT, tables.finops["finops_fact"]),
            (CREATE_FINOPS_CLEAN, tables.finops["finops"]),
            (CREATE_BATCH_LOG, tables.finops["batch_log"]),
            # The data quality views read every source's cleansed table and Task 1's
            # quarantine; Task 1 creates them only for the sources it has loaded.
            *(
                (CREATE_CLEAN, clean_table(self.catalog, self.schemas, token))
                for token in SOURCE_TABLE_TOKENS.values()
            ),
            (
                CREATE_QUARANTINE,
                quoted(self.catalog, self.schemas.silver_cleansed, QUARANTINE_TABLE),
            ),
        ):
            self._created.create(self._client, statement, table)
        for relation, statement, _ in self._own_tables():
            self._created.create(self._client, statement, relation.quoted)
        if isinstance(self._derived, EvolvedTables):
            self._derived.evolve()
        for schema, name, columns in (
            (self.schemas.silver_canonical, CANONICAL_ENTITY_TABLE, CANONICAL_ENTITY_COLUMNS),
            (self.schemas.gold, DIM_ENTITY_TABLE, DIM_ENTITY_COLUMNS),
        ):
            wanted = tuple(column for column in columns if column[0] in EVOLVED_ATTRIBUTES)
            added = evolve_table(self._client, self.catalog, schema, name, wanted)
            if added:
                self._audit.log("canonical.gold.evolved", table=name, columns=",".join(added))
        # A cost fact written before it kept the record it was allocated through.
        added = evolve_table(
            self._client,
            self.catalog,
            self.schemas.gold,
            FINOPS_FACT_TABLE,
            ALLOCATED_RECORD_COLUMNS,
        )
        if added:
            self._audit.log(
                "canonical.gold.evolved", table=FINOPS_FACT_TABLE, columns=",".join(added)
            )
        self._ready = True

    def _record_masking(self) -> None:
        """Where this job masks its views: refuses unless the sync masks with the
        same key, then writes down the fingerprint of that key for the sync to
        check before it pushes (ADR 0061). A job that cannot say so does not
        publish; one that masks nothing reads and writes nothing here."""
        if not self._masks:
            return
        own = MaskingSetting(True, self._semantics.key_fingerprint(self.catalog, self.schemas.gold))
        if self._sync_masking is not None:
            self._sync_masking.agree(own)
        self._masking_record.write(own)

    def _unmasking(self) -> None:
        """Called before the first masked view is published unmasked: a job on
        its own refuses unless it was told to, and the record says so after."""
        if self._sync_masking is not None:
            self._sync_masking.confirm_removed()
        self._masking_record.write(MaskingSetting(False))

    def _refresh_views(self) -> None:
        """Refreshes each view whose body or comments changed. ALTER VIEW ... AS keeps
        the grants on the view; CREATE OR REPLACE would drop them."""
        for view, body in view_definitions(self.catalog, self.schemas).items():
            relation = Relation(self.catalog, self.schemas.gold, view)
            self._refresh_view(relation, body, VIEW_SEMANTICS[view])
        if self._derived is not None:
            for relation, body, semantics in self._derived.views():
                self._refresh_view(relation, body, semantics)

    def _refresh_view(self, relation: Relation, body: str, semantics: Semantics) -> None:
        if self._stored is not None:
            self._stored.refresh(self._semantics, relation, body, semantics)
        else:
            self._semantics.refresh_view(relation, body, semantics)

    def _own_tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        """The tables of the derived views and of the stored rows."""
        derived = self._derived.tables() if self._derived is not None else ()
        stored = self._stored.tables() if self._stored is not None else ()
        return (*derived, *stored)

    def _refresh_metric_views(self) -> None:
        if self._metric_views is None:
            return
        for relation, view in self._metric_views(self.catalog, self.schemas):
            self._semantics.refresh_metric_view(relation, view)

    def _describe_tables(self) -> None:
        """Comments and informational keys, ``canonical_entity`` first: a foreign key
        needs its parent's primary key. Never raises for warehouse errors."""
        entity = Relation(self.catalog, self.schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
        self._semantics.describe_table(
            entity, CANONICAL_ENTITY_SEMANTICS, (CANONICAL_ENTITY_PRIMARY_KEY,)
        )
        keys = gold_keys(self.catalog, self.schemas)
        for table, semantics in TABLE_SEMANTICS.items():
            relation = Relation(self.catalog, self.schemas.gold, table)
            self._semantics.describe_table(relation, semantics, keys.get(table, ()))
        for relation, _, semantics in self._own_tables():
            self._semantics.describe_table(relation, semantics)
