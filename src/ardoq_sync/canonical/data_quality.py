"""The canonical model's data quality, on the six DAMA dimensions.

Task 5 refreshes four Gold views after the redirect views:
``vw_data_quality_entity_scorecard`` (one row per active entity, with the attributes
it should have and which of them are missing or only defaulted),
``vw_data_quality_quarantine_summary`` (records and entities set aside, by run,
source, layer and reason, without payloads), ``vw_data_quality_dimension_scores``
(per source: the six dimensions from 0 to 100, and their mean,
``ardoq_sync.canonical.dq_dimensions``) and ``vw_data_quality_exceptions`` (one row
per bad-data finding, ``ardoq_sync.canonical.dq_exceptions``), with
``mv_data_quality_six_dimensions`` over the dimension scores. It then reads them and
audits ``data_quality.evaluated``. A default is no answer here either: the bands are
those of ``ardoq_sync.sync.node_quality``.

An entity is expected to have, beside its name, type, region, owner, criticality and
sensitivity (and C4 level when declared), what its CSDM class needs: a Business
Application its APMnnnnn, CSDM life cycle and TBM tower, a Technology Product Model
its TRMPnnnnn, life cycle stage and TBM tower, and an Infrastructure CI the
APMnnnnn of the application it supports (ADR 0023). Configuration and resiliency
drift stay in the signed drift envelopes, which the canonical job's identity cannot
read.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple

from ardoq_sync.canonical.bronze_silver import (
    QUARANTINE_TABLE as CLEANSE_QUARANTINE_TABLE,
)
from ardoq_sync.canonical.bronze_silver import (
    batch_log_table,
    clean_table,
)
from ardoq_sync.canonical.classification import estate_entity_sql
from ardoq_sync.canonical.dq_dimensions import (
    CREATE_DIMENSIONS_TABLE as CREATE_DIMENSIONS_TABLE,
)
from ardoq_sync.canonical.dq_dimensions import (
    DIMENSION_COLUMNS,
    DIMENSION_TABLE_COLUMNS,
    DIMENSIONS,
    dimension_scores_body,
    dimension_scores_refresh,
    dimension_scores_view_body,
)
from ardoq_sync.canonical.dq_dimensions import (
    DQ_DIMENSIONS_TABLE as DQ_DIMENSIONS_TABLE,
)
from ardoq_sync.canonical.dq_exceptions import (
    CREATE_EXCEPTIONS_TABLE,
    DQ_EXCEPTIONS_TABLE,
    EXCEPTION_COLUMN_COMMENTS,
    EXCEPTION_COLUMNS,
    EXCEPTIONS_READ,
    VIEW_DQ_EXCEPTIONS,
    exceptions_body,
    exceptions_refresh,
    exceptions_view_body,
)
from ardoq_sync.canonical.finops import (
    FINOPS_FACT_TABLE,
    VIEW_FINOPS_CURRENT,
    finops_table,
)
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import (
    ACTIVE,
    DEFAULT_POLICY,
    NONE,
    SOURCE_TABLE_TOKENS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.name_normalisation import name_records_sql
from ardoq_sync.canonical.site_rotation_views import VIEW_COMPLIANCE, VIEW_ROTATIONS_CURRENT
from ardoq_sync.canonical.statements import COLUMN_COMMENTS, evolve_table, quoted
from ardoq_sync.canonical.survivorship import QUARANTINE_TABLE as SURVIVORSHIP_QUARANTINE_TABLE
from ardoq_sync.csdm import BUSINESS_APPLICATION, INFRASTRUCTURE_CI, TECHNOLOGY_PRODUCT_MODEL
from ardoq_sync.quality_bands import COMPLETE_SCORE, PARTIAL_FLOOR
from ardoq_sync.setting_parsers import DEFAULT_STALE_DISCOVERY_DAYS
from ardoq_sync.source_descriptors import ARCHITECTURE_SOURCE
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    Dimension,
    Measure,
    MetricView,
    Relation,
    Semantics,
    semantics_for,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import number_of
from ardoq_sync.utils.security import sanitize_for_log

BAND_COMPLETE = "COMPLETE"
BAND_PARTIAL = "PARTIAL"
BAND_POOR = "POOR"

# --- Gold views -----------------------------------------------------------------

VIEW_DQ_SCORECARD = "vw_data_quality_entity_scorecard"
VIEW_DQ_QUARANTINE = "vw_data_quality_quarantine_summary"
VIEW_DQ_DIMENSIONS = "vw_data_quality_dimension_scores"
METRIC_VIEW_DATA_QUALITY = "mv_data_quality_six_dimensions"
DATA_QUALITY_VIEWS: Tuple[str, ...] = (
    VIEW_DQ_SCORECARD,
    VIEW_DQ_QUARANTINE,
    VIEW_DQ_DIMENSIONS,
    VIEW_DQ_EXCEPTIONS,
)

# The canonical attributes every active entity should have from a source, and what
# an architecture element adds.
SCORED_ATTRIBUTES: Tuple[str, ...] = (
    "canonical_name",
    "entity_type",
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
)
ARCHITECTURE_ATTRIBUTES: Tuple[str, ...] = ("c4_level",)
# What an entity's CSDM class adds to them (ADR 0023).
CLASS_ATTRIBUTES: Mapping[str, Tuple[str, ...]] = {
    BUSINESS_APPLICATION: (
        "dog_tag_apm",
        "csdm_lifecycle_stage",
        "csdm_lifecycle_status",
        "tbm_tower",
    ),
    TECHNOLOGY_PRODUCT_MODEL: ("dog_tag_trmp", "csdm_lifecycle_stage", "tbm_tower"),
    INFRASTRUCTURE_CI: ("dog_tag_apm",),
}
LAYER_CLEANSE = "SILVER_CLEANSE"
LAYER_SURVIVORSHIP = "SURVIVORSHIP"
SCORECARD_COLUMNS: Tuple[str, ...] = (
    "enterprise_entity_id",
    "canonical_name",
    "entity_type",
    "c4_level",
    "contributing_sources",
    "is_multi_source",
    "expected_attributes",
    "missing_attributes",
    "defaulted_attributes",
    "completeness_score",
    "data_quality_band",
)
QUARANTINE_SUMMARY_COLUMNS: Tuple[str, ...] = (
    "run_id",
    "source_id",
    "quarantine_layer",
    "failure_reason",
    "quarantined_record_count",
    "latest_quarantined_at",
    "quarantine_summary_id",
)
DATA_QUALITY_COLUMN_COMMENTS: Mapping[str, str] = {
    **{
        name: COLUMN_COMMENTS[name]
        for name in (
            "enterprise_entity_id",
            "canonical_name",
            "entity_type",
            "c4_level",
            "contributing_sources",
        )
    },
    "run_id": "The run whose records or entities were set aside.",
    "source_system": "The source the scores describe.",
    "is_multi_source": "True when more than one source reports the entity.",
    "expected_attributes": (
        "The attributes the entity should have from a source: name, type, region, owner, "
        "criticality and sensitivity, the C4 level for a declared architecture element, and "
        "the dog-tag, CSDM life cycle and TBM tower its CSDM class needs."
    ),
    "missing_attributes": "Expected attributes no source supplied (provenance NONE).",
    "defaulted_attributes": (
        "Expected attributes a default stands in for (provenance DEFAULT_POLICY): "
        "UNSPECIFIED criticality or UNCLASSIFIED sensitivity."
    ),
    "completeness_score": (
        "Share of the expected attributes a source supplied, 0 to 100; missing and "
        "defaulted attributes count against it."
    ),
    "data_quality_band": "COMPLETE at 100, PARTIAL from 50, POOR below 50.",
    "source_id": "The source whose records or entities were set aside.",
    "quarantine_layer": (
        "SILVER_CLEANSE for records Task 1 could not cleanse, SURVIVORSHIP for entities "
        "Task 4 could not survive."
    ),
    "failure_reason": "Why they were set aside, such as MALFORMED_RECORD or a survivorship rule.",
    "quarantine_summary_id": (
        "A digest of the run, source, layer and reason of the row. It is never null "
        "although any of the four may be, so it can be the key of a copy of the view."
    ),
    "quarantined_record_count": (
        "Records or entities set aside; an entity counts once for each source it has."
    ),
    "latest_quarantined_at": "When the last of them was set aside.",
    "active_entities": "Active entities the source contributes to.",
    "missing_owner_entities": "Of those, entities no source gives an owner for.",
    "unclassified_entities": "Of those, entities whose sensitivity is the UNCLASSIFIED default.",
    "defaulted_entities": "Of those, entities with at least one defaulted attribute.",
    "quarantined_records": (
        "Records and TBM cost rows of the latest batch of the source that Task 1 set aside, "
        "for any reason, and entities of the source that Task 4 set aside."
    ),
    "completeness_pct": "Mean completeness_score of the active entities the source contributes to.",
    "validity_pct": (
        "Share of the records and TBM cost rows of the latest batch that are valid: cleansed, "
        "with no malformed dog-tag or invalid CSDM life cycle, and not of an entity Task 4 set "
        "aside, against those cleansed and those set aside as invalid."
    ),
    "uniqueness_pct": (
        "Share of the records and cost rows of the latest batch that passed cleansing and hold "
        "no Business Application or Technology Product key another record holds, against those "
        "set aside as conflicting duplicates."
    ),
    "consistency_pct": (
        "Share of the active multi-source or dog-tagged entities of the source whose records "
        "agree on region, owner, criticality, sensitivity, dog-tags and TBM tower, whose "
        "dog-tags name an active application or product, and whose CMDB relationships agree "
        "with their dog-tag."
    ),
    "accuracy_pct": (
        "Share of the active entities of the source that a declared architecture element or a "
        "ServiceNow Discovery CI binds to a runtime resource whose resource was discovered."
    ),
    "timeliness_pct": (
        "Share of the entities the source contributes to that are ACTIVE, of its Discovery CIs "
        "discovered within the stale threshold, and of its cost rows of a recent period."
    ),
    "overall_dq_score": "Mean of the six dimension percentages that apply to the source.",
}

DATA_QUALITY_VIEW_COMMENTS: Mapping[str, str] = {
    VIEW_DQ_SCORECARD: (
        "One row per active canonical entity: the attributes it should have, which are "
        "missing or defaulted, its completeness score and band."
    ),
    VIEW_DQ_QUARANTINE: (
        "Records and entities set aside, counted by run, source, layer and reason. Holds no "
        "payload."
    ),
    VIEW_DQ_DIMENSIONS: (
        "Per source: completeness, validity, uniqueness, consistency, accuracy and timeliness "
        "from 0 to 100, and their mean."
    ),
    VIEW_DQ_EXCEPTIONS: (
        "One row per bad-data finding on the six dimensions: what is wrong, where, how bad "
        "and what to do about it. Holds no payload."
    ),
}
_VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_DQ_SCORECARD: SCORECARD_COLUMNS,
    VIEW_DQ_QUARANTINE: QUARANTINE_SUMMARY_COLUMNS,
    VIEW_DQ_DIMENSIONS: DIMENSION_COLUMNS,
    VIEW_DQ_EXCEPTIONS: EXCEPTION_COLUMNS,
}
# The exceptions name their own run and source, so they have glossaries of their own.
_GLOSSARIES: Mapping[str, Mapping[str, str]] = {VIEW_DQ_EXCEPTIONS: EXCEPTION_COLUMN_COMMENTS}
DATA_QUALITY_VIEW_SEMANTICS: Mapping[str, Semantics] = {
    view: semantics_for(
        DATA_QUALITY_VIEW_COMMENTS[view],
        columns,
        _GLOSSARIES.get(view, DATA_QUALITY_COLUMN_COMMENTS),
    )
    for view, columns in _VIEW_COLUMNS.items()
}
DQ_DIMENSIONS_TABLE_SEMANTICS = semantics_for(
    "The six DAMA dimension scores of vw_data_quality_dimension_scores as of the last run; "
    "Task 5 rewrites them every run.",
    DIMENSION_COLUMNS,
    DATA_QUALITY_COLUMN_COMMENTS,
)
DQ_EXCEPTIONS_TABLE_SEMANTICS = semantics_for(
    "The findings of vw_data_quality_exceptions as of the last run; Task 5 rewrites them "
    "every run. Holds no payload.",
    EXCEPTION_COLUMNS,
    EXCEPTION_COLUMN_COMMENTS,
)

_CURRENT_ACTIVE = (
    f"enterprise_entity_id = current_enterprise_entity_id AND current_record_status = '{ACTIVE}'"
)


def _in(values: Iterable[str]) -> str:
    return ", ".join(f"'{value}'" for value in values)


def scorecard_body(entity: str) -> str:
    """The scorecard over the redirect view ``entity``, a quoted name. A drawing's
    entities are left out: a page or a shape has no owner, criticality or
    sensitivity to ask for, and scoring them would bury the estate's own gaps."""
    core = _in(SCORED_ATTRIBUTES)
    declared = _in((*SCORED_ATTRIBUTES, *ARCHITECTURE_ATTRIBUTES))
    base = (
        f"CASE WHEN array_contains(contributing_sources, '{ARCHITECTURE_SOURCE}') "
        f"THEN array({declared}) ELSE array({core}) END"
    )
    by_class = " ".join(
        f"WHEN '{csdm_class}' THEN array({_in(names)})"
        for csdm_class, names in CLASS_ATTRIBUTES.items()
    )
    # array_remove(array(''), '') is an empty ARRAY<STRING>, which concat accepts.
    expected = f"concat({base}, CASE csdm_class {by_class} ELSE array_remove(array(''), '') END)"
    entities = (
        "SELECT enterprise_entity_id, canonical_name, entity_type, c4_level, "  # noqa: S608
        f"contributing_sources, _attr_provenance, {expected} AS expected_attributes "
        f"FROM {entity} WHERE {_CURRENT_ACTIVE} AND {estate_entity_sql()}"
    )
    gaps = (
        "SELECT enterprise_entity_id, canonical_name, entity_type, c4_level, "  # noqa: S608
        "contributing_sources, expected_attributes, "
        "filter(expected_attributes, a -> "
        f"coalesce(try_element_at(_attr_provenance, a), '{NONE}') = '{NONE}') "
        "AS missing_attributes, "
        "filter(expected_attributes, a -> "
        f"try_element_at(_attr_provenance, a) = '{DEFAULT_POLICY}') AS defaulted_attributes "
        f"FROM ({entities}) e"
    )
    score = (
        "CAST(round(100.0 * (size(expected_attributes) - size(missing_attributes) - "
        "size(defaulted_attributes)) / size(expected_attributes)) AS INT)"
    )
    scored = (
        "SELECT enterprise_entity_id, canonical_name, entity_type, c4_level, "  # noqa: S608
        "contributing_sources, expected_attributes, missing_attributes, defaulted_attributes, "
        f"{score} AS completeness_score FROM ({gaps}) g"
    )
    return (
        "SELECT enterprise_entity_id, canonical_name, entity_type, c4_level, "  # noqa: S608
        "contributing_sources, size(contributing_sources) > 1 AS is_multi_source, "
        "expected_attributes, missing_attributes, defaulted_attributes, completeness_score, "
        f"CASE WHEN completeness_score >= {COMPLETE_SCORE} THEN '{BAND_COMPLETE}' "
        f"WHEN completeness_score >= {PARTIAL_FLOOR} THEN '{BAND_PARTIAL}' "
        f"ELSE '{BAND_POOR}' END AS data_quality_band FROM ({scored}) s"
    )


def quarantine_summary_body(cleanse: str, survivorship: str) -> str:
    """Counts of Task 1's ``quarantine_items`` and Task 4's survivorship quarantine,
    both quoted names; an entity counts once for each source it has."""
    # The digest is of the four grouping columns, a null left out of its JSON, so
    # each group has one of its own whichever of them is null (ADR 0057).
    return (
        "SELECT s.run_id, s.source_id, s.quarantine_layer, s.failure_reason, "  # noqa: S608
        "s.quarantined_record_count, s.latest_quarantined_at, "
        "sha2(to_json(named_struct('run_id', s.run_id, 'source_id', s.source_id, "
        "'quarantine_layer', s.quarantine_layer, 'failure_reason', s.failure_reason)), 256) "
        "AS quarantine_summary_id FROM ("
        "SELECT run_id, source_id, "
        f"'{LAYER_CLEANSE}' AS quarantine_layer, failure_reason, "
        "count(1) AS quarantined_record_count, max(quarantined_at) AS latest_quarantined_at "
        f"FROM {cleanse} GROUP BY run_id, source_id, failure_reason "
        "UNION ALL "
        "SELECT run_id, source_id, "
        f"'{LAYER_SURVIVORSHIP}' AS quarantine_layer, failure_reason, "
        "count(1) AS quarantined_record_count, max(quarantined_at) AS latest_quarantined_at "
        "FROM (SELECT last_seen_batch_id AS run_id, failure_reason, quarantined_at, "
        f"explode(contributing_sources) AS source_id FROM {survivorship}) q "
        "GROUP BY run_id, source_id, failure_reason) s"
    )


@dataclass(frozen=True)
class _Relations:
    entity: str
    scorecard: Relation
    quarantine: Relation
    dimensions: Relation
    dimensions_table: Relation
    exceptions: Relation
    exceptions_table: Relation
    cleanse_quarantine: str
    survivorship_quarantine: str
    xref: str
    clean: Mapping[str, str]
    finops: str
    finops_fact: str
    finops_view: str
    relationships: str
    batch_log: str


def _relations(catalog: str, schemas: CanonicalSchemas) -> _Relations:
    return _Relations(
        entity=quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT),
        scorecard=Relation(catalog, schemas.gold, VIEW_DQ_SCORECARD),
        quarantine=Relation(catalog, schemas.gold, VIEW_DQ_QUARANTINE),
        dimensions=Relation(catalog, schemas.gold, VIEW_DQ_DIMENSIONS),
        dimensions_table=Relation(catalog, schemas.gold, DQ_DIMENSIONS_TABLE),
        exceptions=Relation(catalog, schemas.gold, VIEW_DQ_EXCEPTIONS),
        exceptions_table=Relation(catalog, schemas.gold, DQ_EXCEPTIONS_TABLE),
        cleanse_quarantine=quoted(catalog, schemas.silver_cleansed, CLEANSE_QUARANTINE_TABLE),
        survivorship_quarantine=quoted(
            catalog, schemas.silver_canonical, SURVIVORSHIP_QUARANTINE_TABLE
        ),
        xref=quoted(catalog, schemas.silver_canonical, XREF_TABLE),
        clean={
            token: clean_table(catalog, schemas, token) for token in SOURCE_TABLE_TOKENS.values()
        },
        finops=finops_table(catalog, schemas),
        finops_fact=quoted(catalog, schemas.gold, FINOPS_FACT_TABLE),
        finops_view=quoted(catalog, schemas.gold, VIEW_FINOPS_CURRENT),
        relationships=quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT),
        batch_log=batch_log_table(catalog, schemas),
    )


def data_quality_dimensions_refresh(
    catalog: str,
    schemas: CanonicalSchemas,
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
) -> str:
    """The statement that rewrites ``fact_data_quality_dimension_scores``; it reads the
    scorecard, so it runs after the views are refreshed."""
    r = _relations(catalog, schemas)
    return dimension_scores_refresh(
        dimension_scores_body(
            r.entity,
            r.scorecard.quoted,
            r.xref,
            r.cleanse_quarantine,
            r.survivorship_quarantine,
            r.clean,
            r.finops,
            r.finops_fact,
            r.relationships,
            stale_discovery_days,
            batch_log=r.batch_log,
        )
    )


def data_quality_exceptions_refresh(
    catalog: str,
    schemas: CanonicalSchemas,
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
    rotation: bool = False,
) -> str:
    """The statement that rewrites ``fact_data_quality_exceptions``; it reads the
    scorecard, so it runs after the views are refreshed. With ``rotation`` it reads
    the rotation views too (ADR 0033), which the ledger refreshes before these."""
    r = _relations(catalog, schemas)
    views = (
        quoted(catalog, schemas.gold, VIEW_COMPLIANCE),
        quoted(catalog, schemas.gold, VIEW_ROTATIONS_CURRENT),
    )
    return exceptions_refresh(
        exceptions_body(
            r.entity,
            r.scorecard.quoted,
            r.xref,
            r.cleanse_quarantine,
            r.survivorship_quarantine,
            r.clean,
            r.finops,
            r.finops_view,
            r.relationships,
            stale_discovery_days,
            batch_log=r.batch_log,
            rotation=views if rotation else None,
            names=name_records_sql(catalog, schemas),
        )
    )


def data_quality_views(
    catalog: str,
    schemas: CanonicalSchemas,
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
) -> Tuple[Tuple[Relation, str, Semantics], ...]:
    """The four views in the order they must be created, each with its body and
    semantics; the dimensions and exceptions select from their materialized tables."""
    _ = stale_discovery_days
    r = _relations(catalog, schemas)
    bodies = {
        VIEW_DQ_SCORECARD: scorecard_body(r.entity),
        VIEW_DQ_QUARANTINE: quarantine_summary_body(
            r.cleanse_quarantine, r.survivorship_quarantine
        ),
        VIEW_DQ_DIMENSIONS: dimension_scores_view_body(r.dimensions_table.quoted),
        VIEW_DQ_EXCEPTIONS: exceptions_view_body(r.exceptions_table.quoted),
    }
    relations = {
        VIEW_DQ_SCORECARD: r.scorecard,
        VIEW_DQ_QUARANTINE: r.quarantine,
        VIEW_DQ_DIMENSIONS: r.dimensions,
        VIEW_DQ_EXCEPTIONS: r.exceptions,
    }
    return tuple(
        (relations[view], bodies[view], DATA_QUALITY_VIEW_SEMANTICS[view])
        for view in DATA_QUALITY_VIEWS
    )


_DIMENSION_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "completeness": ("completeness", "missing attributes"),
    "validity": ("validity", "valid records"),
    "uniqueness": ("uniqueness", "duplicates"),
    "consistency": ("consistency", "source agreement"),
    "accuracy": ("accuracy", "discovered bindings"),
    "timeliness": ("timeliness", "freshness of entities"),
}


def data_quality_metric_view(
    catalog: str, schemas: CanonicalSchemas
) -> Tuple[Relation, MetricView]:
    """``mv_data_quality_six_dimensions`` over the dimension scores, in Gold."""
    r = _relations(catalog, schemas)
    measures = [
        Measure(
            "sources",
            "COUNT(1)",
            "Sources scored.",
            "Sources",
        ),
        Measure(
            "overall_data_quality",
            "AVG(overall_dq_score)",
            "Mean overall data quality score of the sources, 0 to 100.",
            "Overall Data Quality",
            ("overall_dq_score",),
            synonyms=("data quality score", "overall data quality"),
        ),
        *(
            Measure(
                f"{name}_score",
                f"AVG({name}_pct)",
                f"Mean over sources of {name}_pct. {DATA_QUALITY_COLUMN_COMMENTS[f'{name}_pct']}",
                f"{name.capitalize()} Score",
                (f"{name}_pct",),
                synonyms=_DIMENSION_SYNONYMS[name],
            )
            for name in DIMENSIONS
        ),
        Measure(
            "quarantined_records",
            "SUM(quarantined_records)",
            DATA_QUALITY_COLUMN_COMMENTS["quarantined_records"],
            "Quarantined Records",
            ("quarantined_records",),
            synonyms=("quarantined records", "rejected records"),
        ),
    ]
    view = MetricView(
        METRIC_VIEW_DATA_QUALITY,
        "The six DAMA data quality dimensions of the canonical model, per source, as governed "
        "measures.",
        r.dimensions,
        dimensions=(
            Dimension(
                "source_system",
                "source_system",
                DATA_QUALITY_COLUMN_COMMENTS["source_system"],
                "Source",
                ("source_system",),
                ("source", "connector"),
            ),
        ),
        measures=tuple(measures),
    )
    return Relation(catalog, schemas.gold, METRIC_VIEW_DATA_QUALITY), view


# What Task 5 signs once the views are refreshed: every source's scores and counts.
CANONICAL_DATA_QUALITY_CATEGORY = "canonical_data_quality"
ENVELOPE_SOURCE = "GoldDataQuality"
_SCORE_COLUMNS: Tuple[str, ...] = (*(f"{name}_pct" for name in DIMENSIONS), "overall_dq_score")
_COUNT_COLUMNS: Tuple[str, ...] = (
    "active_entities",
    "missing_owner_entities",
    "unclassified_entities",
    "defaulted_entities",
    "quarantined_records",
)
DIMENSIONS_READ = (
    f"SELECT {', '.join(DIMENSION_COLUMNS)} FROM IDENTIFIER(:view) "  # noqa: S608
    "ORDER BY source_system"
)
ENTITY_GAPS_READ = (
    "SELECT count(1), count_if(array_contains(missing_attributes, 'owner_email')), "  # noqa: S608
    "count_if(array_contains(defaulted_attributes, 'data_sensitivity')), "
    f"count_if(data_quality_band <> '{BAND_COMPLETE}') FROM IDENTIFIER(:view)"  # noqa: S608
)
RUN_QUARANTINE_READ = (
    "SELECT failure_reason, sum(quarantined_record_count) FROM IDENTIFIER(:view) "
    "WHERE run_id = :run_id GROUP BY failure_reason ORDER BY failure_reason"
)


def _number(value: Any) -> Optional[float]:
    """A warehouse value (the Statement Execution API returns text) as a number."""
    number = number_of(value)
    return None if number is None else round(number, 1)


def _count(value: Any) -> int:
    return int(_number(value) or 0)


def _mean(values: Iterable[Optional[float]]) -> Optional[float]:
    """The mean of the values that apply, as SQL ``avg`` ignores nulls."""
    present = [value for value in values if value is not None]
    return round(sum(present) / len(present), 1) if present else None


class EvidenceWriter(Protocol):
    """Where Task 5 files its signed envelope: ``DatabricksStore.write_evidence``."""

    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str: ...


class GoldDataQuality:
    """The data quality views Task 5 refreshes after the redirect views, the audit
    of what they say for a run, and its signed envelope.

    ``signing_key`` is the canonical model's own, never the sync's: whoever checks
    a ``canonical_data_quality`` envelope checks it with that key."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        catalog: str,
        schemas: CanonicalSchemas,
        store: Optional[EvidenceWriter] = None,
        signing_key: Optional[str] = None,
        stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
        rotation: bool = False,
    ) -> None:
        """``rotation`` says the rotation ledger's views are refreshed before these,
        so the findings that read them are reported."""
        self._rotation = rotation
        self._client = client
        self._catalog = catalog
        self._schemas = schemas
        self._store = store
        self._signing_key = signing_key
        self._stale_discovery_days = stale_discovery_days
        self._log = logging.getLogger(f"{__name__}.GoldDataQuality")
        self._audit = AuditLogger("GoldDataQuality")
        self._evolved = False

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        """The tables the views read, each with the statement that creates it."""
        dimensions = Relation(self._catalog, self._schemas.gold, DQ_DIMENSIONS_TABLE)
        exceptions = Relation(self._catalog, self._schemas.gold, DQ_EXCEPTIONS_TABLE)
        return (
            (dimensions, CREATE_DIMENSIONS_TABLE, DQ_DIMENSIONS_TABLE_SEMANTICS),
            (exceptions, CREATE_EXCEPTIONS_TABLE, DQ_EXCEPTIONS_TABLE_SEMANTICS),
        )

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return data_quality_views(self._catalog, self._schemas, self._stale_discovery_days)

    def evolve(self) -> None:
        """Adds the columns a table of an earlier release lacks. Task 5 calls it
        before it refreshes the views, which select every column by name, and
        the rewrite does when nothing has: once for this object."""
        if self._evolved:
            return
        evolve_table(
            self._client,
            self._catalog,
            self._schemas.gold,
            DQ_DIMENSIONS_TABLE,
            tuple(c for c in DIMENSION_TABLE_COLUMNS if c[0] != "source_system"),
        )
        evolve_table(
            self._client,
            self._catalog,
            self._schemas.gold,
            DQ_EXCEPTIONS_TABLE,
            tuple((name, "STRING") for name in EXCEPTION_COLUMNS),
        )
        self._evolved = True

    def materialise(self) -> None:
        """Rewrites the materialized dimension scores and exception findings. Raises
        IntegrationError: a failed rewrite would leave stale rows unannounced."""
        dimensions = Relation(self._catalog, self._schemas.gold, DQ_DIMENSIONS_TABLE)
        self.evolve()
        self._client.execute(
            data_quality_dimensions_refresh(
                self._catalog, self._schemas, self._stale_discovery_days
            ),
            {"table": dimensions.quoted},
        )
        table = Relation(self._catalog, self._schemas.gold, DQ_EXCEPTIONS_TABLE)
        self._client.execute(
            data_quality_exceptions_refresh(
                self._catalog, self._schemas, self._stale_discovery_days, self._rotation
            ),
            {"table": table.quoted},
        )

    def evaluate(self, run_id: str) -> None:
        """Audits ``data_quality.evaluated`` with the mean of each dimension across
        sources, the entities missing an owner or classification, and the run's
        quarantined records by reason, then signs every source's scores. Never
        raises for warehouse or storage errors: the scores describe the data Task 5
        has already published."""
        r = _relations(self._catalog, self._schemas)
        try:
            dimensions = self._client.execute(DIMENSIONS_READ, {"view": r.dimensions.quoted})
            gaps = self._client.execute(ENTITY_GAPS_READ, {"view": r.scorecard.quoted})
            reasons = self._client.execute(
                RUN_QUARANTINE_READ, {"view": r.quarantine.quoted, "run_id": run_id}
            )
            found = self._client.execute(EXCEPTIONS_READ, {"view": r.exceptions.quoted})
            sources: List[Dict[str, Any]] = [
                {
                    "source_system": str(values["source_system"]),
                    **{name: _number(values[name]) for name in _SCORE_COLUMNS},
                    **{name: _count(values[name]) for name in _COUNT_COLUMNS},
                }
                for values in (dict(zip(DIMENSION_COLUMNS, row, strict=True)) for row in dimensions)
            ]
            # One row; an empty result reads as no entities.
            counts = gaps[0] if gaps else [0, 0, 0, 0]
            entities = {
                name: _count(value)
                for name, value in zip(
                    ("active", "missingOwner", "unclassified", "incomplete"), counts, strict=True
                )
            }
        except (IntegrationError, ValueError) as error:
            self._log.error(
                "Could not read data quality for run %s: %s",
                sanitize_for_log(run_id, 64),
                sanitize_for_log(error),
            )
            return
        quarantined = {str(row[0]): _count(row[1]) for row in reasons if row}
        by_code: Dict[str, int] = {}
        by_dimension: Dict[str, int] = {}
        for row in found:
            if len(row) < 3:
                continue
            by_code[str(row[0])] = by_code.get(str(row[0]), 0) + _count(row[2])
            by_dimension[str(row[1])] = by_dimension.get(str(row[1]), 0) + _count(row[2])
        means = {name: _mean(source[name] for source in sources) for name in _SCORE_COLUMNS}
        self._audit.log(
            "data_quality.evaluated",
            run_id=run_id,
            sources=len(sources),
            **means,
            active_entities=entities["active"],
            missing_owner_entities=entities["missingOwner"],
            unclassified_entities=entities["unclassified"],
            incomplete_entities=entities["incomplete"],
            quarantined=sum(quarantined.values()),
            reasons=",".join(f"{reason}={count}" for reason, count in quarantined.items()),
            exceptions=sum(by_code.values()),
            exception_codes=",".join(f"{code}={count}" for code, count in sorted(by_code.items())),
            exception_dimensions=",".join(
                f"{name}={count}" for name, count in sorted(by_dimension.items())
            ),
        )
        self._sign(
            run_id,
            {
                "runId": run_id,
                "sources": sources,
                "entities": entities,
                "quarantinedByReason": quarantined,
                "exceptions": [
                    {
                        "anomaly_code": str(row[0]),
                        "dama_dimension": str(row[1]),
                        "count": _count(row[2]),
                    }
                    for row in found
                    if len(row) >= 3
                ],
            },
        )

    def _sign(self, run_id: str, content: Dict[str, Any]) -> None:
        if self._store is None:
            return
        if not self._signing_key:
            self._log.warning(
                "CANONICAL_EVIDENCE_SIGNING_KEY is not set: the data quality envelope of run "
                "%s is written unsigned.",
                sanitize_for_log(run_id, 64),
            )
        try:
            # The store audits the write.
            self._store.write_evidence(
                CANONICAL_DATA_QUALITY_CATEGORY,
                ENVELOPE_SOURCE,
                content,
                signing_key=self._signing_key,
            )
        except Exception as error:
            self._log.error(
                "Could not sign data quality for run %s: %s",
                sanitize_for_log(run_id, 64),
                sanitize_for_log(error),
            )
