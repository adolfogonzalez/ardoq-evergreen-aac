"""The six DAMA dimensions of the canonical model, per source (ADR 0020, ADR 0023).

``dimension_scores_body`` is the body of ``vw_data_quality_dimension_scores``. Each
dimension reads what the canonical model can check itself:

- completeness: the mean completeness score of the source's active entities
  (``vw_data_quality_entity_scorecard``), whose expected attributes include the
  CSDM life cycle, the dog-tag and the TBM tower of their CSDM class;
- validity: records cleansed against those set aside as invalid, a record with a
  malformed dog-tag or an invalid CSDM life cycle pair counting as invalid, and
  the source's TBM cost rows with them;
- uniqueness: records against conflicting duplicates and against Business
  Applications or Technology Products that share their APMnnnnn or TRMPnnnnn;
- consistency: multi-source agreement on region, owner, criticality,
  sensitivity, dog-tags and TBM tower, and referential consistency: a dog-tag must
  name an active Business Application or Technology Product, and a CI's APMnnnnn
  must name an application its CMDB relationships reach, when they reach one;
- accuracy: an architecture element or a ServiceNow Discovery CI that names a
  runtime resource is accurate when the resource was discovered, so its entity
  holds a record of the runtime source; a CI is scored only for a provider whose
  connector has records;
- timeliness: active entities against stale ones, Discovery CIs discovered within
  ``stale_discovery_days``, and TBM cost rows that came with the latest run and
  are of a recent fiscal month.

The building blocks (``attributes_select``, ``referential_ctes``) are shared with
the exceptions view (``ardoq_sync.canonical.dq_exceptions``). Every name is a
quoted, validated one: views take no parameters.
"""

from typing import Dict, Iterable, Mapping, Optional, Tuple

from ardoq_sync.architecture.drift import PROVIDER_ID_FIELDS
from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.ai_governance import ai_runtime_record_sql
from ardoq_sync.canonical.bronze_silver import (
    CONFLICTING_DUPLICATE,
    INVALID_RECORD_ID,
    KIND_FINOPS,
    KIND_RECORDS,
    MALFORMED_RECORD,
    MISSING_IDENTITY,
    PAYLOAD_TOO_LARGE,
    SCHEMA_EXPECTATION_FAILED,
    TOKEN_SOURCES,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.dog_tags import APM, TRMP, primary_sql
from ardoq_sync.canonical.finops import FINOPS_SUFFIX
from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS
from ardoq_sync.canonical.relationships import SERVICENOW, SERVICENOW_TOKEN
from ardoq_sync.canonical.statements import Columns, create_table
from ardoq_sync.canonical.survivorship import attribute_extraction
from ardoq_sync.csdm import AI_PRODUCT_MODEL, BUSINESS_APPLICATION, TECHNOLOGY_PRODUCT_MODEL
from ardoq_sync.servicenow_vocabulary import RELATIONSHIP_TYPES
from ardoq_sync.setting_parsers import DEFAULT_STALE_DISCOVERY_DAYS
from ardoq_sync.source_descriptors import ARCHITECTURE_SOURCE

DIMENSIONS: Tuple[str, ...] = (
    "completeness",
    "validity",
    "uniqueness",
    "consistency",
    "accuracy",
    "timeliness",
)
# Equal weights: overall_dq_score is the mean of the dimensions that apply.
DIMENSION_WEIGHTS: Mapping[str, int] = {name: 1 for name in DIMENSIONS}
VALIDITY_REASONS: Tuple[str, ...] = (
    MALFORMED_RECORD,
    PAYLOAD_TOO_LARGE,
    MISSING_IDENTITY,
    INVALID_RECORD_ID,
    SCHEMA_EXPECTATION_FAILED,
)
DIMENSION_COLUMNS: Tuple[str, ...] = (
    "source_system",
    "active_entities",
    "missing_owner_entities",
    "unclassified_entities",
    "defaulted_entities",
    "quarantined_records",
    *(f"{name}_pct" for name in DIMENSIONS),
    "overall_dq_score",
)
DQ_DIMENSIONS_TABLE = "fact_data_quality_dimension_scores"
DIMENSION_TABLE_COLUMNS: Columns = (
    ("source_system", "STRING"),
    *(
        (name, "BIGINT")
        for name in (
            "active_entities",
            "missing_owner_entities",
            "unclassified_entities",
            "defaulted_entities",
            "quarantined_records",
        )
    ),
    *((f"{name}_pct", "DOUBLE") for name in DIMENSIONS),
    ("overall_dq_score", "DOUBLE"),
)
CREATE_DIMENSIONS_TABLE = create_table(DIMENSION_TABLE_COLUMNS, frozenset({"source_system"}))
DIMENSIONS_REFRESH_OPENING = (
    f"INSERT OVERWRITE IDENTIFIER(:table) ({', '.join(DIMENSION_COLUMNS)}) "  # noqa: S608
    f"SELECT {', '.join(DIMENSION_COLUMNS)} FROM ("
)
DIMENSIONS_REFRESH_CLOSING = ") dimension_scores"


def dimension_scores_refresh(body: str) -> str:
    """Replaces every row in ``fact_data_quality_dimension_scores`` with ``body``."""
    return f"{DIMENSIONS_REFRESH_OPENING}{body}{DIMENSIONS_REFRESH_CLOSING}"


def dimension_scores_view_body(table: str) -> str:
    """The body of ``vw_data_quality_dimension_scores`` over the materialized table."""
    return f"SELECT {', '.join(DIMENSION_COLUMNS)} FROM {table}"  # noqa: S608


CONSISTENT_ATTRIBUTES: Tuple[str, ...] = (
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
    "dog_tag_apm",
    "dog_tag_trmp",
    "tbm_tower",
)
# A monthly cost row older than this, against the run that reported it, is stale.
FINOPS_FRESH_MONTHS = 3
_ANSIBLE_PROVIDER = "ansible"
_RUNTIME_SOURCE_BY_PROVIDER: Mapping[str, str] = {
    tbl_key: source
    for source, tbl_key in SOURCE_TABLE_TOKENS.items()
    if tbl_key in PROVIDER_ID_FIELDS or tbl_key == _ANSIBLE_PROVIDER
}
_RUNTIME_PROVIDERS: Tuple[str, ...] = tuple(sorted(_RUNTIME_SOURCE_BY_PROVIDER))
_CMDB_TYPES: Tuple[str, ...] = tuple(sorted(set(RELATIONSHIP_TYPES.values())))


def expected_runtime_source_sql(provider_expr: str) -> str:
    """The canonical source_system name for a lower-case runtime_provider token."""
    branches = " ".join(
        f"WHEN '{token}' THEN '{source}'"
        for token, source in sorted(_RUNTIME_SOURCE_BY_PROVIDER.items())
    )
    return f"CASE {provider_expr} {branches} END"


def sql_list(values: Iterable[str]) -> str:
    """Literals from this package's vocabulary, which holds no quote or backslash."""
    return ", ".join(f"'{value}'" for value in values)


def _text(path: str) -> str:
    return f"nullif(trim(get_json_object(attributes_json, '{path}')), '')"


def _field(name: str) -> str:
    """A field a record holds at its top level or in its extra_fields."""
    return f"coalesce({_text(f'$.{name}')}, {_text(f'$.extra_fields.{name}')})"


def _runtime(token: str, clean: Mapping[str, str]) -> Tuple[str, str]:
    """The provider and resource ID a row declares or claims it runs as: an
    architecture element's binding or a ServiceNow CI's, for a provider whose
    connector has records; nulls for every other source."""
    if token == SOURCE_TABLE_TOKENS[ARCHITECTURE_SOURCE]:
        provider = "lower(" + _text("$.runtime.provider") + ")"
        resource = _text("$.runtime.resourceId")
    elif token == SERVICENOW_TOKEN:
        provider = _text("$.extra_fields.runtime_provider")
        resource = _text("$.extra_fields.runtime_resource_id")
    else:
        return "CAST(NULL AS STRING)", "CAST(NULL AS STRING)"
    # A binding to a provider whose connector is off, or has read nothing yet, cannot
    # be checked, so it is neither accurate nor inaccurate.
    known = " ".join(
        f"WHEN {provider} = '{name}' AND EXISTS (SELECT 1 FROM {clean[name]}) THEN {provider}"  # noqa: S608
        for name in _RUNTIME_PROVIDERS
        if name in clean
    )
    claimed = f"CASE {known} END" if known else "CAST(NULL AS STRING)"
    return claimed, f"CASE WHEN {claimed} IS NOT NULL THEN {resource} END"


_INVALID_TOKENS = (
    "coalesce(from_json(get_json_object(attributes_json, '$.extra_fields.dog_tag_invalid'), "
    "'ARRAY<STRING>'), from_json(get_json_object(attributes_json, '$.dog_tag_invalid'), "
    "'ARRAY<STRING>'))"
)


def attributes_select(
    token: str,
    table: str,
    clean: Mapping[str, str],
    batch_log: Optional[str] = None,
) -> str:
    """A source's cleansed rows with what data quality reads of each: whether it is in
    the source's latest batch, the attributes survivorship reads, the runtime
    resource it names, its class, whether it is a running AI system, its own dog-tag
    keys, its malformed dog-tag tokens, its invalid CSDM life cycle and when Discovery
    last saw it. Never the payload."""
    provider, resource = _runtime(token, clean)
    discovered = (
        f"try_to_timestamp({_text('$.extra_fields.last_discovered')})"
        if token == SERVICENOW_TOKEN
        else "CAST(NULL AS TIMESTAMP)"
    )
    latest = (
        latest_source_batch_sql(KIND_RECORDS, table, batch_log, TOKEN_SOURCES[token])
        if batch_log is not None
        else f"(SELECT max(_ingest_batch_id) FROM {table})"  # noqa: S608
    )
    columns = [
        "source_system",
        "source_record_id",
        "_ingest_batch_id AS batch_id",
        f"_ingest_batch_id = {latest} AS _is_present",
        *(f"{attribute_extraction(token, name)} AS {name}" for name in CONSISTENT_ATTRIBUTES),
        f"{provider} AS runtime_provider",
        f"{resource} AS runtime_resource_id",
        f"{classes.class_sql(token)} AS entity_class",
        f"{ai_runtime_record_sql(token)} AS is_ai_runtime",
        f"{primary_sql(token, APM)} AS own_apm",
        f"{primary_sql(token, TRMP)} AS own_trmp",
        f"{_INVALID_TOKENS} AS invalid_dog_tags",
        f"{_field('csdm_lifecycle_invalid')} AS invalid_lifecycle",
        f"{discovered} AS last_discovered",
    ]
    return f"SELECT {', '.join(columns)} FROM {table}"  # noqa: S608


def attributes_union(clean: Mapping[str, str], batch_log: Optional[str] = None) -> str:
    return " UNION ALL ".join(
        attributes_select(token, table, clean, batch_log) for token, table in clean.items()
    )


def records_body(xref: str, entity: str) -> str:
    """The rows of ``attributes`` survivorship reads, with their current entity: a
    record gone from its source's latest batch counts only while none of its
    entity's records is still there."""
    return (
        "SELECT * FROM (SELECT v.current_enterprise_entity_id AS enterprise_entity_id, "  # noqa: S608
        "a.*, max(CAST(a._is_present AS INT)) OVER "
        "(PARTITION BY v.current_enterprise_entity_id) AS _entity_present "
        f"FROM {xref} x JOIN attributes a "
        "ON a.source_system = x.source_system AND a.source_record_id = x.source_record_id "
        f"JOIN {entity} v ON v.enterprise_entity_id = x.enterprise_entity_id) r "
        "WHERE r._is_present OR r._entity_present = 0"
    )


def referential_ctes(entity: str, relationships: str) -> Dict[str, str]:
    """``active`` entities, the dog-tags held by ``apps`` and ``products``, and the
    ``conflicts``: CIs whose APMnnnnn names no application their ServiceNow CMDB
    relationships reach, when they reach one. A security finding is not among the
    active entities: it copies the dog-tag of its resource, and would repeat every
    exception raised on that tag once for each finding."""
    current = (
        f"enterprise_entity_id = current_enterprise_entity_id "
        f"AND current_record_status = '{ACTIVE}'"
    )
    return {
        "active": (
            f"SELECT * FROM {entity} WHERE {current} "  # noqa: S608
            f"AND {classes.not_a_finding_sql()}"
        ),
        "apps": (
            "SELECT DISTINCT dog_tag_apm FROM active "  # noqa: S608
            f"WHERE csdm_class = '{BUSINESS_APPLICATION}' AND dog_tag_apm IS NOT NULL"
        ),
        "products": (
            "SELECT DISTINCT dog_tag_trmp FROM active "  # noqa: S608
            f"WHERE csdm_class IN ('{TECHNOLOGY_PRODUCT_MODEL}', '{AI_PRODUCT_MODEL}') "
            "AND dog_tag_trmp IS NOT NULL"
        ),
        "conflicts": (
            "SELECT ci.enterprise_entity_id, ci.dog_tag_apm FROM active ci "  # noqa: S608
            "JOIN ("
            "SELECT source_enterprise_entity_id AS ci_id, target_enterprise_entity_id AS peer_id "
            f"FROM {relationships} WHERE array_contains(contributing_sources, '{SERVICENOW}') "
            f"AND relationship_type IN ({sql_list(_CMDB_TYPES)}) "
            "UNION ALL "
            "SELECT target_enterprise_entity_id AS ci_id, source_enterprise_entity_id AS peer_id "
            f"FROM {relationships} WHERE array_contains(contributing_sources, '{SERVICENOW}') "
            f"AND relationship_type IN ({sql_list(_CMDB_TYPES)})"
            ") r ON ci.enterprise_entity_id = r.ci_id "
            "JOIN active app ON app.enterprise_entity_id = r.peer_id "
            f"AND app.csdm_class = '{BUSINESS_APPLICATION}' "
            f"WHERE ci.dog_tag_apm IS NOT NULL AND ci.csdm_class <> '{BUSINESS_APPLICATION}' "
            "GROUP BY ci.enterprise_entity_id, ci.dog_tag_apm "
            "HAVING NOT array_contains(collect_set(app.dog_tag_apm), ci.dog_tag_apm)"
        ),
    }


def duplicate_keys_body() -> str:
    """Each ServiceNow Business Application of the latest batch whose own key another
    also holds, and each Technology Product or AI product model whose TRMP key another
    of either holds: the two own one key space (ADR 0030)."""
    return (
        "SELECT * FROM (SELECT source_system, source_record_id, batch_id, kind, own_key, "  # noqa: S608
        "count(1) OVER (PARTITION BY source_system, kind, own_key) AS holders FROM ("
        f"SELECT source_system, source_record_id, batch_id, '{APM}' AS kind, own_apm AS own_key "
        f"FROM attributes WHERE _is_present AND entity_class = '{classes.BUSINESS_APPLICATION}' "
        "AND own_apm IS NOT NULL UNION ALL "
        f"SELECT source_system, source_record_id, batch_id, '{TRMP}', own_trmp FROM attributes "
        "WHERE _is_present AND entity_class IN "
        f"('{classes.TECHNOLOGY_PRODUCT}', '{classes.AI_PRODUCT_MODEL}') "
        "AND own_trmp IS NOT NULL) k) d WHERE holders > 1"
    )


def cost_batches_body(finops: str, quarantine: str, batch_log: Optional[str] = None) -> str:
    """Each source's latest TBM cost batch: the latest run that cleansed, logged or set
    aside one of its cost rows."""
    logged = (
        f" UNION ALL SELECT source_system, _ingest_batch_id AS batch_id "  # noqa: S608
        f"FROM {batch_log} WHERE kind = '{KIND_FINOPS}'"
        if batch_log is not None
        else ""
    )
    return (
        "SELECT source_system, max(batch_id) AS batch_id FROM ("  # noqa: S608
        f"SELECT source_system, _ingest_batch_id AS batch_id FROM {finops} UNION ALL "
        f"SELECT replace(source_id, '{FINOPS_SUFFIX}', ''), run_id FROM {quarantine} "
        f"WHERE endswith(source_id, '{FINOPS_SUFFIX}'){logged}) b GROUP BY source_system"
    )


def fresh_cost_condition(row: str, batch: str, newest: str) -> str:
    """A cost row ``row`` is fresh when the source's latest cost batch (``batch``)
    reported it and that batch reports a recent month (``newest``, its latest monthly
    period, or NULL when it reports none). TBM keeps months of history in each
    batch, so a row's own month says nothing of how current the source is."""
    run_date = f"to_date(substr({row}.batch_id, 1, 8), 'yyyyMMdd')"
    return (
        f"{row}.batch_id = {batch} AND ({newest} IS NULL "
        f"OR months_between({run_date}, {newest}) <= {FINOPS_FRESH_MONTHS})"
    )


def _newest_month(finops_fact: str) -> str:
    """Each source's and batch's latest monthly fiscal period, as a date."""
    return (
        "SELECT source_system, batch_id, "  # noqa: S608
        "max(try_to_date(concat(fiscal_period, '-01'))) AS newest_month "
        f"FROM {finops_fact} WHERE fiscal_period RLIKE '^[0-9]{{4}}-[0-9]{{2}}$' "
        "GROUP BY source_system, batch_id"
    )


def dimension_scores_body(
    entity: str,
    scorecard: str,
    xref: str,
    quarantine: str,
    survivorship_quarantine: str,
    clean: Mapping[str, str],
    finops: str,
    finops_fact: str,
    relationships: str,
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS,
    batch_log: Optional[str] = None,
) -> str:
    """The six dimensions per source. ``clean`` maps each source's table token to its
    cleansed table; every name is quoted.

    A source's latest batch is the latest run that cleansed, logged or set aside one
    of its records, so an empty batch or one Task 1 set aside whole scores as that
    batch, not as the one before it. Consistency and accuracy read the records
    survivorship reads. A source of statements about applications has no score: its
    records are no part of the estate (ADR 0090).
    """
    days = int(stale_discovery_days)
    if days < 1:
        raise ValueError("stale_discovery_days must be at least 1.")
    clean = {
        token: table for token, table in clean.items() if token not in classes.STATEMENT_TOKENS
    }
    accepted = sql_list(sorted(set(SOURCE_TABLE_TOKENS) - set(classes.STATEMENT_SOURCES)))
    cleansed = " UNION ALL ".join(
        "SELECT source_system, _ingest_batch_id AS batch_id, count(1) AS cleansed_records "  # noqa: S608
        f"FROM {table} WHERE _ingest_batch_id = "
        + (
            latest_source_batch_sql(KIND_RECORDS, table, batch_log, TOKEN_SOURCES[token])
            if batch_log is not None
            else f"(SELECT max(_ingest_batch_id) FROM {table})"  # noqa: S608
        )
        + " GROUP BY source_system, _ingest_batch_id"
        for token, table in clean.items()
    )
    logged_batches = (
        f" UNION ALL SELECT source_system, _ingest_batch_id AS batch_id "  # noqa: S608
        f"FROM {batch_log} WHERE kind = '{KIND_RECORDS}' AND source_system IN ({accepted})"
        if batch_log is not None
        else ""
    )
    agree = " AND ".join(f"count(DISTINCT a.{name}) <= 1" for name in CONSISTENT_ATTRIBUTES)
    ctes = {
        "entities": (
            "SELECT enterprise_entity_id, current_record_status, contributing_sources, "  # noqa: S608
            f"dog_tag_apm, dog_tag_trmp FROM {entity} "
            "WHERE enterprise_entity_id = current_enterprise_entity_id"
        ),
        "cleansed": cleansed,
        # Run IDs start with the run's UTC start time, so a greater ID is a later run.
        "batches": (
            "SELECT source_system, max(batch_id) AS batch_id FROM ("  # noqa: S608
            "SELECT source_system, batch_id FROM cleansed UNION ALL "
            f"SELECT source_id, max(run_id) FROM {quarantine} "
            f"WHERE source_id IN ({accepted}) GROUP BY source_id{logged_batches}) b "
            "GROUP BY source_system"
        ),
        "latest": (
            "SELECT b.source_system, b.batch_id, "
            "coalesce(c.cleansed_records, 0) AS cleansed_records FROM batches b "
            "LEFT JOIN cleansed c ON c.source_system = b.source_system AND c.batch_id = b.batch_id"
        ),
        "sources": (
            "SELECT DISTINCT source_system FROM (SELECT explode(contributing_sources) "  # noqa: S608
            "AS source_system FROM entities UNION ALL SELECT source_system FROM latest) t "
            f"WHERE source_system IN ({accepted})"
        ),
        "completeness": (
            "SELECT source_system, avg(completeness_score) AS completeness_pct, "  # noqa: S608
            "count(1) AS active_entities, "
            "count_if(array_contains(missing_attributes, 'owner_email')) "
            "AS missing_owner_entities, "
            "count_if(array_contains(defaulted_attributes, 'data_sensitivity')) "
            "AS unclassified_entities, "
            "count_if(size(defaulted_attributes) > 0) AS defaulted_entities "
            "FROM (SELECT completeness_score, missing_attributes, defaulted_attributes, "
            f"explode(contributing_sources) AS source_system FROM {scorecard}) c "
            "GROUP BY source_system"
        ),
        "rejected": (
            "SELECT l.source_system, "  # noqa: S608
            f"count_if(q.failure_reason IN ({sql_list(VALIDITY_REASONS)})) AS invalid_records, "
            f"count_if(q.failure_reason = '{CONFLICTING_DUPLICATE}') AS duplicate_records, "
            "count(q.failure_reason) AS quarantined_records "
            f"FROM latest l LEFT JOIN {quarantine} q "
            "ON q.source_id = l.source_system AND q.run_id = l.batch_id "
            "GROUP BY l.source_system"
        ),
        # Task 4 replaces its quarantine each run, so every row is the current one.
        "unsurvived": (
            "SELECT source_system, count(1) AS unsurvived_entities FROM ("  # noqa: S608
            "SELECT explode(contributing_sources) AS source_system "
            f"FROM {survivorship_quarantine}) q WHERE source_system IN ({accepted}) "
            "GROUP BY source_system"
        ),
        "attributes": attributes_union(clean, batch_log),
        "malformed": (
            "SELECT source_system, count_if(coalesce(size(invalid_dog_tags) > 0, false) "
            "OR invalid_lifecycle IS NOT NULL) AS malformed_records FROM attributes "
            "WHERE _is_present GROUP BY source_system"
        ),
        "duplicate_keys": (
            "SELECT source_system, count(1) AS duplicate_key_records "  # noqa: S608
            f"FROM ({duplicate_keys_body()}) d GROUP BY source_system"
        ),
        "cost_batches": cost_batches_body(finops, quarantine, batch_log),
        "costs": (
            "SELECT b.source_system, b.batch_id, coalesce(f.cost_rows, 0) AS cost_rows, "  # noqa: S608
            "coalesce(q.rejected_costs, 0) AS rejected_costs, "
            "coalesce(q.duplicate_costs, 0) AS duplicate_costs FROM cost_batches b "
            "LEFT JOIN (SELECT source_system, _ingest_batch_id, count(1) AS cost_rows "
            f"FROM {finops} GROUP BY source_system, _ingest_batch_id) f "
            "ON f.source_system = b.source_system AND f._ingest_batch_id = b.batch_id "
            "LEFT JOIN (SELECT run_id, source_id, "
            f"count_if(failure_reason <> '{CONFLICTING_DUPLICATE}') AS rejected_costs, "
            f"count_if(failure_reason = '{CONFLICTING_DUPLICATE}') AS duplicate_costs "
            f"FROM {quarantine} GROUP BY run_id, source_id) q "
            f"ON q.source_id = concat(b.source_system, '{FINOPS_SUFFIX}') "
            "AND q.run_id = b.batch_id"
        ),
        "records": records_body(xref, entity),
        "agreement": (
            f"SELECT enterprise_entity_id, {agree} AS consistent FROM records a "  # noqa: S608
            "GROUP BY enterprise_entity_id"
        ),
        **referential_ctes(entity, relationships),
        "referential": (
            "SELECT a.enterprise_entity_id, (a.dog_tag_apm IS NOT NULL "
            "AND a.dog_tag_apm NOT IN (SELECT dog_tag_apm FROM apps)) "
            "OR (a.dog_tag_trmp IS NOT NULL "
            "AND a.dog_tag_trmp NOT IN (SELECT dog_tag_trmp FROM products)) "
            "OR c.enterprise_entity_id IS NOT NULL AS broken FROM active a "
            "LEFT JOIN conflicts c ON c.enterprise_entity_id = a.enterprise_entity_id"
        ),
        "consistency": (
            "SELECT m.source_system, 100.0 * count_if(coalesce(g.consistent, true) "  # noqa: S608
            "AND NOT coalesce(f.broken, false)) / count(1) AS consistency_pct "
            "FROM (SELECT enterprise_entity_id, explode(contributing_sources) AS source_system "
            "FROM active WHERE size(contributing_sources) > 1 OR dog_tag_apm IS NOT NULL "
            "OR dog_tag_trmp IS NOT NULL) m "
            "LEFT JOIN agreement g ON g.enterprise_entity_id = m.enterprise_entity_id "
            "LEFT JOIN referential f ON f.enterprise_entity_id = m.enterprise_entity_id "
            "GROUP BY m.source_system"
        ),
        "bound": (
            "SELECT DISTINCT enterprise_entity_id, source_system, runtime_provider "
            "FROM records WHERE runtime_resource_id IS NOT NULL"
        ),
        "accuracy": (
            "SELECT b.source_system, "  # noqa: S608
            "100.0 * count_if(b.discovered) / count(1) AS accuracy_pct FROM ("
            "SELECT n.source_system, coalesce(array_contains(s.contributing_sources, "
            f"{expected_runtime_source_sql('n.runtime_provider')}), false) AS discovered "
            f"FROM {scorecard} s "
            "JOIN bound n ON n.enterprise_entity_id = s.enterprise_entity_id) b "
            "GROUP BY b.source_system"
        ),
        "freshness": (
            "SELECT source_system, count(1) AS observed_entities, "  # noqa: S608
            f"count_if(current_record_status = '{ACTIVE}') AS active_entities "
            "FROM (SELECT current_record_status, explode(contributing_sources) AS source_system "
            "FROM entities) t GROUP BY source_system"
        ),
        "discovery": (
            "SELECT source_system, count(1) AS discovered_cis, "  # noqa: S608
            f"count_if(datediff(current_date(), to_date(last_discovered)) <= {days}) "
            "AS fresh_cis FROM attributes WHERE _is_present AND last_discovered IS NOT NULL "
            "GROUP BY source_system"
        ),
        "cost_freshness": (
            # The latest cost batch, not the latest record batch: a run that read no
            # costs, as an enrichment does, does not make every cost row stale.
            "SELECT f.source_system, count(1) AS reported_costs, "  # noqa: S608
            f"count_if({fresh_cost_condition('f', 'l.batch_id', 'n.newest_month')}) "
            f"AS fresh_costs FROM {finops_fact} f "
            "LEFT JOIN cost_batches l ON l.source_system = f.source_system "
            f"LEFT JOIN ({_newest_month(finops_fact)}) n "
            "ON n.source_system = f.source_system AND n.batch_id = l.batch_id "
            "GROUP BY f.source_system"
        ),
        "timeliness": (
            "SELECT s.source_system, 100.0 * (coalesce(t.active_entities, 0) "
            "+ coalesce(d.fresh_cis, 0) + coalesce(k.fresh_costs, 0)) "
            "/ nullif(coalesce(t.observed_entities, 0) + coalesce(d.discovered_cis, 0) "
            "+ coalesce(k.reported_costs, 0), 0) AS timeliness_pct FROM sources s "
            "LEFT JOIN freshness t ON t.source_system = s.source_system "
            "LEFT JOIN discovery d ON d.source_system = s.source_system "
            "LEFT JOIN cost_freshness k ON k.source_system = s.source_system"
        ),
    }
    # An entity Task 4 set aside counts once for each source it has, as in the
    # quarantine summary; its records passed Task 1, so they leave the valid ones.
    ratios = {
        "completeness_pct": "c.completeness_pct",
        "validity_pct": (
            # Every count is coalesced: a source whose records batch aged out of
            # retention while its cost rows remain has no row in latest or rejected.
            "100.0 * greatest(coalesce(l.cleansed_records, 0) "
            "- coalesce(u.unsurvived_entities, 0) "
            "- coalesce(x.malformed_records, 0) + coalesce(k.cost_rows, 0), 0) "
            "/ nullif(coalesce(l.cleansed_records, 0) + coalesce(r.invalid_records, 0) "
            "+ coalesce(k.cost_rows, 0) + coalesce(k.rejected_costs, 0), 0)"
        ),
        "uniqueness_pct": (
            "100.0 * greatest(coalesce(l.cleansed_records, 0) "
            "- coalesce(dk.duplicate_key_records, 0) "
            "+ coalesce(k.cost_rows, 0), 0) / nullif(coalesce(l.cleansed_records, 0) "
            "+ coalesce(r.duplicate_records, 0) "
            "+ coalesce(k.cost_rows, 0) + coalesce(k.duplicate_costs, 0), 0)"
        ),
        "consistency_pct": "g.consistency_pct",
        "accuracy_pct": "a.accuracy_pct",
        "timeliness_pct": "t.timeliness_pct",
    }
    dimensions = (
        "SELECT s.source_system, coalesce(c.active_entities, 0) AS active_entities, "  # noqa: S608
        "coalesce(c.missing_owner_entities, 0) AS missing_owner_entities, "
        "coalesce(c.unclassified_entities, 0) AS unclassified_entities, "
        "coalesce(c.defaulted_entities, 0) AS defaulted_entities, "
        "coalesce(r.quarantined_records, 0) + coalesce(u.unsurvived_entities, 0) "
        "+ coalesce(k.rejected_costs, 0) + coalesce(k.duplicate_costs, 0) "
        "AS quarantined_records, "
        + ", ".join(f"round({expr}, 1) AS {name}" for name, expr in ratios.items())
        + " FROM sources s "
        "LEFT JOIN completeness c ON c.source_system = s.source_system "
        "LEFT JOIN latest l ON l.source_system = s.source_system "
        "LEFT JOIN rejected r ON r.source_system = s.source_system "
        "LEFT JOIN unsurvived u ON u.source_system = s.source_system "
        "LEFT JOIN malformed x ON x.source_system = s.source_system "
        "LEFT JOIN duplicate_keys dk ON dk.source_system = s.source_system "
        "LEFT JOIN costs k ON k.source_system = s.source_system "
        "LEFT JOIN consistency g ON g.source_system = s.source_system "
        "LEFT JOIN accuracy a ON a.source_system = s.source_system "
        "LEFT JOIN timeliness t ON t.source_system = s.source_system"
    )
    weighted = " + ".join(
        f"coalesce({weight} * {name}_pct, 0)" for name, weight in DIMENSION_WEIGHTS.items()
    )
    applying = " + ".join(
        f"CASE WHEN {name}_pct IS NULL THEN 0 ELSE {weight} END"
        for name, weight in DIMENSION_WEIGHTS.items()
    )
    columns = ", ".join(DIMENSION_COLUMNS[:-1])
    return (
        "WITH "  # noqa: S608
        + ", ".join(f"{name} AS ({body})" for name, body in ctes.items())
        + f" SELECT {columns}, round(({weighted}) / nullif({applying}, 0), 1) "  # noqa: S608
        f"AS overall_dq_score FROM ({dimensions}) d"
    )
