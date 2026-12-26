"""The tables and views of the API's read model, as data.

The columns of each table, the view over it and what the view is for, the
comments its columns carry in Unity Catalog, and the governed run measures of
``mv_platform_sync_slo``. ``ardoq_sync.sync.read_model`` creates and fills them;
the canonical model describes them to Genie
(``ardoq_sync.canonical.genie_ontology``). Their names are in
``ardoq_sync.read_surface``.
"""

from typing import Mapping, Tuple

from ardoq_sync.architecture import scorecard_fields
from ardoq_sync.read_surface import (
    METRIC_VIEW_SYNC_SLO,
    READ_SURFACE_COLUMN_COMMENTS,
    TABLE_BACKUPS,
    TABLE_ENABLED_SOURCES,
    TABLE_ENVIRONMENTS,
    TABLE_EVIDENCE,
    TABLE_RUN_RESULTS,
    VIEW_BACKUPS,
    VIEW_ENABLED_SOURCES,
    VIEW_ENVIRONMENTS,
    VIEW_EVIDENCE,
    VIEW_RUN_RESULTS,
    Columns,
)
from ardoq_sync.store.uc_semantics import (
    Dimension,
    Measure,
    MetricView,
    Relation,
    Semantics,
    semantics_for,
)

# Each application's architecture scorecard and the rules it fails (ADR 0050).
TABLE_SCORECARDS = scorecard_fields.READ_MODEL_SCORECARDS
TABLE_SCORECARD_FINDINGS = scorecard_fields.READ_MODEL_FINDINGS
VIEW_SCORECARDS = scorecard_fields.READ_MODEL_SCORECARDS_VIEW
VIEW_SCORECARD_FINDINGS = scorecard_fields.READ_MODEL_FINDINGS_VIEW

BACKUP_COLUMNS: Columns = (
    ("workspace_key", "STRING"),
    ("backup_id", "STRING"),
    ("kind", "STRING"),
    ("created_at", "TIMESTAMP"),
    ("base_backup_id", "STRING"),
    ("component_count", "BIGINT"),
    ("reference_count", "BIGINT"),
    ("published_at", "TIMESTAMP"),
)
EVIDENCE_COLUMNS: Columns = (
    ("evidence_id", "STRING"),
    ("category", "STRING"),
    ("source", "STRING"),
    ("created_at", "TIMESTAMP"),
    ("sha256", "STRING"),
    ("signed", "BOOLEAN"),
    ("content", "STRING"),
    ("published_at", "TIMESTAMP"),
)
# The envelope as a masked deployment's readers are served it, and its digest
# (ADR 0061), then the rules that masked form was made with (ADR 0070): the
# view serves the form only while they are the publisher's own. Only a masked
# read model holds the three columns, and no view shows the third.
MASKED_RULES_COLUMN = "masked_rules"
MASKED_EVIDENCE_COLUMNS: Columns = (
    ("masked_sha256", "STRING"),
    ("masked_content", "STRING"),
    (MASKED_RULES_COLUMN, "STRING"),
)
# The columns of a table that its view leaves out.
_NOT_SERVED = frozenset({"published_at", MASKED_RULES_COLUMN})
RUN_RESULT_COLUMNS: Columns = (
    ("run_id", "STRING"),
    ("request_id", "STRING"),
    ("source_id", "STRING"),
    ("extracted", "BIGINT"),
    ("upserts", "BIGINT"),
    ("deletes", "BIGINT"),
    ("stale", "BIGINT"),
    ("breaker_tripped", "BOOLEAN"),
    ("published_at", "TIMESTAMP"),
)
ENVIRONMENT_COLUMNS: Columns = (
    ("env_id", "BIGINT"),
    ("label", "STRING"),
    ("role", "STRING"),
    ("host", "STRING"),
    ("drift_status", "STRING"),
    ("last_push_at", "TIMESTAMP"),
    ("published_at", "TIMESTAMP"),
)
# Append-only: one row per source each run enabled, so the API knows every source
# the engine runs, including those that publish no catalog items.
ENABLED_SOURCE_COLUMNS: Columns = (
    ("run_id", "STRING"),
    ("source_id", "STRING"),
    ("published_at", "TIMESTAMP"),
)

# Created by the first run that publishes scorecards, and by no other: a
# deployment that never turns them on holds neither table, and a failure to
# create them fails the scorecards' publish alone.
SCORECARD_TABLES: Tuple[str, ...] = (TABLE_SCORECARD_FINDINGS, TABLE_SCORECARDS)
TABLES: Mapping[str, Tuple[Columns, str]] = {
    TABLE_BACKUPS: (BACKUP_COLUMNS, VIEW_BACKUPS),
    TABLE_EVIDENCE: (EVIDENCE_COLUMNS, VIEW_EVIDENCE),
    TABLE_RUN_RESULTS: (RUN_RESULT_COLUMNS, VIEW_RUN_RESULTS),
    TABLE_ENVIRONMENTS: (ENVIRONMENT_COLUMNS, VIEW_ENVIRONMENTS),
    TABLE_ENABLED_SOURCES: (ENABLED_SOURCE_COLUMNS, VIEW_ENABLED_SOURCES),
    TABLE_SCORECARDS: (scorecard_fields.READ_MODEL_SCORECARD_COLUMNS, VIEW_SCORECARDS),
    TABLE_SCORECARD_FINDINGS: (
        scorecard_fields.READ_MODEL_FINDING_COLUMNS,
        VIEW_SCORECARD_FINDINGS,
    ),
}

VIEW_COMMENTS: Mapping[str, str] = {
    VIEW_BACKUPS: "Every Ardoq workspace backup on the storage volume, full and delta.",
    VIEW_EVIDENCE: (
        "Every signed evidence envelope the platform wrote, whole. The v_evidence_ views "
        "give the findings as typed rows."
    ),
    VIEW_RUN_RESULTS: "One row per source per sync run: what it extracted, changed and deleted.",
    VIEW_ENVIRONMENTS: "Each Ardoq environment as the latest push saw it.",
    VIEW_ENABLED_SOURCES: "The sources the newest sync run enabled.",
    VIEW_SCORECARDS: (
        "The score of each application against the Azure Well-Architected Framework pillars and "
        "the NIST SP 800-160 Vol. 2 cyber resiliency objectives, as the newest run that "
        "scored them saw it. Evidence from the inventory, not a certification."
    ),
    VIEW_SCORECARD_FINDINGS: (
        "Each rule an application fails in the newest run that scored them, with its "
        "pillar, its cyber resiliency technique and what to change."
    ),
}


def table_columns(table: str, masked: bool = False) -> Columns:
    """The columns of ``table``; a masked read model's evidence holds three more,
    before the time of publication."""
    columns, _ = TABLES[table]
    if masked and table == TABLE_EVIDENCE:
        return (*columns[:-1], *MASKED_EVIDENCE_COLUMNS, columns[-1])
    return columns


def served_columns(table: str, masked: bool = False) -> Tuple[str, ...]:
    """The columns of ``table`` its view shows, in the table's order."""
    return tuple(n for n, _ in table_columns(table, masked) if n not in _NOT_SERVED)


def view_semantics(table: str, masked: bool = False) -> Semantics:
    view = TABLES[table][1]
    return semantics_for(
        VIEW_COMMENTS[view],
        list(served_columns(table, masked)),
        {**READ_SURFACE_COLUMN_COMMENTS, **scorecard_fields.READ_MODEL_COLUMN_COMMENTS},
    )


# --- Governed run measures ---------------------------------------------------

# A run ID begins with its UTC start, yyyyMMddTHHmmssZ.
_RUN_DATE = "to_date(substr(run_id, 1, 8), 'yyyyMMdd')"


def platform_sync_slo(catalog: str, schema: str) -> MetricView:
    """Governed run measures over ``v_sync_run_results``, one row per source per run."""
    return MetricView(
        METRIC_VIEW_SYNC_SLO,
        "Sync run health: how often the platform ran, per source and day, what it changed, "
        "and how often a deletion breaker held a source back.",
        Relation(catalog, schema, VIEW_RUN_RESULTS),
        dimensions=(
            Dimension(
                "source_id",
                "source_id",
                READ_SURFACE_COLUMN_COMMENTS["source_id"],
                "Source",
                ("source_id",),
                ("connector", "system"),
            ),
            Dimension(
                "run_date",
                _RUN_DATE,
                "The UTC day the run started.",
                "Run Date",
                ("run_id",),
                ("day", "date"),
            ),
            Dimension(
                "run_id", "run_id", READ_SURFACE_COLUMN_COMMENTS["run_id"], "Run", ("run_id",)
            ),
        ),
        measures=(
            Measure(
                "runs",
                "COUNT(DISTINCT run_id)",
                "Distinct sync runs. The schedule starts four a day, at 00, 06, 12 and 18 UTC, "
                "so a day with fewer missed a slot.",
                "Runs",
                ("run_id",),
                synonyms=("sync runs", "number of runs"),
            ),
            Measure(
                "source_runs",
                "COUNT(1)",
                "Source runs: one per source per run.",
                "Source Runs",
            ),
            Measure(
                "items_extracted",
                "SUM(extracted)",
                READ_SURFACE_COLUMN_COMMENTS["extracted"],
                "Items Extracted",
                ("extracted",),
            ),
            Measure(
                "upserts",
                "SUM(upserts)",
                READ_SURFACE_COLUMN_COMMENTS["upserts"],
                "Upserts",
                ("upserts",),
                synonyms=("changes", "updates"),
            ),
            Measure(
                "deletes",
                "SUM(deletes)",
                READ_SURFACE_COLUMN_COMMENTS["deletes"],
                "Deletes",
                ("deletes",),
            ),
            Measure(
                "stale_items",
                "SUM(stale)",
                "Items the sources stopped returning, within their 7 days.",
                "Stale Items",
                ("stale",),
            ),
            Measure(
                "breaker_trips",
                "COUNT(1) FILTER (WHERE breaker_tripped)",
                "Source runs whose deletion breaker held back deletions.",
                "Breaker Trips",
                ("breaker_tripped",),
                synonyms=("circuit breaker", "deletions held back"),
            ),
            Measure(
                "breaker_trip_rate",
                "try_divide(MEASURE(breaker_trips), MEASURE(source_runs))",
                "Share of source runs whose deletion breaker tripped.",
                "Breaker Trip Rate",
                measures=("breaker_trips", "source_runs"),
            ),
            Measure(
                "latest_run_date",
                f"MAX({_RUN_DATE})",
                "The newest day a run started; a gap from today means runs stopped.",
                "Latest Run Date",
                ("run_id",),
                synonyms=("freshness", "last run"),
            ),
        ),
    )
