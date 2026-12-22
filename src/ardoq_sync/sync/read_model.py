"""Publish the control-plane API's read model to Unity Catalog (ADR 0011).

The API holds no engine credentials, so what it reports about backups,
evidence, run results and Ardoq environments is published here, beside the
catalogs (ADR 0008). Each table has a ``v_`` view the API's identity reads.

Backups and evidence are reconciled with the storage volume: each publish adds
what the tables lack and drops backups removed by retention, so a missed
publish is caught up by the next one. Rows reach the warehouse as JSONL batch
files read with ``read_files``; no value is spliced into statement text.
Publishing never fails the operation that triggered it.

Evidence envelopes are also published as typed views, one row per finding
(``ardoq_sync.sync.evidence_views``). The metric view ``mv_platform_sync_slo``
governs the run measures. Every view carries comments
(``ardoq_sync.store.uc_semantics``).
"""

import json
import logging
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture import scorecard_fields
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.documents import masked_document
from ardoq_sync.masking.pseudonyms import KEY_SETTING, Pseudonymizer, checked_key
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import EvidenceError, verify_envelope, with_content
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient, validate_schema_name
from ardoq_sync.store.uc_semantics import (
    Dimension,
    Measure,
    MetricView,
    Relation,
    Semantics,
    UnityCatalogSemantics,
    evolve_table,
    semantics_for,
)
from ardoq_sync.sync.evidence_views import EVIDENCE_VIEWS, intel_key_fault
from ardoq_sync.sync.unity_catalog import READ_SURFACE_COLUMN_COMMENTS, configured_warehouse_client
from ardoq_sync.utils.exceptions import (
    APIError,
    ConfigurationError,
    IntegrationError,
    SecurityError,
    ValidationError,
)
from ardoq_sync.utils.feature_flags import FF_FEATURE_UNITY_CATALOG_PUBLISH
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

if TYPE_CHECKING:
    from ardoq_sync.engine_settings import EngineSettings

if TYPE_CHECKING:
    # Only named in a signature: the genie ontology reads this module's view names,
    # and must not bring the Ardoq clients into the API's process with them.
    from ardoq_sync.sync.multi_client import EnvironmentStatus

logger = logging.getLogger(__name__)

TABLE_BACKUPS = "backups"
TABLE_EVIDENCE = "evidence"
TABLE_RUN_RESULTS = "sync_run_results"
TABLE_ENVIRONMENTS = "environments"
TABLE_ENABLED_SOURCES = "enabled_sources"
# Each application's architecture scorecard and the rules it fails (ADR 0050).
TABLE_SCORECARDS = scorecard_fields.READ_MODEL_SCORECARDS
TABLE_SCORECARD_FINDINGS = scorecard_fields.READ_MODEL_FINDINGS
# The categories the canonical job writes and signs with its own key, named here as
# the sync never imports the canonical model: only that key makes one ``signed``.
CANONICAL_EVIDENCE_CATEGORIES = frozenset({"canonical_data_quality", "site_rotation"})
# The state file a store rooted at the canonical stage is built with, as the canonical
# job builds it; reading evidence never opens it.
CANONICAL_STATE_FILE = "canonical_state.json"
VIEW_BACKUPS = "v_backups"
VIEW_EVIDENCE = "v_evidence"
VIEW_RUN_RESULTS = "v_sync_run_results"
VIEW_ENVIRONMENTS = "v_environments"
VIEW_ENABLED_SOURCES = "v_enabled_sources"
VIEW_SCORECARDS = scorecard_fields.READ_MODEL_SCORECARDS_VIEW
VIEW_SCORECARD_FINDINGS = scorecard_fields.READ_MODEL_FINDINGS_VIEW
VOLUMES_PREFIX = "/Volumes/"
# Evidence is matched on its ID, so re-reading a day of files costs nothing extra
# and catches files written while an earlier publish was running.
EVIDENCE_OVERLAP = timedelta(days=1)
# The API reads an envelope back in one inline result, which the warehouse fails
# past 25 MiB. The envelope is a JSON string there, every quote of it escaped, so
# it is measured as one; the rest of the megabyte is the row around it.
MAX_INLINE_EVIDENCE_BYTES = 24 * 1024 * 1024
# Backup IDs removed by one DELETE; each is a named parameter of the statement.
BACKUP_DELETE_BATCH = 100

Columns = Tuple[Tuple[str, str], ...]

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
# (ADR 0061). Only a masked read model holds the two columns.
MASKED_EVIDENCE_COLUMNS: Columns = (
    ("masked_sha256", "STRING"),
    ("masked_content", "STRING"),
)
# The most envelopes published before the read model was masked that one
# publication masks; the newest first, so the next ones follow.
MASKED_EVIDENCE_BACKFILL = 25
# In masked_sha256, where an earlier envelope could not be masked.
UNMASKABLE_EVIDENCE = "unmaskable"
_BACKFILL_READ = (
    "SELECT evidence_id, content FROM IDENTIFIER(:table) "  # noqa: S608
    "WHERE masked_content IS NULL AND masked_sha256 IS NULL "
    f"ORDER BY created_at DESC LIMIT {MASKED_EVIDENCE_BACKFILL}"
)
_BACKFILL_MERGE = (
    "MERGE INTO IDENTIFIER(:table) t USING (SELECT evidence_id, masked_sha256, masked_content "
    "FROM read_files(:path, format => 'json', schema => "
    "'evidence_id STRING, masked_sha256 STRING, masked_content STRING')) s "
    "ON t.evidence_id = s.evidence_id AND t.masked_content IS NULL AND t.masked_sha256 IS NULL "
    "WHEN MATCHED THEN UPDATE SET masked_sha256 = s.masked_sha256, "
    "masked_content = s.masked_content"
)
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

_KEYS = {
    TABLE_BACKUPS: ("backup_id",),
    TABLE_EVIDENCE: ("evidence_id",),
    TABLE_RUN_RESULTS: ("run_id", "source_id"),
    TABLE_ENVIRONMENTS: ("env_id",),
    TABLE_ENABLED_SOURCES: ("run_id", "source_id"),
    TABLE_SCORECARDS: ("run_id", scorecard_fields.APPLICATION),
    TABLE_SCORECARD_FINDINGS: ("run_id", scorecard_fields.APPLICATION, scorecard_fields.RULE_ID),
}
# Append-only tables whose view shows the newest run, and the table that says
# which run that is. A run in which every application passes writes scorecards
# and no finding, so the findings follow the scorecards' newest run: by their
# own they would go on showing the failures of an earlier one.
_NEWEST_RUN_OF: Mapping[str, str] = {
    TABLE_ENABLED_SOURCES: TABLE_ENABLED_SOURCES,
    TABLE_SCORECARDS: TABLE_SCORECARDS,
    TABLE_SCORECARD_FINDINGS: TABLE_SCORECARDS,
}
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
_TABLE_COMMENT = "COMMENT 'Written by ardoq-sync. Query the v_ views instead.'"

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
    """The columns of ``table``; a masked read model's evidence holds two more,
    before the time of publication."""
    columns, _ = TABLES[table]
    if masked and table == TABLE_EVIDENCE:
        return (*columns[:-1], *MASKED_EVIDENCE_COLUMNS, columns[-1])
    return columns


def _create_table(table: str, masked: bool = False) -> str:
    columns = table_columns(table, masked)
    keys = _KEYS[table]
    return (
        "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
        + ", ".join(f"{n} {t}{' NOT NULL' if n in keys else ''}" for n, t in columns)
        + f") {_TABLE_COMMENT}"
    )


def _source_query(table: str, masked: bool = False) -> str:
    """Rows of a batch file, typed; timestamps are read as text and cast."""
    columns = table_columns(table, masked)
    read_schema = ", ".join(f"{n} {'STRING' if t == 'TIMESTAMP' else t}" for n, t in columns)
    select = ", ".join(
        f"CAST({n} AS TIMESTAMP) AS {n}" if t == "TIMESTAMP" else n for n, t in columns
    )
    # Text comes only from the column tuples above; the path is a parameter.
    return (
        f"SELECT {select} FROM read_files(:path, format => 'json', "  # noqa: S608
        f"schema => '{read_schema}')"
    )


# Environments update in place; a failed push keeps the last successful push time.
_ENVIRONMENT_UPDATE = (
    "WHEN MATCHED THEN UPDATE SET label = s.label, role = s.role, host = s.host, "
    "drift_status = s.drift_status, last_push_at = coalesce(s.last_push_at, t.last_push_at), "
    "published_at = s.published_at "
)


def _merge(table: str, masked: bool = False) -> str:
    """Inserts rows whose key is new; environments also update existing rows."""
    columns = table_columns(table, masked)
    col_names = ", ".join(n for n, _ in columns)
    col_values = ", ".join(f"s.{n}" for n, _ in columns)
    on = " AND ".join(f"t.{k} = s.{k}" for k in _KEYS[table])
    statement = f"MERGE INTO IDENTIFIER(:table) t USING ({_source_query(table, masked)}) s ON {on} "
    if table == TABLE_ENVIRONMENTS:
        statement += _ENVIRONMENT_UPDATE
    # Column names come solely from constant TABLES tuples above.
    return f"{statement}WHEN NOT MATCHED THEN INSERT ({col_names}) VALUES ({col_values})"  # noqa: S608


def _view(
    table: str, quoted_table: str, quoted_newest: Optional[str] = None, masked: bool = False
) -> str:
    """The view's query. ``quoted_newest`` names the table whose newest run the
    view follows, for a caller whose tables are not in one schema; left out, it
    is the table itself or its neighbour in the same schema."""
    columns = table_columns(table, masked)
    names = ", ".join(n for n, _ in columns if n != "published_at")
    query = f"SELECT {names} FROM {quoted_table}"  # noqa: S608
    newest = _NEWEST_RUN_OF.get(table)
    if newest is not None:
        # Run IDs start with the run's UTC start time, so the greatest is the newest run.
        if quoted_newest is None and newest == table:
            quoted_newest = quoted_table
        elif quoted_newest is None:
            # The table that names it is in the same schema as this one.
            quoted_newest = f"{quoted_table.rsplit('.', 1)[0]}.`{newest}`"
        query += f" WHERE run_id = (SELECT max(run_id) FROM {quoted_newest})"  # noqa: S608
    if table == TABLE_SCORECARDS:
        # The row of a run that found nothing to score names no application.
        query += f" AND {scorecard_fields.APPLICATION} <> ''"
    return query


def view_semantics(table: str, masked: bool = False) -> Semantics:
    columns, view = table_columns(table, masked), TABLES[table][1]
    return semantics_for(
        VIEW_COMMENTS[view],
        [n for n, _ in columns if n != "published_at"],
        {**READ_SURFACE_COLUMN_COMMENTS, **scorecard_fields.READ_MODEL_COLUMN_COMMENTS},
    )


# --- Governed run measures ---------------------------------------------------

METRIC_VIEW_SYNC_SLO = "mv_platform_sync_slo"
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


class ReadModelPublisher:
    """Writes the API's read model tables and keeps their views current."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        schema_name: str,
        clock: Callable[[], datetime] = utc_now,
        signing_keys: Sequence[str] = (),
        canonical_signing_keys: Sequence[str] = (),
        evidence_stores: Sequence[DatabricksStore] = (),
        masking: Optional[ViewMasking] = None,
        pseudonymizer: Optional[Pseudonymizer] = None,
    ) -> None:
        """``signing_keys`` are the keys the sync signs evidence with, and
        ``canonical_signing_keys`` the keys the canonical job signs its categories
        with: an envelope is published as ``signed`` only when its HMAC verifies with
        a key of the process that writes its category. Evidence is listed from
        ``store`` and from each of ``evidence_stores``, as the canonical stage.

        With ``masking``, the views are masked, and ``pseudonymizer``, the
        deployment's, is needed: each envelope is published with its masked
        form beside it, digest and all, which is what a masked reader is served
        and can verify (ADR 0061)."""
        self._log = logging.getLogger(f"{__name__}.ReadModelPublisher")
        self._audit = AuditLogger("ReadModelPublisher")
        try:
            self.schema_name = validate_schema_name(schema_name)
        except ConfigurationError as e:
            raise ValidationError(str(e)) from e
        if not store.dbfs_base_path.startswith(VOLUMES_PREFIX):
            raise ValidationError(
                f"DBFS_BASE_PATH must be a Unity Catalog volume ({VOLUMES_PREFIX}...) "
                "so the SQL warehouse can read the publish files."
            )
        if masking is not None and pseudonymizer is None:
            raise ConfigurationError(
                "The read model is masked and the deployment has no masking key to mask "
                "its evidence with."
            )
        self._client = client
        self._semantics = UnityCatalogSemantics(client, masking)
        self._pseudonymizer = pseudonymizer if masking is not None else None
        self._masked = masking is not None
        self._store = store
        self._clock = clock
        self._signing_keys = tuple(key for key in signing_keys if key)
        self._canonical_keys = tuple(key for key in canonical_signing_keys if key)
        self._evidence_stores = (store, *evidence_stores)
        self._objects_ready = False
        self._scorecard_objects_ready = False

    def _name(self, obj: str) -> str:
        return f"{self.schema_name}.{obj}"

    def _quoted(self, obj: str) -> str:
        catalog, schema = self.schema_name.split(".")
        return f"`{catalog}`.`{schema}`.`{obj}`"

    def _relation(self, obj: str) -> Relation:
        catalog, schema = self.schema_name.split(".")
        return Relation(catalog, schema, obj)

    def _ensure_objects(self) -> None:
        """Creates missing tables and views, evolves columns, and refreshes the views
        whose body or comments changed; ALTER VIEW keeps the views' grants. The metric
        view is refreshed last and never fails the publish."""
        if self._objects_ready:
            return
        catalog, schema = self.schema_name.split(".")
        for table in TABLES:
            if table not in SCORECARD_TABLES:
                self._ensure_table(table)
        evidence = self._quoted(TABLE_EVIDENCE)
        for typed in EVIDENCE_VIEWS:
            self._semantics.refresh_view(
                self._relation(typed.name),
                typed.body(evidence),
                typed.semantics(),
            )
        self._semantics.refresh_metric_view(
            self._relation(METRIC_VIEW_SYNC_SLO),
            platform_sync_slo(catalog, schema),
        )
        self._objects_ready = True

    def _ensure_table(self, table: str) -> None:
        catalog, schema = self.schema_name.split(".")
        columns, view = table_columns(table, self._masked), TABLES[table][1]
        self._client.execute(_create_table(table, self._masked), {"table": self._name(table)})
        evolve_table(self._client, catalog, schema, table, columns)
        query = _view(table, self._quoted(table), masked=self._masked)
        self._semantics.refresh_view(
            self._relation(view), query, view_semantics(table, self._masked)
        )

    def _ensure_scorecard_objects(self) -> None:
        """Creates the scorecard tables and views, the scorecards' first: the
        findings' view reads the newest run from that table."""
        if self._scorecard_objects_ready:
            return
        for table in reversed(SCORECARD_TABLES):
            self._ensure_table(table)
        self._scorecard_objects_ready = True

    def _publish(
        self,
        table: str,
        rows: List[Dict[str, Any]],
        prepare: Optional[Callable[[], object]] = None,
    ) -> int:
        """Merges ``rows`` into ``table``; returns how many were sent, or -1 on
        failure. ``prepare`` runs first and says whether it changed rows of
        the table itself, by deleting some or writing to others."""
        batch = f"read-model-{uuid.uuid4().hex}"
        try:
            self._ensure_objects()
            changed = prepare is not None and bool(prepare())
            if rows:
                published_at = self._clock().isoformat()
                path = self._store.write_publish_batch(
                    batch, table, ({**row, "published_at": published_at} for row in rows)
                )
                self._client.execute(
                    _merge(table, self._masked), {"table": self._name(table), "path": path}
                )
            if rows or changed:
                # A masked deployment's readers, and a copy made from the
                # masked rows, see the rows as of this publication: also the
                # ones a publication took away and nothing replaced.
                self._semantics.materialise_masked(self._views_over(table))
        except (APIError, IntegrationError, SecurityError, ValidationError) as e:
            self._log.error(
                "Publishing %s to %s failed: %s", table, self.schema_name, sanitize_for_log(e)
            )
            self._audit.log("read_model.publish.failure", table=table, reason=type(e).__name__)
            return -1
        finally:
            self._store.remove_publish_batch(batch)
        if rows:
            self._audit.log("read_model.publish.success", table=table, rows=len(rows))
        return len(rows)

    @staticmethod
    def _views_over(table: str) -> Set[str]:
        """The views whose rows change when ``table`` does."""
        views = {TABLES[name][1] for name in TABLES if table in (name, _NEWEST_RUN_OF.get(name))}
        if table == TABLE_EVIDENCE:
            views.update(typed.name for typed in EVIDENCE_VIEWS)
        return views

    def publish_run_results(
        self, run_id: str, request_id: Optional[str], results: Iterable[Mapping[str, Any]]
    ) -> int:
        """One row per source of a sync: counts, and whether its deletion breaker tripped."""
        rows = [{"run_id": run_id, "request_id": request_id, **result} for result in results]
        return self._publish(TABLE_RUN_RESULTS, rows)

    def publish_enabled_sources(self, run_id: str, sources: Iterable[str]) -> int:
        """Every source the run enabled, whether or not it published catalog items."""
        rows = [{"run_id": run_id, "source_id": source} for source in sorted(set(sources))]
        return self._publish(TABLE_ENABLED_SOURCES, rows)

    def publish_scorecards(
        self,
        run_id: str,
        scorecards: Iterable[Mapping[str, Any]],
        findings: Iterable[Mapping[str, Any]],
    ) -> int:
        """The architecture scorecards a run pushed and the rules each fails; returns
        how many rows were sent, or -1 when either table failed. The findings go
        first and the scorecards only once they are in: the scorecards' newest run
        is the one both views show, so a run whose findings were not written is
        never shown as one with none. A run that scored no application writes one
        row that names none: it read every source whole and found nothing to
        score, so the views show nothing, where the scorecards of an earlier run
        would be those of applications that are gone."""
        sent = 0
        cards = list(scorecards) or [
            {scorecard_fields.APPLICATION: scorecard_fields.READ_MODEL_NO_APPLICATION}
        ]
        for table, rows in zip(SCORECARD_TABLES, (findings, cards), strict=True):
            written = self._publish(
                table,
                [{"run_id": run_id, **row} for row in rows],
                prepare=self._ensure_scorecard_objects,
            )
            if written < 0:
                return -1
            sent += written
        return sent

    def publish_environments(self, statuses: Sequence["EnvironmentStatus"]) -> int:
        """Environments pushed in this process; a later push keeps an earlier last_push_at."""
        rows = [
            {
                "env_id": status.env_id,
                "label": status.label,
                "role": status.role,
                "host": status.host,
                "drift_status": status.drift_status,
                "last_push_at": status.last_push_at.isoformat() if status.last_push_at else None,
            }
            for status in statuses
            if status.attempted
        ]
        return self._publish(TABLE_ENVIRONMENTS, rows)

    def publish_backups(
        self, describe: Callable[[Set[str]], Tuple[List[Dict[str, Any]], Set[str]]]
    ) -> int:
        """Adds new backups and drops those retention removed.

        ``describe`` is ``BackupManager.describe_backups``: it gets the published IDs
        and returns rows for the rest plus every ID still on the volume.
        """
        removed: List[str] = []
        rows: List[Dict[str, Any]] = []

        def prepare() -> bool:
            table = {"table": self._name(TABLE_BACKUPS)}
            known = {
                str(row[0])
                for row in self._client.execute("SELECT backup_id FROM IDENTIFIER(:table)", table)
                if row
            }
            new_rows, on_disk = describe(known)
            rows.extend(new_rows)
            removed.extend(sorted(known - on_disk))
            for start in range(0, len(removed), BACKUP_DELETE_BATCH):
                ids = removed[start : start + BACKUP_DELETE_BATCH]
                batch = {f"id{position}": backup_id for position, backup_id in enumerate(ids)}
                placeholders = ", ".join(f":{name}" for name in batch)
                # The statement text holds only the generated parameter names.
                self._client.execute(
                    f"DELETE FROM IDENTIFIER(:table) WHERE backup_id IN ({placeholders})",  # noqa: S608
                    {**table, **batch},
                )
            return bool(removed)

        sent = self._publish(TABLE_BACKUPS, rows, prepare=prepare)
        if removed and sent >= 0:
            self._log.info("Removed %d expired backup(s) from the read model.", len(removed))
        return sent

    def publish_evidence(self) -> int:
        """Adds the evidence each store wrote since the newest of it published, less an
        overlap. With a canonical stage, the stage is measured by the canonical job's
        categories and the sync's volume by every other, so a stage that could not be
        listed for a while is read again from where it stopped."""
        rows: List[Dict[str, Any]] = []

        def prepare() -> bool:
            own, *stages = self._evidence_stores
            marks = (None,) if not stages else (False, *(True for _ in stages))
            for store, canonical in zip((own, *stages), marks, strict=True):
                for path in store.list_evidence(self._evidence_since(canonical)):
                    row = self._evidence_row(store, path)
                    if row is not None:
                        rows.append(row)
            return self._mask_earlier_evidence()

        return self._publish(TABLE_EVIDENCE, rows, prepare=prepare)

    def _masked_form(self, envelope: Dict[str, Any]) -> Dict[str, Optional[str]]:
        """The envelope as a masked reader is served it, and its digest: its
        content masked, and the digest taken over that. Nothing where the read
        model is not masked."""
        if self._pseudonymizer is None:
            return {}
        content = masked_document(envelope["content"], self._pseudonymizer, load_classification())
        masked = with_content(envelope, content)
        return {
            "masked_sha256": str(masked["sha256"]),
            "masked_content": json.dumps(masked, separators=(",", ":"), ensure_ascii=True),
        }

    def _mask_earlier_evidence(self) -> bool:
        """Gives the envelopes published before the read model was masked their
        masked form, the newest MASKED_EVIDENCE_BACKFILL of them each time.
        Returns whether any was given one."""
        if self._pseudonymizer is None:
            return False
        table = {"table": self._name(TABLE_EVIDENCE)}
        rows: List[Dict[str, Any]] = []
        unreadable = 0
        for found in self._client.execute(_BACKFILL_READ, table):
            if len(found) < 2:
                continue
            try:
                envelope = json.loads(str(found[1]))
                verify_envelope(envelope)
                masked = self._masked_form(envelope)
            except (ValueError, TypeError, KeyError, EvidenceError):
                # Marked, with nothing to serve: read again each time, the
                # newest of them would keep every older envelope waiting.
                masked = {"masked_sha256": UNMASKABLE_EVIDENCE, "masked_content": None}
                unreadable += 1
            rows.append({"evidence_id": str(found[0]), **masked})
        if not rows:
            return False
        if unreadable:
            self._log.warning(
                "%d envelope(s) published before the read model was masked could not be "
                "read or verified; a masked reader is served none of their content.",
                unreadable,
            )
            self._audit.log("read_model.evidence.unmaskable", rows=unreadable)
        batch = f"read-model-masked-{uuid.uuid4().hex}"
        try:
            path = self._store.write_publish_batch(batch, TABLE_EVIDENCE, rows)
            self._client.execute(_BACKFILL_MERGE, {**table, "path": path})
        finally:
            self._store.remove_publish_batch(batch)
        self._audit.log("read_model.evidence.masked", rows=len(rows) - unreadable)
        return True

    def _evidence_since(self, canonical: Optional[bool]) -> Optional[datetime]:
        """When the newest published envelope was created, less the overlap: of the
        canonical job's categories when ``canonical`` is true, of every other when it
        is false, of any when it is None. None when there is none."""
        where, parameters = "", {"table": self._name(TABLE_EVIDENCE)}
        if canonical is not None:
            names = sorted(CANONICAL_EVIDENCE_CATEGORIES)
            parameters.update({f"c{i}": name for i, name in enumerate(names)})
            listed = ", ".join(f":c{i}" for i in range(len(names)))
            where = f" WHERE category {'IN' if canonical else 'NOT IN'} ({listed})"
        newest = self._client.execute(
            f"SELECT max(created_at) FROM IDENTIFIER(:table){where}",  # noqa: S608
            parameters,
        )
        if not (newest and newest[0] and newest[0][0]):
            return None
        since = datetime.fromisoformat(str(newest[0][0]).replace("Z", "+00:00"))
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        return since - EVIDENCE_OVERLAP

    def _skip_evidence(self, path: str, reason: str, detail: object) -> None:
        """An envelope that is not published stays on the volume, and the API goes
        on serving the one before it: logged, and audited so that it is seen."""
        self._log.warning(
            "Skipping evidence %s: %s", sanitize_for_log(path), sanitize_for_log(detail)
        )
        self._audit.log("read_model.evidence.skipped", file=os.path.basename(path), reason=reason)

    def _verifies(self, envelope: Dict[str, Any]) -> bool:
        """Whether the envelope's HMAC verifies with a key its writer signs with: an
        HMAC that is present but does not verify is no signature."""
        if envelope.get("hmacSha256") is None:
            return False
        canonical = envelope.get("category") in CANONICAL_EVIDENCE_CATEGORIES
        for key in self._canonical_keys if canonical else self._signing_keys:
            try:
                verify_envelope(envelope, signing_key=key)
            except EvidenceError:
                continue
            return True
        return False

    def _evidence_row(self, store: DatabricksStore, path: str) -> Optional[Dict[str, Any]]:
        try:
            text = store.read_evidence(path)
            envelope = json.loads(text)
        except (IntegrationError, SecurityError, ValueError) as e:
            self._skip_evidence(path, type(e).__name__, e)
            return None
        if not is_json_object(envelope):
            self._skip_evidence(path, "NotAnEnvelope", "not a JSON object")
            return None
        try:
            # Only evidence whose digest matches is published as evidence.
            verify_envelope(envelope)
        except EvidenceError as e:
            self._skip_evidence(path, type(e).__name__, e)
            return None
        fault = intel_key_fault(envelope)
        if fault is not None:
            self._skip_evidence(path, fault, "the intel objects' keys cannot be read as a map")
            return None
        if len(json.dumps(text)) > MAX_INLINE_EVIDENCE_BYTES:
            self._skip_evidence(
                path, "ExceedsInlineResult", "too large for the API to read back in one result"
            )
            return None
        evidence_id = os.path.splitext(os.path.basename(path))[0]
        return {
            "evidence_id": evidence_id,
            "category": envelope.get("category"),
            "source": envelope.get("source"),
            "created_at": envelope.get("createdAt"),
            "sha256": envelope.get("sha256"),
            "signed": self._verifies(envelope),
            "content": text,
            **self._masked_form(envelope),
        }


def build_read_model_publisher(
    flags: Any,
    store: DatabricksStore,
    client_factory: Optional[Callable[[], SqlWarehouseClient]] = None,
    settings: Optional["EngineSettings"] = None,
) -> Optional[ReadModelPublisher]:
    """The publisher when Unity Catalog publishing is on and configured, otherwise None.
    ``client_factory`` gives the warehouse client, so callers can share one."""
    from ardoq_sync.config import Config

    active = settings or Config.current()
    if not flags.is_enabled(FF_FEATURE_UNITY_CATALOG_PUBLISH, default=False):
        return None
    required = (
        active.databricks_host,
        active.databricks_sql_warehouse_id,
        active.unity_catalog_catalog,
        active.unity_catalog_schema,
    )
    if not all(required):
        # build_publisher logs which setting is missing.
        return None
    client = client_factory() if client_factory else configured_warehouse_client(settings)
    stage = active.canonical_stage_path
    stages = _stage_stores(stage) if stage and stage != store.dbfs_base_path else ()
    return ReadModelPublisher(
        client,
        store,
        f"{active.unity_catalog_catalog}.{active.unity_catalog_schema}",
        signing_keys=tuple(key for key in (active.hmac_salt_key,) if key),
        canonical_signing_keys=tuple(
            key for key in (active.canonical_evidence_signing_key,) if key
        ),
        evidence_stores=stages,
        masking=active.read_model_masking,
        pseudonymizer=(
            Pseudonymizer(
                checked_key(active.ardoq_masking_key, KEY_SETTING),
                active.ardoq_masking_public_domains,
            )
            if active.ardoq_masking_key
            else None
        ),
    )


def _stage_stores(stage: str) -> Tuple[DatabricksStore, ...]:
    """The canonical stage, to list its evidence, when it is a directory the sync
    can open. It is never created from here, and one that cannot be opened leaves
    the read model publishing the sync's own evidence."""
    if not os.path.isdir(stage):
        return ()
    try:
        return (DatabricksStore(stage, os.path.join(stage, CANONICAL_STATE_FILE)),)
    except IntegrationError as error:
        logger.warning(
            "The canonical stage is not listed for evidence: %s", sanitize_for_log(error)
        )
        return ()
