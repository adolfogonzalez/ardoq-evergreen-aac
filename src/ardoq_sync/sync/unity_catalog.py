"""Publish source catalogs to Unity Catalog Delta tables (ADR 0008).

Each run writes one normalised JSONL file per source to the storage volume, then
replaces that source's rows in ``catalog_items`` with a single atomic
``INSERT ... REPLACE WHERE`` on a SQL warehouse. Consumers are granted the
``v_`` views only; the base tables and their raw payload stay private.

Values are bound as parameters and object names through ``IDENTIFIER(:name)``.
View bodies cannot hold parameters, so the catalog and schema names they embed
are validated against a strict pattern and backtick-quoted. Every view carries a
table and column comments (``ardoq_sync.store.uc_semantics``), which Unity
Catalog and Genie show to readers.
"""

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.models import REGION_KEYS
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    Relation,
    Semantics,
    UnityCatalogSemantics,
    evolve_table,
    semantics_for,
)
from ardoq_sync.sync.lifecycle import (
    CONTENT_HASH_FIELD,
    catalog_item_id,
    stored_content_hash,
)
from ardoq_sync.utils.exceptions import (
    APIError,
    IntegrationError,
    StatementRefusedError,
    ValidationError,
)
from ardoq_sync.utils.feature_flags import FF_FEATURE_UNITY_CATALOG_PUBLISH
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

if TYPE_CHECKING:
    from ardoq_sync.engine_settings import EngineSettings

logger = logging.getLogger(__name__)

TABLE_CATALOG_ITEMS = "catalog_items"
TABLE_SYNC_RUNS = "sync_runs"
VIEW_CATALOG_ITEMS = "v_catalog_items"
VIEW_SOURCES = "v_sources"
VIEW_SYNC_RUNS = "v_sync_runs"
VOLUMES_PREFIX = "/Volumes/"
MAX_PAYLOAD_BYTES = 65_536
MAX_FIELD_LENGTH = 512
ITEM_ID_DIGEST_LENGTH = 16

NAME_KEYS = ("normalizedName", "name", "display_name", "displayName")
TYPE_KEYS = ("type", "resourceType", "resource_type", "kind")

_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,254}$")

# Column order is shared by the table, the JSONL rows and the read_files schema.
_ITEM_COLUMNS = (
    ("source_id", "STRING"),
    ("item_id", "STRING"),
    ("name", "STRING"),
    ("item_type", "STRING"),
    ("region", "STRING"),
    ("content_hash", "STRING"),
    ("stale", "BOOLEAN"),
    ("stale_since", "TIMESTAMP"),
    ("payload", "STRING"),
    ("run_id", "STRING"),
    ("published_at", "TIMESTAMP"),
)
_TIMESTAMP_COLUMNS = frozenset(n for n, t in _ITEM_COLUMNS if t == "TIMESTAMP")
# Timestamps are read as ISO strings and cast, so parsing does not depend on reader options.
_READ_SCHEMA = ", ".join(
    f"{name} {'STRING' if name in _TIMESTAMP_COLUMNS else kind}" for name, kind in _ITEM_COLUMNS
)
_SELECT_COLUMNS = ", ".join(
    f"CAST({name} AS TIMESTAMP) AS {name}" if name in _TIMESTAMP_COLUMNS else name
    for name, _ in _ITEM_COLUMNS
)
_TABLE_COMMENT = "COMMENT 'Written by ardoq-sync. Query the v_ views instead.'"

# What each column of the read surface's views means: these views and the API's
# read model (ardoq_sync.sync.read_model). One meaning per name.
READ_SURFACE_COLUMN_COMMENTS: Mapping[str, str] = {
    "source_id": "The source a row is about, as --sources names it, such as Azure or Entrio.",
    "item_id": "The item ID within its source.",
    "name": "The name the source gives the item.",
    "item_type": "The type the source gives the item.",
    "region": "The region or location the source reports for the item.",
    "content_hash": "Digest of the item content; it changes when the item changes.",
    "stale": "True when the source no longer returns the item; it is deleted after 7 days.",
    "stale_since": "When the item went missing from its source; empty while it is present.",
    "last_published_at": "When the item, or the latest of the source, was last published.",
    "item_count": "Items the source holds that are not stale.",
    "stale_count": "Items the source no longer returns, within their 7 days.",
    "ardoq_pending": "Items still waiting to reach Ardoq after the latest run.",
    "run_id": "The sync run, named after its UTC start time, yyyyMMddTHHmmssZ.",
    "started_at": "When the run started.",
    "published_at": "When the run was published to Unity Catalog.",
    "source_count": "Sources the run published.",
    "workspace_key": "The Ardoq workspace the backup is of, by its workspace key.",
    "backup_id": "The backup, by its file name.",
    "kind": "full or delta; a delta records changes since the full backup it builds on.",
    "created_at": "When the backup or the evidence was created.",
    "base_backup_id": "For a delta, the full backup it builds on.",
    "component_count": "Components in the backup.",
    "reference_count": "References in the backup.",
    "evidence_id": "The evidence envelope, by its file name.",
    "category": (
        "What the evidence records: threat_intel, threat_intel_partial, architecture_policy "
        "or architecture_drift, among others."
    ),
    "source": "The source the evidence is about.",
    "sha256": "SHA-256 digest of the evidence content.",
    "signed": (
        "True when the envelope carries an HMAC-SHA256 signature that verified with the "
        "platform signing key when it was published."
    ),
    "content": "The whole signed evidence envelope as JSON; the v_evidence_ views type it.",
    "masked_sha256": (
        "SHA-256 digest of masked_content; the word unmaskable where an envelope published "
        "before the read model was masked could not be read."
    ),
    "masked_content": (
        "The envelope with its content masked and its digest taken over that, which a "
        "reader of a masked read model is served as content; empty where it is not masked."
    ),
    "request_id": "The API request that started the run, if any.",
    "extracted": "Items the source returned in the run.",
    "upserts": "Items created or changed in the run.",
    "deletes": "Items deleted in the run.",
    "breaker_tripped": "True when the deletion breaker held back deletions in the run.",
    "env_id": "Ardoq environment priority: 4 PROD, 3 UAT, 2 QA, 1 DEV.",
    "label": "Ardoq environment label: PROD, UAT, QA or DEV.",
    "role": "primary for the authoritative environment, else secondary.",
    "host": "The Ardoq host of the environment.",
    "drift_status": (
        "in_sync, drifted (a secondary that failed every retry) or unknown (not pushed)."
    ),
    "last_push_at": "When the environment was last pushed successfully.",
}
CATALOG_VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_CATALOG_ITEMS: semantics_for(
        "Every item each source returned, with whether it has gone missing.",
        (
            "source_id",
            "item_id",
            "name",
            "item_type",
            "region",
            "content_hash",
            "stale",
            "stale_since",
            "last_published_at",
        ),
        READ_SURFACE_COLUMN_COMMENTS,
    ),
    VIEW_SOURCES: semantics_for(
        "One row per source: its item counts and what still waits for Ardoq.",
        ("source_id", "item_count", "stale_count", "last_published_at", "ardoq_pending"),
        READ_SURFACE_COLUMN_COMMENTS,
    ),
    VIEW_SYNC_RUNS: semantics_for(
        "One row per sync run: when it ran and what it published.",
        (
            "run_id",
            "started_at",
            "published_at",
            "source_count",
            "item_count",
            "stale_count",
            "ardoq_pending",
        ),
        READ_SURFACE_COLUMN_COMMENTS,
    ),
}

_CREATE_CATALOG_ITEMS = (
    "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
    + ", ".join(
        f"{name} {kind}{' NOT NULL' if name in ('source_id', 'item_id') else ''}"
        for name, kind in _ITEM_COLUMNS
    )
    + f") {_TABLE_COMMENT}"
)
_SYNC_RUN_COLUMNS = (
    ("run_id", "STRING"),
    ("source_id", "STRING"),
    ("started_at", "TIMESTAMP"),
    ("published_at", "TIMESTAMP"),
    ("item_count", "BIGINT"),
    ("stale_count", "BIGINT"),
    ("ardoq_pending", "BIGINT"),
)
_CREATE_SYNC_RUNS = (
    "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
    "run_id STRING NOT NULL, source_id STRING NOT NULL, started_at TIMESTAMP, "
    "published_at TIMESTAMP, item_count BIGINT, stale_count BIGINT, ardoq_pending BIGINT) "
    f"{_TABLE_COMMENT}"
)
# Built only from the module constants above; no runtime value enters the text.
_LOAD_CATALOG_ITEMS = (
    "INSERT INTO IDENTIFIER(:table) BY NAME "  # noqa: S608
    "REPLACE WHERE source_id = :source_id "
    f"SELECT {_SELECT_COLUMNS} FROM read_files(:path, format => 'json', "
    f"schema => '{_READ_SCHEMA}')"
)
_DELETE_CATALOG_ITEMS = "DELETE FROM IDENTIFIER(:table) WHERE source_id = :source_id"
_RUN_VALUES = "started_at, published_at, item_count, stale_count, ardoq_pending"
_SYNC_RUN_BATCH_LIMIT = 50
# One row a run and source, whatever the attempt: a publish repeated for the same
# run replaces its row instead of adding a second one.
_RECORD_SYNC_RUN = (
    "MERGE INTO IDENTIFIER(:table) t USING (SELECT :run_id AS run_id, "  # noqa: S608
    ":source_id AS source_id, CAST(:started_at AS TIMESTAMP) AS started_at, "
    "CAST(:published_at AS TIMESTAMP) AS published_at, "
    "CAST(:item_count AS BIGINT) AS item_count, CAST(:stale_count AS BIGINT) AS stale_count, "
    "CAST(:ardoq_pending AS BIGINT) AS ardoq_pending) s "
    "ON t.run_id = s.run_id AND t.source_id = s.source_id "
    "WHEN MATCHED THEN UPDATE SET "
    + ", ".join(f"{name} = s.{name}" for name in _RUN_VALUES.split(", "))
    + f" WHEN NOT MATCHED THEN INSERT (run_id, source_id, {_RUN_VALUES}) "  # noqa: S608
    "VALUES (s.run_id, "
    "s.source_id, " + ", ".join(f"s.{name}" for name in _RUN_VALUES.split(", ")) + ")"
)


def _batch_record_sync_runs(count: int) -> str:
    selects = " UNION ALL ".join(
        f"SELECT :run_id AS run_id, :source_id_{idx} AS source_id, "  # noqa: S608
        "CAST(:started_at AS TIMESTAMP) AS started_at, "
        "CAST(:published_at AS TIMESTAMP) AS published_at, "
        f"CAST(:item_count_{idx} AS BIGINT) AS item_count, "
        f"CAST(:stale_count_{idx} AS BIGINT) AS stale_count, "
        f"CAST(:ardoq_pending_{idx} AS BIGINT) AS ardoq_pending"
        for idx in range(count)
    )
    updates = ", ".join(f"{name} = s.{name}" for name in _RUN_VALUES.split(", "))
    inserts = ", ".join(f"s.{name}" for name in _RUN_VALUES.split(", "))
    return (
        f"MERGE INTO IDENTIFIER(:table) t USING ({selects}) s "  # noqa: S608
        "ON t.run_id = s.run_id AND t.source_id = s.source_id "
        f"WHEN MATCHED THEN UPDATE SET {updates} "
        f"WHEN NOT MATCHED THEN INSERT (run_id, source_id, {_RUN_VALUES}) "
        f"VALUES (s.run_id, s.source_id, {inserts})"
    )


RUN_ID_TIME_FORMAT = "%Y%m%dT%H%M%SZ"


def new_run_id(started_at: datetime) -> str:
    return f"{started_at:{RUN_ID_TIME_FORMAT}}-{uuid.uuid4().hex[:8]}"


def run_started_at(run_id: str) -> Optional[datetime]:
    """The UTC start a run ID begins with, or None for an ID in another form."""
    try:
        started = datetime.strptime(run_id.split("-", 1)[0], RUN_ID_TIME_FORMAT)
    except ValueError:
        return None
    return started.replace(tzinfo=timezone.utc)


def _first_text(item: Mapping[str, Any], keys: Sequence[str]) -> Optional[str]:
    for key in keys:
        value = item.get(key)
        if isinstance(value, (str, int, float)) and not isinstance(value, bool) and value != "":
            return str(value)[:MAX_FIELD_LENGTH]
    return None


def bounded_item_id(item_id: str) -> str:
    """``item_id`` within MAX_FIELD_LENGTH; a longer one keeps its start and adds a
    digest of the whole, so two IDs that share a start stay two rows."""
    if len(item_id) <= MAX_FIELD_LENGTH:
        return item_id
    digest = hashlib.sha256(item_id.encode("utf-8")).hexdigest()[:ITEM_ID_DIGEST_LENGTH]
    return f"{item_id[: MAX_FIELD_LENGTH - ITEM_ID_DIGEST_LENGTH - 1]}-{digest}"


def catalog_rows(
    source_id: str,
    items: Iterable[Dict[str, Any]],
    stale_markers: Mapping[str, Any],
    run_id: str,
    published_at: datetime,
) -> Iterator[Dict[str, Any]]:
    """Normalised rows: one per catalogue item, then one per stale item the catalogue no
    longer holds. A catalogue keeps an item its source stopped returning until the
    item's grace period ends, so an item with a stale marker is stale either way."""
    published = published_at.isoformat()
    seen: Set[str] = set()
    for item in items:
        content_hash = stored_content_hash(item)
        item_id = catalog_item_id(item) or content_hash
        row_id = bounded_item_id(item_id)
        if row_id in seen:
            # One row per key, as the MERGE that loads them requires.
            continue
        seen.add(row_id)
        since = stale_markers.get(item_id)
        clean_item = (
            {k: v for k, v in item.items() if k != CONTENT_HASH_FIELD}
            if CONTENT_HASH_FIELD in item
            else item
        )
        # The content hash is of the item as read; the payload readers see is redacted.
        payload = json.dumps(redact_sensitive_fields(clean_item), sort_keys=True, default=str)
        oversized = len(payload.encode("utf-8")) > MAX_PAYLOAD_BYTES
        yield {
            "source_id": source_id,
            "item_id": row_id,
            "name": _first_text(item, NAME_KEYS),
            "item_type": _first_text(item, TYPE_KEYS),
            "region": _first_text(item, REGION_KEYS),
            "content_hash": content_hash,
            "stale": item_id in stale_markers,
            "stale_since": str(since) if since else None,
            "payload": None if oversized else payload,
            "run_id": run_id,
            "published_at": published,
        }
    for item_id, since in sorted(stale_markers.items()):
        row_id = bounded_item_id(str(item_id))
        if row_id in seen:
            continue
        seen.add(row_id)
        yield {
            "source_id": source_id,
            "item_id": row_id,
            "name": None,
            "item_type": None,
            "region": None,
            "content_hash": None,
            "stale": True,
            "stale_since": str(since) if since else None,
            "payload": None,
            "run_id": run_id,
            "published_at": published,
        }


@dataclass
class PublishResult:
    run_id: str
    published: List[str] = field(default_factory=list[str])
    failed: List[str] = field(default_factory=list[str])
    item_count: int = 0
    stale_count: int = 0


class _Counter:
    def __init__(self, rows: Iterable[Dict[str, Any]]) -> None:
        self._rows = rows
        self.items = 0
        self.stale = 0

    def __iter__(self) -> Iterator[Dict[str, Any]]:
        for row in self._rows:
            if row["stale"]:
                self.stale += 1
            else:
                self.items += 1
            yield row


class UnityCatalogPublisher:
    """Writes current catalogs and run history to Delta tables and maintains the views."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schema: str,
        clock: Callable[[], datetime] = utc_now,
        masking: Optional[ViewMasking] = None,
    ) -> None:
        for label, value in (("catalog", catalog), ("schema", schema)):
            if type(value) is not str or not _IDENTIFIER.fullmatch(value):
                raise ValidationError(
                    f"Unity Catalog {label} name must match {_IDENTIFIER.pattern}."
                )
        if not store.dbfs_base_path.startswith(VOLUMES_PREFIX):
            raise ValidationError(
                f"DBFS_BASE_PATH must be a Unity Catalog volume ({VOLUMES_PREFIX}...) "
                "so the SQL warehouse can read the publish files."
            )
        self._log = logging.getLogger(f"{__name__}.UnityCatalogPublisher")
        self._audit = AuditLogger("UnityCatalogPublisher")
        self._client = client
        self._store = store
        self._clock = clock
        self.schema_name = f"{catalog}.{schema}"
        self._catalog, self._schema = catalog, schema
        self._semantics = UnityCatalogSemantics(client, masking)
        self._objects_ready = False

    def _name(self, obj: str) -> str:
        return f"{self.schema_name}.{obj}"

    def _quoted(self, obj: str) -> str:
        catalog, schema = self.schema_name.split(".")
        return f"`{catalog}`.`{schema}`.`{obj}`"

    def _view_definitions(self) -> Dict[str, str]:
        # Names are validated identifiers (see __init__), quoted; views cannot take parameters.
        items = self._quoted(TABLE_CATALOG_ITEMS)
        runs = self._quoted(TABLE_SYNC_RUNS)
        return {
            VIEW_CATALOG_ITEMS: (
                "SELECT source_id, item_id, name, item_type, region, content_hash, "  # noqa: S608
                f"stale, stale_since, published_at AS last_published_at FROM {items}"
            ),
            # ardoq_pending comes from the source's latest run: items still waiting for Ardoq.
            VIEW_SOURCES: (
                "SELECT i.source_id, i.item_count, i.stale_count, "  # noqa: S608
                "i.last_published_at, r.ardoq_pending FROM ("
                "SELECT source_id, count_if(NOT stale) AS item_count, "
                "count_if(stale) AS stale_count, max(published_at) AS last_published_at "
                f"FROM {items} GROUP BY source_id) i LEFT JOIN ("
                "SELECT source_id, max_by(ardoq_pending, published_at) AS ardoq_pending "
                f"FROM {runs} GROUP BY source_id) r ON i.source_id = r.source_id"
            ),
            VIEW_SYNC_RUNS: (
                "SELECT run_id, min(started_at) AS started_at, "  # noqa: S608
                "max(published_at) AS published_at, count(*) AS source_count, "
                "sum(item_count) AS item_count, sum(stale_count) AS stale_count, "
                f"sum(ardoq_pending) AS ardoq_pending FROM {runs} GROUP BY run_id"
            ),
        }

    def ensure_objects(self) -> None:
        """Creates the tables and views if missing, evolves columns, and refreshes the
        views whose body or comments changed.

        ALTER VIEW ... AS keeps the grants on existing views; CREATE OR REPLACE would not.
        """
        self._client.execute(_CREATE_CATALOG_ITEMS, {"table": self._name(TABLE_CATALOG_ITEMS)})
        evolve_table(self._client, self._catalog, self._schema, TABLE_CATALOG_ITEMS, _ITEM_COLUMNS)
        self._client.execute(_CREATE_SYNC_RUNS, {"table": self._name(TABLE_SYNC_RUNS)})
        evolve_table(self._client, self._catalog, self._schema, TABLE_SYNC_RUNS, _SYNC_RUN_COLUMNS)
        for view, query in self._view_definitions().items():
            relation = Relation(self._catalog, self._schema, view)
            self._semantics.refresh_view(relation, query, CATALOG_VIEW_SEMANTICS[view])
        self._objects_ready = True

    def publish(
        self,
        source_ids: Sequence[str],
        stale_items: Mapping[str, Mapping[str, Any]],
        started_at: datetime,
        ardoq_pending: Optional[Mapping[str, int]] = None,
        run_id: Optional[str] = None,
    ) -> PublishResult:
        """Publishes each source independently. Never raises for warehouse or storage errors.

        ``ardoq_pending`` counts each source's items still buffered for Ardoq after this
        run's push, so readers can see where Ardoq lags the published catalog.
        ``run_id`` is the sync's own ID, so sync_runs rows join to its audit events
        and evidence; a new one is generated when it is omitted.
        """
        result = PublishResult(run_id=run_id or new_run_id(started_at))
        try:
            if not self._objects_ready:
                self.ensure_objects()
        except (APIError, ValidationError) as error:
            self._log.error(
                "Unity Catalog setup failed for %s: %s",
                self.schema_name,
                sanitize_for_log(error),
            )
            self._audit.log(
                "unity_catalog.publish.failure",
                run_id=result.run_id,
                stage="setup",
                reason=type(error).__name__,
            )
            result.failed = list(source_ids)
            return result

        published_at = self._clock()
        loaded_runs: List[Tuple[str, int, int, int]] = []
        try:
            for source_id in source_ids:
                # The items first, then the row that says the run published them: a
                # reader of sync_runs never finds a run whose items are not there.
                try:
                    items, stale = self._load_source(
                        result.run_id, source_id, stale_items.get(source_id) or {}, published_at
                    )
                except (APIError, IntegrationError, ValidationError) as error:
                    self._record_failure(result, source_id, "load", error)
                    continue
                loaded_runs.append(
                    (source_id, items, stale, (ardoq_pending or {}).get(source_id, 0))
                )
            self._record_runs_batch(result, started_at, published_at, loaded_runs)
        finally:
            self._store.remove_publish_batch(result.run_id)
        self._write_masked_rows(result.run_id)

        if result.published:
            self._audit.log(
                "unity_catalog.publish.success",
                run_id=result.run_id,
                sources=len(result.published),
                failed=len(result.failed),
                items=result.item_count,
                stale=result.stale_count,
            )
            self._log.info(
                "Published %d source(s) to %s: %d items, %d stale.",
                len(result.published),
                self.schema_name,
                result.item_count,
                result.stale_count,
            )
        return result

    def _write_masked_rows(self, run_id: str) -> None:
        """Has a masked deployment's readers see this publication (ADR 0061). A
        failure leaves them the rows of the publication before, still masked."""
        try:
            self._semantics.materialise_masked()
        except (APIError, IntegrationError, ValidationError) as error:
            self._log.error(
                "Writing the masked rows of %s failed: %s",
                self.schema_name,
                sanitize_for_log(error),
            )
            self._audit.log(
                "unity_catalog.publish.failure",
                run_id=run_id,
                stage="masked_rows",
                reason=type(error).__name__,
            )

    def _record_failure(
        self, result: PublishResult, source_id: str, stage: str, error: Exception
    ) -> None:
        self._log.error(
            "Publishing %s to Unity Catalog failed at %s: %s",
            sanitize_for_log(source_id),
            stage,
            sanitize_for_log(error),
        )
        self._audit.log(
            "unity_catalog.publish.failure",
            run_id=result.run_id,
            source=source_id,
            stage=stage,
            reason=type(error).__name__,
        )
        result.failed.append(source_id)

    def _record_runs_batch(
        self,
        result: PublishResult,
        started_at: datetime,
        published_at: datetime,
        loaded_runs: Sequence[Tuple[str, int, int, int]],
    ) -> None:
        for offset in range(0, len(loaded_runs), _SYNC_RUN_BATCH_LIMIT):
            chunk = loaded_runs[offset : offset + _SYNC_RUN_BATCH_LIMIT]
            if len(chunk) > 1:
                params: Dict[str, str] = {
                    "table": self._name(TABLE_SYNC_RUNS),
                    "run_id": result.run_id,
                    "started_at": started_at.isoformat(),
                    "published_at": published_at.isoformat(),
                }
                for idx, (source_id, items, stale, pending) in enumerate(chunk):
                    params[f"source_id_{idx}"] = source_id
                    params[f"item_count_{idx}"] = str(items)
                    params[f"stale_count_{idx}"] = str(stale)
                    params[f"ardoq_pending_{idx}"] = str(pending)
                try:
                    self._client.execute(_batch_record_sync_runs(len(chunk)), params)
                except (StatementRefusedError, ValidationError) as error:
                    # One source's row may be what was refused: each is tried alone.
                    self._batch_failed(result, len(chunk), error, retried=True)
                except IntegrationError as error:
                    # The warehouse did not answer: one statement a source would not
                    # either, and would hold the run for each one's timeout.
                    self._batch_failed(result, len(chunk), error, retried=False)
                    for source_id, _, _, _ in chunk:
                        self._record_failure(result, source_id, "run_record", error)
                    continue
                else:
                    for source_id, items, stale, _ in chunk:
                        result.published.append(source_id)
                        result.item_count += items
                        result.stale_count += stale
                    continue
            for source_id, items, stale, pending in chunk:
                try:
                    self._record_run(
                        result.run_id,
                        source_id,
                        started_at,
                        published_at,
                        (items, stale, pending),
                    )
                except (APIError, IntegrationError, ValidationError) as error:
                    self._record_failure(result, source_id, "run_record", error)
                    continue
                result.published.append(source_id)
                result.item_count += items
                result.stale_count += stale

    def _batch_failed(
        self, result: PublishResult, sources: int, error: IntegrationError, retried: bool
    ) -> None:
        self._log.error(
            "Run %s: the run records of %d sources could not be written together: %s",
            sanitize_for_log(result.run_id, 64),
            sources,
            sanitize_for_log(error),
        )
        self._audit.log(
            "unity_catalog.publish.run_records_batch_failure",
            run_id=result.run_id,
            sources=sources,
            reason=type(error).__name__,
            retried_each=retried,
        )

    def _load_source(
        self,
        run_id: str,
        source_id: str,
        stale_markers: Mapping[str, Any],
        published_at: datetime,
    ) -> Tuple[int, int]:
        """Replaces the source's catalogue rows; returns its item and stale counts."""
        counter = _Counter(
            catalog_rows(
                source_id,
                self._store.stream_catalog(source_id),
                stale_markers,
                run_id,
                published_at,
            )
        )
        path = self._store.write_publish_batch(run_id, source_id, counter)
        params = {"table": self._name(TABLE_CATALOG_ITEMS), "source_id": source_id}
        if counter.items + counter.stale == 0:
            self._client.execute(_DELETE_CATALOG_ITEMS, params)
        else:
            # REPLACE WHERE swaps this source's rows atomically; readers never see a partial load.
            self._client.execute(_LOAD_CATALOG_ITEMS, {**params, "path": path})
        return counter.items, counter.stale

    def _record_run(
        self,
        run_id: str,
        source_id: str,
        started_at: datetime,
        published_at: datetime,
        counts: Tuple[int, int, int],
    ) -> None:
        """Writes the run's row for the source: its items, stale items and the items
        still buffered for Ardoq."""
        items, stale, ardoq_pending = counts
        self._client.execute(
            _RECORD_SYNC_RUN,
            {
                "table": self._name(TABLE_SYNC_RUNS),
                "source_id": source_id,
                "run_id": run_id,
                "started_at": started_at.isoformat(),
                "published_at": published_at.isoformat(),
                "item_count": str(items),
                "stale_count": str(stale),
                "ardoq_pending": str(ardoq_pending),
            },
        )


def configured_warehouse_client(settings: Optional["EngineSettings"] = None) -> SqlWarehouseClient:
    """A client of the configured SQL warehouse, as the workspace service principal
    where one is configured and else the process's Azure identity (ADR 0035)."""
    from ardoq_sync.config import Config
    from ardoq_sync.utils.databricks_auth import workspace_credential

    active = settings or Config.current()
    host = str(active.databricks_host)
    return SqlWarehouseClient(
        host,
        str(active.databricks_sql_warehouse_id),
        workspace_credential(host, active.databricks_client_id, active.databricks_client_secret),
    )


def build_publisher(
    flags: Any,
    store: DatabricksStore,
    client_factory: Optional[Callable[[], SqlWarehouseClient]] = None,
    settings: Optional["EngineSettings"] = None,
) -> Optional[UnityCatalogPublisher]:
    """The publisher when the flag is on and the settings are present, otherwise None.
    ``client_factory`` gives the warehouse client, so callers can share one."""
    from ardoq_sync.config import Config

    active = settings or Config.current()
    if not flags.is_enabled(FF_FEATURE_UNITY_CATALOG_PUBLISH, default=False):
        return None
    required = {
        "DATABRICKS_HOST": active.databricks_host,
        "DATABRICKS_SQL_WAREHOUSE_ID": active.databricks_sql_warehouse_id,
        "UNITY_CATALOG_CATALOG": active.unity_catalog_catalog,
        "UNITY_CATALOG_SCHEMA": active.unity_catalog_schema,
    }
    missing = sorted(key for key, value in required.items() if not value)
    if missing:
        logger.warning(
            "Unity Catalog publishing is enabled but %s is not configured - skipping.",
            ", ".join(missing),
        )
        return None
    client = client_factory() if client_factory else configured_warehouse_client(settings)
    return UnityCatalogPublisher(
        client,
        store,
        str(active.unity_catalog_catalog),
        str(active.unity_catalog_schema),
        masking=active.read_model_masking,
    )
