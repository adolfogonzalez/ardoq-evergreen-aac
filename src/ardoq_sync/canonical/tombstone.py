"""Task 3: canonical tombstones and collapsed redirects (ADR 0015).

``CanonicalTombstoneSynchronizer.sync`` gives every enterprise ID ever issued its
status in ``canonical_entity``, and never deletes a row. It inserts only merged IDs;
Task 4 inserts an entity once it survives, so one survivorship quarantines has no row:

- An ID that a crosswalk row holds is ``ACTIVE``, or ``STALE`` when every one of
  its records was last seen at least 7 days before its source's latest batch.
- An ID that a ``MERGE`` event retired and no crosswalk row holds is ``MERGED``,
  with ``surviving_enterprise_id`` set to the ID it finally redirects to. Chains
  collapse: ``A -> B`` and then ``B -> C`` give ``A -> C`` and ``B -> C``.
- An ID that a split restored is held again, so it returns to ``ACTIVE``.

Redirects are recomputed from the whole merge history each run, taking each
ID's latest ``MERGE`` event. A cycle, a chain longer than the bound, or a chain
ending at an ID no record holds fails the task before anything is written.
"""

import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Mapping, NamedTuple, Optional

from ardoq_sync.canonical.bronze_silver import (
    CREATE_BATCH_LOG,
    KIND_RECORDS,
    batch_log_table,
    validate_run_id,
)
from ardoq_sync.canonical.identity_clustering import MERGE
from ardoq_sync.canonical.identity_resolution import (
    CREATE_HISTORY,
    CREATE_XREF,
    HISTORY_TABLE,
    PAGE_ROWS,
    XREF_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    CANONICAL_ENTITY_TABLE,
    CREATE_CANONICAL_ENTITY,
)
from ardoq_sync.canonical.layout import (
    ACTIVE,
    MERGED,
    STALE,
    CanonicalSchemas,
)
from ardoq_sync.canonical.statements import (
    Columns,
    CreatedTables,
    bind,
    column_list,
    create_table,
    evolve_table,
    quoted,
    read_files_select,
    require_change_data_feed,
    validated_location,
)
from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

MAX_MERGE_EVENTS = 500_000
MAX_REDIRECT_HOPS = 64
# Records missing from their source this long are deleted from Ardoq; their
# entity is then stale rather than active.
STALE_AFTER_DAYS = GC_STALE_DAYS_LIMIT

# One table, two writers by column: this task owns record_status and
# surviving_enterprise_id, and Task 4 (survivorship) owns the attributes.
REDIRECT_COLUMNS: Columns = (
    ("retired_enterprise_id", "STRING"),
    ("surviving_enterprise_id", "STRING"),
)

_HELD = "SELECT DISTINCT enterprise_entity_id FROM IDENTIFIER(:xref)"
# Each retired ID's latest MERGE event, with whether each of its IDs is held by a
# crosswalk row now, written once a run to a work table that the pages then read:
# evaluated for each page, the joins would read the whole crosswalk once a page.
# An ID is retired again whenever its records come back and are merged again, and
# only its latest event decides its redirect (the latest run's, then the greatest
# event ID, as _latest_merges orders them), so the earlier ones are left in the
# history and never read into the driver.
MERGE_SCOPE_TABLE = "entity_merge_event_scope"
MERGE_SCOPE_COLUMNS: Columns = (
    ("event_id", "STRING"),
    ("retired_enterprise_id", "STRING"),
    ("surviving_enterprise_id", "STRING"),
    ("run_id", "STRING"),
    ("retired_held", "BOOLEAN"),
    ("surviving_held", "BOOLEAN"),
)
CREATE_MERGE_SCOPE = create_table(MERGE_SCOPE_COLUMNS, frozenset({"event_id"}))
MERGE_SCOPE_SELECT = (
    "SELECT h.event_id, h.retired_enterprise_id, h.surviving_enterprise_id, h.run_id, "  # noqa: S608
    "r.enterprise_entity_id IS NOT NULL AS retired_held, "
    "s.enterprise_entity_id IS NOT NULL AS surviving_held FROM ("
    "SELECT event_id, retired_enterprise_id, surviving_enterprise_id, run_id, "
    "row_number() OVER (PARTITION BY retired_enterprise_id "
    "ORDER BY run_id DESC, event_id DESC) AS recency "
    f"FROM IDENTIFIER(:history) WHERE event_type = '{MERGE}') h "
    f"LEFT JOIN ({_HELD}) r ON r.enterprise_entity_id = h.retired_enterprise_id "
    f"LEFT JOIN ({_HELD}) s ON s.enterprise_entity_id = h.surviving_enterprise_id "
    "WHERE h.recency = 1"
)
MERGE_SCOPE_REFRESH = (
    f"INSERT OVERWRITE IDENTIFIER(:merge_scope) ({column_list(MERGE_SCOPE_COLUMNS)}) "
    f"{MERGE_SCOPE_SELECT}"
)
MERGE_EVENT_PAGE = (
    "SELECT event_id, retired_enterprise_id, surviving_enterprise_id, run_id, "  # noqa: S608
    "retired_held, surviving_held FROM IDENTIFIER(:merge_scope) "
    f"WHERE event_id > :after_0 ORDER BY event_id LIMIT {PAGE_ROWS}"
)
_DAY = "to_date(substr({}, 1, 8), 'yyyyMMdd')"
# Run IDs start with the run's UTC date, so a batch's day is its first 8 characters.
_HELD_STATUS = (
    "SELECT x.enterprise_entity_id, CASE WHEN min(CASE WHEN "  # noqa: S608
    f"datediff({_DAY.format('l.latest_batch_id')}, {_DAY.format('x.last_seen_batch_id')}) "
    f">= CAST(:stale_days AS INT) THEN 1 ELSE 0 END) = 1 THEN '{STALE}' ELSE '{ACTIVE}' END "
    "AS record_status, CAST(NULL AS STRING) AS surviving_enterprise_id "
    "FROM IDENTIFIER(:xref) x "
    "JOIN (SELECT source_system, max(batch_id) AS latest_batch_id FROM ("
    "SELECT source_system, last_seen_batch_id AS batch_id FROM IDENTIFIER(:xref) "
    "UNION ALL SELECT source_system, _ingest_batch_id AS batch_id "
    f"FROM IDENTIFIER(:batch_log) WHERE kind = '{KIND_RECORDS}') lb GROUP BY source_system) l "
    "ON l.source_system = x.source_system "
    "GROUP BY x.enterprise_entity_id"
)
_REDIRECTED_STATUS = (
    f"SELECT retired_enterprise_id AS enterprise_entity_id, '{MERGED}' AS record_status, "  # noqa: S608
    f"surviving_enterprise_id FROM ({read_files_select(REDIRECT_COLUMNS, {})})"
)


def _status_merge(source: str) -> str:
    # No WHEN NOT MATCHED BY SOURCE clause: a canonical row is never deleted. Only a
    # merged ID is inserted here: an entity is inserted by Task 4 once it survives,
    # so one that fails survivorship never stands in the table with no attributes.
    return (
        f"MERGE INTO IDENTIFIER(:canonical) t USING ({source}) s "  # noqa: S608
        "ON t.enterprise_entity_id = s.enterprise_entity_id "
        "WHEN MATCHED AND (NOT (t.record_status <=> s.record_status) "
        "OR NOT (t.surviving_enterprise_id <=> s.surviving_enterprise_id)) THEN UPDATE SET "
        "record_status = s.record_status, surviving_enterprise_id = s.surviving_enterprise_id, "
        "updated_at = CAST(:updated_at AS TIMESTAMP) "
        f"WHEN NOT MATCHED AND s.record_status = '{MERGED}' THEN INSERT ("
        "enterprise_entity_id, record_status, surviving_enterprise_id, first_seen_at, "
        "updated_at) VALUES ("
        "s.enterprise_entity_id, s.record_status, s.surviving_enterprise_id, "
        "CAST(:updated_at AS TIMESTAMP), CAST(:updated_at AS TIMESTAMP))"
    )


STATUS_MERGE = _status_merge(f"{_HELD_STATUS} UNION ALL {_REDIRECTED_STATUS}")
STATUS_MERGE_HELD_ONLY = _status_merge(_HELD_STATUS)


class RedirectError(ValidationError):
    """The merge history cannot be collapsed into redirects that end at a held ID."""


@dataclass(frozen=True)
class MergeRecord:
    """One MERGE event, and whether each of its IDs is held by a crosswalk row now."""

    event_id: str
    retired: str
    surviving: str
    run_id: str
    retired_held: bool
    surviving_held: bool


def _latest_merges(records: Iterable[MergeRecord]) -> Dict[str, MergeRecord]:
    """Each retired ID's latest MERGE event: the latest run's, then the greatest
    event ID. Event IDs are digests, so their order alone says nothing of time."""
    latest: Dict[str, MergeRecord] = {}
    for record in records:
        current = latest.get(record.retired)
        if current is None or (record.run_id, record.event_id) > (current.run_id, current.event_id):
            latest[record.retired] = record
    return latest


def redirects(records: Iterable[MergeRecord], max_hops: int = MAX_REDIRECT_HOPS) -> Dict[str, str]:
    """Each retired ID (retired by its latest MERGE event and held by no record) to
    the held ID its chain of redirects ends at."""
    events = list(records)
    held: Dict[str, bool] = {}
    for record in events:
        held[record.retired] = record.retired_held
        held[record.surviving] = record.surviving_held
    latest = _latest_merges(events)
    direct = {
        retired: record.surviving for retired, record in latest.items() if not record.retired_held
    }
    resolved: Dict[str, str] = {}
    for retired in sorted(direct):
        chain: List[str] = [retired]
        target = direct[retired]
        while target in direct and target not in resolved:
            if target in chain:
                raise RedirectError(f"Merge redirects form a cycle through {target}.")
            if len(chain) >= max_hops:
                raise RedirectError(f"A merge redirect chain exceeds {max_hops} hops.")
            chain.append(target)
            target = direct[target]
        if target in resolved:
            final = resolved[target]
        elif held.get(target, False):
            final = target
        else:
            raise RedirectError(
                f"Merge redirects from {retired} end at {target}, which no record holds."
            )
        for node in chain:
            resolved[node] = final
    return resolved


def _flag(value: Any) -> bool:
    # The warehouse returns every value of a JSON_ARRAY result as text.
    return str(value).lower() == "true"


class TombstoneTables(NamedTuple):
    canonical: str
    xref: str
    history: str
    merge_scope: str
    batch_log: str = ""


@dataclass
class TombstoneResult:
    run_id: str
    merge_events: int = 0
    redirects: int = 0
    collapsed: int = 0
    failed_stage: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


class CanonicalTombstoneSynchronizer:
    """Keeps canonical_entity's status and redirects in step with the crosswalk."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schemas: CanonicalSchemas,
        clock: Callable[[], datetime] = utc_now,
        created: Optional[CreatedTables] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.CanonicalTombstoneSynchronizer")
        self._audit = AuditLogger("CanonicalTombstoneSynchronizer")
        self.catalog, self.schemas = validated_location(catalog, schemas, store)
        self._client = client
        self._created = created or CreatedTables()
        self._store = store
        self._clock = clock
        self._ready = False

    def tables(self) -> TombstoneTables:
        canonical = self.schemas.silver_canonical
        return TombstoneTables(
            canonical=quoted(self.catalog, canonical, CANONICAL_ENTITY_TABLE),
            xref=quoted(self.catalog, canonical, XREF_TABLE),
            history=quoted(self.catalog, canonical, HISTORY_TABLE),
            merge_scope=quoted(self.catalog, self.schemas.silver_identity, MERGE_SCOPE_TABLE),
            batch_log=batch_log_table(self.catalog, self.schemas),
        )

    def sync(self, run_id: str) -> TombstoneResult:
        """Soft-deletes retired IDs and collapses redirects as of ``run_id``. Never
        raises for warehouse, storage or validation errors: they are returned."""
        result = TombstoneResult(run_id=run_id)
        stage = "validate"
        batch_key: Optional[str] = None
        try:
            validate_run_id(run_id)
            tables = self.tables()
            stage = "setup"
            self._ensure_tables(tables)
            batch_key = f"canonical-tombstone-{run_id}"
            stage = "read"
            records = self._merge_records(tables)
            stage = "redirects"
            resolved = redirects(records)
            stage = "write"
            self._write(tables, batch_key, resolved)
        except IntegrationError as error:
            self._log.error(
                "Canonical tombstone sync for run %s failed at %s: %s",
                sanitize_for_log(run_id, 64),
                stage,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.tombstone.failure",
                run_id=run_id,
                stage=stage,
                reason=type(error).__name__,
            )
            result.failed_stage = stage
            return result
        finally:
            if batch_key is not None:
                self._store.remove_publish_batch(batch_key)
        direct = {retired: r.surviving for retired, r in _latest_merges(records).items()}
        result.merge_events = len(records)
        result.redirects = len(resolved)
        result.collapsed = sum(
            1 for retired, final in resolved.items() if direct.get(retired) != final
        )
        self._audit.log(
            "canonical.tombstone.success",
            run_id=run_id,
            merged=result.redirects,
            collapsed=result.collapsed,
            events=result.merge_events,
        )
        self._log.info(
            "Canonical tombstones for run %s: %d merged IDs, %d chains collapsed.",
            run_id,
            result.redirects,
            result.collapsed,
        )
        return result

    def _execute(self, statement: str, values: Mapping[str, str]) -> List[List[Any]]:
        return self._client.execute(statement, bind(statement, values))

    def _ensure_tables(self, tables: TombstoneTables) -> None:
        if self._ready:
            return
        for statement, table in (
            (CREATE_CANONICAL_ENTITY, tables.canonical),
            (CREATE_XREF, tables.xref),
            (CREATE_HISTORY, tables.history),
            (CREATE_MERGE_SCOPE, tables.merge_scope),
            (CREATE_BATCH_LOG, tables.batch_log),
        ):
            self._created.create(self._client, statement, table)
        require_change_data_feed(self._client, tables.canonical)
        evolve_table(
            self._client,
            self.catalog,
            self.schemas.silver_identity,
            MERGE_SCOPE_TABLE,
            MERGE_SCOPE_COLUMNS,
        )
        self._ready = True

    def _merge_records(self, tables: TombstoneTables) -> List[MergeRecord]:
        records: List[MergeRecord] = []
        self._execute(
            MERGE_SCOPE_REFRESH,
            {"history": tables.history, "xref": tables.xref, "merge_scope": tables.merge_scope},
        )
        after = ""
        while True:
            page = self._execute(
                MERGE_EVENT_PAGE, {"merge_scope": tables.merge_scope, "after_0": after}
            )
            records.extend(
                MergeRecord(
                    str(event),
                    str(retired),
                    str(surviving),
                    str(run),
                    _flag(retired_held),
                    _flag(surviving_held),
                )
                for event, retired, surviving, run, retired_held, surviving_held in page
            )
            if len(records) > MAX_MERGE_EVENTS:
                raise ValidationError(f"More MERGE events than the bound of {MAX_MERGE_EVENTS}.")
            if len(page) < PAGE_ROWS:
                return records
            after = str(page[-1][0])

    def _write(self, tables: TombstoneTables, batch_key: str, resolved: Mapping[str, str]) -> None:
        values = {
            "canonical": tables.canonical,
            "xref": tables.xref,
            "batch_log": tables.batch_log,
            "stale_days": str(STALE_AFTER_DAYS),
            "updated_at": self._clock().isoformat(),
        }
        if not resolved:
            self._execute(STATUS_MERGE_HELD_ONLY, values)
            return
        path = self._store.write_publish_batch(
            batch_key,
            "redirects",
            (
                {"retired_enterprise_id": retired, "surviving_enterprise_id": final}
                for retired, final in sorted(resolved.items())
            ),
        )
        self._execute(STATUS_MERGE, {**values, "path": path})
