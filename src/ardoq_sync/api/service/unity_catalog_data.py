"""Production data for the API: the Unity Catalog consumer views (ADR 0008).

The API identity needs only SELECT on ``v_sources`` and ``v_catalog_items``.
Every value reaches SQL as a named parameter; statement text is assembled only
from the column expressions and parameter names defined here.

The same statements are written for either store the views are read from: the
SQL warehouse, or their copy in Lakebase Postgres (ADR 0057). The ``Dialect``
a reader is given supplies the parts that differ.

Ordering matches ``InMemoryRepository``: nulls sort last ascending and first
descending, and keyset pagination compares a null flag before each value.
"""

import asyncio
import collections
import contextlib
import inspect
import logging
import math
import threading
import time
import weakref
from datetime import datetime, timezone
from typing import (
    AbstractSet,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    TypeVar,
)

import anyio

from ardoq_sync.api.core.expiring import ExpiringValues
from ardoq_sync.api.core.querying import (
    FieldType,
    Filter,
    InMemoryRepository,
    Op,
    Query,
    Repository,
)
from ardoq_sync.api.core.sql_dialect import DATABRICKS, READINESS_ID, Dialect
from ardoq_sync.api.service import review_pack, site_rotations, source_catalog
from ardoq_sync.api.service.data import (
    READINESS_CATEGORY,
    as_published,
    decode_envelope,
    readiness_counts,
)
from ardoq_sync.api.settings import validate_gold_schema
from ardoq_sync.architecture.ardoq_judgement import READINESS_VIEW, status_counts
from ardoq_sync.read_surface import (
    VIEW_BACKUPS,
    VIEW_CATALOG_ITEMS,
    VIEW_ENABLED_SOURCES,
    VIEW_ENVIRONMENTS,
    VIEW_EVIDENCE,
    VIEW_RUN_RESULTS,
    VIEW_SOURCES,
)
from ardoq_sync.review_pack.rules import load_rules
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import validate_schema_name
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import sanitize_for_log

SOURCE_CACHE_SECONDS = 60.0
# The fields of a data quality exception whose columns the Gold view gains with
# the first run of the canonical job on the release that writes them (ADR
# 0072). An API deployed before that run reads a view without them: each is
# read as NULL until the view has it, where a statement that named it would fail.
LATE_EXCEPTION_FIELDS = frozenset({"subject_id", "subject_name"})
# How long a view found without one of them is read so before it is asked again.
LATE_COLUMN_SECONDS = 60.0
_NO_VALUE = "CAST(NULL AS STRING)"
# An envelope the view serves this reader a form of.
SERVED_EVIDENCE = "content IS NOT NULL"
# How long the newest evidence envelope of a category is served without reading
# it again, and how many categories are kept: there are a handful.
EVIDENCE_CACHE_SECONDS = 15.0
EVIDENCE_CACHE_ENTRIES = 8
# After a load of the sources that failed: how long the failure is answered again
# without another load. Every waiter otherwise ran the failing statement in turn.
SOURCE_FAILURE_SECONDS = 5.0
# Warehouse statements in flight at once. They take their threads from a limit of
# their own: a slow warehouse then fills these, never the default pool that token
# checks, job handlers and health checks share.
WAREHOUSE_THREADS = 16
# How many unverified readiness results are remembered; one is rare.
MAX_UNVERIFIED_READINESS = 64
_T = TypeVar("_T")
_limiters: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, anyio.CapacityLimiter]" = (
    weakref.WeakKeyDictionary()
)


def accepts_cancel_event(call: Callable[..., Any]) -> bool:
    try:
        parameters = inspect.signature(call).parameters
    except (TypeError, ValueError):
        return False
    return "cancel_event" in parameters or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters.values()
    )


_accepts_cancel_event = accepts_cancel_event


async def in_warehouse_thread(call: Callable[..., _T], *args: Any) -> _T:
    """Runs a blocking warehouse ``call`` in a worker thread, at most
    WAREHOUSE_THREADS of them at once for the running event loop.

    A caller that is cancelled, by its task or by a cancel scope, stops waiting at
    once and the call's ``cancel_event`` is set, so the statement is cancelled
    while it runs. The thread keeps its place in the limit until the call returns:
    a place given back when the caller left would let more than WAREHOUSE_THREADS
    statements run while the abandoned ones were still ending."""
    loop = asyncio.get_running_loop()
    limiter = _limiters.get(loop)
    if limiter is None:
        limiter = _limiters[loop] = anyio.CapacityLimiter(WAREHOUSE_THREADS)
    cancel_event = threading.Event()
    use_cancel = _accepts_cancel_event(call)
    place = object()
    # Whether the thread took the call, or the caller left before it could.
    handover = threading.Lock()
    taken = abandoned = False

    def give_back() -> None:
        limiter.release_on_behalf_of(place)

    def invoke() -> _T:
        nonlocal taken
        with handover:
            if abandoned:
                raise asyncio.CancelledError
            taken = True
        try:
            if use_cancel:
                return call(*args, cancel_event=cancel_event)
            return call(*args)
        finally:
            # A loop that has closed has no limit left to give the place back to.
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(give_back)

    await limiter.acquire_on_behalf_of(place)
    try:
        # The place above is the bound; anyio's own would be given back on cancel.
        return await anyio.to_thread.run_sync(
            invoke, abandon_on_cancel=True, limiter=anyio.CapacityLimiter(math.inf)
        )
    except BaseException:
        cancel_event.set()
        with handover:
            abandoned = not taken
        if abandoned:
            give_back()
        raise


# API field -> (SQL expression over v_catalog_items, type). Stale rows carry no
# name, type or region; their last sighting is when they went missing.
CATALOG_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": ("item_id", FieldType.STRING),
    "name": ("name", FieldType.STRING),
    "type": ("item_type", FieldType.STRING),
    "region": ("region", FieldType.STRING),
    "content_hash": ("content_hash", FieldType.STRING),
    "stale": ("stale", FieldType.BOOLEAN),
    "last_seen_at": (
        "coalesce(CASE WHEN stale THEN stale_since END, last_published_at)",
        FieldType.DATETIME,
    ),
}
BACKUP_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": ("backup_id", FieldType.STRING),
    "kind": ("kind", FieldType.STRING),
    "created_at": ("created_at", FieldType.DATETIME),
    "base_backup_id": ("base_backup_id", FieldType.STRING),
    "component_count": ("component_count", FieldType.INTEGER),
    "reference_count": ("reference_count", FieldType.INTEGER),
}
EVIDENCE_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": ("evidence_id", FieldType.STRING),
    "category": ("category", FieldType.STRING),
    "source": ("source", FieldType.STRING),
    "created_at": ("created_at", FieldType.DATETIME),
    "sha256": ("sha256", FieldType.STRING),
    "signed": ("signed", FieldType.BOOLEAN),
}
RUN_RESULT_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "run_id": ("run_id", FieldType.STRING),
    "request_id": ("request_id", FieldType.STRING),
    "source_id": ("source_id", FieldType.STRING),
    "extracted": ("extracted", FieldType.INTEGER),
    "upserts": ("upserts", FieldType.INTEGER),
    "deletes": ("deletes", FieldType.INTEGER),
    "stale": ("stale", FieldType.INTEGER),
    "breaker_tripped": ("breaker_tripped", FieldType.BOOLEAN),
}
ENVIRONMENT_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": ("env_id", FieldType.INTEGER),
    "label": ("label", FieldType.STRING),
    "role": ("role", FieldType.STRING),
    "host": ("host", FieldType.STRING),
    "drift_status": ("drift_status", FieldType.STRING),
    "last_push_at": ("last_push_at", FieldType.DATETIME),
}
# The checks of a readiness envelope, from v_evidence_ardoq_readiness (ADR 0031).
# The ID is the digest ardoq_sync.api.service.data.readiness_check_id computes, and
# the use cases arrive joined: their IDs (UC-01 to UC-26) hold no comma.
READINESS_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": (READINESS_ID, FieldType.STRING),
    "environment": ("environment", FieldType.STRING),
    "workspace_role": ("workspace_role", FieldType.STRING),
    "kind": ("check_kind", FieldType.STRING),
    "name": ("name", FieldType.STRING),
    "status": ("status", FieldType.STRING),
    "required": ("required", FieldType.BOOLEAN),
    "use_cases": ("array_join(use_cases, ',')", FieldType.STRING),
    "message": ("message", FieldType.STRING),
}
# The key the newest readiness result is cached under, beside the categories.
READINESS_RESULT_KEY = f"{READINESS_CATEGORY}:result"
# The Gold view of the canonical model's bad-data findings (ADR 0023), in the
# schema ARDOQ_API_CANONICAL_GOLD_SCHEMA names; its columns are
# ardoq_sync.canonical.dq_exceptions.EXCEPTION_COLUMNS.
VIEW_DATA_QUALITY_EXCEPTIONS = "vw_data_quality_exceptions"
EXCEPTION_COLUMNS: Dict[str, Tuple[str, FieldType]] = {
    "id": ("exception_id", FieldType.STRING),
    **{
        name: (name, FieldType.STRING)
        for name in (
            "run_id",
            "dama_dimension",
            "severity",
            "anomaly_code",
            "source_system",
            "source_record_id",
            "enterprise_entity_id",
            "canonical_name",
            "dog_tag",
            "field_name",
            "issue_summary",
            "remediation_action",
            "subject_id",
            "subject_name",
        )
    },
}


def _to_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _from_text(value: Optional[str], field_type: FieldType) -> Any:
    if value is None:
        return None
    if field_type is FieldType.BOOLEAN:
        return value == "true"
    if field_type is FieldType.DATETIME:
        parsed = datetime.fromisoformat(value)
        # The engine writes UTC. A value without an offset would not compare with
        # the aware datetimes of filters, cursors and jobs.
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    if field_type is FieldType.INTEGER:
        return int(value)
    return value


class _Statement:
    """Collects named parameters while a statement is assembled in ``dialect``."""

    def __init__(self, dialect: Dialect = DATABRICKS) -> None:
        self.dialect = dialect
        self.parameters: Dict[str, str] = {}

    def bind(self, value: Any, field_type: FieldType = FieldType.STRING) -> str:
        name = f"p{len(self.parameters)}"
        self.parameters[name] = _to_text(value)
        return self.dialect.bound(name, field_type)

    def source(self, view: str) -> str:
        """What follows FROM for ``view``; its name is bound where the dialect
        names a view by parameter."""
        name = f"p{len(self.parameters)}"
        text, named = self.dialect.source(view, self.dialect.named(name))
        if named:
            self.parameters[name] = view
        return text


ColumnMap = Mapping[str, Tuple[str, FieldType]]


class StatementClient(Protocol):
    """What runs a reader's statements: the SQL warehouse client or the Lakebase one.

    ``execute`` returns every row of the statement's result, each value as the
    text a warehouse returns it as, or None."""

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]: ...


def _filter_sql(statement: _Statement, condition: Filter, columns: ColumnMap) -> str:
    dialect = statement.dialect
    raw, field_type = columns[condition.field]
    expression = dialect.expression(raw)
    op = condition.op
    if op in (Op.IN, Op.NIN):
        values = ", ".join(statement.bind(v, field_type) for v in condition.value)
        if op is Op.IN:
            return f"{expression} IN ({values})"
        return f"({expression} IS NULL OR {expression} NOT IN ({values}))"
    bound = statement.bind(condition.value, field_type)
    if op is Op.NE:
        return f"NOT ({dialect.null_safe_equal(expression, bound)})"
    if op is Op.PREFIX:
        return dialect.starts_with(expression, bound)
    if op is Op.CONTAINS:
        return dialect.contains_ignoring_case(expression, bound)
    if op is Op.EQ:
        return f"{expression} = {bound}"
    comparison = {Op.GT: ">", Op.GTE: ">=", Op.LT: "<", Op.LTE: "<="}[op]
    return f"{dialect.ordered(expression, field_type)} {comparison} {bound}"


def _keyset_sql(statement: _Statement, query: Query, columns: ColumnMap) -> str:
    """Rows strictly after ``query.after`` in ``query.sort`` order, null flags first."""
    if query.after is None:
        return "TRUE"
    dialect = statement.dialect
    components: List[Tuple[str, Optional[str], bool]] = []
    for key, value in zip(query.sort, query.after, strict=True):
        raw, field_type = columns[key.field]
        expression = dialect.expression(raw)
        components.append(
            (
                f"({expression} IS NULL)",
                statement.bind(value is None, FieldType.BOOLEAN),
                key.descending,
            )
        )
        bound = None if value is None else statement.bind(value, field_type)
        components.append((dialect.ordered(expression, field_type), bound, key.descending))

    alternatives: List[str] = []
    for index, (expression, bound, descending) in enumerate(components):
        if bound is None:
            continue  # Nothing sorts strictly after null within an equal null flag.
        equal_prefix = [
            dialect.null_safe_equal(prior, prior_bound)
            if prior_bound is not None
            else f"{prior} IS NULL"
            for prior, prior_bound, _ in components[:index]
        ]
        strict = f"{expression} {'<' if descending else '>'} {bound}"
        alternatives.append(" AND ".join([*equal_prefix, strict]))
    return "(" + " OR ".join(alternatives) + ")" if alternatives else "FALSE"


class UnityCatalogRepository:
    """Records of one view, limited to the rows ``scope`` selects (column -> value).

    ``columns`` maps each API field to its SQL expression and type; ``constants``
    are added to every record. ``conditions`` are predicates over the view's own
    columns that every read carries: text written in this package, never a value.
    ``members`` limits the rows to those whose array column (column -> value)
    holds the value, which is bound like the scope's. ``dialect`` is the SQL the
    store behind ``execute`` speaks.
    """

    def __init__(
        self,
        execute: Callable[[str, Dict[str, str]], List[List[Any]]],
        view: str,
        columns: ColumnMap,
        scope: Optional[Mapping[str, str]] = None,
        constants: Optional[Mapping[str, Any]] = None,
        conditions: Sequence[str] = (),
        members: Optional[Mapping[str, str]] = None,
        dialect: Dialect = DATABRICKS,
    ) -> None:
        self._dialect = dialect
        self._execute = execute
        self._view = view
        self._columns = columns
        self._scope = dict(scope or {})
        self._constants = dict(constants or {})
        self._conditions = tuple(conditions)
        self._members = dict(members or {})

    def build(self, query: Query) -> Tuple[str, Dict[str, str]]:
        dialect = self._dialect
        statement = _Statement(dialect)
        source = statement.source(self._view)
        where = [f"{column} = {statement.bind(value)}" for column, value in self._scope.items()]
        where += [
            dialect.array_contains(column, statement.bind(value))
            for column, value in self._members.items()
        ]
        where += self._conditions
        where += [_filter_sql(statement, condition, self._columns) for condition in query.filters]
        if query.after is not None:
            where.append(_keyset_sql(statement, query, self._columns))
        order: List[str] = []
        for key in query.sort:
            raw, field_type = self._columns[key.field]
            expression = dialect.expression(raw)
            direction = "DESC" if key.descending else "ASC"
            order += [
                f"({expression} IS NULL) {direction}",
                f"{dialect.ordered(expression, field_type)} {direction}",
            ]
        # Text comes only from the column map, the scope's column names, the dialect
        # and generated parameter names; the limit is an integer bounded by the
        # query parser.
        sql = (
            f"SELECT {_select(self._columns, dialect)} FROM {source} "  # noqa: S608
            f"WHERE {' AND '.join(where or ['TRUE'])} ORDER BY {', '.join(order)} "
            f"LIMIT {int(query.limit) + 1}"
        )
        return sql, statement.parameters

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        sql, parameters = self.build(query)
        rows = await in_warehouse_thread(self._execute, sql, parameters)
        return [record_from_row(row, self._columns, self._constants) for row in rows]


class _LateColumns:
    """The records of a view that may not have every column yet. ``missing``
    answers those of its late columns the view lacks now, and a field read
    from one of them is read as NULL."""

    def __init__(
        self,
        rows: Callable[[ColumnMap], UnityCatalogRepository],
        columns: ColumnMap,
        missing: Callable[[], Awaitable[AbstractSet[str]]],
    ) -> None:
        self._rows = rows
        self._columns = columns
        self._missing = missing

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        missing = await self._missing()
        columns = {
            name: (_NO_VALUE, kind) if expression in missing else read
            for name, read in self._columns.items()
            for expression, kind in (read,)
        }
        return await self._rows(columns).fetch(query)


class _ReadinessChecks:
    """A readiness envelope's checks, each with its use cases as a list."""

    def __init__(self, rows: UnityCatalogRepository) -> None:
        self._rows = rows

    async def fetch(self, query: Query) -> List[Dict[str, Any]]:
        records = await self._rows.fetch(query)
        for record in records:
            joined = record.get("use_cases")
            record["use_cases"] = [case for case in str(joined or "").split(",") if case]
        return records


def record_from_row(
    row: Sequence[Any], columns: ColumnMap, constants: Optional[Mapping[str, Any]] = None
) -> Dict[str, Any]:
    """An API record from a row in ``columns`` order; null columns are omitted."""
    record: Dict[str, Any] = dict(constants or {})
    for (name, (_, field_type)), value in zip(columns.items(), row, strict=True):
        parsed = _from_text(value, field_type)
        if parsed is not None:
            record[name] = parsed
    return record


class _CachedSources:
    """Every known source joined with ``v_sources``; refreshed at most once a minute."""

    def __init__(self, load: Callable[[], List[Dict[str, Any]]]) -> None:
        self._load = load
        self._records: List[Dict[str, Any]] = []
        self._loaded_at = float("-inf")
        self._failure: Optional[Exception] = None
        self._failed_at = float("-inf")
        self._lock = asyncio.Lock()

    async def records(self) -> List[Dict[str, Any]]:
        async with self._lock:
            now = time.monotonic()
            if self._failure is not None and now - self._failed_at < SOURCE_FAILURE_SECONDS:
                raise self._failure
            if now - self._loaded_at >= SOURCE_CACHE_SECONDS:
                try:
                    self._records = await in_warehouse_thread(self._load)
                except Exception as error:
                    self._failure, self._failed_at = error, time.monotonic()
                    raise
                self._failure = None
                self._loaded_at = time.monotonic()
            return [dict(record) for record in self._records]

    async def fetch_offset(self, query: Query) -> Tuple[List[Dict[str, Any]], int]:
        return await InMemoryRepository(await self.records()).fetch_offset(query)


class UnityCatalogData:
    def __init__(
        self,
        client: StatementClient,
        schema: str,
        gold_schema: Optional[str] = None,
        dialect: Dialect = DATABRICKS,
        unverified_readiness: Optional["collections.deque[str]"] = None,
    ) -> None:
        """``gold_schema`` holds the canonical model's Gold views; without it the API
        reports no data quality exceptions. ``client`` runs the statements and
        ``dialect`` is the SQL it speaks: the warehouse's unless told otherwise.
        ``unverified_readiness`` is another reader's record of the readiness
        envelopes it refused, to keep in common with it."""
        self._client = client
        self._dialect = dialect
        self._schema = validate_schema_name(schema)
        self._gold_schema = validate_gold_schema(gold_schema) if gold_schema else None
        self._sources = _CachedSources(self._load_sources)
        self.evidence_cache = ExpiringValues(
            EVIDENCE_CACHE_SECONDS, EVIDENCE_CACHE_ENTRIES, failure_seconds=SOURCE_FAILURE_SECONDS
        )
        # The columns a Gold view was last found without, by view; and the views
        # found with every column asked for, which lose none and are not asked again.
        self._missing_columns = ExpiringValues(
            LATE_COLUMN_SECONDS, EVIDENCE_CACHE_ENTRIES, failure_seconds=SOURCE_FAILURE_SECONDS
        )
        self._complete_views: Set[str] = set()
        # The views whose columns the store would not answer, each logged once.
        self._unanswered_views: Set[str] = set()
        self._log = logging.getLogger(f"{__name__}.UnityCatalogData")
        # The readiness envelopes whose digest or category did not match: none of
        # their checks is served, as the in-memory source serves none. Kept by ID,
        # so a request that read a newer result cannot clear the verdict on the one
        # a concurrent request is still serving.
        # A reader that stands in front of this one over another store is given
        # the same verdicts: an envelope one of them refused is refused by both.
        self._unverified_readiness: collections.deque[str] = (
            unverified_readiness
            if unverified_readiness is not None
            else collections.deque(maxlen=MAX_UNVERIFIED_READINESS)
        )

    @property
    def unverified_readiness(self) -> "collections.deque[str]":
        """The readiness envelopes found unverified, to share with a reader of
        the same views in another store."""
        return self._unverified_readiness

    def _view(self, name: str) -> str:
        return f"{self._schema}.{name}"

    def _source(self, view: str) -> Tuple[str, Dict[str, str]]:
        """What follows FROM for the read-model view ``view``, and the parameter
        that names it where the dialect binds the name."""
        text, named = self._dialect.source(self._view(view), self._dialect.named("view"))
        return text, ({"view": self._view(view)} if named else {})

    def _repository(
        self,
        view: str,
        columns: ColumnMap,
        scope: Optional[Mapping[str, str]] = None,
        constants: Optional[Mapping[str, Any]] = None,
        members: Optional[Mapping[str, str]] = None,
        conditions: Sequence[str] = (),
    ) -> UnityCatalogRepository:
        return UnityCatalogRepository(
            self._client.execute,
            view,
            columns,
            scope=scope,
            constants=constants,
            conditions=conditions,
            members=members,
            dialect=self._dialect,
        )

    def _execute_sql(
        self,
        statement: str,
        parameters: Mapping[str, str],
        cancel_event: Optional[threading.Event] = None,
    ) -> List[List[Any]]:
        if cancel_event is not None and _accepts_cancel_event(self._client.execute):
            return self._client.execute(statement, parameters, cancel_event=cancel_event)
        return self._client.execute(statement, parameters)

    def _load_sources(self, cancel_event: Optional[threading.Event] = None) -> List[Dict[str, Any]]:
        """Every known source: enabled when the newest run enabled it, with counts from
        the catalog view. Tree-only sources publish no catalog items, so enablement
        cannot come from the catalog, except before any run has published it."""
        relation, parameters = self._source(VIEW_ENABLED_SOURCES)
        enabled = {
            row[0]
            for row in self._execute_sql(
                f"SELECT source_id FROM {relation}",  # noqa: S608 - the dialect names the view
                parameters,
                cancel_event,
            )
            if row and row[0]
        }
        relation, parameters = self._source(VIEW_SOURCES)
        rows = self._execute_sql(
            f"SELECT source_id, item_count, stale_count FROM {relation}",  # noqa: S608
            parameters,
            cancel_event,
        )
        published = {row[0]: row for row in rows if row and row[0]}
        if not enabled:
            # No run has published its enabled sources yet (the first run after an
            # upgrade): sources with catalog rows are the best evidence until then.
            enabled = set(published)
        records: List[Dict[str, Any]] = []
        for source in source_catalog.SOURCES:
            row = published.get(source["source_name"])
            records.append(
                {
                    **source_catalog.metadata(source),
                    "enabled": source["source_name"] in enabled,
                    "catalog_item_count": int(row[1] or 0) if row else 0,
                    "stale_item_count": int(row[2] or 0) if row else 0,
                }
            )
        return records

    @property
    def sources(self) -> _CachedSources:
        return self._sources

    async def source_records(self) -> List[Dict[str, Any]]:
        return await self._sources.records()

    def catalog(self, source_id: str) -> Optional[Repository]:
        source = source_catalog.by_id(source_id)
        if source is None:
            return None
        return self._repository(
            self._view(VIEW_CATALOG_ITEMS),
            CATALOG_COLUMNS,
            scope={"source_id": source["source_name"]},
            constants={"source_id": source_id},
        )

    async def _rows(
        self,
        columns: ColumnMap,
        view: str,
        where: str,
        parameters: Dict[str, str],
        suffix: str = "",
    ) -> List[Dict[str, Any]]:
        # Text comes from the column maps, the dialect and the fixed clauses of the
        # callers below.
        source, source_parameters = self._source(view)
        sql = (
            f"SELECT {_select(columns, self._dialect)} FROM {source} "  # noqa: S608
            f"WHERE {where} {suffix}"
        )
        rows = await in_warehouse_thread(
            self._client.execute, sql, {**source_parameters, **parameters}
        )
        return [record_from_row(row, columns) for row in rows]

    def backups(self, workspace_id: str) -> Repository:
        """A workspace's backups; the read model keys them by the store's workspace name."""
        return self._repository(
            self._view(VIEW_BACKUPS),
            BACKUP_COLUMNS,
            scope={"workspace_key": DatabricksStore.workspace_key(workspace_id)},
            constants={"workspace_id": workspace_id},
        )

    async def backup(self, workspace_id: str, backup_id: str) -> Optional[Dict[str, Any]]:
        rows = await self._rows(
            BACKUP_COLUMNS,
            VIEW_BACKUPS,
            f"workspace_key = {self._dialect.named('key')} "
            f"AND backup_id = {self._dialect.named('id')}",
            {"key": DatabricksStore.workspace_key(workspace_id), "id": backup_id},
        )
        return {**rows[0], "workspace_id": workspace_id} if rows else None

    def evidence(self) -> Repository:
        """The envelopes this reader is served a form of. A masked read model
        serves a reader outside its unmasked group no content for one whose
        masked form is not made, and such a record has no digest to list."""
        return self._repository(
            self._view(VIEW_EVIDENCE), EVIDENCE_COLUMNS, conditions=(SERVED_EVIDENCE,)
        )

    async def evidence_record(
        self, evidence_id: str, categories: Optional[AbstractSet[str]] = None
    ) -> Optional[Tuple[Dict[str, Any], str]]:
        """The evidence's metadata and its envelope text exactly as stored. With
        ``categories`` the query itself keeps to them, so no other envelope is read;
        with none of them, nothing is."""
        if categories is not None and not categories:
            return None
        columns = {**EVIDENCE_COLUMNS, "content": ("content", FieldType.STRING)}
        named = self._dialect.named
        where, parameters = f"evidence_id = {named('id')}", {"id": evidence_id}
        if categories is not None:
            names = sorted(categories)
            placeholders = ", ".join(named(f"c{i}") for i in range(len(names)))
            where += f" AND category IN ({placeholders})"
            parameters.update({f"c{i}": name for i, name in enumerate(names)})
        rows = await self._rows(columns, VIEW_EVIDENCE, where, parameters)
        if not rows:
            return None
        content = rows[0].pop("content", "")
        return rows[0], content

    async def latest_evidence(self, category: str) -> Optional[Dict[str, Any]]:
        """The newest envelope of ``category``, decoded, or None. An envelope may be
        megabytes, and a dashboard and several tools ask for the same one, so the
        answer is kept for EVIDENCE_CACHE_SECONDS: a run's new evidence is served
        that much later at most."""
        found: Optional[Dict[str, Any]] = await self.evidence_cache.get(
            category, lambda: self._read_latest_evidence(category)
        )
        return found

    async def _read_latest_evidence(self, category: str) -> Optional[Dict[str, Any]]:
        rows = await self._rows(
            {"content": ("content", FieldType.STRING), "signed": ("signed", FieldType.BOOLEAN)},
            VIEW_EVIDENCE,
            # The newest this reader is served a form of, as the list has it.
            f"category = {self._dialect.named('category')} AND {SERVED_EVIDENCE}",
            {"category": category},
            # NULLS LAST is what the warehouse does unasked and Postgres does not.
            "ORDER BY created_at DESC NULLS LAST LIMIT 1",
        )
        if not rows:
            return None
        envelope = await asyncio.to_thread(decode_envelope, rows[0].get("content"), category)
        return as_published(envelope, rows[0].get("signed"))

    async def run_results(self, request_id: str) -> List[Dict[str, Any]]:
        return await self._rows(
            RUN_RESULT_COLUMNS,
            VIEW_RUN_RESULTS,
            f"request_id = {self._dialect.named('request')}",
            {"request": request_id},
        )

    async def recent_run_results(self, limit: int) -> List[Dict[str, Any]]:
        """Every source row of the ``limit`` most recent runs.

        The view leaves out the publish time; a run ID starts with the run's UTC start,
        so the greatest IDs are the newest runs.
        """
        bounded_limit = max(1, min(int(limit), 1000))
        source, _ = self._source(VIEW_RUN_RESULTS)
        return await self._rows(
            RUN_RESULT_COLUMNS,
            VIEW_RUN_RESULTS,
            # The limit is an integer; nothing else here comes from a caller. Run
            # IDs are ASCII of one shape, so every collation orders them alike.
            f"run_id IN (SELECT DISTINCT run_id FROM {source} "  # noqa: S608
            f"ORDER BY run_id DESC NULLS LAST LIMIT {bounded_limit})",
            {},
        )

    async def environments(self) -> List[Dict[str, Any]]:
        return await self._rows(
            ENVIRONMENT_COLUMNS, VIEW_ENVIRONMENTS, "TRUE", {}, "ORDER BY env_id DESC NULLS LAST"
        )

    async def ardoq_readiness(self) -> Optional[Dict[str, Any]]:
        """The newest readiness result, kept for EVIDENCE_CACHE_SECONDS like an
        envelope: each page of its checks names it."""
        found: Optional[Dict[str, Any]] = await self.evidence_cache.get(
            READINESS_RESULT_KEY, self._read_ardoq_readiness
        )
        return found

    async def _read_ardoq_readiness(self) -> Optional[Dict[str, Any]]:
        # Which envelope is newest comes from the evidence metadata: the typed view
        # would expand every envelope's checks to find it.
        latest = await self._rows(
            {
                "evidence_id": ("evidence_id", FieldType.STRING),
                "generated_at": ("created_at", FieldType.DATETIME),
                "signed": ("signed", FieldType.BOOLEAN),
                "content": ("content", FieldType.STRING),
            },
            VIEW_EVIDENCE,
            f"category = {self._dialect.named('category')} AND {SERVED_EVIDENCE}",
            {"category": READINESS_CATEGORY},
            "ORDER BY created_at DESC NULLS LAST, "
            f"{self._dialect.ordered('evidence_id', FieldType.STRING)} DESC NULLS LAST LIMIT 1",
        )
        if not latest:
            return None
        evidence_id = str(latest[0]["evidence_id"])
        # The view reads the stored content as it is; the envelope is checked here,
        # as every other reader of evidence checks it.
        envelope = await asyncio.to_thread(
            decode_envelope, latest[0].get("content"), READINESS_CATEGORY
        )
        if envelope is None and evidence_id not in self._unverified_readiness:
            self._unverified_readiness.append(evidence_id)
        summary = status_counts(())
        by_environment = await self.ardoq_readiness_counts(evidence_id, None)
        for counts in by_environment.values():
            for status, checks in counts.items():
                summary[status] += checks
        return {
            "evidence_id": latest[0]["evidence_id"],
            "generated_at": latest[0].get("generated_at"),
            "signed": bool(latest[0].get("signed")),
            "summary": summary,
        }

    def ardoq_readiness_checks(self, evidence_id: str, use_case: Optional[str]) -> Repository:
        if evidence_id in self._unverified_readiness:
            return InMemoryRepository([])
        return _ReadinessChecks(
            self._repository(
                self._view(READINESS_VIEW),
                READINESS_COLUMNS,
                scope={"evidence_id": evidence_id},
                members={"use_cases": use_case} if use_case else None,
            )
        )

    async def ardoq_readiness_counts(
        self, evidence_id: str, use_case: Optional[str]
    ) -> Dict[str, Dict[str, int]]:
        if evidence_id in self._unverified_readiness:
            return {}
        named = self._dialect.named
        where = f"evidence_id = {named('id')}"
        parameters = {"id": evidence_id}
        if use_case:
            where += " AND " + self._dialect.array_contains("use_cases", named("use_case"))
            parameters["use_case"] = use_case
        rows = await self._rows(
            {
                "environment": ("environment", FieldType.STRING),
                "status": ("status", FieldType.STRING),
                "checks": ("COUNT(*)", FieldType.INTEGER),
            },
            READINESS_VIEW,
            where,
            parameters,
            "GROUP BY environment, status",
        )
        return readiness_counts(
            (row.get("environment"), row.get("status"), int(row.get("checks", 0))) for row in rows
        )

    def _gold_view(self, view: str, columns: ColumnMap) -> Optional[UnityCatalogRepository]:
        """The records of a Gold view, or None when no Gold schema is configured."""
        if self._gold_schema is None:
            return None
        # Quoted: a canonical schema may begin with digits. Each part was validated.
        catalog, schema = self._gold_schema.split(".")
        return self._repository(f"`{catalog}`.`{schema}`.`{view}`", columns)

    async def _columns_missing(
        self, catalog: str, schema: str, view: str, wanted: AbstractSet[str]
    ) -> AbstractSet[str]:
        """Those of ``wanted`` the Gold view ``view`` does not have, by the
        store's own account of its columns."""
        if view in self._complete_views:
            return frozenset()
        asked = self._dialect.columns_read(catalog, schema, view)
        if asked is None:
            return frozenset()

        async def read() -> AbstractSet[str]:
            try:
                rows = await in_warehouse_thread(self._client.execute, *asked)
            except APIError as error:
                # The store would not say, as where this identity may not read
                # the information schema. That is no failure of the read asked
                # for: the view is read by name, as it was before any column
                # was late, and the answer is kept as long as one that names a
                # missing column, so a refused statement is not sent again
                # with every request.
                if view not in self._unanswered_views:
                    self._unanswered_views.add(view)
                    self._log.warning(
                        "The columns of the Gold view %s could not be read (%s); it is "
                        "read by name, and its columns are asked for again every %d seconds.",
                        view,
                        sanitize_for_log(error),
                        int(LATE_COLUMN_SECONDS),
                    )
                return frozenset()
            self._unanswered_views.discard(view)
            present = {str(row[0]).lower() for row in rows if row and row[0] is not None}
            # A view the store shows no column of is read by name, as before:
            # what it lacks cannot be told.
            missing = frozenset(wanted - present) if present else frozenset[str]()
            if present and not missing:
                self._complete_views.add(view)
            if missing:
                self._log.warning(
                    "The Gold view %s has no column %s yet; each is read as NULL until "
                    "the canonical job has run on the release that writes it.",
                    view,
                    ", ".join(sorted(missing)),
                )
            return missing

        found: AbstractSet[str] = await self._missing_columns.get(view, read)
        return found

    def data_quality_exceptions(self) -> Repository:
        if self._gold_schema is None:
            return InMemoryRepository([])
        # Quoted: a canonical schema may begin with digits. Each part was validated.
        catalog, schema = self._gold_schema.split(".")
        view = VIEW_DATA_QUALITY_EXCEPTIONS
        source = f"`{catalog}`.`{schema}`.`{view}`"
        late = frozenset(EXCEPTION_COLUMNS[name][0] for name in LATE_EXCEPTION_FIELDS)
        return _LateColumns(
            lambda columns: self._repository(source, columns),
            EXCEPTION_COLUMNS,
            lambda: self._columns_missing(catalog, schema, view, late),
        )

    def site_rotations(self) -> Repository:
        rows = self._gold_view(site_rotations.VIEW_ROTATIONS, site_rotations.ROTATION_COLUMNS)
        return site_rotations.WithHours(rows) if rows else InMemoryRepository([])

    def site_rotation_compliance(self) -> Repository:
        rows = self._gold_view(site_rotations.VIEW_COMPLIANCE, site_rotations.COMPLIANCE_COLUMNS)
        return site_rotations.WithHours(rows) if rows else InMemoryRepository([])

    def review_section(self, section: str) -> Optional[Repository]:
        held = load_rules().section(section)
        return self._gold_view(held.view, review_pack.column_map(held))


def _select(columns: ColumnMap, dialect: Dialect = DATABRICKS) -> str:
    return ", ".join(f"{dialect.expression(expr)} AS {name}" for name, (expr, _) in columns.items())
