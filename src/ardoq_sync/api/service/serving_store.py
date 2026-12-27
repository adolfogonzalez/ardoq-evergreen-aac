"""The API's data source over both stores (ADR 0057).

With ``ARDOQ_API_SERVING_STORE=lakebase`` the API and the MCP server read the
copy of their views in Lakebase Postgres. The warehouse holds the views
themselves, so it stays the fallback: a read goes there whenever the copy
cannot be vouched for or cannot be reached, and never to a copy that is stale,
incomplete, under refresh or writable by the role the API connects as.

``CopyInspector`` looks at the copy for the switch, ``SwitchedData`` asks the
switch on every read, and ``lakebase_backend`` builds the Lakebase side once.
"""

import concurrent.futures
import logging
from dataclasses import dataclass
from typing import (
    AbstractSet,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
)

from ardoq_sync.api.core.lakebase import (
    LakebaseClient,
    LakebaseTarget,
    LakebaseUnavailableError,
    LakebaseWorkspace,
    SyncedTableState,
    ca_bundle,
    require_driver,
)
from ardoq_sync.api.core.querying import OffsetRepository, Query, Repository
from ardoq_sync.api.core.serving_switch import (
    REASON_CANNOT_READ,
    REASON_NEVER_SYNCED,
    REASON_NOT_ONLINE,
    REASON_ROLE_CAN_WRITE,
    REASON_UPDATING,
    CopyReading,
    ServingSwitch,
    SwitchedRepository,
)
from ardoq_sync.api.core.serving_tables import served_views
from ardoq_sync.api.core.sql_dialect import PostgresDialect
from ardoq_sync.api.service.data import DataSource
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.api.settings import LakebaseServing
from ardoq_sync.utils.azure_auth import TokenCredential
from ardoq_sync.utils.security import sanitize_for_log

# What the connected role could change, itself or as any role it is a member
# of, inherited or not. First: the tables of the served schema it could insert
# into, update, delete from or truncate. Second: the roles, itself included,
# that are superusers, may create roles, bypass row security, create in the
# served schema or create a schema in the database. The role is meant to read
# only; one for which either count is not zero is refused, whoever granted it.
_CAN_WRITE = (
    "(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = CAST(%(schema)s AS TEXT) AND c.relkind IN ('r', 'p') "
    "AND EXISTS (SELECT 1 FROM pg_roles r WHERE pg_has_role(current_user, r.oid, 'MEMBER') "
    "AND has_table_privilege(r.oid, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE'))), "
    "(SELECT count(*) FROM pg_roles r WHERE pg_has_role(current_user, r.oid, 'MEMBER') "
    "AND (r.rolsuper OR r.rolcreaterole OR r.rolbypassrls "
    "OR EXISTS (SELECT 1 FROM pg_namespace s WHERE s.nspname = CAST(%(schema)s AS TEXT) "
    "AND has_schema_privilege(r.oid, s.oid, 'CREATE')) "
    "OR has_database_privilege(r.oid, current_database(), 'CREATE')))"
)
# What the connected role may read. First: 1 when the served schema exists and
# the role may use it. Second: the served tables, named in ``tables`` with
# commas between them, that exist there and that it may select from. A role
# short of either would have every read of the missing table refused.
_CAN_READ = (
    "(SELECT count(*) FROM pg_namespace n WHERE n.nspname = CAST(%(schema)s AS TEXT) "
    "AND has_schema_privilege(n.oid, 'USAGE')), "
    "(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = CAST(%(schema)s AS TEXT) "
    "AND c.relname = ANY(string_to_array(CAST(%(tables)s AS TEXT), ',')) "
    "AND has_table_privilege(c.oid, 'SELECT'))"
)
# One statement, four counts: schemas usable, tables readable, tables writable,
# roles that could write or create. One round trip of each reading.
ROLE_PRIVILEGES = f"SELECT {_CAN_READ}, {_CAN_WRITE}"

_T = TypeVar("_T")


class CopyInspector:
    """Looks at the copy: the state of each synced table, as the workspace
    reports it, and what the connected role may do to them."""

    def __init__(
        self,
        workspace: LakebaseWorkspace,
        client: LakebaseClient,
        target: LakebaseTarget,
        tables: AbstractSet[str],
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.CopyInspector")
        self._workspace = workspace
        self._client = client
        self._schema = target.postgres_schema
        self._tables = tuple(sorted(tables))

    def read(self) -> CopyReading:
        # The one place the database credential is asked for: this runs behind
        # the reads, so none waits on the workspace for it.
        self._workspace.database_token()
        # The role is asked about while the workspace is asked about the tables:
        # a read that waits for this reading waits for the slower of the two.
        with concurrent.futures.ThreadPoolExecutor(1, "lakebase-role") as executor:
            asked = executor.submit(
                self._client.execute,
                ROLE_PRIVILEGES,
                {"schema": self._schema, "tables": ",".join(self._tables)},
            )
            states = self._workspace.synced_tables(self._tables)
            found = asked.result()
        refused = self._tables_reading(states) or self._role_reading(found)
        if refused is not None:
            return refused
        # Every table has been synced, or the tables would have been refused.
        return CopyReading(as_of=min(state.synced_at for state in states if state.synced_at))

    def _tables_reading(self, states: Sequence[SyncedTableState]) -> Optional[CopyReading]:
        """Why the tables cannot be served, or None when they can."""
        for state in states:
            if not state.online:
                self._log.warning("Synced table %s is not online.", state.table)
                return CopyReading(reason=REASON_NOT_ONLINE)
            if state.updating:
                # The tables of a refresh are replaced one after another: until
                # it ends they are of different moments.
                return CopyReading(reason=REASON_UPDATING)
            if state.synced_at is None:
                self._log.warning("Synced table %s has never been synced.", state.table)
                return CopyReading(reason=REASON_NEVER_SYNCED)
        return None

    def _role_reading(self, found: Sequence[Sequence[Any]]) -> Optional[CopyReading]:
        """Why the role cannot be served to, or None when it can."""
        counts = [str(count) for count in found[0]] if found else []
        if len(counts) != 4:
            raise LakebaseUnavailableError("Lakebase did not say what the role may do.")
        if counts[:2] != ["1", str(len(self._tables))]:
            self._log.error(
                "The Lakebase role may read %s of the %d served tables (schema usable: %s); "
                "grant it the schema and each table.",
                sanitize_for_log(counts[1], 8),
                len(self._tables),
                "yes" if counts[0] == "1" else "no",
            )
            return CopyReading(reason=REASON_CANNOT_READ)
        if counts[2:] != ["0", "0"]:
            self._log.error(
                "The Lakebase role, or a role it is a member of, can change the served "
                "tables or create in their schema or database; it must only read."
            )
            return CopyReading(reason=REASON_ROLE_CAN_WRITE)
        return None


class _SwitchedSources:
    def __init__(
        self, switch: ServingSwitch, lakebase: OffsetRepository, warehouse: OffsetRepository
    ) -> None:
        self._switch = switch
        self._lakebase = lakebase
        self._warehouse = warehouse

    async def fetch_offset(self, query: Query) -> Tuple[List[Dict[str, Any]], int]:
        return await self._switch.run(
            lambda: self._lakebase.fetch_offset(query),
            lambda: self._warehouse.fetch_offset(query),
        )


class SwitchedData:
    """The API's data source over both stores: each read is answered by the
    Lakebase copy while the switch allows it, and by the warehouse otherwise."""

    def __init__(self, switch: ServingSwitch, lakebase: DataSource, warehouse: DataSource) -> None:
        self._switch = switch
        self._lakebase = lakebase
        self._warehouse = warehouse

    def _both(self, read: Callable[[DataSource], Repository]) -> Repository:
        return SwitchedRepository(self._switch, read(self._lakebase), read(self._warehouse))

    async def _either(self, read: Callable[[DataSource], Awaitable[_T]]) -> _T:
        return await self._switch.run(lambda: read(self._lakebase), lambda: read(self._warehouse))

    @property
    def sources(self) -> OffsetRepository:
        return _SwitchedSources(self._switch, self._lakebase.sources, self._warehouse.sources)

    async def source_records(self) -> List[Dict[str, Any]]:
        return await self._either(lambda data: data.source_records())

    def catalog(self, source_id: str) -> Optional[Repository]:
        lakebase = self._lakebase.catalog(source_id)
        warehouse = self._warehouse.catalog(source_id)
        if lakebase is None or warehouse is None:
            return None
        return SwitchedRepository(self._switch, lakebase, warehouse)

    def backups(self, workspace_id: str) -> Repository:
        return self._both(lambda data: data.backups(workspace_id))

    async def backup(self, workspace_id: str, backup_id: str) -> Optional[Dict[str, Any]]:
        return await self._either(lambda data: data.backup(workspace_id, backup_id))

    def evidence(self) -> Repository:
        return self._both(lambda data: data.evidence())

    async def evidence_record(
        self, evidence_id: str, categories: Optional[AbstractSet[str]] = None
    ) -> Optional[Tuple[Dict[str, Any], str]]:
        return await self._either(lambda data: data.evidence_record(evidence_id, categories))

    async def latest_evidence(self, category: str) -> Optional[Dict[str, Any]]:
        return await self._either(lambda data: data.latest_evidence(category))

    async def run_results(self, request_id: str) -> List[Dict[str, Any]]:
        return await self._either(lambda data: data.run_results(request_id))

    async def recent_run_results(self, limit: int) -> List[Dict[str, Any]]:
        return await self._either(lambda data: data.recent_run_results(limit))

    async def environments(self) -> List[Dict[str, Any]]:
        return await self._either(lambda data: data.environments())

    def data_quality_exceptions(self) -> Repository:
        return self._both(lambda data: data.data_quality_exceptions())

    def site_rotations(self) -> Repository:
        return self._both(lambda data: data.site_rotations())

    def site_rotation_compliance(self) -> Repository:
        return self._both(lambda data: data.site_rotation_compliance())

    def review_section(self, section: str) -> Optional[Repository]:
        # The copy holds no view of a review pack: every read of one goes to
        # the warehouse, so a pack is still answered by one store (ADR 0078).
        return self._warehouse.review_section(section)

    async def ardoq_readiness(self) -> Optional[Dict[str, Any]]:
        return await self._either(lambda data: data.ardoq_readiness())

    def ardoq_readiness_checks(self, evidence_id: str, use_case: Optional[str]) -> Repository:
        return self._both(lambda data: data.ardoq_readiness_checks(evidence_id, use_case))

    async def ardoq_readiness_counts(
        self, evidence_id: str, use_case: Optional[str]
    ) -> Dict[str, Dict[str, int]]:
        return await self._either(lambda data: data.ardoq_readiness_counts(evidence_id, use_case))


@dataclass(frozen=True)
class LakebaseBackend:
    """The Lakebase side of the reads, built once for the API or the MCP server."""

    client: LakebaseClient
    dialect: PostgresDialect
    data: UnityCatalogData
    switch: ServingSwitch
    closers: Sequence[Callable[[], None]]


def lakebase_backend(
    workspace_url: str,
    credential: TokenCredential,
    serving: LakebaseServing,
    read_schema: str,
    gold_schema: Optional[str],
    mcp: bool,
    warehouse: UnityCatalogData,
) -> LakebaseBackend:
    """The copy's client, its dialect, the reader over it and the switch that
    vouches for it. ``credential`` is the one the warehouse client signs in with;
    nothing else is asked for and nothing is stored. ``mcp`` says whether the
    MCP tools are served, and so whether their views are among the tables.
    ``warehouse`` is the reader the copy stands in front of: the two share what
    they found of a readiness result, whichever of them read it."""
    require_driver()
    # Found now, so a pod without certificate authorities does not start, and
    # is not left to fail at its first connection.
    ca_bundle()
    target = serving.target
    tables = served_views(gold=gold_schema is not None, mcp=mcp)
    workspace = LakebaseWorkspace(workspace_url, target, credential)
    client = LakebaseClient(target, workspace)
    dialect = PostgresDialect(target.postgres_schema, tables)
    inspector = CopyInspector(workspace, client, target, tables)
    # Read in a thread of its own, never one of the warehouse's: a workspace that
    # is slow to answer must not take a place the fallback needs.
    switch = ServingSwitch(inspector.read, serving.max_age_seconds)
    return LakebaseBackend(
        client,
        dialect,
        UnityCatalogData(client, read_schema, gold_schema, dialect, warehouse.unverified_readiness),
        switch,
        (switch.close, client.close, workspace.close),
    )
