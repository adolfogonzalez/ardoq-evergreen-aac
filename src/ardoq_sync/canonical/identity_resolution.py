"""Task 2: identity resolution into the crosswalk (ADR 0015).

One run of ``IdentityResolver.resolve``:

1. Refreshes ``entity_match_keys`` from every cleansed table: one row per record
   and enabled rule that yields a key.
2. Writes the run's candidates to ``entity_match_candidates``, marking pairs a
   steward excluded, in either direction, as ``EXCLUDED`` before clustering.
3. Reads the pending candidates, the exclusions, and every record they touch or
   that shares an enterprise ID with another, in keyset pages with bounds.
4. Clusters those records and assigns IDs (``identity_clustering``), re-minting
   any ID a record outside the set already holds.
5. Records each candidate's outcome, appends MERGE and SPLIT events to
   ``entity_merge_history``, and applies one stateful ``MERGE`` to
   ``entity_xref``. That ``MERGE`` also covers every other cleansed record,
   which keeps its ID or has one minted in SQL exactly as the driver mints.

Statement text is built only from constants. Values, rule switches and bounds
are parameters, and table names are quoted names of validated parts.
"""

import hashlib
import logging
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from ardoq_sync.canonical.bronze_silver import (
    CREATE_BATCH_LOG,
    CREATE_CLEAN,
    KIND_RECORDS,
    RETENTION_DAYS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
    validate_run_id,
)
from ardoq_sync.canonical.classification import DRAWING_TOKENS, STATEMENT_TOKENS, WORK_TOKENS
from ardoq_sync.canonical.identity_clustering import (
    ACCEPTED,
    ID_DIGEST_HEX,
    ID_PREFIX,
    MERGE,
    SPLIT,
    Candidate,
    IdentityEvent,
    Resolution,
    resolve_identities,
    split_node_id,
)
from ardoq_sync.canonical.identity_keys import (
    ANSIBLE_HOST_TYPE as ANSIBLE_HOST_TYPE,
)
from ardoq_sync.canonical.identity_keys import (
    CROSS_WORKSPACE_LINK as CROSS_WORKSPACE_LINK,
)
from ardoq_sync.canonical.identity_keys import (
    DISCOVERED_PROVIDERS as DISCOVERED_PROVIDERS,
)
from ardoq_sync.canonical.identity_keys import (
    EXACT_CLEANSED_NAME_TYPE as EXACT_CLEANSED_NAME_TYPE,
)
from ardoq_sync.canonical.identity_keys import (
    EXACT_CPE as EXACT_CPE,
)
from ardoq_sync.canonical.identity_keys import (
    EXACT_DOG_TAG as EXACT_DOG_TAG,
)
from ardoq_sync.canonical.identity_keys import (
    EXACT_NATURAL_KEY as EXACT_NATURAL_KEY,
)
from ardoq_sync.canonical.identity_keys import (
    FUZZY_NAME_PREFIX_LENGTH as FUZZY_NAME_PREFIX_LENGTH,
)
from ardoq_sync.canonical.identity_keys import (
    FUZZY_NAME_REGION as FUZZY_NAME_REGION,
)
from ardoq_sync.canonical.identity_keys import (
    GITHUB_REPOSITORY_PREFIX as GITHUB_REPOSITORY_PREFIX,
)
from ardoq_sync.canonical.identity_keys import (
    IRIUSRISK_COMPONENT_PREFIX as IRIUSRISK_COMPONENT_PREFIX,
)
from ardoq_sync.canonical.identity_keys import (
    IRIUSRISK_PROJECT_PREFIX as IRIUSRISK_PROJECT_PREFIX,
)
from ardoq_sync.canonical.identity_keys import (
    build_keys_refresh,
)
from ardoq_sync.canonical.identity_keys import (
    rule_switch as rule_switch,
)
from ardoq_sync.canonical.identity_tables import (
    ASSIGNMENT_COLUMNS,
    CREATE_EXCLUSIONS,
    CREATE_KEYS,
    HISTORY_COLUMNS,
    MINTED_COLUMNS,
    OUTCOME_COLUMNS,
)
from ardoq_sync.canonical.identity_tables import (
    CANDIDATES_TABLE as CANDIDATES_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    CREATE_CANDIDATES as CREATE_CANDIDATES,
)
from ardoq_sync.canonical.identity_tables import (
    CREATE_HISTORY as CREATE_HISTORY,
)
from ardoq_sync.canonical.identity_tables import (
    CREATE_SCOPE as CREATE_SCOPE,
)
from ardoq_sync.canonical.identity_tables import (
    CREATE_XREF as CREATE_XREF,
)
from ardoq_sync.canonical.identity_tables import (
    EXCLUSIONS_TABLE as EXCLUSIONS_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    HISTORY_TABLE as HISTORY_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    KEY_COLUMNS as KEY_COLUMNS,
)
from ardoq_sync.canonical.identity_tables import (
    KEYS_TABLE as KEYS_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    SCOPE_COLUMNS as SCOPE_COLUMNS,
)
from ardoq_sync.canonical.identity_tables import (
    SCOPE_TABLE as SCOPE_TABLE,
)
from ardoq_sync.canonical.identity_tables import (
    XREF_COLUMNS as XREF_COLUMNS,
)
from ardoq_sync.canonical.identity_tables import (
    XREF_TABLE as XREF_TABLE,
)
from ardoq_sync.canonical.layout import (
    MATCH_RULES,
    SINGLETON_RULE,
    SOURCE_TABLE_TOKENS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.statements import (
    CreatedTables,
    bind,
    column_list,
    evolve_table,
    quoted,
    read_files_select,
    require_change_data_feed,
    validated_location,
)
from ardoq_sync.registry_validator import MATCH_REGISTRY, RegistryValidator
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import required_number
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

PENDING = "PENDING"
EXCLUDED = "EXCLUDED"

PAGE_ROWS = 10_000
MAX_PENDING_CANDIDATES = 500_000
MAX_RESOLVED_RECORDS = 1_000_000
MAX_EXCLUSIONS = 100_000
# A key shared by more records than this is too generic to join anything.
MAX_KEY_BLOCK = 100
MAX_FUZZY_BLOCK = 50
MIN_FUZZY_SCORE = 0.9
MAX_MINT_ROUNDS = 3

# The knowledge base describes threats, a drawing depicts the estate, an epic is work
# on it and a scorecard says how an application did. None is part of it, so their
# records are never matched: a shape or an epic tagged with an application's dog-tag
# would otherwise join that application's entity, and a tag on many of them would
# fill its key block and unmatch the real records.
_UNMATCHED_SOURCES = frozenset(
    {"iriusrisklibrary", *DRAWING_TOKENS, *WORK_TOKENS, *STATEMENT_TOKENS}
)
_MATCHED_TOKENS = tuple(
    token for token in SOURCE_TABLE_TOKENS.values() if token not in _UNMATCHED_SOURCES
)

# Statement text below interpolates only module constants; every value is a parameter.
_NODE = "concat(source_system, ':', source_record_id)"


def _clean(token: str) -> str:
    return f"IDENTIFIER(:clean_{token})"


def _latest_batch(token: str) -> str:
    return latest_source_batch_sql(
        KIND_RECORDS, _clean(token), "IDENTIFIER(:batch_log)", TOKEN_SOURCES[token]
    )


# The records in their source's latest batch: those the source still holds.
_PRESENT_NODES = " UNION ALL ".join(
    f"SELECT {_NODE} AS node_id FROM {_clean(token)} "  # noqa: S608
    f"WHERE _ingest_batch_id = {_latest_batch(token)}"
    for token in SOURCE_TABLE_TOKENS.values()
)
_MATCHED_PRESENT_NODES = " UNION ALL ".join(
    f"SELECT {_NODE} AS node_id FROM {_clean(token)} "  # noqa: S608
    f"WHERE _ingest_batch_id = {_latest_batch(token)}"
    for token in _MATCHED_TOKENS
)
_XREF_NODES = f"SELECT {_NODE} AS node_id, enterprise_entity_id FROM IDENTIFIER(:xref)"  # noqa: S608
_SHARED_XREF_NODES = (
    f"SELECT {_NODE} AS node_id FROM IDENTIFIER(:xref) WHERE enterprise_entity_id IN ("  # noqa: S608
    "SELECT enterprise_entity_id FROM IDENTIFIER(:xref) "
    "GROUP BY enterprise_entity_id HAVING count(*) > 1)"
)
_KEY_SCOPE_NODES = f"{_MATCHED_PRESENT_NODES} UNION {_SHARED_XREF_NODES}"


def _keys_refresh() -> str:
    return build_keys_refresh(_MATCHED_TOKENS, _KEY_SCOPE_NODES)


def _pairs(rule_filter: str, score: str, extra: str, block_limit: str) -> str:
    """Pairs of records that share a key. Block sizes count only present records so
    terminated historical records never drown out live matches or split active
    entities. A record gone from its source's latest batch still pairs with a record
    of its own entity while aging to STALE, but joins no other."""
    return (
        f"SELECT DISTINCT a.node_id AS node_id_a, b.node_id AS node_id_b, a.match_rule, "  # noqa: S608
        f"{score} AS confidence_score FROM IDENTIFIER(:keys) a JOIN IDENTIFIER(:keys) b "
        "ON a.match_rule = b.match_rule AND a.match_key = b.match_key "
        "AND a.node_id < b.node_id AND a.source_system <> b.source_system "
        "JOIN (SELECT k_in.match_rule, k_in.match_key FROM IDENTIFIER(:keys) k_in "
        f"LEFT JOIN ({_MATCHED_PRESENT_NODES}) kp ON kp.node_id = k_in.node_id "
        "GROUP BY k_in.match_rule, k_in.match_key "
        f"HAVING count(kp.node_id) <= CAST(:{block_limit} AS INT)) k "
        "ON k.match_rule = a.match_rule AND k.match_key = a.match_key "
        f"LEFT JOIN ({_PRESENT_NODES}) pa ON pa.node_id = a.node_id "
        f"LEFT JOIN ({_PRESENT_NODES}) pb ON pb.node_id = b.node_id "
        f"LEFT JOIN ({_XREF_NODES}) xa ON xa.node_id = a.node_id "
        f"LEFT JOIN ({_XREF_NODES}) xb ON xb.node_id = b.node_id "
        f"WHERE a.match_rule {rule_filter}{extra} "
        "AND ((pa.node_id IS NOT NULL AND pb.node_id IS NOT NULL) "
        "OR xa.enterprise_entity_id = xb.enterprise_entity_id)"
    )


_FUZZY_SCORE = (
    "(1.0 - levenshtein(a.cleansed_name, b.cleansed_name) "
    "/ greatest(length(a.cleansed_name), length(b.cleansed_name)))"
)
_FUZZY_PAIRS = (
    "SELECT node_id_a, node_id_b, match_rule, confidence_score FROM ("  # noqa: S608
    + _pairs(
        f"= '{FUZZY_NAME_REGION}'",
        _FUZZY_SCORE,
        " AND a.cleansed_name <> b.cleansed_name",
        "max_fuzzy_block",
    )
    + ") fp WHERE fp.confidence_score >= CAST(:min_fuzzy_score AS DOUBLE)"
)
CANDIDATES_REFRESH = (
    "INSERT INTO IDENTIFIER(:candidates) BY NAME "  # noqa: S608
    "REPLACE WHERE evaluated_batch_id = :run_id "
    "SELECT p.node_id_a, p.node_id_b, p.match_rule, p.confidence_score, "
    "CAST(:run_id AS STRING) AS evaluated_batch_id, CAST(:evaluated_at AS TIMESTAMP) AS "
    f"evaluated_at, CASE WHEN e.node_id_a IS NULL THEN '{PENDING}' ELSE '{EXCLUDED}' END "
    "AS outcome FROM ("
    + _pairs(f"<> '{FUZZY_NAME_REGION}'", "CAST(1.0 AS DOUBLE)", "", "max_block")
    + " UNION ALL "
    + _FUZZY_PAIRS
    # A steward's exclusion holds whichever way round the pair was written.
    + ") p LEFT JOIN (SELECT DISTINCT least(node_id_a, node_id_b) AS node_id_a, "
    "greatest(node_id_a, node_id_b) AS node_id_b FROM IDENTIFIER(:exclusions)) e "
    "ON e.node_id_a = p.node_id_a AND e.node_id_b = p.node_id_b"
)
# Each run writes its own candidates and reads no other run's, so those of runs
# older than RETENTION_DAYS, and with them any left PENDING by a run that stopped,
# are removed; without this the table grew by up to MAX_PENDING_CANDIDATES rows a run.
CANDIDATES_RETENTION = "DELETE FROM IDENTIFIER(:table) WHERE evaluated_batch_id < :cutoff"
PENDING_COUNT = (
    "SELECT count(*) FROM IDENTIFIER(:candidates) "  # noqa: S608
    f"WHERE evaluated_batch_id = :run_id AND outcome = '{PENDING}'"
)
SKIPPED_BLOCKS = (
    "SELECT match_rule, count(*) FROM ("  # noqa: S608
    "SELECT k_in.match_rule AS match_rule, k_in.match_key FROM IDENTIFIER(:keys) k_in "
    f"JOIN ({_MATCHED_PRESENT_NODES}) kp ON kp.node_id = k_in.node_id "
    "GROUP BY k_in.match_rule, k_in.match_key HAVING count(*) > CAST(CASE WHEN "
    f"k_in.match_rule = '{FUZZY_NAME_REGION}' THEN :max_fuzzy_block ELSE :max_block END AS INT)) "
    "GROUP BY match_rule ORDER BY match_rule"
)
CANDIDATE_PAGE = (
    "SELECT node_id_a, node_id_b, match_rule, confidence_score FROM IDENTIFIER(:candidates) "  # noqa: S608
    f"WHERE evaluated_batch_id = :run_id AND outcome = '{PENDING}' AND (node_id_a > :after_0 "
    "OR (node_id_a = :after_0 AND node_id_b > :after_1) OR (node_id_a = :after_0 "
    "AND node_id_b = :after_1 AND match_rule > :after_2)) "
    f"ORDER BY node_id_a, node_id_b, match_rule LIMIT {PAGE_ROWS}"
)
EXCLUSION_PAGE = (
    "SELECT node_id_a, node_id_b FROM IDENTIFIER(:exclusions) WHERE node_id_a > :after_0 "  # noqa: S608
    "OR (node_id_a = :after_0 AND node_id_b > :after_1) "
    f"ORDER BY node_id_a, node_id_b LIMIT {PAGE_ROWS}"
)
# Every ID the crosswalk holds or the history names.
_TAKEN_IDS = (
    "SELECT enterprise_entity_id FROM IDENTIFIER(:xref) "
    "UNION SELECT retired_enterprise_id FROM IDENTIFIER(:history) "
    "UNION SELECT surviving_enterprise_id FROM IDENTIFIER(:history)"
)
# Must equal identity_clustering.mint_enterprise_id(node_id) at sequence 0.
_FIRST_MINT = f"concat('{ID_PREFIX}', substr(sha2({_NODE}, 256), 1, {ID_DIGEST_HEX}))"
# Records new to the crosswalk whose first minted ID is already taken. The crosswalk
# merge mints a singleton's ID without a check, so these go through the driver,
# which mints them another.
_NEW_COLLIDING = (
    "SELECT r.node_id FROM ("  # noqa: S608
    + " UNION ALL ".join(
        f"SELECT {_NODE} AS node_id, {_FIRST_MINT} AS minted FROM {_clean(token)}"  # noqa: S608
        for token in SOURCE_TABLE_TOKENS.values()
    )
    + f") r LEFT ANTI JOIN ({_XREF_NODES}) h ON h.node_id = r.node_id "
    f"WHERE r.minted IN ({_TAKEN_IDS})"
)
# Every record a pending candidate touches, every record that shares its ID, and
# every new record whose first minted ID collides, with the ID each holds. Written
# once a run: the union reads every cleansed table, so evaluating it for each page
# would read them once a page.
SCOPE_REFRESH = (
    f"INSERT OVERWRITE IDENTIFIER(:scope) ({column_list(SCOPE_COLUMNS)}) "  # noqa: S608
    "SELECT n.node_id, x.enterprise_entity_id FROM ("
    "SELECT node_id_a AS node_id FROM IDENTIFIER(:candidates) "
    f"WHERE evaluated_batch_id = :run_id AND outcome = '{PENDING}' "
    "UNION SELECT node_id_b FROM IDENTIFIER(:candidates) "
    f"WHERE evaluated_batch_id = :run_id AND outcome = '{PENDING}' "
    f"UNION SELECT {_NODE} FROM IDENTIFIER(:xref) WHERE enterprise_entity_id IN ("
    "SELECT enterprise_entity_id FROM IDENTIFIER(:xref) GROUP BY enterprise_entity_id "
    f"HAVING count(*) > 1) UNION {_NEW_COLLIDING}) n "
    f"LEFT JOIN ({_XREF_NODES}) x ON x.node_id = n.node_id"
)
RESOLVED_PAGE = (
    "SELECT node_id, enterprise_entity_id FROM IDENTIFIER(:scope) "  # noqa: S608
    f"WHERE node_id > :after_0 ORDER BY node_id LIMIT {PAGE_ROWS}"
)
# IDs the driver minted that a record outside its set already holds. One minted for
# records that never held an ID may also be no ID the history names, or it would
# bring back a retired entity; a split side may restore its own earlier ID.
MINTED_COLLISIONS = (
    f"SELECT m.enterprise_entity_id FROM ({read_files_select(MINTED_COLUMNS, {})}) m "  # noqa: S608
    "WHERE m.enterprise_entity_id IN (SELECT enterprise_entity_id FROM IDENTIFIER(:xref)) "
    "OR (m.fresh AND m.enterprise_entity_id IN (SELECT retired_enterprise_id FROM "
    "IDENTIFIER(:history) UNION SELECT surviving_enterprise_id FROM IDENTIFIER(:history)))"
)
# Of the IDs in the file, those history names as retired by a merge and no record
# holds: the only ones a re-anchoring merge may be written for. An ID that was
# never an entity must not become a retired one.
REANCHOR_RETIRED = (
    f"SELECT m.enterprise_entity_id FROM ({read_files_select(MINTED_COLUMNS, {})}) m "  # noqa: S608
    "WHERE m.enterprise_entity_id IN (SELECT retired_enterprise_id FROM "
    f"IDENTIFIER(:history) WHERE event_type = '{MERGE}') "
    "AND m.enterprise_entity_id NOT IN (SELECT enterprise_entity_id FROM IDENTIFIER(:xref))"
)
OUTCOMES_MERGE = (
    f"MERGE INTO IDENTIFIER(:candidates) t USING ({read_files_select(OUTCOME_COLUMNS, {})}) s "
    "ON t.evaluated_batch_id = :run_id AND t.node_id_a = s.node_id_a "
    "AND t.node_id_b = s.node_id_b AND t.match_rule = s.match_rule "
    "WHEN MATCHED THEN UPDATE SET outcome = s.outcome"
)
# Append-only: an event already recorded, by its ID, is never written again.
HISTORY_APPEND = (
    f"MERGE INTO IDENTIFIER(:history) t USING ({read_files_select(HISTORY_COLUMNS, {})}) s "  # noqa: S608
    "ON t.event_id = s.event_id WHEN NOT MATCHED THEN INSERT "
    f"({column_list(HISTORY_COLUMNS)}) VALUES ({column_list(HISTORY_COLUMNS, 's.')})"
)


def _xref_merge(assigned: str) -> str:
    records = " UNION ALL ".join(
        "SELECT source_system, source_record_id, _ingest_batch_id, "  # noqa: S608
        f"source_updated_at FROM {_clean(token)}"
        for token in SOURCE_TABLE_TOKENS.values()
    )
    # Must equal identity_clustering.mint_enterprise_id(node_id) at sequence 0.
    mint = (
        f"concat('{ID_PREFIX}', substr(sha2(concat(r.source_system, ':', r.source_record_id), "
        f"256), 1, {ID_DIGEST_HEX}))"
    )
    source = (
        "SELECT r.source_system, r.source_record_id, "  # noqa: S608
        f"coalesce(a.enterprise_entity_id, x.enterprise_entity_id, {mint}) "
        f"AS enterprise_entity_id, coalesce(a.match_rule, '{SINGLETON_RULE}') AS match_rule, "
        "r._ingest_batch_id AS last_seen_batch_id, r.source_updated_at "
        f"FROM ({records}) r LEFT JOIN ({assigned}) a ON a.source_system = r.source_system "
        "AND a.source_record_id = r.source_record_id LEFT JOIN IDENTIFIER(:xref) x "
        "ON x.source_system = r.source_system AND x.source_record_id = r.source_record_id"
    )
    inserted = ", ".join(
        "CAST(:updated_at AS TIMESTAMP)"
        if name == "updated_at"
        else "s.last_seen_batch_id"
        if name == "first_seen_batch_id"
        else f"s.{name}"
        for name, _ in XREF_COLUMNS
    )
    return (
        f"MERGE INTO IDENTIFIER(:xref) t USING ({source}) s "  # noqa: S608
        "ON t.source_system = s.source_system AND t.source_record_id = s.source_record_id "
        "WHEN MATCHED AND (t.enterprise_entity_id <> s.enterprise_entity_id "
        "OR t.match_rule <> s.match_rule OR NOT (t.last_seen_batch_id <=> s.last_seen_batch_id) "
        "OR NOT (t.source_updated_at <=> s.source_updated_at)) THEN UPDATE SET "
        "enterprise_entity_id = s.enterprise_entity_id, match_rule = s.match_rule, "
        "last_seen_batch_id = s.last_seen_batch_id, source_updated_at = s.source_updated_at, "
        "updated_at = CAST(:updated_at AS TIMESTAMP) "
        f"WHEN NOT MATCHED THEN INSERT ({column_list(XREF_COLUMNS)}) VALUES ({inserted})"
    )


KEYS_REFRESH = _keys_refresh()
XREF_MERGE = _xref_merge(read_files_select(ASSIGNMENT_COLUMNS, {}))
# The same MERGE when the driver assigned nothing: every record keeps or mints its ID.
XREF_MERGE_SINGLETONS = _xref_merge(
    "SELECT "
    + ", ".join(f"CAST(NULL AS STRING) AS {name}" for name, _ in ASSIGNMENT_COLUMNS)
    + " WHERE 1 = 0"
)


def event_id(run_id: str, event: IdentityEvent) -> str:
    """The same event of the same run always has the same ID, so a retry appends nothing."""
    text = "|".join(
        (run_id, event.event_type, event.retired_enterprise_id, event.surviving_enterprise_id)
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


class IdentityTables(NamedTuple):
    candidates: str
    exclusions: str
    keys: str
    scope: str
    xref: str
    history: str
    clean: Tuple[Tuple[str, str], ...]
    batch_log: str = ""


@dataclass
class IdentityResult:
    run_id: str
    candidates: int = 0
    accepted: int = 0
    records: int = 0
    entities: int = 0
    merges: int = 0
    splits: int = 0
    minted: int = 0
    exclusions: int = 0
    failed_stage: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


class _BoundExceeded(ValidationError):
    def __init__(self, what: str, bound: int) -> None:
        super().__init__(f"More {what} than the bound of {bound}.")
        self.what = what
        self.bound = bound


class IdentityResolver:
    """Resolves one run's cleansed records into stable enterprise IDs."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schemas: CanonicalSchemas,
        match_rules: Mapping[str, Mapping[str, Any]],
        clock: Callable[[], datetime] = utc_now,
        created: Optional[CreatedTables] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.IdentityResolver")
        self._audit = AuditLogger("IdentityResolver")
        self.catalog, self.schemas = validated_location(catalog, schemas, store)
        RegistryValidator.validate(
            MATCH_REGISTRY, {rule: dict(settings) for rule, settings in match_rules.items()}
        )
        if set(match_rules) != set(MATCH_RULES):
            raise ValidationError(f"{MATCH_REGISTRY} must configure every match rule.")
        self.priorities: Dict[str, int] = {
            rule: int(settings["priority"])
            for rule, settings in match_rules.items()
            if settings["enabled"] and rule != SINGLETON_RULE
        }
        self._client = client
        self._created = created or CreatedTables()
        self._store = store
        self._clock = clock
        self._ready = False

    def tables(self) -> IdentityTables:
        identity, canonical = self.schemas.silver_identity, self.schemas.silver_canonical
        return IdentityTables(
            candidates=quoted(self.catalog, identity, CANDIDATES_TABLE),
            exclusions=quoted(self.catalog, identity, EXCLUSIONS_TABLE),
            keys=quoted(self.catalog, identity, KEYS_TABLE),
            scope=quoted(self.catalog, identity, SCOPE_TABLE),
            xref=quoted(self.catalog, canonical, XREF_TABLE),
            history=quoted(self.catalog, canonical, HISTORY_TABLE),
            clean=tuple(
                (token, clean_table(self.catalog, self.schemas, token))
                for token in SOURCE_TABLE_TOKENS.values()
            ),
            batch_log=batch_log_table(self.catalog, self.schemas),
        )

    def resolve(self, run_id: str) -> IdentityResult:
        """Resolves the cleansed records as of ``run_id``. Never raises for warehouse,
        storage or validation errors: they are logged, audited and returned."""
        result = IdentityResult(run_id=run_id)
        stage = "validate"
        batch_key: Optional[str] = None
        try:
            validate_run_id(run_id)
            tables = self.tables()
            stage = "setup"
            self._ensure_tables(tables)
            batch_key = f"canonical-identity-{run_id}"
            stage = "candidates"
            result.candidates = self._refresh_candidates(tables, run_id)
            stage = "read"
            candidates, exclusions, existing = self._read(tables, run_id)
            stage = "cluster"
            resolution = self._cluster(tables, run_id, batch_key, candidates, exclusions, existing)
            stage = "reanchor"
            self._reanchor(tables, batch_key, resolution)
            stage = "write"
            self._write(tables, run_id, batch_key, resolution)
            stage = "retention"
            cutoff = (self._clock() - timedelta(days=RETENTION_DAYS)).strftime("%Y%m%dT%H%M%SZ")
            self._client.execute(
                CANDIDATES_RETENTION, {"table": tables.candidates, "cutoff": cutoff}
            )
        except IntegrationError as error:
            self._fail(result, stage, error)
            return result
        finally:
            if batch_key is not None:
                self._store.remove_publish_batch(batch_key)
        result.exclusions = len(exclusions)
        self._report(result, resolution)
        return result

    def _ensure_tables(self, tables: IdentityTables) -> None:
        if self._ready:
            return
        for statement, table in (
            (CREATE_CANDIDATES, tables.candidates),
            (CREATE_EXCLUSIONS, tables.exclusions),
            (CREATE_KEYS, tables.keys),
            (CREATE_SCOPE, tables.scope),
            (CREATE_XREF, tables.xref),
            (CREATE_HISTORY, tables.history),
            (CREATE_BATCH_LOG, tables.batch_log),
            *((CREATE_CLEAN, table) for _, table in tables.clean),
        ):
            self._created.create(self._client, statement, table)
        for table in (tables.xref, tables.history):
            require_change_data_feed(self._client, table)
        # The work tables are rewritten by column name; one created by an earlier
        # release gains the columns it lacks before the first rewrite.
        for name, columns in ((KEYS_TABLE, KEY_COLUMNS), (SCOPE_TABLE, SCOPE_COLUMNS)):
            evolve_table(self._client, self.catalog, self.schemas.silver_identity, name, columns)
        self._ready = True

    def _execute(self, statement: str, values: Mapping[str, str]) -> List[List[Any]]:
        return self._client.execute(statement, bind(statement, values))

    def _names(self, tables: IdentityTables) -> Dict[str, str]:
        names = {
            "candidates": tables.candidates,
            "exclusions": tables.exclusions,
            "keys": tables.keys,
            "scope": tables.scope,
            "xref": tables.xref,
            "history": tables.history,
            "batch_log": tables.batch_log,
        }
        names.update({f"clean_{token}": table for token, table in tables.clean})
        return names

    def _refresh_candidates(self, tables: IdentityTables, run_id: str) -> int:
        names = self._names(tables)
        switches = {
            rule_switch(rule): "on" if rule in self.priorities else "off"
            for rule in MATCH_RULES
            if rule != SINGLETON_RULE
        }
        bounds = {"max_block": str(MAX_KEY_BLOCK), "max_fuzzy_block": str(MAX_FUZZY_BLOCK)}
        values = {
            **names,
            **switches,
            **bounds,
            "run_id": run_id,
            "evaluated_at": self._clock().isoformat(),
            "min_fuzzy_score": str(MIN_FUZZY_SCORE),
        }
        self._execute(KEYS_REFRESH, values)
        self._execute(CANDIDATES_REFRESH, values)
        for rule, blocks in self._execute(SKIPPED_BLOCKS, values):
            self._audit.log(
                "canonical.identity.block_skipped", run_id=run_id, rule=rule, blocks=blocks
            )
        pending = int(self._execute(PENDING_COUNT, values)[0][0])
        if pending > MAX_PENDING_CANDIDATES:
            raise _BoundExceeded("pending candidates", MAX_PENDING_CANDIDATES)
        return pending

    def _paged(
        self, statement: str, params: Dict[str, str], width: int, bound: int, what: str
    ) -> List[List[Any]]:
        """Every row of a keyset-paged query; ``width`` leading columns are the key."""
        rows: List[List[Any]] = []
        after = [""] * width
        while True:
            page = self._execute(
                statement, {**params, **{f"after_{i}": v for i, v in enumerate(after)}}
            )
            rows.extend(page)
            if len(rows) > bound:
                raise _BoundExceeded(what, bound)
            if len(page) < PAGE_ROWS:
                return rows
            after = [str(value) for value in page[-1][:width]]

    def _read(
        self, tables: IdentityTables, run_id: str
    ) -> Tuple[List[Candidate], List[Tuple[str, str]], Dict[str, Optional[str]]]:
        names = self._names(tables)
        params = {**names, "run_id": run_id}
        candidates = [
            Candidate(str(a), str(b), str(rule), required_number(score, "a candidate's score"))
            for a, b, rule, score in self._paged(
                CANDIDATE_PAGE, params, 3, MAX_PENDING_CANDIDATES, "pending candidates"
            )
        ]
        exclusions = [
            (str(a), str(b))
            for a, b in self._paged(EXCLUSION_PAGE, params, 2, MAX_EXCLUSIONS, "exclusions")
        ]
        self._execute(SCOPE_REFRESH, params)
        existing: Dict[str, Optional[str]] = {
            str(node): (str(current) if current else None)
            for node, current in self._paged(
                RESOLVED_PAGE, params, 1, MAX_RESOLVED_RECORDS, "records to resolve"
            )
        }
        return candidates, exclusions, existing

    def _cluster(
        self,
        tables: IdentityTables,
        run_id: str,
        batch_key: str,
        candidates: Sequence[Candidate],
        exclusions: Sequence[Tuple[str, str]],
        existing: Mapping[str, Optional[str]],
    ) -> Resolution:
        """Clusters and assigns IDs, re-minting any ID held outside the set."""
        reserved: Set[str] = set()
        for _ in range(MAX_MINT_ROUNDS):
            resolution = resolve_identities(
                candidates, exclusions, existing, self.priorities, reserved
            )
            if not resolution.minted:
                return resolution
            path = self._store.write_publish_batch(
                batch_key,
                "minted",
                (
                    {"enterprise_entity_id": m, "fresh": m in resolution.fresh_minted}
                    for m in sorted(resolution.minted)
                ),
            )
            taken = {
                str(row[0])
                for row in self._execute(
                    MINTED_COLLISIONS,
                    {"xref": tables.xref, "history": tables.history, "path": path},
                )
            }
            if not taken:
                return resolution
            self._audit.log("canonical.identity.id_collision", run_id=run_id, ids=len(taken))
            reserved |= taken
        raise ValidationError(f"Minted IDs still collide after {MAX_MINT_ROUNDS} rounds.")

    def _reanchor(self, tables: IdentityTables, batch_key: str, resolution: Resolution) -> None:
        """After a split, adds a merge for each retired ID whose founding record is
        now in another entity than its last merge named. A redirect follows the
        latest merge of an ID, so without it an ID merged into an entity that was
        later split away would lead to the split-away side, not to where its own
        record went."""
        if not resolution.reanchors:
            return
        path = self._store.write_publish_batch(
            batch_key,
            "reanchor",
            (
                {"enterprise_entity_id": own, "fresh": True}
                for own in sorted({own for own, _, _ in resolution.reanchors})
            ),
        )
        retired = {
            str(row[0])
            for row in self._execute(
                REANCHOR_RETIRED, {"xref": tables.xref, "history": tables.history, "path": path}
            )
        }
        known = {(e.event_type, e.retired_enterprise_id) for e in resolution.events}
        for own, entity, rule in resolution.reanchors:
            if own in retired and (MERGE, own) not in known:
                known.add((MERGE, own))
                resolution.events.append(IdentityEvent(MERGE, own, entity, rule))
        resolution.events.sort(
            key=lambda e: (e.event_type, e.retired_enterprise_id, e.surviving_enterprise_id)
        )

    def _write(
        self, tables: IdentityTables, run_id: str, batch_key: str, resolution: Resolution
    ) -> None:
        names = self._names(tables)
        now = self._clock().isoformat()
        if resolution.outcomes:
            path = self._store.write_publish_batch(
                batch_key,
                "outcomes",
                (
                    {"node_id_a": a, "node_id_b": b, "match_rule": rule, "outcome": outcome}
                    for (a, b, rule), outcome in sorted(resolution.outcomes.items())
                ),
            )
            self._execute(OUTCOMES_MERGE, {**names, "run_id": run_id, "path": path})
        # Events before the crosswalk: a crosswalk change is never left without its event.
        if resolution.events:
            path = self._store.write_publish_batch(
                batch_key,
                "events",
                (
                    {
                        "event_id": event_id(run_id, e),
                        "retired_enterprise_id": e.retired_enterprise_id,
                        "surviving_enterprise_id": e.surviving_enterprise_id,
                        "event_type": e.event_type,
                        "reason_rule": e.reason_rule,
                        "run_id": run_id,
                        "event_timestamp": now,
                    }
                    for e in resolution.events
                ),
            )
            self._execute(HISTORY_APPEND, {**names, "path": path})
        if resolution.assignments:
            path = self._store.write_publish_batch(
                batch_key,
                "assignments",
                (
                    {
                        "source_system": split_node_id(a.node)[0],
                        "source_record_id": split_node_id(a.node)[1],
                        "enterprise_entity_id": a.enterprise_id,
                        "match_rule": a.match_rule,
                    }
                    for a in resolution.assignments
                ),
            )
            self._execute(XREF_MERGE, {**names, "path": path, "updated_at": now})
        else:
            self._execute(XREF_MERGE_SINGLETONS, {**names, "updated_at": now})

    def _fail(self, result: IdentityResult, stage: str, error: IntegrationError) -> None:
        if isinstance(error, _BoundExceeded):
            self._audit.log(
                "canonical.identity.bound_exceeded",
                run_id=result.run_id,
                what=error.what,
                bound=error.bound,
            )
        self._log.error(
            "Identity resolution for run %s failed at %s: %s",
            sanitize_for_log(result.run_id, 64),
            stage,
            sanitize_for_log(error),
        )
        self._audit.log(
            "canonical.identity.failure",
            run_id=result.run_id,
            stage=stage,
            reason=type(error).__name__,
        )
        result.failed_stage = stage

    def _report(self, result: IdentityResult, resolution: Resolution) -> None:
        result.accepted = sum(1 for o in resolution.outcomes.values() if o == ACCEPTED)
        result.records = len(resolution.assignments)
        result.entities = resolution.entities
        result.merges = resolution.count(MERGE)
        result.splits = resolution.count(SPLIT)
        result.minted = len(resolution.minted)
        self._audit.log(
            "canonical.identity.success",
            run_id=result.run_id,
            candidates=result.candidates,
            accepted=result.accepted,
            records=result.records,
            entities=result.entities,
            merges=result.merges,
            splits=result.splits,
            minted=result.minted,
            exclusions=result.exclusions,
        )
        self._log.info(
            "Identity resolution for run %s: %d candidates, %d entities, %d merges, %d splits.",
            result.run_id,
            result.candidates,
            result.entities,
            result.merges,
            result.splits,
        )
