"""Tables, columns, batch watermarks and retention SQL for Bronze and cleansed Silver."""

from typing import Mapping, Optional, Tuple

from ardoq_sync.canonical.layout import ACTIVE, SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import (
    Columns,
    affected_rows,
    column_list,
    create_table,
    quoted,
    read_files_select,
)
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient

CONFLICTING_DUPLICATE = "CONFLICTING_DUPLICATE"

QUARANTINE_TABLE = "quarantine_items"
EXPOSURES_TABLE = "exposures_clean"
BATCH_LOG_TABLE = "canonical_batches_clean"

# Column order is shared by each table, its batch file and its read_files schema.
BRONZE_COLUMNS: Columns = (
    ("source_id", "STRING"),
    ("raw_record_id", "STRING"),
    ("raw_payload", "STRING"),
    ("raw_payload_truncated", "BOOLEAN"),
    ("_source_file_path", "STRING"),
    ("_ingest_batch_id", "STRING"),
    ("_ingested_at", "TIMESTAMP"),
)
CLEAN_COLUMNS: Columns = (
    ("source_system", "STRING"),
    ("source_record_id", "STRING"),
    ("natural_name", "STRING"),
    ("cleansed_name", "STRING"),
    ("entity_type", "STRING"),
    ("c4_level", "STRING"),
    ("region", "STRING"),
    ("parent_source_record_id", "STRING"),
    ("content_hash", "STRING"),
    ("attributes_json", "STRING"),
    ("source_updated_at", "TIMESTAMP"),
    ("_ingest_batch_id", "STRING"),
    ("_source_file_path", "STRING"),
)
QUARANTINE_COLUMNS: Columns = (
    ("run_id", "STRING"),
    ("source_id", "STRING"),
    ("raw_record_id", "STRING"),
    ("failure_reason", "STRING"),
    ("failure_detail", "STRING"),
    ("raw_payload", "STRING"),
    ("raw_payload_truncated", "BOOLEAN"),
    ("quarantined_at", "TIMESTAMP"),
)
# Threat-intelligence exposures of a source's records, one row per component, intel
# object and batch; written by the exposure ingest, read by survivorship.
EXPOSURE_COLUMNS: Columns = (
    ("source_system", "STRING"),
    ("source_record_id", "STRING"),
    ("provider", "STRING"),
    ("intel_key", "STRING"),
    ("intel_kind", "STRING"),
    ("cve_id", "STRING"),
    ("exploitation_state", "STRING"),
    ("match_method", "STRING"),
    ("matched_on", "STRING"),
    ("_ingest_batch_id", "STRING"),
    ("_source_file_path", "STRING"),
)
BATCH_LOG_COLUMNS: Columns = (
    ("kind", "STRING"),
    ("source_system", "STRING"),
    ("_ingest_batch_id", "STRING"),
    ("row_count", "BIGINT"),
    ("_ingested_at", "TIMESTAMP"),
)
EXPOSURE_FIELDS: Tuple[str, ...] = (
    "source_record_id",
    "provider",
    "intel_key",
    "intel_kind",
    "cve_id",
    "exploitation_state",
    "match_method",
    "matched_on",
)

_NOT_NULL = frozenset(
    {
        "source_id",
        "_source_file_path",
        "_ingest_batch_id",
        "_ingested_at",
        "source_system",
        "source_record_id",
        "run_id",
        "failure_reason",
        "quarantined_at",
        "provider",
        "intel_key",
    }
)
NULLABLE_BRONZE_COLUMNS: Columns = tuple(c for c in BRONZE_COLUMNS if c[0] not in _NOT_NULL)
NULLABLE_CLEAN_COLUMNS: Columns = tuple(c for c in CLEAN_COLUMNS if c[0] not in _NOT_NULL)
NULLABLE_QUARANTINE_COLUMNS: Columns = tuple(c for c in QUARANTINE_COLUMNS if c[0] not in _NOT_NULL)
NULLABLE_EXPOSURE_COLUMNS: Columns = tuple(c for c in EXPOSURE_COLUMNS if c[0] not in _NOT_NULL)

# Bound from a statement parameter, not read from the batch file.
_PATH_COLUMN = "_source_file_path"
_CLEAN_KEYS = frozenset({"source_system", "source_record_id"})
TOKEN_SOURCES: Mapping[str, str] = {token: source for source, token in SOURCE_TABLE_TOKENS.items()}


def _clean_merge() -> str:
    updates = ", ".join(
        # A record whose content is unchanged keeps the time it last changed.
        "source_updated_at = CASE WHEN t.content_hash = s.content_hash "
        "THEN t.source_updated_at ELSE s.source_updated_at END"
        if name == "source_updated_at"
        else f"{name} = s.{name}"
        for name, _ in CLEAN_COLUMNS
        if name not in _CLEAN_KEYS
    )
    names = [name for name, _ in CLEAN_COLUMNS]
    # Built only from CLEAN_COLUMNS; every value is a parameter.
    return (
        "MERGE INTO IDENTIFIER(:table) t "  # noqa: S608
        f"USING ({read_files_select(CLEAN_COLUMNS, {_PATH_COLUMN: 'source_file_path'})}) s "
        "ON t.source_record_id = s.source_record_id "
        # Run IDs start with the run's UTC start time, so a greater ID is a later run.
        f"WHEN MATCHED AND s._ingest_batch_id >= t._ingest_batch_id THEN UPDATE SET {updates} "
        f"WHEN NOT MATCHED THEN INSERT ({', '.join(names)}) "
        f"VALUES ({', '.join('s.' + name for name in names)})"
    )


CREATE_BRONZE = create_table(BRONZE_COLUMNS, _NOT_NULL)
CREATE_CLEAN = create_table(CLEAN_COLUMNS, _NOT_NULL)
CREATE_QUARANTINE = create_table(QUARANTINE_COLUMNS, _NOT_NULL)
CREATE_EXPOSURES = create_table(EXPOSURE_COLUMNS, _NOT_NULL)
CREATE_BATCH_LOG = create_table(BATCH_LOG_COLUMNS, frozenset(name for name, _ in BATCH_LOG_COLUMNS))

BRONZE_BATCH_SEEN = "SELECT 1 FROM IDENTIFIER(:table) WHERE _ingest_batch_id = :run_id LIMIT 1"
BRONZE_APPEND = (
    f"INSERT INTO IDENTIFIER(:table) ({column_list(BRONZE_COLUMNS)}) "
    + read_files_select(BRONZE_COLUMNS, {_PATH_COLUMN: "path"})
)
# REPLACE WHERE swaps this run's rows for the source atomically, so a replay never
# leaves a record quarantined twice. It is written BY NAME: a column list before
# REPLACE WHERE needs Databricks Runtime 19, and BY NAME runs on every SQL warehouse.
QUARANTINE_REPLACE = (
    "INSERT INTO IDENTIFIER(:table) BY NAME "
    "REPLACE WHERE run_id = :run_id AND source_id = :source_id "
    + read_files_select(QUARANTINE_COLUMNS, {})
)
QUARANTINE_CLEAR = (
    "DELETE FROM IDENTIFIER(:table) WHERE run_id = :run_id AND source_id = :source_id"
)
CLEAN_MERGE = _clean_merge()
# A record whose update was set aside is still in its source: its cleansed row,
# with the content it last had, is stamped with this run. Left on its old batch it
# read as gone, and its entity went stale seven days later. Records that repeat an
# ID with different content are not stamped: which of them is the record is unknown.
CLEAN_KEEP_PRESENT = (
    "MERGE INTO IDENTIFIER(:clean) t USING (SELECT DISTINCT raw_record_id FROM "  # noqa: S608
    "IDENTIFIER(:quarantine) WHERE run_id = :run_id AND source_id = :source_id "
    f"AND raw_record_id IS NOT NULL AND failure_reason <> '{CONFLICTING_DUPLICATE}') s "
    "ON t.source_record_id = s.raw_record_id "
    "WHEN MATCHED AND t._ingest_batch_id < :run_id THEN UPDATE SET _ingest_batch_id = :run_id"
)
# One source's exposures of one run replace whatever an earlier attempt wrote for it.
EXPOSURES_REPLACE = (
    "INSERT INTO IDENTIFIER(:table) BY NAME "
    "REPLACE WHERE _ingest_batch_id = :run_id AND source_system = :source_system "
    + read_files_select(EXPOSURE_COLUMNS, {_PATH_COLUMN: "path"})
)
EXPOSURES_CLEAR = (
    "DELETE FROM IDENTIFIER(:table) WHERE _ingest_batch_id = :run_id "
    "AND source_system = :source_system"
)
# Every accepted records, exposures or FinOps batch loaded, an empty one too: a
# source whose run legitimately returned zero rows has no row in its data table to
# say that this batch is the newest.
BATCH_LOGGED = (
    "INSERT INTO IDENTIFIER(:table) BY NAME "  # noqa: S608
    "REPLACE WHERE kind = :kind AND source_system = :source_system AND _ingest_batch_id = :run_id "
    "SELECT :kind AS kind, :source_system AS source_system, :run_id AS _ingest_batch_id, "
    "CAST(:row_count AS BIGINT) AS row_count, CAST(:ingested_at AS TIMESTAMP) AS _ingested_at"
)
KIND_RECORDS = "records"
KIND_EXPOSURES = "exposures"
KIND_FINOPS = "finops"


def latest_batches(kind: str, data: str, log: str) -> str:
    """Per source, its newest batch of ``kind``: the newest the log names, or one the
    ``data`` table holds from before the log was kept."""
    if "'" in kind or "\\" in kind:
        raise ValueError("Batch kind literal may not hold quotes or backslashes.")
    return (
        "SELECT source_system, max(batch_id) AS latest_batch_id FROM ("  # noqa: S608
        f"SELECT source_system, _ingest_batch_id AS batch_id FROM IDENTIFIER(:{data}) "
        "UNION ALL SELECT source_system, _ingest_batch_id AS batch_id "
        f"FROM IDENTIFIER(:{log}) WHERE kind = '{kind}') GROUP BY source_system"
    )


def latest_source_batch_sql(kind: str, clean_expr: str, log_expr: str, source_system: str) -> str:
    """The newest batch ID of ``source_system`` for ``kind``, from its cleansed table
    or the batch watermark log."""
    if "'" in source_system or "\\" in source_system or "'" in kind or "\\" in kind:
        raise ValueError("Source and kind literals may not hold quotes or backslashes.")
    return (
        "(SELECT max(_ingest_batch_id) FROM ("  # noqa: S608
        f"SELECT max(_ingest_batch_id) AS _ingest_batch_id FROM {clean_expr} "
        f"UNION ALL SELECT max(_ingest_batch_id) AS _ingest_batch_id FROM {log_expr} "
        f"WHERE kind = '{kind}' AND source_system = '{source_system}') _lb)"
    )


# Retention by batch: a run ID begins with its UTC start, so IDs below the cutoff
# (YYYYMMDDThhmmssZ, 35 days ago) belong to older runs. Each delete answers how many
# rows it removed, so nothing is counted first.
RETENTION_DAYS = 35
RETENTION_DELETE_BY_BATCH = "DELETE FROM IDENTIFIER(:table) WHERE _ingest_batch_id < :cutoff"
RETENTION_DELETE_BY_RUN = "DELETE FROM IDENTIFIER(:table) WHERE run_id < :cutoff"
RETENTION_LATEST_BY_SOURCE = (
    "SELECT concat(source_system, '|', max(_ingest_batch_id)) FROM IDENTIFIER(:table) "  # noqa: S608
    "GROUP BY source_system"
)
RETENTION_LATEST_BY_KIND = (
    "SELECT concat(source_system, '|', max(_ingest_batch_id)) FROM IDENTIFIER(:table) "  # noqa: S608
    "GROUP BY kind, source_system"
)
RETENTION_DELETE_KEEPING_LATEST = (
    "DELETE FROM IDENTIFIER(:table) WHERE _ingest_batch_id < :cutoff "  # noqa: S608
    "AND NOT array_contains(split(:keep, ','), concat(source_system, '|', _ingest_batch_id))"
)

# The newest batch of one source's records: the newest its cleansed table holds or
# the batch log names. Read first and bound as :latest, because Delta refuses a
# subquery inside a subquery in the condition of a DELETE.
RETENTION_LATEST_CLEAN = (
    "SELECT max(b) FROM ("  # noqa: S608
    "SELECT max(_ingest_batch_id) AS b FROM IDENTIFIER(:table) "
    "UNION ALL SELECT max(_ingest_batch_id) AS b FROM IDENTIFIER(:batch_log) "
    f"WHERE kind = '{KIND_RECORDS}' AND source_system = :source_system) _lb"
)
# Expired cleansed rows no live entity is made of. The rows to go are the MERGE's
# source, an ordinary query that may nest subqueries, and its one clause deletes
# every match.
RETENTION_DELETE_CLEAN = (
    "MERGE INTO IDENTIFIER(:table) t USING ("  # noqa: S608
    "SELECT r.source_record_id FROM IDENTIFIER(:table) r "
    "WHERE r._ingest_batch_id < :cutoff AND r._ingest_batch_id < :latest "
    "AND NOT EXISTS ("
    "SELECT 1 FROM IDENTIFIER(:xref) x "
    "LEFT JOIN IDENTIFIER(:canonical) c ON c.enterprise_entity_id = x.enterprise_entity_id "
    "LEFT JOIN IDENTIFIER(:canonical) s ON s.enterprise_entity_id = c.surviving_enterprise_id "
    "WHERE x.source_system = r.source_system AND x.source_record_id = r.source_record_id "
    f"AND (coalesce(s.record_status, c.record_status, '{ACTIVE}') = '{ACTIVE}' "
    "OR x.enterprise_entity_id IN (SELECT enterprise_entity_id FROM IDENTIFIER(:xref) "
    "GROUP BY enterprise_entity_id HAVING count(*) > 1)))) d "
    "ON t.source_record_id = d.source_record_id WHEN MATCHED THEN DELETE"
)


def expire_keeping_latest(
    client: SqlWarehouseClient, table: str, cutoff: str, latest: str = RETENTION_LATEST_BY_SOURCE
) -> Optional[int]:
    """Deletes the rows of ``table`` from batches before ``cutoff``, except each
    source's newest batch, found with ``latest``. Returns how many were deleted, or
    None when the warehouse did not say."""
    kept = sorted(
        str(row[0])
        for row in client.execute(latest, {"table": table})
        if row and isinstance(row[0], str) and row[0].rsplit("|", 1)[-1] < cutoff
    )
    values = {"table": table, "cutoff": cutoff, "keep": ",".join(kept)}
    return affected_rows(client.execute(RETENTION_DELETE_KEEPING_LATEST, values))


def clean_table(catalog: str, schemas: CanonicalSchemas, token: str) -> str:
    """The quoted name of a source's cleansed table, from its allowlisted token."""
    return quoted(catalog, schemas.silver_cleansed, f"{token}_clean")


def exposures_table(catalog: str, schemas: CanonicalSchemas) -> str:
    return quoted(catalog, schemas.silver_cleansed, EXPOSURES_TABLE)


def batch_log_table(catalog: str, schemas: CanonicalSchemas) -> str:
    return quoted(catalog, schemas.silver_cleansed, BATCH_LOG_TABLE)
