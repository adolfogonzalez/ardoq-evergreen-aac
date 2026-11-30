"""Bronze and cleansed Silver layers of the canonical data model (ADR 0015).

Each call takes one source's records from one run and writes three tables:

- ``<bronze>.<source>_raw`` gets every record exactly as extracted, appended once
  per run, with the volume path it was loaded from, the run ID and the load time.
- ``<silver_cleansed>.quarantine_items`` gets every record that cannot be
  cleansed, with its reason and its payload, so nothing is dropped unseen.
- ``<silver_cleansed>.<source>_clean`` gets one typed row per source record. A
  batch older than the row it would change is ignored, so a replay never
  overwrites newer data.

Callers pass records as the source produced them, before Entrio name cleansing
or duplicate-name qualification, so natural keys and names survive. Rows reach
the warehouse as JSONL batch files read with ``read_files``. Values are bound
as parameters and table names through ``IDENTIFIER(:table)``; names are built
only from the validated catalog, the validated schemas and the source
allowlist, and are backtick-quoted, so a schema such as ``01_bronze_raw`` is
never read as a number.
"""

import dataclasses
import json
import logging
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.canonical.cleanse_tables import (
    BATCH_LOG_COLUMNS as BATCH_LOG_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    BATCH_LOG_TABLE as BATCH_LOG_TABLE,
)
from ardoq_sync.canonical.cleanse_tables import (
    BATCH_LOGGED as BATCH_LOGGED,
)
from ardoq_sync.canonical.cleanse_tables import (
    BRONZE_APPEND as BRONZE_APPEND,
)
from ardoq_sync.canonical.cleanse_tables import (
    BRONZE_BATCH_SEEN as BRONZE_BATCH_SEEN,
)
from ardoq_sync.canonical.cleanse_tables import (
    BRONZE_COLUMNS as BRONZE_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    CLEAN_COLUMNS as CLEAN_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    CLEAN_KEEP_PRESENT as CLEAN_KEEP_PRESENT,
)
from ardoq_sync.canonical.cleanse_tables import (
    CLEAN_MERGE as CLEAN_MERGE,
)
from ardoq_sync.canonical.cleanse_tables import (
    CONFLICTING_DUPLICATE as CONFLICTING_DUPLICATE,
)
from ardoq_sync.canonical.cleanse_tables import (
    CREATE_BATCH_LOG as CREATE_BATCH_LOG,
)
from ardoq_sync.canonical.cleanse_tables import (
    CREATE_BRONZE as CREATE_BRONZE,
)
from ardoq_sync.canonical.cleanse_tables import (
    CREATE_CLEAN as CREATE_CLEAN,
)
from ardoq_sync.canonical.cleanse_tables import (
    CREATE_EXPOSURES as CREATE_EXPOSURES,
)
from ardoq_sync.canonical.cleanse_tables import (
    CREATE_QUARANTINE as CREATE_QUARANTINE,
)
from ardoq_sync.canonical.cleanse_tables import (
    EXPOSURE_COLUMNS as EXPOSURE_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    EXPOSURE_FIELDS as EXPOSURE_FIELDS,
)
from ardoq_sync.canonical.cleanse_tables import (
    EXPOSURES_CLEAR as EXPOSURES_CLEAR,
)
from ardoq_sync.canonical.cleanse_tables import (
    EXPOSURES_REPLACE as EXPOSURES_REPLACE,
)
from ardoq_sync.canonical.cleanse_tables import (
    EXPOSURES_TABLE as EXPOSURES_TABLE,
)
from ardoq_sync.canonical.cleanse_tables import (
    KIND_EXPOSURES as KIND_EXPOSURES,
)
from ardoq_sync.canonical.cleanse_tables import (
    KIND_FINOPS as KIND_FINOPS,
)
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS as KIND_RECORDS,
)
from ardoq_sync.canonical.cleanse_tables import (
    NULLABLE_BRONZE_COLUMNS,
    NULLABLE_CLEAN_COLUMNS,
    NULLABLE_EXPOSURE_COLUMNS,
    NULLABLE_QUARANTINE_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    QUARANTINE_CLEAR as QUARANTINE_CLEAR,
)
from ardoq_sync.canonical.cleanse_tables import (
    QUARANTINE_COLUMNS as QUARANTINE_COLUMNS,
)
from ardoq_sync.canonical.cleanse_tables import (
    QUARANTINE_REPLACE as QUARANTINE_REPLACE,
)
from ardoq_sync.canonical.cleanse_tables import (
    QUARANTINE_TABLE as QUARANTINE_TABLE,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_DAYS as RETENTION_DAYS,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_DELETE_BY_BATCH as RETENTION_DELETE_BY_BATCH,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_DELETE_BY_RUN as RETENTION_DELETE_BY_RUN,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_DELETE_CLEAN as RETENTION_DELETE_CLEAN,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_DELETE_KEEPING_LATEST as RETENTION_DELETE_KEEPING_LATEST,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_LATEST_BY_KIND as RETENTION_LATEST_BY_KIND,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_LATEST_BY_SOURCE as RETENTION_LATEST_BY_SOURCE,
)
from ardoq_sync.canonical.cleanse_tables import (
    RETENTION_LATEST_CLEAN as RETENTION_LATEST_CLEAN,
)
from ardoq_sync.canonical.cleanse_tables import (
    TOKEN_SOURCES as TOKEN_SOURCES,
)
from ardoq_sync.canonical.cleanse_tables import (
    batch_log_table as batch_log_table,
)
from ardoq_sync.canonical.cleanse_tables import (
    clean_table as clean_table,
)
from ardoq_sync.canonical.cleanse_tables import (
    expire_keeping_latest as expire_keeping_latest,
)
from ardoq_sync.canonical.cleanse_tables import (
    exposures_table as exposures_table,
)
from ardoq_sync.canonical.cleanse_tables import (
    latest_batches as latest_batches,
)
from ardoq_sync.canonical.cleanse_tables import (
    latest_source_batch_sql as latest_source_batch_sql,
)
from ardoq_sync.canonical.identity_tables import (
    CANONICAL_ENTITY_TABLE,
    CREATE_CANONICAL_ENTITY,
    CREATE_XREF,
    XREF_TABLE,
)
from ardoq_sync.canonical.layout import (
    SOURCE_TABLE_TOKENS,
    THREAT_INTEL_PROVIDERS,
    CanonicalSchemas,
    source_token,
)
from ardoq_sync.canonical.row_spool import RowSpool
from ardoq_sync.canonical.statements import (
    CreatedTables,
    affected_rows,
    evolve_table,
    quoted,
    validated_location,
)
from ardoq_sync.models import REGION_KEYS, C4Level
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.volume_files import OVERSIZE_FIELD
from ardoq_sync.sync.lifecycle import IDENTITY_KEYS, catalog_content_hash
from ardoq_sync.sync.unity_catalog import MAX_FIELD_LENGTH, MAX_PAYLOAD_BYTES
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import (
    MAX_REDACTION_DEPTH,
    redact_sensitive_fields,
    sanitize_for_log,
)
from ardoq_sync.utils.timeutils import utc_now

logger = logging.getLogger(__name__)

# The longest catalogue line DatabricksStore reads back. A larger payload is kept
# in Bronze and quarantine cut to this size, so one record cannot grow a table
# row or the driver's memory without bound.
MAX_RAW_PAYLOAD_BYTES = 1024 * 1024
MAX_FAILURE_DETAIL_LENGTH = 512

MALFORMED_RECORD = "MALFORMED_RECORD"
PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
MISSING_IDENTITY = "MISSING_IDENTITY"
INVALID_RECORD_ID = "INVALID_RECORD_ID"
SCHEMA_EXPECTATION_FAILED = "SCHEMA_EXPECTATION_FAILED"
FAILURE_REASONS: Tuple[str, ...] = (
    MALFORMED_RECORD,
    PAYLOAD_TOO_LARGE,
    MISSING_IDENTITY,
    INVALID_RECORD_ID,
    SCHEMA_EXPECTATION_FAILED,
    CONFLICTING_DUPLICATE,
)

# The record's identity, as catalogue items are identified (sync/lifecycle.py),
# falling back to its natural name. normalizedName comes last: it is a cleansed
# form, and the natural name is the one the source reported.
NAME_KEYS = ("name", "display_name", "displayName", "normalizedName")
TYPE_KEYS = ("resource_type", "type", "resourceType", "kind")
C4_LEVEL_KEYS = ("c4_level", "c4Level")
PARENT_KEYS = ("parent_id", "parentId", "parent")
# Tree nodes hold provider details, such as a resource's location, in extra_fields.
EXTRA_FIELDS_KEY = "extra_fields"

_C4_LEVELS = frozenset(level.value for level in C4Level)
# sync/unity_catalog.py new_run_id: the UTC start time first, so IDs sort by time.
_RUN_ID = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$")
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITESPACE = re.compile(r"\s+")


def validate_run_id(run_id: str) -> str:
    """Returns ``run_id`` when it has the sync's run ID form, or raises."""
    if type(run_id) is not str or not _RUN_ID.fullmatch(run_id):
        raise ValidationError("A canonical batch needs a sync run ID (YYYYMMDDThhmmssZ-<8 hex>).")
    return run_id


def _bounded(text: str, limit: int) -> Tuple[str, bool]:
    """``text`` cut to at most ``limit`` UTF-8 bytes, and whether it was cut."""
    encoded = text.encode("utf-8")
    if len(encoded) <= limit:
        return text, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True


def _standardised(text: str) -> str:
    """Compatibility-normalised, case-folded, with runs of whitespace as one space."""
    return _WHITESPACE.sub(" ", unicodedata.normalize("NFKC", text).casefold()).strip()


def _as_mapping(record: object) -> Optional[Dict[str, Any]]:
    """The record as a dict: a JSON object, or a dataclass such as ResourceNode."""
    if is_json_object(record):
        return dict(record)
    if dataclasses.is_dataclass(record) and not isinstance(record, type):
        try:
            return dataclasses.asdict(record)
        except (TypeError, ValueError):
            return None
    return None


def _deeper_than(value: object, limit: int) -> bool:
    """Whether ``value`` nests more than ``limit`` levels; a cycle always does. Level
    by level, so the walk stops after ``limit`` levels however the value is built."""
    level: List[object] = [value]
    for _ in range(limit + 1):
        below: List[object] = []
        for item in level:
            if is_json_object(item):
                below.extend(item.values())
            elif is_json_array(item) or isinstance(item, tuple):
                below.extend(cast(Iterable[object], item))
        if not below:
            return False
        level = below
    return True


def _serialised(record: object) -> Tuple[str, bool]:
    """The record's JSON with sorted keys, or a printable form when it has none."""
    try:
        return json.dumps(record, sort_keys=True, default=str), True
    except (TypeError, ValueError):
        return repr(record), False


class _FieldError(Exception):
    """A field that fails its schema expectation; never leaves this module."""

    def __init__(self, column: str) -> None:
        super().__init__(column)
        self.column = column


def _scalar(record: Mapping[str, Any], keys: Sequence[str], column: str) -> Optional[str]:
    """The first of ``keys`` that holds a value, as text. A value that is not text or
    a number fails ``column``'s expectation; empty text counts as no value."""
    for key in keys:
        value = record.get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise _FieldError(column)
        text = str(value)
        if text.strip():
            return text
    return None


def _identity(record: Mapping[str, Any]) -> Optional[str]:
    """The record's ID verbatim, else its natural name; None when it has neither."""
    for keys in (IDENTITY_KEYS, NAME_KEYS):
        for key in keys:
            value = record.get(key)
            if isinstance(value, str) and value:
                return value
            if isinstance(value, int) and not isinstance(value, bool):
                return str(value)
    return None


def _with_extra_fields(record: Mapping[str, Any]) -> Mapping[str, Any]:
    extra = record.get(EXTRA_FIELDS_KEY)
    return {**extra, **record} if is_json_object(extra) else record


def _cleansed_row(
    source_id: str,
    record_id: str,
    record: Mapping[str, Any],
    payload: str,
    run_id: str,
    ingested_at: str,
) -> Dict[str, Any]:
    """The typed Silver row for one record; raises _FieldError on a failed expectation."""
    natural_name = _scalar(record, NAME_KEYS, "natural_name")
    entity_type = _scalar(record, TYPE_KEYS, "entity_type")
    c4_level = _scalar(record, C4_LEVEL_KEYS, "c4_level")
    if c4_level is not None and c4_level not in _C4_LEVELS:
        raise _FieldError("c4_level")
    region = _scalar(_with_extra_fields(record), REGION_KEYS, "region")
    return {
        "source_system": source_id,
        "source_record_id": record_id,
        "natural_name": natural_name,
        "cleansed_name": _standardised(natural_name) if natural_name else None,
        "entity_type": _standardised(entity_type) if entity_type else None,
        "c4_level": c4_level,
        # "East US" and "eastus" are one Azure region; spaces carry no meaning.
        "region": _WHITESPACE.sub("", _standardised(region)) if region else None,
        "parent_source_record_id": _scalar(record, PARENT_KEYS, "parent_source_record_id"),
        "content_hash": catalog_content_hash(dict(record)),
        "attributes_json": payload,
        # No connector reports when a record changed, so this is when the platform
        # first saw its current content; the Silver MERGE keeps it while unchanged.
        "source_updated_at": ingested_at,
        "_ingest_batch_id": run_id,
    }


@dataclass
class PreparedBatch:
    """One source's records of one run, split into the rows of the three tables.
    The rows are on disk (``RowSpool``); ``close`` removes them."""

    bronze: RowSpool = field(default_factory=RowSpool)
    clean: RowSpool = field(default_factory=RowSpool)
    quarantine: RowSpool = field(default_factory=RowSpool)
    reasons: Dict[str, int] = field(default_factory=dict[str, int])

    def quarantined_by_reason(self) -> Dict[str, int]:
        return dict(self.reasons)

    def close(self) -> None:
        for spool in (self.bronze, self.clean, self.quarantine):
            spool.close()


class _Seen(NamedTuple):
    """What is remembered of a record ID while its source is read."""

    content_hash: str
    copies: int
    conflicting: bool


def prepare_batch(
    source_id: str, run_id: str, records: Iterable[object], ingested_at: datetime
) -> PreparedBatch:
    """Splits records into Bronze rows (every record), quarantine rows (every record
    that cannot be cleansed, with its reason) and one cleansed row per record ID.

    Records that repeat an ID with the same content collapse into one row. Records
    that repeat it with different content are all quarantined, because neither
    can be preferred without a rule, and the record's previous row is kept.
    """
    batch = PreparedBatch()
    stamp = ingested_at.isoformat()
    # Every cleansable record, in the order read, until its ID is known to be
    # held by one content only. In memory: one hash and a count for each ID.
    candidates = RowSpool()
    seen: Dict[str, _Seen] = {}

    def quarantine(
        record_id: Optional[str], reason: str, detail: str, raw: str, truncated: bool
    ) -> None:
        if reason not in FAILURE_REASONS:
            # The data quality views count by these reasons; one they do not know
            # would be counted nowhere.
            raise ValueError(f"{reason} is not a cleansing failure reason.")
        batch.reasons[reason] = batch.reasons.get(reason, 0) + 1
        batch.quarantine.append(
            {
                "run_id": run_id,
                "source_id": source_id,
                "raw_record_id": record_id,
                "failure_reason": reason,
                "failure_detail": detail[:MAX_FAILURE_DETAIL_LENGTH],
                "raw_payload": raw,
                "raw_payload_truncated": truncated,
                "quarantined_at": stamp,
            }
        )

    try:
        for record in records:
            mapping = _as_mapping(record)
            if mapping is not None:
                # Credentials never reach Bronze, quarantine or the cleansed table.
                mapping = redact_sensitive_fields(mapping)
            payload, serialisable = _serialised(
                redact_sensitive_fields(record) if mapping is None else mapping
            )
            raw, truncated = _bounded(payload, MAX_RAW_PAYLOAD_BYTES)
            record_id = _identity(mapping) if mapping is not None else None
            batch.bronze.append(
                {
                    "source_id": source_id,
                    "raw_record_id": record_id,
                    "raw_payload": raw,
                    "raw_payload_truncated": truncated,
                    "_ingest_batch_id": run_id,
                    "_ingested_at": stamp,
                }
            )
            size = len(payload.encode("utf-8"))
            if mapping is not None and _deeper_than(mapping, MAX_REDACTION_DEPTH):
                # Below that depth nothing was checked for credentials, so nothing is kept.
                detail = f"nested deeper than {MAX_REDACTION_DEPTH} levels"
                quarantine(record_id, MALFORMED_RECORD, detail, raw, truncated)
            elif mapping is None or not serialisable:
                detail = "not a JSON object" if mapping is None else "not serialisable as JSON"
                quarantine(record_id, MALFORMED_RECORD, detail, raw, truncated)
            elif size > MAX_PAYLOAD_BYTES:
                quarantine(record_id, PAYLOAD_TOO_LARGE, f"{size} bytes", raw, truncated)
            elif OVERSIZE_FIELD in mapping:
                # Staged as a marker: the record was too long for a staged line.
                detail = f"{mapping[OVERSIZE_FIELD]} characters when staged"
                quarantine(record_id, PAYLOAD_TOO_LARGE, detail, raw, truncated)
            elif record_id is None:
                quarantine(None, MISSING_IDENTITY, "no ID or name", raw, truncated)
            elif len(record_id) > MAX_FIELD_LENGTH or _CONTROL_CHARACTERS.search(record_id):
                quarantine(
                    record_id,
                    INVALID_RECORD_ID,
                    f"over {MAX_FIELD_LENGTH} characters or holds a control character",
                    raw,
                    truncated,
                )
            else:
                try:
                    row = _cleansed_row(source_id, record_id, mapping, payload, run_id, stamp)
                except _FieldError as error:
                    quarantine(record_id, SCHEMA_EXPECTATION_FAILED, error.column, raw, truncated)
                    continue
                candidates.append({"row": row, "raw": raw, "truncated": truncated})
                earlier = seen.get(record_id)
                seen[record_id] = (
                    _Seen(row["content_hash"], 1, False)
                    if earlier is None
                    else _Seen(
                        earlier.content_hash,
                        earlier.copies + 1,
                        earlier.conflicting or earlier.content_hash != row["content_hash"],
                    )
                )
        written: Set[str] = set()
        for candidate in candidates:
            row = candidate["row"]
            record_id = row["source_record_id"]
            known = seen[record_id]
            if known.conflicting:
                quarantine(
                    record_id,
                    CONFLICTING_DUPLICATE,
                    f"{known.copies} records share this ID",
                    candidate["raw"],
                    candidate["truncated"],
                )
            elif record_id not in written:
                written.add(record_id)
                batch.clean.append(row)
    except BaseException:
        # The caller never sees the batch, so its files are closed here.
        batch.close()
        raise
    finally:
        candidates.close()
    return batch


class TableNames(NamedTuple):
    bronze: str
    clean: str
    quarantine: str


def _exposure_text(value: object) -> Optional[str]:
    if not isinstance(value, str) or not value:
        return None
    return value[:MAX_FIELD_LENGTH]


def prepare_exposures(
    source_id: str, run_id: str, exposures: Iterable[object]
) -> Tuple[List[Dict[str, Any]], int]:
    """One row per (component, provider, intelligence key), and how many entries were
    left out because they name no component or key, or an unknown provider.

    Exposures are what threat-intelligence enrichment derived from the source's
    records, not records of the source, so an unusable one is counted and audited
    rather than quarantined.
    """
    rows: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    skipped = 0
    for exposure in exposures:
        if not is_json_object(exposure):
            skipped += 1
            continue
        row: Dict[str, Any] = {"source_system": source_id, "_ingest_batch_id": run_id}
        row.update({name: _exposure_text(exposure.get(name)) for name in EXPOSURE_FIELDS})
        if (
            not row["source_record_id"]
            or not row["intel_key"]
            or row["provider"] not in THREAT_INTEL_PROVIDERS
        ):
            skipped += 1
            continue
        rows[(row["source_record_id"], row["provider"], row["intel_key"])] = row
    return [rows[key] for key in sorted(rows)], skipped


@dataclass
class IngestResult:
    source_id: str
    run_id: str
    records: int = 0
    cleansed: int = 0
    quarantined: int = 0
    bronze_appended: bool = False
    failed_stage: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


class BronzeSilverIngestor:
    """Appends a source's records to Bronze, quarantines what cannot be cleansed,
    and merges the rest into the source's cleansed Silver table."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schemas: CanonicalSchemas,
        clock: Callable[[], datetime] = utc_now,
        created: Optional[CreatedTables] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.BronzeSilverIngestor")
        self._audit = AuditLogger("BronzeSilverIngestor")
        self.catalog, self.schemas = validated_location(catalog, schemas, store)
        self._client = client
        self._created = created or CreatedTables()
        self._store = store
        self._clock = clock
        self._ready: Set[str] = set()
        self._shared_ready = False
        self._exposures_ready = False

    def tables(self, source_id: str) -> TableNames:
        """The three tables a source's records reach, as quoted names."""
        token = source_token(source_id)
        return TableNames(
            bronze=quoted(self.catalog, self.schemas.bronze, f"{token}_raw"),
            clean=clean_table(self.catalog, self.schemas, token),
            quarantine=quoted(self.catalog, self.schemas.silver_cleansed, QUARANTINE_TABLE),
        )

    def ingest(self, source_id: str, run_id: str, records: Iterable[object]) -> IngestResult:
        """Writes one run's records of one source. Never raises for warehouse,
        storage or validation errors: they are logged, audited and returned."""
        result = IngestResult(source_id=source_id, run_id=run_id)
        stage = "validate"
        batch_key: Optional[str] = None
        batch: Optional[PreparedBatch] = None
        try:
            token = source_token(source_id)
            tables = self.tables(source_id)
            validate_run_id(run_id)
            stage = "prepare"
            batch = prepare_batch(source_id, run_id, records, self._clock())
            stage = "setup"
            self._ensure_tables(token, tables)
            # Not the run ID itself: the catalogue publisher removes publish/<run ID>/.
            batch_key = f"canonical-{token}-{run_id}"
            stage = "bronze"
            bronze_path = self._append_bronze(tables.bronze, run_id, batch_key, batch, result)
            stage = "quarantine"
            self._replace_quarantine(tables.quarantine, source_id, run_id, batch_key, batch)
            stage = "silver"
            self._merge_clean(tables.clean, batch_key, bronze_path, batch)
            if batch.quarantine:
                stage = "presence"
                self._client.execute(
                    CLEAN_KEEP_PRESENT,
                    {
                        "clean": tables.clean,
                        "quarantine": tables.quarantine,
                        "run_id": run_id,
                        "source_id": source_id,
                    },
                )
            stage = "watermark"
            self._client.execute(
                BATCH_LOGGED,
                {
                    "table": batch_log_table(self.catalog, self.schemas),
                    "kind": KIND_RECORDS,
                    "source_system": source_id,
                    "run_id": run_id,
                    "row_count": str(len(batch.clean)),
                    "ingested_at": self._clock().isoformat(),
                },
            )
            self._report(result, batch)
        except IntegrationError as error:
            self._log.error(
                "Canonical ingest of %s for run %s failed at %s: %s",
                sanitize_for_log(source_id, 64),
                sanitize_for_log(run_id, 64),
                stage,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.ingest.failure",
                source=source_id,
                run_id=run_id,
                stage=stage,
                reason=type(error).__name__,
            )
            result.failed_stage = stage
            return result
        finally:
            if batch_key is not None:
                self._store.remove_publish_batch(batch_key)
            if batch is not None:
                batch.close()
        return result

    def ingest_exposures(
        self, source_id: str, run_id: str, exposures: Iterable[object]
    ) -> IngestResult:
        """Replaces one run's exposures of one source in ``exposures_clean``. Never
        raises for warehouse, storage or validation errors."""
        result = IngestResult(source_id=source_id, run_id=run_id)
        stage = "validate"
        batch_key: Optional[str] = None
        skipped = 0
        try:
            token = source_token(source_id)
            validate_run_id(run_id)
            table = exposures_table(self.catalog, self.schemas)
            stage = "prepare"
            rows, skipped = prepare_exposures(source_id, run_id, exposures)
            stage = "setup"
            log = batch_log_table(self.catalog, self.schemas)
            self._created.create(self._client, CREATE_EXPOSURES, table)
            self._created.create(self._client, CREATE_BATCH_LOG, log)
            if not self._exposures_ready:
                evolve_table(
                    self._client,
                    self.catalog,
                    self.schemas.silver_cleansed,
                    EXPOSURES_TABLE,
                    NULLABLE_EXPOSURE_COLUMNS,
                )
                self._exposures_ready = True
            stage = "exposures"
            params = {"table": table, "run_id": run_id, "source_system": source_id}
            if rows:
                batch_key = f"canonical-exposures-{token}-{run_id}"
                path = self._store.write_publish_batch(batch_key, "exposures", rows)
                self._client.execute(EXPOSURES_REPLACE, {**params, "path": path})
            else:
                self._client.execute(EXPOSURES_CLEAR, params)
            self._client.execute(
                BATCH_LOGGED,
                {
                    "table": log,
                    "kind": KIND_EXPOSURES,
                    "source_system": source_id,
                    "run_id": run_id,
                    "row_count": str(len(rows)),
                    "ingested_at": self._clock().isoformat(),
                },
            )
        except IntegrationError as error:
            self._log.error(
                "Canonical exposures of %s for run %s failed at %s: %s",
                sanitize_for_log(source_id, 64),
                sanitize_for_log(run_id, 64),
                stage,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.exposures.failure",
                source=source_id,
                run_id=run_id,
                stage=stage,
                reason=type(error).__name__,
            )
            result.failed_stage = stage
            return result
        finally:
            if batch_key is not None:
                self._store.remove_publish_batch(batch_key)
        result.records = len(rows)
        self._audit.log(
            "canonical.exposures.success",
            source=source_id,
            run_id=run_id,
            exposures=len(rows),
            skipped=skipped,
        )
        return result

    def apply_retention(self) -> Dict[str, int]:
        """Deletes expired Bronze, quarantine, cleansed and exposure rows older than
        RETENTION_DAYS and audits each table; active crosswalk records and each
        source's newest batch are preserved. A table whose retention fails is logged
        and audited and the others still run. Returns deleted rows per table, for
        the tables whose delete answered a count."""
        cutoff = (self._clock() - timedelta(days=RETENTION_DAYS)).strftime("%Y%m%dT%H%M%SZ")
        log_tbl = batch_log_table(self.catalog, self.schemas)
        xref_tbl = quoted(self.catalog, self.schemas.silver_canonical, XREF_TABLE)
        canonical_tbl = quoted(self.catalog, self.schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
        for stmt, tbl in (
            (CREATE_BATCH_LOG, log_tbl),
            (CREATE_XREF, xref_tbl),
            (CREATE_CANONICAL_ENTITY, canonical_tbl),
        ):
            self._created.create(self._client, stmt, tbl)

        def by_cutoff(delete: str) -> Callable[[str], Optional[int]]:
            return lambda table: affected_rows(
                self._client.execute(delete, {"table": table, "cutoff": cutoff})
            )

        def cleansed(source_system: str) -> Callable[[str], Optional[int]]:
            def expire(table: str) -> Optional[int]:
                latest = self._client.execute(
                    RETENTION_LATEST_CLEAN,
                    {"table": table, "batch_log": log_tbl, "source_system": source_system},
                )
                if not latest or not latest[0] or latest[0][0] is None:
                    return 0
                params = {
                    "table": table,
                    "cutoff": cutoff,
                    "latest": str(latest[0][0]),
                    "xref": xref_tbl,
                    "canonical": canonical_tbl,
                }
                return affected_rows(self._client.execute(RETENTION_DELETE_CLEAN, params))

            return expire

        def keeping_latest(latest: str) -> Callable[[str], Optional[int]]:
            return lambda table: expire_keeping_latest(self._client, table, cutoff, latest)

        targets: List[Tuple[str, str, Callable[[str], Optional[int]]]] = [
            *(
                (
                    CREATE_BRONZE,
                    quoted(self.catalog, self.schemas.bronze, f"{token}_raw"),
                    by_cutoff(RETENTION_DELETE_BY_BATCH),
                )
                for token in SOURCE_TABLE_TOKENS.values()
            ),
            (
                CREATE_QUARANTINE,
                quoted(self.catalog, self.schemas.silver_cleansed, QUARANTINE_TABLE),
                by_cutoff(RETENTION_DELETE_BY_RUN),
            ),
            *(
                (
                    CREATE_CLEAN,
                    clean_table(self.catalog, self.schemas, token),
                    cleansed(TOKEN_SOURCES[token]),
                )
                for token in SOURCE_TABLE_TOKENS.values()
            ),
            (
                CREATE_EXPOSURES,
                exposures_table(self.catalog, self.schemas),
                keeping_latest(RETENTION_LATEST_BY_SOURCE),
            ),
            (CREATE_BATCH_LOG, log_tbl, keeping_latest(RETENTION_LATEST_BY_KIND)),
        ]
        deleted: Dict[str, int] = {}
        for create, table, expire in targets:
            try:
                self._created.create(self._client, create, table)
                expired = expire(table)
            except IntegrationError as error:
                self._log.error(
                    "Retention of %s failed: %s",
                    sanitize_for_log(table, 256),
                    sanitize_for_log(error),
                )
                self._audit.log(
                    "canonical.cleanse.retention_failure",
                    table=table,
                    reason=type(error).__name__,
                )
                continue
            if expired is None or expired:
                # No count means the warehouse did not answer one: the delete ran.
                if expired:
                    deleted[table] = expired
                self._audit.log(
                    "canonical.cleanse.retention", table=table, rows=expired, cutoff=cutoff
                )
        return deleted

    def _ensure_tables(self, token: str, tables: TableNames) -> None:
        if tables.bronze in self._ready:
            return
        for statement, table in (
            (CREATE_BRONZE, tables.bronze),
            (CREATE_CLEAN, tables.clean),
            (CREATE_QUARANTINE, tables.quarantine),
        ):
            self._created.create(self._client, statement, table)
        evolve_table(
            self._client, self.catalog, self.schemas.bronze, f"{token}_raw", NULLABLE_BRONZE_COLUMNS
        )
        evolve_table(
            self._client,
            self.catalog,
            self.schemas.silver_cleansed,
            f"{token}_clean",
            NULLABLE_CLEAN_COLUMNS,
        )
        if not self._shared_ready:
            self._created.create(
                self._client, CREATE_BATCH_LOG, batch_log_table(self.catalog, self.schemas)
            )
            evolve_table(
                self._client,
                self.catalog,
                self.schemas.silver_cleansed,
                QUARANTINE_TABLE,
                NULLABLE_QUARANTINE_COLUMNS,
            )
            self._shared_ready = True
        self._ready.add(tables.bronze)

    def _append_bronze(
        self,
        table: str,
        run_id: str,
        batch_key: str,
        batch: PreparedBatch,
        result: IngestResult,
    ) -> Optional[str]:
        """Appends the batch unless Bronze already holds this run; returns the path
        the cleansed rows name as their source file."""
        if not batch.bronze:
            return None
        # The batch key is the same on every attempt, so the path matches the rows
        # an earlier attempt appended.
        path = self._store.write_publish_batch(batch_key, "bronze", batch.bronze)
        if self._client.execute(BRONZE_BATCH_SEEN, {"table": table, "run_id": run_id}):
            self._log.info("Bronze already holds run %s; not appended again.", run_id)
            return path
        self._client.execute(BRONZE_APPEND, {"table": table, "path": path})
        result.bronze_appended = True
        return path

    def _replace_quarantine(
        self, table: str, source_id: str, run_id: str, batch_key: str, batch: PreparedBatch
    ) -> None:
        params = {"table": table, "run_id": run_id, "source_id": source_id}
        if not batch.quarantine:
            self._client.execute(QUARANTINE_CLEAR, params)
            return
        path = self._store.write_publish_batch(batch_key, "quarantine", batch.quarantine)
        self._client.execute(QUARANTINE_REPLACE, {**params, "path": path})

    def _merge_clean(
        self, table: str, batch_key: str, bronze_path: Optional[str], batch: PreparedBatch
    ) -> None:
        if not batch.clean or bronze_path is None:
            return
        path = self._store.write_publish_batch(batch_key, "clean", batch.clean)
        self._client.execute(
            CLEAN_MERGE, {"table": table, "path": path, "source_file_path": bronze_path}
        )

    def _report(self, result: IngestResult, batch: PreparedBatch) -> None:
        result.records = len(batch.bronze)
        result.cleansed = len(batch.clean)
        result.quarantined = len(batch.quarantine)
        by_reason = sorted(batch.quarantined_by_reason().items())
        if by_reason:
            self._audit.log(
                "canonical.cleanse.quarantined",
                source=result.source_id,
                run_id=result.run_id,
                records=result.quarantined,
                reasons=",".join(f"{reason}={count}" for reason, count in by_reason),
            )
        self._audit.log(
            "canonical.ingest.success",
            source=result.source_id,
            run_id=result.run_id,
            records=result.records,
            cleansed=result.cleansed,
            quarantined=result.quarantined,
            bronze_appended=result.bronze_appended,
        )
        self._log.info(
            "Canonical ingest of %s for run %s: %d records, %d cleansed, %d quarantined.",
            sanitize_for_log(result.source_id, 64),
            result.run_id,
            result.records,
            result.cleansed,
            result.quarantined,
        )
