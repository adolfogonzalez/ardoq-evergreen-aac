"""FinOps in the canonical model: TBM cost records from Apptio or Cloudability, read
through ServiceNow (ADR 0023).

The sync stages a source's cost rows beside its records as ``<token>-finops``.

Task 1 (``FinOpsIngestor``) checks each row and replaces the run's rows of the
source in ``<silver_cleansed>.finops_costs_clean``. A row that fails a check is
quarantined in ``quarantine_items`` under the source name with ``-finops``
appended, with an explicit reason: ``INVALID_FISCAL_PERIOD``,
``INVALID_CURRENCY``, ``INVALID_AMOUNT``, ``INVALID_COVERAGE``,
``INVALID_TBM_TAXONOMY`` (a sub-tower without a tower, a sub-pool without a pool,
or a control character), ``INVALID_DOG_TAG``, or those cleansing gives any record.
TBM names differ between taxonomy versions, so only their structure is checked.
Rows are kept 35 days, as Bronze is.

Task 5 upserts ``<gold>.fact_entity_finops_costs`` from the latest batch of each
source, one row per cost record. A row is allocated to the entity of its
ServiceNow CI, else of the cloud resource it names, else of the Business
Application or Technology Product its dog-tag names. A row none of them finds
is kept, unallocated, with no entity: unallocated spend is a finding, not noise.
The fact keeps the entity it first named, and its current one is reconciled
through the merge redirects as the other facts are. Rows are kept 400 days after
a run last reported them. ``vw_fact_entity_finops_current`` resolves the entity
when queried, in plain ANSI SQL.
"""

import json
import logging
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from ardoq_sync.architecture.drift import PROVIDER_ID_FIELDS
from ardoq_sync.canonical.bronze_silver import (
    BATCH_LOGGED,
    CONFLICTING_DUPLICATE,
    CREATE_BATCH_LOG,
    CREATE_QUARANTINE,
    INVALID_RECORD_ID,
    KIND_FINOPS,
    KIND_RECORDS,
    MALFORMED_RECORD,
    MAX_FAILURE_DETAIL_LENGTH,
    MISSING_IDENTITY,
    QUARANTINE_CLEAR,
    QUARANTINE_REPLACE,
    QUARANTINE_TABLE,
    RETENTION_DAYS,
    SCHEMA_EXPECTATION_FAILED,
    TOKEN_SOURCES,
    IngestResult,
    batch_log_table,
    expire_keeping_latest,
    latest_batches,
    latest_source_batch_sql,
    validate_run_id,
)
from ardoq_sync.canonical.cleanse_tables import NULLABLE_QUARANTINE_COLUMNS
from ardoq_sync.canonical.dog_tags import APM, TRMP
from ardoq_sync.canonical.identity_keys import arn_tail_sql
from ardoq_sync.canonical.identity_resolution import HISTORY_TABLE, XREF_TABLE
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas, source_token
from ardoq_sync.canonical.redirects import REDIRECTS, TOUCHED, redirects
from ardoq_sync.canonical.relationships import SERVICENOW, dog_tag_owners
from ardoq_sync.canonical.statements import (
    COLUMN_COMMENTS,
    Columns,
    CreatedTables,
    changed_condition,
    column_list,
    create_table,
    evolve_table,
    quoted,
    read_files_select,
    validated_location,
)
from ardoq_sync.canonical.survivorship import CANONICAL_ENTITY_TABLE
from ardoq_sync.connectors.servicenow_records import (
    DERIVED_COST_PREFIXES,
    FISCAL_PERIOD,
    record_node_id,
    runtime_binding,
)
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Semantics, semantics_for
from ardoq_sync.sync.lifecycle import catalog_content_hash
from ardoq_sync.utils.dog_tag import APM_PATTERN, TRMP_PATTERN
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.numbers import is_ascii_number
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

FINOPS_SUFFIX = "-finops"
FINOPS_TABLE = "finops_costs_clean"
FINOPS_FACT_TABLE = "fact_entity_finops_costs"
VIEW_FINOPS_CURRENT = "vw_fact_entity_finops_current"

INVALID_FISCAL_PERIOD = "INVALID_FISCAL_PERIOD"
INVALID_CURRENCY = "INVALID_CURRENCY"
INVALID_AMOUNT = "INVALID_AMOUNT"
INVALID_COVERAGE = "INVALID_COVERAGE"
INVALID_TBM_TAXONOMY = "INVALID_TBM_TAXONOMY"
INVALID_DOG_TAG = "INVALID_DOG_TAG"
FINOPS_FAILURE_REASONS: Tuple[str, ...] = (
    MALFORMED_RECORD,
    MISSING_IDENTITY,
    INVALID_RECORD_ID,
    SCHEMA_EXPECTATION_FAILED,
    INVALID_FISCAL_PERIOD,
    INVALID_CURRENCY,
    INVALID_AMOUNT,
    INVALID_COVERAGE,
    INVALID_TBM_TAXONOMY,
    INVALID_DOG_TAG,
    CONFLICTING_DUPLICATE,
)

CONFIGURATION_ITEM = "CONFIGURATION_ITEM"
CLOUD_RESOURCE = "CLOUD_RESOURCE"
DOG_TAG_APM = "DOG_TAG_APM"
DOG_TAG_TRMP = "DOG_TAG_TRMP"
UNALLOCATED = "UNALLOCATED"

AMOUNT = "DECIMAL(19,4)"
AMOUNT_QUANTUM = Decimal("0.0001")
# DECIMAL(19,4) holds 15 digits before the point.
MAX_AMOUNT = Decimal(10) ** 15
MAX_TEXT_LENGTH = 256
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f]")

TEXT_FIELDS: Tuple[str, ...] = (
    "fiscal_period",
    "source_platform",
    "tbm_cost_pool",
    "tbm_cost_sub_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "tbm_service_category",
    "cost_center",
    "business_unit",
    "currency_code",
)
AMOUNT_FIELDS: Tuple[str, ...] = (
    "actual_cost",
    "budget_cost",
    "forecast_cost",
    "rightsizing_savings_opportunity",
)
COVERAGE_FIELD = "commitment_coverage_pct"
_TBM_FIELDS = ("tbm_cost_pool", "tbm_cost_sub_pool", "tbm_tower", "tbm_sub_tower")
_KEY_FIELDS = ("dog_tag_apm", "dog_tag_trmp", "ci_sys_id", "cloud_resource_id")

# Shared by the Silver table, its batch file and the Gold fact.
COST_COLUMNS: Columns = (
    *((name, "STRING") for name in TEXT_FIELDS),
    *((name, AMOUNT) for name in AMOUNT_FIELDS),
    (COVERAGE_FIELD, "DOUBLE"),
    ("dog_tag_apm", "STRING"),
    ("dog_tag_trmp", "STRING"),
)
FINOPS_CLEAN_COLUMNS: Columns = (
    ("source_system", "STRING"),
    ("cost_record_id", "STRING"),
    *COST_COLUMNS,
    # The ServiceNow record ID of the row's CI, and the "provider|id" of its cloud
    # resource, as the canonical model keys them.
    ("ci_record_id", "STRING"),
    ("cloud_resource_key", "STRING"),
    ("content_hash", "STRING"),
    ("_ingest_batch_id", "STRING"),
    ("_source_file_path", "STRING"),
)
_NOT_NULL = frozenset(
    {
        "source_system",
        "cost_record_id",
        "currency_code",
        "actual_cost",
        "_ingest_batch_id",
        "_source_file_path",
    }
)
CREATE_FINOPS_CLEAN = create_table(FINOPS_CLEAN_COLUMNS, _NOT_NULL)
_NULLABLE_FINOPS_CLEAN: Columns = tuple(c for c in FINOPS_CLEAN_COLUMNS if c[0] not in _NOT_NULL)
# One source's rows of one run replace whatever an earlier attempt wrote for it.
FINOPS_REPLACE = (
    "INSERT INTO IDENTIFIER(:table) BY NAME "
    "REPLACE WHERE _ingest_batch_id = :run_id AND source_system = :source_system "
    + read_files_select(FINOPS_CLEAN_COLUMNS, {"_source_file_path": "path"})
)
FINOPS_CLEAR = (
    "DELETE FROM IDENTIFIER(:table) WHERE _ingest_batch_id = :run_id "
    "AND source_system = :source_system"
)


def finops_table(catalog: str, schemas: CanonicalSchemas) -> str:
    return quoted(catalog, schemas.silver_cleansed, FINOPS_TABLE)


# --- Task 1: checks ------------------------------------------------------------


class _Rejected(Exception):
    """A row that fails a check; never leaves this module."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _text(row: Mapping[str, Any], name: str) -> Optional[str]:
    value = row.get(name)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise _Rejected(SCHEMA_EXPECTATION_FAILED, name)
    text = str(value).strip()
    if len(text) > MAX_TEXT_LENGTH:
        raise _Rejected(SCHEMA_EXPECTATION_FAILED, name)
    return text or None


def _amount(row: Mapping[str, Any], name: str, required: bool = False) -> Optional[str]:
    """The amount as exact fixed-point text with four decimals, as DECIMAL(19,4) holds
    it: a binary float loses cents above 2^40, and the bound is checked after
    rounding, which can carry an amount just below 10^15 up to it."""
    text = _text(row, name)
    if text is None:
        if required:
            raise _Rejected(INVALID_AMOUNT, f"{name} is missing")
        return None
    try:
        if not is_ascii_number(text):
            raise InvalidOperation
        number = Decimal(text)
        rounded = number.quantize(AMOUNT_QUANTUM) if number.is_finite() else number
    except InvalidOperation:
        raise _Rejected(INVALID_AMOUNT, f"{name} is not a number") from None
    if not rounded.is_finite() or abs(rounded) >= MAX_AMOUNT:
        raise _Rejected(INVALID_AMOUNT, f"{name} is not a finite amount below 10^15")
    return format(rounded, "f")


def _coverage(row: Mapping[str, Any]) -> Optional[float]:
    text = _text(row, COVERAGE_FIELD)
    if text is None:
        return None
    if not is_ascii_number(text):
        raise _Rejected(INVALID_COVERAGE, "not a number")
    number = float(text)
    if not math.isfinite(number) or not 0 <= number <= 100:
        raise _Rejected(INVALID_COVERAGE, "not a percentage from 0 to 100")
    return number


def _dog_tag(row: Mapping[str, Any], name: str, pattern: "re.Pattern[str]") -> Optional[str]:
    text = _text(row, name)
    if text is None:
        return None
    key = text.upper()
    if not pattern.match(key):
        raise _Rejected(INVALID_DOG_TAG, name)
    return key


def _taxonomy(fields: Mapping[str, Optional[str]]) -> None:
    """TBM names differ between taxonomy versions, so only their shape is checked."""
    for name in _TBM_FIELDS:
        value = fields.get(name)
        if value is not None and _CONTROL_CHARACTERS.search(value):
            raise _Rejected(INVALID_TBM_TAXONOMY, f"{name} holds a control character")
    if fields.get("tbm_sub_tower") and not fields.get("tbm_tower"):
        raise _Rejected(INVALID_TBM_TAXONOMY, "a sub-tower without a tower")
    if fields.get("tbm_cost_sub_pool") and not fields.get("tbm_cost_pool"):
        raise _Rejected(INVALID_TBM_TAXONOMY, "a cost sub-pool without a cost pool")


def _clean_row(source_id: str, record_id: str, row: Mapping[str, Any]) -> Dict[str, Any]:
    texts = {name: _text(row, name) for name in TEXT_FIELDS}
    for name in _KEY_FIELDS:
        _text(row, name)
    period = texts["fiscal_period"]
    if period is None or not FISCAL_PERIOD.match(period):
        raise _Rejected(INVALID_FISCAL_PERIOD, "not YYYY-MM, YYYY-Qn or FYYYYY-Pnn")
    currency = (texts["currency_code"] or "").upper()
    if not _CURRENCY.match(currency):
        raise _Rejected(INVALID_CURRENCY, "not a three-letter ISO 4217 code")
    texts["currency_code"] = currency
    amounts = {name: _amount(row, name, name == "actual_cost") for name in AMOUNT_FIELDS}
    coverage = _coverage(row)
    _taxonomy(texts)
    apm = _dog_tag(row, "dog_tag_apm", APM_PATTERN)
    trmp = _dog_tag(row, "dog_tag_trmp", TRMP_PATTERN)
    ci = _text(row, "ci_sys_id")
    binding = runtime_binding(_text(row, "cloud_resource_id"))
    cleansed: Dict[str, Any] = {
        "source_system": source_id,
        "cost_record_id": record_id,
        **texts,
        **amounts,
        COVERAGE_FIELD: coverage,
        "dog_tag_apm": apm,
        "dog_tag_trmp": trmp,
        "ci_record_id": record_node_id(ci) if ci else None,
        "cloud_resource_key": f"{binding[0]}|{binding[1].lower()}" if binding else None,
    }
    cleansed["content_hash"] = catalog_content_hash(dict(cleansed))
    return cleansed


@dataclass
class FinOpsBatch:
    """One source's cost rows of one run: those cleansed and those set aside."""

    clean: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    quarantine: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])


def prepare_finops(
    source_id: str, run_id: str, rows: Iterable[object], quarantined_at: datetime
) -> FinOpsBatch:
    """Each row checked: cleansed once per record ID, or quarantined with its reason.
    Rows that repeat an ID with different content are all quarantined."""
    batch = FinOpsBatch()
    stamp = quarantined_at.isoformat()
    candidates: Dict[str, List[Tuple[Dict[str, Any], str]]] = {}

    def quarantine(record_id: Optional[str], reason: str, detail: str, raw: str) -> None:
        if reason not in FINOPS_FAILURE_REASONS:
            raise ValueError(f"{reason} is not a cost record failure reason.")
        batch.quarantine.append(
            {
                "run_id": run_id,
                "source_id": f"{source_id}{FINOPS_SUFFIX}",
                "raw_record_id": record_id,
                "failure_reason": reason,
                "failure_detail": detail[:MAX_FAILURE_DETAIL_LENGTH],
                "raw_payload": raw,
                "raw_payload_truncated": False,
                "quarantined_at": stamp,
            }
        )

    for row in rows:
        raw = json.dumps(row, sort_keys=True, default=str)[: MAX_TEXT_LENGTH * 32]
        if not is_json_object(row):
            quarantine(None, MALFORMED_RECORD, "not a JSON object", raw)
            continue
        record_id = row.get("record_id")
        if not isinstance(record_id, str) or not record_id.strip():
            quarantine(None, MISSING_IDENTITY, "no record_id", raw)
            continue
        if len(record_id) > MAX_TEXT_LENGTH or _CONTROL_CHARACTERS.search(record_id):
            quarantine(record_id, INVALID_RECORD_ID, "too long or holds a control character", raw)
            continue
        try:
            cleansed = _clean_row(source_id, record_id, row)
        except _Rejected as rejected:
            quarantine(record_id, rejected.reason, rejected.detail, raw)
            continue
        candidates.setdefault(record_id, []).append((cleansed, raw))
    for record_id in sorted(candidates):
        copies = candidates[record_id]
        if len({copy["content_hash"] for copy, _ in copies}) == 1:
            batch.clean.append({**copies[0][0], "_ingest_batch_id": run_id})
            continue
        for _, raw in copies:
            quarantine(record_id, CONFLICTING_DUPLICATE, f"{len(copies)} rows share this ID", raw)
    return batch


class FinOpsIngestor:
    """Task 1 for cost rows: checks them, quarantines what fails, replaces the run's
    rows of the source in ``finops_costs_clean``, and applies its retention."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schemas: CanonicalSchemas,
        clock: Callable[[], datetime] = utc_now,
        created: Optional[CreatedTables] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.FinOpsIngestor")
        self._audit = AuditLogger("FinOpsIngestor")
        self.catalog, self.schemas = validated_location(catalog, schemas, store)
        self._client = client
        self._created = created or CreatedTables()
        self._store = store
        self._clock = clock
        self._ready = False

    def ingest(self, source_id: str, run_id: str, rows: Iterable[object]) -> IngestResult:
        """Writes one run's cost rows of one source. Never raises for warehouse,
        storage or validation errors: they are logged, audited and returned."""
        result = IngestResult(source_id=source_id, run_id=run_id)
        stage = "validate"
        batch_key: Optional[str] = None
        try:
            token = source_token(source_id)
            validate_run_id(run_id)
            table = finops_table(self.catalog, self.schemas)
            quarantine = quoted(self.catalog, self.schemas.silver_cleansed, QUARANTINE_TABLE)
            stage = "prepare"
            batch = prepare_finops(source_id, run_id, rows, self._clock())
            stage = "setup"
            log = batch_log_table(self.catalog, self.schemas)
            self._created.create(self._client, CREATE_FINOPS_CLEAN, table)
            self._created.create(self._client, CREATE_QUARANTINE, quarantine)
            self._created.create(self._client, CREATE_BATCH_LOG, log)
            if not self._ready:
                evolve_table(
                    self._client,
                    self.catalog,
                    self.schemas.silver_cleansed,
                    FINOPS_TABLE,
                    _NULLABLE_FINOPS_CLEAN,
                )
                evolve_table(
                    self._client,
                    self.catalog,
                    self.schemas.silver_cleansed,
                    QUARANTINE_TABLE,
                    NULLABLE_QUARANTINE_COLUMNS,
                )
                self._ready = True
            batch_key = f"canonical-finops-{token}-{run_id}"
            stage = "quarantine"
            self._replace_quarantine(quarantine, source_id, run_id, batch_key, batch)
            stage = "finops"
            params = {"table": table, "run_id": run_id, "source_system": source_id}
            if batch.clean:
                path = self._store.write_publish_batch(batch_key, "finops", batch.clean)
                self._client.execute(FINOPS_REPLACE, {**params, "path": path})
            else:
                self._client.execute(FINOPS_CLEAR, params)
            self._client.execute(
                BATCH_LOGGED,
                {
                    "table": log,
                    "kind": KIND_FINOPS,
                    "source_system": source_id,
                    "run_id": run_id,
                    "row_count": str(len(batch.clean)),
                    "ingested_at": self._clock().isoformat(),
                },
            )
        except IntegrationError as error:
            self._log.error(
                "Canonical FinOps rows of %s for run %s failed at %s: %s",
                sanitize_for_log(source_id, 64),
                sanitize_for_log(run_id, 64),
                stage,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.finops.failure",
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
        self._report(result, batch)
        return result

    def _replace_quarantine(
        self, table: str, source_id: str, run_id: str, batch_key: str, batch: FinOpsBatch
    ) -> None:
        params = {"table": table, "run_id": run_id, "source_id": f"{source_id}{FINOPS_SUFFIX}"}
        if not batch.quarantine:
            self._client.execute(QUARANTINE_CLEAR, params)
            return
        path = self._store.write_publish_batch(batch_key, "finops-quarantine", batch.quarantine)
        self._client.execute(QUARANTINE_REPLACE, {**params, "path": path})

    def _report(self, result: IngestResult, batch: FinOpsBatch) -> None:
        result.records = len(batch.clean) + len(batch.quarantine)
        result.cleansed = len(batch.clean)
        result.quarantined = len(batch.quarantine)
        reasons: Dict[str, int] = {}
        for row in batch.quarantine:
            reasons[row["failure_reason"]] = reasons.get(row["failure_reason"], 0) + 1
        self._audit.log(
            "canonical.finops.success",
            source=result.source_id,
            run_id=result.run_id,
            cleansed=result.cleansed,
            quarantined=result.quarantined,
            reasons=",".join(f"{reason}={count}" for reason, count in sorted(reasons.items())),
        )
        self._log.info(
            "Canonical FinOps rows of %s for run %s: %d cleansed, %d quarantined.",
            sanitize_for_log(result.source_id, 64),
            result.run_id,
            result.cleansed,
            result.quarantined,
        )

    def apply_retention(self) -> Optional[int]:
        """Deletes the rows of runs older than RETENTION_DAYS, except each source's
        newest batch, and audits the delete. Returns how many rows went, or None when
        the warehouse did not say. Raises IntegrationError for a warehouse failure."""
        table = finops_table(self.catalog, self.schemas)
        cutoff = (self._clock() - timedelta(days=RETENTION_DAYS)).strftime("%Y%m%dT%H%M%SZ")
        self._created.create(self._client, CREATE_FINOPS_CLEAN, table)
        expired = expire_keeping_latest(self._client, table, cutoff)
        if expired is None or expired:
            self._audit.log("canonical.cleanse.retention", table=table, rows=expired, cutoff=cutoff)
        return expired


# --- Task 5: the Gold fact -----------------------------------------------------

# The record a cost was allocated through: the CI, cloud resource or dog-tag owner.
# A cost follows that record's entity, so after a split it moves with the record.
ALLOCATED_RECORD_COLUMNS: Columns = (
    ("allocated_source_system", "STRING"),
    ("allocated_source_record_id", "STRING"),
)
FINOPS_FACT_COLUMNS: Columns = (
    ("finops_fact_id", "STRING"),
    ("batch_id", "STRING"),
    ("observed_at", "TIMESTAMP"),
    ("original_enterprise_entity_id", "STRING"),
    ("enterprise_entity_id", "STRING"),
    ("is_unallocated", "BOOLEAN"),
    ("allocation_method", "STRING"),
    ("source_system", "STRING"),
    ("cost_record_id", "STRING"),
    *COST_COLUMNS,
    ("updated_at", "TIMESTAMP"),
    ("reconciled_at", "TIMESTAMP"),
    *ALLOCATED_RECORD_COLUMNS,
)
CREATE_FINOPS_FACT = create_table(
    FINOPS_FACT_COLUMNS,
    frozenset(
        {
            "finops_fact_id",
            "batch_id",
            "observed_at",
            "is_unallocated",
            "allocation_method",
            "source_system",
            "cost_record_id",
            "currency_code",
            "actual_cost",
        }
    ),
)
_COST_NAMES = tuple(name for name, _ in COST_COLUMNS)
_LATEST_ROWS = (
    "SELECT f.* FROM IDENTIFIER(:finops) f "  # noqa: S608
    f"JOIN ({latest_batches(KIND_FINOPS, 'finops', 'batch_log')}) _lb "
    "ON _lb.source_system = f.source_system AND _lb.latest_batch_id = f._ingest_batch_id"
)


def _resources() -> str:
    """Every present cloud and VMware record by the "provider|id" keys a cost row
    names, as the canonical model keys them; ambiguous keys shared across distinct
    records allocate nothing."""
    selects: List[str] = []
    for provider, id_field in sorted(PROVIDER_ID_FIELDS.items()):
        latest = latest_source_batch_sql(
            KIND_RECORDS,
            f"IDENTIFIER(:clean_{provider})",
            "IDENTIFIER(:batch_log)",
            TOKEN_SOURCES[provider],
        )
        fields = [id_field, "instance_uuid"] if provider == "vmware" else [id_field]
        for name in fields:
            key = (
                "nullif(lower(trim(get_json_object("
                f"attributes_json, '$.extra_fields.{name}'))), '')"
            )
            selects.append(
                "SELECT source_system, source_record_id, "  # noqa: S608
                f"CASE WHEN {key} IS NOT NULL THEN concat('{provider}|', {key}) END "
                f"AS resource_key FROM IDENTIFIER(:clean_{provider}) "
                f"WHERE _ingest_batch_id = {latest}"
            )
        if provider == "aws":
            arn = "lower(trim(get_json_object(attributes_json, '$.extra_fields.properties.Arn')))"
            tail = f"nullif(trim({arn_tail_sql(arn)}), '')"
            for candidate in (f"nullif({arn}, '')", tail):
                selects.append(
                    "SELECT source_system, source_record_id, "  # noqa: S608
                    f"CASE WHEN {arn} LIKE 'arn:aws%' AND {candidate} IS NOT NULL "
                    f"THEN concat('aws|', {candidate}) END AS resource_key "
                    "FROM IDENTIFIER(:clean_aws) "
                    f"WHERE _ingest_batch_id = {latest}"
                )
    union = " UNION ALL ".join(selects)
    return (
        "SELECT min(source_system) AS source_system, min(source_record_id) AS source_record_id, "  # noqa: S608
        f"resource_key FROM ({union}) u WHERE resource_key IS NOT NULL "
        "GROUP BY resource_key "
        "HAVING count(DISTINCT concat(source_system, ':', source_record_id)) = 1"
    )


def _allocation(rows: str = _LATEST_ROWS) -> str:
    """The entity each cost row of ``rows`` is allocated to, by the most specific
    method that finds one, and the record that found it; a row none finds is absent."""
    xref = "JOIN IDENTIFIER(:xref) x ON x.source_system = "
    servicenow = f"{xref}'{SERVICENOW}' AND x.source_record_id = "
    found = (
        "SELECT c.source_system, c.cost_record_id, x.enterprise_entity_id, "
        "x.source_system AS allocated_source_system, "
        "x.source_record_id AS allocated_source_record_id, "
    )
    candidates = " UNION ALL ".join(
        (
            f"{found}'{CONFIGURATION_ITEM}' AS allocation_method, 1 AS priority "  # noqa: S608
            f"FROM ({rows}) c {servicenow}c.ci_record_id",
            f"{found}'{CLOUD_RESOURCE}', 2 FROM ({rows}) c JOIN ({_resources()}) r "  # noqa: S608
            f"ON r.resource_key = c.cloud_resource_key {xref}r.source_system "
            "AND x.source_record_id = r.source_record_id",
            f"{found}'{DOG_TAG_APM}', 3 FROM ({rows}) c JOIN ({dog_tag_owners(APM)}) o "  # noqa: S608
            f"ON o.dog_tag = c.dog_tag_apm {servicenow}o.source_record_id",
            f"{found}'{DOG_TAG_TRMP}', 4 FROM ({rows}) c JOIN ({dog_tag_owners(TRMP)}) o "  # noqa: S608
            f"ON o.dog_tag = c.dog_tag_trmp {servicenow}o.source_record_id",
        )
    )
    return (
        "SELECT source_system, cost_record_id, enterprise_entity_id, allocation_method, "  # noqa: S608
        "allocated_source_system, allocated_source_record_id FROM ("
        "SELECT *, row_number() OVER (PARTITION BY source_system, cost_record_id "
        f"ORDER BY priority, enterprise_entity_id) AS allocation_rank FROM ({candidates}) k) a "
        "WHERE allocation_rank = 1"
    )


def _finops_upsert() -> str:
    observed = (
        "to_timestamp(concat(substr(c._ingest_batch_id, 1, 8), "
        "substr(c._ingest_batch_id, 10, 6)), 'yyyyMMddHHmmss')"
    )
    source = (
        "SELECT sha2(concat(c.source_system, '|', c.cost_record_id), 256) AS finops_fact_id, "  # noqa: S608
        f"c._ingest_batch_id AS batch_id, {observed} AS observed_at, "
        "a.enterprise_entity_id AS original_enterprise_entity_id, "
        "coalesce(m.surviving_enterprise_id, a.enterprise_entity_id) AS enterprise_entity_id, "
        "m.surviving_enterprise_id IS NOT NULL AS _redirected, "
        "a.enterprise_entity_id IS NULL AS is_unallocated, "
        f"coalesce(a.allocation_method, '{UNALLOCATED}') AS allocation_method, "
        "a.allocated_source_system, a.allocated_source_record_id, "
        "c.source_system, c.cost_record_id, "
        + ", ".join(f"c.{name}" for name in _COST_NAMES)
        + f" FROM ({_LATEST_ROWS}) c LEFT JOIN ({_allocation()}) a "
        "ON a.source_system = c.source_system AND a.cost_record_id = c.cost_record_id "
        f"LEFT JOIN ({REDIRECTS}) m ON m.retired_enterprise_id = a.enterprise_entity_id"
    )
    updated = (
        "batch_id",
        "observed_at",
        "original_enterprise_entity_id",
        "enterprise_entity_id",
        "is_unallocated",
        "allocation_method",
        *_COST_NAMES,
        *(name for name, _ in ALLOCATED_RECORD_COLUMNS),
    )
    inserted = ", ".join(
        "CAST(:updated_at AS TIMESTAMP)"
        if name == "updated_at"
        else "CASE WHEN s._redirected THEN CAST(:updated_at AS TIMESTAMP) END"
        if name == "reconciled_at"
        else f"s.{name}"
        for name, _ in FINOPS_FACT_COLUMNS
    )
    return (
        f"MERGE INTO IDENTIFIER(:finops_fact) t USING ({source}) s "  # noqa: S608
        f"ON t.finops_fact_id = s.finops_fact_id WHEN MATCHED AND ({changed_condition(updated)}) "
        "THEN UPDATE SET "
        + ", ".join(f"{name} = s.{name}" for name in updated)
        + ", updated_at = CAST(:updated_at AS TIMESTAMP), "  # noqa: S608
        "reconciled_at = CASE WHEN s._redirected THEN CAST(:updated_at AS TIMESTAMP) "
        "ELSE t.reconciled_at END "
        f"WHEN NOT MATCHED THEN INSERT ({column_list(FINOPS_FACT_COLUMNS)}) VALUES ({inserted})"
    )


FINOPS_UPSERT = _finops_upsert()
# A cost is the entity of the record it was allocated through now, so a split moves
# it with that record; else its first entity, merges resolved.
_ALLOCATED_ENTITY = (
    "coalesce(cx.enterprise_entity_id, m.surviving_enterprise_id, f.original_enterprise_entity_id)"
)
_ALLOCATED_RECORD = (
    "LEFT JOIN {xref} cx ON cx.source_system = f.allocated_source_system "
    "AND cx.source_record_id = f.allocated_source_record_id"
)
# Facts written before the allocating record was kept, whose batch Task 1 still
# holds: the record is found again from that batch's cost row.
_UNRECORDED_ROWS = (
    "SELECT c.* FROM IDENTIFIER(:finops) c JOIN IDENTIFIER(:finops_fact) f "  # noqa: S608
    "ON f.source_system = c.source_system AND f.cost_record_id = c.cost_record_id "
    "AND f.batch_id = c._ingest_batch_id "
    "WHERE f.allocated_source_record_id IS NULL AND NOT f.is_unallocated"
)
FINOPS_BACKFILL = (
    "MERGE INTO IDENTIFIER(:finops_fact) t USING ("  # noqa: S608
    f"{_allocation(_UNRECORDED_ROWS)}) s "
    "ON t.source_system = s.source_system AND t.cost_record_id = s.cost_record_id "
    "AND t.allocated_source_record_id IS NULL "
    "WHEN MATCHED THEN UPDATE SET allocated_source_system = s.allocated_source_system, "
    "allocated_source_record_id = s.allocated_source_record_id"
)
# Only rows naming an ID a recent event touched are read; an unallocated row names none.
FINOPS_RECONCILE = (
    "MERGE INTO IDENTIFIER(:finops_fact) t USING ("  # noqa: S608
    f"SELECT f.finops_fact_id, {_ALLOCATED_ENTITY} AS enterprise_entity_id FROM ("
    "SELECT f.* FROM IDENTIFIER(:finops_fact) f "
    f"LEFT SEMI JOIN ({TOUCHED}) x ON x.enterprise_entity_id "
    "IN (f.original_enterprise_entity_id, f.enterprise_entity_id)) f "
    f"{_ALLOCATED_RECORD.format(xref='IDENTIFIER(:xref)')} "
    f"LEFT JOIN ({REDIRECTS}) m ON m.retired_enterprise_id = f.original_enterprise_entity_id"
    ") s ON t.finops_fact_id = s.finops_fact_id "
    "WHEN MATCHED AND NOT (t.enterprise_entity_id <=> s.enterprise_entity_id) THEN UPDATE SET "
    "enterprise_entity_id = s.enterprise_entity_id, "
    "reconciled_at = CAST(:reconciled_at AS TIMESTAMP)"
)


# A cost row ServiceNow derives (ADR 0032) is its position now, restated by every
# cost read, so one the newest read left out is no longer true: spend a TBM table
# has since recorded, a true-up settled. A TBM row left out says nothing and stays.
def _newest_servicenow_batch(table: str, where: str = "") -> str:
    return (
        f"(SELECT max(_ingest_batch_id) FROM IDENTIFIER(:{table}) "  # noqa: S608
        f"WHERE source_system = '{SERVICENOW}'{where})"
    )


# Two flat comparisons: Delta refuses a subquery nested in a DELETE's subquery.
FINOPS_DERIVED_CURRENT = (
    "DELETE FROM IDENTIFIER(:finops_fact) "  # noqa: S608
    f"WHERE source_system = '{SERVICENOW}' AND ("
    + " OR ".join(f"cost_record_id LIKE '{prefix}%'" for prefix in DERIVED_COST_PREFIXES)
    + f") AND (batch_id < {_newest_servicenow_batch('finops')} "
    f"OR batch_id < {_newest_servicenow_batch('batch_log', f" AND kind = '{KIND_FINOPS}'")})"
)
# By age alone: a source whose cost read returns nothing has said nothing about its
# earlier costs, so its rows stay until no run has reported them for 400 days.
FINOPS_RETENTION = (
    "DELETE FROM IDENTIFIER(:finops_fact) WHERE observed_at < CAST(:retain_after AS TIMESTAMP)"
)

VIEW_FINOPS_COLUMNS: Tuple[str, ...] = (
    "finops_fact_id",
    "batch_id",
    "observed_at",
    "enterprise_entity_id",
    "original_enterprise_entity_id",
    "is_unallocated",
    "allocation_method",
    "source_system",
    "cost_record_id",
    *_COST_NAMES,
)


def finops_view_body(catalog: str, schemas: CanonicalSchemas) -> str:
    """``vw_fact_entity_finops_current``: each cost record once, attributed to the
    entity its allocation is now. Plain ANSI SQL over quoted, validated names."""
    canonical = quoted(catalog, schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
    m = redirects(quoted(catalog, schemas.silver_canonical, HISTORY_TABLE), canonical)
    fact = quoted(catalog, schemas.gold, FINOPS_FACT_TABLE)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    current = f"{_ALLOCATED_ENTITY} AS enterprise_entity_id"
    columns = ", ".join(
        current if name == "enterprise_entity_id" else f"f.{name}" for name in VIEW_FINOPS_COLUMNS
    )
    return (
        f"SELECT {columns} FROM {fact} f {_ALLOCATED_RECORD.format(xref=xref)} "  # noqa: S608
        f"LEFT JOIN ({m}) m ON m.retired_enterprise_id = f.original_enterprise_entity_id"
    )


FINOPS_COLUMN_COMMENTS: Mapping[str, str] = {
    **{name: COLUMN_COMMENTS[name] for name in ("batch_id", "observed_at", "updated_at")},
    **{
        name: COLUMN_COMMENTS[name]
        for name in ("reconciled_at", "tbm_cost_pool", "tbm_tower", "tbm_sub_tower")
    },
    **{name: COLUMN_COMMENTS[name] for name in ("cost_center", "dog_tag_apm", "dog_tag_trmp")},
    "finops_fact_id": "Digest that identifies the cost record.",
    "original_enterprise_entity_id": (
        "The enterprise ID the cost record was allocated to as of its latest batch; empty "
        "when unallocated."
    ),
    "enterprise_entity_id": (
        "The entity the cost record is allocated to now, merges resolved; empty when unallocated."
    ),
    "is_unallocated": (
        "True when no CI, cloud resource or dog-tag of the record names an entity: spend no "
        "application or product owns."
    ),
    "allocation_method": (
        "How the cost was allocated: CONFIGURATION_ITEM, CLOUD_RESOURCE, DOG_TAG_APM, "
        "DOG_TAG_TRMP, or UNALLOCATED."
    ),
    "allocated_source_system": (
        "The source of the record the cost was allocated through; empty when unallocated."
    ),
    "allocated_source_record_id": (
        "The ID of the record the cost was allocated through, whose entity the cost "
        "follows; empty when unallocated."
    ),
    "source_system": "The source the cost record came through, such as ServiceNow.",
    "cost_record_id": "The ID of the cost record in its source.",
    "fiscal_period": "Fiscal period of the cost: YYYY-MM, YYYY-Qn or FYYYYY-Pnn.",
    "source_platform": (
        "The FinOps platform that reported the cost, such as Apptio or Cloudability."
    ),
    "tbm_cost_sub_pool": "TBM cost sub-pool within the cost pool.",
    "tbm_service_category": "TBM service category the cost is consumed under.",
    "business_unit": "The business unit the cost is charged to.",
    "currency_code": "ISO 4217 currency of every amount of the row; sum amounts per currency.",
    "actual_cost": "Actual cost of the period, in currency_code.",
    "budget_cost": "Budgeted cost of the period, in currency_code.",
    "forecast_cost": "Forecast cost of the period, in currency_code.",
    "rightsizing_savings_opportunity": (
        "Saving rightsizing could make in the period, in currency_code."
    ),
    "commitment_coverage_pct": (
        "Share of the usage covered by reservations or savings plans, 0 to 100."
    ),
}
FINOPS_FACT_SEMANTICS: Semantics = semantics_for(
    "TBM cost records of Apptio or Cloudability, one row per record, allocated to the "
    "entity that owns the spend, or unallocated. Query vw_fact_entity_finops_current.",
    [name for name, _ in FINOPS_FACT_COLUMNS],
    FINOPS_COLUMN_COMMENTS,
)
FINOPS_VIEW_SEMANTICS: Semantics = semantics_for(
    "Each TBM cost record once, attributed to the entity its allocation is now, or "
    "unallocated. Sum amounts per currency_code. Join to vw_canonical_entity_current on "
    "enterprise_entity_id.",
    VIEW_FINOPS_COLUMNS,
    FINOPS_COLUMN_COMMENTS,
)


def finops_gold_values(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """The table parameters of the FinOps statements beyond the shared Gold ones."""
    values = {
        "finops": finops_table(catalog, schemas),
        "finops_fact": quoted(catalog, schemas.gold, FINOPS_FACT_TABLE),
        "batch_log": batch_log_table(catalog, schemas),
        "quarantine": quoted(catalog, schemas.silver_cleansed, QUARANTINE_TABLE),
    }
    for token in (*PROVIDER_ID_FIELDS, SOURCE_TABLE_TOKENS[SERVICENOW]):
        values[f"clean_{token}"] = quoted(catalog, schemas.silver_cleansed, f"{token}_clean")
    return values
