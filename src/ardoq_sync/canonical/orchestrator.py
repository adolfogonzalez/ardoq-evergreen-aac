"""Coordinates the canonical data model's five tasks (ADR 0015).

The sync hands each accepted source's records to ``CanonicalPipelineOrchestrator.publish``
after it has published to Unity Catalog. The records are staged first, as JSONL
files under the store's ``canonical_stage`` folder, one per source and run.
``CANONICAL_EXECUTION`` then decides who runs the tasks:

- ``sync``: the sync runs Tasks 1 to 5 itself, in order, and stops at the first
  task that fails.
- ``job``: the sync only stages. The canonical Lakeflow job's file-arrival
  trigger fires, and each job task runs one task through
  ``ardoq-sync --operation <task>``, which calls ``run_task``.

Task 1 loads every staged file, oldest run first. It removes a file only once
its records are in Bronze and the cleansed table, so a failed load is retried.
Tasks 2 to 5 run as of the latest batch Task 1 loaded, so the five tasks of one
job run agree on their run ID, and running one again repeats its work.

Nothing here raises for a warehouse, storage or validation error: each is
logged, audited and returned, so a canonical failure never stops a sync.
"""

import dataclasses
import logging
import os
from dataclasses import dataclass, field
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Tuple,
)

from ardoq_sync.canonical.application_build_views import ApplicationBuildViews
from ardoq_sync.canonical.architecture_decisions_views import ArchitectureDecisionsViews
from ardoq_sync.canonical.architecture_findings_views import ArchitectureFindingsViews
from ardoq_sync.canonical.bronze_silver import (
    CREATE_BATCH_LOG,
    CREATE_CLEAN,
    CREATE_EXPOSURES,
    CREATE_QUARANTINE,
    QUARANTINE_TABLE,
    BronzeSilverIngestor,
    batch_log_table,
    clean_table,
    exposures_table,
    validate_run_id,
)
from ardoq_sync.canonical.cloud_network_views import CloudNetworkViews
from ardoq_sync.canonical.data_flow_views import DataFlowViews
from ardoq_sync.canonical.data_quality import GoldDataQuality
from ardoq_sync.canonical.design_consistency_views import DesignConsistencyViews
from ardoq_sync.canonical.entity_records_views import EntityRecordsViews
from ardoq_sync.canonical.finops import (
    CREATE_FINOPS_CLEAN,
    FINOPS_SUFFIX,
    FinOpsIngestor,
    finops_table,
)
from ardoq_sync.canonical.genie_metric_views import canonical_metric_views
from ardoq_sync.canonical.gold_reconciliation import (
    DerivedViews,
    EvolvedTables,
    GoldReconciler,
    LateTables,
)
from ardoq_sync.canonical.hosting_exposure_views import HostingExposureViews
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.impact_coverage_views import ImpactCoverageViews
from ardoq_sync.canonical.layout import (
    CANONICAL_EXECUTIONS,
    EXECUTION_JOB,
    EXECUTION_SYNC,
    SOURCE_TABLE_TOKENS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.masking_agreement import SyncMasking
from ardoq_sync.canonical.messaging_views import MessagingViews
from ardoq_sync.canonical.name_normalisation import NameNormalisationViews
from ardoq_sync.canonical.scorecard_capability_views import ScorecardCapabilityViews
from ardoq_sync.canonical.security_findings_views import SecurityFindingsViews
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.canonical.site_rotation import SiteRotationLedger
from ardoq_sync.canonical.statements import CreatedTables, bind, validated_location
from ardoq_sync.canonical.stored_rows import StoredRows
from ardoq_sync.canonical.stored_views import STORED_VIEWS
from ardoq_sync.canonical.survivorship import CanonicalSurvivorship
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.canonical.vmware_guest_views import VMwareGuestViews
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.read_surface import VOLUMES_PREFIX
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.masking_record import TABLE_MASKING_RECORD
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.stage_batches import StagedBatch
from ardoq_sync.store.uc_semantics import Relation, Semantics
from ardoq_sync.utils.exceptions import IntegrationError, ValidationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_CANONICAL_DATA_MODEL
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.intel.enricher import ThreatIntelReport

logger = logging.getLogger(__name__)

# The tasks in the order the job's DAG runs them; each is also an ardoq-sync --operation.
CANONICAL_CLEANSE = "canonical_cleanse"
CANONICAL_IDENTITY_XREF = "canonical_identity_xref"
CANONICAL_TOMBSTONE_SYNC = "canonical_tombstone_sync"
CANONICAL_SURVIVORSHIP = "canonical_survivorship"
CANONICAL_GOLD_RECONCILE = "canonical_gold_reconcile"
CANONICAL_TASKS = (
    CANONICAL_CLEANSE,
    CANONICAL_IDENTITY_XREF,
    CANONICAL_TOMBSTONE_SYNC,
    CANONICAL_SURVIVORSHIP,
    CANONICAL_GOLD_RECONCILE,
)
_SOURCES_BY_TOKEN: Mapping[str, str] = {
    token: source for source, token in SOURCE_TABLE_TOKENS.items()
}
# A source's exposures and cost rows are staged beside its records as
# "<token>-exposures" and "<token>-finops"; tokens hold no hyphen, so none collide.
EXPOSURES_SUFFIX = "-exposures"
STAGE_SUFFIXES = (EXPOSURES_SUFFIX, FINOPS_SUFFIX)
_LATEST_PER_SOURCE = " UNION ALL ".join(
    f"SELECT max(_ingest_batch_id) AS batch_id FROM IDENTIFIER(:clean_{token})"  # noqa: S608
    for token in SOURCE_TABLE_TOKENS.values()
)
# Built from the allowlist's tokens; the tables are parameters. A run that staged
# only exposures, cost rows or quarantined records is the latest batch too.
LATEST_BATCH = (
    f"SELECT max(batch_id) FROM ({_LATEST_PER_SOURCE} "  # noqa: S608
    "UNION ALL SELECT max(_ingest_batch_id) AS batch_id FROM IDENTIFIER(:exposures) "
    "UNION ALL SELECT max(_ingest_batch_id) AS batch_id FROM IDENTIFIER(:finops) "
    "UNION ALL SELECT max(_ingest_batch_id) AS batch_id FROM IDENTIFIER(:batch_log) "
    "UNION ALL SELECT max(run_id) AS batch_id FROM IDENTIFIER(:quarantine))"
)


class TaskResult(Protocol):
    """What every task's runner returns."""

    @property
    def ok(self) -> bool: ...

    @property
    def failed_stage(self) -> Optional[str]: ...


@dataclass
class TaskOutcome:
    task: str
    run_id: Optional[str] = None
    failed_stage: Optional[str] = None
    # Task 1: staged files loaded, and those left for a later run.
    loaded: int = 0
    left: int = 0

    @property
    def ok(self) -> bool:
        return self.failed_stage is None


@dataclass
class PublishOutcome:
    run_id: str
    execution: str
    staged: int = 0
    tasks: List[TaskOutcome] = field(default_factory=list[TaskOutcome])
    failed: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.failed is None


def exposure_rows(report: "ThreatIntelReport") -> List[Dict[str, Optional[str]]]:
    """A threat-intelligence report's exposures as rows of ``exposures_clean``: the
    component, the provider and kind of the intelligence object, its CVE and its
    exploitation state."""
    rows: List[Dict[str, Optional[str]]] = []
    for exposure in sorted(report.exposures, key=lambda e: (e.component_node_id, e.intel_key)):
        obj = report.objects.get(exposure.intel_key)
        rows.append(
            {
                "source_record_id": exposure.component_node_id,
                "provider": obj.provider if obj else exposure.intel_key.split(":", 1)[0],
                "intel_key": exposure.intel_key,
                "intel_kind": obj.kind if obj else None,
                "cve_id": obj.cve_id if obj else None,
                "exploitation_state": obj.attribute("exploitation_state") if obj else None,
                "match_method": exposure.match,
                "matched_on": exposure.matched_on,
            }
        )
    return rows


def stageable(record: object) -> Any:
    """A record as JSON can hold it: a dataclass, such as a tree node, as its fields."""
    if dataclasses.is_dataclass(record) and not isinstance(record, type):
        return dataclasses.asdict(record)
    return record


class CanonicalStager:
    """The sync's side of the canonical model: it stages each accepted source's
    records for Task 1. With ``CANONICAL_EXECUTION`` ``job`` that is all the sync
    does, so it needs no SQL warehouse: the canonical job runs the tasks on its own.
    CanonicalPipelineOrchestrator also runs them."""

    def __init__(self, store: DatabricksStore, execution: str = EXECUTION_JOB) -> None:
        self._log = logging.getLogger(f"{__name__}.CanonicalStager")
        self._audit = AuditLogger("CanonicalStager")
        if execution not in CANONICAL_EXECUTIONS:
            raise ValidationError(
                f"CANONICAL_EXECUTION must be {' or '.join(CANONICAL_EXECUTIONS)}."
            )
        # The canonical job's file-arrival trigger watches the volume.
        if not store.dbfs_base_path.startswith(VOLUMES_PREFIX):
            raise ValidationError(
                f"DBFS_BASE_PATH must be a Unity Catalog volume ({VOLUMES_PREFIX}...) "
                "for the canonical model."
            )
        self.execution = execution
        self._store = store

    def publish(
        self,
        run_id: str,
        batches: Mapping[str, Collection[object]],
        exposures: Optional[Mapping[str, Collection[object]]] = None,
        finops: Optional[Mapping[str, Collection[object]]] = None,
    ) -> PublishOutcome:
        """Stages ``batches`` (source name to records), ``exposures`` (source name to
        exposure rows) and ``finops`` (source name to TBM cost rows) for ``run_id``.
        In ``sync`` execution the orchestrator then runs the five tasks; the
        canonical job runs them otherwise."""
        outcome = PublishOutcome(run_id=run_id, execution=self.execution)
        try:
            outcome.staged = self.stage(run_id, batches, exposures or {}, finops or {})
        except IntegrationError as error:
            self._log.error(
                "Canonical staging for run %s failed: %s",
                sanitize_for_log(run_id, 64),
                sanitize_for_log(error),
            )
            outcome.failed = "stage"
            self._audit.log(
                "canonical.publish.failure",
                run_id=run_id,
                execution=self.execution,
                stage="stage",
                reason=type(error).__name__,
            )
            return outcome
        self._after_staging(outcome)
        if outcome.failed is not None:
            self._audit.log(
                "canonical.publish.failure",
                run_id=run_id,
                execution=self.execution,
                stage=outcome.failed,
                reason="TaskFailed",
            )
            return outcome
        self._audit.log(
            "canonical.publish.success",
            run_id=run_id,
            execution=self.execution,
            staged=outcome.staged,
            tasks=len(outcome.tasks),
        )
        return outcome

    def _after_staging(self, outcome: PublishOutcome) -> None:
        """Nothing: the canonical job runs the tasks."""

    def stage(
        self,
        run_id: str,
        batches: Mapping[str, Collection[object]],
        exposures: Optional[Mapping[str, Collection[object]]] = None,
        finops: Optional[Mapping[str, Collection[object]]] = None,
    ) -> int:
        """Writes each accepted source's records, exposures and cost rows to staged
        files; returns how many files were written. A source outside the allowlist
        is refused and audited."""
        validate_run_id(run_id)
        written: List[str] = []
        self._store.begin_stage_run(run_id)
        try:
            self._stage_all(run_id, batches, exposures or {}, finops or {}, written)
            self._store.commit_stage_run(run_id)
        except Exception:
            # A run's files are loaded together or not at all: Task 1 would load a
            # part of the run as if it were the whole of it.
            self._store.abort_stage_run(run_id)
            raise
        return len(written)

    def _stage_all(
        self,
        run_id: str,
        batches: Mapping[str, Collection[object]],
        exposures: Mapping[str, Collection[object]],
        finops: Mapping[str, Collection[object]],
        written: List[str],
    ) -> None:
        for suffix, contents in (
            ("", batches),
            (EXPOSURES_SUFFIX, exposures),
            (FINOPS_SUFFIX, finops),
        ):
            for source in sorted(contents):
                token = SOURCE_TABLE_TOKENS.get(source)
                if token is None:
                    self._log.warning(
                        "Source %s is not one the canonical model accepts; not staged.",
                        sanitize_for_log(source, 64),
                    )
                    self._audit.log(
                        "canonical.stage.refused",
                        run_id=run_id,
                        source=sanitize_for_log(source, 64),
                    )
                    continue
                written.append(
                    self._store.write_stage_batch(
                        run_id,
                        f"{token}{suffix}",
                        (stageable(record) for record in contents[source]),
                    )
                )


class CanonicalPipelineOrchestrator(CanonicalStager):
    """Stages a sync's records and runs Tasks 1 to 5 on them."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        store: DatabricksStore,
        catalog: str,
        schemas: CanonicalSchemas,
        ingestor: BronzeSilverIngestor,
        resolver: IdentityResolver,
        tombstones: CanonicalTombstoneSynchronizer,
        survivorship: CanonicalSurvivorship,
        gold: GoldReconciler,
        execution: str = EXECUTION_SYNC,
        finops: Optional[FinOpsIngestor] = None,
        created: Optional[CreatedTables] = None,
    ) -> None:
        super().__init__(store, execution)
        self._log = logging.getLogger(f"{__name__}.CanonicalPipelineOrchestrator")
        self._audit = AuditLogger("CanonicalPipelineOrchestrator")
        self.catalog, self.schemas = validated_location(catalog, schemas, store)
        self._client = client
        # Shared with the steps when the caller built them with the same one.
        self._created = created or CreatedTables()
        self._ingestor = ingestor
        self._finops = finops or FinOpsIngestor(
            client, store, catalog, schemas, created=self._created
        )
        self._gold = gold
        self._runners: Dict[str, Callable[[str], TaskResult]] = {
            CANONICAL_IDENTITY_XREF: resolver.resolve,
            CANONICAL_TOMBSTONE_SYNC: tombstones.sync,
            CANONICAL_SURVIVORSHIP: survivorship.publish,
            CANONICAL_GOLD_RECONCILE: gold.reconcile,
        }
        self._clean_ready = False

    def _after_staging(self, outcome: PublishOutcome) -> None:
        if self.execution == EXECUTION_SYNC:
            self._run_all(outcome)

    def _run_all(self, outcome: PublishOutcome) -> None:
        run_id: Optional[str] = None
        for task in CANONICAL_TASKS:
            result = self.run_task(task, run_id)
            outcome.tasks.append(result)
            if not result.ok:
                outcome.failed = task
                return
            if task == CANONICAL_CLEANSE:
                if result.loaded == 0:
                    run_id = self._unreconciled_batch()
                    if run_id is None:
                        # Nothing new reached the cleansed tables; the later tasks
                        # would only repeat the last run.
                        self._log.info("No staged batch was loaded; Tasks 2 to 5 are not run.")
                        return
                    # An earlier run loaded it and stopped before Task 5 finished.
                    self._log.info("Tasks 2 to 5 catch up with batch %s.", run_id)
                    continue
                # The batch Task 1 loaded last, the newest: Tasks 2 to 5 run as of it.
                run_id = result.run_id

    def _unreconciled_batch(self) -> Optional[str]:
        """The latest cleansed batch when Task 5 has not reconciled it, else None."""
        latest = self.latest_batch()
        if latest is None:
            return None
        reconciled = self._gold.last_reconciled()
        return latest if reconciled is None or latest > reconciled else None

    def run_task(self, task: str, run_id: Optional[str] = None) -> TaskOutcome:
        """Runs one task and audits it. Tasks 2 to 5 run as of ``run_id``, or of the
        latest batch in the cleansed tables. Unknown task names are a caller defect."""
        if task not in CANONICAL_TASKS:
            raise ValueError(f"Unknown canonical task: {task}")
        self._audit.log("canonical.task.start", task=task, execution=self.execution)
        try:
            outcome = self._cleanse() if task == CANONICAL_CLEANSE else self._run(task, run_id)
        except IntegrationError as error:
            self._log.error("Canonical task %s failed: %s", task, sanitize_for_log(error))
            outcome = TaskOutcome(task=task, failed_stage="setup")
        if outcome.ok:
            self._audit.log(
                "canonical.task.success",
                task=task,
                run_id=outcome.run_id,
                loaded=outcome.loaded,
                left=outcome.left,
            )
        else:
            self._audit.log(
                "canonical.task.failure",
                task=task,
                run_id=outcome.run_id,
                stage=outcome.failed_stage,
                left=outcome.left,
            )
        return outcome

    def _run(self, task: str, run_id: Optional[str] = None) -> TaskOutcome:
        run_id = run_id or self.latest_batch()
        if run_id is None:
            self._log.info("No batch has reached the cleansed tables; %s has nothing to do.", task)
            return TaskOutcome(task=task)
        result = self._runners[task](run_id)
        return TaskOutcome(task=task, run_id=run_id, failed_stage=result.failed_stage)

    def _cleanse(self) -> TaskOutcome:
        outcome = TaskOutcome(task=CANONICAL_CLEANSE)
        for batch in self._store.list_stage_batches():
            token = next(
                (batch.name.removesuffix(s) for s in STAGE_SUFFIXES if batch.name.endswith(s)),
                batch.name,
            )
            source = _SOURCES_BY_TOKEN.get(token)
            if source is None or not self._is_run_id(batch.batch_id):
                self._log.warning(
                    "Staged file %s/%s was not written by the sync; left in place.",
                    sanitize_for_log(batch.batch_id, 128),
                    sanitize_for_log(batch.name, 128),
                )
                outcome.left += 1
                continue
            if self._load(source, batch):
                outcome.loaded += 1
                # The newest batch loaded, whatever order the files came in.
                outcome.run_id = max(outcome.run_id or "", batch.batch_id)
            else:
                outcome.left += 1
                outcome.failed_stage = outcome.failed_stage or "ingest"
        retentions: Tuple[Callable[[], object], ...] = (
            self._ingestor.apply_retention,
            self._finops.apply_retention,
        )
        for retention in retentions:
            try:
                retention()
            except IntegrationError as error:
                # The loads stand and Tasks 2 to 5 run on them: failing the task would
                # leave the loaded batches unreconciled. Retention runs again next time.
                self._log.error("Retention after the cleanse failed: %s", sanitize_for_log(error))
                self._audit.log("canonical.cleanse.retention_failure", reason=type(error).__name__)
        if outcome.run_id:
            # A batch replayed after a newer one was loaded must not take Tasks 2 to
            # 5 back to its own run: they run as of the newest batch any table holds.
            try:
                outcome.run_id = max(outcome.run_id, self.latest_batch() or "")
            except IntegrationError as error:
                self._log.error(
                    "Could not read the newest loaded batch: %s", sanitize_for_log(error)
                )
        return outcome

    def _load(self, source: str, batch: StagedBatch) -> bool:
        """One staged file into Bronze, quarantine and the cleansed table; the file is
        removed only when every step succeeded."""
        # Streamed: a file that cannot be read fails the ingest at its prepare stage,
        # which logs and audits it, and the file stays for the next load.
        records = self._store.read_stage_batch(batch.path)
        if batch.name.endswith(EXPOSURES_SUFFIX):
            result = self._ingestor.ingest_exposures(source, batch.batch_id, records)
        elif batch.name.endswith(FINOPS_SUFFIX):
            result = self._finops.ingest(source, batch.batch_id, records)
        else:
            result = self._ingestor.ingest(source, batch.batch_id, records)
        if not result.ok:
            return False
        self._store.remove_stage_batch(batch.path)
        return True

    @staticmethod
    def _is_run_id(value: str) -> bool:
        try:
            validate_run_id(value)
        except ValidationError:
            return False
        return True

    def latest_batch(self) -> Optional[str]:
        """The latest run any cleansed table, ``exposures_clean``, ``finops_costs_clean``,
        ``canonical_batches_clean`` or ``quarantine_items`` holds, or None before the first."""
        tables = {
            f"clean_{token}": clean_table(self.catalog, self.schemas, token)
            for token in SOURCE_TABLE_TOKENS.values()
        }
        tables["exposures"] = exposures_table(self.catalog, self.schemas)
        tables["finops"] = finops_table(self.catalog, self.schemas)
        tables["batch_log"] = batch_log_table(self.catalog, self.schemas)
        tables["quarantine"] = (
            f"`{self.catalog}`.`{self.schemas.silver_cleansed}`.`{QUARANTINE_TABLE}`"
        )
        creates = {
            "exposures": CREATE_EXPOSURES,
            "finops": CREATE_FINOPS_CLEAN,
            "batch_log": CREATE_BATCH_LOG,
            "quarantine": CREATE_QUARANTINE,
        }
        if not self._clean_ready:
            for name, table in tables.items():
                self._created.create(self._client, creates.get(name, CREATE_CLEAN), table)
            self._clean_ready = True
        rows = self._client.execute(LATEST_BATCH, bind(LATEST_BATCH, tables))
        value = rows[0][0] if rows and rows[0] else None
        return str(value) if value is not None else None


class DerivedChain:
    """Several sets of derived views as one, in the order given: a later set may
    read the views of an earlier one."""

    def __init__(self, *parts: DerivedViews) -> None:
        self._parts = parts

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return tuple(table for part in self._parts for table in part.tables())

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return tuple(view for part in self._parts for view in part.views())

    def evolve(self) -> None:
        for part in self._parts:
            if isinstance(part, EvolvedTables):
                part.evolve()

    def materialise(self) -> None:
        for part in self._parts:
            part.materialise()

    def evaluate(self, run_id: str) -> None:
        for part in self._parts:
            part.evaluate(run_id)

    def late(self) -> Tuple[LateTables, ...]:
        """The parts that write a table once everything else of Task 5 is done."""
        return tuple(part for part in self._parts if isinstance(part, LateTables))


def canonical_orchestrator(
    settings: CanonicalSettings,
    store: DatabricksStore,
    client: Optional[SqlWarehouseClient] = None,
) -> CanonicalPipelineOrchestrator:
    """The five tasks on ``settings``, sharing one warehouse client: ``client``, or
    one as the process's Azure identity. Invalid settings raise."""
    client = client or settings.warehouse_client()
    catalog, schemas = settings.catalog, settings.schemas
    # One for every step: several read the same tables, and each made sure of
    # them itself, three times over in one run.
    created = CreatedTables()
    # Signed with the canonical key or not written at all (ADR 0033).
    ledger = SiteRotationLedger(
        client, catalog, schemas, store, settings.signing_key, settings.rotation
    )
    quality = GoldDataQuality(
        client,
        catalog,
        schemas,
        store,
        settings.signing_key,
        stale_discovery_days=settings.stale_discovery_days,
        rotation=True,
    )
    return CanonicalPipelineOrchestrator(
        client,
        store,
        catalog,
        schemas,
        ingestor=BronzeSilverIngestor(client, store, catalog, schemas, created=created),
        resolver=IdentityResolver(
            client, store, catalog, schemas, settings.match_registry, created=created
        ),
        tombstones=CanonicalTombstoneSynchronizer(client, store, catalog, schemas, created=created),
        survivorship=CanonicalSurvivorship(
            client,
            catalog,
            schemas,
            settings.survivorship_registry,
            pipeline_mode=settings.execution == EXECUTION_JOB and bool(settings.pipeline_id),
            created=created,
        ),
        gold=GoldReconciler(
            client,
            catalog,
            schemas,
            metric_views=canonical_metric_views,
            created=created,
            # The rotation views first: data quality reads them.
            derived=DerivedChain(
                ledger,
                SecurityFindingsViews(catalog, schemas),
                NameNormalisationViews(catalog, schemas),
                CloudNetworkViews(catalog, schemas),
                MessagingViews(catalog, schemas),
                VMwareGuestViews(catalog, schemas),
                DataFlowViews(catalog, schemas),
                ApplicationBuildViews(catalog, schemas),
                HostingExposureViews(catalog, schemas),
                # After the components and the hosting they are tied through,
                # and before the review coverage, which reads them.
                ArchitectureFindingsViews(catalog, schemas),
                ArchitectureDecisionsViews(catalog, schemas),
                ScorecardCapabilityViews(catalog, schemas),
                ImpactCoverageViews(client, catalog, schemas, settings.publishes_to_ardoq),
                DesignConsistencyViews(catalog, schemas),
                EntityRecordsViews(catalog, schemas),
                quality,
            ),
            ledger=ledger,
            masking=settings.view_masking,
            sync_masking=_sync_masking(client, catalog, settings),
            stored=StoredRows(client, catalog, schemas, STORED_VIEWS),
        ),
        execution=settings.execution,
        created=created,
    )


def _sync_masking(
    client: SqlWarehouseClient, catalog: str, settings: CanonicalSettings
) -> Optional[SyncMasking]:
    """The check of a job on its own against the sync's masking (ADR 0061); the
    sync builds the model with its own settings and has nothing to compare."""
    if not settings.standalone:
        return None
    record = (
        Relation(catalog, settings.read_schema, TABLE_MASKING_RECORD)
        if settings.read_schema
        else None
    )
    return SyncMasking(client, record, settings.masking_removed)


def _stage_store(
    store: DatabricksStore, settings: Optional[EngineSettings] = None
) -> DatabricksStore:
    """The store rooted at ``CANONICAL_STAGE_PATH`` when configured, else ``store``."""
    active = settings or Config.current()
    stage_path = active.canonical_stage_path
    if not stage_path or stage_path == store.dbfs_base_path:
        return store
    from ardoq_sync.store.databricks import DatabricksStore as VolumeStore

    return VolumeStore(stage_path, os.path.join(stage_path, "canonical_state.json"))


def build_canonical_publisher(
    flags: Any,
    store: DatabricksStore,
    client_factory: Optional[Callable[[], SqlWarehouseClient]] = None,
    settings: Optional[EngineSettings] = None,
) -> Optional[CanonicalStager]:
    """What the sync hands its records to, when the canonical data model is on.

    With ``CANONICAL_EXECUTION`` ``job`` the sync only stages files on its volume,
    so it needs no SQL warehouse of its own: a stager. Otherwise it runs the tasks,
    and gets the orchestrator ``build_canonical_orchestrator`` builds.
    """
    active = settings or Config.current()
    if not flags.is_enabled(FF_FEATURE_CANONICAL_DATA_MODEL, default=False):
        return None
    stage_store = _stage_store(store, settings)
    if active.canonical_execution == EXECUTION_JOB:
        return CanonicalStager(stage_store, EXECUTION_JOB)
    return build_canonical_orchestrator(flags, stage_store, client_factory, settings)


def build_canonical_orchestrator(
    flags: Any,
    store: DatabricksStore,
    client_factory: Optional[Callable[[], SqlWarehouseClient]] = None,
    engine_settings: Optional[EngineSettings] = None,
) -> Optional[CanonicalPipelineOrchestrator]:
    """The sync's orchestrator when the canonical data model is on and configured,
    otherwise None. Invalid settings raise, as they would for any task built from them.
    ``client_factory`` gives the warehouse client, so the sync can share one."""
    if not flags.is_enabled(FF_FEATURE_CANONICAL_DATA_MODEL, default=False):
        return None
    settings = CanonicalSettings.from_config(engine_settings)
    if settings is None:
        return None
    stage_store = _stage_store(store, engine_settings)
    return canonical_orchestrator(
        settings, stage_store, client_factory() if client_factory else None
    )
