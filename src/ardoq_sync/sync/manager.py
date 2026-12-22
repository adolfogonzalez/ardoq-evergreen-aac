import concurrent.futures
import contextlib
import copy
import logging
import threading
from datetime import datetime
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Collection,
    Dict,
    Generic,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    TypeVar,
    cast,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel.enricher import ThreatIntelEnricher, build_enricher
from ardoq_sync.masking.agreement import check_masking_agreement
from ardoq_sync.masking.departed import MaskingRecordError
from ardoq_sync.masking.policy import MASKING_STATE_KEY
from ardoq_sync.store.databricks import RESTORES_STATE_KEY, DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.aligner import (
    NAMES_HIDDEN_STATE_KEY,
    ORPHAN_STATE_KEY,
    WITHHELD_STATE_KEY,
)
from ardoq_sync.sync.canonical_handoff import release, release_finops, spill_finops, spilled
from ardoq_sync.sync.catalog_ops import (
    merge_pending,
    push_pending,
    resolve_name,
    should_push,
    upsert_operations,
)
from ardoq_sync.sync.connector_discovery import discover_connectors
from ardoq_sync.sync.design_workspace import designs_read
from ardoq_sync.sync.entrio_enrichment import build_entrio_enrichment
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.lifecycle import (
    LIFECYCLE_WITHHELD_KEY,
    LifecycleOrchestrator,
    catalog_item_id,
)
from ardoq_sync.sync.manager_handoff import (
    CanonicalPublisher,
    SyncHandoffPublisher,
    SyncRunState,
)
from ardoq_sync.sync.manager_tree_gaps import TREE_COPY_STATE_KEY
from ardoq_sync.sync.manager_trees import TreeSyncRunner
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.native_delta import (
    ENTRIO_CATALOG,
    EntrioAlertReader,
    EntrioDeltaSource,
    alert_window,
)
from ardoq_sync.sync.read_model import ReadModelPublisher, build_read_model_publisher
from ardoq_sync.sync.rotation_posture import (
    PinnedRotationFlag,
    build_rotation_posture,
)
from ardoq_sync.sync.run_records import (
    OPERATOR_STATE_KEYS,
    merge_operator_state,
    run_problem,
)
from ardoq_sync.sync.runtime_resources import (
    RuntimeResourceIndex,
)
from ardoq_sync.sync.threat_engine import ThreatEngine
from ardoq_sync.sync.unity_catalog import (
    UnityCatalogPublisher,
    build_publisher,
    configured_warehouse_client,
    new_run_id,
)
from ardoq_sync.sync.unread_kinds import UNREAD_STATE_KEY
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FeatureFlags,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc, utc_now

if TYPE_CHECKING:
    from ardoq_sync.canonical.orchestrator import CanonicalStager

# The secondary environments a push failed on, until a full run reaches them cleanly.
DRIFTED_ENVIRONMENTS_KEY = "drifted_environments"
# Sources read and pushed at once; each holds its whole estate in memory meanwhile.
MAX_PARALLEL_SOURCES = 6

# The module whose connector also cleanses other sources' resource nodes.
ENTRIO_MODULE = "ardoq_sync.connectors.entrio"

ConnectorResult = Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]


_Kept = TypeVar("_Kept")


def _names_hidden(held: object) -> Dict[str, bool]:
    """The record of whether each source's last tree hid its names, as state
    holds it; an entry that is not a yes or a no is unknown, and left out."""
    if not is_json_object(held):
        return {}
    return {key: said for key, said in held.items() if isinstance(said, bool)}


class _Shared(Generic[_Kept]):
    """An attribute of ``SyncManager`` that is kept on its run state, where the
    manager's collaborators read and replace it too."""

    def __init__(self, name: str) -> None:
        self._name = name

    def __get__(self, manager: "SyncManager", owner: Optional[type] = None) -> _Kept:
        return cast(_Kept, getattr(manager.state, self._name))

    def __set__(self, manager: "SyncManager", value: _Kept) -> None:
        setattr(manager.state, self._name, value)


class SyncManager:
    """Orchestrates the ETL process across all configured source connectors concurrently.

    It reads the sources and keeps the sync state itself, and is composed of two
    collaborators that work on the same ``SyncRunState``: ``trees`` builds and
    pushes the model trees and joins them, and ``handoff`` publishes and stages
    what the run produced."""

    _log = _Shared[logging.Logger]("log")
    _audit = _Shared[AuditLogger]("audit")
    _flags = _Shared[FeatureFlags]("flags")
    store = _Shared[DatabricksStore]("store")
    lifecycle = _Shared[LifecycleOrchestrator]("lifecycle")
    threat_engine = _Shared[ThreatEngine]("threat_engine")
    ardoq = _Shared[ArdoqMultiClient]("ardoq")
    connectors = _Shared[List[SourceConnector]]("connectors")
    entrio_connector = _Shared[Optional[SourceConnector]]("entrio_connector")
    intel_enricher = _Shared[Optional[ThreatIntelEnricher]]("intel_enricher")
    uc_publisher = _Shared[Optional[UnityCatalogPublisher]]("uc_publisher")
    canonical = _Shared[Optional[CanonicalPublisher]]("canonical")
    read_model = _Shared[Optional[ReadModelPublisher]]("read_model")

    def __init__(
        self,
        flags: FeatureFlags,
        sources: Optional[Sequence[str]] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        """``sources`` limits the run to those connectors (source names, any case).
        ``settings`` are the run's, handed on to everything the manager builds;
        without them each part reads the settings in force."""
        flags = PinnedRotationFlag(flags)
        active = settings or Config.current()
        self._source_filter = {s.lower() for s in sources} if sources else None
        self.state = SyncRunState(
            flags,
            logging.getLogger(f"{__name__}.SyncManager"),
            AuditLogger("SyncManager"),
            DatabricksStore(active.dbfs_base_path, active.state_file),
            self._exposure_rows,
            settings,
        )
        self.handoff = SyncHandoffPublisher(self.state)
        self.trees = TreeSyncRunner(self.state, self.handoff)
        # True while a run re-sends the flat catalogues to an environment that drifted,
        # and then the names each flat source should have there.
        self._resync_flat_for_drift = False
        # The whole catalogue of each flat source a change of masking made due
        # again, for the environments whose state changed (ADR 0061).
        self._flat_resends: Dict[str, Tuple[List[Any], Set[str]]] = {}
        self._flat_keep: Dict[str, Set[str]] = {}
        # Guards the alert-dedup set shared by the connector worker threads.
        self._alert_lock = threading.Lock()
        # One client of the configured warehouse for every publisher, built when the
        # first needs it, so they share one credential, token cache and sessions.
        self._warehouse: Optional[SqlWarehouseClient] = None

        self._init_connectors()
        self.intel_enricher = self._init_threat_intel()
        self.uc_publisher = self._init_unity_catalog()
        self.canonical = self._init_canonical()
        self.read_model = self._init_read_model()
        self.state.rotation_posture = build_rotation_posture(
            flags, self._shared_warehouse, self.state.settings
        )
        self.state.entrio_enrichment = build_entrio_enrichment(
            flags, self.store, self._shared_warehouse, self.state.settings
        )
        # The design fields, and the readiness check after the pushes, follow the
        # decision the Lucidchart connector was built with, not a second read of
        # its flag (ADR 0065).
        self.state.decided_flags = {
            FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: designs_read(
                [*self.connectors, *self.state.excluded]
            )
        }
        self.ardoq = ArdoqMultiClient(
            flags, settings=ardoq_settings(flags, active, self.state.decided_flags)
        )

    def _init_threat_intel(self) -> Optional[ThreatIntelEnricher]:
        try:
            enricher = build_enricher(self._flags, self.state.configured)
        except Exception as e:
            self._log.error("Failed to initialise threat-intel enrichment: %s", sanitize_for_log(e))
            return None
        if enricher is not None:
            self._log.info("Threat-intel enrichment enabled: %s.", ", ".join(enricher.providers))
        return enricher

    def _shared_warehouse(self) -> SqlWarehouseClient:
        if self._warehouse is None:
            self._warehouse = configured_warehouse_client(self.state.configured)
        return self._warehouse

    def _init_unity_catalog(self) -> Optional[UnityCatalogPublisher]:
        try:
            publisher = build_publisher(
                self._flags, self.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self._log.error(
                "Failed to initialise Unity Catalog publishing: %s", sanitize_for_log(e)
            )
            return None
        if publisher is not None:
            self._log.info("Publishing catalogs to Unity Catalog schema %s.", publisher.schema_name)
        return publisher

    def _exposure_rows(self, report: Any) -> List[Dict[str, Optional[str]]]:
        from ardoq_sync.canonical.orchestrator import exposure_rows

        return exposure_rows(report)

    def _init_canonical(self) -> Optional["CanonicalStager"]:
        # Imported here: the canonical package imports sync submodules, and this
        # package's __init__ imports this module.
        from ardoq_sync.canonical.layout import EXECUTION_SYNC
        from ardoq_sync.canonical.orchestrator import build_canonical_publisher

        try:
            orchestrator = build_canonical_publisher(
                self._flags, self.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self._log.error(
                "Failed to initialise the canonical data model: %s", sanitize_for_log(e)
            )
            return None
        if orchestrator is not None:
            self._log.info(
                "Canonical data model on, run by the %s.",
                "sync" if orchestrator.execution == EXECUTION_SYNC else "canonical job",
            )
        return orchestrator

    def _init_read_model(self) -> Optional[ReadModelPublisher]:
        try:
            return build_read_model_publisher(
                self._flags, self.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self._log.error("Failed to initialise read-model publishing: %s", sanitize_for_log(e))
            return None

    def _init_connectors(self) -> None:
        """Every enabled connector, then the run's source filter."""
        self.connectors = discover_connectors(
            self._flags, self._log, self.state.discovery_failures, self.state.configured
        )
        self.entrio_connector = next(
            (c for c in self.connectors if type(c).__module__ == ENTRIO_MODULE), None
        )
        if self._source_filter is not None:
            self._apply_source_filter(self._source_filter)

    def _apply_source_filter(self, requested: Set[str]) -> None:
        enabled = {c.source_name.lower() for c in self.connectors}
        missing = sorted(requested - enabled)
        if missing:
            raise ConfigurationError(f"Requested sources are not enabled: {', '.join(missing)}.")
        self.state.excluded = [c for c in self.connectors if c.source_name.lower() not in requested]
        self.connectors = [c for c in self.connectors if c.source_name.lower() in requested]
        self._log.info("Limited this run to %s.", ", ".join(c.source_name for c in self.connectors))

    def close(self) -> None:
        """Drops what the run kept of the estates it read, with the files it kept
        them in, then releases every connector's connections, including those a
        source filter left out of the run, and those of the Ardoq, warehouse and
        threat-intel clients. One that cannot be closed does not keep the others
        open. A run that raised, and an enrichment, which stages nothing, end here
        without having released anything."""
        closers: List[Tuple[str, Callable[[], None]]] = [
            ("what the run kept", self._release_run_data)
        ]
        closers += [
            (f"connector {c.source_name}", c.close) for c in self.connectors + self.state.excluded
        ]
        closers.append(("the Ardoq client", self.ardoq.close))
        if self._warehouse is not None:
            closers.append(("the SQL warehouse client", self._warehouse.close))
        if self.intel_enricher is not None:
            closers.append(("the threat-intel clients", self.intel_enricher.close))
        for what, close in closers:
            try:
                close()
            except Exception as e:
                self._log.warning("Could not close %s: %s", what, sanitize_for_log(e))

    def run(self, request_id: Optional[str] = None, full_resync: bool = False) -> None:
        """``request_id`` is the API job that asked for this run, when there is one.

        ``full_resync`` re-reads the filtered native-delta sources from the start
        instead of from their last run, and clears their alert dedup cache.
        The connectors are closed when the run ends, however it ends.
        """
        with contextlib.closing(self):
            if full_resync:
                self._require_native_delta_filter()
            # One ID joins this run's audit events, evidence and Unity Catalog sync_runs rows.
            self.state.run_id = new_run_id(utc_now())
            self.state.request_id = request_id
            details: Dict[str, Any] = {"connectors": len(self.connectors)}
            if request_id:
                details["request_id"] = request_id
            if self._source_filter is not None:
                details["sources"] = sorted(c.source_name for c in self.connectors)
            if full_resync:
                details["full_resync"] = True
            self._audit.log("run.start", run_id=self.state.run_id, **details)
            try:
                self._run(full_resync)
            except BaseException as e:
                # Without this a crashed or terminated run is indistinguishable from one
                # still running.
                error = sanitize_for_log(e) or type(e).__name__
                self._audit.log("run.failure", run_id=self.state.run_id, error=error)
                raise

    def _require_native_delta_filter(self) -> None:
        if self._source_filter is None or not self.connectors:
            raise ConfigurationError("A full resync must name the sources to resync.")
        other = sorted(c.source_name for c in self.connectors if not c.supports_native_delta)
        if other:
            raise ConfigurationError(
                f"Only native-delta sources can be resynced in full: {', '.join(other)}."
            )

    def enrich_model_trees(
        self, providers: Optional[Sequence[str]] = None, request_id: Optional[str] = None
    ) -> None:
        """Re-pushes every model tree with fresh intelligence from ``providers`` (all if None).

        No catalog is synced; the trees go through the same threat-intel step and
        evidence as in a sync. The connectors are closed when the enrichment ends.
        """
        with contextlib.closing(self):
            if self.intel_enricher is None:
                raise ConfigurationError("No threat-intel provider is enabled and configured.")
            if providers:
                limited = self.intel_enricher.limited_to(providers)
                self.state.intel_limited = set(limited.providers) != set(
                    self.intel_enricher.providers
                )
                self.intel_enricher = limited
            self.state.run_id = new_run_id(utc_now())
            details: Dict[str, Any] = {"providers": sorted(self.intel_enricher.providers)}
            if request_id:
                details["request_id"] = request_id
            self._audit.log("intel_enrichment.start", run_id=self.state.run_id, **details)
            try:
                state = dict(self.store.load_state())
                loaded = copy.deepcopy({key: state.get(key) for key in OPERATOR_STATE_KEYS})
                drifted = state.get(DRIFTED_ENVIRONMENTS_KEY)
                carried_drift = (
                    [env for env in drifted if isinstance(env, int)]
                    if is_json_array(drifted)
                    else []
                )
                if carried_drift:
                    self.ardoq.carry_drift(carried_drift)
                self._record_masking(state)
                self._hold_back_restoring(state)
                marks = state.get(ORPHAN_STATE_KEY)
                self.state.orphan_marks = dict(marks) if is_json_object(marks) else {}
                withheld = state.get(WITHHELD_STATE_KEY)
                self.state.withheld = dict(withheld) if is_json_object(withheld) else {}
                self.state.names_hidden = _names_hidden(state.get(NAMES_HIDDEN_STATE_KEY))
                unread = state.get(UNREAD_STATE_KEY)
                self.state.unread_kinds = dict(unread) if is_json_object(unread) else {}
                copies = state.get(TREE_COPY_STATE_KEY)
                self.state.tree_copies = dict(copies) if is_json_object(copies) else {}
                self.state.withheld_this_run = set()
                self.trees.push_model_trees()
                state.update(
                    {
                        ORPHAN_STATE_KEY: self.state.orphan_marks,
                        WITHHELD_STATE_KEY: self.state.withheld,
                        NAMES_HIDDEN_STATE_KEY: self.state.names_hidden,
                        UNREAD_STATE_KEY: self.state.unread_kinds,
                        DRIFTED_ENVIRONMENTS_KEY: self.ardoq.drifted_environments(full_run=False),
                    }
                )
                self._keep_departed_names()
                self._keep_tree_copies(state)
                self._save_state(state, loaded)
                # An enrichment exists to re-push every tree, so one that could not
                # be read fails it as one Ardoq refused does.
                with self.state.results_lock:
                    unpushed = (
                        self.state.push_failures
                        | self.state.failed_trees
                        | self.state.discovery_failures
                    )
                problem = run_problem([], [], unpushed, False)
                if problem:
                    raise APIError(problem)
            except Exception as e:
                self._audit.log(
                    "intel_enrichment.failure", run_id=self.state.run_id, error=sanitize_for_log(e)
                )
                raise
            self._audit.log("intel_enrichment.complete", run_id=self.state.run_id)
            # With every provider the trees and their exposures are complete, so the
            # canonical model takes them as this run's batch. With only some, their
            # exposures would replace the others'.
            if not self.state.intel_limited:
                self.handoff.publish_canonical()
            self.handoff.record_data_quality_evidence()
            self.handoff.publish_read_model()

    def _run(self, full_resync: bool = False) -> None:
        self._log.info("SyncManager.run() started with %d connector(s).", len(self.connectors))

        state = self.store.load_state()
        # What a run or job that was stopped mid-write left on the volume.
        self.store.sweep_orphans()
        # As read, to tell what an operator's command saves while this run is going.
        loaded = copy.deepcopy({key: state.get(key) for key in OPERATOR_STATE_KEYS})
        last_run_iso: Optional[str] = state.get("last_run_timestamp")
        last_processed_date: Optional[str] = state.get("last_processed_date")
        raw_prior_alerts = state.get("processed_alert_ids", [])
        prior_alert_ids: Tuple[str, ...] = (
            tuple(str(a) for a in raw_prior_alerts) if is_json_array(raw_prior_alerts) else ()
        )
        processed_alert_ids: Set[str] = set(prior_alert_ids)
        pending_buffers: Dict[str, List[Any]] = state.get("pending_buffers", {})
        pending_deletes: Dict[str, List[Any]] = state.get("pending_deletes", {})
        # {source_name: {item_id: iso_timestamp}}
        stale_items: Dict[str, Dict[str, Any]] = state.get("stale_items", {})
        last_ardoq_push_iso: Optional[str] = state.get("last_ardoq_push_timestamp")

        now = utc_now()
        today_str = now.strftime("%Y-%m-%d")

        # The alert window starts on the last run's day. When that day is already
        # today, an older date's cache can be dropped immediately; when crossing
        # midnight from an earlier day, the earlier day's IDs are kept during this
        # bridge read and dropped once the window advances to today.
        last_run_day = (parse_iso_utc(last_run_iso) or now).strftime("%Y-%m-%d")
        carried_day_alerts: Set[str] = set()
        if last_processed_date != today_str:
            if last_run_day == today_str:
                self._log.info("Day rollover detected. Resetting dedup cache.")
                processed_alert_ids = set()
                prior_alert_ids = ()
                last_processed_date = today_str
            else:
                carried_day_alerts = set(processed_alert_ids)
        recorded_alert_ids = processed_alert_ids
        if full_resync:
            self._log.info("Full resync: reading every item and clearing the dedup cache.")
            last_run_iso = None
            processed_alert_ids = set()
            prior_alert_ids = ()
            carried_day_alerts = set()

        drifted = state.get(DRIFTED_ENVIRONMENTS_KEY)
        carried_drift = (
            [env for env in drifted if isinstance(env, int)] if is_json_array(drifted) else []
        )
        if carried_drift:
            self.ardoq.carry_drift(carried_drift)
        self._record_masking(state)

        self._hold_back_restoring(state)
        self._resync_flat_for_drift = bool(carried_drift)
        self._flat_resends = {}
        self.state.withheld_this_run = set()
        # Each source's markers as they were: _run_connectors replaces a source's
        # mapping, it never changes one in place.
        prior_stale = dict(stale_items)
        self._run_connectors(
            now,
            last_run_iso,
            processed_alert_ids,
            stale_items,
            pending_buffers,
            pending_deletes,
        )

        # Whatever is buffered for an environment being renamed back is pushed
        # now: after the last such run it would go there without its masking.
        at_once = carried_drift or self.ardoq.renaming_back is True
        if should_push(pending_buffers, pending_deletes, last_ardoq_push_iso, now) or (
            at_once and (any(pending_buffers.values()) or any(pending_deletes.values()))
        ):
            self._push_pending(pending_buffers, pending_deletes)
            self._catch_up_flat_deletes()
            if not self.state.push_failures:
                # A failed push keeps its buffer, which the next run pushes at once.
                last_ardoq_push_iso = now.isoformat()
        elif carried_drift and self._flat_keep:
            self._catch_up_flat_deletes()
        self._resend_flat_catalogues()

        marks = state.get(ORPHAN_STATE_KEY)
        self.state.orphan_marks = marks if is_json_object(marks) else {}
        withheld = state.get(WITHHELD_STATE_KEY)
        self.state.withheld = withheld if is_json_object(withheld) else {}
        self.state.names_hidden = _names_hidden(state.get(NAMES_HIDDEN_STATE_KEY))
        unread = state.get(UNREAD_STATE_KEY)
        self.state.unread_kinds = unread if is_json_object(unread) else {}
        copies = state.get(TREE_COPY_STATE_KEY)
        self.state.tree_copies = copies if is_json_object(copies) else {}
        self.trees.push_model_trees()
        self.trees.reconcile_repository_links()
        self.trees.reconcile_threat_model_links()
        self.trees.reconcile_runtime_links()
        self.trees.reconcile_threat_engine_links()
        self.trees.reconcile_servicenow_links()
        self.trees.reconcile_terraform_links()
        self.trees.reconcile_kubernetes_links()
        self.trees.reconcile_aws_iam_links()
        self.trees.reconcile_gcp_identity_links()
        self.trees.reconcile_oci_identity_links()
        self.trees.reconcile_design_links()

        # Before the state: it records these sources' alerts as processed, and a
        # catalog written after it could be lost with nothing to read them again.
        uncommitted = self.lifecycle.commit_native_catalogs()
        if uncommitted:
            for connector in self.connectors:
                if connector.supports_native_delta:
                    self.state.record_read_failure(connector.source_name)
            self._log.error(
                "The catalog of %s could not be written; its alerts are read again on the "
                "next run.",
                sanitize_for_log(", ".join(sorted(uncommitted))),
            )
            self._audit.log(
                "run.native_catalog.failure", run_id=self.state.run_id, catalogs=sorted(uncommitted)
            )
            if not full_resync:
                # The readers added this run's alerts to the set the state would record.
                recorded_alert_ids = set(prior_alert_ids)
        elif not (full_resync and self.state.failed_sources):
            recorded_alert_ids = processed_alert_ids
        # A failed full resync keeps the cache it cleared, as if it never ran.
        state.update(
            self._native_delta_state(
                now,
                last_processed_date,
                recorded_alert_ids,
                prior_alert_ids=prior_alert_ids,
                carried_day_alerts=carried_day_alerts,
            )
        )
        discovery_failures = self.state.discovery_failures
        unpushed = self._roll_back_unpushed_trees(stale_items, prior_stale)
        has_tripped = bool(self.lifecycle.tripped_sources)
        full_run = (
            self._source_filter is None
            and not self.state.push_failures
            and not self.state.failed_sources
            and not self.state.failed_trees
            and not self.state.delta_incomplete
            and not has_tripped
            and not discovery_failures
        )
        if MASKING_STATE_KEY in state:
            # An environment that was being renamed back is done after a whole run.
            state[MASKING_STATE_KEY] = self.ardoq.settled_masking_states(full_run)
        self._keep_departed_names(full_run and not self.state.withheld_this_run)
        state.update(
            {
                "pending_buffers": pending_buffers,
                "pending_deletes": pending_deletes,
                "stale_items": stale_items,
                "last_ardoq_push_timestamp": last_ardoq_push_iso,
                ORPHAN_STATE_KEY: self.state.orphan_marks,
                WITHHELD_STATE_KEY: self.state.withheld,
                NAMES_HIDDEN_STATE_KEY: self.state.names_hidden,
                UNREAD_STATE_KEY: self.state.unread_kinds,
                LIFECYCLE_WITHHELD_KEY: self._lifecycle_withheld(state, now),
                DRIFTED_ENVIRONMENTS_KEY: self.ardoq.drifted_environments(full_run=full_run),
            }
        )
        self._keep_tree_copies(state)
        self._save_state(state, loaded)
        # Only now: the saved state holds every change these catalogs would hide. One
        # that cannot be written is logged there, and its next diff finds its changes.
        self.lifecycle.commit_catalogs(exclude=unpushed)
        self.handoff.publish_to_unity_catalog(stale_items, pending_buffers, pending_deletes, now)
        self.handoff.publish_canonical()
        self.handoff.record_data_quality_evidence()
        # Nothing after link reconciliation reads the pushed trees: they are let go
        # before the readiness check, which may wait on a slow environment.
        scorecards = self.handoff.scorecard_rows()
        self._release_trees()
        self.handoff.record_ardoq_readiness()
        self.handoff.publish_read_model(self.handoff.run_results(stale_items), scorecards)
        self._release_run_data()
        with self.state.results_lock:
            failed = sorted(
                self.state.failed_sources | self.state.failed_trees | discovery_failures
            )
        problem = run_problem(
            [c.source_name for c in self.connectors] + sorted(discovery_failures),
            failed,
            self.state.push_failures,
            self._source_filter is not None,
        )
        if problem:
            # Raised after the state, catalogs and evidence are saved, so the run's
            # good work is kept; run() audits run.failure and the job fails.
            raise APIError(problem)
        # A run that finishes can still have lost sources; monitoring reads this field.
        self._audit.log(
            "run.complete",
            run_id=self.state.run_id,
            connectors=len(self.connectors),
            failed_sources=",".join(failed) or "none",
        )
        if failed:
            self._log.warning("Sync complete; %s did not finish.", ", ".join(failed))
            return
        self._log.info("Sync complete.")

    def _record_masking(self, state: Dict[str, Any]) -> None:
        """Keeps, with the sync state, the state each Ardoq environment that may be
        masked is in (ADR 0061); the client audits each change, and refuses the
        run where an environment holds pseudonyms it could not find again. A
        deployment that never masked keeps nothing. Before that, the run is
        refused where the deployment's masking settings do not agree."""
        check_masking_agreement(
            self._flags,
            self.state.settings,
            self._shared_warehouse,
            formerly_masked=bool(state.get(MASKING_STATE_KEY)),
        )
        states = self.ardoq.masking_states(state.get(MASKING_STATE_KEY))
        if states or MASKING_STATE_KEY in state:
            state[MASKING_STATE_KEY] = states
        self.ardoq.open_departed_names(self.store, state, self.state.run_id)

    def _keep_departed_names(self, whole_run: bool = False) -> None:
        """Has the record of the names of the masked trees (ADR 0061) kept in
        its store at the end of a run; each push had it written before, so
        this adds only what the end of a run decides. After a ``whole_run``,
        one that failed nowhere and held nothing back, what left is dated. A
        record that cannot be written is logged: the names are in the store
        already, and the next whole run dates them again."""
        try:
            self.ardoq.keep_departed_names(whole_run)
        except MaskingRecordError as e:
            self._log.error(
                "Could not keep the record of the names of the masked trees: %s",
                sanitize_for_log(e),
            )

    def _hold_back_restoring(self, state: Mapping[str, Any]) -> None:
        """Takes out of this run every source whose workspace a phased restore has
        started on and not finished: pushing into it would mix the sources' current
        records with a backup that is partly applied. They count as failed."""
        marks = state.get(RESTORES_STATE_KEY)
        restoring: Set[str] = set(marks) if is_json_object(marks) else set()
        held = [c for c in self.connectors if c.get_ardoq_workspace_id() in restoring]
        if not held:
            return
        names = sorted(c.source_name for c in held)
        self._log.error(
            "A restore of the workspace of %s has not finished; run it again, or reset "
            "the sync state. They are left out of this run.",
            ", ".join(names),
        )
        self._audit.log("run.restore_pending", run_id=self.state.run_id, sources=",".join(names))
        self.state.excluded = self.state.excluded + held
        self.connectors = [c for c in self.connectors if c not in held]
        with self.state.results_lock:
            self.state.discovery_failures = self.state.discovery_failures | set(names)

    def _roll_back_unpushed_trees(
        self, stale_items: Dict[str, Dict[str, Any]], prior_stale: Mapping[str, Dict[str, Any]]
    ) -> Set[str]:
        """Puts a source whose tree did not reach Ardoq back where it was before this
        run, and returns those sources.

        Its catalogue diff ran before its tree was built: left alone, the stale
        markers would age items Ardoq never heard about, the committed catalogue would
        hide the changes from the next run, and the run would publish the source as
        synced. So its markers are restored, its changes and canonical records are
        dropped, and the caller leaves its catalogue uncommitted.
        """
        with self.state.results_lock:
            unpushed = set(self.state.failed_trees)
        for source in sorted(unpushed):
            if source in prior_stale:
                stale_items[source] = prior_stale[source]
            else:
                stale_items.pop(source, None)
            self.state.changes.pop(source, None)
            release(self.state.canonical_records.pop(source, None))
            self.state.canonical_exposures.pop(source, None)
        return unpushed

    def _lifecycle_withheld(self, state: Mapping[str, Any], now: datetime) -> Dict[str, Any]:
        """The items the catalogue breaker holds back, per source, for the operator to
        accept (``accept_withheld_items``). A source that ran without tripping it has
        nothing withheld any more; one that did not run keeps what it had."""
        stored = state.get(LIFECYCLE_WITHHELD_KEY)
        withheld: Dict[str, Any] = dict(stored) if is_json_object(stored) else {}
        held = self.lifecycle.withheld_items
        with self.state.results_lock:
            failed = set(self.state.failed_sources)
        for connector in self.connectors:
            source = connector.source_name
            if source in held:
                withheld[source] = {
                    "workspace_id": connector.get_ardoq_workspace_id(),
                    "ids": held[source],
                    "at": now.isoformat(),
                }
            elif source not in failed:
                withheld.pop(source, None)
        return withheld

    def _keep_tree_copies(self, state: Dict[str, Any]) -> None:
        """Puts the run's records of the trees' Bronze copies in ``state``, and
        no key at all when no source keeps one (sync/manager_tree_gaps.py)."""
        if self.state.tree_copies:
            state[TREE_COPY_STATE_KEY] = self.state.tree_copies
        else:
            state.pop(TREE_COPY_STATE_KEY, None)

    def _save_state(self, state: Dict[str, Any], loaded: Mapping[str, Any]) -> None:
        """Saves the run's state, joined with what an operator's command saved since
        the run read it (``merge_operator_state``)."""
        try:
            on_disk = self.store.load_state()
        except IntegrationError as e:
            # The save below replaces the file; what it held cannot be joined.
            self._log.error(
                "Could not re-read the sync state before saving it: %s", sanitize_for_log(e)
            )
            on_disk = None
        if is_json_object(on_disk):
            joined = merge_operator_state(state, loaded, on_disk)
            if joined:
                self._log.warning(
                    "The sync state changed while this run was going; kept its changes to %s.",
                    ", ".join(joined),
                )
                self._audit.log("state.merged", run_id=self.state.run_id, keys=",".join(joined))
        self.store.save_state(state)

    def _release_run_data(self) -> None:
        """Drops the estates this run read, once everything that takes them has, so
        they are not held while the run reports its outcome or by whatever keeps the
        manager afterwards."""
        with self.state.results_lock:
            extracted_held, self.state.extracted_records = self.state.extracted_records, {}
            held, self.state.canonical_records = self.state.canonical_records, {}
        for records in (*extracted_held.values(), *held.values()):
            release(records)
        discard = getattr(self.lifecycle, "discard_staged_catalogs", None)
        if callable(discard):
            discard()
        self.state.canonical_exposures = {}
        self._release_trees()
        release_finops(self.connectors)
        for connector in self.connectors:
            connector.release_run_data()

    def _release_trees(self) -> None:
        """Drops the trees this run pushed and the indexes built from them."""
        self.state.pushed_trees = {}
        self.state.threat_matches = {}
        self.state.threat_unread = {}
        self.state.runtime_index = RuntimeResourceIndex()
        self.state.runtime_bindings = None

    def _native_delta_state(
        self,
        now: datetime,
        last_processed_date: Optional[str],
        processed_alert_ids: Set[str],
        prior_alert_ids: Tuple[str, ...] = (),
        carried_day_alerts: Optional[Set[str]] = None,
    ) -> Dict[str, Any]:
        """What this run may record about the alert window of the native-delta sources.

        They read their changes since ``last_run_timestamp``. A run in which none of
        them ran (left out by a source filter, or switched off) records nothing, so
        the window and the dedup cache stay where they were. A run in which one
        failed, or left alerts unread, records only the dedup cache: what was
        processed stays processed, and the window stays put so the rest is read
        again.
        """
        ran = {c.source_name for c in self.connectors if c.supports_native_delta}
        if not ran or any(c.supports_native_delta for c in self.state.excluded):
            return {}
        with self.state.results_lock:
            unfinished = ran & (self.state.failed_sources | self.state.delta_incomplete)
        effective_ids = set(processed_alert_ids)
        effective_prior = prior_alert_ids
        effective_date = last_processed_date
        if not unfinished and carried_day_alerts:
            effective_ids -= carried_day_alerts
            effective_prior = tuple(a for a in prior_alert_ids if a not in carried_day_alerts)
            effective_date = now.strftime("%Y-%m-%d")
        return alert_window(
            now,
            effective_date,
            effective_ids,
            unfinished,
            self._log,
            prior_alert_ids=effective_prior,
        )

    def _run_connectors(
        self,
        now: datetime,
        last_run_iso: Optional[str],
        processed_alert_ids: Set[str],
        stale_items: Dict[str, Dict[str, Any]],
        pending_buffers: Dict[str, List[Any]],
        pending_deletes: Dict[str, List[Any]],
    ) -> None:
        """Runs every connector concurrently and merges their results into the buffers."""
        if not self.connectors:
            self._log.warning("No connectors are enabled - nothing to extract.")
            return
        # Bounded: each source's estate is in memory while it is read and pushed.
        workers = max(1, min(MAX_PARALLEL_SOURCES, len(self.connectors)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            future_to_connector = {
                executor.submit(
                    self._process_connector,
                    connector,
                    now,
                    last_run_iso,
                    processed_alert_ids,
                    # A copy: this thread replaces entries while the workers read.
                    dict(stale_items),
                ): connector
                for connector in self.connectors
            }

            # Results are merged on this thread only, so the shared buffers need no lock.
            for future in concurrent.futures.as_completed(future_to_connector):
                connector = future_to_connector[future]
                try:
                    updates, deletes, new_stale = future.result()
                except Exception as e:
                    self.state.record_read_failure(connector.source_name)
                    self._log.error(
                        "Connector %s failed: %s",
                        connector.source_name,
                        sanitize_for_log(e),
                        exc_info=True,
                    )
                    continue

                source_name = connector.source_name
                self.state.changes[source_name] = (len(updates), len(deletes))
                if not self.handoff.flat_catalog(source_name):
                    # Its tree carries these items, with their provenance and orphan
                    # handling; flat components would duplicate them, unowned.
                    stale_items[source_name] = new_stale
                    continue
                effective_updates = updates
                if self._resync_flat_for_drift:
                    whole = self._whole_flat_catalog(connector, new_stale)
                    effective_updates = merge_pending(whole, updates)
                    self._flat_keep[source_name] = self._names_to_keep(source_name, whole, deletes)
                if self.ardoq.flat_resend_due(source_name) is True:
                    # Sent this run to the environments whose masking changed
                    # alone; until one of them takes it, it stays due there.
                    # The items still in their grace period go too: they are
                    # held there under the names the state before gave them.
                    # Those are for the environments that hold them alone: one
                    # that never did is not given an item about to be deleted.
                    self._flat_resends[source_name] = (
                        self._whole_flat_catalog(connector, new_stale, in_grace=deletes),
                        set(new_stale),
                    )
                if effective_updates:
                    pending_buffers[source_name] = merge_pending(
                        pending_buffers.get(source_name, []), effective_updates
                    )
                if deletes:
                    pending_deletes[source_name] = merge_pending(
                        pending_deletes.get(source_name, []), deletes
                    )
                stale_items[source_name] = new_stale

    def _names_to_keep(
        self, source_name: str, active: Sequence[Any], deletes: Sequence[Any]
    ) -> Set[str]:
        """The names of the flat components ``source_name`` should have in Ardoq: its
        active items and the stored ones still in their grace period, without those
        this run deletes."""
        stored = self._stored_flat_catalog(source_name)
        names = {resolve_name(item) for item in (*active, *stored) if is_json_object(item)}
        gone = {resolve_name(item) for item in deletes if is_json_object(item)}
        return {name for name in names - gone if name}

    def _stored_flat_catalog(self, source_name: str) -> Iterable[Any]:
        """The catalogue a flat source keeps between runs, as this run left it
        where it staged one."""
        catalog_key = ENTRIO_CATALOG if not self._has_own_catalog(source_name) else source_name
        has_staged = getattr(self.lifecycle, "has_staged_catalog", None)
        prefer_staged = bool(callable(has_staged) and has_staged(catalog_key))
        if type(self.store) is DatabricksStore and hasattr(self.store, "_batches"):
            return self.store.stream_latest_catalog(catalog_key, prefer_staged=prefer_staged)
        return self.store.stream_catalog(catalog_key)

    def _has_own_catalog(self, source_name: str) -> bool:
        connector = self.handoff.connector_for(source_name)
        return connector is None or not connector.supports_native_delta

    def _catch_up_flat_deletes(self) -> None:
        """On environments that drifted, removes the flat components their sources
        no longer have: the deletes pushed while those environments were out."""
        for source_name, keep in sorted(self._flat_keep.items()):
            connector = self.handoff.connector_for(source_name)
            if connector is None or source_name in self.state.push_failures:
                continue
            self.ardoq.reconcile_carried_flat_items(
                connector.get_ardoq_workspace_id(), keep, source_name
            )

    def _resend_flat_catalogues(self) -> None:
        """Sends the whole catalogue of each flat source a change of masking made
        due to the environments whose state changed, and to no other: the
        names its unchanged items have there are those of the state before. A
        source whose catalogue one of them did not take is sent it again by
        the next run; where that was the primary environment, the source's
        push failed this run."""
        for source_name, (items, stale) in sorted(self._flat_resends.items()):
            connector = self.handoff.connector_for(source_name)
            if connector is None:
                continue
            workspace = connector.get_ardoq_workspace_id()
            in_grace: List[Any] = []
            active: List[Any] = []
            for item in items:
                kept_only = is_json_object(item) and str(catalog_item_id(item) or "") in stale
                (in_grace if kept_only else active).append(item)
            configured = self.state.configured
            operations = upsert_operations(active, workspace, source_name, configured)
            kept = upsert_operations(in_grace, workspace, source_name, configured)
            try:
                self.ardoq.resend_flat_catalogue(source_name, operations, workspace, kept)
            except Exception as e:
                self.state.record_push_failure([source_name])
                self._log.error(
                    "Sending the whole %s catalogue again after a change of masking failed; "
                    "it is sent again next run: %s",
                    sanitize_for_log(source_name, 64),
                    sanitize_for_log(e),
                )
        self._flat_resends = {}

    def _whole_flat_catalog(
        self,
        connector: SourceConnector,
        stale_markers: Mapping[str, Any],
        in_grace: Optional[Sequence[Any]] = None,
    ) -> List[Any]:
        """Every active item of a flat source, to send again to an environment that
        drifted: what the source returned this run, or, for a native-delta source
        whose read holds only what changed, its stored catalogue without the items
        marked stale. Given this run's deletes as ``in_grace``, the stored items
        still in their grace period too, for an environment whose masking changed:
        it holds them under the names the state before gave them. The ones this
        run deletes are not among them."""
        source_name = connector.source_name
        with self.state.results_lock:
            records = self.state.extracted_records.get(source_name)
        if in_grace is not None:
            return self._catalog_in_grace(connector, records, stale_markers, in_grace)
        if records is not None:
            return list(records)
        if not connector.supports_native_delta:
            return []
        if type(self.store) is DatabricksStore and hasattr(self.store, "_batches"):
            has_staged = getattr(self.lifecycle, "has_staged_catalog", None)
            prefer_staged = bool(callable(has_staged) and has_staged(ENTRIO_CATALOG))
            stale_ids = set(stale_markers)
            return [
                item
                for item in self.store.stream_latest_catalog(
                    ENTRIO_CATALOG, prefer_staged=prefer_staged
                )
                if not (is_json_object(item) and str(item.get("entrioID") or "") in stale_ids)
            ]
        return self.handoff.native_catalog(stale_markers)

    def _catalog_in_grace(
        self,
        connector: SourceConnector,
        records: Optional[Collection[Any]],
        stale_markers: Mapping[str, Any],
        deletes: Sequence[Any],
    ) -> List[Any]:
        """The items of a flat source this run read and the stored ones marked
        stale and still kept, without this run's deletes. A native-delta source's
        stored catalogue holds both."""
        gone = {resolve_name(item) for item in deletes if is_json_object(item)}
        if records is not None:
            stale = set(stale_markers)
            kept = [
                item
                for item in self._stored_flat_catalog(connector.source_name)
                if is_json_object(item) and str(catalog_item_id(item) or "") in stale
            ]
            items = merge_pending(kept, list(records))
        elif connector.supports_native_delta:
            items = list(self._stored_flat_catalog(connector.source_name))
        else:
            return []
        return [item for item in items if not (is_json_object(item) and resolve_name(item) in gone)]

    def _push_pending(
        self, pending_buffers: Dict[str, List[Any]], pending_deletes: Dict[str, List[Any]]
    ) -> None:
        """Flushes the buffered upserts and deletes to Ardoq, per source workspace;
        a source whose push failed keeps its buffer and fails the run."""
        self.state.record_push_failure(
            push_pending(
                self.ardoq,
                pending_buffers,
                pending_deletes,
                lambda source: (
                    self.handoff.connector_for(source)
                    if self.handoff.flat_catalog(source)
                    else None
                ),
                lambda source: self.handoff.connector_for(source) is not None,
                self._log,
                self.state.configured,
            )
        )

    def _process_connector(
        self,
        connector: SourceConnector,
        now: datetime,
        last_run_iso: Optional[str],
        processed_alert_ids: Set[str],
        stale_items: Dict[str, Dict[str, Any]],
    ) -> ConnectorResult:
        """Extracts one connector's data. Runs on a worker thread."""
        source_name = connector.source_name
        self._log.info("Processing connector %s", source_name)

        if connector.supports_native_delta:
            if isinstance(connector, EntrioDeltaSource):
                reader = EntrioAlertReader(
                    self.store, self._alert_lock, self._log, lifecycle=self.lifecycle
                )
                updates, unread = reader.read(
                    source_name,
                    connector,
                    now,
                    last_run_iso,
                    processed_alert_ids,
                    stale_items=stale_items,
                )
                if unread:
                    with self.state.results_lock:
                        self.state.delta_incomplete.add(source_name)
                    self._log.error(
                        "[%s] %d changed company(ies) could not be read; their alerts are read "
                        "again on the next run.",
                        source_name,
                        unread,
                    )
                self._record_extracted(source_name, len(updates))
                if (
                    type(self.lifecycle) is LifecycleOrchestrator
                    and reader.last_catalog is not None
                ):
                    if self.state.canonical is not None and not unread:
                        stale_ids = set(reader.last_stale_markers)
                        self.handoff.keep_canonical(
                            source_name,
                            [
                                item
                                for item in reader.last_catalog
                                if not (
                                    is_json_object(item)
                                    and str(item.get("entrioID") or "") in stale_ids
                                )
                            ],
                        )
                else:
                    self.handoff.capture_native_catalog(source_name, reader.last_stale_markers)
                return updates, reader.last_deleted, reader.last_stale_markers
            self._log.error(
                "%s declares native delta support but does not implement the "
                "native-delta interface - falling back to full fetch and local diff.",
                source_name,
            )

        current_data = connector.fetch_data()
        # Now, not when its tree is built: every other source is read in between.
        spill_finops(connector)
        self.store.write_source_raw(source_name, current_data)
        self._record_extracted(source_name, len(current_data))
        diff = self.lifecycle.process_catalog_diff(source_name, current_data, stale_items, now)
        kept: Collection[Dict[str, Any]] = (
            spilled(current_data, f"{source_name} extracted", redact=False) if current_data else []
        )
        with self.state.results_lock:
            self.state.extracted_records[source_name] = kept
        return diff

    def _record_extracted(self, source_name: str, count: int) -> None:
        with self.state.results_lock:
            self.state.extracted[source_name] = count
