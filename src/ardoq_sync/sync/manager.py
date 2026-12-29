import concurrent.futures
import contextlib
import copy
import logging
from datetime import datetime
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Collection,
    ContextManager,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel.enricher import ThreatIntelEnricher, build_enricher
from ardoq_sync.masking.agreement import check_masking_agreement
from ardoq_sync.masking.departed import MaskingRecordError
from ardoq_sync.masking.policy import MASKING_STATE_KEY
from ardoq_sync.publish_target import NOT_UPDATED, TARGET_NONE, claim_state
from ardoq_sync.source_descriptors import reads_native_delta
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.state_file import RESTORES_STATE_KEY
from ardoq_sync.sync.aligner import (
    NAMES_HIDDEN_STATE_KEY,
    ORPHAN_STATE_KEY,
    WITHHELD_STATE_KEY,
)
from ardoq_sync.sync.canonical_handoff import release, release_finops, spill_finops, spilled
from ardoq_sync.sync.catalog_ops import (
    should_push,
)
from ardoq_sync.sync.connector_discovery import discover_connectors
from ardoq_sync.sync.design_workspace import decided_flags
from ardoq_sync.sync.entrio_enrichment import build_entrio_enrichment
from ardoq_sync.sync.flat_catalogues import ConnectorResult, FlatCatalogues
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.lifecycle import (
    LIFECYCLE_WITHHELD_KEY,
)
from ardoq_sync.sync.manager_handoff import (
    SyncHandoffPublisher,
    SyncRunState,
)
from ardoq_sync.sync.manager_tree_gaps import TREE_COPY_STATE_KEY, copies_taken_away
from ardoq_sync.sync.manager_trees import TreeSyncRunner
from ardoq_sync.sync.merged_records import build_merged_records
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.pushed_names import drop_taken_away, keep_records, kept_records
from ardoq_sync.sync.read_model import ReadModelPublisher, build_read_model_publisher
from ardoq_sync.sync.rotation_posture import (
    build_rotation_posture,
)
from ardoq_sync.sync.run_records import (
    OPERATOR_STATE_KEYS,
    merge_operator_state,
    run_problem,
)
from ardoq_sync.sync.run_switches import PinnedFlags, orphans_judged
from ardoq_sync.sync.runtime_resources import (
    RuntimeResourceIndex,
)
from ardoq_sync.sync.tree_alignment import start_saved_marks_over
from ardoq_sync.sync.unity_catalog import (
    UnityCatalogPublisher,
    build_publisher,
    configured_warehouse_client,
    new_run_id,
)
from ardoq_sync.sync.unread_kinds import UNREAD_STATE_KEY
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, IntegrationError
from ardoq_sync.utils.feature_flags import (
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


def _names_hidden(held: object) -> Dict[str, bool]:
    """The record of whether each source's last tree hid its names, as state
    holds it; an entry that is not a yes or a no is unknown, and left out."""
    if not is_json_object(held):
        return {}
    return {key: said for key, said in held.items() if isinstance(said, bool)}


class SyncManager:
    """Orchestrates the ETL process across all configured source connectors concurrently.

    It reads the sources and keeps the sync state itself, and is composed of three
    collaborators that work on the same ``SyncRunState``: ``trees`` builds and
    pushes the model trees and joins them, ``flat`` buffers and pushes the
    catalogues of the sources that build no tree, and ``handoff`` publishes and
    stages what the run produced. What the manager and they share (the store,
    the Ardoq client, the connectors, the logger) is read from ``state``."""

    def __init__(
        self,
        flags: FeatureFlags,
        sources: Optional[Sequence[str]] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        """``sources`` limits the run to those connectors (source names, any case).
        ``settings`` are the run's, handed on to everything the manager builds;
        without them each part reads the settings in force."""
        flags = PinnedFlags(flags)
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
        self.flat = FlatCatalogues(self.state, self.handoff)
        # One client of the configured warehouse for every publisher, built when the
        # first needs it, so they share one credential, token cache and sessions.
        self._warehouse: Optional[SqlWarehouseClient] = None

        self._init_connectors()
        self.state.intel_enricher = self._init_threat_intel()
        self.state.uc_publisher = self._init_unity_catalog()
        self.state.canonical = self._init_canonical()
        self.state.read_model = self._init_read_model()
        self.state.rotation_posture = build_rotation_posture(
            flags, self._shared_warehouse, self.state.settings
        )
        self.state.merged = build_merged_records(flags, self._shared_warehouse, self.state.settings)
        self.state.entrio_enrichment = build_entrio_enrichment(
            flags, self.state.store, self._shared_warehouse, self.state.settings
        )
        # What the connectors were built with decides these, not a second read
        # of a flag.
        self.state.decided_flags = decided_flags([*self.state.connectors, *self.state.excluded])
        if self.state.publishes:
            self.state.ardoq = ArdoqMultiClient(
                flags, settings=ardoq_settings(flags, active, self.state.decided_flags)
            )
        else:
            # No client is built, so nothing of this run can reach Ardoq (ADR 0072).
            self.state.log.warning("%s; no Ardoq client is built.", NOT_UPDATED)

    def _init_threat_intel(self) -> Optional[ThreatIntelEnricher]:
        try:
            enricher = build_enricher(self.state.flags, self.state.configured)
        except Exception as e:
            self.state.log.error(
                "Failed to initialise threat-intel enrichment: %s", sanitize_for_log(e)
            )
            return None
        if enricher is not None:
            self.state.log.info(
                "Threat-intel enrichment enabled: %s.", ", ".join(enricher.providers)
            )
        return enricher

    def _shared_warehouse(self) -> SqlWarehouseClient:
        if self._warehouse is None:
            self._warehouse = configured_warehouse_client(self.state.configured)
        return self._warehouse

    def _init_unity_catalog(self) -> Optional[UnityCatalogPublisher]:
        try:
            publisher = build_publisher(
                self.state.flags, self.state.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self.state.log.error(
                "Failed to initialise Unity Catalog publishing: %s", sanitize_for_log(e)
            )
            return None
        if publisher is not None:
            self.state.log.info(
                "Publishing catalogs to Unity Catalog schema %s.", publisher.schema_name
            )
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
                self.state.flags, self.state.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self.state.log.error(
                "Failed to initialise the canonical data model: %s", sanitize_for_log(e)
            )
            return None
        if orchestrator is not None:
            self.state.log.info(
                "Canonical data model on, run by the %s.",
                "sync" if orchestrator.execution == EXECUTION_SYNC else "canonical job",
            )
        return orchestrator

    def _init_read_model(self) -> Optional[ReadModelPublisher]:
        try:
            return build_read_model_publisher(
                self.state.flags, self.state.store, self._shared_warehouse, self.state.configured
            )
        except Exception as e:
            self.state.log.error(
                "Failed to initialise read-model publishing: %s", sanitize_for_log(e)
            )
            return None

    def _init_connectors(self) -> None:
        """Every enabled connector, then the run's source filter."""
        self.state.connectors = discover_connectors(
            self.state.flags, self.state.log, self.state.discovery_failures, self.state.configured
        )
        self.state.entrio_connector = next(
            (c for c in self.state.connectors if reads_native_delta(c.source_name)), None
        )
        if self._source_filter is not None:
            self._apply_source_filter(self._source_filter)

    def _apply_source_filter(self, requested: Set[str]) -> None:
        enabled = {c.source_name.lower() for c in self.state.connectors}
        missing = sorted(requested - enabled)
        if missing:
            raise ConfigurationError(f"Requested sources are not enabled: {', '.join(missing)}.")
        self.state.excluded = [
            c for c in self.state.connectors if c.source_name.lower() not in requested
        ]
        self.state.connectors = [
            c for c in self.state.connectors if c.source_name.lower() in requested
        ]
        self.state.log.info(
            "Limited this run to %s.", ", ".join(c.source_name for c in self.state.connectors)
        )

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
            (f"connector {c.source_name}", c.close)
            for c in self.state.connectors + self.state.excluded
        ]
        if self.state.publishes:
            closers.append(("the Ardoq client", self.state.ardoq.close))
        if self._warehouse is not None:
            closers.append(("the SQL warehouse client", self._warehouse.close))
        if self.state.intel_enricher is not None:
            closers.append(("the threat-intel clients", self.state.intel_enricher.close))
        for what, close in closers:
            try:
                close()
            except Exception as e:
                self.state.log.warning("Could not close %s: %s", what, sanitize_for_log(e))

    def run(self, request_id: Optional[str] = None, full_resync: bool = False) -> None:
        """``request_id`` is the API job that asked for this run, when there is one.

        ``full_resync`` re-reads the filtered native-delta sources from the start
        instead of from their last run, and clears their alert dedup cache.
        The connectors are closed when the run ends, however it ends.
        """
        with self._audit_of_target(), contextlib.closing(self):
            if full_resync:
                self._require_native_delta_filter()
            # One ID joins this run's audit events, evidence and Unity Catalog sync_runs rows.
            self.state.run_id = new_run_id(utc_now())
            self.state.request_id = request_id
            details: Dict[str, Any] = {"connectors": len(self.state.connectors)}
            if request_id:
                details["request_id"] = request_id
            if self._source_filter is not None:
                details["sources"] = sorted(c.source_name for c in self.state.connectors)
            if full_resync:
                details["full_resync"] = True
            self.state.audit.log("run.start", run_id=self.state.run_id, **details)
            try:
                self._run(full_resync)
            except BaseException as e:
                # Without this a crashed or terminated run is indistinguishable from one
                # still running.
                error = sanitize_for_log(e) or type(e).__name__
                self.state.audit.log("run.failure", run_id=self.state.run_id, error=error)
                raise

    def _audit_of_target(self) -> ContextManager[None]:
        """Has every audit event written while this run goes, by the manager
        or by anything it calls, say where the run publishes: nothing where
        that is Ardoq, as before, and ``publish_target: none`` where it is
        nowhere (ADR 0072). The event that says the run failed is one of them."""
        if self.state.publishes:
            return contextlib.nullcontext()
        return AuditLogger.bound(publish_target=TARGET_NONE)

    def _drifted_environments(self, full_run: bool) -> List[int]:
        """The secondary environments this run leaves drifted; none where no
        environment exists."""
        if not self.state.publishes:
            return []
        # An environment is caught up by the deletions of a whole run, and there are
        # none while a switch of the aligner is off, nor of a source that was
        # held back (ADR 0088).
        caught_up = (
            full_run and orphans_judged(self.state.flags) and not self.state.withheld_this_run
        )
        return self.state.ardoq.drifted_environments(full_run=caught_up)

    def _require_native_delta_filter(self) -> None:
        if self._source_filter is None or not self.state.connectors:
            raise ConfigurationError("A full resync must name the sources to resync.")
        other = sorted(c.source_name for c in self.state.connectors if not c.supports_native_delta)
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
        with self._audit_of_target(), contextlib.closing(self):
            if self.state.intel_enricher is None:
                raise ConfigurationError("No threat-intel provider is enabled and configured.")
            if providers:
                limited = self.state.intel_enricher.limited_to(providers)
                self.state.intel_limited = set(limited.providers) != set(
                    self.state.intel_enricher.providers
                )
                self.state.intel_enricher = limited
            self.state.run_id = new_run_id(utc_now())
            details: Dict[str, Any] = {"providers": sorted(self.state.intel_enricher.providers)}
            if request_id:
                details["request_id"] = request_id
            self.state.audit.log("intel_enrichment.start", run_id=self.state.run_id, **details)
            try:
                state = dict(self.state.store.load_state())
                # Before anything is written: a state of the other publishing
                # target is refused (ADR 0072).
                claim_state(self.state.settings, state, self.state.store.save_state)
                loaded = copy.deepcopy({key: state.get(key) for key in OPERATOR_STATE_KEYS})
                self.state.loaded = loaded
                start_saved_marks_over(self.state, state, utc_now())
                drifted = state.get(DRIFTED_ENVIRONMENTS_KEY)
                carried_drift = (
                    [env for env in drifted if isinstance(env, int)]
                    if is_json_array(drifted)
                    else []
                )
                if carried_drift and self.state.publishes:
                    self.state.ardoq.carry_drift(carried_drift)
                self._record_masking(state)
                self._hold_back_restoring(state)
                marks = state.get(ORPHAN_STATE_KEY)
                self.state.orphan_marks = dict(marks) if is_json_object(marks) else {}
                withheld = state.get(WITHHELD_STATE_KEY)
                self.state.withheld = dict(withheld) if is_json_object(withheld) else {}
                self.state.names_hidden = _names_hidden(state.get(NAMES_HIDDEN_STATE_KEY))
                self.state.pushed_names = kept_records(state)
                self.state.pushed_names_known = set(self.state.pushed_names)
                self.state.merged.recall(state)
                unread = state.get(UNREAD_STATE_KEY)
                self.state.unread_kinds = dict(unread) if is_json_object(unread) else {}
                copies = state.get(TREE_COPY_STATE_KEY)
                self.state.tree_copies = dict(copies) if is_json_object(copies) else {}
                self.state.tree_copies_known = set(self.state.tree_copies)
                self.state.withheld_this_run = set()
                self.trees.push_model_trees()
                state.update(
                    {
                        ORPHAN_STATE_KEY: self.state.orphan_marks,
                        WITHHELD_STATE_KEY: self.state.withheld,
                        NAMES_HIDDEN_STATE_KEY: self.state.names_hidden,
                        UNREAD_STATE_KEY: self.state.unread_kinds,
                        DRIFTED_ENVIRONMENTS_KEY: self._drifted_environments(full_run=False),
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
                problem = run_problem([], [], unpushed, False, self.state.publishes)
                if problem:
                    raise APIError(problem)
            except Exception as e:
                self.state.audit.log(
                    "intel_enrichment.failure", run_id=self.state.run_id, error=sanitize_for_log(e)
                )
                raise
            self.state.audit.log("intel_enrichment.complete", run_id=self.state.run_id)
            # With every provider the trees and their exposures are complete, so the
            # canonical model takes them as this run's batch. With only some, their
            # exposures would replace the others'.
            if not self.state.intel_limited:
                self.handoff.publish_canonical()
            self.handoff.record_data_quality_evidence()
            self.handoff.publish_read_model()

    def _run(self, full_resync: bool = False) -> None:
        self.state.log.info(
            "SyncManager.run() started with %d connector(s).", len(self.state.connectors)
        )

        state = self.state.store.load_state()
        # Before anything is written: a state of the other publishing target is
        # refused, and a run with no target marks the state it starts (ADR 0072).
        claim_state(self.state.settings, state, self.state.store.save_state)
        # As read, to tell what an operator's command saves while this run is going.
        loaded = copy.deepcopy({key: state.get(key) for key in OPERATOR_STATE_KEYS})
        self.state.loaded = loaded
        # Before the sweep, which may take a while: what an operator's command saves
        # meanwhile would be written over.
        start_saved_marks_over(self.state, state, utc_now())
        # What a run or job that was stopped mid-write left on the volume.
        self.state.store.sweep_orphans()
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
                self.state.log.info("Day rollover detected. Resetting dedup cache.")
                processed_alert_ids = set()
                prior_alert_ids = ()
                last_processed_date = today_str
            else:
                carried_day_alerts = set(processed_alert_ids)
        recorded_alert_ids = processed_alert_ids
        if full_resync:
            self.state.log.info("Full resync: reading every item and clearing the dedup cache.")
            last_run_iso = None
            processed_alert_ids = set()
            prior_alert_ids = ()
            carried_day_alerts = set()

        drifted = state.get(DRIFTED_ENVIRONMENTS_KEY)
        carried_drift = (
            [env for env in drifted if isinstance(env, int)] if is_json_array(drifted) else []
        )
        if carried_drift and self.state.publishes:
            self.state.ardoq.carry_drift(carried_drift)
        self._record_masking(state)

        self._hold_back_restoring(state)
        self.flat.begin(bool(carried_drift))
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

        if self.state.publishes:
            last_ardoq_push_iso = self._push_flat_catalogues(
                now, pending_buffers, pending_deletes, last_ardoq_push_iso, carried_drift
            )

        marks = state.get(ORPHAN_STATE_KEY)
        self.state.orphan_marks = marks if is_json_object(marks) else {}
        withheld = state.get(WITHHELD_STATE_KEY)
        self.state.withheld = withheld if is_json_object(withheld) else {}
        self.state.names_hidden = _names_hidden(state.get(NAMES_HIDDEN_STATE_KEY))
        self.state.pushed_names = kept_records(state)
        self.state.pushed_names_known = set(self.state.pushed_names)
        self.state.merged.recall(state)
        unread = state.get(UNREAD_STATE_KEY)
        self.state.unread_kinds = unread if is_json_object(unread) else {}
        copies = state.get(TREE_COPY_STATE_KEY)
        self.state.tree_copies = copies if is_json_object(copies) else {}
        self.state.tree_copies_known = set(self.state.tree_copies)
        self.trees.push_model_trees()
        self.trees.reconcile_links()

        # Before the state: it records these sources' alerts as processed, and a
        # catalog written after it could be lost with nothing to read them again.
        uncommitted = self.state.lifecycle.commit_native_catalogs()
        if uncommitted:
            for connector in self.state.connectors:
                if connector.supports_native_delta:
                    self.state.record_read_failure(connector.source_name)
            self.state.log.error(
                "The catalog of %s could not be written; its alerts are read again on the "
                "next run.",
                sanitize_for_log(", ".join(sorted(uncommitted))),
            )
            self.state.audit.log(
                "run.native_catalog.failure", run_id=self.state.run_id, catalogs=sorted(uncommitted)
            )
            if not full_resync:
                # The readers added this run's alerts to the set the state would record.
                recorded_alert_ids = set(prior_alert_ids)
        elif not (full_resync and self.state.failed_sources):
            recorded_alert_ids = processed_alert_ids
        # A failed full resync keeps the cache it cleared, as if it never ran.
        state.update(
            self.flat.alert_window(
                now,
                last_processed_date,
                recorded_alert_ids,
                prior_alert_ids=prior_alert_ids,
                carried_day_alerts=carried_day_alerts,
            )
        )
        discovery_failures = self.state.discovery_failures
        unpushed = self._roll_back_unpushed_trees(stale_items, prior_stale)
        has_tripped = bool(self.state.lifecycle.tripped_sources)
        full_run = (
            self._source_filter is None
            and not self.state.push_failures
            and not self.state.failed_sources
            and not self.state.failed_trees
            and not self.state.delta_incomplete
            and not has_tripped
            and not discovery_failures
        )
        if MASKING_STATE_KEY in state and self.state.publishes:
            # An environment that was being renamed back is done after a whole run.
            state[MASKING_STATE_KEY] = self.state.ardoq.settled_masking_states(full_run)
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
                DRIFTED_ENVIRONMENTS_KEY: self._drifted_environments(full_run),
            }
        )
        self._keep_tree_copies(state)
        self._save_state(state, loaded)
        # Only now: the saved state holds every change these catalogs would hide. One
        # that cannot be written is logged there, and its next diff finds its changes.
        self.state.lifecycle.commit_catalogs(exclude=unpushed)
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
            [c.source_name for c in self.state.connectors] + sorted(discovery_failures),
            failed,
            self.state.push_failures,
            self._source_filter is not None,
            self.state.publishes,
        )
        if problem:
            # Raised after the state, catalogs and evidence are saved, so the run's
            # good work is kept; run() audits run.failure and the job fails.
            raise APIError(problem)
        # A run that finishes can still have lost sources; monitoring reads this field.
        self.state.audit.log(
            "run.complete",
            run_id=self.state.run_id,
            connectors=len(self.state.connectors),
            failed_sources=",".join(failed) or "none",
        )
        if not self.state.publishes:
            self.state.log.warning("%s.", NOT_UPDATED)
        if failed:
            self.state.log.warning("Sync complete; %s did not finish.", ", ".join(failed))
            return
        self.state.log.info("Sync complete.")

    def _push_flat_catalogues(
        self,
        now: datetime,
        pending_buffers: Dict[str, List[Any]],
        pending_deletes: Dict[str, List[Any]],
        last_ardoq_push_iso: Optional[str],
        carried_drift: Sequence[int],
    ) -> Optional[str]:
        """Pushes what the flat sources buffered, when it is due, and returns
        when Ardoq last took a push: now, where this one went whole."""
        # Whatever is buffered for an environment being renamed back is pushed
        # now: after the last such run it would go there without its masking.
        at_once = carried_drift or self.state.ardoq.renaming_back is True
        if should_push(pending_buffers, pending_deletes, last_ardoq_push_iso, now) or (
            at_once and (any(pending_buffers.values()) or any(pending_deletes.values()))
        ):
            self.flat.push_pending(pending_buffers, pending_deletes)
            self.flat.catch_up_deletes()
            if not self.state.push_failures:
                # A failed push keeps its buffer, which the next run pushes at once.
                last_ardoq_push_iso = now.isoformat()
        elif carried_drift and self.flat.has_names_to_keep:
            self.flat.catch_up_deletes()
        self.flat.resend()
        return last_ardoq_push_iso

    def _record_masking(self, state: Dict[str, Any]) -> None:
        """Keeps, with the sync state, the state each Ardoq environment that may be
        masked is in (ADR 0061); the client audits each change, and refuses the
        run where an environment holds pseudonyms it could not find again. A
        deployment that never masked keeps nothing. Before that, the run is
        refused where the deployment's masking settings do not agree."""
        check_masking_agreement(
            self.state.flags,
            self.state.settings,
            self._shared_warehouse,
            formerly_masked=bool(state.get(MASKING_STATE_KEY)),
        )
        if not self.state.publishes:
            # No environment is pushed to, masked or not; what the deployment
            # publishes to Unity Catalog was checked above (ADR 0072).
            return
        states = self.state.ardoq.masking_states(state.get(MASKING_STATE_KEY))
        if states or MASKING_STATE_KEY in state:
            state[MASKING_STATE_KEY] = states
        self.state.ardoq.open_departed_names(self.state.store, state, self.state.run_id)

    def _keep_departed_names(self, whole_run: bool = False) -> None:
        """Has the record of the names of the masked trees (ADR 0061) kept in
        its store at the end of a run; each push had it written before, so
        this adds only what the end of a run decides. After a ``whole_run``,
        one that failed nowhere and held nothing back, what left is dated. A
        record that cannot be written is logged: the names are in the store
        already, and the next whole run dates them again. Where nothing is
        published there is no such record."""
        if not self.state.publishes:
            return
        try:
            self.state.ardoq.keep_departed_names(whole_run)
        except MaskingRecordError as e:
            self.state.log.error(
                "Could not keep the record of the names of the masked trees: %s",
                sanitize_for_log(e),
            )

    def _hold_back_restoring(self, state: Mapping[str, Any]) -> None:
        """Takes out of this run every source whose workspace a phased restore has
        started on and not finished: pushing into it would mix the sources' current
        records with a backup that is partly applied. They count as failed."""
        marks = state.get(RESTORES_STATE_KEY)
        restoring: Set[str] = set(marks) if is_json_object(marks) else set()
        held = [c for c in self.state.connectors if c.get_ardoq_workspace_id() in restoring]
        if not held:
            return
        names = sorted(c.source_name for c in held)
        self.state.log.error(
            "A restore of the workspace of %s has not finished; run it again, or reset "
            "the sync state. They are left out of this run.",
            ", ".join(names),
        )
        self.state.audit.log(
            "run.restore_pending", run_id=self.state.run_id, sources=",".join(names)
        )
        self.state.excluded = self.state.excluded + held
        self.state.connectors = [c for c in self.state.connectors if c not in held]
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
        held = self.state.lifecycle.withheld_items
        with self.state.results_lock:
            failed = set(self.state.failed_sources)
        for connector in self.state.connectors:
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
        no key at all when no source keeps one (sync/manager_tree_gaps.py);
        beside them, what each push named its nodes (sync/pushed_names.py)."""
        if self.state.tree_copies:
            state[TREE_COPY_STATE_KEY] = self.state.tree_copies
        else:
            state.pop(TREE_COPY_STATE_KEY, None)
        # Beside them: what each push named its nodes (sync/pushed_names.py).
        keep_records(state, self.state.pushed_names)
        # And which records stand behind another source's component (ADR 0086).
        self.state.merged.keep(state)

    def _save_state(self, state: Dict[str, Any], loaded: Mapping[str, Any]) -> None:
        """Saves the run's state, joined with what an operator's command saved since
        the run read it (``merge_operator_state``)."""
        try:
            on_disk = self.state.store.load_state()
        except IntegrationError as e:
            # The save below replaces the file; what it held cannot be joined.
            self.state.log.error(
                "Could not re-read the sync state before saving it: %s", sanitize_for_log(e)
            )
            on_disk = None
        if is_json_object(on_disk):
            joined = merge_operator_state(state, loaded, on_disk)
            if joined:
                self.state.log.warning(
                    "The sync state changed while this run was going; kept its changes to %s.",
                    ", ".join(joined),
                )
                self.state.audit.log(
                    "state.merged", run_id=self.state.run_id, keys=",".join(joined)
                )
            self._drop_names_taken_away(state, on_disk)
            self._drop_copies_taken_away(state, on_disk)
        self.state.store.save_state(state)

    def _drop_copies_taken_away(self, state: Dict[str, Any], on_disk: Mapping[str, Any]) -> None:
        """Leaves out of ``state`` the record of a tree's Bronze copy that a
        restore took out of the saved state while the run was going
        (``manager_tree_gaps.copies_taken_away``)."""
        copies: object = state.get(TREE_COPY_STATE_KEY)
        if not is_json_object(copies):
            return
        taken = copies_taken_away(copies, self.state.tree_copies_known, on_disk)
        if not taken:
            return
        kept = {key: held for key, held in copies.items() if key not in taken}
        if kept:
            state[TREE_COPY_STATE_KEY] = kept
        else:
            state.pop(TREE_COPY_STATE_KEY, None)
        self.state.log.warning(
            "The sync state changed while this run was going; %d record(s) of a tree's "
            "Bronze copy that a restore took away are not written back, and the next run "
            "spares what that tree lacks until a push has left its copy.",
            len(taken),
        )
        self.state.audit.log(
            "state.tree_copies.dropped", run_id=self.state.run_id, count=len(taken)
        )

    def _drop_names_taken_away(self, state: Dict[str, Any], on_disk: Mapping[str, Any]) -> None:
        """Leaves out of ``state`` what a restore took out of the saved state
        while the run was going: the record of what the last push named the
        nodes of a restored workspace (``pushed_names.drop_taken_away``)."""
        records = kept_records(state)
        taken = drop_taken_away(records, self.state.pushed_names_known, on_disk)
        if not taken:
            return
        keep_records(state, records)
        self.state.log.warning(
            "The sync state changed while this run was going; %d record(s) of the names "
            "of a tree that a restore took away are not written back.",
            taken,
        )
        self.state.audit.log("state.pushed_names.dropped", run_id=self.state.run_id, count=taken)

    def _release_run_data(self) -> None:
        """Drops the estates this run read, once everything that takes them has, so
        they are not held while the run reports its outcome or by whatever keeps the
        manager afterwards."""
        with self.state.results_lock:
            extracted_held, self.state.extracted_records = self.state.extracted_records, {}
            held, self.state.canonical_records = self.state.canonical_records, {}
        for records in (*extracted_held.values(), *held.values()):
            release(records)
        self.state.lifecycle.discard_staged_catalogs()
        self.state.canonical_exposures = {}
        self.state.kept_nodes = {}
        self.state.canonical_findings = {}
        self._release_trees()
        release_finops(self.state.connectors)
        for connector in self.state.connectors:
            connector.release_run_data()

    def _release_trees(self) -> None:
        """Drops the trees this run pushed and the indexes built from them."""
        self.state.pushed_trees = {}
        self.state.threat_matches = {}
        self.state.threat_unread = {}
        self.state.runtime_index = RuntimeResourceIndex()
        self.state.runtime_bindings = None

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
        if not self.state.connectors:
            self.state.log.warning("No connectors are enabled - nothing to extract.")
            return
        # Bounded: each source's estate is in memory while it is read and pushed.
        workers = max(1, min(MAX_PARALLEL_SOURCES, len(self.state.connectors)))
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
                for connector in self.state.connectors
            }

            # Results are merged on this thread only, so the shared buffers need no lock.
            for future in concurrent.futures.as_completed(future_to_connector):
                connector = future_to_connector[future]
                try:
                    updates, deletes, new_stale = future.result()
                except Exception as e:
                    self.state.record_read_failure(connector.source_name)
                    self.state.log.error(
                        "Connector %s failed: %s",
                        connector.source_name,
                        sanitize_for_log(e),
                        exc_info=True,
                    )
                    continue

                source_name = connector.source_name
                self.state.changes[source_name] = (len(updates), len(deletes))
                if not self.handoff.flat_catalog(source_name) or not self.state.publishes:
                    # Its tree carries these items, with their provenance and orphan
                    # handling; flat components would duplicate them, unowned. And
                    # where nothing is published nothing is buffered for a push that
                    # will not come: the changes are counted and the markers kept.
                    stale_items[source_name] = new_stale
                    continue
                self.flat.merge(
                    connector, (updates, deletes, new_stale), pending_buffers, pending_deletes
                )
                stale_items[source_name] = new_stale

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
        self.state.log.info("Processing connector %s", source_name)

        if connector.supports_native_delta:
            read = self.flat.read_native_delta(
                connector, now, last_run_iso, processed_alert_ids, stale_items
            )
            if read is not None:
                return read

        current_data = connector.fetch_data()
        # Now, not when its tree is built: every other source is read in between.
        spill_finops(connector)
        self.state.store.write_source_raw(source_name, current_data)
        self.state.record_extracted(source_name, len(current_data))
        diff = self.state.lifecycle.process_catalog_diff(
            source_name, current_data, stale_items, now, connector.read_report()
        )
        kept: Collection[Dict[str, Any]] = (
            spilled(current_data, f"{source_name} extracted", redact=False) if current_data else []
        )
        with self.state.results_lock:
            self.state.extracted_records[source_name] = kept
        return diff
