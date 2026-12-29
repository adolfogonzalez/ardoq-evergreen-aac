"""What ``SyncManager`` and its collaborators share during a run, and the
collaborator that publishes and stages a run's results once its sources are read."""

import logging
import threading
from datetime import datetime
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Protocol,
    Set,
    Tuple,
)

from ardoq_sync.architecture.design_decisions import design_records
from ardoq_sync.architecture.scorecard_fields import SOURCE_NAME as SCORECARD_SOURCE
from ardoq_sync.architecture_findings import SOURCE as FINDINGS_SOURCE
from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_scorecard import ScorecardRows, read_model_rows
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import DeclaresArchitecture
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel.enricher import ThreatIntelEnricher
from ardoq_sync.models import ResourceNode
from ardoq_sync.publish_target import (
    NOT_UPDATED,
    TARGET_NONE,
    PublishingOffError,
    publishing_off,
    refusal,
)
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.sync.ardoq_readiness import audit_after_sync
from ardoq_sync.sync.canonical_handoff import (
    accepted,
    finops_rows,
    release,
    spilled,
    staged_records,
    with_findings,
)
from ardoq_sync.sync.catalog_contract import CatalogLifecycle
from ardoq_sync.sync.entrio_enrichment import EntrioEnrichment
from ardoq_sync.sync.lifecycle import LifecycleOrchestrator
from ardoq_sync.sync.merged_records import MergedRecords
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.native_delta import (
    ENTRIO_CATALOG,
)
from ardoq_sync.sync.node_quality import SourceQuality
from ardoq_sync.sync.read_model import ReadModelPublisher
from ardoq_sync.sync.rotation_posture import RotationPosture
from ardoq_sync.sync.run_records import (
    data_quality_evidence,
    policy_evidence,
    run_results,
)
from ardoq_sync.sync.runtime_resources import (
    RuntimeLink,
    RuntimeResourceIndex,
)
from ardoq_sync.sync.staged_findings import FindingsStager
from ardoq_sync.sync.threat_engine import ThreatEngine, ThreatMatch
from ardoq_sync.sync.unity_catalog import (
    UnityCatalogPublisher,
)
from ardoq_sync.utils.feature_flags import (
    FeatureFlags,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

THREAT_INTEL_EVIDENCE_CATEGORY = "threat_intel"
# An enrichment limited to some of the enabled providers. Readers take the newest
# threat_intel envelope for the whole picture, so a partial one is filed apart.
THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY = "threat_intel_partial"
ARCHITECTURE_POLICY_EVIDENCE_CATEGORY = "architecture_policy"
DATA_QUALITY_EVIDENCE_CATEGORY = "data_quality"
# The evidence source of what the sync itself observed across its sources.
DATA_QUALITY_EVIDENCE_SOURCE = "SyncManager"


class CanonicalPublisher(Protocol):
    """What the sync asks of the canonical data model's stager. Declared here, and
    not imported, because the canonical package imports the sync's modules: only
    the manager names it, and only once a run needs it."""

    @property
    def execution(self) -> str: ...

    def publish(
        self,
        run_id: str,
        batches: Mapping[str, Collection[object]],
        exposures: Optional[Mapping[str, Collection[object]]] = None,
        finops: Optional[Mapping[str, Collection[object]]] = None,
    ) -> object: ...


class SyncRunState:
    """What one ``SyncManager`` and its collaborators share: the clients and
    publishers the manager builds, and what a run has read, pushed and failed at so
    far. The manager owns it; ``SyncHandoffPublisher`` and ``TreeSyncRunner`` are
    given it, so each names what it reads and changes."""

    def __init__(
        self,
        flags: FeatureFlags,
        log: logging.Logger,
        audit: AuditLogger,
        store: DatabricksStore,
        exposure_rows: Callable[[Any], List[Dict[str, Optional[str]]]],
        settings: Optional[EngineSettings] = None,
    ) -> None:
        self.flags = flags
        # The run's settings as the manager was handed them; None when it was not.
        self.configured = settings
        # The Ardoq client, built last, once the connectors and publishers
        # are; never built where nothing is published (ADR 0072).
        self._ardoq: Optional[ArdoqMultiClient] = None
        # The manager's own logger and audit trail: its collaborators write to them.
        self.log = log
        self.audit = audit
        self.store = store
        # A threat-intelligence report's exposures as the canonical model's rows;
        # the manager supplies it, since only the manager names that model.
        self.exposure_rows = exposure_rows
        self.lifecycle: CatalogLifecycle = LifecycleOrchestrator(store)
        self.threat_engine = ThreatEngine(settings)
        self.connectors: List[SourceConnector] = []
        # Connectors a source filter or an unfinished restore left out of the run.
        self.excluded: List[SourceConnector] = []
        self.entrio_connector: Optional[SourceConnector] = None
        self.intel_enricher: Optional[ThreatIntelEnricher] = None
        self.uc_publisher: Optional[UnityCatalogPublisher] = None
        self.canonical: Optional[CanonicalPublisher] = None
        self.read_model: Optional[ReadModelPublisher] = None
        # The rotation ledger's summaries, read once a run; None while the feature is off.
        self.rotation_posture: Optional[RotationPosture] = None
        # The names and vendors Entrio and the overrides give; None while it is off.
        self.entrio_enrichment: Optional[EntrioEnrichment] = None
        # The records that stand behind another source's component (ADR 0086).
        self.merged = MergedRecords()
        self.run_id: Optional[str] = None
        self.request_id: Optional[str] = None
        # The aligner's orphan marks, "<workspace>|<source>" -> {name: first missing};
        # None outside a sync run, when there is no state to keep them.
        self.orphan_marks: Optional[Dict[str, Dict[str, str]]] = None
        # What the run read of the keys an operator's command may change too, which
        # its save at the end is joined on (``merge_operator_state``).
        self.loaded: Dict[str, Any] = {}
        # Components a tripped aligner breaker held back, kept for the operator.
        self.withheld: Dict[str, Any] = {}
        # The flags read once, as a connector was built, by flag: what reads them
        # later in the run takes this decision and does not read them again.
        self.decided_flags: Dict[str, bool] = {}
        # Whether each source's last tree hid its names, by "<workspace>|<source>".
        self.names_hidden: Dict[str, bool] = {}
        # What the last push named each node of each source's tree, by
        # "<workspace>|<source>" (sync/pushed_names.py).
        self.pushed_names: Dict[str, Any] = {}
        # The keys of it the run read a record for, or wrote one for ahead of
        # its end: one of them the saved state lacks was taken away meanwhile.
        self.pushed_names_known: Set[str] = set()
        # The kinds of component each source could not list, since when, and the
        # last read of each (unread_kinds.py), by "<workspace>|<source>".
        self.unread_kinds: Dict[str, Any] = {}
        # By workspace and source, the digest of the Bronze copy the last push
        # left (sync/manager_tree_gaps.py).
        self.tree_copies: Dict[str, Any] = {}
        # The keys of them the run read, or wrote ahead of its end: one the
        # saved state holds no more was taken away by a restore meanwhile.
        self.tree_copies_known: Set[str] = set()
        # Sources a breaker held deletions back for this run, in the catalogue or the
        # tree. What they read may be partial, so nothing is pruned on its word.
        self.withheld_this_run: Set[str] = set()
        # Threat-rule matches of each cloud source whose tree this run pushed.
        # A source with no entry was not evaluated; one with an empty list has no
        # matches left, which is what removes its last links.
        self.threat_matches: Dict[str, List[ThreatMatch]] = {}
        # By source in threat_matches, the resource types it could not list this
        # run: its components of those types keep their threat links.
        self.threat_unread: Dict[str, FrozenSet[str]] = {}
        # How complete the nodes of each source whose tree this run pushed were, and
        # the cross-workspace link declarations the run could not resolve.
        self.node_quality: Dict[str, SourceQuality] = {}
        self.unresolved_links = 0
        # By source, the references removed this run because its tree no
        # longer states them (ArdoqClient.reconcile_tree_references).
        self.tree_references_removed: Dict[str, int] = {}
        # Each source's tree as this run pushed it, for the links that join trees.
        self.pushed_trees: Dict[str, List[ResourceNode]] = {}
        # The runtime providers' trees this run pushed, and the architecture tree's
        # runtime bindings once it was pushed; None until then.
        self.runtime_index = RuntimeResourceIndex()
        self.runtime_bindings: Optional[List[RuntimeLink]] = None
        # True while an enrichment uses only some of the enabled providers.
        self.intel_limited = False
        # Native-delta sources that left alerts unread this run.
        self.delta_incomplete: Set[str] = set()
        # Items each connector read this run, recorded from the worker threads, and the
        # upserts and deletes it produced, recorded as results are merged.
        self.extracted: Dict[str, int] = {}
        # Records each full-fetch connector returned this run, so its tree is built from
        # the same read, and the sources whose extraction failed.
        self.extracted_records: Dict[str, Collection[Dict[str, Any]]] = {}
        self.discovery_failures: Set[str] = set()
        self.failed_sources: Set[str] = set()
        # Sources whose tree could not be built or pushed; their extraction stands.
        self.failed_trees: Set[str] = set()
        # Sources whose tree or buffered catalogue Ardoq did not take this run.
        self.push_failures: Set[str] = set()
        self.changes: Dict[str, Tuple[int, int]] = {}
        # Guards what the connector worker threads record here.
        self.results_lock = threading.Lock()
        # Each tree source's nodes as extracted, before Entrio cleansing changes their
        # names, and the native-delta sources' whole stored catalogs; captured only
        # while the canonical data model is on.
        self.canonical_records: Dict[str, Collection[Any]] = {}
        # Tree sources whose tree came back empty while their catalogue did not, such
        # as IriusRisk with no IRIUSRISK_PROJECTS: their catalogue is what they have.
        self.treeless_sources: Set[str] = set()
        # Each tree source's threat-intelligence exposures, as exposures_clean rows.
        self.canonical_exposures: Dict[str, List[Dict[str, Optional[str]]]] = {}
        # By source, the nodes last read of the kinds it could not list whole this
        # run, for what is worked out from its records (``unread_kinds.kept_nodes``).
        self.kept_nodes: Dict[str, List[ResourceNode]] = {}
        # The policy and drift findings read back from their signed evidence, as
        # records staged after the architecture source's own (ADR 0079).
        self.canonical_findings: Dict[str, List[Any]] = {}

    @property
    def settings(self) -> EngineSettings:
        """The run's settings, or the ones in force when the manager was handed none."""
        return self.configured if self.configured is not None else Config.current()

    @property
    def publishes(self) -> bool:
        """Whether this run publishes to Ardoq. Where it does not (ADR 0072)
        no Ardoq client exists: each step that would push, align, link or
        check Ardoq asks here first and does none of it."""
        return not publishing_off(self.settings)

    @property
    def ardoq(self) -> ArdoqMultiClient:
        """The run's Ardoq client. Where nothing is published there is none,
        and asking for it raises: a step that did not ask ``publishes`` first
        fails where it stands, and can neither send a request nor record a
        push that did not happen."""
        if self._ardoq is not None:
            return self._ardoq
        if not self.publishes:
            raise PublishingOffError(refusal("The Ardoq client"))
        raise AttributeError("The Ardoq client is built once the connectors are.")

    @ardoq.setter
    def ardoq(self, client: ArdoqMultiClient) -> None:
        self._ardoq = client

    def said_of_ardoq(self, content: Dict[str, Any]) -> Dict[str, Any]:
        """``content`` as a record of this run says it: unchanged where the run
        publishes to Ardoq, and with the words that Ardoq was not updated
        where it does not, so that no evidence or audit event of such a run
        reads as one of a run that pushed."""
        if self.publishes:
            return content
        return {**content, "publishTarget": TARGET_NONE, "ardoq": NOT_UPDATED}

    def record_read_failure(self, source: str, tree: bool = False) -> None:
        """``source`` could not be read this run; ``tree`` when it was its tree that
        could not. Under the lock: sources are read and their trees built on
        worker threads, and each of them wrote these sets in its own way."""
        with self.results_lock:
            self.failed_sources.add(source)
            if tree:
                self.failed_trees.add(source)

    def record_extracted(self, source: str, count: int) -> None:
        """``source`` returned ``count`` records this run. Under the lock: the
        sources are read on worker threads."""
        with self.results_lock:
            self.extracted[source] = count

    def record_push_failure(self, sources: Iterable[str], tree: bool = False) -> None:
        """Ardoq did not take what ``sources`` pushed this run: their trees when
        ``tree``, else their buffered catalogue. What was read of them stands."""
        with self.results_lock:
            names = set(sources)
            self.push_failures.update(names)
            if tree:
                self.failed_trees.update(names)


class SyncHandoffPublisher:
    """What a run hands on once its sources are read and pushed: the read model,
    the Unity Catalog catalogue, the canonical data model's staged records and the
    signed evidence."""

    def __init__(self, state: SyncRunState) -> None:
        self._state = state

    def connector_for(self, source_name: str) -> Optional[SourceConnector]:
        return next((c for c in self._state.connectors if c.source_name == source_name), None)

    def scorecard_rows(self) -> Optional[ScorecardRows]:
        """The read model's rows of the scorecards this run pushed; None when it
        pushed none. Taken before the run lets its trees go: the read model is
        published after that."""
        scorecards = self._state.pushed_trees.get(SCORECARD_SOURCE)
        return None if scorecards is None else read_model_rows(scorecards)

    def publish_read_model(
        self,
        results: Optional[List[Dict[str, Any]]] = None,
        scorecards: Optional[ScorecardRows] = None,
    ) -> None:
        """The API's read model: this run's results, the ``scorecards`` it pushed,
        environments and new evidence."""
        if self._state.read_model is None or self._state.run_id is None:
            return
        if not self._state.discovery_failures:
            # Every connector this run created, including those --sources left out.
            self._state.read_model.publish_enabled_sources(
                self._state.run_id,
                [c.source_name for c in self._state.connectors + self._state.excluded],
            )
        if results is not None:
            self._state.read_model.publish_run_results(
                self._state.run_id, self._state.request_id, results
            )
            # A run that pushed no scorecard tree, because the scorecards are off
            # or a source was not read whole, leaves those of the last one that did.
            # One that pushed a tree with no application in it publishes that.
            if scorecards is not None:
                self._state.read_model.publish_scorecards(self._state.run_id, *scorecards)
        if self._state.publishes:
            # Where nothing is published no environment exists, and none is listed.
            self._state.read_model.publish_environments(self._state.ardoq.environment_statuses())
        self._state.read_model.publish_evidence()

    def run_results(self, stale_items: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
        with self._state.results_lock:
            extracted = dict(self._state.extracted)
        sources = [c.source_name for c in self._state.connectors]
        return run_results(
            sources,
            extracted,
            self._state.changes,
            stale_items,
            self._state.lifecycle.tripped_sources,
        )

    def publish_to_unity_catalog(
        self,
        stale_items: Dict[str, Dict[str, Any]],
        pending_buffers: Dict[str, List[Any]],
        pending_deletes: Dict[str, List[Any]],
        now: datetime,
    ) -> None:
        """Runs after Ardoq and state are saved; a publishing failure never fails the sync."""
        if self._state.uc_publisher is None:
            return
        # A failed or held-back source keeps its last published catalogue and time.
        sources = list(
            self._accepted(dict.fromkeys((c.source_name for c in self._state.connectors), ()))
        )
        ardoq_pending = {
            source: len(pending_buffers.get(source, [])) + len(pending_deletes.get(source, []))
            for source in sources
        }
        try:
            self._state.uc_publisher.publish(
                sources, stale_items, now, ardoq_pending, run_id=self._state.run_id
            )
        except Exception as e:
            self._state.log.error(
                "Unity Catalog publishing failed: %s", sanitize_for_log(e), exc_info=True
            )

    def _accepted(self, batches: Mapping[str, Collection[Any]]) -> Dict[str, Collection[Any]]:
        """``batches`` without the sources that failed, whose tree did not reach
        Ardoq, that the deletion breaker stopped, or that left alerts unread this run."""
        tripped = self._state.lifecycle.tripped_sources
        with self._state.results_lock:
            unfinished = (
                self._state.failed_sources
                | self._state.failed_trees
                | self._state.delta_incomplete
                | self._state.withheld_this_run
            )
        return accepted(batches, unfinished, tripped)

    def _builds_tree(self, source: str) -> bool:
        connector = self.connector_for(source)
        return connector is not None and connector.reads_tree()

    def flat_catalog(self, source: str) -> bool:
        """Whether ``source``'s changes reach Ardoq as flat catalogue components: only a
        source that builds no tree."""
        return not self._builds_tree(source)

    def _canonical_batches(self) -> Dict[str, Collection[Any]]:
        """The records of each accepted source to stage (``staged_records``)."""
        with self._state.results_lock:
            extracted = dict(self._state.extracted_records)
            canonical = dict(self._state.canonical_records)
            treeless = set(self._state.treeless_sources)
            findings = dict(self._state.canonical_findings)
        batches = self._accepted(staged_records(extracted, canonical, treeless, self._builds_tree))
        return with_findings(batches, findings)

    def _canonical_finops(self) -> Dict[str, Collection[Any]]:
        """The TBM cost rows each accepted source's connector read this run (ADR 0023)."""
        return self._accepted(finops_rows(self._state.connectors))

    def publish_canonical(self) -> None:
        """Runs after Unity Catalog publishing; a canonical failure never fails the sync."""
        if self._state.canonical is None or self._state.run_id is None:
            return
        try:
            self._state.canonical.publish(
                self._state.run_id,
                self._canonical_batches(),
                self._accepted(self._state.canonical_exposures),
                self._canonical_finops(),
            )
        except Exception as e:
            # The orchestrator audits its own failures; this is one it did not expect.
            self._state.log.error(
                "Canonical data model publishing failed: %s", sanitize_for_log(e), exc_info=True
            )
            self._state.audit.log(
                "canonical.publish.failure",
                run_id=self._state.run_id,
                execution=self._state.canonical.execution,
                stage="unexpected",
                reason=type(e).__name__,
            )

    def keep_canonical(self, source: str, records: List[Any]) -> None:
        kept = spilled(records, source)
        with self._state.results_lock:
            release(self._state.canonical_records.pop(source, None))
            self._state.canonical_records[source] = kept

    def capture_native_catalog(
        self, source_name: str, stale_markers: Optional[Mapping[str, Any]] = None
    ) -> None:
        """A native-delta source's whole stored catalog, for the canonical model: its
        delta holds only what changed, and staging that alone would leave every other
        item out of this run's batch. Not when alerts were left unread, since the
        catalog then misses their changes; that source is not staged this run."""
        if self._state.canonical is None:
            return
        with self._state.results_lock:
            if source_name in self._state.delta_incomplete:
                return
        self.keep_canonical(source_name, self.native_catalog(stale_markers or {}))

    def native_catalog(self, stale_markers: Mapping[str, Any]) -> List[Any]:
        """The native-delta source's stored catalogue without the items marked stale."""
        stale_ids = set(stale_markers)
        return [
            item
            for item in self._state.store.stream_catalog(ENTRIO_CATALOG)
            if not (is_json_object(item) and str(item.get("entrioID") or "") in stale_ids)
        ]

    def record_data_quality_evidence(self) -> None:
        """Signs how complete each pushed source's nodes were."""
        if self._state.node_quality:
            content = data_quality_evidence(
                self._state.run_id,
                self._state.node_quality,
                self._state.unresolved_links,
                self._state.merged.run.counts,
            )
            self._sign(
                DATA_QUALITY_EVIDENCE_CATEGORY,
                DATA_QUALITY_EVIDENCE_SOURCE,
                content,
                "data quality",
            )

    def record_ardoq_readiness(self) -> None:
        """Checks the Ardoq environments against the use-case blueprint and signs
        the result, when its flag is on (ADR 0031); a failure never fails the run.
        Where nothing is published there is no environment to check (ADR 0072)."""
        if not self._state.publishes:
            return
        audit_after_sync(
            self._state.flags,
            self._state.settings,
            self._state.ardoq,
            self._state.store,
            self._state.run_id,
            self._state.decided_flags,
        )

    def _sign(self, category: str, source: str, content: Dict[str, Any], what: str) -> object:
        """Writes ``content`` as signed evidence and returns where; a failure
        never fails the run, and returns nothing. Where nothing is published
        the evidence says so (ADR 0072)."""
        try:
            # Audited by the store as evidence.written.
            return self._state.store.write_evidence(
                category,
                source,
                self._state.said_of_ardoq(content),
                signing_key=self._state.settings.hmac_salt_key,
            )
        except Exception as e:
            self._state.log.error(
                "[%s] Could not record %s evidence: %s", source, what, sanitize_for_log(e)
            )
            return None

    def record_policy_evidence(self, connector: SourceConnector) -> None:
        """Signs an architecture source's policy results, and keeps them and
        the newest drift comparison's for the canonical model (ADR 0079)."""
        content = policy_evidence(connector, self._state.run_id)
        written: object = None
        if content is not None:
            written = self._sign(
                ARCHITECTURE_POLICY_EVIDENCE_CATEGORY, connector.source_name, content, "policy"
            )
        if connector.source_name == FINDINGS_SOURCE and self._state.canonical is not None:
            self._keep_findings(connector, content is not None, written)

    @staticmethod
    def _decisions_of(connector: SourceConnector) -> List[Any]:
        """The decisions of the design the connector parsed (ADR 0084), as
        records of its batch and of nothing that is sent to Ardoq."""
        parsed = connector.last_parsed if isinstance(connector, DeclaresArchitecture) else None
        repository = parsed.repository if parsed is not None else None
        return design_records(repository.decisions) if repository is not None else []

    def _keep_findings(self, connector: SourceConnector, evaluated: bool, written: object) -> None:
        """Keeps the findings of the two engines' signed evidence as records of
        the connector's batch, the comparison's held against the bindings the
        connector has just read. A failure never fails the run: the stager
        gives, of the engine it failed for, the record that says so."""
        stager = FindingsStager(
            self._state.store,
            self._state.settings.hmac_salt_key,
            self._state.log,
            self._state.audit,
        )
        links = connector.last_runtime_links if isinstance(connector, DeclaresArchitecture) else ()
        bound = {node.id: (binding.provider, binding.resource_id) for node, binding in links}
        records = [
            *stager.records(evaluated, written, self._state.run_id, bound),
            *self._decisions_of(connector),
        ]
        with self._state.results_lock:
            self._state.canonical_findings[connector.source_name] = records
