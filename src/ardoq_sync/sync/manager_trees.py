"""``SyncManager``'s collaborator for model trees: building each source's tree,
adding threat intelligence, pushing it through the aligner and reconciling the
links between trees."""

from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture.technology_products import enrich_resource_nodes
from ardoq_sync.cmdb_first.elements import DataElements
from ardoq_sync.cmdb_first.elements import load as load_data_elements
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.architecture_scorecard import ArchitectureScorecardConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.product_reference import ProductReferenceConnector
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.data_architecture.model import DATA_STORE_SOURCES
from ardoq_sync.data_architecture.rules import default_rules
from ardoq_sync.data_architecture.stamps import cover_data_fields, stamp_data_architecture
from ardoq_sync.default_registries import ROTATION_POSTURE
from ardoq_sync.intel.enricher import THREAT_INTEL_SOURCE
from ardoq_sync.messaging.model import MESSAGING_SOURCES
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.messaging.stamps import cover_messaging_fields, stamp_messaging
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings.attach import findings_read_whole
from ardoq_sync.security_findings.catalog import findings_owner
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.aws_iam_links import AWS_IAM_SOURCE, AwsIamLinks, stamp_role_resources
from ardoq_sync.sync.canonical_handoff import release, spill_finops
from ardoq_sync.sync.carried_facets import carry_facets, drop_markers, facets_of
from ardoq_sync.sync.cmdb_first import (
    DISCOVERY_SOURCES,
    CmdbRecords,
    Discovered,
    clear_stamps,
    keep_unsettled,
    stamp_cmdb_items,
    stamp_discovered,
)
from ardoq_sync.sync.cut_name_rename import former_names_of
from ardoq_sync.sync.design_workspace import DesignWorkspace
from ardoq_sync.sync.entrio_enrichment import cleansed_roots, stamp_names, vendor_nodes
from ardoq_sync.sync.exposure_criticality import stamp_exposure_criticality
from ardoq_sync.sync.gcp_identity_links import (
    GCP_IDENTITY_SOURCE,
    GcpIdentityLinks,
    stamp_runner_links,
)
from ardoq_sync.sync.identity_rename import hides_names
from ardoq_sync.sync.kubernetes_links import (
    KUBERNETES_SOURCE,
    CloudInventory,
    KubernetesLinks,
    stamp_cloud_footing,
)
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler
from ardoq_sync.sync.manager_handoff import (
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
    SyncHandoffPublisher,
    SyncRunState,
)
from ardoq_sync.sync.manager_tree_gaps import TreeGaps
from ardoq_sync.sync.oci_identity_links import (
    OCI_IDENTITY_SOURCE,
    OciIdentityLinks,
    stamp_admitted_resources,
)
from ardoq_sync.sync.openshift_links import stamp_managed_service
from ardoq_sync.sync.posture import SERVICENOW_SOURCE, ArchitectureRun, stamp_posture
from ardoq_sync.sync.rotation_posture import ROTATION_INPUT, stamp_rotation_posture
from ardoq_sync.sync.run_records import (
    canonical_records,
    link_view,
    score_nodes,
)
from ardoq_sync.sync.runtime_resources import (
    RuntimeLink,
    RuntimeResourceIndex,
    hydrate_runtime_nodes,
    hydrate_software_inputs,
    takes_software_inputs,
)
from ardoq_sync.sync.servicenow_links import ServiceNowLinks
from ardoq_sync.sync.terraform_links import (
    TERRAFORM_SOURCE,
    ManagedByCode,
    TerraformLinks,
    stamp_cloud_links,
    stamp_managed_by_code,
)
from ardoq_sync.sync.threat_engine import CLOUD_SOURCES, ThreatMatch
from ardoq_sync.sync.tree_alignment import (
    align_tree,
    held_back_sources,
    read_is_held_back,
    unanswered_sources,
)
from ardoq_sync.sync.unity_catalog import run_started_at
from ardoq_sync.sync.unread_kinds import (
    ABSENT,
    LAST_READ,
    SPARED,
    WITHHELD,
    carry_forward,
    causes_of,
    folded_kinds,
    folds_case,
    forget,
    held_only,
    is_found_gone,
    kind_among,
    kinds_of,
    lost_records,
    not_read_line,
    note_unread,
    record_held,
    record_outcome,
    remember,
    report_unread,
    settle,
    state_of,
)
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_SERVICENOW,
    FF_FEATURE_CLEANSING,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_MODEL_ALIGNER,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now


class TreeSyncRunner:
    """Builds, enriches and pushes every tree source's tree, then joins the trees."""

    def __init__(self, state: SyncRunState, handoff: SyncHandoffPublisher) -> None:
        self._reference: Optional[ProductReferenceConnector] = None
        # What this run's HCP Terraform tree says is managed by code; None when it
        # was not read, and then no resource says whether code manages it.
        self._managed: Optional[ManagedByCode] = None
        # The sources this run read whole that have no tree to push: one that
        # holds nothing, and one whose records reach Ardoq as a flat catalogue.
        self._whole_without_tree: Set[str] = set()
        # With the CMDB first (ADR 0045): the map of data elements, the discovery
        # sources' trees as they were read whole ahead of the push, the
        # configuration items judged against them, the sources whose read ahead
        # failed and the sources whose nodes this run compared.
        self._elements: Optional[DataElements] = None
        self._discovered: Optional[Discovered] = None
        self._cmdb: Optional[CmdbRecords] = None
        self._unread: Set[str] = set()
        self._compared: Set[str] = set()
        # By source, for this run: the kinds it could not list whose last read
        # could not be used, each with the day it was last read; how many records
        # of each Bronze last held and keeps; and the kinds whose records Bronze
        # and the canonical model cannot be given, so they keep what they had.
        self._lost: Dict[str, Dict[str, str]] = {}
        self._kept_of_lost: Dict[str, Dict[str, int]] = {}
        self._kinds_held_back: Dict[str, Set[str]] = {}
        # By ``<workspace>|<source>``, why each kind it named unread this run
        # was not read, where that is not its own listing (``causes_of``).
        self._causes: Dict[str, Dict[str, str]] = {}
        self._state = state
        # Where each source's read was whole in some places only.
        self._gaps = TreeGaps(state)
        self._handoff = handoff
        # The architects' designs, pushed to a workspace of their own (ADR 0065).
        self._design = DesignWorkspace(state)

    def push_model_trees(self) -> None:
        """Builds and pushes the hierarchical model tree for every capable connector."""
        aligner = ModelAligner(self._state.ardoq, self._state.names_hidden)
        self._state.threat_matches = {}
        self._state.threat_unread = {}
        self._state.node_quality = {}
        self._state.unresolved_links = 0
        self._state.pushed_trees = {}
        self._whole_without_tree = set()
        if self._state.rotation_posture is not None:
            self._state.rotation_posture.start_run()
        if self._state.entrio_enrichment is not None:
            # Judged by the run's own start, so the same run stamps the same.
            self._state.entrio_enrichment.start_run(run_started_at(self._state.run_id or ""))
        self._state.runtime_index = RuntimeResourceIndex()
        self._state.runtime_bindings = None
        self._lost, self._kept_of_lost, self._kinds_held_back = {}, {}, {}
        self._causes = {}
        self._gaps.start_run()
        self._forget_unread()

        # The architecture tree goes last: its runtime-bound nodes are hydrated from
        # the cloud and VMware trees pushed before it. ServiceNow goes first: a
        # discovered AI resource is called a shadow candidate only against the AI
        # records the CMDB holds this run (ADR 0031). The product reference goes
        # after them all: it is built from every tree pushed before it (ADR 0037).
        # HCP Terraform goes after the providers: each resource it manages says
        # whether their inventories hold it (ADR 0042). Kubernetes too: a cluster
        # says which of their resources it runs on (ADR 0052), AWS IAM: a role
        # says which of the AWS tree's resources run as it (ADR 0054), Google
        # Cloud identity: a service account says which of the Google Cloud tree's
        # resources run as it (ADR 0055), and Oracle Cloud identity: a dynamic
        # group says which of the OCI tree's resources it admits (ADR 0056). The
        # scorecards go last of all: they are read from every tree as it was
        # pushed (ADR 0050). With the design workspace on, the Lucidchart tree
        # goes after every source that says what runs (ADR 0065).
        self._design.start_run(
            self._state.connectors,
            [
                *(c.source_name for c in self._state.excluded),
                *sorted(self._state.discovery_failures),
            ],
        )
        ordered = sorted(
            self._state.connectors,
            key=lambda c: (
                isinstance(c, ArchitectureScorecardConnector),
                isinstance(c, ProductReferenceConnector),
                isinstance(c, ArchitectureAsCodeConnector),
                c.source_name == TERRAFORM_SOURCE,
                self._design.goes_after_running(c),
                c.source_name
                in (KUBERNETES_SOURCE, AWS_IAM_SOURCE, GCP_IDENTITY_SOURCE, OCI_IDENTITY_SOURCE),
                c.source_name != SERVICENOW_SOURCE,
            ),
        )
        read_first = self._read_terraform_first(ordered)
        read_first.update(self._read_discovered_first(ordered))
        self._reference = next(
            (c for c in ordered if isinstance(c, ProductReferenceConnector)), None
        )
        if self._reference is not None:
            self._reference.start_run()
        for connector in ordered:
            fetch_tree = getattr(connector, "fetch_resource_tree", None)
            if fetch_tree is None:
                continue
            if isinstance(connector, ProductReferenceConnector) and self._reference_is_partial(
                connector
            ):
                continue
            if isinstance(
                connector, ArchitectureScorecardConnector
            ) and self._scorecards_are_partial(connector):
                continue
            if connector.source_name in self._unread:
                # Its read ahead of the push failed and was recorded then.
                continue
            if self._design.refuses(connector):
                # Its workspace is another source's too: nothing of it is pushed.
                self._state.record_push_failure([connector.source_name], tree=True)
                continue
            if connector.source_name in self._state.failed_sources:
                self._state.log.warning(
                    "[%s] Extraction failed this run; its tree is not built from a second read.",
                    connector.source_name,
                )
                continue
            try:
                if connector.source_name in read_first:
                    nodes = read_first.pop(connector.source_name)
                else:
                    nodes = self._resource_tree(connector, fetch_tree)
            except Exception as e:
                # The source could not be read, as when its extraction fails: Ardoq
                # refused nothing, so the run loses this source, not its push.
                self._state.record_read_failure(connector.source_name, tree=True)
                self._state.log.error(
                    "[%s] Model-tree read failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                continue
            try:
                # Every type a read of something of no type may lack.
                self._gaps.hold_every_type(connector, nodes, utc_now())
                # The last read of a kind the source could not list this run, so
                # the tree that is stamped, kept, pushed and linked is whole
                # (unread_kinds.py). Not for a read a breaker holds back.
                if nodes and connector.source_name not in self._state.lifecycle.tripped_sources:
                    nodes.extend(self._carry_unread(connector, nodes))
                else:
                    # Nothing is carried, and the source's marks of what it
                    # could not read are still the run's alone.
                    drop_markers(nodes, facets_of(getattr(connector, "carried_facets", ())))
            except Exception as e:
                self._state.record_push_failure([connector.source_name], tree=True)
                self._state.log.error(
                    "[%s] The kinds that were not read could not be carried: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                continue
            self._stamp_code_coverage(connector.source_name, nodes)
            self._stamp_data_stores(connector.source_name, nodes)
            self._stamp_messaging(connector, nodes)
            self._stamp_cmdb_coverage(connector.source_name, nodes)
            self._stamp_cloud_footing(connector.source_name, nodes)
            self._stamp_role_resources(connector.source_name, nodes)
            self._stamp_runner_links(connector.source_name, nodes)
            self._stamp_admitted_resources(connector.source_name, nodes)
            self._stamp_exposure_criticality(connector.source_name, nodes)
            after_running = self._design.goes_after_running(connector)
            self._design.stamp(
                connector.source_name,
                nodes,
                self._state.pushed_trees,
                read_is_held_back(self._state, connector),
                held_back_sources(self._state) if after_running else (),
                unanswered_sources(self._state) if after_running else (),
            )
            try:
                self._push_tree(aligner, connector, nodes)
            except Exception as e:
                self._state.record_push_failure([connector.source_name], tree=True)
                self._state.log.error(
                    "[%s] Model-tree push failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
        report_unread(self._state.unread_kinds, self._causes, self._state.log, self._state.audit)
        self._gaps.report_removed_references()
        self._refresh_names(ordered)

    def _refresh_names(self, connectors: Sequence[SourceConnector]) -> None:
        """Once the trees are pushed: exports the portfolio, reads Entrio and plans
        or sends the corrected names, as the settings ask (ADR 0059). The
        corrections go out only when ServiceNow's tree was read whole."""
        enrichment = self._state.entrio_enrichment
        if enrichment is None:
            return
        whole = (
            SERVICENOW_SOURCE not in self._state.withheld_this_run
            and SERVICENOW_SOURCE not in self._state.failed_sources
        )
        writer = next(
            (
                connector
                for connector in connectors
                if whole and isinstance(connector, ServiceNowConnector)
            ),
            None,
        )
        enrichment.refresh(writer)

    def _read_terraform_first(
        self, ordered: Sequence[SourceConnector]
    ) -> Dict[str, List[ResourceNode]]:
        """The HCP Terraform tree, read before any tree is pushed: the providers'
        resources say whether code manages them, so what code manages has to be
        known first (ADR 0042). The tree is pushed in its turn, from this read.
        Empty with the state links off, and when the tree cannot be read."""
        self._managed = None
        if not self._state.flags.is_enabled(FF_FEATURE_TERRAFORM_STATE_LINKS, default=False):
            return {}
        for connector in ordered:
            fetch_tree = getattr(connector, "fetch_resource_tree", None)
            if (
                connector.source_name != TERRAFORM_SOURCE
                or fetch_tree is None
                or connector.source_name in self._state.failed_sources
            ):
                continue
            try:
                nodes = self._resource_tree(connector, fetch_tree)
            except Exception as e:
                self._state.record_read_failure(connector.source_name, tree=True)
                self._state.log.error(
                    "[%s] Model-tree read failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                return {}
            self._managed = ManagedByCode.of(nodes)
            return {connector.source_name: nodes}
        return {}

    def _read_discovered_first(
        self, ordered: Sequence[SourceConnector]
    ) -> Dict[str, List[ResourceNode]]:
        """The trees of the sources whose resources configuration items name, read
        before any tree is pushed: the ServiceNow tree goes first, and each item
        says whether this run discovered it, so what was discovered has to be
        known first (ADR 0045). Each tree is pushed in its turn, from this read,
        and held until then. Empty with the CMDB not first, and when no whole
        ServiceNow tree is read this run. A source whose read fails is recorded
        once and is not read again. A source the deletion breaker held back may
        have been read in part: it is read in its own turn and is no evidence of
        what was discovered. A map of data elements that contradicts itself
        stops the run here, and only with the flag on."""
        self._elements = None
        self._discovered = None
        self._cmdb = None
        self._unread = set()
        self._compared = set()
        if not self._state.flags.is_enabled(FF_FEATURE_CMDB_FIRST, default=False):
            return {}
        self._elements = load_data_elements()
        tripped = self._state.lifecycle.tripped_sources
        if not any(
            c.source_name == SERVICENOW_SOURCE
            and hasattr(c, "fetch_resource_tree")
            and c.source_name not in self._state.failed_sources
            and c.source_name not in tripped
            for c in ordered
        ):
            self._state.log.info(
                "The CMDB is first, but no whole ServiceNow tree is read this run; nothing "
                "says whether the CMDB holds a resource, and Ardoq keeps what it held."
            )
            return {}
        discovered = Discovered()
        trees: Dict[str, List[ResourceNode]] = {}
        for connector in ordered:
            source = connector.source_name
            fetch_tree = getattr(connector, "fetch_resource_tree", None)
            if (
                source not in DISCOVERY_SOURCES
                or fetch_tree is None
                or source in self._state.failed_sources
                or source in tripped
            ):
                continue
            try:
                nodes = self._resource_tree(connector, fetch_tree)
            except Exception as e:
                self._unread.add(source)
                self._state.record_read_failure(source, tree=True)
                self._state.log.error(
                    "[%s] Model-tree read failed: %s", source, sanitize_for_log(e), exc_info=True
                )
                continue
            trees[source] = nodes
            if nodes:
                # An empty read is not taken as the source holding nothing: an item
                # that names its resources says the source was not read.
                discovered.add_tree(source, nodes)
        self._discovered = discovered
        return trees

    def _stamp_cmdb_coverage(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on ServiceNow's configuration items whether this run discovered
        them, and on each discovery source's resources whether the CMDB holds
        them, with what each side holds that the other does not and where they
        disagree. Before the Bronze copy, so the catalogue answers what Ardoq
        does; only fields of the comparison's own are written, so Bronze keeps
        every field of the source as it was read. Nothing is said without a
        whole ServiceNow tree of this run."""
        if self._elements is None:
            return
        try:
            if source == SERVICENOW_SOURCE:
                discovered, self._discovered = self._discovered, None
                if discovered is None or not nodes:
                    # No tree is not an estate without items; the resources then
                    # say nothing.
                    return
                # The index is needed for the items only and is let go here; each
                # tree is let go at its turn.
                self._cmdb = stamp_cmdb_items(nodes, discovered, self._elements)
            elif self._cmdb is None or source not in DISCOVERY_SOURCES:
                return
            else:
                held = stamp_discovered(source, nodes, self._cmdb, self._elements)
                self._state.log.info("[%s] The CMDB holds %d of its resources.", source, held)
        except Exception as e:
            # A comparison that stops part way says nothing of this tree, and the
            # tree is still pushed: the run loses the comparison, not the source.
            clear_stamps(nodes)
            if source == SERVICENOW_SOURCE:
                self._cmdb = None
            self._state.log.error(
                "[%s] The comparison with the CMDB failed: %s",
                source,
                sanitize_for_log(e),
                exc_info=True,
            )
            return
        self._compared.add(source)

    def _keep_cmdb_unsettled(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """With the CMDB first, a tree this run could not compare has no value for
        the comparison's fields, not an empty one: Ardoq keeps what it holds."""
        if (
            self._elements is not None
            and source not in self._compared
            and source in (SERVICENOW_SOURCE, *DISCOVERY_SOURCES)
        ):
            keep_unsettled(nodes)

    def _stamp_code_coverage(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on a provider's resources whether code manages them, and on the
        resources HCP Terraform manages whether a provider's inventory holds them.
        Before the Bronze copy: both are read from the sources, and the catalogue
        answers the same question Ardoq does."""
        if self._managed is None:
            return
        # vCenter's virtual machines say it only with their own feature on (ADR 0053).
        vmware = self._state.flags.is_enabled(FF_FEATURE_VMWARE_PLATFORM_PROPERTIES, default=False)
        managed = stamp_managed_by_code(source, nodes, self._managed, vmware)
        found = stamp_cloud_links(source, nodes, self._state.runtime_index)
        if managed or found:
            self._state.log.info(
                "[%s] %d resources are managed by code; %d managed resources were found "
                "in this run's inventories.",
                source,
                managed,
                found,
            )

    def _stamp_role_resources(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on each AWS IAM role which of this run's AWS resources run as it.
        Before the Bronze copy, as the code coverage is."""
        linked = stamp_role_resources(
            source,
            nodes,
            self._state.pushed_trees,
            self._state.settings.aws_iam_resource_reference_type is not None,
        )
        if linked:
            self._state.log.info(
                "[%s] Resources of this run's AWS tree run as %d roles.", source, linked
            )

    def _stamp_runner_links(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on each Google Cloud service account which of this run's Google Cloud
        resources run as it. Before the Bronze copy, as the code coverage is."""
        linked = stamp_runner_links(
            source,
            nodes,
            self._state.pushed_trees,
            self._state.settings.gcp_identity_resource_reference_type is not None,
        )
        if linked:
            self._state.log.info(
                "[%s] %d service accounts have resources of this run's Google Cloud tree "
                "running as them.",
                source,
                linked,
            )

    def _stamp_admitted_resources(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on each Oracle Cloud dynamic group which of this run's OCI resources
        it admits. Before the Bronze copy, as the code coverage is."""
        linked = stamp_admitted_resources(
            source,
            nodes,
            self._state.pushed_trees,
            self._state.settings.oci_identity_resource_reference_type is not None,
        )
        if linked:
            self._state.log.info(
                "[%s] %d dynamic groups admit resources of this run's OCI tree.", source, linked
            )

    def _stamp_cloud_footing(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on each Kubernetes cluster which of this run's cloud resources it runs
        on. Before the Bronze copy, as the code coverage is."""
        if not self._state.flags.is_enabled(FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False):
            return
        inventory = CloudInventory(self._state.runtime_index, self._state.pushed_trees)
        linked = stamp_cloud_footing(
            source,
            nodes,
            inventory,
            self._state.settings.kubernetes_cloud_reference_type is not None,
        )
        # Which managed service an OpenShift cluster is, by the same inventory
        # (ADR 0063); nothing to say of a cluster that is not one.
        stamp_managed_service(source, nodes, inventory)
        if linked:
            self._state.log.info(
                "[%s] %d clusters were found in this run's cloud inventories.", source, linked
            )

    def _stamp_data_stores(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on the tree's data stores how sensitive their data is, who owns it
        and where it is held (ADR 0051). Before the Bronze copy, so the catalogue
        holds what Ardoq is sent. Only the sources that read an estate's stores are
        judged: a declared component typed ``Database`` is a drawing of one."""
        if not self._state.flags.is_enabled(FF_FEATURE_DATA_ARCHITECTURE, default=False):
            return
        if source not in DATA_STORE_SOURCES:
            cover_data_fields(nodes)
            return
        found = stamp_data_architecture(nodes, default_rules())
        if found.stores:
            self._state.log.info(
                "[%s] %d data stores: %d classified, %d with an owner, %d in a known jurisdiction.",
                source,
                found.stores,
                found.classified,
                found.owned,
                found.located,
            )

    def _stamp_messaging(self, connector: SourceConnector, nodes: Sequence[ResourceNode]) -> None:
        """Connects a cloud's messaging resources to what feeds and takes from
        them and says what needs attention (ADR 0062). Before the Bronze copy, so
        the catalogue holds what Ardoq is sent."""
        if not self._state.flags.is_enabled(FF_FEATURE_MESSAGING_INTERNALS, default=False):
            return
        source = connector.source_name
        if source not in MESSAGING_SOURCES:
            cover_messaging_fields(nodes)
            return
        rules = messaging_rules()
        # A kind unread under one tree's root alone is judged unread there alone.
        unread, scopes = self._gaps.stated(connector)
        if self._gaps.holds_every_type(source):
            # What the read named no type for may be of any kind the rules name.
            unread = unread | {kind.resource_type for kind in rules.kinds(source)}
        found = stamp_messaging(nodes, source, rules, unread, scopes)
        if found.resources:
            self._state.log.info(
                "[%s] %d messaging resources: %d references, %d names the tree does not "
                "hold, %d that need attention.",
                source,
                found.resources,
                found.references,
                found.unmatched,
                found.attention,
            )

    def _stamp_exposure_criticality(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Says on a cloud's judged resources how critical their application is, as
        the ServiceNow tree pushed earlier in this run states it (ADR 0049). Before
        the Bronze copy, with the exposure fields it is ranked by."""
        stamped = stamp_exposure_criticality(
            source,
            nodes,
            self._state.pushed_trees,
            self._state.flags.is_enabled(FF_FEATURE_NETWORK_EXPOSURE, default=False),
        )
        if stamped:
            self._state.log.info(
                "[%s] %d judged resources took the business criticality of their application.",
                source,
                stamped,
            )

    def _reference_is_partial(self, reference: ProductReferenceConnector) -> bool:
        """Whether a source with a tree, in this run or left out of it, did not hand
        its tree to the product reference. Products built from part of the inventory
        would read as products that are gone, so the reference keeps what it had."""
        missing = reference.unobserved(
            [
                c.source_name
                for c in self._state.connectors + self._state.excluded
                if hasattr(c, "fetch_resource_tree")
                and not isinstance(c, ArchitectureScorecardConnector)
            ]
        )
        if not missing:
            return False
        self._state.withheld_this_run.add(reference.source_name)
        self._state.log.warning(
            "[%s] Not built this run: the tree of %s was not read whole; what Ardoq holds is kept.",
            reference.source_name,
            sanitize_for_log(", ".join(missing)),
        )
        return True

    def _scorecards_are_partial(self, scorecards: ArchitectureScorecardConnector) -> bool:
        """Hands the scorecards the trees this run pushed, and says whether a source
        with a tree, in this run or left out of it, is not among them. A scorecard
        read from part of the inventory would show failures as fixed, so Ardoq
        keeps the scorecards it had."""
        # A source read whole that has no tree was handed over too: it has no
        # resource to score, and waiting for a tree it will never have would
        # keep the scorecards from ever being built.
        whole = {source: () for source in self._whole_without_tree}
        started = run_started_at(self._state.run_id or "")
        scorecards.take_trees(
            {**whole, **self._state.pushed_trees},
            f"{started:%Y-%m-%dT%H:%M:%SZ}" if started else "",
        )
        missing = scorecards.unscored(
            [
                c.source_name
                for c in self._state.connectors + self._state.excluded
                if hasattr(c, "fetch_resource_tree")
            ]
        )
        # A field a rule reads that could not be given this run is absent, which
        # reads as not assessed: the finding it held would go and the score rise.
        unsettled = (
            [] if missing else scorecards.unsettled(self._unloaded_inputs(), ROTATION_POSTURE)
        )
        if not missing and not unsettled:
            return False
        # Nothing is built from them this run, so they are not held on to.
        scorecards.release_run_data()
        self._state.withheld_this_run.add(scorecards.source_name)
        if missing:
            self._state.log.warning(
                "[%s] Not built this run: the tree of %s was not pushed whole; what Ardoq "
                "holds is kept.",
                scorecards.source_name,
                sanitize_for_log(", ".join(missing)),
            )
        else:
            self._state.log.warning(
                "[%s] Not built this run: %s could not be read, and a rule reads it; what "
                "Ardoq holds is kept.",
                scorecards.source_name,
                sanitize_for_log(", ".join(unsettled)),
            )
        return True

    def _unloaded_inputs(self) -> Dict[str, Sequence[str]]:
        """What each source of this run says it was asked for and did not load."""
        unloaded: Dict[str, Sequence[str]] = {}
        for connector in self._state.connectors:
            report: Optional[Callable[[], Sequence[str]]] = getattr(
                connector, "unloaded_inputs", None
            )
            names = tuple(report()) if report is not None else ()
            if names:
                unloaded[connector.source_name] = names
        rotation = self._state.rotation_posture
        if rotation is not None and rotation.unloaded_inputs():
            unloaded[ROTATION_INPUT] = rotation.unloaded_inputs()
        return unloaded

    def _observe(self, connector: SourceConnector, nodes: Sequence[ResourceNode]) -> None:
        source = connector.source_name
        if self._reference is not None:
            self._reference.observe(source, nodes)
        if not self._design.enabled:
            return
        # With the kinds it could not list, under every root or some, since when,
        # and what stood under a root that listed such a kind.
        unread, _ = self._gaps.stated(connector)
        fold = folds_case(connector)
        self._design.observe(
            source,
            nodes,
            unread,
            self._last_read(connector.get_ardoq_workspace_id(), source, unread, fold),
            self._gaps.listed_whole(connector),
            fold,
            self._gaps.held_since(connector),
        )

    def _push_tree(
        self,
        aligner: ModelAligner,
        connector: SourceConnector,
        nodes: List[ResourceNode],
    ) -> None:
        """Adds threat intelligence to one connector's tree and pushes it."""
        source = connector.source_name
        ws_id = connector.get_ardoq_workspace_id()
        self._causes[f"{ws_id}|{source}"] = causes_of(getattr(connector, "unread_causes", None))
        with self._state.results_lock:
            if nodes and not self._state.extracted.get(source):
                # A source read only as a tree has no catalogue records to count.
                self._state.extracted[source] = len(nodes)
        held_back = source in self._state.lifecycle.tripped_sources
        if not nodes:
            with self._state.results_lock:
                has_extracted = bool(self._state.extracted_records.get(source))
                if has_extracted:
                    self._state.treeless_sources.add(source)
            if has_extracted:
                # The source's records reach Ardoq as a flat catalogue instead.
                if held_back:
                    self._state.withheld_this_run.add(source)
                else:
                    self._whole_without_tree.add(source)
                    if self._state.flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True):
                        align_tree(
                            self._state,
                            aligner,
                            utc_now(),
                            ws_id,
                            source,
                            nodes,
                            self._design.retired_owners(source),
                            rewritten=self._design.rewritten_owners(source),
                        )
                return
            absent = False
            kept_in_ardoq: object = {}
            # What it could not list is recorded and reported as for a tree, save
            # for a read a breaker holds back, as there.
            lost = {} if held_back else self._note_unread(connector)
            if held_back:
                self._state.withheld_this_run.add(source)
            elif self._state.flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True):
                # Nothing to push: what the source left in Ardoq is now orphaned,
                # save what is of a kind it could not list.
                unread, _ = self._gaps.stated(connector)
                align_tree(
                    self._state,
                    aligner,
                    utc_now(),
                    ws_id,
                    source,
                    nodes,
                    self._design.retired_owners(source),
                    (),
                    unread,
                    self._unread_lines(ws_id, source, unread, folds_case(connector)),
                    self._gaps.listed_whole(connector),
                    self._gaps.holds_every_type(source),
                    folds_case(connector),
                    rewritten=self._design.rewritten_owners(source),
                )
                absent = aligner.last_source_absent
                kept_in_ardoq = aligner.last_spared_kinds
            else:
                # The aligner is off and changes nothing, but whether the source
                # owns anything in the workspace still decides what its empty
                # read means.
                absent = aligner.source_is_absent(ws_id, source)
            if lost:
                # Nothing is carried; Ardoq keeps what it spared, and Bronze and the
                # canonical model keep what they had of the whole source, unless it
                # holds nothing anywhere and its empty read is taken as whole.
                self._lost[source] = lost
                if not absent:
                    self._kinds_held_back[source] = set(lost)
                in_ardoq = kept_in_ardoq if is_json_object(kept_in_ardoq) else {}
                self._record_unread(ws_id, source, in_ardoq, folds_case(connector))
            if source in self._state.withheld_this_run:
                return
            if absent:
                # It had nothing in Ardoq and has nothing now: an empty read is whole.
                self._lost.pop(source, None)
                self._keep_as_read(connector, [])
                self._gaps.settle(ws_id, source, True)
                self._observe(connector, [])
                self._whole_without_tree.add(source)
                if source == SERVICENOW_SOURCE:
                    self._state.runtime_index.add_inventory([])
                return
            # A source that drops to none is taken as a read that may be partial,
            # whether or not a breaker was there to say so: Bronze and the canonical
            # model keep what they had.
            self._state.withheld_this_run.add(source)
            self._state.log.warning(
                "[%s] Returned no tree, and it could not be confirmed that it holds "
                "nothing in Ardoq; Bronze, the canonical model and its links keep what "
                "they had.",
                source,
            )
            return
        if source == SERVICENOW_SOURCE:
            # Before the Bronze copy: the names are data Databricks holds as well
            # as Ardoq (ADR 0059).
            stamp_names(nodes, self._state.entrio_enrichment)
        if held_back:
            # More of the catalogue went missing than the breaker allows, so this read
            # may be partial: Bronze and the canonical model keep the last whole one.
            self._state.withheld_this_run.add(source)
            self._state.log.warning(
                "[%s] The deletion breaker tripped; its tree is pushed, but Bronze, the "
                "canonical model and its links keep what they had.",
                source,
            )
        elif not self._keep_as_read(connector, nodes):
            # A kind that was not read, and of which neither the last read nor
            # Bronze's last copy can be used: published without it, Bronze would
            # lose it and the canonical model would take it for gone.
            self._state.withheld_this_run.add(source)
            if self._gaps.holds_every_type(source):
                self._state.log.warning(
                    "[%s] The read held something of no type, and the last Bronze copy "
                    "cannot be used for what it lacks; its tree is pushed, but Bronze, the "
                    "canonical model and its links keep what they had until a read names "
                    "a type for everything.",
                    source,
                )
            else:
                self._state.log.warning(
                    "[%s] %d kind(s) could not be listed and nothing kept of them can be "
                    "used; its tree is pushed, but Bronze, the canonical model and its "
                    "links keep what they had until the listing returns.",
                    source,
                    len(self._kinds_held_back.get(source, ())),
                )
        if source in self._state.withheld_this_run and not self._gaps.before_push_without_copy(
            connector, nodes
        ):
            self._state.record_push_failure([source], tree=True)
            return
        self._handoff.record_policy_evidence(connector)
        # After the Bronze copy, so Bronze and the canonical model keep what was read.
        enrich_resource_nodes(nodes)
        if source not in self._state.withheld_this_run:
            # A read a breaker held back may be partial, and is not the estate.
            self._observe(connector, nodes)
        architecture: Optional[ArchitectureRun] = None
        links: Sequence[RuntimeLink] = ()
        if isinstance(connector, ArchitectureAsCodeConnector):
            links = connector.last_runtime_links
            hydrate_runtime_nodes(connector.last_runtime_links, self._state.runtime_index)
            if connector.last_parsed is not None:
                architecture = ArchitectureRun(connector.last_parsed, connector.last_patterns)
        # What the ServiceNow items pushed this run say is installed on, and open
        # against, the resources these nodes are (ADR 0032): an input of threat
        # intelligence, so after the Bronze copy and before the enrichment.
        hydrated = hydrate_software_inputs(source, nodes, self._state.runtime_index, links)
        if hydrated:
            self._state.log.info(
                "[%s] %d nodes took the technologies and CVE IDs ServiceNow holds for "
                "their resources.",
                source,
                hydrated,
            )
        # Also after the Bronze copy: a posture is the sync's reading of this run,
        # not part of the source's record (ADR 0031).
        stamp_posture(source, nodes, self._state.pushed_trees, architecture)
        # What the rotation ledger says of each application (ADR 0033), after the
        # step above has dropped any unsettled mark a node arrived with.
        stamp_rotation_posture(nodes, self._state.rotation_posture)
        if source == SERVICENOW_SOURCE:
            # The vendors of the records above, for Ardoq alone (ADR 0059).
            nodes.extend(vendor_nodes(nodes, self._state.entrio_enrichment))
        self._keep_cmdb_unsettled(source, nodes)
        if self._state.flags.is_enabled(FF_FEATURE_CLEANSING, default=True):
            # From the names the run already holds: no name of a tree is sent
            # anywhere to be cleansed (ADR 0059).
            nodes = cleansed_roots(nodes, self._state.entrio_enrichment)

        matches = self._match_threats(source, nodes)
        inputs_missing = self._software_inputs_missing(source, links)
        if inputs_missing:
            self._state.log.warning(
                "[%s] ServiceNow's installed software and open vulnerabilities were not "
                "read this run; the tree's threat intelligence is partial and the "
                "exposures the canonical model holds for it are kept.",
                source,
            )
        nodes, intel_complete = self._apply_threat_intel(source, nodes, inputs_missing)

        # Whether the sync's records are what Ardoq now holds of this source is
        # said whatever becomes of the push: one that raised may have changed
        # Ardoq, and counts as a tree pushed without its copy.
        pushed = False
        try:
            if self._state.flags.is_enabled(FF_FEATURE_MODEL_ALIGNER, default=True):
                # The aligner reports drift, pushes the tree and removes its orphans.
                owns_intel = intel_complete and self._is_only_tree_source(connector, ws_id)
                # A cloud's findings read whole this run replace those in Ardoq
                # (ADR 0048); a read a breaker held back may lack their resources.
                whole = findings_read_whole(nodes) and not held_back
                # The kinds of component the source could not list this run, and
                # for a kind it could not list in some of its trees alone, which.
                unread, _ = self._gaps.stated(connector)
                fold = folds_case(connector)
                pushed = align_tree(
                    self._state,
                    aligner,
                    utc_now(),
                    ws_id,
                    source,
                    nodes,
                    (
                        *((THREAT_INTEL_SOURCE,) if owns_intel else ()),
                        *self._design.retired_owners(source),
                    ),
                    (findings_owner(source),) if whole else (),
                    unread,
                    self._unread_lines(ws_id, source, unread, fold),
                    self._gaps.listed_whole(connector),
                    self._gaps.holds_every_type(source),
                    fold,
                    rewritten=self._design.rewritten_owners(source),
                    former_names=former_names_of(connector),
                )
                if pushed:
                    self._gaps.remember_gone(
                        ws_id, source, aligner.last_listed_gone, aligner.last_deleted
                    )
                if pushed and unread:
                    # Components of a kind that was not carried into the tree: Ardoq
                    # keeps them, marked as not read, and the state says how many.
                    spared: object = aligner.last_spared_kinds
                    spared_kinds = spared if is_json_object(spared) else {}
                    self._record_unread(ws_id, source, spared_kinds, fold)
            else:
                self._state.ardoq.push_model_tree(nodes, ws_id)
                pushed = True
                self._record_unread(ws_id, source, {}, folds_case(connector))
        finally:
            self._gaps.settle(ws_id, source, pushed)
        if not pushed:
            # The aligner logged why; the tree is not in Ardoq, so the run fails.
            self._state.record_push_failure([source], tree=True)
        if pushed:
            self._state.node_quality[source] = score_nodes(source, nodes)
        # Links are reconciled against what Ardoq holds, so matches and runtime
        # resources count only once the components they name have been pushed, and
        # never for a source a breaker held back: a link to a component this read
        # lacks would be removed on the word of a read that may be partial.
        if not pushed or source in self._state.withheld_this_run:
            return
        # The tree is in Ardoq and was not held back: a reference of a type the
        # source owns that it no longer states between two of its components goes.
        self._gaps.remove_unstated_references(connector, ws_id, nodes, utc_now().date().isoformat())
        # Kept until the links are reconciled, as link views: the whole of every
        # pushed tree was held until the end of the run.
        views = [link_view(node) for node in nodes]
        # A read of something of no type may lack any resource a threat is linked
        # to: the source's threat links stay as they are.
        if matches is not None and not self._gaps.holds_every_type(source):
            by_id = {view.id: view for view in views}
            self._state.threat_matches[source] = [
                ThreatMatch(by_id.get(m.resource.id, link_view(m.resource)), m.threat_id)
                for m in matches
            ]
            unread_now, _ = self._gaps.stated(connector)
            if unread_now:
                self._state.threat_unread[source] = frozenset(unread_now)
        self._state.pushed_trees[source] = views
        self._state.runtime_index.add_tree(source, views)
        if source == SERVICENOW_SOURCE:
            self._state.runtime_index.add_inventory(nodes)
        if isinstance(connector, ArchitectureAsCodeConnector):
            self._state.runtime_bindings = list(connector.last_runtime_links)

    def _keep_as_read(self, connector: SourceConnector, nodes: List[ResourceNode]) -> bool:
        """Copies the tree as it was read, before Entrio cleansing may rename its nodes
        in place, to Bronze and for the canonical model. Bronze holds the same
        records, so an architecture element keeps its runtime binding and declared
        links there too, for drift and the product diagrams. The copy is kept on
        disk until it is staged and is not in memory once this returns.

        A kind the source could not list, whose last read could not be carried
        into the tree, keeps the records Bronze last held of it, each saying it
        was not read. Returns False, with nothing written, when those cannot be
        used either: Bronze and the canonical model then keep what they had."""
        source = connector.source_name
        records = canonical_records(connector, nodes)
        lost = self._lost.get(source)
        if lost:
            try:
                previous: object = self._state.store.read_source_raw(f"{source}_tree")
            except Exception as e:
                self._state.log.error(
                    "[%s] The last Bronze copy could not be read: %s", source, sanitize_for_log(e)
                )
                self._kinds_held_back[source] = set(lost)
                return False
            # A component found gone keeps its record, marked, until Ardoq has
            # deleted it; nothing downstream reads that record.
            found = self._gaps.found_gone(
                connector, previous, records, utc_now().date().isoformat()
            )
            # This run's read of a component stands, whatever Bronze last held of it.
            read = {str(record.get("id")) for record in records if is_json_object(record)}
            fold = folds_case(connector)
            kept, altered = lost_records(previous, lost, self._gaps.gone(source), found, read, fold)
            if altered:
                self._kinds_held_back[source] = altered
                return False
            folded = folded_kinds(lost, fold)
            counts: Dict[str, int] = {}
            for record in kept:
                records.append(record)
                kind = kind_among(folded, record.get("resource_type"), fold)
                if kind is not None and not is_found_gone(record):
                    counts[kind] = counts.get(kind, 0) + 1
            self._kept_of_lost[source] = counts
        self._state.store.write_source_raw(f"{source}_tree", records)
        self._gaps.copy_written(connector, records)
        # The product reference is built from the other trees; the canonical model
        # holds those, and a second copy of their products would count them twice.
        # A scorecard is a statement about an application, not a part of the estate
        # (ADR 0050).
        if isinstance(connector, (ProductReferenceConnector, ArchitectureScorecardConnector)):
            return True
        if self._state.canonical is not None:
            self._handoff.keep_canonical(
                source, [record for record in records if not is_found_gone(record)]
            )
        return True

    def _match_threats(self, source: str, nodes: List[ResourceNode]) -> Optional[List[ThreatMatch]]:
        """The threat-rule matches of a cloud source's tree, an empty list when it has
        none; None for other sources and when the engine failed, which leaves the
        source's links as they are."""
        if source not in CLOUD_SOURCES:
            return None
        try:
            return self._state.threat_engine.process(nodes)
        except Exception as e:
            self._state.log.error(
                "[%s] ThreatEngine plugin failed: %s", source, sanitize_for_log(e), exc_info=True
            )
            return None

    def _is_only_tree_source(self, connector: SourceConnector, workspace_id: str) -> bool:
        """True when no other connector, in this run or left out of it, pushes a tree
        to ``workspace_id``. Threat-intelligence components do not say which tree they
        came with, so only then is one missing from this tree missing altogether."""
        return not any(
            other is not connector
            and hasattr(other, "fetch_resource_tree")
            and other.get_ardoq_workspace_id() == workspace_id
            for other in self._state.connectors + self._state.excluded
        )

    def _forget_unread(self) -> None:
        """Drops the unread kinds, and the record of the Bronze copy, of every
        source this run is not set to read at all: one that is switched off or
        gone. Not when a connector could not be built, which says nothing of
        whether its source is still wanted."""
        if not (self._state.unread_kinds or self._state.tree_copies):
            return
        if self._state.discovery_failures:
            return
        try:
            live = {
                f"{c.get_ardoq_workspace_id()}|{c.source_name}"
                for c in [*self._state.connectors, *self._state.excluded]
            }
        except Exception as e:
            self._state.log.warning(
                "The unread kinds of sources no longer read are kept this run: %s",
                sanitize_for_log(e),
            )
            return
        gone = forget(self._state.unread_kinds, live, self._state.store)
        if gone:
            self._state.log.info(
                "Forgot the unread kinds of %d source(s) that are no longer read.", len(gone)
            )
        retired = self._gaps.forget_retired(live)
        if retired:
            self._state.log.info(
                "Forgot the Bronze copy records of %d source(s) that are no longer read.",
                retired,
            )

    def _carry_unread(
        self, connector: SourceConnector, nodes: Sequence[ResourceNode]
    ) -> List[ResourceNode]:
        """The nodes last read of each kind ``connector`` could not list this run,
        to add to its tree, after keeping this run's read of the kinds it did
        list. A kind whose last read cannot be used is kept for ``_keep_as_read``
        and the aligner to deal with."""
        source = connector.source_name
        optional = kinds_of(getattr(connector, "optional_resource_types", ()))
        unread, _ = self._gaps.stated(connector)
        facets = facets_of(getattr(connector, "carried_facets", ()))
        key = f"{connector.get_ardoq_workspace_id()}|{source}"
        store = self._state.store
        if not optional and not unread and not facets:
            if key in self._state.unread_kinds:
                # This source's alone: the other sources' kinds and files stay.
                others = set(self._state.unread_kinds) - {key}
                forget(self._state.unread_kinds, others, store)
            return []
        held: object = self._state.unread_kinds.get(key)
        entry: Dict[str, Any] = held if is_json_object(held) else {}
        self._state.unread_kinds[key] = entry
        now = utc_now()
        # A part of a listed component that was not read is shown as last read,
        # in Ardoq's fields and in the read model, which holds only what a run
        # hands it.
        shown, unkept_facets = carry_facets(
            entry, key, nodes, facets, now.date().isoformat(), store, unread
        )
        for facet in sorted(name for name, count in shown.items() if count):
            self._state.log.warning(
                "[%s] The %s of %d component(s) were not read this run and are shown as last read.",
                source,
                facet,
                shown[facet],
            )
        if unkept_facets:
            self._state.log.error(
                "[%s] What was read of %d part(s) of its components could not be kept; a run "
                "that cannot read one of them will show it empty.",
                source,
                len(unkept_facets),
            )
        hidden = bool(hides_names(nodes))
        gone = self._gaps.place(connector, nodes, entry)
        fold = folds_case(connector)
        carry = carry_forward(entry, key, nodes, unread, now, store, hidden, gone, fold)
        folded = folded_kinds(unread, fold)
        listed = {kind for kind in optional if kind_among(folded, kind, fold) is None}
        unkept = remember(entry, key, nodes, listed, now, store)
        settle(entry, key, optional, unread, store, fold)
        if unkept:
            self._state.log.error(
                "[%s] The read of %d kind(s) it may be refused could not be kept; a run "
                "that cannot list one of them will spare its components instead.",
                source,
                len(unkept),
            )
        if carry.lost:
            self._lost[source] = carry.lost
        return carry.nodes

    def _note_unread(self, connector: SourceConnector) -> Dict[str, str]:
        """For a source that returned no tree, what ``_carry_unread`` records of
        each kind it could not list, with no node carried and no read kept as the
        last: an empty read may be partial. Returns each of those kinds with the
        day it was last read."""
        source = connector.source_name
        optional = kinds_of(getattr(connector, "optional_resource_types", ()))
        unread, _ = self._gaps.stated(connector)
        facets = facets_of(getattr(connector, "carried_facets", ()))
        key = f"{connector.get_ardoq_workspace_id()}|{source}"
        if not optional and not unread and not facets:
            if key in self._state.unread_kinds:
                # This source's alone: the other sources' kinds and files stay.
                others = set(self._state.unread_kinds) - {key}
                forget(self._state.unread_kinds, others, self._state.store)
            return {}
        held: object = self._state.unread_kinds.get(key)
        entry: Dict[str, Any] = held if is_json_object(held) else {}
        self._state.unread_kinds[key] = entry
        fold = folds_case(connector)
        lost = note_unread(entry, unread, utc_now(), fold)
        settle(entry, key, optional, unread, self._state.store, fold)
        return lost

    def _unread_lines(
        self, workspace_id: str, source: str, unread: Collection[str], fold: bool
    ) -> Dict[str, str]:
        """By unread kind, the line its components in Ardoq that the tree lacks
        are to say: since which day, where the state knows it, and why, where
        the source names what was not read. ``fold``: the source names its
        types in no set case (``unread_kinds.folds_case``)."""
        causes = self._causes.get(f"{workspace_id}|{source}", {})
        return {
            kind: not_read_line(day, causes.get(kind, ""))
            for kind, day in self._last_read(workspace_id, source, unread, fold).items()
        }

    def _last_read(
        self, workspace_id: str, source: str, unread: Collection[str], fold: bool = False
    ) -> Dict[str, str]:
        """By unread kind, the day it was last read, or nothing where the state
        does not know it. ``fold`` as for ``_unread_lines``."""
        entry: object = self._state.unread_kinds.get(f"{workspace_id}|{source}")
        days: Dict[str, str] = {}
        for kind in sorted(unread):
            state = state_of(entry, kind, fold)
            last_read: object = state.get(LAST_READ) if state is not None else None
            days[kind] = last_read[:10] if isinstance(last_read, str) else ""
        return days

    def _record_unread(
        self, workspace_id: str, source: str, spared: Mapping[str, Any], fold: bool
    ) -> None:
        """Says in the run's state what became of each kind that was not carried:
        spared, with how many components Ardoq or Bronze keep; held back, when
        Bronze and the canonical model keep what they had; or absent, when
        nothing is held of it anywhere. ``fold``: the source names its types in
        no set case (``unread_kinds.folds_case``)."""
        entry: object = self._state.unread_kinds.get(f"{workspace_id}|{source}")
        if not is_json_object(entry):
            return
        kept = self._kept_of_lost.get(source, {})
        held_back = self._kinds_held_back.get(source, set())
        # The kinds unread only for a read of something of no type are counted together.
        in_hold = 0
        # The aligner, the carry and the Bronze copy name a kind as one another
        # do (unread_kinds.folded_kinds); with ``fold``, the state holds it in
        # whichever case it was kept in.
        for kind in sorted(self._lost.get(source, {})):
            in_ardoq: object = spared.get(kind)
            count = in_ardoq if type(in_ardoq) is int and in_ardoq else kept.get(kind, 0)
            if held_only(entry, kind):
                in_hold += count
            if kind in held_back:
                record_outcome(entry, kind, WITHHELD, count, fold)
            else:
                record_outcome(entry, kind, SPARED if count else ABSENT, count, fold)
        record_held(entry, in_hold)

    def _resource_tree(
        self, connector: SourceConnector, fetch_tree: Callable[[], List[ResourceNode]]
    ) -> List[ResourceNode]:
        """The connector's tree from the records it returned this run, or a fresh read
        for connectors that build no tree from them (or when nothing was extracted)."""
        with self._state.results_lock:
            records = self._state.extracted_records.get(connector.source_name)
        if records is not None:
            materialised = list(records)
            tree = connector.resource_tree_from(materialised)
            spill_finops(connector)
            if tree:
                with self._state.results_lock:
                    popped = self._state.extracted_records.pop(connector.source_name, None)
                release(popped)
            if tree is not None:
                return tree
        return fetch_tree()

    def _link_reconciler(self) -> CrossWorkspaceLinkReconciler:
        """Built per call from this manager's client, flags and healthy connectors, so its
        messages go to this manager's logger and failed sources never prune live links."""
        pushed = {(n.source, n.id): n for nodes in self._state.pushed_trees.values() for n in nodes}
        with self._state.results_lock:
            failed = (
                self._state.failed_sources | self._state.failed_trees | self._state.push_failures
            )
        failed |= self._state.withheld_this_run | self._state.lifecycle.tripped_sources
        healthy = [c for c in self._state.connectors if c.source_name not in failed]
        return CrossWorkspaceLinkReconciler(
            self._state.ardoq,
            self._state.flags,
            healthy,
            self._state.log,
            pushed,
            self._state.configured,
        )

    def reconcile_repository_links(self) -> None:
        """Links architecture elements to the GitHub repositories they declare."""
        self._state.unresolved_links += self._link_reconciler().reconcile_repository_links()

    def reconcile_threat_model_links(self) -> None:
        """Links architecture elements to the IriusRisk components that model them."""
        self._state.unresolved_links += self._link_reconciler().reconcile_threat_model_links()

    def reconcile_threat_engine_links(self) -> None:
        """Links IriusRisk threats to the cloud resources this run matched to them."""
        self._state.unresolved_links += self._link_reconciler().reconcile_threat_engine_links(
            self._state.threat_matches, self._state.threat_unread
        )

    def reconcile_runtime_links(self) -> None:
        """Links runtime-bound architecture nodes to the discovered resources they are."""
        self._state.unresolved_links += self._link_reconciler().reconcile_runtime_links(
            self._state.runtime_bindings, self._state.runtime_index
        )

    def reconcile_servicenow_links(self) -> None:
        """Links ServiceNow's CIs, applications and products to what they name."""
        # Not to the designs: a running workspace holds no reference into theirs.
        self._state.unresolved_links += ServiceNowLinks(self._link_reconciler()).reconcile(
            self._design.without_designs(self._state.pushed_trees), self._state.runtime_index
        )

    def reconcile_terraform_links(self) -> None:
        """Links HCP Terraform's managed resources to the cloud resources they are."""
        self._state.unresolved_links += TerraformLinks(self._link_reconciler()).reconcile(
            self._state.pushed_trees, self._state.runtime_index
        )

    def reconcile_kubernetes_links(self) -> None:
        """Links Kubernetes clusters to the cloud resources they run on."""
        self._state.unresolved_links += KubernetesLinks(self._link_reconciler()).reconcile(
            self._state.pushed_trees, self._state.runtime_index
        )

    def reconcile_aws_iam_links(self) -> None:
        """Links AWS IAM roles to the resources that run as them."""
        self._state.unresolved_links += AwsIamLinks(self._link_reconciler()).reconcile(
            self._state.pushed_trees
        )

    def reconcile_gcp_identity_links(self) -> None:
        """Links Google Cloud service accounts to the resources that run as them."""
        self._state.unresolved_links += GcpIdentityLinks(self._link_reconciler()).reconcile(
            self._state.pushed_trees
        )

    def reconcile_oci_identity_links(self) -> None:
        """Links Oracle Cloud dynamic groups to the resources they admit."""
        self._state.unresolved_links += OciIdentityLinks(self._link_reconciler()).reconcile(
            self._state.pushed_trees
        )

    def reconcile_design_links(self) -> None:
        """Links the architects' design elements to what they design."""
        self._state.unresolved_links += self._design.reconcile(
            self._link_reconciler(), self._state.pushed_trees, self._state.runtime_index
        )

    def _software_inputs_missing(self, source: str, links: Sequence[RuntimeLink]) -> bool:
        """Whether this tree would have taken ServiceNow's technologies and CVE IDs
        and no ServiceNow tree of this run gave any: the source failed, was held
        back by a breaker or was left out of the run, while Software Asset
        Management or Vulnerability Response is read (ADR 0032). The exposures of
        such a tree are fewer than the estate's, so they replace nothing."""
        flags = self._state.flags
        sources = self._state.connectors + self._state.excluded
        return (
            not self._state.runtime_index.has_inventory
            # With no instance to read there is no connector, and nothing to miss.
            and any(c.source_name == SERVICENOW_SOURCE for c in sources)
            and takes_software_inputs(source, links)
            and bool(flags.is_enabled(FF_CONNECTOR_SERVICENOW, default=False))
            and any(
                flags.is_enabled(flag, default=False)
                for flag in (FF_FEATURE_SERVICENOW_SAM, FF_FEATURE_SERVICENOW_VR)
            )
        )

    def _apply_threat_intel(
        self, source_name: str, nodes: List[ResourceNode], inputs_missing: bool = False
    ) -> Tuple[List[ResourceNode], bool]:
        """Adds threat-intel nodes and records signed evidence; never fails the tree push.

        Also returns whether the nodes added are everything the enabled providers
        have for this tree: every provider was asked and none reported an error.
        A lookup a limit left out is no error: the limit keeps the same lookups
        from run to run, so what it kept is all this platform holds for the tree.
        Only then does a threat-intel component missing from the tree mean it is
        no longer needed. With ``inputs_missing`` the tree lacks what ServiceNow
        holds for its resources, and the enrichment is partial as it is when a
        provider is left out.
        """
        if self._state.intel_enricher is None:
            return nodes, False
        partial = self._state.intel_limited or inputs_missing
        try:
            intel_nodes, report = self._state.intel_enricher.enrich(nodes)
            # Exposures from only some providers, or from a provider that failed part
            # of the way, would replace the complete ones the canonical model holds.
            if self._state.canonical is not None and not partial and not report.errors:
                self._state.canonical_exposures[source_name] = self._state.exposure_rows(report)
            if report.is_empty:
                return nodes, not partial
            # Audited by the store as evidence.written.
            self._state.store.write_evidence(
                THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY
                if partial
                else THREAT_INTEL_EVIDENCE_CATEGORY,
                source_name,
                {"runId": self._state.run_id, **report.to_evidence()},
                signing_key=self._state.settings.hmac_salt_key,
            )
            return nodes + intel_nodes, not (partial or report.errors)
        except Exception as e:
            self._state.log.error(
                "[%s] Threat-intel enrichment failed: %s",
                source_name,
                sanitize_for_log(e),
                exc_info=True,
            )
            return nodes, False
