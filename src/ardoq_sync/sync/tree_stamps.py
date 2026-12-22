"""The steps that stamp a tree once it is read, before its Bronze copy: what
each source's resources say of the others' (ADR 0066). Each is listed, in the
order it runs, in ``ardoq_sync.sync.tree_steps.TREE_STEPS``.

All of them run before the Bronze copy, so the catalogue answers the same
question Ardoq does, and each writes only fields of its own, so Bronze keeps
every field of the source as it was read.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, List, Mapping, Optional, Sequence

from ardoq_sync.architecture.network_exposure_catalogue import NETWORK_EXPOSURE_SOURCES
from ardoq_sync.data_architecture.model import DATA_STORE_SOURCES
from ardoq_sync.data_architecture.rules import default_rules
from ardoq_sync.data_architecture.stamps import cover_data_fields, stamp_data_architecture
from ardoq_sync.messaging.model import MESSAGING_SOURCES
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.messaging.stamps import cover_messaging_fields, stamp_messaging
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aws_iam_links import AWS_IAM_SOURCE, stamp_role_resources
from ardoq_sync.sync.exposure_criticality import stamp_exposure_criticality
from ardoq_sync.sync.gcp_identity_links import GCP_IDENTITY_SOURCE, stamp_runner_links
from ardoq_sync.sync.kubernetes_links import KUBERNETES_SOURCE, CloudInventory, stamp_cloud_footing
from ardoq_sync.sync.oci_identity_links import OCI_IDENTITY_SOURCE, stamp_admitted_resources
from ardoq_sync.sync.openshift_links import stamp_managed_service
from ardoq_sync.sync.terraform_links import (
    TERRAFORM_SOURCE,
    ManagedByCode,
    stamp_cloud_links,
    stamp_managed_by_code,
)
from ardoq_sync.sync.tree_alignment import (
    held_back_sources,
    read_is_held_back,
    unanswered_sources,
)
from ardoq_sync.sync.tree_step import TreeRun, TreeStep
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.connectors.base import SourceConnector


@dataclass
class CodeNotes:
    """What this run's HCP Terraform tree says is managed by code; None when it
    was not read, and then no resource says whether code manages it."""

    managed: Optional[ManagedByCode] = None


class CodeCoverage(TreeStep):
    """Says on a provider's resources whether code manages them, and on the
    resources HCP Terraform manages whether a provider's inventory holds them
    (ADR 0042)."""

    name = "code_coverage"

    def read_ahead(
        self, run: TreeRun, ordered: Sequence["SourceConnector"]
    ) -> Mapping[str, List[ResourceNode]]:
        """The HCP Terraform tree, read before any tree is pushed: the providers'
        resources say whether code manages them, so what code manages has to be
        known first. The tree is pushed in its turn, from this read. Empty with
        the state links off, and when the tree cannot be read."""
        state = run.state
        if not state.flags.is_enabled(FF_FEATURE_TERRAFORM_STATE_LINKS, default=False):
            return {}
        for connector in ordered:
            if (
                connector.source_name != TERRAFORM_SOURCE
                or not connector.reads_tree()
                or connector.source_name in state.failed_sources
            ):
                continue
            try:
                nodes = run.read_tree(connector)
            except Exception as e:
                state.record_read_failure(connector.source_name, tree=True)
                state.log.error(
                    "[%s] Model-tree read failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                return {}
            run.note(CodeNotes).managed = ManagedByCode.of(nodes)
            return {connector.source_name: nodes}
        return {}

    def applies(self, source: str, run: TreeRun) -> bool:
        return run.note(CodeNotes).managed is not None

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        # vCenter's virtual machines say it only with their own feature on (ADR 0053).
        vmware = state.flags.is_enabled(FF_FEATURE_VMWARE_PLATFORM_PROPERTIES, default=False)
        managed = stamp_managed_by_code(source, nodes, run.note(CodeNotes).managed, vmware)
        found = stamp_cloud_links(source, nodes, state.runtime_index)
        if managed or found:
            state.log.info(
                "[%s] %d resources are managed by code; %d managed resources were found "
                "in this run's inventories.",
                source,
                managed,
                found,
            )


class DataStores(TreeStep):
    """Says on the tree's data stores how sensitive their data is, who owns it
    and where it is held (ADR 0051). Only the sources that read an estate's
    stores are judged: a declared component typed ``Database`` is a drawing of
    one, and its fields are covered so Ardoq keeps none from an earlier run."""

    name = "data_stores"

    def applies(self, source: str, run: TreeRun) -> bool:
        return bool(run.state.flags.is_enabled(FF_FEATURE_DATA_ARCHITECTURE, default=False))

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        source = connector.source_name
        if source not in DATA_STORE_SOURCES:
            cover_data_fields(nodes)
            return
        found = stamp_data_architecture(nodes, default_rules())
        if found.stores:
            run.state.log.info(
                "[%s] %d data stores: %d classified, %d with an owner, %d in a known jurisdiction.",
                source,
                found.stores,
                found.classified,
                found.owned,
                found.located,
            )


class Messaging(TreeStep):
    """Connects a cloud's messaging resources to what feeds and takes from them
    and says what needs attention (ADR 0062); the fields of every other tree
    are covered."""

    name = "messaging"

    def applies(self, source: str, run: TreeRun) -> bool:
        return bool(run.state.flags.is_enabled(FF_FEATURE_MESSAGING_INTERNALS, default=False))

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        source = connector.source_name
        if source not in MESSAGING_SOURCES:
            cover_messaging_fields(nodes)
            return
        rules = messaging_rules()
        # A kind unread under one tree's root alone is judged unread there alone.
        unread, scopes = run.gaps.stated(connector)
        if run.gaps.holds_every_type(source):
            # What the read named no type for may be of any kind the rules name.
            unread = unread | {kind.resource_type for kind in rules.kinds(source)}
        found = stamp_messaging(nodes, source, rules, unread, scopes)
        if found.resources:
            run.state.log.info(
                "[%s] %d messaging resources: %d references, %d names the tree does not "
                "hold, %d that need attention.",
                source,
                found.resources,
                found.references,
                found.unmatched,
                found.attention,
            )


class CloudFooting(TreeStep):
    """Says on each Kubernetes cluster which of this run's cloud resources it
    runs on (ADR 0052), and which managed service an OpenShift cluster is, by
    the same inventory (ADR 0063)."""

    name = "cloud_footing"

    def applies(self, source: str, run: TreeRun) -> bool:
        # The flag is read for every tree, the first of the run among them: a
        # flag service that cannot answer stops the stage before a tree is
        # pushed, whichever sources the run holds.
        on = bool(run.state.flags.is_enabled(FF_FEATURE_KUBERNETES_CLOUD_LINKS, default=False))
        return on and source == KUBERNETES_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        inventory = CloudInventory(state.runtime_index, state.pushed_trees)
        linked = stamp_cloud_footing(
            source,
            nodes,
            inventory,
            state.settings.kubernetes_cloud_reference_type is not None,
        )
        # Nothing to say of a cluster that is not an OpenShift one.
        stamp_managed_service(source, nodes, inventory)
        if linked:
            state.log.info(
                "[%s] %d clusters were found in this run's cloud inventories.", source, linked
            )


class RoleResources(TreeStep):
    """Says on each AWS IAM role which of this run's AWS resources run as it
    (ADR 0054)."""

    name = "role_resources"

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == AWS_IAM_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        linked = stamp_role_resources(
            source,
            nodes,
            state.pushed_trees,
            state.settings.aws_iam_resource_reference_type is not None,
        )
        if linked:
            state.log.info("[%s] Resources of this run's AWS tree run as %d roles.", source, linked)


class RunnerLinks(TreeStep):
    """Says on each Google Cloud service account which of this run's Google
    Cloud resources run as it (ADR 0055)."""

    name = "runner_links"

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == GCP_IDENTITY_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        linked = stamp_runner_links(
            source,
            nodes,
            state.pushed_trees,
            state.settings.gcp_identity_resource_reference_type is not None,
        )
        if linked:
            state.log.info(
                "[%s] %d service accounts have resources of this run's Google Cloud tree "
                "running as them.",
                source,
                linked,
            )


class AdmittedResources(TreeStep):
    """Says on each Oracle Cloud dynamic group which of this run's OCI
    resources it admits (ADR 0056)."""

    name = "admitted_resources"

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == OCI_IDENTITY_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        linked = stamp_admitted_resources(
            source,
            nodes,
            state.pushed_trees,
            state.settings.oci_identity_resource_reference_type is not None,
        )
        if linked:
            state.log.info(
                "[%s] %d dynamic groups admit resources of this run's OCI tree.", source, linked
            )


class ExposureCriticality(TreeStep):
    """Says on a cloud's judged resources how critical their application is, as
    the ServiceNow tree pushed earlier in this run states it (ADR 0049), with
    the exposure fields it is ranked by."""

    name = "exposure_criticality"

    def applies(self, source: str, run: TreeRun) -> bool:
        # Read for every tree, as the cloud footing's flag is, and for the
        # same reason.
        on = bool(run.state.flags.is_enabled(FF_FEATURE_NETWORK_EXPOSURE, default=False))
        return on and source in NETWORK_EXPOSURE_SOURCES

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        source = connector.source_name
        stamped = stamp_exposure_criticality(source, nodes, state.pushed_trees, True)
        if stamped:
            state.log.info(
                "[%s] %d judged resources took the business criticality of their application.",
                source,
                stamped,
            )


class Designs(TreeStep):
    """Compares the architects' designs with what the run observed and writes
    each design element's status (ADR 0065). The designs go after every source
    that says what runs, so the sources a breaker holds back are known."""

    name = "designs"

    def applies(self, source: str, run: TreeRun) -> bool:
        return run.design.is_designs(source)

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state = run.state
        run.design.stamp(
            connector.source_name,
            nodes,
            state.pushed_trees,
            read_is_held_back(state, connector),
            held_back_sources(state),
            unanswered_sources(state),
        )
