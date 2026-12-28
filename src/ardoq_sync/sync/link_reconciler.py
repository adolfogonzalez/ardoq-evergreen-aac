"""Cross-workspace link reconciliation for a sync run.

Four kinds of reference join components that different sources pushed to
different workspaces: architecture elements to the GitHub repositories they
declare, architecture elements to the IriusRisk components that threat-model
them, runtime-bound deployment and infrastructure nodes to the cloud and VMware
resources they are, and IriusRisk knowledge-base threats to the cloud resources
that matched them. Each environment reconciles them against its own component
IDs, and a failure never fails the run.
"""

import logging
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import (
    Callable,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    Type,
    TypeVar,
)

from ardoq_sync.config import Config
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.github import GitHubConnector, repository_node
from ardoq_sync.connectors.iriusrisk import IriusRiskConnector, component_template
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkSet, LinkTarget
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES, RuntimeLink, RuntimeResourceIndex
from ardoq_sync.sync.threat_engine import ThreatMatch
from ardoq_sync.sync.unread_kinds import folds_case
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS,
    FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS,
    FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS,
    FF_FEATURE_THREAT_ENGINE_LINKS,
)
from ardoq_sync.utils.security import sanitize_for_log

ConnectorT = TypeVar("ConnectorT", bound=SourceConnector)
# Links to push, and declarations that could not become links (they block deletion).
LinkPlan = Tuple[List[CrossWorkspaceLink], List[str]]


class LinkRouter(Protocol):
    """Takes out of the link sets of one workspace what is not to be reconciled as
    it was asked for."""

    def route(self, source_workspace: str, targets: Sequence[LinkTarget]) -> List[LinkTarget]: ...


@dataclass
class WorkspaceLinkPlan:
    """The links of one kind one target workspace should hold after this run."""

    links: List[CrossWorkspaceLink] = field(default_factory=list[CrossWorkspaceLink])
    unresolved: List[str] = field(default_factory=list[str])
    # The sources whose resources these links reach; only links to their resources
    # are reconciled.
    owners: Set[str] = field(default_factory=set[str])
    # By owner, the resource types it could not list this run: the links to its
    # components of those types stay.
    kept_types: Dict[str, FrozenSet[str]] = field(default_factory=dict[str, FrozenSet[str]])
    # The owners that name their types in no set case, whose kept types are
    # matched whatever their case (unread_kinds.folds_case).
    folded_owners: Set[str] = field(default_factory=set[str])
    # The records the run keeps though their source did not give them, whose
    # links into the workspace cannot be told (``LinkSet.kept_records``).
    kept_records: Set[str] = field(default_factory=set[str])


def plan_targets(
    plans: Mapping[str, WorkspaceLinkPlan], reference_type: int, description: str
) -> List[LinkTarget]:
    """One link set of ``reference_type`` for each workspace's plan, in workspace
    order."""
    return [
        (
            workspace,
            [
                LinkSet(
                    plan.links,
                    reference_type,
                    description,
                    None,
                    plan.unresolved,
                    sorted(plan.owners),
                    dict(sorted(plan.kept_types.items())),
                    sorted(plan.folded_owners),
                )
            ],
        )
        for workspace, plan in sorted(plans.items())
    ]


@dataclass(frozen=True)
class CrossWorkspaceLinkReconciler:
    """Reconciles one run's cross-workspace links through ``ardoq``.

    It keeps no state of its own. The sync manager builds one per call from its
    client, flags, connectors and logger, so every message goes to the manager's
    logger and every call sees the manager's current connectors.
    """

    ardoq: ArdoqMultiClient
    flags: FeatureFlags
    connectors: Sequence[SourceConnector]
    log: logging.Logger
    # The nodes this run pushed, by source and ID: a link names the node its
    # connector read, which cleansing may have replaced and the aligner renamed.
    pushed: Mapping[Tuple[str, str], ResourceNode] = field(
        default_factory=dict[Tuple[str, str], ResourceNode]
    )
    # Moves each link of a record that stands behind another source's component to
    # that component; None in a run that left no record out of its tree.
    merged: Optional[LinkRouter] = None
    # The run's settings; the ones in force when the manager was handed none.
    configured: Optional[EngineSettings] = None

    @property
    def settings(self) -> EngineSettings:
        return self.configured if self.configured is not None else Config.current()

    @cached_property
    def _github_by_folded_id(self) -> Dict[str, ResourceNode]:
        """The pushed GitHub nodes by lower-cased ID, built once: a declared
        repository names its owner and name in any case. The first of two IDs that
        differ only in case stands, as it did when every lookup scanned them all."""
        folded: Dict[str, ResourceNode] = {}
        for (source, node_id), node in self.pushed.items():
            if source == "GitHub":
                folded.setdefault(node_id.lower(), node)
        return folded

    def _as_pushed(self, node: ResourceNode) -> ResourceNode:
        exact = self.pushed.get((node.source, node.id))
        if exact is not None:
            return exact
        if node.source == "GitHub":
            return self._github_by_folded_id.get(node.id.lower(), node)
        return node

    def connector(self, kind: Type[ConnectorT]) -> Optional[ConnectorT]:
        """The first connector of ``kind``, or None when it is not enabled."""
        return next((c for c in self.connectors if isinstance(c, kind)), None)

    def connector_named(self, source_name: str) -> Optional[SourceConnector]:
        return next((c for c in self.connectors if c.source_name == source_name), None)

    def reconcile_repository_links(self) -> int:
        """Links architecture elements to the GitHub repositories they declare; returns
        how many declarations did not resolve to a link between two components."""
        github = self.connector(GitHubConnector)
        if github is None:
            return 0

        def build(architecture: ArchitectureAsCodeConnector) -> LinkPlan:
            links: List[CrossWorkspaceLink] = []
            for element, full_name in architecture.last_repository_links:
                owner, name = full_name.split("/", 1)
                if owner.lower() == github.org_name.lower():
                    links.append(CrossWorkspaceLink(element, repository_node(full_name, name)))
                else:
                    self.log.warning(
                        "%s is outside the synced GitHub organisation; not linked.",
                        sanitize_for_log(full_name, 140),
                    )
            return links, []

        return self.reconcile_links(
            FF_FEATURE_ARCHITECTURE_REPOSITORY_LINKS,
            self.settings.architecture_repository_reference_type,
            "ARCHITECTURE_REPOSITORY_REFERENCE_TYPE",
            github.get_ardoq_workspace_id(),
            repository_node(f"{github.org_name}/template", "template"),
            "Implemented by repository",
            build,
        )

    def reconcile_threat_model_links(self) -> int:
        """Links architecture elements to the IriusRisk components that model them;
        returns how many declarations did not resolve to a link between two components.

        A declaration IriusRisk did not return is unresolved, which also stops stale
        links being deleted in that run.
        """
        iriusrisk = self.connector(IriusRiskConnector)
        if iriusrisk is None:
            return 0

        def build(architecture: ArchitectureAsCodeConnector) -> LinkPlan:
            links: List[CrossWorkspaceLink] = []
            not_found: List[str] = []
            for element, (project, component) in architecture.last_threat_model_links:
                target = iriusrisk.last_component_index.get((project, component))
                if target is None:
                    not_found.append(f"{element.name} -> {project}/{component} (not in IriusRisk)")
                else:
                    links.append(CrossWorkspaceLink(element, target))
            return links, not_found

        return self.reconcile_links(
            FF_FEATURE_ARCHITECTURE_THREAT_MODEL_LINKS,
            self.settings.architecture_threat_model_reference_type,
            "ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE",
            iriusrisk.get_ardoq_workspace_id(),
            component_template(),
            "Threat-modelled by",
            build,
        )

    def reconcile_threat_engine_links(
        self,
        threat_matches: Mapping[str, Sequence[ThreatMatch]],
        unread: Optional[Mapping[str, Collection[str]]] = None,
    ) -> int:
        """References from IriusRisk knowledge-base threats to the cloud resources that
        matched them, reconciled per target workspace; a failure never fails the run.
        Returns how many matches did not resolve to a link between two components.

        ``threat_matches`` holds the matches of each cloud source whose tree this run
        pushed. A threat ID the IriusRisk libraries do not hold is unresolved, which
        stops stale threat references being deleted in that workspace.

        Only the cloud sources in ``threat_matches`` are reconciled, and only the
        links to their own resources. A source with no matches left has its links
        removed; one that was left out, failed or was not pushed keeps its links,
        also in a workspace it shares with a source that was reconciled. ``unread``
        names, by source, the resource types it could not list this run: the
        links to its components of those types stay, as the aligner keeps them.
        """
        if not threat_matches:
            return 0
        iriusrisk = self.connector(IriusRiskConnector)
        reference_type = self.settings.threat_engine_reference_type
        if not self.flags.is_enabled(FF_FEATURE_THREAT_ENGINE_LINKS, default=False):
            self.log.info("Threat-engine links are off: %s is off.", FF_FEATURE_THREAT_ENGINE_LINKS)
            return 0
        if reference_type is None:
            self.log.info(
                "Threat-engine links are off: THREAT_ENGINE_REFERENCE_TYPE is "
                "not a numeric reference type."
            )
            return 0
        if iriusrisk is None:
            self.log.info("Threat-engine links are off: the IriusRisk connector is not enabled.")
            return 0
        threats: Dict[str, ResourceNode] = {}
        if any(threat_matches.values()):
            try:
                threats = {
                    node.id: node
                    for node in iriusrisk.parse_libraries(iriusrisk.fetch_threat_libraries())
                }
            except Exception as e:
                self.log.error(
                    "Could not read the IriusRisk threat libraries: %s", sanitize_for_log(e)
                )
                return 0
        plans = self.threat_link_plans(threat_matches, threats, unread)
        return self.push_link_targets(
            "Threat-engine link reconciliation failed",
            iriusrisk.get_ardoq_workspace_id(),
            plan_targets(plans, reference_type, "Threatens"),
        )

    def reconcile_runtime_links(
        self, bindings: Optional[Sequence[RuntimeLink]], index: RuntimeResourceIndex
    ) -> int:
        """References from each runtime-bound architecture node to the discovered
        resource it is, reconciled per target workspace; a failure never fails the run.
        Returns how many bindings did not resolve to a link between two components.

        ``bindings`` is None when the architecture tree was not pushed this run, which
        leaves every runtime link as it is. Only providers whose tree this run pushed
        are reconciled, and only the links to their own resources, so a provider that
        was left out or failed keeps its links. A binding whose resource the provider's
        tree lacks is unresolved, which stops stale runtime links being deleted in
        that workspace.
        """
        if bindings is None or not self.flags.is_enabled(
            FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS, default=False
        ):
            return 0
        reference_type = self.settings.architecture_runtime_reference_type
        if reference_type is None:
            self.log.warning(
                "%s is enabled but ARCHITECTURE_RUNTIME_REFERENCE_TYPE is not a numeric "
                "reference type - skipping.",
                FF_FEATURE_ARCHITECTURE_RUNTIME_LINKS,
            )
            return 0
        architecture = self.connector(ArchitectureAsCodeConnector)
        if architecture is None:
            return 0
        plans = self.runtime_link_plans(bindings, index)
        return self.push_link_targets(
            "Runtime link reconciliation failed",
            architecture.get_ardoq_workspace_id(),
            plan_targets(plans, reference_type, "Realized by runtime resource"),
        )

    def runtime_link_plans(
        self, bindings: Sequence[RuntimeLink], index: RuntimeResourceIndex
    ) -> Dict[str, WorkspaceLinkPlan]:
        """The runtime links each target workspace should hold, by workspace ID. Every
        workspace a pushed provider's tree went to has a plan, even an empty one, so its
        last runtime links are removed when no binding names its resources any more."""
        plans: Dict[str, WorkspaceLinkPlan] = {}
        workspaces: Dict[str, str] = {}
        for provider in sorted(index.providers):
            connector = self.connector_named(PROVIDER_SOURCES[provider])
            if connector is None:
                continue
            workspace = connector.get_ardoq_workspace_id()
            workspaces[provider] = workspace
            plans.setdefault(workspace, WorkspaceLinkPlan()).owners.add(connector.source_name)
        for node, binding in bindings:
            target = workspaces.get(binding.provider)
            if target is None:
                continue
            plan = plans[target]
            resource = index.resolve(binding)
            if resource is None:
                plan.unresolved.append(
                    f"{node.name} -> {binding.provider} {binding.resource_id} (not in this "
                    "run's inventory)"
                )
            else:
                plan.links.append(CrossWorkspaceLink(node, resource))
        return plans

    def threat_link_plans(
        self,
        threat_matches: Mapping[str, Sequence[ThreatMatch]],
        threats: Mapping[str, ResourceNode],
        unread: Optional[Mapping[str, Collection[str]]] = None,
    ) -> Dict[str, WorkspaceLinkPlan]:
        """The links each target workspace should hold, by workspace ID, and the
        types ``unread`` names of each source whose links stay."""
        plans: Dict[str, WorkspaceLinkPlan] = {}
        for source, source_matches in sorted(threat_matches.items()):
            connector = self.connector_named(source)
            if connector is None:
                continue
            plan = plans.setdefault(connector.get_ardoq_workspace_id(), WorkspaceLinkPlan())
            plan.owners.add(source)
            kinds = frozenset((unread or {}).get(source, ()))
            if kinds:
                plan.kept_types[source] = kinds
                if folds_case(connector):
                    plan.folded_owners.add(source)
            for match in source_matches:
                threat = threats.get(match.threat_id)
                if threat is None:
                    plan.unresolved.append(
                        f"{match.threat_id} -> {match.resource.name} (not in the IriusRisk "
                        "libraries)"
                    )
                else:
                    plan.links.append(CrossWorkspaceLink(threat, match.resource))
        return plans

    def reconcile_links(
        self,
        flag: str,
        reference_type: Optional[int],
        setting: str,
        target_workspace: str,
        target_template: ResourceNode,
        description: str,
        build: Callable[[ArchitectureAsCodeConnector], LinkPlan],
    ) -> int:
        """Reconciles one kind of cross-workspace link; a failure never fails the run.
        Returns how many declarations did not resolve to a link between two components,
        0 when it did not run."""
        if not self.flags.is_enabled(flag, default=False):
            return 0
        if reference_type is None:
            self.log.warning(
                "%s is enabled but %s is not a numeric reference type - skipping.", flag, setting
            )
            return 0
        architecture = self.connector(ArchitectureAsCodeConnector)
        if architecture is None:
            return 0
        links, unresolved = build(architecture)
        return self.push_links(
            f"{description} link reconciliation failed",
            links,
            architecture.get_ardoq_workspace_id(),
            target_workspace,
            reference_type,
            target_template,
            description,
            unresolved,
        )

    def push_links(
        self,
        failure: str,
        links: List[CrossWorkspaceLink],
        source_workspace: str,
        target_workspace: str,
        reference_type: int,
        target_template: Optional[ResourceNode],
        description: str,
        unresolved: List[str],
        target_owners: Optional[Sequence[str]] = None,
    ) -> int:
        """Reconciles one set of links; returns how many did not resolve. The primary
        environment's count holds ``unresolved`` and every link whose end Ardoq
        could not match; when the call fails, ``unresolved`` alone is known, and the
        failure is logged as ``failure``, never raised."""
        links = [
            CrossWorkspaceLink(self._as_pushed(link.source), self._as_pushed(link.target))
            for link in links
        ]
        if self.merged is not None:
            asked = LinkSet(links, reference_type, description, known_unresolved=unresolved)
            ((_, (routed,)),) = self.merged.route(source_workspace, [(target_workspace, [asked])])
            links, unresolved = routed.links, list(routed.known_unresolved)
        try:
            result = self.ardoq.reconcile_cross_workspace_links(
                links,
                source_workspace,
                target_workspace,
                reference_type,
                target_template,
                description=description,
                known_unresolved=unresolved,
                target_owners=target_owners,
            )
        except Exception as e:
            self.log.error("%s: %s", failure, sanitize_for_log(e))
            return len(unresolved)
        return len(result.unresolved)

    def push_link_targets(
        self, failure: str, source_workspace: str, targets: Sequence[LinkTarget]
    ) -> int:
        """Reconciles the link sets of every target workspace that ``source_workspace``
        holds references to, in one pass: the source workspace is read once, where
        a pass for each target read its references again. Returns how many links
        did not resolve.

        A target workspace that cannot be read is left out by each environment's
        client, which writes the rest and then fails the pass, so a secondary
        environment is retried and marked as drifted like any failed push. When
        the pass fails in the primary environment, each target is reconciled
        alone; one that fails alone counts what the caller already knew
        unresolved, and the failure is logged as ``failure`` with the workspace,
        never raised."""
        targets = [
            (
                workspace,
                [
                    replace(
                        link_set,
                        links=[
                            CrossWorkspaceLink(
                                self._as_pushed(link.source), self._as_pushed(link.target)
                            )
                            for link in link_set.links
                        ],
                    )
                    for link_set in sets
                ],
            )
            for workspace, sets in targets
        ]
        if self.merged is not None:
            targets = self.merged.route(source_workspace, targets)
        return self._reconcile_targets(failure, source_workspace, targets)

    def _reconcile_targets(
        self, failure: str, source_workspace: str, targets: Sequence[LinkTarget]
    ) -> int:
        if not targets:
            return 0
        try:
            results = self.ardoq.reconcile_link_targets(source_workspace, targets)
        except Exception as e:
            if len(targets) > 1:
                self.log.warning(
                    "%s for %d workspaces together (%s); reconciling each alone.",
                    failure,
                    len(targets),
                    sanitize_for_log(e),
                )
                return sum(
                    self._reconcile_targets(failure, source_workspace, [target])
                    for target in targets
                )
            ((workspace, sets),) = targets
            self.log.error(
                "%s for %s: %s", failure, sanitize_for_log(workspace), sanitize_for_log(e)
            )
            return sum(len(link_set.known_unresolved) for link_set in sets)
        return sum(len(result.unresolved) for found in results for result in found)
