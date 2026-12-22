"""ServiceNow's cross-workspace links (ADR 0022).

Three kinds of reference start in the ServiceNow workspace, each of a dedicated
numeric type, so the type need exist in that workspace's model only:

- a Discovery CI to the cloud, VMware or Ansible component it is, found by the
  identifiers the CI names (``SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE``);
- a Business Application to every pushed component whose dog-tag names its
  APMnnnnn (``SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE``);
- a Technology Product to every pushed component whose dog-tag names its
  TRMPnnnnn (``SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE``).

Each is reconciled per target workspace, only for the sources whose trees this
run pushed, and only the links to their components, so a source left out of a run
keeps its links even in a workspace it shares. A binding or dog-tag that names
nothing is unresolved: it stops stale links being deleted in that workspace, and
counts in the run's data quality evidence.
"""

from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.csdm import (
    AI_PRODUCT_MODEL_TYPE,
    BUSINESS_APPLICATION_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE
from ardoq_sync.sync.link_reconciler import CrossWorkspaceLinkReconciler, WorkspaceLinkPlan
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkSet
from ardoq_sync.sync.runtime_resources import (
    ANSIBLE_PROVIDER,
    ANSIBLE_SOURCE,
    PROVIDER_SOURCES,
    RuntimeResourceIndex,
)
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
)
from ardoq_sync.utils.feature_flags import (
    FF_FEATURE_DOG_TAG_LINKS,
    FF_FEATURE_SERVICENOW_RUNTIME_LINKS,
)
from ardoq_sync.utils.json_types import is_json_array

DISCOVERY_DESCRIPTION = "Discovered as"
APP_DESCRIPTION = "Supported by"
PRODUCT_DESCRIPTION = "Standardized on"
WorkspaceOf = Callable[[str], Optional[str]]


def discovery_link_plans(
    nodes: Sequence[ResourceNode], index: RuntimeResourceIndex, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The Discovery links each target workspace should hold: one plan for every
    workspace a discovering source's pushed tree went to, even an empty one, so the
    last links are removed once no CI names its components any more."""
    plans: Dict[str, WorkspaceLinkPlan] = {}
    workspaces: Dict[str, str] = {}
    for provider in sorted(index.discovered_providers):
        source = ANSIBLE_SOURCE if provider == ANSIBLE_PROVIDER else PROVIDER_SOURCES[provider]
        workspace = workspace_of(source)
        if workspace is None:
            continue
        workspaces[provider] = workspace
        plans.setdefault(workspace, WorkspaceLinkPlan()).owners.add(source)
    linked: Set[Tuple[str, str]] = set()
    for node in nodes:
        bindings: object = node.extra_fields.get("runtime_bindings")
        for binding in bindings if is_json_array(bindings) else ():
            provider, _, resource_id = str(binding).partition("|")
            workspace = workspaces.get(provider)
            if workspace is None or not resource_id:
                continue
            target = index.discovered(provider, resource_id)
            if target is None:
                plans[workspace].unresolved.append(
                    f"{node.name} -> {provider} {resource_id} (not in this run's inventory)"
                )
            else:
                plans[workspace].links.append(CrossWorkspaceLink(node, target))
                linked.add((node.id, target.id))
        # A machine's serial number names its Ansible host too (ADR 0032). A serial
        # no host has is not unresolved: the item names no host by it.
        host = index.host_by_serial(node.extra_fields.get("serial_number"))
        workspace = workspaces.get(ANSIBLE_PROVIDER)
        if host is not None and workspace is not None and (node.id, host.id) not in linked:
            plans[workspace].links.append(CrossWorkspaceLink(node, host))
            linked.add((node.id, host.id))
    return plans


def _keys(node: ResourceNode, primary: str, every: str) -> List[str]:
    values: object = node.extra_fields.get(every)
    keys = [str(v) for v in values] if is_json_array(values) else []
    own = node.extra_fields.get(primary)
    return keys or ([own] if isinstance(own, str) and own else [])


def dog_tag_link_plans(
    owners: Sequence[ResourceNode],
    pushed: Mapping[str, Sequence[ResourceNode]],
    workspace_of: WorkspaceOf,
    fields: Tuple[str, str],
) -> Dict[str, WorkspaceLinkPlan]:
    """The dog-tag links each target workspace should hold, from the ServiceNow
    records in ``owners`` to every pushed node whose dog-tag names one of their keys.
    ``fields`` are the primary and the full key fields of the kind of key. A key two
    owners hold links nothing: which of them is meant is for a steward to say."""
    primary, every = fields
    holders: Dict[str, List[ResourceNode]] = {}
    for owner in owners:
        key = owner.extra_fields.get(primary)
        if isinstance(key, str) and key:
            holders.setdefault(key, []).append(owner)
    owner_ids = {owner.id for owner in owners}
    plans: Dict[str, WorkspaceLinkPlan] = {}
    for source, nodes in sorted(pushed.items()):
        workspace = workspace_of(source)
        if workspace is None:
            continue
        plan = plans.setdefault(workspace, WorkspaceLinkPlan())
        plan.owners.add(source)
        for node in nodes:
            # An owner's own key is not a dog-tag; a record of another type tagged
            # with one is (an application standardized on a product).
            if source == SERVICENOW_SOURCE and node.id in owner_ids:
                continue
            for key in _keys(node, primary, every):
                held = holders.get(key, [])
                if not held:
                    plan.unresolved.append(
                        f"{node.name} -> {key} (no ServiceNow record holds this key)"
                    )
                elif len(held) > 1:
                    plan.unresolved.append(
                        f"{node.name} -> {key} ({len(held)} ServiceNow records hold this key)"
                    )
                else:
                    plan.links.append(CrossWorkspaceLink(held[0], node))
    return plans


@dataclass(frozen=True)
class ServiceNowLinks:
    """Reconciles the ServiceNow links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(
        self, pushed: Mapping[str, Sequence[ResourceNode]], index: RuntimeResourceIndex
    ) -> int:
        """Every ServiceNow link, once the ServiceNow tree was pushed this run; returns
        how many bindings and dog-tags did not resolve."""
        nodes = pushed.get(SERVICENOW_SOURCE)
        workspace = self._workspace_of(SERVICENOW_SOURCE)
        if nodes is None or workspace is None:
            return 0
        # Every kind's links, by the workspace they reach: one pass then reconciles
        # all of them, where a pass for each kind or each workspace read the
        # ServiceNow workspace's references again each time.
        by_workspace: Dict[str, List[LinkSet]] = {}

        def add(plans: Mapping[str, WorkspaceLinkPlan], reference_type: int, what: str) -> None:
            for target, plan in plans.items():
                by_workspace.setdefault(target, []).append(
                    LinkSet(
                        plan.links,
                        reference_type,
                        what,
                        known_unresolved=plan.unresolved,
                        target_owners=sorted(plan.owners),
                    )
                )

        if self._enabled(FF_FEATURE_SERVICENOW_RUNTIME_LINKS, "Discovery"):
            reference_type = self.links.settings.servicenow_discovery_runtime_reference_type
            if reference_type is not None:
                plans = discovery_link_plans(nodes, index, self._workspace_of)
                add(plans, reference_type, DISCOVERY_DESCRIPTION)
        if self._enabled(FF_FEATURE_DOG_TAG_LINKS, "dog-tag"):
            for owner_types, fields, reference_type, description in (
                (
                    (BUSINESS_APPLICATION_TYPE,),
                    (DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD),
                    self.links.settings.servicenow_dog_tag_app_reference_type,
                    APP_DESCRIPTION,
                ),
                (
                    # An AI product model holds a TRMP key as a product does (ADR 0030).
                    (TECHNOLOGY_PRODUCT_TYPE, AI_PRODUCT_MODEL_TYPE),
                    (DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD),
                    self.links.settings.servicenow_dog_tag_tech_product_reference_type,
                    PRODUCT_DESCRIPTION,
                ),
            ):
                if reference_type is None:
                    continue
                owners = [n for n in nodes if n.resource_type in owner_types]
                plans = dog_tag_link_plans(owners, pushed, self._workspace_of, fields)
                add(plans, reference_type, description)
        return self.links.push_link_targets(
            "ServiceNow link reconciliation failed", workspace, sorted(by_workspace.items())
        )

    def _enabled(self, flag: str, kind: str) -> bool:
        if self.links.flags.is_enabled(flag, default=False):
            return True
        self.links.log.info("ServiceNow %s links are off: %s is off.", kind, flag)
        return False
