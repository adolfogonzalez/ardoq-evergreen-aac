"""The links from HCP Terraform's managed resources to the cloud resources they
are (ADR 0042).

A managed resource whose ID was read from state names its provider and the IDs
the provider knows it by. Where a tree this run pushed holds a resource under
one of those IDs, a reference of a dedicated numeric type
(``TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE``) goes from the managed resource to
it, so the type need exist in the HCP Terraform workspace's model only.

The links are reconciled per target workspace, only for the providers whose
trees this run pushed, and only the links to their resources, so a provider
left out of a run keeps its links. A managed resource the inventory does not
hold is not unresolved: much of what Terraform manages, a role assignment or a
policy attachment, is no resource the inventory lists.

Nothing is left unsaid on either side. Every managed resource that names a cloud
resource says whether it was found (``cloud_link_status``), and every resource of
a provider's inventory says whether code manages it (``managed_by_code``) and,
when it does, which workspace and address. For that the HCP Terraform tree is
read before the provider trees and pushed after them.
"""

from dataclasses import dataclass
from typing import Callable, Dict, Mapping, Optional, Sequence, Tuple

from ardoq_sync.connectors.terraform_state import (
    ADDRESS_FIELD,
    CLOUD_PROVIDER_FIELD,
    CLOUD_RESOURCE_IDS_FIELD,
    PROVIDER_PREFIXES,
    RESOURCE_TYPE,
    STATE_READ_FIELD,
    WORKSPACE_TYPE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.sync.runtime_resources import (
    PROVIDER_SOURCES,
    RuntimeResourceIndex,
    resource_keys,
)
from ardoq_sync.utils.feature_flags import FF_FEATURE_TERRAFORM_STATE_LINKS
from ardoq_sync.utils.json_types import is_json_array

TERRAFORM_SOURCE = "TerraformCloud"
MANAGED_DESCRIPTION = "Manages"
WorkspaceOf = Callable[[str], Optional[str]]

# On a managed resource that names a cloud resource: what became of the name.
CLOUD_LINK_STATUS_FIELD = "cloud_link_status"
CLOUD_RESOURCE_NAME_FIELD = "cloud_resource_name"
LINKED = "Linked"
NOT_IN_INVENTORY = "Not in inventory"
PROVIDER_NOT_READ = "Provider not read this run"
# On a resource of a provider's inventory: whether code manages it.
MANAGED_BY_CODE_FIELD = "managed_by_code"
TERRAFORM_WORKSPACE_FIELD = "terraform_workspace"
TERRAFORM_ADDRESS_FIELD = "terraform_address"
MANAGED = "Managed by code"
NOT_MANAGED = "Not managed by code"
# A workspace that manages resources had no state this run could read, so a
# resource no state names may still be managed.
UNKNOWN = "Unknown"
# Only the providers whose resources a state is read for: of another's resource,
# such as a VMware virtual machine, nothing is known and nothing is said.
_SOURCE_PROVIDERS: Mapping[str, str] = {
    source: provider
    for provider, source in PROVIDER_SOURCES.items()
    if provider in PROVIDER_PREFIXES.values()
}


@dataclass(frozen=True)
class ManagedByCode:
    """What the HCP Terraform tree of this run says is managed: each cloud ID a
    managed resource names, with the workspace and address that manage it."""

    managers: Mapping[Tuple[str, str], Tuple[str, str]]
    # Whether the state of every workspace that manages resources was read.
    complete: bool

    @classmethod
    def of(cls, nodes: Sequence[ResourceNode]) -> "ManagedByCode":
        workspaces = {node.id: node for node in nodes if node.resource_type == WORKSPACE_TYPE}
        complete = all(
            node.extra_fields.get(STATE_READ_FIELD) is True
            or not node.extra_fields.get("resource_count")
            for node in workspaces.values()
        )
        managers: Dict[Tuple[str, str], Tuple[str, str]] = {}
        for node in nodes:
            provider: object = node.extra_fields.get(CLOUD_PROVIDER_FIELD)
            ids: object = node.extra_fields.get(CLOUD_RESOURCE_IDS_FIELD)
            if node.resource_type != RESOURCE_TYPE or not isinstance(provider, str):
                continue
            workspace = workspaces.get(str(node.parent_id))
            address: object = node.extra_fields.get(ADDRESS_FIELD)
            manager = (
                workspace.name if workspace is not None else "",
                address if isinstance(address, str) else node.name,
            )
            for resource_id in ids if is_json_array(ids) else ():
                if isinstance(resource_id, str) and resource_id:
                    managers.setdefault((provider, resource_id.lower()), manager)
        return cls(managers, complete)

    def manager_of(self, provider: str, node: ResourceNode) -> Optional[Tuple[str, str]]:
        """The workspace and address that manage ``node``, or None."""
        for key in resource_keys(provider, node):
            found = self.managers.get((provider, key))
            if found is not None:
                return found
        return None


def stamp_managed_by_code(
    source: str, nodes: Sequence[ResourceNode], managed: Optional[ManagedByCode]
) -> int:
    """Says on each resource of a provider's tree whether code manages it, and which
    workspace and address do. Nothing is said when the HCP Terraform tree was not
    read this run, and nothing on a node that is no resource, such as a region.
    Returns how many resources code manages."""
    provider = _SOURCE_PROVIDERS.get(source)
    if managed is None or provider is None:
        return 0
    found = 0
    for node in nodes:
        if not resource_keys(provider, node):
            continue
        manager = managed.manager_of(provider, node)
        fields = node.extra_fields
        if manager is None:
            fields[MANAGED_BY_CODE_FIELD] = NOT_MANAGED if managed.complete else UNKNOWN
            continue
        found += 1
        fields[MANAGED_BY_CODE_FIELD] = MANAGED
        fields[TERRAFORM_WORKSPACE_FIELD], fields[TERRAFORM_ADDRESS_FIELD] = manager
    return found


def stamp_cloud_links(
    source: str, nodes: Sequence[ResourceNode], index: RuntimeResourceIndex
) -> int:
    """Says on each managed resource that names a cloud resource whether this run's
    inventory holds it, and its name there. Returns how many were found."""
    if source != TERRAFORM_SOURCE:
        return 0
    found = 0
    for node in nodes:
        provider: object = node.extra_fields.get(CLOUD_PROVIDER_FIELD)
        if node.resource_type != RESOURCE_TYPE or not isinstance(provider, str):
            continue
        if provider not in index.providers:
            node.extra_fields[CLOUD_LINK_STATUS_FIELD] = PROVIDER_NOT_READ
            continue
        target = _discovered(node, index)
        node.extra_fields[CLOUD_LINK_STATUS_FIELD] = LINKED if target else NOT_IN_INVENTORY
        if target is not None:
            found += 1
            node.extra_fields[CLOUD_RESOURCE_NAME_FIELD] = target.name
    return found


def _discovered(node: ResourceNode, index: RuntimeResourceIndex) -> Optional[ResourceNode]:
    """The pushed cloud resource ``node`` manages, or None."""
    provider: object = node.extra_fields.get(CLOUD_PROVIDER_FIELD)
    ids: object = node.extra_fields.get(CLOUD_RESOURCE_IDS_FIELD)
    if not isinstance(provider, str) or not is_json_array(ids):
        return None
    for resource_id in ids:
        found = index.discovered(provider, resource_id) if isinstance(resource_id, str) else None
        if found is not None:
            return found
    return None


def managed_link_plans(
    nodes: Sequence[ResourceNode], index: RuntimeResourceIndex, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The links each target workspace should hold: one plan for every workspace a
    provider's pushed tree went to, even an empty one, so the last links are
    removed once no managed resource names its resources any more."""
    plans: Dict[str, WorkspaceLinkPlan] = {}
    workspaces: Dict[str, str] = {}
    for provider in sorted(index.providers):
        source = PROVIDER_SOURCES[provider]
        workspace = workspace_of(source)
        if workspace is None:
            continue
        workspaces[provider] = workspace
        plans.setdefault(workspace, WorkspaceLinkPlan()).owners.add(source)
    for node in nodes:
        if node.resource_type != RESOURCE_TYPE:
            continue
        workspace = workspaces.get(str(node.extra_fields.get(CLOUD_PROVIDER_FIELD)))
        target = _discovered(node, index) if workspace is not None else None
        if workspace is not None and target is not None:
            plans[workspace].links.append(CrossWorkspaceLink(node, target))
    return plans


@dataclass(frozen=True)
class TerraformLinks:
    """Reconciles the managed-resource links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(
        self, pushed: Mapping[str, Sequence[ResourceNode]], index: RuntimeResourceIndex
    ) -> int:
        """The links of this run, once the HCP Terraform tree was pushed; returns how
        many did not resolve to a link between two components."""
        nodes = pushed.get(TERRAFORM_SOURCE)
        workspace = self._workspace_of(TERRAFORM_SOURCE)
        if nodes is None or workspace is None:
            return 0
        if not self.links.flags.is_enabled(FF_FEATURE_TERRAFORM_STATE_LINKS, default=False):
            return 0
        reference_type = self.links.settings.terraform_cloud_managed_reference_type
        if reference_type is None:
            self.links.log.warning(
                "%s is enabled but TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE is not a numeric "
                "reference type - skipping.",
                FF_FEATURE_TERRAFORM_STATE_LINKS,
            )
            return 0
        plans = managed_link_plans(nodes, index, self._workspace_of)
        return self.links.push_link_targets(
            "Terraform link reconciliation failed",
            workspace,
            plan_targets(plans, reference_type, MANAGED_DESCRIPTION),
        )
