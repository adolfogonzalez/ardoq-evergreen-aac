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
read before the provider trees and pushed after them. Where it is asked for,
vCenter's virtual machines are a provider's inventory too (ADR 0053).
"""

from dataclasses import dataclass
from typing import Callable, Dict, FrozenSet, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.drift import resource_keys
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
    SOURCE_PROVIDERS,
    RuntimeResourceIndex,
)
from ardoq_sync.utils.flag_keys import FF_FEATURE_TERRAFORM_STATE_LINKS
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.vmware_property_fields import NOT_REPORTED, VMWARE_COVERAGE_FIELDS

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
# Only the providers whose resources a state is read for: of another's resource
# nothing is known and nothing is said.
_SOURCE_PROVIDERS: Mapping[str, str] = {
    source: provider
    for source, provider in SOURCE_PROVIDERS.items()
    if provider in PROVIDER_PREFIXES.values()
}
_COVERAGE_FIELDS = (MANAGED_BY_CODE_FIELD, TERRAFORM_WORKSPACE_FIELD, TERRAFORM_ADDRESS_FIELD)
# A source whose resources say whether code manages them only where the caller
# asks: its provider, the one kind of node that says it and the fields it says
# it in. Of vCenter's, only a virtual machine: state names it by its BIOS UUID,
# while vCenter's own ID of a host, a cluster, a datastore or a network is
# unique within that vCenter alone and a workspace may manage another, so
# nothing is said of them, not even that code does not manage them. The fields
# are VMware's own, and are gone with its feature (ADR 0053).
_ON_REQUEST: Mapping[str, Tuple[str, FrozenSet[str], Tuple[str, str, str]]] = {
    "VMware": ("vmware", frozenset({"VMwareVirtualMachine"}), VMWARE_COVERAGE_FIELDS),
}
# Such a source's resources are matched by one field of their own and by no
# other ID they are known by: vCenter's ID of a virtual machine is another
# machine's in another vCenter, and its instance UUID is not what state holds.
_OWN_KEY_FIELD: Mapping[str, str] = {"vmware": "bios_uuid"}
_OWN_KEY_TYPES: Mapping[str, FrozenSet[str]] = {
    provider: kinds for provider, kinds, _ in _ON_REQUEST.values()
}
OwnKeys = Mapping[str, Mapping[str, ResourceNode]]


def _own_key(provider: str, node: ResourceNode) -> Optional[str]:
    """The one ID a resource of an on-request provider is matched by, or None when
    it was not read."""
    value: object = node.extra_fields.get(_OWN_KEY_FIELD[provider])
    if node.resource_type not in _OWN_KEY_TYPES[provider]:
        return None
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def _own_keys(index: RuntimeResourceIndex) -> OwnKeys:
    """The pushed resources of each on-request provider, by that one ID. Of two
    that share it, as a clone does its original's, the first is kept."""
    found: Dict[str, Dict[str, ResourceNode]] = {}
    for provider in _OWN_KEY_FIELD:
        held = found.setdefault(provider, {})
        for node in index.resources(provider):
            key = _own_key(provider, node)
            if key is not None:
                held.setdefault(key, node)
    return found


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
        if provider in _OWN_KEY_FIELD:
            own = _own_key(provider, node)
            return self.managers.get((provider, own)) if own is not None else None
        for key in resource_keys(provider, node):
            found = self.managers.get((provider, key))
            if found is not None:
                return found
        return None


def stamp_managed_by_code(
    source: str,
    nodes: Sequence[ResourceNode],
    managed: Optional[ManagedByCode],
    on_request: bool = False,
) -> int:
    """Says on each resource of a provider's tree whether code manages it, and which
    workspace and address do. Nothing is said when the HCP Terraform tree was not
    read this run, and nothing on a node that is no resource, such as a region.
    ``on_request`` adds the sources that say it only when asked.
    Returns how many resources code manages."""
    provider = _SOURCE_PROVIDERS.get(source)
    stamped: Optional[FrozenSet[str]] = None
    status, workspace, address = _COVERAGE_FIELDS
    if provider is None and on_request and source in _ON_REQUEST:
        provider, stamped, (status, workspace, address) = _ON_REQUEST[source]
    if managed is None or provider is None:
        return 0
    found = 0
    for node in nodes:
        if not resource_keys(provider, node):
            continue
        if stamped is not None and node.resource_type not in stamped:
            continue
        fields = node.extra_fields
        if provider in _OWN_KEY_FIELD and _own_key(provider, node) is None:
            # Without the ID it is matched by, nothing is known of it: not that
            # code manages it, and not that it does not.
            fields[status] = NOT_REPORTED
            continue
        manager = managed.manager_of(provider, node)
        if manager is None:
            fields[status] = NOT_MANAGED if managed.complete else UNKNOWN
            continue
        found += 1
        fields[status] = MANAGED
        fields[workspace], fields[address] = manager
    return found


def stamp_cloud_links(
    source: str, nodes: Sequence[ResourceNode], index: RuntimeResourceIndex
) -> int:
    """Says on each managed resource that names a cloud resource whether this run's
    inventory holds it, and its name there. Returns how many were found."""
    if source != TERRAFORM_SOURCE:
        return 0
    own = _own_keys(index)
    found = 0
    for node in nodes:
        provider: object = node.extra_fields.get(CLOUD_PROVIDER_FIELD)
        if node.resource_type != RESOURCE_TYPE or not isinstance(provider, str):
            continue
        if provider not in index.providers:
            node.extra_fields[CLOUD_LINK_STATUS_FIELD] = PROVIDER_NOT_READ
            continue
        target = _discovered(node, index, own)
        node.extra_fields[CLOUD_LINK_STATUS_FIELD] = LINKED if target else NOT_IN_INVENTORY
        if target is not None:
            found += 1
            node.extra_fields[CLOUD_RESOURCE_NAME_FIELD] = target.name
    return found


def _discovered(
    node: ResourceNode, index: RuntimeResourceIndex, own: OwnKeys
) -> Optional[ResourceNode]:
    """The pushed cloud resource ``node`` manages, or None."""
    provider: object = node.extra_fields.get(CLOUD_PROVIDER_FIELD)
    ids: object = node.extra_fields.get(CLOUD_RESOURCE_IDS_FIELD)
    if not isinstance(provider, str) or not is_json_array(ids):
        return None
    for resource_id in ids:
        if not isinstance(resource_id, str):
            continue
        if provider in own:
            found = own[provider].get(resource_id.strip().lower())
        else:
            found = index.discovered(provider, resource_id)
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
    own = _own_keys(index)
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
        target = _discovered(node, index, own) if workspace is not None else None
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
