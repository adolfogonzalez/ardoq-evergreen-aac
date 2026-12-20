"""The links from an Oracle Cloud dynamic group to the resources it admits (ADR 0056).

A dynamic group whose matching rule the identity source resolved names the
OCIDs of the resources the rule admits. Where the OCI source's tree of this run
holds a resource under that OCID, the group is linked to it. One numeric
reference type (``OCI_IDENTITY_RESOURCE_REFERENCE_TYPE``) carries the links, so
it need exist in the identity workspace's model only.

The links are reconciled only when this run pushed the OCI source's tree, so a
run without it keeps the links Ardoq holds. A plan that is not whole deletes
nothing: a dynamic group listing that was refused, a group whose rule or whose
inventory was not read (the search of any subscribed region among it), an OCID
the OCI tree lacks, a list of OCIDs that had no room for every resource and one
from a reader not shown to see every resource are unresolved. A rule the source read and does not
resolve admits nothing it can name, so that group is given no link and the
links it had are removed. The identity tree is pushed after the OCI tree for
all of that.

Every dynamic group says what became of the resources it admits. The status is
what this run's OCI tree held and what the run set out to link, written before
the tree is pushed; it does not say Ardoq accepted the references:

- ``Linked``: every admitted resource was found and a reference type is set.
- ``Partly linked``: some were found; others the OCI tree lacks, the rule
  admits more than the list of OCIDs holds, or the reader is not shown to see
  every resource of the tenancy.
- ``Found, no reference type``: resources were found and
  ``OCI_IDENTITY_RESOURCE_REFERENCE_TYPE`` is not set, so no reference is written.
- ``Not in inventory``: the OCI tree was pushed and holds none of them.
- ``OCI source not read this run``: the OCI tree was not pushed: the source is
  off, failed or was left out of the run.
- ``No resources admitted``: the rule was resolved and admits nothing.
- ``Rule not resolved``: the rule is one the source does not resolve.
- ``Not reported``: the rule or the identity source's own inventory was not read.

A group also names the applications of the resources found, by the dog-tags
those resources carry.

A dynamic group carried from an earlier read, because the groups could not be
listed this run (``sync/unread_kinds.py``), takes no part in any of this: the
OCIDs it names are those of the day it was read. It makes no link and removes
none, its status is ``Not reported``, it names no application, and the plan
says it is unresolved and why, so the links it had stay.
"""

from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.drift import resource_key
from ardoq_sync.connectors.oci_identity_facts import (
    DYNAMIC_GROUPS_READ_FIELD,
    MATCHED_IDS_FIELD,
    NOT_REPORTED,
    NOT_RESOLVED,
    RESOLVED,
    RESOLVED_IN_PART,
    bounded,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.oci_identity_attributes import DYNAMIC_GROUP_TYPE, SOURCE, TENANCY_TYPE
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.sync.unread_kinds import is_carried
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_OCI_IDENTITY
from ardoq_sync.utils.json_types import is_json_array

OCI_IDENTITY_SOURCE = SOURCE
OCI_SOURCE = "OCI"
OCI_PROVIDER = "oci"
ADMITS_DESCRIPTION = "Admits"
WorkspaceOf = Callable[[str], Optional[str]]
Pushed = Mapping[str, Sequence[ResourceNode]]

RESOLUTION_FIELD = "oci_identity_rule_resolution"
MATCHED_COUNT_FIELD = "oci_identity_matched_count"
LINK_STATUS_FIELD = "oci_identity_resource_link_status"
APPLICATIONS_FIELD = "oci_identity_resource_applications"

LINKED = "Linked"
PARTLY_LINKED = "Partly linked"
FOUND_NOT_LINKED = "Found, no reference type"
NOT_IN_INVENTORY = "Not in inventory"
SOURCE_NOT_READ = "OCI source not read this run"
NO_RESOURCES = "No resources admitted"
RULE_NOT_RESOLVED = "Rule not resolved"
# The resolutions that name resources. One in part names those the reader saw
# and carries no count, so its list is never taken for the whole.
_NAMING = frozenset({RESOLVED, RESOLVED_IN_PART})


def oci_resources(pushed: Pushed) -> Optional[Dict[str, ResourceNode]]:
    """The resources of the OCI tree this run pushed, by lower-cased OCID; None
    when the tree was not pushed. The first node read under an OCID is kept."""
    nodes = pushed.get(OCI_SOURCE)
    if nodes is None:
        return None
    held: Dict[str, ResourceNode] = {}
    for node in nodes:
        key = resource_key(OCI_PROVIDER, node.extra_fields)
        if key is not None:
            held.setdefault(key, node)
    return held


@dataclass(frozen=True)
class Admitted:
    """What this run's OCI tree holds of the resources one dynamic group admits:
    the resources found, the OCIDs the tree lacks, and whether the rule admits
    more than the list of OCIDs held."""

    found: Tuple[ResourceNode, ...]
    missing: Tuple[str, ...]
    cut: bool

    @property
    def whole(self) -> bool:
        return not self.missing and not self.cut


def _is_group(node: ResourceNode) -> bool:
    return node.source == OCI_IDENTITY_SOURCE and node.resource_type == DYNAMIC_GROUP_TYPE


def _resolution(node: ResourceNode) -> str:
    value: object = node.extra_fields.get(RESOLUTION_FIELD)
    return value if isinstance(value, str) else NOT_REPORTED


def _matched(node: ResourceNode) -> Tuple[List[str], bool]:
    """The OCIDs a resolved group names, and whether its count says there are more."""
    held: object = node.extra_fields.get(MATCHED_IDS_FIELD)
    ids = [item for item in held if isinstance(item, str) and item] if is_json_array(held) else []
    count: object = node.extra_fields.get(MATCHED_COUNT_FIELD)
    cut = type(count) is not int or count != len(ids)
    return ids, cut


def admitted(node: ResourceNode, resources: Mapping[str, ResourceNode]) -> Admitted:
    """Which of the resources the resolved group ``node`` admits ``resources`` holds."""
    ids, cut = _matched(node)
    found: Dict[str, ResourceNode] = {}
    missing: List[str] = []
    for ocid in ids:
        held = resources.get(ocid.lower())
        if held is None:
            missing.append(ocid)
        else:
            found.setdefault(held.id, held)
    return Admitted(tuple(found[key] for key in sorted(found)), tuple(missing), cut)


def _status(
    node: ResourceNode, resources: Optional[Mapping[str, ResourceNode]], linking: bool
) -> str:
    if is_carried(node):
        return NOT_REPORTED
    resolution = _resolution(node)
    if resolution == NOT_RESOLVED:
        return RULE_NOT_RESOLVED
    if resolution not in _NAMING:
        return NOT_REPORTED
    if resources is None:
        return SOURCE_NOT_READ
    held = admitted(node, resources)
    if not held.found:
        return NO_RESOURCES if held.whole else NOT_IN_INVENTORY
    if not linking:
        return FOUND_NOT_LINKED
    return LINKED if held.whole else PARTLY_LINKED


def _applications(found: Sequence[ResourceNode]) -> List[str]:
    names: List[str] = []
    for resource in found:
        apm: object = resource.extra_fields.get(DOG_TAG_APM_FIELD)
        if isinstance(apm, str) and apm:
            names.append(apm)
    # Each application once, however many of its resources the group admits.
    return bounded(sorted(set(names)))


def stamp_admitted_resources(
    source: str, nodes: Sequence[ResourceNode], pushed: Pushed, linking: bool
) -> int:
    """Says on each dynamic group whether this run's OCI tree holds the resources
    its rule admits, and which applications those resources belong to. ``linking``
    says whether a reference type is set, so that a group is never said to be
    linked when no reference will be written. Returns how many groups admit
    something the OCI tree holds."""
    if source != OCI_IDENTITY_SOURCE:
        return 0
    resources = oci_resources(pushed)
    count = 0
    for node in nodes:
        if not _is_group(node):
            continue
        node.extra_fields[LINK_STATUS_FIELD] = _status(node, resources, linking)
        node.extra_fields.pop(APPLICATIONS_FIELD, None)
        if resources is None or is_carried(node) or _resolution(node) not in _NAMING:
            continue
        found = admitted(node, resources).found
        applications = _applications(found)
        if applications:
            node.extra_fields[APPLICATIONS_FIELD] = applications
        count += bool(found)
    return count


def _groups_read(nodes: Sequence[ResourceNode]) -> bool:
    """Whether the identity tree says its dynamic groups were listed this run."""
    return any(
        node.source == OCI_IDENTITY_SOURCE
        and node.resource_type == TENANCY_TYPE
        and node.extra_fields.get(DYNAMIC_GROUPS_READ_FIELD) is True
        for node in nodes
    )


def resource_link_plans(
    nodes: Sequence[ResourceNode], pushed: Pushed, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The links the OCI source's workspace should hold: one plan when its tree
    was pushed this run, even an empty one, so the last links are removed once
    no dynamic group admits its resources any more; no plan otherwise, which
    leaves the links as they are.

    The plan is whole only when the dynamic groups were listed, every group's
    rule and inventory were read and every OCID a group names was found. Anything
    short of that is unresolved, and an unresolved plan deletes nothing. A rule
    that is read and not resolved is not short of that: the group names nothing,
    and its links are removed."""
    resources = oci_resources(pushed)
    workspace = workspace_of(OCI_SOURCE)
    if resources is None or workspace is None:
        return {}
    plan = WorkspaceLinkPlan(owners={OCI_SOURCE})
    if not _groups_read(nodes):
        plan.unresolved.append("OCIIdentity: the dynamic groups were not listed")
    carried = 0
    for node in nodes:
        if not _is_group(node):
            continue
        if is_carried(node):
            # What it named when it was last read says nothing of this run.
            carried += 1
            continue
        resolution = _resolution(node)
        if resolution == NOT_RESOLVED:
            continue
        if resolution not in _NAMING:
            plan.unresolved.append(f"{node.name}: its rule or the inventory was not read")
            continue
        held = admitted(node, resources)
        for target in held.found:
            plan.links.append(CrossWorkspaceLink(node, target))
        if held.missing:
            # A count, never the OCIDs: what is unresolved is logged.
            plan.unresolved.append(
                f"{node.name}: {len(held.missing)} admitted resource(s) are not in the OCI tree"
            )
        if held.cut:
            plan.unresolved.append(f"{node.name}: not every admitted resource is named")
    if carried:
        plan.unresolved.append(
            f"OCIIdentity: {carried} dynamic group(s) were not read this run; the links "
            "they had are kept"
        )
    return {workspace: plan}


@dataclass(frozen=True)
class OciIdentityLinks:
    """Reconciles the dynamic groups' resource links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(self, pushed: Pushed) -> int:
        """The links of this run, once the identity tree was pushed; returns how
        many did not resolve to a link between two components."""
        nodes = pushed.get(OCI_IDENTITY_SOURCE)
        workspace = self._workspace_of(OCI_IDENTITY_SOURCE)
        if nodes is None or workspace is None:
            return 0
        if not self.links.flags.is_enabled(FF_CONNECTOR_OCI_IDENTITY, default=False):
            return 0
        plans = resource_link_plans(nodes, pushed, self._workspace_of)
        reference_type = self.links.settings.oci_identity_resource_reference_type
        if reference_type is None:
            if any(plan.links for plan in plans.values()):
                self.links.log.warning(
                    "%s is enabled and dynamic groups admit resources of this run's OCI "
                    "tree, but OCI_IDENTITY_RESOURCE_REFERENCE_TYPE is not a numeric "
                    "reference type - no reference is written.",
                    FF_CONNECTOR_OCI_IDENTITY,
                )
            return 0
        return self.links.push_link_targets(
            "Oracle Cloud identity link reconciliation failed",
            workspace,
            plan_targets(plans, reference_type, ADMITS_DESCRIPTION),
        )
