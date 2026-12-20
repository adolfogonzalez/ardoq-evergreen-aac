"""The links from a Google Cloud service account to the resources that run as it (ADR 0055).

The identity source names, on each service account, the full names of the
resources whose own documents say they run as it. Where the Google Cloud
source's tree of this run holds a resource under that name, the account is
linked to it. One numeric reference type
(``GCP_IDENTITY_RESOURCE_REFERENCE_TYPE``) carries the links, so it need exist
in the identity workspace's model only.

The links are reconciled only when this run pushed the Google Cloud source's
tree, so a run without it keeps the links Ardoq holds. A plan that is not whole
deletes nothing: a resource that did not say which account it runs as, a name
the Google Cloud tree lacks and a list of names that had no room for every
resource are unresolved. The identity tree is pushed after the Google Cloud
tree for all of that.

Every service account says what became of the resources that run as it. The
status is what this run's Google Cloud tree held and what the run set out to
link, written before the tree is pushed; it does not say Ardoq accepted the
references:

- ``Linked``: every resource was found and a reference type is set.
- ``Partly linked``: some were found; others the Google Cloud tree lacks, the
  list of names has no room for, or did not say which account they run as.
- ``Found, no reference type``: resources were found and
  ``GCP_IDENTITY_RESOURCE_REFERENCE_TYPE`` is not set, so no reference is written.
- ``Not in inventory``: the Google Cloud tree was pushed and holds none of them.
- ``Google Cloud source not read this run``: the tree was not pushed: the
  source is off, failed or was left out of the run.
- ``No resources run as it``: every resource said which account it runs as, and
  none names this one.
- ``Not reported``: none was found to run as it, and some resource did not say
  which account it runs as.
"""

from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.drift import resource_key
from ardoq_sync.connectors.gcp_identity_facts import (
    RUNNER_DEFAULTS_FIELD,
    RUNNER_NAMES_FIELD,
    RUNNER_TOTAL_FIELD,
    RUNNERS_READ_FIELD,
)
from ardoq_sync.gcp_identity_attributes import (
    ACCOUNT_TYPE,
    EXTERNAL_ACCOUNT_TYPE,
    PROJECT_TYPE,
    SOURCE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_GCP_IDENTITY
from ardoq_sync.utils.json_types import is_json_array

GCP_IDENTITY_SOURCE = SOURCE
GCP_SOURCE = "GCP"
GCP_PROVIDER = "gcp"
RUNS_AS_DESCRIPTION = "Is the identity of"
WorkspaceOf = Callable[[str], Optional[str]]
Pushed = Mapping[str, Sequence[ResourceNode]]

LINK_STATUS_FIELD = "gcp_resource_link_status"
USED_BY_COUNT_FIELD = "gcp_used_by_count"

LINKED = "Linked"
# Every resource was linked, and some name no account: they run as this one by
# the default Google documents.
LINKED_BY_DEFAULT = "Linked, some by the documented default"
PARTLY_LINKED = "Partly linked"
FOUND_NOT_LINKED = "Found, no reference type"
NOT_IN_INVENTORY = "Not in inventory"
SOURCE_NOT_READ = "Google Cloud source not read this run"
NO_RESOURCES = "No resources run as it"
NOT_REPORTED = "Not reported"
_ACCOUNT_TYPES = frozenset({ACCOUNT_TYPE, EXTERNAL_ACCOUNT_TYPE})


def gcp_resources(pushed: Pushed) -> Optional[Dict[str, ResourceNode]]:
    """The resources of the Google Cloud tree this run pushed, by lower-cased full
    name; None when the tree was not pushed. The first node read under a name
    is kept."""
    nodes = pushed.get(GCP_SOURCE)
    if nodes is None:
        return None
    held: Dict[str, ResourceNode] = {}
    for node in nodes:
        key = resource_key(GCP_PROVIDER, node.extra_fields)
        if key is not None:
            held.setdefault(key, node)
    return held


@dataclass(frozen=True)
class Runners:
    """What this run's Google Cloud tree holds of the resources that run as one
    account: the resources found, the names the tree lacks, whether more run as
    it than the list of names held, and whether every resource that could run
    as it said which account it runs as."""

    found: Tuple[ResourceNode, ...]
    missing: Tuple[str, ...]
    cut: bool
    counted: bool

    @property
    def whole(self) -> bool:
        return not self.missing and not self.cut and self.counted


def _is_account(node: ResourceNode) -> bool:
    return node.source == GCP_IDENTITY_SOURCE and node.resource_type in _ACCOUNT_TYPES


def _named(node: ResourceNode) -> Tuple[List[str], bool]:
    """The names an account holds, and whether its total says there are more."""
    held: object = node.extra_fields.get(RUNNER_NAMES_FIELD)
    names = [item for item in held if isinstance(item, str) and item] if is_json_array(held) else []
    total: object = node.extra_fields.get(RUNNER_TOTAL_FIELD)
    return names, type(total) is not int or total != len(names)


def runners(node: ResourceNode, resources: Mapping[str, ResourceNode]) -> Runners:
    """Which of the resources that run as the account ``node`` ``resources`` holds."""
    names, cut = _named(node)
    found: Dict[str, ResourceNode] = {}
    missing: List[str] = []
    for name in names:
        held = resources.get(name.lower())
        if held is None:
            missing.append(name)
        else:
            found.setdefault(held.id, held)
    counted = type(node.extra_fields.get(USED_BY_COUNT_FIELD)) is int
    return Runners(tuple(found[key] for key in sorted(found)), tuple(missing), cut, counted)


def _status(
    node: ResourceNode, resources: Optional[Mapping[str, ResourceNode]], linking: bool
) -> str:
    names, cut = _named(node)
    counted = type(node.extra_fields.get(USED_BY_COUNT_FIELD)) is int
    if not names and not cut:
        return NO_RESOURCES if counted else NOT_REPORTED
    if resources is None:
        return SOURCE_NOT_READ
    held = runners(node, resources)
    if not held.found:
        return NOT_IN_INVENTORY
    if not linking:
        return FOUND_NOT_LINKED
    if not held.whole:
        return PARTLY_LINKED
    defaults: object = node.extra_fields.get(RUNNER_DEFAULTS_FIELD)
    return LINKED_BY_DEFAULT if type(defaults) is int and defaults > 0 else LINKED


def stamp_runner_links(
    source: str, nodes: Sequence[ResourceNode], pushed: Pushed, linking: bool
) -> int:
    """Says on each service account whether this run's Google Cloud tree holds the
    resources that run as it. ``linking`` says whether a reference type is set,
    so that an account is never said to be linked when no reference will be
    written. Returns how many accounts have a resource the tree holds."""
    if source != GCP_IDENTITY_SOURCE:
        return 0
    resources = gcp_resources(pushed)
    count = 0
    for node in nodes:
        if not _is_account(node):
            continue
        node.extra_fields[LINK_STATUS_FIELD] = _status(node, resources, linking)
        if resources is not None:
            count += bool(runners(node, resources).found)
    return count


def _runners_read(nodes: Sequence[ResourceNode]) -> bool:
    """Whether the identity tree says every resource named its account this run."""
    return any(
        node.source == GCP_IDENTITY_SOURCE
        and node.resource_type == PROJECT_TYPE
        and node.extra_fields.get(RUNNERS_READ_FIELD) is True
        for node in nodes
    )


def runner_link_plans(
    nodes: Sequence[ResourceNode], pushed: Pushed, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The links the Google Cloud source's workspace should hold: one plan when
    its tree was pushed this run, even an empty one, so the last links are
    removed once nothing runs as an account any more; no plan otherwise, which
    leaves the links as they are.

    The plan is whole only when every resource that may run as an account said
    which, every name an account holds was found and no list of names was cut.
    Anything short of that is unresolved, and an unresolved plan deletes
    nothing."""
    resources = gcp_resources(pushed)
    workspace = workspace_of(GCP_SOURCE)
    if resources is None or workspace is None:
        return {}
    plan = WorkspaceLinkPlan(owners={GCP_SOURCE})
    if not _runners_read(nodes):
        plan.unresolved.append(
            f"{GCP_IDENTITY_SOURCE}: a resource did not say which account it runs as"
        )
    for node in nodes:
        if not _is_account(node):
            continue
        held = runners(node, resources)
        for target in held.found:
            plan.links.append(CrossWorkspaceLink(node, target))
        for name in held.missing:
            plan.unresolved.append(f"{node.name} -> {name}")
        if held.cut:
            plan.unresolved.append(f"{node.name}: not every resource that runs as it is named")
    return {workspace: plan}


@dataclass(frozen=True)
class GcpIdentityLinks:
    """Reconciles the service accounts' resource links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(self, pushed: Pushed) -> int:
        """The links of this run, once the identity tree was pushed; returns how
        many did not resolve to a link between two components."""
        nodes = pushed.get(GCP_IDENTITY_SOURCE)
        workspace = self._workspace_of(GCP_IDENTITY_SOURCE)
        if nodes is None or workspace is None:
            return 0
        if not self.links.flags.is_enabled(FF_CONNECTOR_GCP_IDENTITY, default=False):
            return 0
        plans = runner_link_plans(nodes, pushed, self._workspace_of)
        reference_type = self.links.settings.gcp_identity_resource_reference_type
        if reference_type is None:
            if any(plan.links for plan in plans.values()):
                self.links.log.warning(
                    "%s is enabled and resources of this run's Google Cloud tree run as "
                    "service accounts, but GCP_IDENTITY_RESOURCE_REFERENCE_TYPE is not a "
                    "numeric reference type - no reference is written.",
                    FF_CONNECTOR_GCP_IDENTITY,
                )
            return 0
        return self.links.push_link_targets(
            "Google Cloud identity link reconciliation failed",
            workspace,
            plan_targets(plans, reference_type, RUNS_AS_DESCRIPTION),
        )
