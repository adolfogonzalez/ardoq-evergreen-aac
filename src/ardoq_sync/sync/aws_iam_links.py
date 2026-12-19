"""The links from an AWS IAM role to the resources that run as it (ADR 0054).

A Lambda function, an EKS cluster and an EC2 instance of the AWS source's tree
each name the role, or the instance profile, they run as. Where the IAM tree of
this run holds that role, the role is linked to the resource. One numeric
reference type (``AWS_IAM_RESOURCE_REFERENCE_TYPE``) carries the links, so it
need exist in the identity workspace's model only.

The links are reconciled only when this run pushed the AWS source's tree, and a
tree a deletion breaker held back is not pushed for this purpose: a run without
the whole inventory keeps the links Ardoq holds. A plan that is not whole
deletes nothing: a role whose list of instance profiles had no room for every
profile, and an ARN or a profile two roles of the tree answer to, are
unresolved. The IAM tree is read whole or not at all, so a resource that names
a role the tree lacks names one that is gone, and is given no link. The IAM
tree is pushed after the AWS tree for all of that.

Every role says what became of the resources that run as it. The status is what
this run's AWS tree held and what the run set out to link, written before the
tree is pushed; it does not say Ardoq accepted the references:

- ``Linked``: resources run as the role and a reference type is set.
- ``Found, no reference type``: resources run as the role and
  ``AWS_IAM_RESOURCE_REFERENCE_TYPE`` is not set, so no reference is written.
- ``Not in inventory``: the AWS tree was pushed and no function, cluster or
  instance in it runs as the role. Other kinds of resource are not asked.
- ``AWS source not read this run``: the AWS tree was not pushed: the source is
  off, failed, was held back as a read that may be partial, or was left out.
- ``Not reported``: the role's instance profiles are not all named, the role
  shares its ARN or a profile with another, or a resource of the AWS tree says
  the identity it runs as was not read, so what runs as it is not known.

A role also names the applications of the resources found, by the dog-tags
those resources carry.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set

from ardoq_sync.aws_iam_attributes import RUNS_AS_ATTRIBUTE
from ardoq_sync.connectors.aws_iam import ROLE_TYPE, SOURCE
from ardoq_sync.connectors.aws_iam_identity import account_of, resource_of
from ardoq_sync.connectors.identity_values import MAX_IDENTIFIER_LENGTH, bounded, is_cut
from ardoq_sync.identity_attributes import NOT_REPORTED
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_AWS_IAM
from ardoq_sync.utils.json_types import is_json_array

AWS_IAM_SOURCE = SOURCE
AWS_SOURCE = "AWS"
RUNS_AS_DESCRIPTION = "Is identity of"
WorkspaceOf = Callable[[str], Optional[str]]
Pushed = Mapping[str, Sequence[ResourceNode]]

ARN_FIELD = "aws_iam_arn"
PROFILES_FIELD = "aws_iam_instance_profiles"
LINK_STATUS_FIELD = "aws_iam_resource_link_status"
APPLICATIONS_FIELD = "aws_iam_resource_applications"

LINKED = "Linked"
FOUND_NOT_LINKED = "Found, no reference type"
NOT_IN_INVENTORY = "Not in inventory"
SOURCE_NOT_READ = "AWS source not read this run"

_ROLE = "role/"
_PROFILE = "instance-profile/"


def _text(node: ResourceNode, key: str) -> str:
    value: object = node.extra_fields.get(key)
    return value if isinstance(value, str) else ""


def _is_role(node: ResourceNode) -> bool:
    return node.source == AWS_IAM_SOURCE and node.resource_type == ROLE_TYPE


def _profile_key(account: str, named: str) -> str:
    """An instance profile by its account and its name; its path is not part of
    how an instance names it."""
    return f"{account}/{named.rsplit('/', 1)[-1]}"


@dataclass
class RunsAs:
    """Which resources of this run's AWS tree run as each role of the IAM tree.
    ``found`` holds, by the role's node, the resources in the order of their
    nodes; ``unknown`` the roles of which that cannot be said, and why."""

    found: Dict[str, List[ResourceNode]] = field(default_factory=dict[str, List[ResourceNode]])
    unknown: Dict[str, str] = field(default_factory=dict[str, str])


def _role_keys(roles: Sequence[ResourceNode], unknown: Dict[str, str]) -> Dict[str, ResourceNode]:
    """The roles by what a resource names them with: the role's ARN, and each
    instance profile it is in. A key two roles answer to names neither."""
    keys: Dict[str, ResourceNode] = {}
    shared: Set[str] = set()

    def take(key: str, role: ResourceNode) -> None:
        held = keys.setdefault(key, role)
        if held is not role:
            shared.add(key)
            for either in (held, role):
                unknown[either.id] = f"{either.name}: another role answers to what names it"

    for role in roles:
        arn = _text(role, ARN_FIELD)
        account = account_of(arn)
        if not account:
            unknown[role.id] = f"{role.name}: its ARN names no account"
            continue
        if _cut(arn):
            unknown[role.id] = f"{role.name}: its ARN is longer than is kept"
            continue
        take(arn, role)
        profiles: object = role.extra_fields.get(PROFILES_FIELD)
        names = list(profiles) if is_json_array(profiles) else []
        if is_cut(names):
            unknown[role.id] = f"{role.name}: not every instance profile is named"
            names = names[:-1]
        for name in names:
            if isinstance(name, str) and name:
                take(_profile_key(account, name), role)
    for key in shared:
        del keys[key]
    return keys


def _cut(identifier: str) -> bool:
    """Whether an identifier is as long as the longest that is kept, so that it
    may be the beginning of a longer one: it is then matched with nothing."""
    return len(identifier) >= MAX_IDENTIFIER_LENGTH


def _named_key(named: str, account: str) -> str:
    """What a resource's ``runs_as_identity`` names, as ``_role_keys`` keys it;
    empty when it names neither a role nor an instance profile."""
    if not named.startswith("arn:"):
        return _profile_key(account, named) if named.startswith(_PROFILE) and account else ""
    resource = resource_of(named)
    if resource.startswith(_ROLE):
        return named
    owner = account_of(named)
    return _profile_key(owner, resource) if resource.startswith(_PROFILE) and owner else ""


def runs_as(nodes: Sequence[ResourceNode], pushed: Pushed) -> Optional[RunsAs]:
    """What this run's AWS tree says runs as each role of ``nodes``; None when
    that tree was not pushed."""
    resources = pushed.get(AWS_SOURCE)
    if resources is None:
        return None
    held = RunsAs()
    roles = [node for node in nodes if _is_role(node)]
    keys = _role_keys(roles, held.unknown)
    accounts = {account_of(_text(role, ARN_FIELD)) for role in roles} - {""}
    # A profile named without an ARN is one of the account the tree is of.
    account = next(iter(accounts)) if len(accounts) == 1 else ""
    for resource in resources:
        named = _text(resource, RUNS_AS_ATTRIBUTE)
        if named == NOT_REPORTED or _cut(named):
            # Which role it names is not known, so no role is said to run nothing.
            for any_role in roles:
                held.unknown.setdefault(
                    any_role.id,
                    f"{any_role.name}: the identity a resource runs as was not read",
                )
            continue
        role = keys.get(_named_key(named, account))
        if role is not None:
            held.found.setdefault(role.id, []).append(resource)
    return held


def _status(role: ResourceNode, held: Optional[RunsAs], linking: bool) -> str:
    if held is None:
        return SOURCE_NOT_READ
    if role.id in held.found:
        return LINKED if linking else FOUND_NOT_LINKED
    return NOT_REPORTED if role.id in held.unknown else NOT_IN_INVENTORY


def _applications(found: Sequence[ResourceNode]) -> List[str]:
    names: List[str] = []
    for resource in found:
        apm: object = resource.extra_fields.get(DOG_TAG_APM_FIELD)
        if isinstance(apm, str) and apm:
            names.append(apm)
    return bounded(sorted(set(names)))


def stamp_role_resources(
    source: str, nodes: Sequence[ResourceNode], pushed: Pushed, linking: bool
) -> int:
    """Says on each IAM role whether this run's AWS tree holds resources that run
    as it, and which applications those resources belong to. ``linking`` says
    whether a reference type is set, so that a role is never said to be linked
    when no reference will be written. Returns how many roles resources run as."""
    if source != AWS_IAM_SOURCE:
        return 0
    held = runs_as(nodes, pushed)
    count = 0
    for node in nodes:
        if not _is_role(node):
            continue
        node.extra_fields[LINK_STATUS_FIELD] = _status(node, held, linking)
        node.extra_fields.pop(APPLICATIONS_FIELD, None)
        found = held.found.get(node.id, []) if held is not None else []
        applications = _applications(found)
        if applications:
            node.extra_fields[APPLICATIONS_FIELD] = applications
        count += bool(found)
    return count


def resource_link_plans(
    nodes: Sequence[ResourceNode], pushed: Pushed, workspace_of: WorkspaceOf
) -> Dict[str, WorkspaceLinkPlan]:
    """The links the AWS source's workspace should hold: one plan when its tree
    was pushed this run, even an empty one, so the last links are removed once
    nothing runs as a role any more; no plan otherwise, which leaves the links
    as they are. A role of which it cannot be said what runs as it is
    unresolved, and an unresolved plan deletes nothing."""
    held = runs_as(nodes, pushed)
    workspace = workspace_of(AWS_SOURCE)
    if held is None or workspace is None:
        return {}
    plan = WorkspaceLinkPlan(owners={AWS_SOURCE})
    for node in nodes:
        if not _is_role(node):
            continue
        for target in held.found.get(node.id, []):
            plan.links.append(CrossWorkspaceLink(node, target))
        if node.id in held.unknown:
            plan.unresolved.append(held.unknown[node.id])
    return {workspace: plan}


@dataclass(frozen=True)
class AwsIamLinks:
    """Reconciles the roles' resource links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(self, pushed: Pushed) -> int:
        """The links of this run, once the IAM tree was pushed; returns how many
        did not resolve to a link between two components."""
        nodes = pushed.get(AWS_IAM_SOURCE)
        workspace = self._workspace_of(AWS_IAM_SOURCE)
        if nodes is None or workspace is None:
            return 0
        if not self.links.flags.is_enabled(FF_CONNECTOR_AWS_IAM, default=False):
            return 0
        plans = resource_link_plans(nodes, pushed, self._workspace_of)
        reference_type = self.links.settings.aws_iam_resource_reference_type
        if reference_type is None:
            if any(plan.links for plan in plans.values()):
                self.links.log.warning(
                    "%s is enabled and resources of this run's AWS tree run as IAM roles, "
                    "but AWS_IAM_RESOURCE_REFERENCE_TYPE is not a numeric reference type "
                    "- no reference is written.",
                    FF_CONNECTOR_AWS_IAM,
                )
            return 0
        return self.links.push_link_targets(
            "AWS IAM link reconciliation failed",
            workspace,
            plan_targets(plans, reference_type, RUNS_AS_DESCRIPTION),
        )
