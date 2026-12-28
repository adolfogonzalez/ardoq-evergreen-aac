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

A record the run keeps though its source did not give it (ADR 0085) states no
link: the name it was last read under may be another component's by now. While
one that names a resource or a dog-tag is kept, no stale link of that kind is
deleted in the workspace the link reaches.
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
from ardoq_sync.utils.flag_keys import FF_FEATURE_DOG_TAG_LINKS, FF_FEATURE_SERVICENOW_RUNTIME_LINKS
from ardoq_sync.utils.json_types import is_json_array

DISCOVERY_DESCRIPTION = "Discovered as"
APP_DESCRIPTION = "Supported by"
PRODUCT_DESCRIPTION = "Standardized on"
WorkspaceOf = Callable[[str], Optional[str]]


def _bindings(node: ResourceNode) -> List[Tuple[str, str]]:
    """The provider and the ID of each resource ``node`` says it is."""
    held: object = node.extra_fields.get("runtime_bindings")
    parts = [str(binding).partition("|") for binding in held] if is_json_array(held) else []
    return [(provider, resource_id) for provider, _, resource_id in parts]


def discovery_link_plans(
    nodes: Sequence[ResourceNode],
    index: RuntimeResourceIndex,
    workspace_of: WorkspaceOf,
    kept: Sequence[ResourceNode] = (),
) -> Dict[str, WorkspaceLinkPlan]:
    """The Discovery links each target workspace should hold: one plan for every
    workspace a discovering source's pushed tree went to, even an empty one, so the
    last links are removed once no CI names its components any more. An item of
    ``kept`` that names a resource of a workspace holds the links it has there."""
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
        for provider, resource_id in _bindings(node):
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
    for node in kept:
        named = [provider for provider, _ in _bindings(node)]
        if index.host_by_serial(node.extra_fields.get("serial_number")) is not None:
            named.append(ANSIBLE_PROVIDER)
        for provider in named:
            workspace = workspaces.get(provider)
            if workspace is not None:
                plans[workspace].kept_records.add(node.id)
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
    kept: Mapping[str, Sequence[ResourceNode]] = {},
) -> Dict[str, WorkspaceLinkPlan]:
    """The dog-tag links each target workspace should hold, from the ServiceNow
    records in ``owners`` to every pushed node whose dog-tag names one of their keys.
    ``fields`` are the primary and the full key fields of the kind of key. A key two
    owners hold links nothing: which of them is meant is for a steward to say. A
    record of ``kept``, by source, with a dog-tag holds the links its source's
    workspace has."""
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
        plan.kept_records.update(
            node.id for node in kept.get(source, ()) if _keys(node, primary, every)
        )
    return plans


@dataclass(frozen=True)
class ServiceNowLinks:
    """Reconciles the ServiceNow links through the run's link reconciler."""

    links: CrossWorkspaceLinkReconciler

    def _workspace_of(self, source: str) -> Optional[str]:
        connector = self.links.connector_named(source)
        return connector.get_ardoq_workspace_id() if connector is not None else None

    def reconcile(
        self,
        pushed: Mapping[str, Sequence[ResourceNode]],
        index: RuntimeResourceIndex,
        kept: Mapping[str, Sequence[ResourceNode]] = {},
    ) -> int:
        """Every ServiceNow link, once the ServiceNow tree was pushed this run; returns
        how many bindings and dog-tags did not resolve. ``kept`` are, by source, the
        records the run keeps though the source did not give them (ADR 0085)."""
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
                        kept_records=len(plan.kept_records),
                    )
                )

        if self._enabled(FF_FEATURE_SERVICENOW_RUNTIME_LINKS, "Discovery"):
            reference_type = self.links.settings.servicenow_discovery_runtime_reference_type
            if reference_type is not None:
                plans = discovery_link_plans(
                    nodes, index, self._workspace_of, kept.get(SERVICENOW_SOURCE, ())
                )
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
                # An owner's own key is not a dog-tag, held back or not.
                tagged = {
                    source: [
                        n
                        for n in records
                        if source != SERVICENOW_SOURCE or n.resource_type not in owner_types
                    ]
                    for source, records in kept.items()
                }
                plans = dog_tag_link_plans(owners, pushed, self._workspace_of, fields, tagged)
                add(plans, reference_type, description)
        return self.links.push_link_targets(
            "ServiceNow link reconciliation failed", workspace, sorted(by_workspace.items())
        )

    def _enabled(self, flag: str, kind: str) -> bool:
        if self.links.flags.is_enabled(flag, default=False):
            return True
        self.links.log.info("ServiceNow %s links are off: %s is off.", kind, flag)
        return False
