"""Keeps a FINOS CALM element's Ardoq component when the element is renamed (ADR 0029).

The tree is upserted by ``(rootWorkspace, name)``, so a node pushed under a new name
would make a new component and leave the old one to age out as an orphan. A node of
a CALM source carries its ``unique-id`` in ``calm_unique_id``, which the attribute
registry publishes as a field (``CALM_Unique_ID`` by default). The value is trusted
only on a node whose ID is that unique-id's element node ID, as the CALM projection
makes it, so no other manifest can claim an element's identity. Before the upsert,
each environment renames, by its own ``_id``, the component of the node's source
that carries the ID when:

- the workspace's field model can be read and the field is writable on the
  component's type, so each push writes the value again over any hand edit;
- exactly one component of the node's source carries the ID;
- its name differs from the node's, and once every rename of the plan is made no
  other component of the workspace holds the node's name.

The renames of a plan go in atomic batches, target first, and a swap or a cycle of
names is never split across two, so a chain of renames and a swap of two names keep
every component. A plan the largest atomic request holds is one batch. A component
of the source whose unique-id the model no longer declares, and which holds the name
a renamed element takes, takes that element's old name in exchange: it is then an
orphan under that name and ages out as one. Any other component of the source that
carries another unique-id and keeps a node's name is left alone, and the upsert
takes it over; that is logged and audited. A node whose name a component of another
source, or one made by hand, holds was qualified before the renames, so the upsert
never takes theirs.

Otherwise nothing is renamed, and the upsert and orphan ageing go on as before. A
component of another source, or one made by hand, that carries the ID is never
written: it is logged and audited. When the field is mapped but the field model
cannot be read, a component of the source that carries a node's unique-id under
another name may be waiting for a rename that cannot be planned; pushing by name
would then make a second component, so the rename raises and the push waits.
"""

import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields
from ardoq_sync.models import (
    CALM_UNIQUE_ID_FIELD,
    ELEMENT_NODE_ID_PREFIX,
    MAX_QUALIFIED_NAME_LENGTH,
    ResourceNode,
    with_digest,
)
from ardoq_sync.sync.restore_phases import MAX_ATOMIC_RESTORE_OPERATIONS
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

MAX_LOGGED_IDS = 10

# The source a component's description names, or None for one made by hand.
OwnerOf = Callable[[Any], Optional[str]]
Component = Dict[str, Any]


class RenameTarget(Protocol):
    """One Ardoq environment, as the rename reads and writes it."""

    @property
    def settings(self) -> EngineSettings: ...

    @property
    def host(self) -> str: ...

    @property
    def place(self) -> str: ...

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]: ...

    def fetch_workspace_fields(self, workspace_id: str) -> Optional[WorkspaceFields]: ...

    def push_batch(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str] = None,
        *,
        atomic: bool = False,
    ) -> None: ...


@dataclass(frozen=True)
class Rename:
    component_id: str
    old_name: str
    new_name: str
    # Whether the old name is a person's (identity_rename.py): it is then kept
    # nowhere, not even as an orphan mark for another environment.
    personal: bool = False


def _rename_op(rename: Rename) -> Dict[str, Any]:
    return {
        "op": "update",
        "type": "component",
        "match": {"type": "component", "where": {"_id": rename.component_id}},
        "data": {"name": rename.new_name},
    }


@dataclass
class RenamePlan:
    renames: List[Rename] = field(default_factory=list[Rename])
    # The unique-ids a component of another source, or one made by hand, carries.
    foreign: List[str] = field(default_factory=list[str])
    # The unique-ids whose node's name a component carrying another unique-id of
    # the same source keeps: the upsert takes that component over.
    taken_over: List[str] = field(default_factory=list[str])

    def operations(self) -> List[Dict[str, Any]]:
        """One update by ``_id`` per rename; it changes the name and nothing else."""
        return [_rename_op(rename) for rename in self.renames]

    def operation_batches(self, max_operations: Optional[int] = None) -> List[List[Dict[str, Any]]]:
        """The renames as atomic batches of at most ``max_operations`` updates, by
        default the most one atomic request holds. A swap or a cycle of names is
        never split, and renames coupled by a name share a batch when they fit;
        when they do not, the batches go target first, so each one leaves every
        name held once.

        Raises APIError when one swap or cycle is larger than a batch: it cannot
        be renamed atomically, and half of it would leave two components under
        one name."""
        if max_operations is None:
            max_operations = MAX_ATOMIC_RESTORE_OPERATIONS
        if not self.renames:
            return []
        if len(self.renames) <= max_operations:
            return [self.operations()]
        sccs = _ordered_sccs(self.renames)
        parent = list(range(len(sccs)))

        def find(idx: int) -> int:
            while parent[idx] != idx:
                parent[idx] = parent[parent[idx]]
                idx = parent[idx]
            return idx

        owner_by_name: Dict[str, int] = {}
        for idx, scc in enumerate(sccs):
            for rename in scc:
                for name in (rename.old_name, rename.new_name):
                    prev = owner_by_name.setdefault(name, idx)
                    root_a, root_b = find(prev), find(idx)
                    if root_a != root_b:
                        parent[max(root_a, root_b)] = min(root_a, root_b)

        grouped: Dict[int, List[List[Rename]]] = {}
        for idx, scc in enumerate(sccs):
            grouped.setdefault(find(idx), []).append(scc)

        batches: List[List[Dict[str, Any]]] = []
        current: List[Rename] = []
        for comp_sccs in grouped.values():
            flat = [rename for scc in comp_sccs for rename in scc]
            if len(flat) <= max_operations:
                if current and len(current) + len(flat) > max_operations:
                    batches.append([_rename_op(r) for r in current])
                    current = []
                current.extend(flat)
                continue
            if current:
                batches.append([_rename_op(r) for r in current])
                current = []
            for scc in comp_sccs:
                if len(scc) > max_operations:
                    raise APIError(
                        f"{len(scc)} CALM components exchange names in one cycle, more than "
                        f"the {max_operations} updates one atomic request holds; they are "
                        "not renamed."
                    )
                if current and len(current) + len(scc) > max_operations:
                    batches.append([_rename_op(r) for r in current])
                    current = []
                current.extend(scc)
        if current:
            batches.append([_rename_op(r) for r in current])
        return batches


def node_unique_id(node: ResourceNode) -> Optional[str]:
    """The unique-id a node carries, when its ID is that unique-id's node ID."""
    value = node.extra_fields.get(CALM_UNIQUE_ID_FIELD)
    if not isinstance(value, str) or not value:
        return None
    return value if node.id == f"{ELEMENT_NODE_ID_PREFIX}{value}" else None


def _carried(component: Component, field_name: str) -> Optional[str]:
    custom = component.get("customFields")
    value = custom.get(field_name) if is_json_object(custom) else None
    return value if isinstance(value, str) and value else None


def _identified(component: Component) -> Optional[Tuple[str, str]]:
    """(``_id``, name) of a component that has both."""
    component_id, name = component.get("_id"), component.get("name")
    if isinstance(component_id, str) and component_id and isinstance(name, str):
        return component_id, name
    return None


@dataclass
class _Workspace:
    """One environment's components, as the plan reads them."""

    components: Sequence[Component]
    fields: WorkspaceFields
    field_name: str
    owner_of: OwnerOf

    def __post_init__(self) -> None:
        self.holders: Dict[str, List[Component]] = holders_by_name(self.components)

    def owner(self, component: Component) -> str:
        return self.owner_of(component.get("description")) or ""

    def trusted_id(self, component: Component) -> Optional[str]:
        """The unique-id a component carries in a field the sync writes on its type."""
        if self.field_name not in self.fields.writable(str(component.get("typeId"))):
            return None
        return _carried(component, self.field_name)


def _moves(
    wanted: Dict[Tuple[str, str], ResourceNode], workspace: _Workspace, plan: RenamePlan
) -> List[Rename]:
    """The rename each carrier needs, before any is checked against the others."""
    carriers: Dict[Tuple[str, str], List[Component]] = {}
    wanted_ids = {unique_id for _, unique_id in wanted}
    foreign: Set[str] = set()
    for component in workspace.components:
        unique_id = _carried(component, workspace.field_name)
        if unique_id is None or unique_id not in wanted_ids:
            continue
        key = (workspace.owner(component), unique_id)
        if key in wanted:
            carriers.setdefault(key, []).append(component)
        else:
            foreign.add(unique_id)
    plan.foreign = sorted(foreign)
    moves: List[Rename] = []
    for key in sorted(carriers):
        found, node = carriers[key], wanted[key]
        identified = _identified(found[0]) if len(found) == 1 else None
        if (
            identified is not None
            and identified[1] != node.name
            and workspace.trusted_id(found[0]) == key[1]
        ):
            moves.append(Rename(identified[0], identified[1], node.name))
    return moves


def _exchanges(
    moves: Sequence[Rename],
    wanted: Dict[Tuple[str, str], ResourceNode],
    workspace: _Workspace,
    tree_names: Set[str],
) -> List[Rename]:
    """For each move whose new name a retired element's component of the same source
    holds, that component taking the move's old name, which nothing else wants."""
    exchanges: List[Rename] = []
    for move in moves:
        holders = workspace.holders.get(move.new_name, [])
        mover = workspace.holders.get(move.old_name, [])
        if len(holders) != 1 or len(mover) != 1 or move.old_name in tree_names:
            continue
        holder = holders[0]
        identified = _identified(holder)
        retired = workspace.trusted_id(holder)
        owner = workspace.owner(holder)
        if (
            identified is not None
            and retired is not None
            and owner == workspace.owner(mover[0])
            and (owner, retired) not in wanted
        ):
            exchanges.append(Rename(identified[0], move.new_name, move.old_name))
    return exchanges


def _displaced(
    wanted: Dict[Tuple[str, str], ResourceNode],
    workspace: _Workspace,
    reserved_names: Set[str],
) -> List[Rename]:
    """Displaces retired owned carriers that share a name with a live element's
    carrier already carrying ``node.name`` (healing a torn duplicate-name state)."""
    carriers: Dict[Tuple[str, str], List[Component]] = {}
    for component in workspace.components:
        unique_id = _carried(component, workspace.field_name)
        if unique_id is not None:
            key = (workspace.owner(component), unique_id)
            if key in wanted:
                carriers.setdefault(key, []).append(component)
    displaced: List[Rename] = []
    taken = set(reserved_names)
    for (source, unique_id), node in sorted(wanted.items()):
        found = carriers.get((source, unique_id), [])
        identified = _identified(found[0]) if len(found) == 1 else None
        if (
            identified is None
            or identified[1] != node.name
            or workspace.trusted_id(found[0]) != unique_id
        ):
            continue
        holders = workspace.holders.get(node.name, [])
        if len(holders) <= 1:
            continue
        others = [holder for holder in holders if holder is not found[0]]
        retired_holders: List[Tuple[str, str]] = []
        all_retired_owned = True
        for holder in others:
            other_id = _identified(holder)
            retired = workspace.trusted_id(holder)
            if (
                other_id is None
                or retired is None
                or workspace.owner(holder) != source
                or (source, retired) in wanted
            ):
                all_retired_owned = False
                break
            retired_holders.append((other_id[0], retired))
        if not all_retired_owned:
            continue
        for cid, retired in sorted(retired_holders):
            candidate = f"{node.name} ({retired})"
            if len(candidate) > MAX_QUALIFIED_NAME_LENGTH or candidate in taken:
                candidate = with_digest(candidate, cid)
            salt = 1
            while candidate in taken:
                candidate = with_digest(f"{node.name} ({retired})", f"{cid}:{salt}")
                salt += 1
            taken.add(candidate)
            displaced.append(Rename(cid, node.name, candidate))
    return displaced


def _ordered_sccs(renames: Sequence[Rename]) -> List[List[Rename]]:
    """Strongly connected components in target-first order: if ``u`` moves into
    ``v.old_name``, ``v`` comes before ``u``; coupled swaps/cycles stay adjacent."""
    by_id = {rename.component_id: rename for rename in renames}
    by_old: Dict[str, List[str]] = {}
    for cid in sorted(by_id):
        by_old.setdefault(by_id[cid].old_name, []).append(cid)
    index_of: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    on_stack: Set[str] = set()
    tarjan_stack: List[str] = []
    sccs: List[List[Rename]] = []
    next_index = 0
    for root in sorted(by_id):
        if root in index_of:
            continue
        call_stack: List[Tuple[str, int, List[str]]] = [
            (root, 0, by_old.get(by_id[root].new_name, []))
        ]
        index_of[root] = lowlink[root] = next_index
        next_index += 1
        tarjan_stack.append(root)
        on_stack.add(root)
        while call_stack:
            node, pos, neighbors = call_stack[-1]
            if pos < len(neighbors):
                call_stack[-1] = (node, pos + 1, neighbors)
                nxt = neighbors[pos]
                if nxt not in index_of:
                    index_of[nxt] = lowlink[nxt] = next_index
                    next_index += 1
                    tarjan_stack.append(nxt)
                    on_stack.add(nxt)
                    call_stack.append((nxt, 0, by_old.get(by_id[nxt].new_name, [])))
                elif nxt in on_stack:
                    lowlink[node] = min(lowlink[node], index_of[nxt])
            else:
                call_stack.pop()
                if call_stack:
                    parent_node = call_stack[-1][0]
                    lowlink[parent_node] = min(lowlink[parent_node], lowlink[node])
                if lowlink[node] == index_of[node]:
                    members: List[str] = []
                    while True:
                        member = tarjan_stack.pop()
                        on_stack.discard(member)
                        members.append(member)
                        if member == node:
                            break
                    sccs.append([by_id[cid] for cid in sorted(members)])
    return sccs


def holders_by_name(components: Sequence[Component]) -> Dict[str, List[Component]]:
    """The components of a workspace by the name each holds."""
    holders: Dict[str, List[Component]] = {}
    for component in components:
        name = component.get("name")
        if isinstance(name, str):
            holders.setdefault(name, []).append(component)
    return holders


def settle(renames: Sequence[Rename], holders: Mapping[str, Sequence[Component]]) -> List[Rename]:
    """The renames that leave each new name to its component alone. A rename that
    cannot be made keeps its old name, which may block another in turn."""
    moving = {rename.component_id: rename for rename in renames}
    staying: Counter[str] = Counter(
        name
        for name, held in holders.items()
        for component in held
        if (_identified(component) or ("", ""))[0] not in moving
    )
    by_target: Dict[str, List[Rename]] = {}
    for rename in renames:
        by_target.setdefault(rename.new_name, []).append(rename)
    blocked = [
        rename.component_id
        for rename in renames
        if staying[rename.new_name] or len(by_target[rename.new_name]) > 1
    ]
    dropped: Set[str] = set()
    while blocked:
        component_id = blocked.pop()
        if component_id in dropped:
            continue
        dropped.add(component_id)
        kept_name = moving[component_id].old_name
        staying[kept_name] += 1
        blocked.extend(r.component_id for r in by_target.get(kept_name, ()))
    surviving = [rename for rename in renames if rename.component_id not in dropped]
    return [rename for scc in _ordered_sccs(surviving) for rename in scc]


def _taken_over(
    wanted: Dict[Tuple[str, str], ResourceNode],
    renames: Sequence[Rename],
    workspace: _Workspace,
) -> List[str]:
    """Unique-ids whose node's name stays with a component carrying another one."""
    moved = {rename.component_id: rename.new_name for rename in renames}
    final: Dict[str, List[Component]] = {}
    for component in workspace.components:
        identified = _identified(component)
        name = moved.get(identified[0], identified[1]) if identified else component.get("name")
        if isinstance(name, str):
            final.setdefault(name, []).append(component)
    taken: Set[str] = set()
    for (source, unique_id), node in wanted.items():
        for holder in final.get(node.name, ()):
            carried = _carried(holder, workspace.field_name)
            if carried not in (None, unique_id) and workspace.owner(holder) == source:
                taken.add(unique_id)
    return sorted(taken)


def plan_renames(
    nodes: Sequence[ResourceNode],
    components: Sequence[Dict[str, Any]],
    fields: WorkspaceFields,
    field_name: str,
    owner_of: OwnerOf,
) -> RenamePlan:
    """The renames one environment's components need, by the rules above."""
    wanted: Dict[Tuple[str, str], ResourceNode] = {}
    for node in nodes:
        unique_id = node_unique_id(node)
        if unique_id is not None:
            wanted[(node.source, unique_id)] = node
    plan = RenamePlan()
    if not wanted:
        return plan
    workspace = _Workspace(components, fields, field_name, owner_of)
    tree_names = {node.name for node in nodes}
    moves = _moves(wanted, workspace, plan)
    exchanges = _exchanges(moves, wanted, workspace, tree_names)
    reserved = (
        tree_names
        | set(workspace.holders)
        | {move.new_name for move in moves}
        | {exchange.new_name for exchange in exchanges}
    )
    displaced = _displaced(wanted, workspace, reserved)
    plan.renames = settle([*moves, *exchanges, *displaced], workspace.holders)
    plan.taken_over = _taken_over(wanted, plan.renames, workspace)
    return plan


def _shown(unique_ids: Sequence[str]) -> List[str]:
    return [sanitize_for_log(unique_id, 100) for unique_id in unique_ids[:MAX_LOGGED_IDS]]


def _report(target: RenameTarget, workspace_id: str, plan: RenamePlan) -> None:
    log = logging.getLogger(__name__)
    audit = AuditLogger("CalmIdentity")
    workspace = sanitize_for_log(workspace_id, 64)
    if plan.foreign:
        log.warning(
            "Workspace '%s': %d CALM unique-id(s) are carried by a component of another "
            "source or one made by hand, which is left alone: %s",
            workspace,
            len(plan.foreign),
            _shown(plan.foreign),
        )
        audit.log(
            "ardoq.calm.foreign_carrier",
            environment=target.host,
            workspace_id=workspace_id,
            count=len(plan.foreign),
        )
    if plan.taken_over:
        log.warning(
            "Workspace '%s': the name of %d CALM element(s) is held by a component that "
            "carries another unique-id of the source; the upsert takes it over: %s",
            workspace,
            len(plan.taken_over),
            _shown(plan.taken_over),
        )
        audit.log(
            "ardoq.calm.name_taken_over",
            environment=target.host,
            workspace_id=workspace_id,
            count=len(plan.taken_over),
        )


def pending_renames(
    nodes: Sequence[ResourceNode],
    components: Sequence[Component],
    field_name: str,
    owner_of: OwnerOf,
) -> List[str]:
    """The unique-ids a component of the node's source carries under another name
    than the node's: the renames a plan would weigh, read without the field model."""
    wanted: Dict[Tuple[str, str], str] = {}
    for node in nodes:
        unique_id = node_unique_id(node)
        if unique_id is not None:
            wanted[(node.source, unique_id)] = node.name
    pending: Set[str] = set()
    in_place: Set[Tuple[str, str]] = set()
    retired_at_name: List[Tuple[str, str, str]] = []
    for component in components:
        unique_id = _carried(component, field_name)
        name = component.get("name")
        if unique_id is None or not isinstance(name, str):
            continue
        source = owner_of(component.get("description")) or ""
        wanted_name = wanted.get((source, unique_id))
        if wanted_name is not None:
            if wanted_name != name:
                pending.add(unique_id)
            else:
                in_place.add((source, name))
        elif source:
            retired_at_name.append((source, name, unique_id))
    for source, name, retired_id in retired_at_name:
        if (source, name) in in_place:
            pending.add(retired_id)
    return sorted(pending)


def renames_planned(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Sequence[Component],
) -> List[Rename]:
    """The renames ``rename_in_place`` would make of ``components``; nothing
    is sent or said. None where it would make none, or could not plan: it is
    ``rename_in_place`` that raises then."""
    if not any(node_unique_id(node) for node in nodes):
        return []
    field_name = target.settings.attribute_registry.get(CALM_UNIQUE_ID_FIELD)
    fields = target.fetch_workspace_fields(workspace_id) if field_name else None
    if not field_name or fields is None:
        return []
    # A field no type of the workspace may carry plans nothing.
    return list(plan_renames(nodes, components, fields, field_name, owner_of).renames)


def rename_in_place(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Optional[Sequence[Component]] = None,
) -> List[Rename]:
    """Renames, in one batch, the components of ``target`` the plan names, and returns
    those renames. ``components`` are the workspace's components when the caller has
    just read them; otherwise they are read here. Reads nothing when no node carries
    a unique-id, and no component when the field is not mapped or is writable on no
    type of the workspace.

    Raises APIError when the field model cannot be read and a component of the
    source carries a node's unique-id under another name: the rename cannot be
    planned, and pushing by name would make a second component."""
    log = logging.getLogger(__name__)
    if not any(node_unique_id(node) for node in nodes):
        return []
    field_name = target.settings.attribute_registry.get(CALM_UNIQUE_ID_FIELD)
    fields = target.fetch_workspace_fields(workspace_id) if field_name else None
    if field_name and fields is None:
        read = target.fetch_components(workspace_id) if components is None else components
        pending = pending_renames(nodes, read, field_name, owner_of)
        if pending:
            raise APIError(
                f"The field model of workspace {sanitize_for_log(workspace_id, 64)!r} cannot "
                f"be read, and {len(pending)} CALM element(s) may need a rename: "
                f"{_shown(pending)}"
            )
    if (
        not field_name
        or fields is None
        or not any(field_name in writable for writable in fields.by_type.values())
    ):
        log.info(
            "Workspace '%s': the CALM unique-id field is not mapped, not writable or the "
            "field model is unreadable; renamed CALM elements are upserted by name.",
            sanitize_for_log(workspace_id, 64),
        )
        return []
    read = target.fetch_components(workspace_id) if components is None else components
    plan = plan_renames(nodes, read, fields, field_name, owner_of)
    _report(target, workspace_id, plan)
    if not plan.renames:
        return []
    for batch in plan.operation_batches():
        target.push_batch(batch, workspace_id=workspace_id, atomic=True)
    log.info(
        "Workspace '%s': renamed %d CALM component(s) in place.",
        sanitize_for_log(workspace_id, 64),
        len(plan.renames),
    )
    audit = AuditLogger("CalmIdentity")
    for rename in plan.renames:
        audit.log(
            "ardoq.calm.renamed",
            environment=target.host,
            workspace_id=workspace_id,
            item=rename.component_id,
            name=rename.new_name,
        )
    return list(plan.renames)
