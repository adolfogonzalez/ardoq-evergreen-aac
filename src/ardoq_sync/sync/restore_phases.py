"""The order a large restore is sent to Ardoq in, and its check once sent.

Ardoq applies one batch request as a transaction, so a restore is one request
while it is small enough. Ardoq documents no request limit and no batch response
schema, so a restore over MAX_ATOMIC_RESTORE_OPERATIONS is split into phases, each
safe to send on its own and to send again:

1. reference deletes;
2. updates, and creates of references between existing components: each names
   its record or ends by ID, so any chunk of them stands alone;
3. component creates and operations that refer to a created component: one
   transaction while small enough, or topologically ordered component-create slices
   whose newly minted IDs are read back from ``GET /api/v2/components`` before
   rewriting later slices and dependent updates or references;
4. component deletes, the deepest first, so no request leaves a component that
   stays without its parent.

A phase that fails stops the restore with the earlier phases applied. Running
the restore again reconciles already-recreated subtrees and carries on from there.
"""

import json
from collections import Counter
from dataclasses import dataclass
from typing import (
    Any,
    Dict,
    List,
    Mapping,
    MutableMapping,
    MutableSet,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.sync.batch_ops import batch_dependencies, component_depths
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object

# Above this many operations a restore is split into phases.
MAX_ATOMIC_RESTORE_OPERATIONS = 5000


@dataclass(frozen=True)
class RestorePhase:
    name: str
    operations: List[Dict[str, Any]]
    atomic: bool
    resolves_created: bool = False


def _record_id(operation: Mapping[str, Any]) -> Optional[str]:
    match: Mapping[str, Any] = operation.get("match") or {}
    where: Mapping[str, Any] = match.get("where") or {}
    value = where.get("_id")
    return value if isinstance(value, str) else None


def _order_component_creates(creates: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Component create operations ordered so every created parent precedes its children."""
    by_batch_id: Dict[str, Dict[str, Any]] = {
        str(op["batchId"]): op for op in creates if isinstance(op.get("batchId"), str)
    }
    ordered: List[Dict[str, Any]] = []
    placed: Set[str] = set()
    for operation in creates:
        batch_id = operation.get("batchId")
        if not isinstance(batch_id, str):
            ordered.append(operation)
            continue
        chain: List[Dict[str, Any]] = []
        climbing: Set[str] = set()
        current: Optional[Dict[str, Any]] = operation
        while current is not None:
            cid = current.get("batchId")
            if not isinstance(cid, str) or cid in placed or cid in climbing:
                break
            climbing.add(cid)
            chain.append(current)
            data = current.get("data")
            parent = data.get("parent") if is_json_object(data) else None
            current = by_batch_id.get(parent) if isinstance(parent, str) else None
        for ancestor in reversed(chain):
            placed.add(str(ancestor["batchId"]))
            ordered.append(ancestor)
    return ordered


def _slices(operations: Sequence[Dict[str, Any]], limit: int) -> List[List[Dict[str, Any]]]:
    return [list(operations[idx : idx + limit]) for idx in range(0, len(operations), limit)]


def _creation_phases(
    creation: List[Dict[str, Any]], max_atomic_operations: int
) -> List[RestorePhase]:
    if not creation:
        return []
    if len(creation) <= max_atomic_operations:
        return [RestorePhase("creates", creation, atomic=True)]
    component_creates = _order_component_creates(
        [op for op in creation if op.get("op") == "create" and op.get("type") == "component"]
    )
    dependent_ops = [
        op for op in creation if not (op.get("op") == "create" and op.get("type") == "component")
    ]
    create_chunks = _slices(component_creates, max_atomic_operations)
    dependent_chunks = _slices(dependent_ops, max_atomic_operations)
    phases: List[RestorePhase] = [
        RestorePhase(
            f"component creates ({index}/{len(create_chunks)})"
            if len(create_chunks) > 1
            else "component creates",
            chunk,
            atomic=True,
            resolves_created=True,
        )
        for index, chunk in enumerate(create_chunks, 1)
    ]
    phases.extend(
        RestorePhase(
            f"dependent updates and references ({index}/{len(dependent_chunks)})"
            if len(dependent_chunks) > 1
            else "dependent updates and references",
            chunk,
            atomic=False,
        )
        for index, chunk in enumerate(dependent_chunks, 1)
    )
    return phases


def restore_phases(
    operations: Sequence[Dict[str, Any]],
    live_components: Sequence[Mapping[str, Any]],
    max_atomic_operations: int = MAX_ATOMIC_RESTORE_OPERATIONS,
) -> List[RestorePhase]:
    """``operations`` as bounded restore phases; a phase with nothing to send is left out."""
    if max_atomic_operations < 1:
        raise ValueError("max_atomic_operations must be at least 1.")
    created: Set[str] = {
        str(op["batchId"]) for op in operations if op.get("op") == "create" and op.get("batchId")
    }
    reference_deletes: List[Dict[str, Any]] = []
    independent: List[Dict[str, Any]] = []
    creation: List[Dict[str, Any]] = []
    component_deletes: List[Dict[str, Any]] = []
    for operation in operations:
        kind, action = operation.get("type"), operation.get("op")
        if action == "delete":
            (reference_deletes if kind == "reference" else component_deletes).append(operation)
        elif (action == "create" and kind == "component") or created & set(
            batch_dependencies(operation)
        ):
            creation.append(operation)
        else:
            independent.append(operation)
    depths = component_depths(live_components)
    component_deletes.sort(key=lambda op: -depths.get(_record_id(op) or "", 0))
    phases = [
        RestorePhase("reference deletes", reference_deletes, atomic=False),
        RestorePhase("updates", independent, atomic=False),
        *_creation_phases(creation, max_atomic_operations),
        *(
            RestorePhase(f"component deletes at depth {depth}", level, atomic=False)
            for depth, level in _by_depth(component_deletes, depths)
        ),
    ]
    return [phase for phase in phases if phase.operations]


def _secondary_signature(
    fields: Mapping[str, Any], wanted_keys: Optional[Set[str]] = None
) -> Tuple[Any, ...]:
    custom = fields.get("customFields")
    if is_json_object(custom):
        projected = (
            {k: v for k, v in custom.items() if k in wanted_keys}
            if wanted_keys is not None
            else dict(custom)
        )
        custom_key = json.dumps(projected, sort_keys=True)
    else:
        custom_key = "{}"
    return (
        fields.get("description"),
        custom_key,
        fields.get("color"),
        fields.get("icon"),
        fields.get("image"),
        fields.get("shape"),
    )


def resolve_created_batch_ids(
    slice_operations: Sequence[Mapping[str, Any]],
    live_components: Sequence[Mapping[str, Any]],
    known_live_ids: MutableSet[str],
    id_map: MutableMapping[str, str],
) -> None:
    """Resolves ``batchId`` values created by ``slice_operations`` to their newly minted
    Ardoq ``_id`` values in ``live_components``, updating ``known_live_ids`` and ``id_map``."""
    buckets: Dict[Tuple[Optional[str], str, str], List[Mapping[str, Any]]] = {}
    for comp in sorted(live_components, key=lambda item: str(item.get("_id") or "")):
        comp_id = comp.get("_id")
        if not isinstance(comp_id, str) or comp_id in known_live_ids:
            continue
        parent = comp.get("parent")
        parent_key = parent if isinstance(parent, str) else None
        key = (parent_key, str(comp.get("typeId") or ""), str(comp.get("name") or ""))
        buckets.setdefault(key, []).append(comp)

    claimed: Set[str] = set()
    for operation in slice_operations:
        batch_id = operation.get("batchId")
        data = operation.get("data")
        if not isinstance(batch_id, str) or not is_json_object(data):
            continue
        raw_parent = data.get("parent")
        expected_parent = (
            id_map.get(raw_parent, raw_parent) if isinstance(raw_parent, str) else None
        )
        key = (expected_parent, str(data.get("typeId") or ""), str(data.get("name") or ""))
        candidates = [comp for comp in buckets.get(key, ()) if str(comp["_id"]) not in claimed]
        if not candidates:
            raise IntegrationError(
                f"Ardoq did not return created component for batchId {batch_id!r}."
            )
        raw_custom = data.get("customFields")
        wanted_keys: Set[str] = set(raw_custom) if is_json_object(raw_custom) else set()
        wanted_sig = _secondary_signature(data, wanted_keys)
        chosen = next(
            (comp for comp in candidates if _secondary_signature(comp, wanted_keys) == wanted_sig),
            candidates[0],
        )
        live_id = str(chosen["_id"])
        claimed.add(live_id)
        known_live_ids.add(live_id)
        id_map[batch_id] = live_id


def rewrite_batch_ids(
    operations: Sequence[Dict[str, Any]], id_map: Mapping[str, str]
) -> List[Dict[str, Any]]:
    """Rewrites ``parent``, ``source`` and ``target`` fields whose ``batchId`` was created
    in an earlier phase to the newly minted Ardoq ``_id`` in ``id_map``."""
    if not id_map:
        return list(operations)
    rewritten: List[Dict[str, Any]] = []
    for operation in operations:
        data = operation.get("data")
        if not is_json_object(data):
            rewritten.append(operation)
            continue
        updated: Optional[Dict[str, Any]] = None
        for field_name in ("parent", "source", "target"):
            value = data.get(field_name)
            if isinstance(value, str) and value in id_map:
                if updated is None:
                    updated = dict(data)
                updated[field_name] = id_map[value]
        rewritten.append(operation if updated is None else {**operation, "data": updated})
    return rewritten


def _by_depth(
    deletes: Sequence[Dict[str, Any]], depths: Mapping[str, int]
) -> List[Tuple[int, List[Dict[str, Any]]]]:
    """Deletes grouped by depth, the deepest group first: one level is sent before
    the next, so a component is deleted only once its children are."""
    levels: Dict[int, List[Dict[str, Any]]] = {}
    for operation in deletes:
        levels.setdefault(depths.get(_record_id(operation) or "", 0), []).append(operation)
    return sorted(levels.items(), key=lambda item: -item[0])


def _paths(components: Sequence[Mapping[str, Any]]) -> Dict[str, Tuple[str, ...]]:
    """Each component's segmented name path from its workspace root, by ID."""
    by_id = {str(c["_id"]): c for c in components if isinstance(c.get("_id"), str)}
    paths: Dict[str, Tuple[str, ...]] = {}
    for component_id, component in by_id.items():
        names: List[str] = []
        seen, current = {component_id}, component
        while True:
            names.append(str(current.get("name") or ""))
            parent = current.get("parent")
            if not isinstance(parent, str) or parent not in by_id or parent in seen:
                break
            seen.add(parent)
            current = by_id[parent]
        paths[component_id] = tuple(reversed(names))
    return paths


def _shape(
    components: Sequence[Mapping[str, Any]], references: Sequence[Mapping[str, Any]]
) -> "Counter[Tuple[object, ...]]":
    """What a workspace holds, independent of IDs: each component's name path and
    type, and each reference's ends and type."""
    paths = _paths(components)
    shape: "Counter[Tuple[object, ...]]" = Counter(
        ("component", paths[str(c["_id"])], str(c.get("typeId")))
        for c in components
        if isinstance(c.get("_id"), str)
    )
    shape.update(
        (
            "reference",
            paths.get(str(r.get("source")), ("?",)),
            paths.get(str(r.get("target")), ("?",)),
            str(r.get("type")),
        )
        for r in references
    )
    return shape


def unrestored(
    target_components: Sequence[Mapping[str, Any]],
    target_references: Sequence[Mapping[str, Any]],
    live_components: Sequence[Mapping[str, Any]],
    live_references: Sequence[Mapping[str, Any]],
) -> int:
    """How many components and references the workspace and the backup do not
    share, compared by shape: a record the restore created again has a new ID, and
    so does the parent its children now name."""
    wanted = _shape(target_components, target_references)
    held = _shape(live_components, live_references)
    return sum(((wanted - held) + (held - wanted)).values())
