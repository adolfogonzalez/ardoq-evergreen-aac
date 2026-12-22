"""Ardoq batch requests: the documented request body, the chunks a push is split
into, and the workspace reads link reconciliation keeps between writes."""

import copy
import threading
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    NoReturn,
    Optional,
    Sequence,
    Set,
    Tuple,
)

DEFAULT_BATCH_SIZE = 500
# The most operations the shorter request timeout was sized for. A larger batch
# is given the time one whole restore is.
QUICK_BATCH_SIZE = 100

_BATCH_COLLECTIONS = {"component": "components", "reference": "references"}
_BATCH_ACTIONS = ("create", "update", "upsert", "delete")


def component_depths(components: Iterable[Mapping[str, Any]]) -> Dict[str, int]:
    """Each component's depth below its workspace root, by ID. A parent that is not
    among ``components`` ends the walk, as does a cycle, whose members are numbered
    from the one the walk met last.

    Each component is visited once: a walk stops at the first ancestor whose depth
    is known, where walking every component to its root took the tree's depth for
    each of them.
    """
    parents = {str(c["_id"]): c.get("parent") for c in components if isinstance(c.get("_id"), str)}
    depths: Dict[str, int] = {}
    for start in parents:
        path: List[str] = []
        on_path: Set[str] = set()
        current: object = start
        while (
            isinstance(current, str)
            and current in parents
            and current not in depths
            and current not in on_path
        ):
            on_path.add(current)
            path.append(current)
            current = parents[current]
        depth = depths[current] + 1 if isinstance(current, str) and current in depths else 0
        for component_id in reversed(path):
            depths[component_id] = depth
            depth += 1
    return depths


def to_batch_request(operations: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Converts internal operations to the documented /api/v2/batch request body:
    ``{"components": {"upsert": [...], "delete": [...]}, "references": {...}}``
    (https://developer.ardoq.com/api-guides/batch/about/).

    Internally an operation is ``{"op", "type", "batchId"?, "match", "data"}``, which
    the chunker and the restore diff work with. An upsert's identity becomes
    ``uniqueBy``: the ``match.where`` keys for a component, ``match.uniqueBy`` for a
    reference. A delete by ``_id`` becomes ``{"id"}``; any other delete is a smart
    delete ``{"match"}``. A create is ``{"body"}``; an update names its record by
    ``_id`` and always applies to the latest version. A reference's workspace is its
    source component's, so ``rootWorkspace`` is not sent in a reference body.

    Ardoq refuses a request that upserts components (or references) and also creates
    or updates them; such a request is rejected here, before it is sent.
    """
    request: Dict[str, Any] = {}
    for operation in operations:
        collection = _BATCH_COLLECTIONS.get(operation.get("type", ""))
        action = operation.get("op")
        if collection is None or action not in _BATCH_ACTIONS:
            raise ValueError(
                f"Unsupported batch operation: {action!r} on {operation.get('type')!r}."
            )
        request.setdefault(collection, {}).setdefault(action, []).append(
            _batch_entry(collection, action, operation)
        )
    for collection, actions in request.items():
        if "upsert" in actions and ("create" in actions or "update" in actions):
            raise ValueError(f"A batch cannot upsert and create or update {collection}.")
    return request


def _batch_entry(collection: str, action: str, operation: Dict[str, Any]) -> Dict[str, Any]:
    match: Dict[str, Any] = operation.get("match") or {}
    where: Dict[str, Any] = match.get("where") or {}
    if action == "delete":
        return {"id": where["_id"]} if "_id" in where else {"match": dict(where)}
    body = dict(operation.get("data") or {})
    if collection == "references":
        body.pop("rootWorkspace", None)
    if action == "update":
        if "_id" not in where:
            raise ValueError("A batch update must name its record by _id.")
        return {"id": where["_id"], "ifVersionMatch": "latest", "body": body}
    entry: Dict[str, Any] = {"body": body}
    if action == "upsert":
        entry["uniqueBy"] = (
            list(match.get("uniqueBy") or ["source", "target", "type"])
            if collection == "references"
            else sorted(where)
        )
    if operation.get("batchId"):
        entry["batchId"] = operation["batchId"]
    return entry


def batch_dependencies(operation: Dict[str, Any]) -> List[str]:
    """batchIds this operation refers to (a parent, or a reference's endpoints)."""
    data: Dict[str, Any] = operation.get("data") or {}
    return [
        value
        for value in (data.get("parent"), data.get("source"), data.get("target"))
        if isinstance(value, str)
    ]


def chunk_operations(
    operations: List[Dict[str, Any]], size: int = DEFAULT_BATCH_SIZE
) -> List[List[Dict[str, Any]]]:
    """
    Splits operations into self-contained requests.

    A batchId is a correlation id scoped to a single request, so an operation
    that names one must travel with the operation that defines it. Where a
    dependency would fall in an earlier chunk its defining operation is
    repeated; component upserts match on workspace and name, so re-sending
    one converges on the same row rather than creating a duplicate.
    """
    definitions = {op["batchId"]: op for op in operations if op.get("batchId")}

    chunks: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []
    defined_here: Set[str] = set()

    def missing(operation: Dict[str, Any]) -> List[str]:
        return [
            dep
            for dep in batch_dependencies(operation)
            if dep in definitions and dep not in defined_here
        ]

    def required(operation: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The defining operations this one needs, each after everything it needs
        itself, so a parent's batchId is always defined before a child names it."""
        needed: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        # (batchId, expanded): a definition is emitted once its own dependencies
        # are; the seen set ends a parent cycle instead of looping on it.
        pending = [(dep, False) for dep in reversed(missing(operation))]
        while pending:
            batch_id, expanded = pending.pop()
            if expanded:
                needed.append(definitions[batch_id])
                continue
            if batch_id in seen:
                continue
            seen.add(batch_id)
            pending.append((batch_id, True))
            pending.extend(
                (dep, False) for dep in reversed(missing(definitions[batch_id])) if dep not in seen
            )
        return needed

    for operation in operations:
        group = [op for op in required(operation) if op is not operation]
        group.append(operation)

        if current and len(current) + len(group) > size:
            chunks.append(current)
            current, defined_here = [], set()
            group = [op for op in required(operation) if op is not operation] + [operation]

        for op in group:
            current.append(op)
            if op.get("batchId"):
                defined_here.add(op["batchId"])

    if current:
        chunks.append(current)
    return chunks


COLLECTIONS: Tuple[str, ...] = ("components", "references")


class ReadRecord(Dict[str, Any]):
    """A record as Ardoq returned it, shared by every reader of a kept read.

    It is a dict in every way but one: it cannot be changed. A reader that wants
    its own copy makes one (``dict(record)``); one that changed the shared record
    would change it for every later reader, so that is refused.
    """

    __slots__ = ()

    @staticmethod
    def _refuse() -> NoReturn:
        raise TypeError("A record read from Ardoq is shared; copy it before changing it.")

    # A copy is the reader's own, so it is an ordinary dict; the default copy
    # and pickle protocols rebuild through __setitem__ and would be refused.
    def __copy__(self) -> Dict[str, Any]:
        return dict(self)

    def __deepcopy__(self, memo: Dict[int, Any]) -> Dict[str, Any]:
        return copy.deepcopy(dict(self), memo)

    def __reduce__(self) -> Tuple[Any, ...]:
        return (dict, (dict(self),))

    def __setitem__(self, key: str, value: Any) -> None:
        self._refuse()

    def __delitem__(self, key: str) -> None:
        self._refuse()

    # dict's own "|=" is typed by overloads this refusal has no need to repeat.
    def __ior__(self, other: Any) -> "ReadRecord":  # type: ignore[override, misc]
        self._refuse()

    def clear(self) -> None:
        self._refuse()

    def pop(self, *args: Any) -> Any:
        self._refuse()

    def popitem(self) -> Tuple[str, Any]:
        self._refuse()

    def setdefault(self, key: str, default: Any = None) -> Any:
        self._refuse()

    def update(self, *args: Any, **kwargs: Any) -> None:
        self._refuse()


class WorkspaceReads:
    """Records read from a workspace, kept until a write to it.

    Thread-safe: tree sources push in parallel through one client. A read that a
    write overlapped is not kept, so a kept read is never older than the last write.
    The records are kept once and shared (``ReadRecord``): a copy of a large
    workspace for each reader was most of the memory a run held.
    """

    def __init__(self) -> None:
        self._kept: Dict[Tuple[str, str], Tuple[ReadRecord, ...]] = {}
        # Writes counted per collection and workspace.
        self._writes: Dict[Tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def read(
        self, collection: str, workspace: str, fetch: Callable[[], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """The kept records, or ``fetch``'s: a list of the caller's own, holding
        records every caller shares and none can change."""
        key = (collection, workspace)
        with self._lock:
            kept = self._kept.get(key)
            writes = self._writes.get(key, 0)
        if kept is None:
            kept = tuple(ReadRecord(record) for record in fetch())
            with self._lock:
                if self._writes.get(key, 0) == writes:
                    self._kept[key] = kept
        return list(kept)

    def forget(
        self, workspaces: Iterable[Optional[str]], collections: Sequence[str] = COLLECTIONS
    ) -> None:
        """Drops what was read of ``collections`` from ``workspaces``; None stands for
        every workspace. A write of references alone leaves the components read
        from the workspace as they were: reading a large workspace's components
        again after each batch of links was most of a run's reads."""
        with self._lock:
            listed = set(workspaces)
            named: Set[str] = {w for w in listed if w is not None}
            if None in listed:
                named |= {workspace for _, workspace in (*self._kept, *self._writes)}
            for workspace in named:
                for collection in collections:
                    key = (collection, workspace)
                    self._writes[key] = self._writes.get(key, 0) + 1
                    self._kept.pop(key, None)


def link_operations(
    missing: List[Tuple[str, str]],
    stale_ids: List[str],
    reference_type: int,
    description: str,
) -> List[Dict[str, Any]]:
    """Upserts for the missing ``(source id, target id)`` pairs, then deletes by ID."""
    operations: List[Dict[str, Any]] = []
    for source_id, target_id in missing:
        where = {"source": source_id, "target": target_id, "type": reference_type}
        operations.append(
            {
                "op": "upsert",
                "type": "reference",
                "match": {"uniqueBy": ["source", "target", "type"], "where": dict(where)},
                "data": {**where, "description": description},
            }
        )
    operations.extend(
        {"op": "delete", "type": "reference", "match": {"where": {"_id": reference_id}}}
        for reference_id in stale_ids
    )
    return operations


def description_operations(described: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """An update of the description alone for each ``(reference id, description)``."""
    return [
        {
            "op": "update",
            "type": "reference",
            "match": {"type": "reference", "where": {"_id": reference_id}},
            "data": {"description": description},
        }
        for reference_id, description in described
    ]
