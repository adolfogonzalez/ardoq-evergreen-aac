"""Ardoq Batch API operations for the flat catalogue items of a source that builds
no tree: each item becomes a component matched by name; and when the buffered
items are pushed."""

import logging
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Set, cast

from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.sync.lifecycle import catalog_item_id
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc

ARDOQ_PUSH_THRESHOLD = 500
ARDOQ_PUSH_INTERVAL_MINUTES = 15

NAME_KEYS = ("normalizedName", "name", "display_name", "displayName")


def resolve_name(item: Dict[str, Any]) -> Optional[str]:
    """The item's name under the first of NAME_KEYS it holds."""
    for key in NAME_KEYS:
        value = item.get(key)
        if value:
            return cast(str, value)
    return None


def upsert_operations(
    items: List[Dict[str, Any]],
    workspace_id: str,
    source: str = "source",
    settings: Optional[EngineSettings] = None,
) -> List[Dict[str, Any]]:
    """Ardoq upserts of catalogue items, matched by name within the workspace;
    an item without a name is left out."""
    active = settings or Config.current()
    ops: List[Dict[str, Any]] = []
    for item in items:
        name = resolve_name(item)
        if not name:
            continue
        asset_type = item.get("type") or item.get("assetType") or "N/A"
        ops.append(
            {
                "op": "upsert",
                "type": "component",
                "match": {
                    "type": "component",
                    "where": {"rootWorkspace": workspace_id, "name": name},
                },
                "data": {
                    "rootWorkspace": workspace_id,
                    "typeId": active.ardoq_component_type_id,
                    "name": name,
                    "description": f"Synced from {source}. Type: {asset_type}",
                },
            }
        )
    return ops


def delete_operations(items: List[Dict[str, Any]], workspace_id: str) -> List[Dict[str, Any]]:
    """Ardoq deletions of catalogue items, matched by name within the workspace."""
    ops: List[Dict[str, Any]] = []
    for item in items:
        name = resolve_name(item)
        if not name:
            continue
        ops.append(
            {
                "op": "delete",
                "type": "component",
                "match": {
                    "type": "component",
                    "where": {"rootWorkspace": workspace_id, "name": name},
                },
            }
        )
    return ops


def merge_pending(buffered: List[Any], fresh: List[Any]) -> List[Any]:
    """A buffer carried from earlier runs with this run's items added, each item
    once: a later read of the same item replaces the earlier one, so a buffer
    that waits through many deferred pushes stays the size of the catalog."""
    keyed: Dict[str, Any] = {}
    unkeyed: List[Any] = []
    for item in [*buffered, *fresh]:
        key = catalog_item_id(item) or resolve_name(item) if is_json_object(item) else None
        if key is None:
            unkeyed.append(item)
            continue
        keyed.pop(key, None)
        keyed[key] = item
    return [*keyed.values(), *unkeyed]


def total_pending(buffers: Dict[str, List[Any]]) -> int:
    return sum(len(items) for items in buffers.values())


def should_push(
    pending_buffers: Dict[str, List[Any]],
    pending_deletes: Dict[str, List[Any]],
    last_ardoq_push_iso: Optional[str],
    now: datetime,
) -> bool:
    """Pushes on volume, on schedule, or on the very first run with pending work."""
    pending = total_pending(pending_buffers) + total_pending(pending_deletes)
    if pending == 0:
        return False
    if pending >= ARDOQ_PUSH_THRESHOLD:
        return True
    last_push = parse_iso_utc(last_ardoq_push_iso)
    if last_push is None:
        return True
    return (now - last_push).total_seconds() / 60 >= ARDOQ_PUSH_INTERVAL_MINUTES


def push_pending(
    ardoq: Any,
    pending_buffers: Dict[str, List[Any]],
    pending_deletes: Dict[str, List[Any]],
    flat_connector: Callable[[str], Optional[Any]],
    enabled: Callable[[str], bool],
    log: logging.Logger,
    settings: Optional[EngineSettings] = None,
) -> Set[str]:
    """Pushes each source's buffered upserts and deletes to its workspace, emptying a
    buffer once Ardoq took it; returns the sources whose push failed, which keep
    their buffer for the next run.

    ``flat_connector`` gives the connector of a source whose changes go out as flat
    catalogue components, None otherwise; ``enabled`` says whether a source has a
    connector at all. A buffer of a disabled source is kept; one of an enabled
    source that builds a tree, buffered by an earlier release, is dropped, since
    the tree carries its items.
    """
    log.info(
        "Pushing to Ardoq (%d upserts, %d deletes)",
        total_pending(pending_buffers),
        total_pending(pending_deletes),
    )
    failed: Set[str] = set()

    def _delete_for_source(
        items: List[Dict[str, Any]], ws: str, _source: str
    ) -> List[Dict[str, Any]]:
        return delete_operations(items, ws)

    def _upsert_for_source(
        items: List[Dict[str, Any]], ws: str, source: str
    ) -> List[Dict[str, Any]]:
        return upsert_operations(items, ws, source, settings)

    for buffers, build_ops, reason in (
        (pending_buffers, _upsert_for_source, "sync"),
        (pending_deletes, _delete_for_source, "catalog_gc"),
    ):
        for source, items in buffers.items():
            if not items:
                continue
            if not enabled(source):
                log.warning(
                    "No active connector for buffered source '%s' - retaining %d item(s).",
                    sanitize_for_log(source, 64),
                    len(items),
                )
                continue
            connector = flat_connector(source)
            if connector is None:
                log.info(
                    "Dropping %d flat catalogue item(s) buffered for '%s'; its model tree "
                    "carries them.",
                    len(items),
                    sanitize_for_log(source, 64),
                )
                buffers[source] = []
                continue
            ws_id = connector.get_ardoq_workspace_id()
            try:
                ardoq.push_batch(build_ops(items, ws_id, source), ws_id, deletion_reason=reason)
            except Exception as e:
                # The buffer is retained so the items are retried on the next run.
                failed.add(source)
                log.error(
                    "Ardoq push failed for source '%s': %s",
                    sanitize_for_log(source, 64),
                    sanitize_for_log(e),
                )
                continue
            buffers[source] = []
    return failed
