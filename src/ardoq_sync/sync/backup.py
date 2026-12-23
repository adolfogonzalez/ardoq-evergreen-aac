import logging
import os
from datetime import datetime, timedelta, timezone
from itertools import pairwise
from typing import AbstractSet, Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.kept_files import BACKUP_FILENAME
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.restore_phases import (
    MAX_ATOMIC_RESTORE_OPERATIONS,
    resolve_created_batch_ids,
    restore_phases,
    rewrite_batch_ids,
    unrestored,
)
from ardoq_sync.sync.restore_reconcile import (
    COMPONENT_FIELDS,
    COMPONENT_UPDATE_FIELDS,
    REFERENCE_FIELDS,
    REFERENCE_UPDATE_FIELDS,
    index_by_id,
    parents_first,
    reconcile_restored_state,
)
from ardoq_sync.utils.exceptions import APIError, IntegrationError, SecurityError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import REDACTED, redact_sensitive_fields, sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

BACKUP_TIMESTAMP_FORMAT = "%Y%m%dT%H%M%SZ"

DEFAULT_FULL_INTERVAL_DAYS = 7
DEFAULT_RETENTION_DAYS = 14


def _unredacted(wanted: Any, live: Any) -> Any:
    """``wanted`` with each redacted value replaced by ``live``'s at the same place,
    or left out when ``live`` has none."""
    if is_json_object(wanted):
        current: Mapping[str, Any] = live if is_json_object(live) else {}
        restored: Dict[str, Any] = {}
        for key, value in wanted.items():
            if value == REDACTED:
                if key in current and current[key] != REDACTED:
                    restored[key] = current[key]
                continue
            restored[key] = _unredacted(value, current.get(key))
        return restored
    if is_json_array(wanted):
        return _unredacted_items(wanted, live if is_json_array(live) else [])
    return wanted


def _unredacted_items(wanted: Sequence[Any], live: Sequence[Any]) -> List[Any]:
    """Each element of ``wanted`` restored from the live element that redacts to
    it. A list has no keys, and one that was reordered or shortened since the
    backup would hand an element another element's secret if they were paired by
    position; an element with no live match keeps no secret."""
    redacted_live = [redact_sensitive_fields(item) for item in live]
    unused = set(range(len(live)))
    restored: List[Any] = []
    for item in wanted:
        match = next(
            (index for index in sorted(unused) if redacted_live[index] == item),
            None,
        )
        if match is not None:
            unused.discard(match)
        restored.append(_unredacted(item, live[match] if match is not None else None))
    return restored


def with_live_secrets(
    target_state: Dict[str, Any],
    live_components: Sequence[Mapping[str, Any]],
    live_references: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """A backed-up state as it can be restored. A backup holds no value kept under a
    credential's name, only the redaction marker; restoring the marker would write
    it over the real value. Each such field takes the value the live record has
    now, and is left out of a record that no longer exists."""
    restored = dict(target_state)
    for collection, live in (("components", live_components), ("references", live_references)):
        records = target_state.get(collection)
        if not is_json_array(records):
            continue
        by_id = {str(r["_id"]): r for r in live if isinstance(r.get("_id"), str)}
        restored[collection] = [
            _unredacted(record, by_id.get(str(record.get("_id"))))
            if is_json_object(record)
            else record
            for record in records
        ]
    return restored


def _contains_redacted(value: Any) -> bool:
    if value == REDACTED:
        return True
    if is_json_object(value):
        return any(_contains_redacted(item) for item in value.values())
    if is_json_array(value):
        return any(_contains_redacted(item) for item in value)
    return False


def _without_unmatched_secrets(
    target_state: Dict[str, Any],
    live_components: Sequence[Mapping[str, Any]],
    live_references: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Omits custom fields carrying redacted markers on records whose ``_id`` has no
    live match yet, so ``reconcile_restored_state`` can match recreated records by
    non-secret fields before ``with_live_secrets`` pairs them by remapped ``_id``."""
    stripped = dict(target_state)
    for collection, live in (("components", live_components), ("references", live_references)):
        records = target_state.get(collection)
        if not is_json_array(records):
            continue
        by_id = {str(r["_id"]): r for r in live if isinstance(r.get("_id"), str)}
        items: List[Any] = []
        for record in records:
            if not is_json_object(record):
                items.append(record)
                continue
            live_record = by_id.get(str(record.get("_id")))
            if live_record is not None:
                items.append(_unredacted(record, live_record))
                continue
            custom = record.get("customFields")
            if is_json_object(custom):
                clean_custom = {k: v for k, v in custom.items() if not _contains_redacted(v)}
                items.append(_unredacted({**record, "customFields": clean_custom}, None))
            else:
                items.append(_unredacted(record, None))
        stripped[collection] = items
    return stripped


class BackupManager:
    """Handles full/delta backup and point-in-time restore of Ardoq workspaces."""

    def __init__(
        self, ardoq: ArdoqClient, store: DatabricksStore, priority: Optional[int] = None
    ) -> None:
        """``priority`` is the Ardoq environment ``ardoq`` serves; ``None`` means the
        highest-priority environment, whose backups keep the store's ``backups/``."""
        self._log = logging.getLogger(f"{__name__}.BackupManager")
        self._audit = AuditLogger("BackupManager")
        self.ardoq = ardoq
        self.store = store
        self.priority = priority

    @staticmethod
    def _get_timestamp_from_filename(filename: str) -> Optional[datetime]:
        match = BACKUP_FILENAME.fullmatch(os.path.basename(filename))
        if not match:
            return None
        try:
            return datetime.strptime(match.group("stamp"), BACKUP_TIMESTAMP_FORMAT).replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None

    @staticmethod
    def _is_full(path: str) -> bool:
        match = BACKUP_FILENAME.fullmatch(os.path.basename(path))
        return match is not None and match.group("kind") == "full"

    def _dated_backups(self, workspace_id: Optional[str] = None) -> List[Tuple[datetime, str]]:
        """
        Returns (timestamp, path) for every parseable backup, oldest first.

        Filenames carry second resolution, so a full backup and a delta derived
        from it can share a timestamp. Ties order the full first, since a delta
        at the same second can only have been computed against it.
        """
        dated = [
            (timestamp, path)
            for path in self.store.list_backups(workspace_id, priority=self.priority)
            if (timestamp := self._get_timestamp_from_filename(path)) is not None
        ]
        dated.sort(key=lambda entry: (entry[0], not self._is_full(entry[1]), entry[1]))
        return dated

    def _get_backup_chain(
        self, workspace_id: str, target_timestamp: Optional[str] = None
    ) -> Tuple[Optional[str], List[str]]:
        """
        Returns the most recent full backup at or before ``target_timestamp`` and
        every delta recorded between that full backup and the target.
        """
        target_dt: Optional[datetime] = None
        if target_timestamp:
            try:
                target_dt = datetime.strptime(target_timestamp, BACKUP_TIMESTAMP_FORMAT).replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                self._log.error(
                    "Invalid target_timestamp format: %s. Expected YYYYMMDDThhmmssZ",
                    sanitize_for_log(target_timestamp),
                )
                return None, []

        dated = self._dated_backups(workspace_id)
        in_window = [(dt, path) for dt, path in dated if target_dt is None or dt <= target_dt]

        full_index: Optional[int] = None
        for index in range(len(in_window) - 1, -1, -1):
            if self._is_full(in_window[index][1]):
                full_index = index
                break

        if full_index is None:
            return None, []

        # Sliced by position rather than timestamp: a delta written in the same
        # second as its full backup must still be part of the chain.
        deltas: List[str] = []
        for _, path in in_window[full_index + 1 :]:
            if self._is_full(path):
                # A newer full backup starts a fresh chain.
                break
            deltas.append(path)

        return in_window[full_index][1], deltas

    def _reconstruct_state(self, full_backup_path: str, delta_paths: List[str]) -> Dict[str, Any]:
        """Replays deltas over a full backup to rebuild a point-in-time state."""
        state = self.store.load_backup(full_backup_path)
        comps_map = index_by_id(state.get("components"))
        refs_map = index_by_id(state.get("references"))

        for delta_path in delta_paths:
            delta = self.store.load_backup(delta_path)
            comps_delta: Dict[str, Any] = delta.get("components") or {}
            refs_delta: Dict[str, Any] = delta.get("references") or {}

            comps_map.update(index_by_id(comps_delta.get("upsert")))
            for cid in comps_delta.get("delete") or ():
                comps_map.pop(cid, None)

            refs_map.update(index_by_id(refs_delta.get("upsert")))
            for rid in refs_delta.get("delete") or ():
                refs_map.pop(rid, None)

        state["components"] = list(comps_map.values())
        state["references"] = list(refs_map.values())
        return state

    @staticmethod
    def _diff_collection(
        previous: Dict[str, Dict[str, Any]], current: Dict[str, Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[str]]:
        upsert = [
            record for record_id, record in current.items() if previous.get(record_id) != record
        ]
        delete = [record_id for record_id in previous if record_id not in current]
        return upsert, delete

    def _compute_delta(
        self,
        prev_state: Dict[str, Any],
        curr_components: List[Dict[str, Any]],
        curr_references: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        comps_upsert, comps_delete = self._diff_collection(
            index_by_id(prev_state.get("components")), index_by_id(curr_components)
        )
        refs_upsert, refs_delete = self._diff_collection(
            index_by_id(prev_state.get("references")), index_by_id(curr_references)
        )
        return {
            "components": {"upsert": comps_upsert, "delete": comps_delete},
            "references": {"upsert": refs_upsert, "delete": refs_delete},
        }

    def backup_all(
        self, force_full: bool = False, full_interval_days: int = DEFAULT_FULL_INTERVAL_DAYS
    ) -> bool:
        """Backs up every accessible workspace, choosing full or delta per workspace.
        False when the workspaces could not be listed or any one was not backed up."""
        self._log.info("Starting backup of all Ardoq workspaces...")
        self._audit.log("backup.start", full_interval_days=full_interval_days)

        try:
            workspaces = self.ardoq.fetch_workspaces()
        except APIError as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error("Failed to fetch workspaces for backup: %s", safe_error)
            self._audit.log("backup.failure", error=f"Workspace fetch failed: {safe_error}")
            return False

        now = utc_now()
        self._audit.log("backup.workspaces_found", count=len(workspaces))

        failed = 0
        for ws in workspaces:
            ws_id = ws.get("_id")
            if not ws_id:
                continue
            # Filed under the configured ID, as restores and API backups look it up.
            ws_id = self.ardoq.configured_workspace(str(ws_id))
            safe_ws_name = sanitize_for_log(ws.get("name", "Unknown"))
            safe_ws_id = sanitize_for_log(ws_id, 64)
            try:
                self._backup_workspace(ws, ws_id, safe_ws_name, now, force_full, full_interval_days)
            except (APIError, IntegrationError, SecurityError) as e:
                safe_error = sanitize_for_log(str(e))
                self._log.error(
                    "Failed to backup workspace %s (%s): %s", safe_ws_name, safe_ws_id, safe_error
                )
                self._audit.log(
                    "backup.workspace_failure",
                    workspace_id=ws_id,
                    workspace_name=safe_ws_name,
                    error=safe_error,
                )
                failed += 1

        self._log.info("Backup of all workspaces completed.")
        self._audit.log("backup.complete", failed_workspaces=failed)
        self.cleanup_old_backups()
        return failed == 0

    def backup_workspace(self, workspace_id: str, force_full: bool = False) -> bool:
        """Backs up one workspace (an API-requested backup); False if it failed.

        Full or delta is chosen as in ``backup_all`` unless ``force_full`` is set.
        """
        self._audit.log("backup.start", workspace_id=workspace_id, force_full=force_full)
        try:
            target = self.ardoq.resolve_workspace(workspace_id)
            workspace = next(
                (ws for ws in self.ardoq.fetch_workspaces() if ws.get("_id") == target),
                None,
            )
            if workspace is None:
                self._log.error("Workspace '%s' was not found in Ardoq.", workspace_id)
                self._audit.log(
                    "backup.failure", workspace_id=workspace_id, error="Workspace not found"
                )
                return False
            safe_ws_name = sanitize_for_log(workspace.get("name", "Unknown"))
            self._backup_workspace(
                workspace,
                workspace_id,
                safe_ws_name,
                utc_now(),
                force_full,
                DEFAULT_FULL_INTERVAL_DAYS,
            )
        except (APIError, IntegrationError, SecurityError) as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error("Failed to back up workspace '%s': %s", workspace_id, safe_error)
            self._audit.log("backup.failure", workspace_id=workspace_id, error=safe_error)
            return False
        self._audit.log("backup.complete", workspace_id=workspace_id)
        return True

    def _backup_workspace(
        self,
        workspace: Dict[str, Any],
        ws_id: str,
        safe_ws_name: str,
        now: datetime,
        force_full: bool,
        full_interval_days: int,
    ) -> None:
        self._log.info("Backing up workspace: %s (%s)", safe_ws_name, sanitize_for_log(ws_id, 64))

        # Redacted as read, so a full backup and the deltas computed against it agree:
        # no backup holds a value kept under a credential's name.
        components = redact_sensitive_fields(self.ardoq.fetch_components(ws_id))
        references = redact_sensitive_fields(self.ardoq.fetch_references(ws_id))

        full_path, deltas = self._get_backup_chain(ws_id)
        needs_full = force_full or full_path is None
        if full_path is not None and not needs_full:
            full_dt = self._get_timestamp_from_filename(full_path)
            needs_full = full_dt is None or (now - full_dt).days >= full_interval_days

        if needs_full or full_path is None:
            self.store.save_backup(
                ws_id,
                {"workspace": workspace, "components": components, "references": references},
                backup_type="full",
                priority=self.priority,
                counts={"components": len(components), "references": len(references)},
            )
            self._log.info("Successfully performed FULL backup for %s", safe_ws_name)
            self._audit.log(
                "backup.workspace_success",
                workspace_id=ws_id,
                workspace_name=safe_ws_name,
                backup_type="full",
                components_count=len(components),
                references_count=len(references),
            )
            return

        prev_state = self._reconstruct_state(full_path, deltas)
        delta_data = self._compute_delta(prev_state, components, references)
        delta_data["workspace"] = workspace

        counts = {
            "components_upsert": len(delta_data["components"]["upsert"]),
            "components_delete": len(delta_data["components"]["delete"]),
            "references_upsert": len(delta_data["references"]["upsert"]),
            "references_delete": len(delta_data["references"]["delete"]),
        }

        if not any(counts.values()):
            self._log.info("No changes detected for %s, skipping delta backup.", safe_ws_name)
            return

        self.store.save_backup(
            ws_id,
            delta_data,
            backup_type="delta",
            priority=self.priority,
            counts={
                "components": _change_count(delta_data["components"]),
                "references": _change_count(delta_data["references"]),
            },
        )
        self._log.info(
            "Successfully performed DELTA backup for %s (+%dc, -%dc, +%dr, -%dr)",
            safe_ws_name,
            counts["components_upsert"],
            counts["components_delete"],
            counts["references_upsert"],
            counts["references_delete"],
        )
        self._audit.log(
            "backup.workspace_success",
            workspace_id=ws_id,
            workspace_name=safe_ws_name,
            backup_type="delta",
            **counts,
        )

    @staticmethod
    def _delete_op(kind: str, record_id: str) -> Dict[str, Any]:
        return {"op": "delete", "type": kind, "match": {"type": kind, "where": {"_id": record_id}}}

    @staticmethod
    def _update_op(
        kind: str,
        record: Dict[str, Any],
        fields: Tuple[str, ...],
        current: Dict[str, Any],
        clearable: AbstractSet[str] = frozenset(),
    ) -> Dict[str, Any]:
        """An update back to ``record``. An update changes only the fields it names,
        so a field set since the backup is sent as null to clear it: any of ``fields``,
        and the custom fields in ``clearable`` (the ones a request may write)."""
        data: Dict[str, Any] = {}
        for name in fields:
            if name == "customFields":
                continue
            if name in record:
                data[name] = record[name]
            elif current.get(name) is not None:
                data[name] = None
        backed = record.get("customFields")
        backed = dict(backed) if is_json_object(backed) else {}
        live = current.get("customFields")
        added = {
            key: None
            for key, value in (live.items() if is_json_object(live) else ())
            if key not in backed and value is not None and key in clearable
        }
        if "customFields" in fields and (backed or added):
            data["customFields"] = {**added, **backed}
        return {
            "op": "update",
            "type": kind,
            "match": {"type": kind, "where": {"_id": record["_id"]}},
            "data": data,
        }

    def _component_restore_ops(
        self, workspace_id: str, wanted: List[Dict[str, Any]], live: Dict[str, Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Updates, by ID, the components that still exist, and creates the others.

        Nothing is matched by name, so components that share a name stay apart. A
        created component takes its backed-up ID as batchId, which is how the children
        and references of the same request find it under its new ID. A custom field
        set since the backup is cleared when the workspace's model says a request may
        write it; without the model none is, since the restore is one transaction and
        a calculated field would fail all of it.
        """
        model = self.ardoq.fetch_workspace_fields(workspace_id)
        usable = [c for c in wanted if c.get("_id") and c.get("name")]
        retyped = 0
        ops: List[Dict[str, Any]] = []
        for component in parents_first([c for c in usable if c["_id"] not in live]):
            body = {
                name: component[name]
                for name in COMPONENT_FIELDS
                if component.get(name) is not None
            }
            ops.append(
                {
                    "op": "create",
                    "type": "component",
                    "batchId": component["_id"],
                    "data": {"rootWorkspace": workspace_id, **body},
                }
            )
        for component in usable:
            current = live.get(component["_id"])
            if current is None:
                continue
            if current.get("typeId") != component.get("typeId"):
                retyped += 1
            clearable: AbstractSet[str] = (
                model.writable(str(current.get("typeId"))) if model else frozenset()
            )
            ops.append(
                self._update_op("component", component, COMPONENT_UPDATE_FIELDS, current, clearable)
            )
        if retyped:
            self._log.warning(
                "%d component(s) in workspace '%s' changed type after the backup; Ardoq "
                "cannot change a type in an update, so they keep their current one.",
                retyped,
                workspace_id,
            )
        return ops

    def _reference_restore_ops(
        self, wanted: List[Dict[str, Any]], live: Dict[str, Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Updates, by ID, the references that still exist with their type; creates the
        others, replacing one whose type changed."""
        ops: List[Dict[str, Any]] = []
        for reference in wanted:
            if (
                not reference.get("source")
                or not reference.get("target")
                or (reference.get("type") is None)
            ):
                continue
            current = live.get(str(reference.get("_id")))
            if current is not None and current.get("type") == reference["type"]:
                ops.append(
                    self._update_op("reference", reference, REFERENCE_UPDATE_FIELDS, current)
                )
                continue
            if current is not None:
                ops.append(self._delete_op("reference", current["_id"]))
            ops.append(
                {
                    "op": "create",
                    "type": "reference",
                    "data": {
                        name: reference[name]
                        for name in REFERENCE_FIELDS
                        if reference.get(name) is not None
                    },
                }
            )
        return ops

    def _build_restore_ops(
        self,
        workspace_id: str,
        diff: Dict[str, Any],
        live_components: List[Dict[str, Any]],
        live_references: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        Builds the batch operations that move the live workspace to the target state.

        Every operation names its record by ID, and every documented writable field is
        carried over, custom fields included. References are deleted before components
        so no reference outlives its endpoint.
        """
        ops = [self._delete_op("reference", rid) for rid in diff["references"]["delete"]]
        ops += [self._delete_op("component", cid) for cid in diff["components"]["delete"]]
        ops += self._component_restore_ops(
            workspace_id, diff["components"]["upsert"], index_by_id(live_components)
        )
        ops += self._reference_restore_ops(
            diff["references"]["upsert"], index_by_id(live_references)
        )
        return ops

    def restore_workspace(self, workspace_id: str, target_timestamp: Optional[str] = None) -> bool:
        """
        Point-in-time restore: reconstructs the target state, diffs it against the
        live workspace, and issues the batch operations that revert the difference.
        Returns False, after auditing restore.failure, when the restore did not happen.

        A restore sent in phases marks the workspace in the sync state before its
        first phase; the mark goes once any restore of the workspace succeeds.
        """
        restored = self._restore(workspace_id, target_timestamp)
        if restored and self.priority is None:
            self.store.mark_restore(workspace_id, started=False)
        return restored

    def _restore(self, workspace_id: str, target_timestamp: Optional[str]) -> bool:
        safe_target = sanitize_for_log(target_timestamp) if target_timestamp else "latest"
        self._log.info(
            "Starting point-in-time restore for workspace '%s' (target: %s)",
            workspace_id,
            safe_target,
        )
        self._audit.log("restore.start", workspace_id=workspace_id, target_timestamp=safe_target)

        full_path, deltas = self._get_backup_chain(workspace_id, target_timestamp)
        if not full_path:
            self._log.error("Could not find a valid full backup chain to restore from.")
            self._audit.log(
                "restore.failure", workspace_id=workspace_id, error="Missing backup chain"
            )
            return False

        self._log.info("Reconstructing state from %s + %d deltas...", full_path, len(deltas))
        try:
            target_state = self._reconstruct_state(full_path, deltas)
        except (IntegrationError, SecurityError) as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error("Failed to reconstruct backup state: %s", safe_error)
            self._audit.log("restore.failure", workspace_id=workspace_id, error=safe_error)
            return False

        try:
            live_comps = self.ardoq.fetch_components(workspace_id)
            live_refs = self.ardoq.fetch_references(workspace_id)
        except APIError as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error("Failed to fetch live workspace state for diffing: %s", safe_error)
            self._audit.log(
                "restore.failure",
                workspace_id=workspace_id,
                error=f"Live diff failed: {safe_error}",
            )
            return False

        raw_target = target_state
        fields_loaded = False
        cached_fields: Any = None

        def load_fields() -> Any:
            nonlocal fields_loaded, cached_fields
            if not fields_loaded:
                cached_fields = self.ardoq.fetch_workspace_fields(workspace_id)
                fields_loaded = True
            return cached_fields

        probe = reconcile_restored_state(
            _without_unmatched_secrets(raw_target, live_comps, live_refs),
            live_comps,
            live_refs,
        )
        if self._ids_remapped(raw_target, probe):
            raw_target = self._copy_remapped_ids(raw_target, probe)
        target_state = reconcile_restored_state(
            with_live_secrets(raw_target, live_comps, live_refs),
            live_comps,
            live_refs,
            clearable_for=load_fields,
        )
        diff = self._compute_delta(
            {"components": live_comps, "references": live_refs},
            target_state.get("components", []),
            target_state.get("references", []),
        )
        ops = self._build_restore_ops(workspace_id, diff, live_comps, live_refs)

        if not ops:
            self._log.info("Live workspace already matches the target backup state.")
            self._audit.log(
                "restore.success",
                workspace_id=workspace_id,
                operations=0,
                status="No changes needed",
            )
            return True

        if len(ops) > MAX_ATOMIC_RESTORE_OPERATIONS:
            return self._restore_in_phases(
                workspace_id,
                ops,
                target_state,
                live_comps,
                max_atomic_operations=MAX_ATOMIC_RESTORE_OPERATIONS,
            )
        self._log.info("Built %d operations to revert state. Sending batch to Ardoq...", len(ops))
        try:
            # One request: Ardoq applies it as a transaction, so a restore that fails
            # leaves the workspace as it was, and a created component's batchId is
            # in scope for everything that refers to it.
            self.ardoq.push_batch(
                ops, workspace_id, deletion_reason="restore", trigger="operator", atomic=True
            )
        except APIError as e:
            safe_error = sanitize_for_log(str(e))
            self._log.error("Failed to restore workspace '%s': %s", workspace_id, safe_error)
            self._audit.log("restore.failure", workspace_id=workspace_id, error=safe_error)
            return False

        self._log.info("Restore for workspace '%s' completed successfully.", workspace_id)
        self._audit.log("restore.success", workspace_id=workspace_id, operations=len(ops))
        return True

    @staticmethod
    def _ids_remapped(raw: Mapping[str, Any], reconciled: Mapping[str, Any]) -> bool:
        for collection in ("components", "references"):
            before, after = raw.get(collection), reconciled.get(collection)
            if not (is_json_array(before) and is_json_array(after) and len(before) == len(after)):
                continue
            for orig, rec in zip(before, after, strict=True):
                if (
                    is_json_object(orig)
                    and is_json_object(rec)
                    and orig.get("_id") != rec.get("_id")
                ):
                    return True
        return False

    @staticmethod
    def _copy_remapped_ids(raw: Mapping[str, Any], reconciled: Mapping[str, Any]) -> Dict[str, Any]:
        updated = dict(raw)
        for collection, keys in (
            ("components", ("_id", "parent")),
            ("references", ("_id", "source", "target")),
        ):
            before, after = raw.get(collection), reconciled.get(collection)
            if not (is_json_array(before) and is_json_array(after) and len(before) == len(after)):
                continue
            merged: List[Any] = []
            for orig, rec in zip(before, after, strict=True):
                if is_json_object(orig) and is_json_object(rec):
                    copy_item = dict(orig)
                    for key in keys:
                        if key in rec and (key == "_id" or key in orig):
                            copy_item[key] = rec[key]
                    merged.append(copy_item)
                else:
                    merged.append(orig)
            updated[collection] = merged
        return updated

    def _restore_in_phases(
        self,
        workspace_id: str,
        ops: List[Dict[str, Any]],
        target_state: Dict[str, Any],
        live_components: List[Dict[str, Any]],
        max_atomic_operations: int = MAX_ATOMIC_RESTORE_OPERATIONS,
    ) -> bool:
        """Sends a restore too large for one request as its phases
        (``ardoq_sync.sync.restore_phases``), resolving newly created component IDs
        between slices through ``GET /api/v2/components``, then checks the workspace
        matches the backup."""
        phases = restore_phases(ops, live_components, max_atomic_operations=max_atomic_operations)
        self._log.warning(
            "Restore of workspace '%s' has %d operations, over the %d one request takes; "
            "sending it in %d phases. A failed phase leaves the earlier ones applied, and "
            "running the restore again carries on.",
            workspace_id,
            len(ops),
            max_atomic_operations,
            len(phases),
        )
        known_live_ids: Set[str] = {
            str(comp["_id"]) for comp in live_components if isinstance(comp.get("_id"), str)
        }
        id_map: Dict[str, str] = {}
        if self.priority is None:
            # From here until it is checked the workspace is neither the backup nor
            # what the sources hold, so the sync must not push into it.
            self.store.mark_restore(workspace_id, started=True)
        for number, phase in enumerate(phases, 1):
            operations = rewrite_batch_ids(phase.operations, id_map)
            try:
                self.ardoq.push_batch(
                    operations,
                    workspace_id,
                    deletion_reason="restore",
                    trigger="operator",
                    atomic=phase.atomic,
                )
                later_needs_ids = any(
                    later.operations and later.operations[0].get("op") != "delete"
                    for later in phases[number:]
                )
                if phase.resolves_created and later_needs_ids:
                    refreshed_live = self.ardoq.fetch_components(workspace_id)
                    resolve_created_batch_ids(operations, refreshed_live, known_live_ids, id_map)
            except (APIError, IntegrationError) as e:
                safe_error = sanitize_for_log(str(e))
                self._log.error(
                    "Restore of workspace '%s' stopped at phase %d (%s): %s",
                    workspace_id,
                    number,
                    phase.name,
                    safe_error,
                )
                self._audit.log(
                    "restore.failure",
                    workspace_id=workspace_id,
                    error=f"Phase {number} ({phase.name}): {safe_error}",
                )
                return False
            self._audit.log(
                "restore.phase",
                workspace_id=workspace_id,
                phase=phase.name,
                operations=len(operations),
            )
        return self._verify_restore(workspace_id, ops, target_state)

    def _verify_restore(
        self, workspace_id: str, ops: List[Dict[str, Any]], target_state: Dict[str, Any]
    ) -> bool:
        """True when the workspace now has the backup's shape: the same components by
        name path and type, and the same references between them."""
        try:
            live_comps = self.ardoq.fetch_components(workspace_id)
            live_refs = self.ardoq.fetch_references(workspace_id)
        except APIError as e:
            safe_error = sanitize_for_log(str(e))
            self._audit.log(
                "restore.failure", workspace_id=workspace_id, error=f"Check failed: {safe_error}"
            )
            return False
        left = unrestored(
            self._restorable(target_state.get("components", []), live_comps),
            target_state.get("references", []),
            live_comps,
            live_refs,
        )
        if left:
            self._log.error(
                "Restore of workspace '%s' was sent, but %d records still differ from the "
                "backup; run it again.",
                workspace_id,
                left,
            )
            self._audit.log(
                "restore.failure", workspace_id=workspace_id, error=f"{left} records still differ"
            )
            return False
        self._log.info("Restore for workspace '%s' completed and checked.", workspace_id)
        self._audit.log("restore.success", workspace_id=workspace_id, operations=len(ops))
        return True

    @staticmethod
    def _restorable(
        wanted: Sequence[Any], live_components: Sequence[Mapping[str, Any]]
    ) -> List[Dict[str, Any]]:
        """The backed-up components as a restore can leave them: without the ones it
        never sends (no ID or no name), and with the type a live component has now
        where that changed since the backup, since an update cannot change a type.
        Compared as backed up, either made every check of the restore fail."""
        live_types = {
            str(c["_id"]): c.get("typeId") for c in live_components if isinstance(c.get("_id"), str)
        }
        restorable: List[Dict[str, Any]] = []
        for component in wanted:
            if not (is_json_object(component) and component.get("_id") and component.get("name")):
                continue
            component_id = str(component["_id"])
            if component_id in live_types and live_types[component_id] != component.get("typeId"):
                component = {**component, "typeId": live_types[component_id]}
            restorable.append(dict(component))
        return restorable

    def describe_backups(self, known_ids: Set[str]) -> Tuple[List[Dict[str, Any]], Set[str]]:
        """Read-model rows for the backups not in ``known_ids``, and every backup ID on disk.

        Only the new backups are loaded, to count their components and references.
        A row names the workspace by its key (the filename prefix, the store's
        ``workspace_key`` of the workspace ID); a delta names the full backup it
        builds on.
        """
        entries: List[Tuple[str, str, str, str, str]] = []
        for path in self.store.list_backups(priority=self.priority):
            name = os.path.basename(path)
            match = BACKUP_FILENAME.fullmatch(name)
            if match is not None:
                entries.append(
                    (
                        match.group("key"),
                        match.group("kind"),
                        match.group("stamp"),
                        os.path.splitext(name)[0],
                        path,
                    )
                )
        # Sorting puts a full before a delta that shares its second, as _dated_backups does.
        entries.sort(key=lambda entry: (entry[0], entry[2], entry[1] != "full"))

        rows: List[Dict[str, Any]] = []
        latest_full: Dict[str, str] = {}
        for workspace_key, kind, stamp, backup_id, path in entries:
            if kind == "full":
                latest_full[workspace_key] = backup_id
            if backup_id in known_ids:
                continue
            counts = self.store.backup_counts(path)
            if counts is None:
                # Written before counts were kept beside each backup.
                try:
                    data = self.store.load_backup(path)
                except (IntegrationError, SecurityError) as e:
                    self._log.warning(
                        "Skipping backup %s in the read model: %s", backup_id, sanitize_for_log(e)
                    )
                    continue
                counts = {
                    "components": _change_count(data.get("components")),
                    "references": _change_count(data.get("references")),
                }
            rows.append(
                {
                    "workspace_key": workspace_key,
                    "backup_id": backup_id,
                    "kind": kind,
                    "created_at": datetime.strptime(stamp, BACKUP_TIMESTAMP_FORMAT)
                    .replace(tzinfo=timezone.utc)
                    .isoformat(),
                    "base_backup_id": latest_full.get(workspace_key) if kind == "delta" else None,
                    "component_count": counts["components"],
                    "reference_count": counts["references"],
                }
            )
        return rows, {entry[3] for entry in entries}

    def cleanup_old_backups(self, retention_days: int = DEFAULT_RETENTION_DAYS) -> None:
        """
        Removes expired full backups and the deltas that depend on them.

        A chain is only removed when a newer full backup exists, so the store
        always retains at least one restorable chain per workspace.
        """
        self._log.info("Running backup cleanup (retention: %d days)...", retention_days)
        self._audit.log("cleanup.run", retention_days=retention_days)

        cutoff = utc_now() - timedelta(days=retention_days)
        deleted_count = 0

        grouped: Dict[str, List[Tuple[datetime, str]]] = {}
        for timestamp, path in self._dated_backups():
            match = BACKUP_FILENAME.fullmatch(os.path.basename(path))
            if match is not None:
                grouped.setdefault(match.group("key"), []).append((timestamp, path))

        for files in grouped.values():
            # By position, as a restore reads a chain, so a delta stamped in its full
            # backup's second goes with it. The deltas go first: a stop in between
            # leaves a full backup without some deltas, never deltas without their full.
            starts = [i for i, (_, path) in enumerate(files) if self._is_full(path)]
            # Never touch the newest chain, whatever its age.
            for start, end in pairwise(starts):
                if files[start][0] >= cutoff:
                    continue
                for _, path in files[start + 1 : end] + [files[start]]:
                    self.store.delete_backup(path)
                    deleted_count += 1

        self._log.info("Backup cleanup completed. Deleted %d files.", deleted_count)
        self._audit.log("cleanup.complete", deleted_files=deleted_count)


def _change_count(collection: Any) -> int:
    """Items in a full backup's list, or upserts plus deletes in a delta's change set."""
    if is_json_array(collection):
        return len(collection)
    if is_json_object(collection):
        return len(collection.get("upsert") or []) + len(collection.get("delete") or [])
    return 0
