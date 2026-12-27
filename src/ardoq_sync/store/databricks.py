"""The store of the sync: every file it keeps on the volume, behind one object.

``DatabricksStore`` is what callers hold. It keeps nothing itself: each family
of files is a collaborator with its own state, and the store passes each call
on to the one that owns it.

- ``VolumeFolder`` (``store/volume_folder.py``): paths inside the base folder,
  atomic and exclusive writes.
- ``StateFile`` (``store/state_file.py``): the sync state and the record of the
  names of the masked trees.
- ``CatalogFiles`` (``store/catalog_files.py``): catalogues and the rows a run
  publishes.
- ``StageBatches`` (``store/stage_batches.py``): staged catalogues and the
  batches of the canonical model.
- ``RawFiles`` (``store/raw_files.py``): raw copies, carried kinds and exports.
- ``KeptFiles`` (``store/kept_files.py``): evidence, backups and archives.

The two resets are the store's own: each reduces the catalogues and then
saves the state, which is work for two collaborators in that order.
"""

import logging
import os
from datetime import datetime
from typing import Any, Callable, Collection, Dict, Iterable, Iterator, List, Mapping, Optional

from ardoq_sync.publish_target import check_state
from ardoq_sync.store.catalog_files import PUBLISH_DIRNAME, CatalogFiles
from ardoq_sync.store.kept_files import KeptFiles
from ardoq_sync.store.raw_files import RawFiles
from ardoq_sync.store.stage_batches import STAGE_DIRNAME, StageBatches, StagedBatch
from ardoq_sync.store.state_file import StateFile
from ardoq_sync.store.volume_files import sweep_orphans
from ardoq_sync.store.volume_folder import VolumeFolder, safe_name, workspace_key
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger


class DatabricksStore:
    """Handles file I/O on DBFS with atomic writes and JSONL streaming."""

    def __init__(self, dbfs_base_path: str, state_file: str) -> None:
        self._log = logging.getLogger(f"{__name__}.DatabricksStore")
        self._audit = AuditLogger("DatabricksStore")
        if not dbfs_base_path:
            raise IntegrationError("DBFS base path is not configured.")
        self.dbfs_base_path = dbfs_base_path
        self.state_file = state_file
        self._folder = VolumeFolder(dbfs_base_path, self._log)
        self._state = StateFile(self._folder, state_file, self._log, self._audit)
        self._batches = StageBatches(
            dbfs_base_path,
            self._log,
            self._audit,
            self._folder.resolve,
            self._folder.ensure_dir,
            self._folder.atomic_write_jsonl,
        )
        self._catalogs = CatalogFiles(self._folder, self._batches, self._log)
        self._raw = RawFiles(self._folder)
        self._kept = KeptFiles(self._folder, self._log, self._audit)
        self._folder.ensure_dir(self.dbfs_base_path)

    @staticmethod
    def safe_name(value: str) -> str:
        """Filename token for a codebase-defined name (folded to lowercase)."""
        return safe_name(value)

    @staticmethod
    def workspace_key(workspace_id: str) -> str:
        """Case-preserving filename token for a workspace's backups and archives."""
        return workspace_key(workspace_id)

    # The batches handed to the canonical model's job (store/stage_batches.py).

    def begin_stage_run(self, batch_id: str) -> None:
        self._batches.begin_stage_run(batch_id)

    def commit_stage_run(self, batch_id: str) -> None:
        self._batches.commit_stage_run(batch_id)

    def abort_stage_run(self, batch_id: str) -> None:
        self._batches.abort_stage_run(batch_id)

    def write_stage_batch(self, batch_id: str, name: str, rows: Iterable[Any]) -> str:
        return self._batches.write_stage_batch(batch_id, name, rows)

    def list_stage_batches(self) -> List[StagedBatch]:
        return self._batches.list_stage_batches()

    def read_stage_batch(self, path: str) -> Iterator[Any]:
        return self._batches.read_stage_batch(path)

    def remove_stage_batch(self, path: str) -> None:
        self._batches.remove_stage_batch(path)

    # The sync state and the record of the names of the masked trees (store/state_file.py).

    def load_state(self) -> Dict[str, Any]:
        return self._state.load_state()

    def save_state(self, state: Dict[str, Any]) -> None:
        self._state.save_state(state)

    def load_masking_names(self) -> Dict[str, Any]:
        return self._state.load_masking_names()

    def save_masking_names(self, record: Mapping[str, Any]) -> None:
        self._state.save_masking_names(record)

    def reset_masking_names(self) -> int:
        return self._state.reset_masking_names()

    def mark_restore(self, workspace_id: str, started: bool) -> None:
        self._state.mark_restore(workspace_id, started)

    def has_archive(self, workspace_id: str, environment: str, legacy_environment: str) -> bool:
        return self._state.has_archive(workspace_id, environment, legacy_environment)

    def record_archives(
        self, workspace_id: str, paths: Dict[str, str], legacy_environment: str
    ) -> None:
        self._state.record_archives(workspace_id, paths, legacy_environment)

    # The catalogues and the rows a run publishes (store/catalog_files.py).

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        return self._catalogs.stream_catalog(source_name)

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]:
        return self._catalogs.stream_latest_catalog(source_name, prefer_staged=prefer_staged)

    def save_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> None:
        self._catalogs.save_catalog_stream(catalog_items, source_name, slim)

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        return self._catalogs.stage_catalog_stream(catalog_items, source_name, slim)

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        self._catalogs.commit_staged_catalog(source_name, replaced)

    def discard_staged_catalog(self, source_name: str) -> None:
        self._catalogs.discard_staged_catalog(source_name)

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        return self._catalogs.write_publish_batch(run_id, source_name, rows)

    def remove_publish_batch(self, run_id: str) -> None:
        self._catalogs.remove_publish_batch(run_id)

    # The resets: the catalogues first, then the state.

    def reset_sources(
        self,
        sources: Collection[str],
        forget_alert_window: bool = False,
        workspace_ids: Optional[Collection[str]] = None,
    ) -> None:
        """Forgets what ``sources`` last synced while keeping stale markers and other
        sources. ``workspace_ids`` are the IDs of the workspace a restore put back,
        where one did: the configured one, and the one its environment knows it by."""
        state = self._state.load_state()
        stale = state.get("stale_items")
        for source in sorted(sources):
            self._catalogs.forget_source(
                source, stale.get(source) if is_json_object(stale) else None
            )
        self._state.forget_sources(state, sources, forget_alert_window, workspace_ids)

    def reset_state(self) -> None:
        """Forgets what every source last synced while keeping stale items, deletes,
        orphan marks, and archive records."""
        kept = self._state.kept_by_a_reset()
        self._catalogs.keep_only_stale(kept.get("stale_items", {}))
        self._state.save_reset(kept)

    def require_state_of(self, settings: object) -> bool:
        """Whether the sync state is one the publishing target of ``settings``
        may go on from (``publish_target.check_state``): raises
        ``PublishingOffError`` where the other target wrote it, and answers
        False for a state nothing was written to yet."""
        return check_state(settings, self._state.load_state())

    def adopt_publish_target(self, state: Dict[str, Any]) -> None:
        """Starts the sync state over for a deployment that changed where it
        publishes (ADR 0072): every catalogue is emptied, so the next run finds
        every item new, and ``state`` is saved as the whole state. Nothing a
        run under the other target recorded is kept but what ``state`` holds."""
        self._catalogs.keep_only_stale({})
        self._state.save_reset(state)

    def kept_archives(self) -> object:
        """The record of the archives made, as a reset keeps it; None where
        there is none or the state cannot be read."""
        return self._state.kept_by_a_reset().get("archives")

    def sweep_orphans(self) -> List[str]:
        """Removes day-old leftover temp files, publish folders, uncommitted stages
        and staged batch folders that were never marked committed."""
        removed = sweep_orphans(
            self.dbfs_base_path,
            os.path.join(self.dbfs_base_path, PUBLISH_DIRNAME),
            os.path.join(self.dbfs_base_path, STAGE_DIRNAME),
            self._log,
        )
        if removed:
            self._log.info("Removed %d leftover file(s) and folder(s).", len(removed))
            self._audit.log("store.orphans.swept", removed=len(removed))
        return removed

    # Raw copies, carried kinds and exports (store/raw_files.py).

    def write_source_raw(self, source_name: str, data: Any) -> None:
        self._raw.write_source_raw(source_name, data)

    def read_source_raw(self, source_name: str) -> Optional[List[Any]]:
        return self._raw.read_source_raw(source_name)

    def holds_source_raw(self, source_name: str) -> bool:
        return self._raw.holds_source_raw(source_name)

    def set_source_raw_aside(self, source_name: str) -> Optional[str]:
        return self._raw.set_source_raw_aside(source_name)

    def save_carried_kind(self, name: str, text: str) -> None:
        self._raw.save_carried_kind(name, text)

    def load_carried_kind(self, name: str) -> Optional[str]:
        return self._raw.load_carried_kind(name)

    def delete_carried_kind(self, name: str) -> None:
        self._raw.delete_carried_kind(name)

    def save_export(self, folder: str, filename: str, text: str) -> Optional[str]:
        return self._raw.save_export(folder, filename, text)

    # Evidence, backups and archives (store/kept_files.py).

    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str:
        return self._kept.write_evidence(category, source, content, signing_key)

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        return self._kept.list_evidence(since)

    def latest_evidence(self, category: str) -> Optional[str]:
        return self._kept.latest_evidence(category)

    def read_evidence(self, path: str) -> str:
        return self._kept.read_evidence(path)

    def save_backup(
        self,
        workspace_id: str,
        data: Dict[str, Any],
        backup_type: str = "full",
        priority: Optional[int] = None,
        counts: Optional[Dict[str, int]] = None,
    ) -> str:
        return self._kept.save_backup(workspace_id, data, backup_type, priority, counts)

    def backup_counts(self, filepath: str) -> Optional[Dict[str, int]]:
        return self._kept.backup_counts(filepath)

    def list_backups(
        self, workspace_id: Optional[str] = None, priority: Optional[int] = None
    ) -> List[str]:
        return self._kept.list_backups(workspace_id, priority)

    def load_backup(self, filepath: str) -> Dict[str, Any]:
        return self._kept.load_backup(filepath)

    def delete_backup(self, filepath: str) -> None:
        self._kept.delete_backup(filepath)

    def save_archive(
        self,
        workspace_id: str,
        environment: str,
        archive: Dict[str, Any],
        ledger_html: str,
    ) -> str:
        return self._kept.save_archive(workspace_id, environment, archive, ledger_html)
