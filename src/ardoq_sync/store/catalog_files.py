"""The catalogues of a store: one JSONL file a source, streamed a line at a time.

A catalogue is read and written whole, staged beside its place and committed
by a rename (``store/stage_batches.py``), and the rows a run publishes to Unity
Catalog are written the same way under ``publish/<run>/``. ``DatabricksStore``
holds one ``CatalogFiles``.
"""

import glob
import json
import logging
import os
from typing import Any, Callable, Dict, Iterable, Iterator, Optional, Set

from ardoq_sync.store.stage_batches import StageBatches
from ardoq_sync.store.volume_files import oversize_marker
from ardoq_sync.store.volume_folder import VolumeFolder, safe_name
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import (
    redact_sensitive_fields,
    sanitize_dict_strings,
    sanitize_for_log,
)

# A catalog row is one item; a longer line is corrupt and must not be held in memory.
MAX_CATALOG_LINE_CHARS: int = 1024 * 1024
_READ_CHUNK_CHARS: int = 64 * 1024
PUBLISH_DIRNAME: str = "publish"
CATALOG_SUFFIX: str = "_catalog.jsonl"
_ITEM_ID_KEYS = ("id", "Identifier", "identifier", "entrioID", "name")


def _catalog_item_id(item: Dict[str, Any]) -> Optional[str]:
    for key in _ITEM_ID_KEYS:
        value = item.get(key)
        if value:
            return str(value)
    return None


class CatalogFiles:
    """The catalogues and publish files of a store, composed inside
    ``DatabricksStore``."""

    def __init__(self, folder: VolumeFolder, batches: StageBatches, log: logging.Logger) -> None:
        self._folder = folder
        self._batches = batches
        self._log = log

    def catalog_path(self, source_name: str) -> str:
        return os.path.join(self._folder.base_path, f"{safe_name(source_name)}{CATALOG_SUFFIX}")

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        """Reads a catalog line-by-line as JSONL to bound memory usage."""
        return self._stream_jsonl_path(self.catalog_path(source_name))

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]:
        """Streams a staged catalog when ``prefer_staged`` and present, else committed."""
        staged = self._batches.staged_catalog_path(self.catalog_path(source_name))
        return self._stream_jsonl_path(
            staged if (prefer_staged and os.path.exists(staged)) else self.catalog_path(source_name)
        )

    def _stream_jsonl_path(self, raw_path: str) -> Iterator[Dict[str, Any]]:
        path = self._folder.resolve(raw_path)
        if not os.path.exists(path):
            return

        try:
            with open(path, "r", encoding="utf-8") as f:
                while True:
                    line = f.readline(MAX_CATALOG_LINE_CHARS + 1)
                    if not line:
                        break
                    if len(line) > MAX_CATALOG_LINE_CHARS and not line.endswith("\n"):
                        self._skip_rest_of_line(f)
                        self._log.warning(
                            "Oversized JSONL line skipped in '%s'.", os.path.basename(path)
                        )
                        continue
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        yield sanitize_dict_strings(json.loads(line))
                    except json.JSONDecodeError:
                        self._log.warning(
                            "Invalid JSONL line skipped in '%s'.", os.path.basename(path)
                        )
        except OSError as e:
            self._log.error(
                "Error streaming catalog '%s': %s",
                os.path.basename(path),
                sanitize_for_log(e),
                exc_info=True,
            )
            raise IntegrationError("Storage access failed while streaming catalog.") from e

    @staticmethod
    def _skip_rest_of_line(handle: Any) -> None:
        """Consumes the remainder of an oversized line in bounded chunks."""
        while True:
            chunk = handle.readline(_READ_CHUNK_CHARS)
            if not chunk or chunk.endswith("\n"):
                return

    def save_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> None:
        """Writes a catalog line-by-line as JSONL via an atomic temp-file swap.

        An item whose line would pass MAX_CATALOG_LINE_CHARS, which ``stream_catalog``
        skips, is written as ``slim(item, size)`` instead, by default its
        ``oversize_marker``: left out, it would read as new on every run.
        """
        path = self.catalog_path(source_name)
        replaced = self._folder.atomic_write_jsonl(
            path,
            (redact_sensitive_fields(item) for item in catalog_items),
            max_line_chars=MAX_CATALOG_LINE_CHARS,
            oversize=slim or oversize_marker,
        )
        if replaced:
            self._log.warning(
                "%d item(s) too large for a catalog line were saved as markers in %s.",
                replaced,
                os.path.basename(path),
            )
        self._log.info("Saved JSONL catalog stream to %s", os.path.basename(path))

    def stage_catalog_stream(
        self,
        catalog_items: Iterable[Dict[str, Any]],
        source_name: str = "master",
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        return self._batches.stage_catalog_stream(
            self.catalog_path(source_name), catalog_items, MAX_CATALOG_LINE_CHARS, slim
        )

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        self._batches.commit_staged_catalog(self.catalog_path(source_name), replaced)

    def discard_staged_catalog(self, source_name: str) -> None:
        self._batches.discard_staged_catalog(self.catalog_path(source_name))

    def forget_source(self, source: str, markers: object) -> None:
        """Reduces the catalogue of ``source`` to the items ``markers`` still
        marks stale, or removes it where there are none, with what is staged
        for it."""
        path = self._folder.resolve(self.catalog_path(source))
        self._batches.discard_staged_catalog(path)
        if not os.path.exists(path):
            return
        if is_json_object(markers) and markers:
            kept = [
                item for item in self.stream_catalog(source) if _catalog_item_id(item) in markers
            ]
            self.save_catalog_stream(kept, source)
            return
        try:
            os.remove(path)
        except OSError as e:
            raise IntegrationError("Storage access failed while resetting sync state.") from e

    def keep_only_stale(self, stale_items: Dict[str, Any]) -> None:
        """Reduces each catalog to the items still marked stale; removes the others."""
        self._batches.discard_all_staged_catalogs()
        trimmed: Set[str] = set()
        for source, markers in stale_items.items():
            path = self._folder.resolve(self.catalog_path(source))
            if not is_json_object(markers) or not markers or not os.path.exists(path):
                continue
            self.save_catalog_stream(
                (item for item in self.stream_catalog(source) if _catalog_item_id(item) in markers),
                source,
            )
            trimmed.add(path)
        pattern = os.path.join(glob.escape(self._folder.base_path), f"*{CATALOG_SUFFIX}")
        for path in glob.glob(pattern):
            resolved = self._folder.resolve(path)
            if resolved in trimmed:
                continue
            try:
                os.remove(resolved)
            except OSError as e:
                self._log.error(
                    "Could not remove catalog '%s': %s",
                    os.path.basename(resolved),
                    sanitize_for_log(e),
                )
                raise IntegrationError("Storage access failed while resetting sync state.") from e

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        """Writes one source's publish rows as JSONL under publish/<run_id>/; returns the path."""
        # The unresolved path is returned: SQL warehouses read it by its /Volumes/ name.
        run_dir = os.path.join(self._folder.base_path, PUBLISH_DIRNAME, safe_name(run_id))
        self._folder.ensure_dir(run_dir)
        path = os.path.join(run_dir, f"{safe_name(source_name)}.jsonl")
        self._folder.atomic_write_jsonl(path, (redact_sensitive_fields(row) for row in rows))
        return path

    def remove_publish_batch(self, run_id: str) -> None:
        """Deletes a run's publish files. Failures are logged, not raised."""
        run_dir = self._folder.resolve(
            os.path.join(self._folder.base_path, PUBLISH_DIRNAME, safe_name(run_id))
        )
        if not os.path.isdir(run_dir):
            return
        try:
            for name in os.listdir(run_dir):
                os.remove(os.path.join(run_dir, name))
            os.rmdir(run_dir)
        except OSError as e:
            self._log.warning(
                "Could not remove publish files for run %s: %s",
                sanitize_for_log(run_id),
                sanitize_for_log(e),
            )
