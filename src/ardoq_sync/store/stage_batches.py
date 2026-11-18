"""The records the sync hands to the canonical data model's job (ADR 0015).

A batch is one folder, ``canonical_stage/<batch_id>/``, of JSONL files. The sync
writes a run's files under ``.staging-<batch_id>/`` and commits them with one
rename, then marks the folder committed. The marker is what makes a batch
visible: on a volume where a rename copies a folder file by file, a reader would
otherwise find a batch with only some of its files and load it as whole.
"""

import contextlib
import glob
import json
import logging
import os
import re
import threading
from typing import Any, Callable, Iterable, Iterator, List, NamedTuple, Optional

from ardoq_sync.store.volume_files import (
    COMMIT_MARKER as COMMIT_MARKER,
)
from ardoq_sync.store.volume_files import (
    STAGING_PREFIX,
    TEMP_SUFFIX,
    oversize_marker,
)
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

# The job's file-arrival trigger watches this folder; files stay until it loads them.
STAGE_DIRNAME: str = "canonical_stage"
# A staged line is one source record; Bronze cuts a payload above 1 MiB, so this
# leaves room for its JSON escaping and bounds the memory one line can take.
MAX_STAGE_LINE_CHARS: int = 16 * 1024 * 1024
_STAGE_PART = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_STAGE_SUFFIX = ".jsonl"


class StagedBatch(NamedTuple):
    """One staged file: canonical_stage/<batch_id>/<name>.jsonl."""

    batch_id: str
    name: str
    path: str


def _valid_batch(batch_id: object) -> bool:
    return type(batch_id) is str and bool(_STAGE_PART.fullmatch(batch_id))


class StageBatches:
    """The staging area of a store, composed inside ``DatabricksStore``."""

    def __init__(
        self,
        dbfs_base_path: str,
        log: logging.Logger,
        audit: AuditLogger,
        resolve_within_base: Callable[[str], str],
        ensure_dir: Callable[[str], str],
        atomic_write_jsonl: Callable[..., int],
    ) -> None:
        self.dbfs_base_path = dbfs_base_path
        self._log = log
        self._audit = audit
        self._resolve_within_base = resolve_within_base
        self._ensure_dir = ensure_dir
        self._atomic_write_jsonl = atomic_write_jsonl
        # Guards the transaction below: a store is shared by the threads of a run.
        self._stage_lock = threading.RLock()
        self._active_stage_run: Optional[str] = None

    def _stage_root(self) -> str:
        return os.path.join(self.dbfs_base_path, STAGE_DIRNAME)

    def _stage_batch_dir(self, batch_id: str) -> str:
        with self._stage_lock:
            staging = self._active_stage_run == batch_id
        folder = f"{STAGING_PREFIX}{batch_id}" if staging else batch_id
        return os.path.join(self._stage_root(), folder)

    def begin_stage_run(self, batch_id: str) -> None:
        """Starts an atomic multi-file stage transaction for ``batch_id``."""
        if not _valid_batch(batch_id):
            raise IntegrationError(
                "A staged batch needs a batch ID of 1-128 letters, digits, '-' or '_'."
            )
        with self._stage_lock:
            self._active_stage_run = batch_id

    def _mark_committed(self, batch_dir: str) -> None:
        marker = os.path.join(batch_dir, COMMIT_MARKER)
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)

    def commit_stage_run(self, batch_id: str) -> None:
        """Publishes all files staged for ``batch_id`` at once: one rename of their
        folder, then the marker that makes the batch visible to its reader."""
        if not _valid_batch(batch_id):
            raise IntegrationError(
                "A staged batch needs a batch ID of 1-128 letters, digits, '-' or '_'."
            )
        raw_staging = os.path.join(self._stage_root(), f"{STAGING_PREFIX}{batch_id}")
        raw_final = os.path.join(self._stage_root(), batch_id)
        if os.path.islink(raw_staging) or os.path.islink(raw_final):
            self.abort_stage_run(batch_id)
            raise SecurityError("Refusing to commit a symbolic link in the staging folder.")
        staging_dir = self._resolve_within_base(raw_staging)
        final_dir = self._resolve_within_base(raw_final)
        try:
            if os.path.isdir(staging_dir):
                os.replace(staging_dir, final_dir)
                self._mark_committed(final_dir)
        except OSError as e:
            self.abort_stage_run(batch_id)
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        finally:
            with self._stage_lock:
                if self._active_stage_run == batch_id:
                    self._active_stage_run = None

    def abort_stage_run(self, batch_id: str) -> None:
        """Discards any uncommitted files of an interrupted stage transaction."""
        with self._stage_lock:
            if self._active_stage_run == batch_id:
                self._active_stage_run = None
        if not _valid_batch(batch_id):
            return
        raw_staging = os.path.join(self._stage_root(), f"{STAGING_PREFIX}{batch_id}")
        self._remove_uncommitted_dir(raw_staging, batch_id, require_unmarked=False)
        raw_final = os.path.join(self._stage_root(), batch_id)
        self._remove_uncommitted_dir(raw_final, batch_id, require_unmarked=True)

    def _remove_uncommitted_dir(self, raw_dir: str, batch_id: str, require_unmarked: bool) -> None:
        if os.path.islink(raw_dir):
            return
        target_dir = self._resolve_within_base(raw_dir)
        if not os.path.isdir(target_dir):
            return
        if require_unmarked and os.path.exists(os.path.join(target_dir, COMMIT_MARKER)):
            return
        try:
            for entry in os.listdir(target_dir):
                entry_path = os.path.join(target_dir, entry)
                if not os.path.islink(entry_path):
                    os.remove(entry_path)
            os.rmdir(target_dir)
        except OSError as e:
            self._log.warning(
                "Could not clean up aborted stage directory for %s: %s",
                sanitize_for_log(batch_id),
                sanitize_for_log(e),
            )

    def write_stage_batch(self, batch_id: str, name: str, rows: Iterable[Any]) -> str:
        """Writes ``rows`` as JSONL to canonical_stage/<batch_id>/<name>.jsonl, atomically,
        and returns the path. A value JSON cannot hold is written as its text.

        A row whose line would pass MAX_STAGE_LINE_CHARS is written as its
        ``oversize_marker``: ``read_stage_batch`` fails on such a line, so one record
        would stop its batch, and every later one, from ever being loaded.

        Both parts are 1-128 letters, digits, '-' or '_', so they name exactly one file
        inside the folder. The file stays until ``remove_stage_batch``. Written outside
        a stage transaction, the file is its own batch and is marked committed at once.
        """
        for part in (batch_id, name):
            if not _valid_batch(part):
                raise IntegrationError(
                    "A staged batch needs a batch ID and a name of 1-128 "
                    "letters, digits, '-' or '_'."
                )
        with self._stage_lock:
            in_transaction = self._active_stage_run == batch_id
        batch_dir = self._stage_batch_dir(batch_id)
        self._ensure_dir(batch_dir)
        write_path = os.path.join(batch_dir, f"{name}{_STAGE_SUFFIX}")
        replaced = self._atomic_write_jsonl(
            write_path,
            (redact_sensitive_fields(row) for row in rows),
            default=str,
            max_line_chars=MAX_STAGE_LINE_CHARS,
            oversize=oversize_marker,
        )
        if replaced:
            self._log.warning(
                "%d record(s) too large for a staged line were staged as markers in %s/%s.",
                replaced,
                sanitize_for_log(batch_id),
                sanitize_for_log(name),
            )
        if not in_transaction:
            try:
                self._mark_committed(self._resolve_within_base(batch_dir))
            except OSError as e:
                raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return os.path.join(self._stage_root(), batch_id, f"{name}{_STAGE_SUFFIX}")

    @staticmethod
    def _is_committed(batch_dir: str) -> bool:
        return os.path.exists(os.path.join(batch_dir, COMMIT_MARKER))

    def list_stage_batches(self) -> List[StagedBatch]:
        """Every staged file of a committed batch, by batch ID and then name. Temporary
        files of a write in progress, anything not named as ``write_stage_batch`` names
        files, and the files of a batch whose commit is not marked are left out.

        A batch folder without its marker is one whose commit is under way or one
        whose writer stopped between the rename and the marker. It is logged and
        audited each time, so a batch that will never load is seen, and
        ``sweep_orphans`` removes it once it is a day old."""
        root = self._stage_root()
        if not os.path.isdir(root):
            return []
        committed: dict[str, bool] = {}
        found: List[StagedBatch] = []
        for path in glob.glob(os.path.join(root, "*", f"*{_STAGE_SUFFIX}")):
            batch_dir = os.path.dirname(path)
            batch_id = os.path.basename(batch_dir)
            name = os.path.basename(path)[: -len(_STAGE_SUFFIX)]
            if not (_STAGE_PART.fullmatch(batch_id) and _STAGE_PART.fullmatch(name)):
                continue
            if batch_dir not in committed:
                committed[batch_dir] = self._is_committed(batch_dir)
            if committed[batch_dir]:
                found.append(StagedBatch(batch_id, name, path))
        for batch_dir in sorted(folder for folder, marked in committed.items() if not marked):
            batch_id = os.path.basename(batch_dir)
            self._log.warning(
                "Staged batch %s has no commit marker and is not loaded; it is removed "
                "once it is a day old.",
                sanitize_for_log(batch_id, 128),
            )
            self._audit.log("canonical.stage.unmarked_batch", batch_id=batch_id)
        return sorted(found)

    def _staged_path(self, path: str) -> str:
        resolved = self._resolve_within_base(path)
        root = os.path.realpath(self._stage_root())
        if not resolved.startswith(root + os.sep):
            raise SecurityError("A staged batch must be inside the staging folder.")
        return resolved

    def read_stage_batch(self, path: str) -> Iterator[Any]:
        """The values of a staged file, one per line, exactly as written.

        A line over MAX_STAGE_LINE_CHARS or one that is not JSON fails the read: these
        files are written only by ``write_stage_batch``, so either means corruption,
        and skipping the line would lose a record without a trace.
        """
        resolved = self._staged_path(path)
        name = os.path.basename(resolved)
        try:
            with open(resolved, "r", encoding="utf-8") as handle:
                number = 0
                while True:
                    line = handle.readline(MAX_STAGE_LINE_CHARS + 1)
                    if not line:
                        return
                    number += 1
                    if len(line) > MAX_STAGE_LINE_CHARS and not line.endswith("\n"):
                        raise IntegrationError(f"Staged batch '{name}' line {number} is too long.")
                    if not line.strip():
                        continue
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError as e:
                        raise IntegrationError(
                            f"Staged batch '{name}' line {number} is not JSON."
                        ) from e
        except OSError as e:
            self._log.error("Could not read staged batch '%s': %s", name, sanitize_for_log(e))
            raise IntegrationError("Storage access failed while reading a staged batch.") from e

    def remove_stage_batch(self, path: str) -> None:
        """Deletes a staged file, and its batch folder, with its marker, once no file
        of the batch is left. A failure is logged, not raised: the file is then loaded
        again, which the load makes harmless."""
        resolved = self._staged_path(path)
        try:
            os.remove(resolved)
            batch_dir = os.path.dirname(resolved)
            if set(os.listdir(batch_dir)) <= {COMMIT_MARKER}:
                marker = os.path.join(batch_dir, COMMIT_MARKER)
                if os.path.exists(marker):
                    os.remove(marker)
                os.rmdir(batch_dir)
        except OSError as e:
            self._log.warning(
                "Could not remove staged batch '%s': %s",
                os.path.basename(resolved),
                sanitize_for_log(e),
            )

    @staticmethod
    def staged_catalog_path(catalog_path: str) -> str:
        return os.path.join(
            os.path.dirname(catalog_path),
            f"{STAGING_PREFIX}{os.path.basename(catalog_path)}{TEMP_SUFFIX}",
        )

    def stage_catalog_stream(
        self,
        catalog_path: str,
        catalog_items: Iterable[Any],
        max_line_chars: int,
        slim: Optional[Callable[[Any, int], Any]] = None,
    ) -> int:
        staged_path = self.staged_catalog_path(catalog_path)
        return self._atomic_write_jsonl(
            staged_path,
            (redact_sensitive_fields(item) for item in catalog_items),
            max_line_chars=max_line_chars,
            oversize=slim or oversize_marker,
        )

    def commit_staged_catalog(self, catalog_path: str, replaced: int = 0) -> None:
        raw_staged = self.staged_catalog_path(catalog_path)
        if os.path.islink(raw_staged) or os.path.islink(catalog_path):
            self.discard_staged_catalog(catalog_path)
            raise SecurityError("Refusing to commit a symbolic link in catalog staging.")
        staged = self._resolve_within_base(raw_staged)
        target = self._resolve_within_base(catalog_path)
        if not os.path.isfile(staged):
            return
        try:
            os.replace(staged, target)
        except OSError as e:
            self._log.error(
                "Failed to commit staged catalog '%s': %s",
                os.path.basename(catalog_path),
                sanitize_for_log(e),
            )
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        if replaced:
            self._log.warning(
                "%d item(s) too large for a catalog line were saved as markers in %s.",
                replaced,
                os.path.basename(catalog_path),
            )
        self._log.info("Saved JSONL catalog stream to %s", os.path.basename(catalog_path))

    def discard_staged_catalog(self, catalog_path: str) -> None:
        raw_staged = self.staged_catalog_path(catalog_path)
        if os.path.islink(raw_staged):
            return
        try:
            staged = self._resolve_within_base(raw_staged)
            if os.path.exists(staged):
                os.remove(staged)
        except (OSError, SecurityError) as e:
            self._log.debug(
                "Could not remove staged catalog '%s': %s",
                os.path.basename(raw_staged),
                sanitize_for_log(e),
            )

    def discard_all_staged_catalogs(self) -> None:
        pattern = os.path.join(glob.escape(self.dbfs_base_path), f".staging-*{TEMP_SUFFIX}")
        for raw_staged in glob.glob(pattern):
            if not os.path.islink(raw_staged):
                with contextlib.suppress(OSError, SecurityError):
                    os.remove(self._resolve_within_base(raw_staged))
