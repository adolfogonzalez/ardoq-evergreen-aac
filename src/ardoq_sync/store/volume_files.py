"""What the store writes to its volume besides whole JSON documents, and how the
volume is kept clean: the marker that stands for a record too long for a JSONL
line, a JSON array written one item at a time under a byte bound, and the sweep of
files a stopped process left behind."""

import json
import logging
import os
import shutil
import time
from typing import IO, Any, Callable, Dict, Iterable, List, Optional

from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

# What stands in a JSONL file for a record too long for its line: the record's
# identity keys and, under OVERSIZE_FIELD, the characters its line would have had.
OVERSIZE_FIELD: str = "_oversize_chars"
# The keys of a record that say which one it is; kept in its oversize marker.
_MARKER_KEYS = ("id", "Identifier", "identifier", "entrioID", "name", "source")
_MAX_MARKER_VALUE_CHARS: int = 1024

# The suffix of every temporary file the store writes before an atomic rename.
TEMP_SUFFIX: str = ".tmp"
# The folder name a stage transaction writes under until it is committed.
STAGING_PREFIX: str = ".staging-"
# Written into a staged batch's folder once every file of it is in place.
COMMIT_MARKER: str = "_COMMITTED"
# Older than any run, job or operator command that could still be writing.
ORPHAN_AGE_SECONDS: float = 24 * 60 * 60


class TooLarge(ValueError):
    """A document passed the byte bound it is written under."""


def oversize_marker(row: Any, size: int) -> Dict[str, Any]:
    """The marker written in place of ``row``, whose line would be ``size`` characters."""
    marker: Dict[str, Any] = {}
    if is_json_object(row):
        for key in _MARKER_KEYS:
            value = row.get(key)
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                marker[key] = value[:_MAX_MARKER_VALUE_CHARS] if isinstance(value, str) else value
    marker[OVERSIZE_FIELD] = size
    return marker


def write_json_array(
    handle: IO[str],
    items: Iterable[Any],
    max_bytes: int,
    prepare: Callable[[Any], Any],
) -> int:
    """Writes ``items`` to ``handle`` as one compact JSON array, each passed through
    ``prepare`` and serialised on its own, so the array is never held twice in
    memory. A value JSON cannot hold is written as its text. Raises TooLarge as soon
    as the bytes written pass ``max_bytes``, not after the whole of it has been
    written. Returns the bytes written."""
    written = handle.write("[")
    first = True
    for item in items:
        text = json.dumps(prepare(item), separators=(",", ":"), default=str)
        written += len(text.encode("utf-8")) + (0 if first else 1)
        if written + 1 > max_bytes:
            raise TooLarge(f"it would exceed the {max_bytes}-byte read limit")
        handle.write(text if first else "," + text)
        first = False
    handle.write("]")
    return written + 1


def _older_than(path: str, cutoff: float) -> bool:
    try:
        return os.lstat(path).st_mtime < cutoff
    except OSError:
        return False


def sweep_orphans(
    base: str,
    publish_dir: str,
    stage_dir: str,
    log: logging.Logger,
    now: Optional[float] = None,
) -> List[str]:
    """Removes what a process that was stopped mid-write left on the volume, once it
    is older than ORPHAN_AGE_SECONDS: temporary files in ``base`` and one level
    below it, a run's folder under ``publish_dir``, and under ``stage_dir`` an
    uncommitted transaction's folder and a batch folder renamed into place whose
    commit marker was never written, which no reader will ever load. Symlinks are
    never followed or removed. Returns the names removed; a failure is logged and
    the sweep goes on."""
    cutoff = (time.time() if now is None else now) - ORPHAN_AGE_SECONDS
    removed: List[str] = []

    def entries(folder: str) -> List[str]:
        try:
            return sorted(os.listdir(folder))
        except OSError:
            return []

    def remove(path: str, tree: bool) -> None:
        try:
            if tree:
                shutil.rmtree(path)
            else:
                os.remove(path)
            removed.append(os.path.relpath(path, base))
        except OSError as e:
            log.warning(
                "Could not remove the leftover '%s': %s",
                sanitize_for_log(os.path.basename(path)),
                sanitize_for_log(e),
            )

    folders = [base] + [
        os.path.join(base, name)
        for name in entries(base)
        if os.path.isdir(os.path.join(base, name)) and not os.path.islink(os.path.join(base, name))
    ]
    for folder in folders:
        for name in entries(folder):
            path = os.path.join(folder, name)
            if name.endswith(TEMP_SUFFIX) and os.path.isfile(path) and not os.path.islink(path):
                if _older_than(path, cutoff):
                    remove(path, tree=False)
    for folder, wanted in ((publish_dir, None), (stage_dir, STAGING_PREFIX)):
        if os.path.islink(folder):
            continue
        for name in entries(folder):
            path = os.path.join(folder, name)
            if (
                wanted is not None
                and not name.startswith(wanted)
                and os.path.lexists(os.path.join(path, COMMIT_MARKER))
            ):
                continue
            if os.path.isdir(path) and not os.path.islink(path) and _older_than(path, cutoff):
                remove(path, tree=True)
    return removed
