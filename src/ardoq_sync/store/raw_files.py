"""What a store keeps as it was read: a source's raw copy, the last read of a
kind a source may be refused, and the files an operator takes away.

``DatabricksStore`` holds one ``RawFiles``.
"""

import contextlib
import json
import os
import re
import shutil
from datetime import datetime, timezone
from typing import Any, List, Optional

from ardoq_sync.store.volume_files import TooLarge, write_json_array
from ardoq_sync.store.volume_folder import VolumeFolder, safe_name
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

# How many files one source may have set aside in one second before the
# store gives up rather than look for a free name without end.
_SET_ASIDE_NAMES = 1000


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _copied_to_a_new_file(path: str, stem: str) -> str:
    """Copies ``path`` to the first of ``<stem>.json``, ``<stem>-2.json``, ...
    that does not exist, and returns that name. The file is created
    exclusively, so one that is there is never written over, by this process
    or by another that sets the same copy aside in the same second. A copy
    that fails part way leaves no file behind."""
    for number in range(1, _SET_ASIDE_NAMES + 1):
        aside = f"{stem}.json" if number == 1 else f"{stem}-{number}.json"
        try:
            target = open(aside, "xb")  # noqa: SIM115 - closed below, on every path
        except FileExistsError:
            continue
        try:
            with target, open(path, "rb") as source:
                shutil.copyfileobj(source, target)
                target.flush()
                os.fsync(target.fileno())
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(aside)
            raise
        return aside
    raise FileExistsError(f"no free name left for {os.path.basename(stem)}")


# Raw Bronze tree inventories read whole by drift and diagram generation (256 MiB).
MAX_RAW_SOURCE_BYTES: int = 256 * 1024 * 1024
# The folder of the last read of each kind a source may be refused, one file a
# kind, each within the limit of a source's raw copy.
CARRIED_KINDS_DIR = "carried_kinds"
_EXPORT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,120}")


def raw_item(item: Any) -> Any:
    """One record as Bronze holds it: a dataclass (a ResourceNode) as a mapping,
    and no credential-named value."""
    fields = getattr(item, "__dataclass_fields__", None)
    if fields is not None:
        item = {name: getattr(item, name) for name in fields}
    return redact_sensitive_fields(item)


class RawFiles:
    """The raw copies, carried kinds and exports of a store, composed inside
    ``DatabricksStore``."""

    def __init__(self, folder: VolumeFolder) -> None:
        self._folder = folder

    def write_source_raw(self, source_name: str, data: Any) -> None:
        """Writes the raw extraction (Bronze) payload to DBFS within the 256 MiB read
        limit. A list is written one item at a time, redacted as it goes, and the
        write stops as soon as it passes the limit; a value JSON cannot hold, such as
        a date in a record's fields, is written as its text."""
        path = os.path.join(self._folder.base_path, f"{safe_name(source_name)}_raw.json")
        if not is_json_array(data):
            self._folder.atomic_write(
                path, redact_sensitive_fields(data), max_bytes=MAX_RAW_SOURCE_BYTES, compact=True
            )
            return

        def write(handle: Any) -> None:
            try:
                write_json_array(handle, data, MAX_RAW_SOURCE_BYTES, raw_item)
            except TooLarge as e:
                raise IntegrationError(f"Refusing to write {os.path.basename(path)}: {e}.") from e

        self._folder.atomic_replace(path, write)

    def read_source_raw(self, source_name: str) -> Optional[List[Any]]:
        """The Bronze copy last written for ``source_name``, as it is held: with
        credential-named values replaced. None when there is none or it is not a
        list of records."""
        path = self._folder.resolve(
            os.path.join(self._folder.base_path, f"{safe_name(source_name)}_raw.json")
        )
        if not os.path.isfile(path):
            return None
        self._folder.check_file_size(path, MAX_RAW_SOURCE_BYTES)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                held: object = json.load(handle)
        except (OSError, ValueError) as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return list(held) if is_json_array(held) else None

    def _raw_path(self, source_name: str) -> str:
        return self._folder.resolve(
            os.path.join(self._folder.base_path, f"{safe_name(source_name)}_raw.json")
        )

    def holds_source_raw(self, source_name: str) -> bool:
        """Whether a Bronze copy is held for ``source_name``, whatever is in
        it: ``read_source_raw`` answers None both for no copy and for one that
        is not a list of records."""
        return os.path.isfile(self._raw_path(source_name))

    def set_source_raw_aside(self, source_name: str) -> Optional[str]:
        """Keeps the Bronze copy of ``source_name`` under another name, so that
        no copy is held for it any more, and returns that name; None where
        there was no copy. For a copy that cannot be read: nothing of it is
        lost, and the next copy written is the source's first."""
        path = self._raw_path(source_name)
        if not os.path.isfile(path):
            return None
        stamp = _utc_now().strftime("%Y%m%dT%H%M%SZ")
        stem = f"{path[: -len('.json')]}.set-aside-{stamp}"
        try:
            aside = _copied_to_a_new_file(path, stem)
            os.unlink(path)
        except OSError as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return os.path.basename(aside)

    def carried_kind_path(self, name: str) -> str:
        return os.path.join(self._folder.base_path, CARRIED_KINDS_DIR, f"{safe_name(name)}.json")

    def save_carried_kind(self, name: str, text: str) -> None:
        """Keeps ``text``, the last read of a kind of component a source may be
        refused (sync/unread_kinds.py), as it is given. It is not the run's state
        and is not passed through the redaction the state is: a field named for a
        credential holds a date or a count there, and a replaced value would be
        pushed in its place. The caller keeps the digest and checks it on reading."""
        if len(text.encode("utf-8")) > MAX_RAW_SOURCE_BYTES:
            raise IntegrationError(
                f"Refusing to keep a kind of {MAX_RAW_SOURCE_BYTES} bytes or more."
            )
        self._folder.ensure_dir(os.path.join(self._folder.base_path, CARRIED_KINDS_DIR))

        def write(handle: Any) -> None:
            handle.write(text)

        self._folder.atomic_replace(self.carried_kind_path(name), write)

    def load_carried_kind(self, name: str) -> Optional[str]:
        """The text kept under ``name``, or None when there is none."""
        path = self._folder.resolve(self.carried_kind_path(name))
        if not os.path.isfile(path):
            return None
        self._folder.check_file_size(path, MAX_RAW_SOURCE_BYTES)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read(MAX_RAW_SOURCE_BYTES + 1)
        except (OSError, ValueError) as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e

    def delete_carried_kind(self, name: str) -> None:
        """Removes the text kept under ``name``; one that is not there is no error."""
        path = self._folder.resolve(self.carried_kind_path(name))
        try:
            os.remove(path)
        except FileNotFoundError:
            return
        except OSError as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e

    def save_export(self, folder: str, filename: str, text: str) -> Optional[str]:
        """Writes ``text`` as a file an operator takes away, under ``folder`` of the
        store, and returns its path; None when a file of that name is there, which
        a name made from the content's hash means is the same export."""
        if not _EXPORT_NAME.fullmatch(filename):
            raise IntegrationError("An export file name holds only letters, digits, '.', '-'.")
        if len(text.encode("utf-8")) > MAX_RAW_SOURCE_BYTES:
            raise IntegrationError(
                f"Refusing to write an export of {MAX_RAW_SOURCE_BYTES} bytes or more."
            )
        directory = self._folder.ensure_dir(os.path.join(self._folder.base_path, safe_name(folder)))
        path = self._folder.resolve(os.path.join(directory, filename))
        if os.path.exists(path):
            return None

        def write(handle: Any) -> None:
            handle.write(text)

        self._folder.atomic_replace(path, write)
        return path
