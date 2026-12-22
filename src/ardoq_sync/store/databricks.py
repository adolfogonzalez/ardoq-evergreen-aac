import glob
import hashlib
import json
import logging
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.stage_batches import STAGE_DIRNAME as STAGE_DIRNAME
from ardoq_sync.store.stage_batches import StageBatches
from ardoq_sync.store.stage_batches import StagedBatch as StagedBatch
from ardoq_sync.store.volume_files import (
    TEMP_SUFFIX,
    TooLarge,
    oversize_marker,
    sweep_orphans,
    write_json_array,
)
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import (
    redact_sensitive_fields,
    sanitize_dict_strings,
    sanitize_for_log,
)

# Files read whole with json.load: state and backups. Writes are capped too, so a
# file the store could not read back is refused while the previous one is intact.
MAX_STATE_FILE_BYTES: int = 50 * 1024 * 1024
# The record of the names of the masked trees (ADR 0061): a file of its own
# beside the sync state, written without indentation. A reset of the state,
# of all of it or of a source, leaves it as it is: it holds digests under the
# masking key and pseudonyms, and a name that left a tree is known by it alone.
# Only ``reset_masking_names`` removes it.
MASKING_NAMES_FILE: str = "masking_departed_names.json"
# The file is ``{"generation": n, "names": {...}}``: each write counts one
# more, and the sync state keeps the count of the last write it saw under
# this key. A state that says a record was written, beside no file or one
# that counts less, is a record that was lost or put back from an older copy.
MASKING_NAMES_GENERATION_KEY: str = "masking_names_generation"
# What that key holds after a reset of a damaged state found the record
# unreadable too: no count, so that every masked push refuses until the
# operator puts the record back or resets it.
NAMES_MARKER_UNREADABLE: str = "unreadable"
_GENERATION = "generation"
_GENERATION_NAMES = "names"
# How the store writes the start of the record: its count comes first.
_GENERATION_LEAD = re.compile(rb'\{"generation":([0-9]{1,18}),')
# A full record (``masking.departed.MAX_ENTRIES``) is some 49 to 72 MiB.
MAX_MASKING_NAMES_BYTES: int = 128 * 1024 * 1024
# Raw Bronze tree inventories read whole by drift and diagram generation (256 MiB).
MAX_RAW_SOURCE_BYTES: int = 256 * 1024 * 1024
# The folder of the last read of each kind a source may be refused, one file a
# kind, each within the limit of a source's raw copy.
CARRIED_KINDS_DIR = "carried_kinds"
_EXPORT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,120}")
# A backup holds a whole workspace: 50 MiB of indented JSON was about 25,000
# components and references. Written compact, this holds several hundred thousand.
MAX_BACKUP_FILE_BYTES: int = 512 * 1024 * 1024
BACKUP_COUNTS_SUFFIX = ".counts.json"
# A catalog row is one item; a longer line is corrupt and must not be held in memory.
MAX_CATALOG_LINE_CHARS: int = 1024 * 1024
_READ_CHUNK_CHARS: int = 64 * 1024
BACKUPS_DIRNAME: str = "backups"
EVIDENCE_DIRNAME: str = "evidence"
# Evidence larger than this is not published to Unity Catalog; it stays on the volume.
MAX_PUBLISHED_EVIDENCE_BYTES: int = 16 * 1024 * 1024
_EVIDENCE_ID = re.compile(r"^([0-9]{8}T[0-9]{12}Z)_[0-9a-f]{12}$")
PUBLISH_DIRNAME: str = "publish"
ARCHIVES_DIRNAME: str = "archives"
CATALOG_SUFFIX: str = "_catalog.jsonl"
BACKUP_KINDS = ("full", "delta")
# <workspace key>_backup_<kind>_<stamp>.json. The key is matched greedily, so a key
# that itself contains "_backup_" still parses to the whole key.
BACKUP_STAMP_FORMAT = "%Y%m%dT%H%M%SZ"
BACKUP_FILENAME = re.compile(
    r"^(?P<key>.+)_backup_(?P<kind>full|delta)_(?P<stamp>[0-9]{8}T[0-9]{6}Z)\.json$"
)
# A backup's ID is its filename without ".json", and the API bounds it at 128
# characters; this leaves room for "_backup_delta_" and the stamp.
MAX_NAME_LENGTH: int = 96
NAME_DIGEST_HEX: int = 16
_TOKEN = re.compile(r"^[a-z0-9_-]+$")
_NOT_TOKEN_CHARS = re.compile(r"[^a-z0-9_-]")
# The shape of a digested token; a name that already has it is digested too, so it
# can never equal another name's digested form.
_DIGESTED = re.compile(rf"-[0-9a-f]{{{NAME_DIGEST_HEX}}}$")
# State that records what is leaving Ardoq, or what must outlive a reset, as opposed
# to what has been synced.
# State key for the workspaces a phased restore has started on and not finished:
# {workspace ID: when it started}.
RESTORES_STATE_KEY: str = "restores_in_progress"
_RESET_KEEPS = (
    "archives",
    "pending_deletes",
    "stale_items",
    "aligner_orphans",
    "aligner_withheld",
    # The last read of a kind a source cannot list: Ardoq still holds it.
    "unread_kinds",
)
_HASH_CHUNK_BYTES: int = 1024 * 1024
# Maps of the state whose keys are names the estate gives, of a component or
# of a kind of component, and never the name of a field: where each is, a "*"
# standing for every key. A name that ends in a credential's word ("edge-token",
# "AWS-SecretsManager-Secret") is not a field that holds one.
_NAME_KEYED_STATE = (
    ("aligner_orphans", "*"),
    ("unread_kinds", "*", "kinds"),
    ("unread_kinds", "*", "kinds", "*", "listed_gone"),
    ("tree_copies", "*", "gone"),
    ("tree_copies", "*", "deleted"),
)


def _maps_at(held: object, kept: object, path: Sequence[str]) -> Iterator[Tuple[Any, Any]]:
    """Each map ``path`` leads to in ``held``, with its copy in ``kept``."""
    if not is_json_object(held) or not is_json_object(kept):
        return
    if not path:
        yield held, kept
        return
    for key in list(held) if path[0] == "*" else [path[0]]:
        if key in held and key in kept:
            yield from _maps_at(held[key], kept[key], path[1:])


def redact_state(state: Mapping[str, Any]) -> Dict[str, Any]:
    """``state`` as it is saved: every credential-named value replaced, as
    anywhere else, except that in the maps keyed by a component's or a kind's
    name (``_NAME_KEYED_STATE``) the key is not read as a field's name. What
    such a key holds is still redacted inside, field by field."""
    kept: Dict[str, Any] = redact_sensitive_fields(dict(state))
    for path in _NAME_KEYED_STATE:
        for held, copy in _maps_at(state, kept, path):
            for name, value in held.items():
                copy[name] = redact_sensitive_fields(value)
    return kept


_ITEM_ID_KEYS = ("id", "Identifier", "identifier", "entrioID", "name")


def _generation(value: object) -> Optional[int]:
    """``value`` as the count of the writes of the record of the names of the
    masked trees, or None for what is none."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _catalog_item_id(item: Dict[str, Any]) -> Optional[str]:
    for key in _ITEM_ID_KEYS:
        value = item.get(key)
        if value:
            return str(value)
    return None


class DatabricksStore:
    """Handles file I/O on DBFS with atomic writes and JSONL streaming."""

    def __init__(self, dbfs_base_path: str, state_file: str) -> None:
        self._log = logging.getLogger(f"{__name__}.DatabricksStore")
        self._audit = AuditLogger("DatabricksStore")
        if not dbfs_base_path:
            raise IntegrationError("DBFS base path is not configured.")
        self.dbfs_base_path = dbfs_base_path
        self._base_real = os.path.realpath(dbfs_base_path)
        self.state_file = state_file
        # What this store knows of the record of the names of the masked
        # trees: the count the sync state last read said (None until a state
        # is read), a count in the state that is none, kept as it was found,
        # the count of the record's file (None until it is read), the count
        # and digest of the text this store last tried to write, which it may
        # find in the file after a write that failed, and those of the last
        # text it wrote, which the file must still hold.
        self._names_marker: Optional[int] = None
        self._names_marker_damaged = False
        self._names_marker_found: object = None
        self._names_generation: Optional[int] = None
        self._names_tried: Tuple[int, str] = (0, "")
        self._names_written: Optional[Tuple[int, str]] = None
        self._batches = StageBatches(
            dbfs_base_path,
            self._log,
            self._audit,
            self._resolve_within_base,
            self._ensure_dir,
            self._atomic_write_jsonl,
        )
        self._ensure_dir(self.dbfs_base_path)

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

    @staticmethod
    def _token(value: str, exact: str) -> str:
        """``exact`` when it is already a storage token; otherwise a readable prefix of
        it and a SHA-256 digest of ``value``, so that tokens made from different
        values differ unless the digest collides."""
        if (
            len(exact) <= MAX_NAME_LENGTH
            and _TOKEN.fullmatch(exact)
            and (not _DIGESTED.search(exact))
        ):
            return exact
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:NAME_DIGEST_HEX]
        room = MAX_NAME_LENGTH - NAME_DIGEST_HEX - 1
        prefix = _NOT_TOKEN_CHARS.sub("_", exact.lower())[:room].strip("_-")
        return f"{prefix or 'unnamed'}-{digest}"

    @staticmethod
    def safe_name(value: str) -> str:
        """Filename token for a codebase-defined name (folded to lowercase)."""
        folded = value.strip().lower()
        return DatabricksStore._token(value, folded) if folded else "unnamed"

    @staticmethod
    def workspace_key(workspace_id: str) -> str:
        """Case-preserving filename token for a workspace's backups and archives."""
        if not workspace_id:
            raise IntegrationError("A workspace ID is required.")
        return DatabricksStore._token(workspace_id, workspace_id)

    def _resolve_within_base(self, path: str) -> str:
        """Resolves ``path`` and asserts it stays inside the DBFS base directory."""
        resolved = os.path.realpath(path)
        if resolved != self._base_real and not resolved.startswith(self._base_real + os.sep):
            raise SecurityError(f"Storage path traversal detected: '{path}' is outside DBFS base.")
        return resolved

    def _ensure_dir(self, path: str) -> str:
        resolved = self._resolve_within_base(path)
        if not os.path.isdir(resolved):
            try:
                os.makedirs(resolved, mode=0o700, exist_ok=True)
            except OSError as e:
                self._log.error("Failed to create storage directory.", exc_info=True)
                raise IntegrationError("Storage access failed.") from e
        return resolved

    def _restrict_permissions(self, path: str, mode: int) -> None:
        """Best effort: object-store mounts such as Unity Catalog volumes may lack chmod."""
        try:
            os.chmod(path, mode)
        except OSError as e:
            self._log.debug(
                "Storage does not support POSIX permissions for %s: %s",
                os.path.basename(path),
                sanitize_for_log(e),
            )

    def _check_file_size(self, path: str, limit: Optional[int] = None) -> None:
        limit = MAX_STATE_FILE_BYTES if limit is None else limit
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        if size > limit:
            raise IntegrationError(
                f"{os.path.basename(path)} exceeds maximum allowed size ({limit} bytes)."
            )

    @staticmethod
    def _validate_state_shape(state: Dict[str, Any]) -> Dict[str, Any]:
        """Coerces the mutable containers the sync relies on back to their expected types."""
        for key in (
            "pending_buffers",
            "pending_deletes",
            "stale_items",
            "aligner_orphans",
            "aligner_withheld",
            "unread_kinds",
            "tree_copies",
        ):
            if not isinstance(state.get(key, {}), dict):
                state[key] = {}
        if not isinstance(state.get("processed_alert_ids", []), list):
            state["processed_alert_ids"] = []
        return state

    def load_state(self) -> Dict[str, Any]:
        # As save_state writes it: inside the base, a link out of it refused.
        # Only a file that is not there is no state: the state holds the count
        # of the writes of the record of the names of the masked trees, so a
        # file that cannot be looked at is an error, never an empty state.
        path = self._resolve_within_base(self.state_file)
        try:
            self._check_file_size(path)
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
        except FileNotFoundError:
            self._names_marker = max(self._names_marker or 0, 0)
            return {}
        except json.JSONDecodeError as e:
            raise self._corrupt_state("is not valid JSON") from e
        except OSError as e:
            self._log.error(
                "Failed to read sync state file: %s",
                sanitize_for_log(e),
                exc_info=True,
            )
            raise IntegrationError("Storage access failed while reading sync state.") from e

        if not is_json_object(raw):
            raise self._corrupt_state("is not a JSON object")
        self._read_names_marker(raw)
        return self._validate_state_shape(raw)

    def _read_names_marker(self, state: Mapping[str, Any]) -> None:
        self._names_marker = max(self._names_marker or 0, 0)
        if MASKING_NAMES_GENERATION_KEY not in state:
            return
        marker = _generation(state[MASKING_NAMES_GENERATION_KEY])
        if marker is None:
            self._names_marker_damaged = True
            self._names_marker_found = state[MASKING_NAMES_GENERATION_KEY]
        else:
            self._names_marker = max(self._names_marker, marker)

    def _with_names_marker(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """``state`` with the count of the writes of the record of the names
        of the masked trees: the highest this store read or wrote, whatever
        ``state`` says. A deployment that never wrote the record has none,
        and its state is as it would be without masking."""
        marker = max(self._names_marker or 0, self._names_generation or 0)
        stamped: object = marker
        if not self._names_marker_damaged and self._replaced_since_written():
            # Another process wrote the record over this run's, and the names
            # this run added are gone: the next run pushes nothing masked
            # until the operator puts the record back or resets it.
            self._log.error(
                "The record of the names of the masked trees is no longer the one this run "
                "wrote: another process wrote it since (Runbook 34)."
            )
            self._audit.log("ardoq.masking.withheld", reason="record_replaced")
            self._names_marker_damaged = True
            self._names_marker_found = NAMES_MARKER_UNREADABLE
        if self._names_marker_damaged:
            # A count that could not be read is kept: it still says that a
            # record was written.
            stamped = self._names_marker_found
        elif marker == 0:
            if MASKING_NAMES_GENERATION_KEY not in state:
                return state
            return {k: v for k, v in state.items() if k != MASKING_NAMES_GENERATION_KEY}
        return {**state, MASKING_NAMES_GENERATION_KEY: stamped}

    def _corrupt_state(self, problem: str) -> IntegrationError:
        """The error a damaged state file stops the run with, after keeping a copy.

        Starting from empty state would forget stale markers and queued deletions
        while the catalogues still remember their items, and the next save would
        overwrite the file for good. ``reset_state`` starts over deliberately.
        """
        try:
            source_path = self._resolve_within_base(self.state_file)
            copy_raw = f"{self.state_file}.corrupt"
            if os.path.islink(copy_raw):
                raise OSError("Refusing to write corrupt state backup through a symlink.")
            copy_path = self._resolve_within_base(copy_raw)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            with open(source_path, "rb") as src:
                payload = src.read(MAX_STATE_FILE_BYTES + 1)
            fd = os.open(copy_path, flags, 0o600)
            with os.fdopen(fd, "wb") as dst:
                dst.write(payload)
        except (OSError, SecurityError) as e:
            self._log.error("Could not keep a copy of the sync state: %s", sanitize_for_log(e))
        self._log.error("Sync state file %s; a copy is kept beside it.", problem)
        self._audit.log("state.corrupt", problem=problem)
        return IntegrationError(f"Sync state file {problem}; reset it to start over.")

    def save_state(self, state: Dict[str, Any]) -> None:
        self._atomic_write(
            self.state_file,
            redact_state(self._with_names_marker(state)),
            max_bytes=MAX_STATE_FILE_BYTES,
        )

    def _masking_names_file(self) -> str:
        return os.path.join(os.path.dirname(self.state_file), MASKING_NAMES_FILE)

    def _names_marker_now(self) -> int:
        """The count of the writes of the record of the names of the masked
        trees that the sync state holds. Raises ``IntegrationError`` where the
        state cannot say."""
        if self._names_marker is None:
            self.load_state()
        if self._names_marker_damaged:
            self._log.error(
                "The sync state's count of the writes of the record of the names of the "
                "masked trees is not a count."
            )
            raise IntegrationError(
                "The sync state does not say which record of the names of the masked trees "
                "was last written."
            )
        # What this store wrote itself counts as what the state saw.
        return max(self._names_marker or 0, self._names_generation or 0)

    def _read_masking_names(self) -> Optional[Tuple[int, Dict[str, Any]]]:
        """The count and the names of the record's file, or None where there
        is no file. Whatever else the file is, or whatever keeps it from
        being read, is an ``IntegrationError``: only a file that is not there
        is no record."""
        path = self._resolve_within_base(self._masking_names_file())
        try:
            with open(path, "r", encoding="utf-8") as f:
                if os.fstat(f.fileno()).st_size > MAX_MASKING_NAMES_BYTES:
                    raise IntegrationError(
                        f"{MASKING_NAMES_FILE} exceeds maximum allowed size "
                        f"({MAX_MASKING_NAMES_BYTES} bytes)."
                    )
                raw = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError, IntegrationError) as e:
            # RecursionError: JSON nested deeper than the parser goes, which
            # the sync never writes.
            self._log.error(
                "Failed to read the record of the names of the masked trees: %s",
                sanitize_for_log(e),
            )
            raise IntegrationError(
                "The record of the names of the masked trees could not be read."
            ) from e
        generation = _generation(raw.get(_GENERATION)) if is_json_object(raw) else None
        names: object = raw.get(_GENERATION_NAMES) if is_json_object(raw) else None
        if (
            not is_json_object(raw)
            or set(raw) != {_GENERATION, _GENERATION_NAMES}
            or not generation
            or not is_json_object(names)
        ):
            self._log.error("The record of the names of the masked trees is not one.")
            raise IntegrationError("The record of the names of the masked trees is not one.")
        return generation, names

    def load_masking_names(self) -> Dict[str, Any]:
        """The record of the names of the masked trees as it was last saved,
        empty where none ever was. One that cannot be read, that is not
        there while the sync state says one was written, or that was written
        before the one the state saw, is an error: the names that left their
        trees are in the record that is missing, and nothing says them
        again (Runbook 34)."""
        marker = self._names_marker_now()
        found = self._read_masking_names()
        if found is None:
            if marker > 0:
                self._log.error(
                    "The record of the names of the masked trees is gone: the sync state "
                    "saw its write number %d (Runbook 34).",
                    marker,
                )
                raise IntegrationError("The record of the names of the masked trees is gone.")
            self._names_generation = 0
            return {}
        generation, names = found
        if generation < marker:
            self._log.error(
                "The record of the names of the masked trees is an older one: it is write "
                "number %d and the sync state saw number %d (Runbook 34).",
                generation,
                marker,
            )
            raise IntegrationError(
                "The record of the names of the masked trees is older than the one last written."
            )
        self._names_generation = generation
        return names

    def save_masking_names(self, record: Mapping[str, Any]) -> None:
        """Replaces the record of the names of the masked trees with
        ``record``, as it is: it holds digests and pseudonyms, and no part of
        it is left out by its name. What the file then holds is read again
        and compared with what was meant; one that differs, or one too large
        to be read back, is an error. A store that has not read the record
        reads it first, and writes over none it could not read, nor one
        another process wrote since it was read, checked once the new text is
        written beside the file and last before it replaces it. That is
        found, not prevented: a volume offers no exclusive create or lock to
        hold between the check and the rename (ADR 0061), so a write of
        another process in that time is found by the next write or state
        save of the process whose text it replaced."""
        if self._names_generation is None:
            self.load_masking_names()
        known = max(self._names_generation or 0, self._names_marker or 0)
        generation = known + 1
        text = json.dumps(
            {_GENERATION: generation, _GENERATION_NAMES: record}, separators=(",", ":")
        )
        if len(text) > MAX_MASKING_NAMES_BYTES:
            raise IntegrationError(
                f"Refusing to write {MASKING_NAMES_FILE}: it would exceed the "
                f"{MAX_MASKING_NAMES_BYTES}-byte read limit."
            )
        # json.dumps writes ASCII only: a character is a byte.
        meant = hashlib.sha256(text.encode("ascii")).hexdigest()

        def checked() -> None:
            # Last before the rename, so that only the time between the two
            # is left for another process's write to be lost in.
            self._refuse_a_newer_record(known)
            self._names_tried = (generation, meant)

        filepath = self._masking_names_file()
        self._atomic_replace(filepath, lambda handle: handle.write(text), checked)
        if self._file_digest(filepath) != meant:
            self._log.error(
                "The record of the names of the masked trees is not what was written to it."
            )
            raise IntegrationError(
                "The record of the names of the masked trees was not written whole."
            )
        self._names_generation = generation
        self._names_written = (generation, meant)

    def _refuse_a_newer_record(self, known: int) -> None:
        """Raises ``IntegrationError`` where another process, such as a
        maintenance command run beside a sync, wrote the record's file since
        this store read or wrote it, and a write now would drop the names it
        added: the file counts more writes than ``known``, unless it holds the
        very text this store last tried to write, or it counts as many as
        this store's last write and holds another text. The count is read
        from the start of the file, where the store writes it, and from the
        whole file where something else wrote it."""
        path = self._resolve_within_base(self._masking_names_file())
        try:
            with open(path, "rb") as f:
                lead = f.read(64)
        except FileNotFoundError:
            return
        except OSError as e:
            self._log.error(
                "Failed to read the record of the names of the masked trees: %s",
                sanitize_for_log(e),
            )
            raise IntegrationError(
                "The record of the names of the masked trees could not be read."
            ) from e
        match = _GENERATION_LEAD.match(lead)
        if match is not None:
            now = int(match.group(1))
        else:
            found = self._read_masking_names()
            now = found[0] if found is not None else 0
        if now > known and (now, self._file_digest(path)) == self._names_tried:
            return
        if now > known or self._replaced_since_written():
            self._log.error(
                "The record of the names of the masked trees is write number %d and this "
                "run read or wrote number %d: another process wrote it since (Runbook 34).",
                now,
                known,
            )
            raise IntegrationError(
                "The record of the names of the masked trees was written by another process."
            )

    def _replaced_since_written(self) -> bool:
        """Whether the record's file no longer holds the text this store last
        wrote, though it may count as many writes, or is gone."""
        if self._names_written is None:
            return False
        try:
            return self._file_digest(self._masking_names_file()) != self._names_written[1]
        except IntegrationError:
            return True

    def _file_digest(self, filepath: str) -> str:
        digest = hashlib.sha256()
        try:
            with open(self._resolve_within_base(filepath), "rb") as f:
                for chunk in iter(lambda: f.read(_HASH_CHUNK_BYTES), b""):
                    digest.update(chunk)
        except OSError as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return digest.hexdigest()

    def reset_masking_names(self) -> int:
        """Removes the record of the names of the masked trees and the sync
        state's count of its writes, and returns that count: the next masked
        run starts a record as a first run does. A name that left its tree
        before is then known to nothing, and a text that still says it is
        sent as it is (Runbook 34). The file goes first: a reset that stops
        half way leaves a state that still refuses."""
        state = self.load_state()
        marker = max(self._names_marker or 0, self._names_generation or 0)
        path = self._resolve_within_base(self._masking_names_file())
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
        except OSError as e:
            raise IntegrationError(
                "Storage access failed while removing the record of the names of the masked trees."
            ) from e
        self._names_marker = 0
        self._names_marker_damaged = False
        self._names_generation = 0
        self._names_tried = (0, "")
        self._names_written = None
        self.save_state(state)
        self._log.warning(
            "The record of the names of the masked trees was removed (write number %d): "
            "a name that left its tree before is no longer known (Runbook 34).",
            marker,
        )
        return marker

    def mark_restore(self, workspace_id: str, started: bool) -> None:
        """Records, or with ``started`` False forgets, that a restore of
        ``workspace_id`` is part of the way through. The sync leaves such a
        workspace alone; a state reset forgets every mark."""
        state = self.load_state()
        marks = state.get(RESTORES_STATE_KEY)
        marks = dict(marks) if is_json_object(marks) else {}
        if started:
            marks[workspace_id] = datetime.now(timezone.utc).isoformat()
        elif marks.pop(workspace_id, None) is None:
            return
        state[RESTORES_STATE_KEY] = marks
        self.save_state(state)

    def reset_sources(self, sources: Collection[str], forget_alert_window: bool = False) -> None:
        """Forgets what ``sources`` last synced while keeping stale markers and other sources."""
        state = self.load_state()
        stale = state.get("stale_items")
        buffers = state.get("pending_buffers")
        held = state.get("tree_copies")
        copies: Dict[str, Any] = held if is_json_object(held) else {}
        for source in sorted(sources):
            markers = stale.get(source) if is_json_object(stale) else None
            path = self._resolve_within_base(self._catalog_path(source))
            self._batches.discard_staged_catalog(path)
            if os.path.exists(path):
                if is_json_object(markers) and markers:
                    kept = [
                        item
                        for item in self.stream_catalog(source)
                        if _catalog_item_id(item) in markers
                    ]
                    self.save_catalog_stream(kept, source)
                else:
                    try:
                        os.remove(path)
                    except OSError as e:
                        raise IntegrationError(
                            "Storage access failed while resetting sync state."
                        ) from e
            if is_json_object(buffers):
                buffers.pop(source, None)
            # No push is known to have left its Bronze copy: a tree stage that
            # tells from it what is gone spares everything until it has.
            for key in [key for key in copies if key.endswith(f"|{source}")]:
                del copies[key]
        if forget_alert_window:
            for key in ("last_run_timestamp", "last_processed_date", "processed_alert_ids"):
                state.pop(key, None)
        self.save_state(state)
        self._log.info(
            "Sync state reset for %s - their next run pushes everything again.",
            ", ".join(sorted(sources)),
        )
        self._audit.log("state.reset", sources=",".join(sorted(sources)))

    def reset_state(self) -> None:
        """Forgets what every source last synced while keeping stale items, deletes,
        orphan marks, and archive records."""
        try:
            state = self.load_state()
        except IntegrationError:
            # A damaged file is what a reset is for; its copy is kept beside it.
            state = {}
            self._keep_names_marker()
        kept = {key: state[key] for key in _RESET_KEEPS if isinstance(state.get(key), dict)}
        self._forget_synced_items(kept.get("stale_items", {}))
        self.save_state(kept)
        self._log.info("Sync state reset - next run will perform a full sync.")
        self._audit.log("state.reset")

    def _keep_names_marker(self) -> None:
        """Takes the count of the writes of the record of the names of the
        masked trees from the record's own file, for a state that can no
        longer say it: the state that replaces it still says that a record
        was written."""
        self._names_marker = max(self._names_marker or 0, 0)
        try:
            found = self._read_masking_names()
        except IntegrationError:
            # The file is there and cannot be read. The state that replaces
            # this one says so, and no masked push is made until the operator
            # puts the record back or resets it: a file deleted later would
            # otherwise read as a deployment that never wrote one.
            self._names_marker_damaged = True
            self._names_marker_found = NAMES_MARKER_UNREADABLE
            return
        if found is not None:
            self._names_marker = max(self._names_marker, found[0])

    def _forget_synced_items(self, stale_items: Dict[str, Any]) -> None:
        """Reduces each catalog to the items still marked stale; removes the others."""
        self._batches.discard_all_staged_catalogs()
        trimmed: Set[str] = set()
        for source, markers in stale_items.items():
            path = self._resolve_within_base(self._catalog_path(source))
            if not is_json_object(markers) or not markers or not os.path.exists(path):
                continue
            self.save_catalog_stream(
                (item for item in self.stream_catalog(source) if _catalog_item_id(item) in markers),
                source,
            )
            trimmed.add(path)
        pattern = os.path.join(glob.escape(self.dbfs_base_path), f"*{CATALOG_SUFFIX}")
        for path in glob.glob(pattern):
            resolved = self._resolve_within_base(path)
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

    def _catalog_path(self, source_name: str) -> str:
        return os.path.join(self.dbfs_base_path, f"{self.safe_name(source_name)}{CATALOG_SUFFIX}")

    def stream_catalog(self, source_name: str = "master") -> Iterator[Dict[str, Any]]:
        """Reads a catalog line-by-line as JSONL to bound memory usage."""
        return self._stream_jsonl_path(self._catalog_path(source_name))

    def stream_latest_catalog(
        self, source_name: str = "master", *, prefer_staged: bool = True
    ) -> Iterator[Dict[str, Any]]:
        """Streams a staged catalog when ``prefer_staged`` and present, else committed."""
        staged = self._batches.staged_catalog_path(self._catalog_path(source_name))
        return self._stream_jsonl_path(
            staged
            if (prefer_staged and os.path.exists(staged))
            else self._catalog_path(source_name)
        )

    def _stream_jsonl_path(self, raw_path: str) -> Iterator[Dict[str, Any]]:
        path = self._resolve_within_base(raw_path)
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
        path = self._catalog_path(source_name)
        replaced = self._atomic_write_jsonl(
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
            self._catalog_path(source_name), catalog_items, MAX_CATALOG_LINE_CHARS, slim
        )

    def commit_staged_catalog(self, source_name: str, replaced: int = 0) -> None:
        self._batches.commit_staged_catalog(self._catalog_path(source_name), replaced)

    def discard_staged_catalog(self, source_name: str) -> None:
        self._batches.discard_staged_catalog(self._catalog_path(source_name))

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        """Writes one source's publish rows as JSONL under publish/<run_id>/; returns the path."""
        # The unresolved path is returned: SQL warehouses read it by its /Volumes/ name.
        run_dir = os.path.join(self.dbfs_base_path, PUBLISH_DIRNAME, self.safe_name(run_id))
        self._ensure_dir(run_dir)
        path = os.path.join(run_dir, f"{self.safe_name(source_name)}.jsonl")
        self._atomic_write_jsonl(path, (redact_sensitive_fields(row) for row in rows))
        return path

    def remove_publish_batch(self, run_id: str) -> None:
        """Deletes a run's publish files. Failures are logged, not raised."""
        run_dir = self._resolve_within_base(
            os.path.join(self.dbfs_base_path, PUBLISH_DIRNAME, self.safe_name(run_id))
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

    def _atomic_write_jsonl(
        self,
        path: str,
        rows: Iterable[Any],
        default: Optional[Callable[[Any], Any]] = None,
        max_line_chars: Optional[int] = None,
        oversize: Callable[[Any, int], Any] = oversize_marker,
    ) -> int:
        """Writes ``rows`` one per line and returns how many were replaced: a row
        whose line, with its newline, would be longer than ``max_line_chars`` is
        written as ``oversize(row, size)``. A replacement that is itself too long
        fails the write."""
        resolved = self._resolve_within_base(path)
        temp_name: Optional[str] = None
        replaced = 0
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                dir=os.path.dirname(resolved),
                delete=False,
                encoding="utf-8",
                suffix=TEMP_SUFFIX,
            ) as tf:
                temp_name = tf.name
                self._restrict_permissions(temp_name, 0o600)
                for row in rows:
                    line = json.dumps(row, default=default) + "\n"
                    if max_line_chars is not None and len(line) > max_line_chars:
                        line = json.dumps(oversize(row, len(line)), default=default) + "\n"
                        if len(line) > max_line_chars:
                            raise ValueError("an oversize record's marker is too long")
                        replaced += 1
                    tf.write(line)
                tf.flush()
                os.fsync(tf.fileno())

            if os.path.islink(path) or self._resolve_within_base(path) != resolved:
                raise SecurityError("Refusing to replace a symbolic link or moved target.")
            os.replace(temp_name, resolved)
            temp_name = None
            return replaced
        except (OSError, TypeError, ValueError) as e:
            self._log.error(
                "Failed to save JSONL stream atomically to '%s': %s",
                path,
                sanitize_for_log(e),
            )
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        finally:
            self._cleanup_temp(temp_name)

    def _cleanup_temp(self, temp_name: Optional[str]) -> None:
        if not temp_name:
            return
        try:
            os.remove(temp_name)
        except OSError:
            self._log.debug("Temporary file '%s' could not be removed.", temp_name)

    def write_source_raw(self, source_name: str, data: Any) -> None:
        """Writes the raw extraction (Bronze) payload to DBFS within the 256 MiB read
        limit. A list is written one item at a time, redacted as it goes, and the
        write stops as soon as it passes the limit; a value JSON cannot hold, such as
        a date in a record's fields, is written as its text."""
        path = os.path.join(self.dbfs_base_path, f"{self.safe_name(source_name)}_raw.json")
        if not is_json_array(data):
            self._atomic_write(
                path, redact_sensitive_fields(data), max_bytes=MAX_RAW_SOURCE_BYTES, compact=True
            )
            return

        def write(handle: Any) -> None:
            try:
                write_json_array(handle, data, MAX_RAW_SOURCE_BYTES, self._raw_item)
            except TooLarge as e:
                raise IntegrationError(f"Refusing to write {os.path.basename(path)}: {e}.") from e

        self._atomic_replace(path, write)

    def read_source_raw(self, source_name: str) -> Optional[List[Any]]:
        """The Bronze copy last written for ``source_name``, as it is held: with
        credential-named values replaced. None when there is none or it is not a
        list of records."""
        path = self._resolve_within_base(
            os.path.join(self.dbfs_base_path, f"{self.safe_name(source_name)}_raw.json")
        )
        if not os.path.isfile(path):
            return None
        self._check_file_size(path, MAX_RAW_SOURCE_BYTES)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                held: object = json.load(handle)
        except (OSError, ValueError) as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return list(held) if is_json_array(held) else None

    def _carried_kind_path(self, name: str) -> str:
        return os.path.join(self.dbfs_base_path, CARRIED_KINDS_DIR, f"{self.safe_name(name)}.json")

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
        self._ensure_dir(os.path.join(self.dbfs_base_path, CARRIED_KINDS_DIR))

        def write(handle: Any) -> None:
            handle.write(text)

        self._atomic_replace(self._carried_kind_path(name), write)

    def load_carried_kind(self, name: str) -> Optional[str]:
        """The text kept under ``name``, or None when there is none."""
        path = self._resolve_within_base(self._carried_kind_path(name))
        if not os.path.isfile(path):
            return None
        self._check_file_size(path, MAX_RAW_SOURCE_BYTES)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                return handle.read(MAX_RAW_SOURCE_BYTES + 1)
        except (OSError, ValueError) as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e

    def delete_carried_kind(self, name: str) -> None:
        """Removes the text kept under ``name``; one that is not there is no error."""
        path = self._resolve_within_base(self._carried_kind_path(name))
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
        directory = self._ensure_dir(os.path.join(self.dbfs_base_path, self.safe_name(folder)))
        path = self._resolve_within_base(os.path.join(directory, filename))
        if os.path.exists(path):
            return None

        def write(handle: Any) -> None:
            handle.write(text)

        self._atomic_replace(path, write)
        return path

    @staticmethod
    def _raw_item(item: Any) -> Any:
        """One record as Bronze holds it: a dataclass (a ResourceNode) as a mapping,
        and no credential-named value."""
        fields = getattr(item, "__dataclass_fields__", None)
        if fields is not None:
            item = {name: getattr(item, name) for name in fields}
        return redact_sensitive_fields(item)

    def _atomic_replace(
        self,
        filepath: str,
        write: Callable[[Any], None],
        before_replace: Optional[Callable[[], None]] = None,
    ) -> None:
        """Writes a file through ``write`` to a temporary file beside it, then renames
        it into place, so a reader never finds part of it. ``before_replace`` is
        called once the temporary file is written, last before the rename: what
        it raises leaves the file as it was."""
        resolved = self._resolve_within_base(filepath)
        temp_name: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                dir=os.path.dirname(resolved),
                delete=False,
                encoding="utf-8",
                suffix=TEMP_SUFFIX,
            ) as tf:
                temp_name = tf.name
                self._restrict_permissions(temp_name, 0o600)
                write(tf)
                tf.flush()
                os.fsync(tf.fileno())

            if os.path.islink(filepath) or self._resolve_within_base(filepath) != resolved:
                raise SecurityError("Refusing to replace a symbolic link or moved target.")
            if before_replace is not None:
                before_replace()
            os.replace(temp_name, resolved)
            temp_name = None
        except (OSError, TypeError, ValueError) as e:
            self._log.error(
                "Failed to save file atomically to '%s': %s",
                resolved,
                sanitize_for_log(e),
            )
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        finally:
            self._cleanup_temp(temp_name)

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

    def write_evidence(
        self,
        category: str,
        source: str,
        content: Dict[str, Any],
        signing_key: Optional[str] = None,
    ) -> str:
        """
        Writes a signed evidence envelope to a new, read-only file and returns its path.

        The file is created with O_EXCL, so existing evidence is never overwritten;
        a name collision raises instead.
        """
        created_at = datetime.now(timezone.utc)
        envelope = build_envelope(category, source, content, created_at, signing_key)
        directory = self._ensure_dir(
            os.path.join(self.dbfs_base_path, EVIDENCE_DIRNAME, self.safe_name(category))
        )
        filename = f"{created_at.strftime('%Y%m%dT%H%M%S%fZ')}_{envelope['sha256'][:12]}.json"
        path = self._resolve_within_base(os.path.join(directory, filename))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle, separators=(",", ":"), sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            self._restrict_permissions(path, 0o400)
        except FileExistsError as e:
            raise IntegrationError("Evidence file already exists; refusing to overwrite.") from e
        except (OSError, TypeError, ValueError) as e:
            self._log.error(
                "Failed to write evidence '%s': %s",
                os.path.basename(path),
                sanitize_for_log(e),
            )
            # Remove the partial file; it would fail verification.
            self._cleanup_temp(path if os.path.exists(path) else None)
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        self._log.info("Wrote %s evidence to %s", sanitize_for_log(category, 32), filename)
        self._audit.log(
            "evidence.written",
            category=category,
            file=filename,
            signed=envelope["hmacSha256"] is not None,
        )
        return path

    def list_evidence(self, since: Optional[datetime] = None) -> List[str]:
        """Evidence files, oldest first; only those created at or after ``since`` if given."""
        root = os.path.join(self.dbfs_base_path, EVIDENCE_DIRNAME)
        found: List[Tuple[datetime, str]] = []
        for path in glob.glob(os.path.join(root, "*", "*.json")):
            match = _EVIDENCE_ID.fullmatch(os.path.splitext(os.path.basename(path))[0])
            if match is None:
                continue
            created_at = datetime.strptime(match.group(1), "%Y%m%dT%H%M%S%fZ").replace(
                tzinfo=timezone.utc
            )
            if since is None or created_at >= since:
                found.append((created_at, path))
        return [path for _, path in sorted(found)]

    def read_evidence(self, path: str) -> str:
        """An evidence file's text exactly as written; refuses files over the publish limit."""
        resolved = self._resolve_within_base(path)
        try:
            if os.path.getsize(resolved) > MAX_PUBLISHED_EVIDENCE_BYTES:
                raise IntegrationError(
                    f"Evidence {os.path.basename(resolved)} exceeds "
                    f"{MAX_PUBLISHED_EVIDENCE_BYTES} bytes."
                )
            with open(resolved, encoding="utf-8") as handle:
                return handle.read()
        except (OSError, UnicodeDecodeError) as e:
            raise IntegrationError(f"Could not read evidence: {sanitize_for_log(e)}") from e

    def _atomic_write(
        self,
        filepath: str,
        data: Any,
        max_bytes: Optional[int] = None,
        compact: bool = False,
    ) -> None:
        def write(handle: Any) -> None:
            if compact:
                json.dump(data, handle, separators=(",", ":"))
            else:
                json.dump(data, handle, indent=2)
            handle.flush()
            if max_bytes is not None and handle.tell() > max_bytes:
                raise IntegrationError(
                    f"Refusing to write {os.path.basename(filepath)}: it would exceed "
                    f"the {max_bytes}-byte read limit."
                )

        self._atomic_replace(filepath, write)

    def _backups_dir(self, priority: Optional[int]) -> str:
        """``backups/`` for the highest-priority environment (``None``), else
        ``backups/env-<priority>/``, so existing backups keep their place."""
        root = os.path.join(self.dbfs_base_path, BACKUPS_DIRNAME)
        if priority is None:
            return root
        if type(priority) is not int or priority < 1:
            raise IntegrationError("Backup environment priority must be a positive integer.")
        return os.path.join(root, f"env-{priority}")

    def save_backup(
        self,
        workspace_id: str,
        data: Dict[str, Any],
        backup_type: str = "full",
        priority: Optional[int] = None,
        counts: Optional[Dict[str, int]] = None,
    ) -> str:
        """Saves a workspace backup as a timestamped, compact JSON file in its
        environment's directory, and ``counts`` beside it, so listing the backups
        never loads one."""
        if backup_type not in BACKUP_KINDS:
            raise IntegrationError(f"Backup type must be one of {', '.join(BACKUP_KINDS)}.")
        backups_dir = self._ensure_dir(self._backups_dir(priority))
        # Names carry seconds, so a backup is stamped after the workspace's newest one:
        # two in one second would otherwise overwrite one another, or order a delta
        # before the full backup it was computed from.
        stamp = datetime.now(timezone.utc).replace(microsecond=0)
        newest = self._newest_backup_time(workspace_id, priority)
        if newest is not None and stamp <= newest:
            stamp = newest + timedelta(seconds=1)
        timestamp = stamp.strftime(BACKUP_STAMP_FORMAT)
        filename = f"{self.workspace_key(workspace_id)}_backup_{backup_type}_{timestamp}.json"
        path = os.path.join(backups_dir, filename)

        self._atomic_write(
            path, redact_sensitive_fields(data), max_bytes=MAX_BACKUP_FILE_BYTES, compact=True
        )
        if counts is not None:
            try:
                self._atomic_write(_counts_path(path), counts, compact=True)
            except IntegrationError:
                # A backup is listed by its counts; one without them is not kept.
                self._remove_quietly(self._resolve_within_base(path))
                raise
        self._log.info("Saved workspace backup (%s) to %s", backup_type, path)
        return path

    def backup_counts(self, filepath: str) -> Optional[Dict[str, int]]:
        """The counts saved beside a backup, or None when there are none to trust."""
        resolved = self._resolve_within_base(_counts_path(filepath))
        try:
            self._check_file_size(resolved, 4096)
            with open(resolved, "r", encoding="utf-8") as f:
                counts = json.load(f)
        except (OSError, ValueError, IntegrationError):
            return None
        if not is_json_object(counts):
            return None
        valid = {
            name: value
            for name, value in counts.items()
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0
        }
        return valid if set(valid) == {"components", "references"} else None

    def _newest_backup_time(self, workspace_id: str, priority: Optional[int]) -> Optional[datetime]:
        stamps = [
            datetime.strptime(match.group("stamp"), BACKUP_STAMP_FORMAT).replace(
                tzinfo=timezone.utc
            )
            for path in self.list_backups(workspace_id, priority)
            if (match := BACKUP_FILENAME.fullmatch(os.path.basename(path))) is not None
        ]
        return max(stamps, default=None)

    def list_backups(
        self, workspace_id: Optional[str] = None, priority: Optional[int] = None
    ) -> List[str]:
        """Lists one environment's backup files (newest first), optionally by workspace id.

        A workspace's files are those whose whole key is its key; a prefix match would
        also return the backups of a workspace whose ID merely starts with this one.
        """
        backups_dir = self._backups_dir(priority)
        if not os.path.isdir(backups_dir):
            return []

        key = self.workspace_key(workspace_id) if workspace_id else None
        try:
            entries = os.listdir(backups_dir)
        except OSError as e:
            self._log.error("Failed to list backups: %s", sanitize_for_log(e))
            return []

        files: List[str] = []
        for name in entries:
            match = BACKUP_FILENAME.fullmatch(name)
            if match is not None and (key is None or match.group("key") == key):
                files.append(os.path.join(backups_dir, name))
        files.sort(reverse=True)
        return files

    def load_backup(self, filepath: str) -> Dict[str, Any]:
        """Loads a specific backup file from inside the DBFS base directory."""
        resolved = self._resolve_within_base(filepath)
        if not os.path.exists(resolved):
            raise IntegrationError(f"Backup file not found: {os.path.basename(filepath)}")

        self._check_file_size(resolved, MAX_BACKUP_FILE_BYTES)
        try:
            with open(resolved, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            self._log.error(
                "Failed to load backup %s: %s",
                resolved,
                sanitize_for_log(e),
                exc_info=True,
            )
            raise IntegrationError(f"Failed to load backup: {sanitize_for_log(e)}") from e

        if not is_json_object(data):
            raise IntegrationError(f"Backup {os.path.basename(filepath)} is not a JSON object.")
        return data

    def delete_backup(self, filepath: str) -> None:
        """Deletes a backup file, then its counts, from inside the DBFS base directory.
        The counts go last, and only once the backup is gone: a backup that could
        not be deleted is still listed with them."""
        resolved = self._resolve_within_base(filepath)
        counts = self._resolve_within_base(_counts_path(filepath))
        if os.path.exists(resolved):
            try:
                os.remove(resolved)
                self._log.info("Deleted old backup: %s", os.path.basename(resolved))
            except OSError as e:
                self._log.error(
                    "Failed to delete backup %s: %s",
                    resolved,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                return
        if os.path.exists(counts):
            try:
                os.remove(counts)
            except OSError as e:
                self._log.warning("Could not delete backup counts: %s", sanitize_for_log(e))

    def save_archive(
        self,
        workspace_id: str,
        environment: str,
        archive: Dict[str, Any],
        ledger_html: str,
    ) -> str:
        """Writes an exclusive, read-only workspace archive and ledger under
        ``archives/<environment>/``, cleaning up both if either write fails."""
        directory = self._ensure_dir(
            os.path.join(self.dbfs_base_path, ARCHIVES_DIRNAME, self.safe_name(environment))
        )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        base = os.path.join(directory, f"{self.workspace_key(workspace_id)}_{stamp}")
        archive_path = self._resolve_within_base(base + ".json")
        ledger_path = self._resolve_within_base(base + ".html")
        written: List[str] = []
        try:
            archive_text = json.dumps(redact_sensitive_fields(archive), indent=2, sort_keys=True)
            if len(archive_text.encode("utf-8")) > MAX_BACKUP_FILE_BYTES:
                # Refused before anything is written: it could not be read back.
                raise ValueError(f"the archive would exceed {MAX_BACKUP_FILE_BYTES} bytes")
            for path, text in (
                (archive_path, archive_text),
                (ledger_path, ledger_html),
            ):
                self._write_exclusive(path, text)
                written.append(path)
        except (OSError, TypeError, ValueError) as e:
            for path in written:
                self._remove_quietly(path)
            self._log.error(
                "Failed to write archive '%s': %s", os.path.basename(base), sanitize_for_log(e)
            )
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        self._log.info("Saved archive and ledger to %s", os.path.dirname(archive_path))
        return archive_path

    def _write_exclusive(self, path: str, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            self._remove_quietly(path)
            raise
        self._restrict_permissions(path, 0o400)

    def _remove_quietly(self, path: str) -> None:
        # A volume without POSIX permissions refuses the chmod; the file is still
        # removed there.
        self._restrict_permissions(path, 0o600)
        try:
            os.remove(path)
        except OSError:
            self._log.debug("Could not remove '%s'.", os.path.basename(path))

    def _is_kept_archive(self, path: Any) -> bool:
        """True for an existing file inside the storage base. State is read back from
        storage, so a recorded path outside the base is never trusted."""
        if not isinstance(path, str):
            return False
        try:
            return os.path.isfile(self._resolve_within_base(path))
        except SecurityError:
            return False

    @staticmethod
    def _archive_entries(
        archives: Any, workspace_id: str, legacy_environment: str
    ) -> Dict[str, Any]:
        """``{environment: path}`` for one workspace; a path recorded before archives
        were kept per environment is a plain string, read as ``legacy_environment``'s."""
        current = archives.get(workspace_id) if is_json_object(archives) else None
        if isinstance(current, str):
            return {legacy_environment: current}
        return dict(current) if is_json_object(current) else {}

    def has_archive(self, workspace_id: str, environment: str, legacy_environment: str) -> bool:
        """True when state names a kept archive of the workspace taken in ``environment``."""
        entries = self._archive_entries(
            self.load_state().get("archives"), workspace_id, legacy_environment
        )
        return self._is_kept_archive(entries.get(environment))

    def record_archives(
        self, workspace_id: str, paths: Dict[str, str], legacy_environment: str
    ) -> None:
        """Merges ``{environment: archive path}`` into ``state["archives"][workspace_id]``.

        A legacy plain-string entry is kept as ``legacy_environment``'s. Paths that no
        longer exist, or lie outside the storage base, are dropped, so state names only
        archives that exist.
        """
        state = self.load_state()
        archives = state.get("archives")
        if not is_json_object(archives):
            archives = {}
        current = self._archive_entries(archives, workspace_id, legacy_environment)
        current.update(paths)
        archives[workspace_id] = {
            env: path for env, path in current.items() if self._is_kept_archive(path)
        }
        state["archives"] = archives
        self.save_state(state)


def _counts_path(backup_path: str) -> str:
    return f"{backup_path[: -len('.json')]}{BACKUP_COUNTS_SUFFIX}"
