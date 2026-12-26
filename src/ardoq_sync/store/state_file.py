"""The sync state file and the record of the names of the masked trees.

The two are one collaborator because each vouches for the other: the state
keeps the count of the writes of the record (ADR 0061), and a record that is
gone, older or replaced is found by comparing the two. ``DatabricksStore``
holds one ``StateFile``.
"""

import hashlib
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Collection, Dict, Iterator, Mapping, Optional, Sequence, Tuple

from ardoq_sync.publish_target import STATE_KEY as PUBLISH_TARGET_STATE_KEY
from ardoq_sync.store.volume_folder import VolumeFolder
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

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
    # What the last push named each node: Ardoq still holds it under that name.
    "pushed_names",
)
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
    # Keyed by a node's ID, which a source may end in a credential's word.
    ("pushed_names", "*", "names"),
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


def _generation(value: object) -> Optional[int]:
    """``value`` as the count of the writes of the record of the names of the
    masked trees, or None for what is none."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


class StateFile:
    """The state of a store and the record beside it, composed inside
    ``DatabricksStore``."""

    def __init__(
        self, folder: VolumeFolder, state_file: str, log: logging.Logger, audit: AuditLogger
    ) -> None:
        self._folder = folder
        self.state_file = state_file
        self._log = log
        self._audit = audit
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
            "pushed_names",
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
        path = self._folder.resolve(self.state_file)
        try:
            self._folder.check_file_size(path, MAX_STATE_FILE_BYTES)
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
            source_path = self._folder.resolve(self.state_file)
            copy_raw = f"{self.state_file}.corrupt"
            if os.path.islink(copy_raw):
                raise OSError("Refusing to write corrupt state backup through a symlink.")
            copy_path = self._folder.resolve(copy_raw)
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
        self._folder.atomic_write(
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
        path = self._folder.resolve(self._masking_names_file())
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
        self._folder.atomic_replace(filepath, lambda handle: handle.write(text), checked)
        if self._folder.file_digest(filepath) != meant:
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
        path = self._folder.resolve(self._masking_names_file())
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
        if now > known and (now, self._folder.file_digest(path)) == self._names_tried:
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
            return self._folder.file_digest(self._masking_names_file()) != self._names_written[1]
        except IntegrationError:
            return True

    def reset_masking_names(self) -> int:
        """Removes the record of the names of the masked trees and the sync
        state's count of its writes, and returns that count: the next masked
        run starts a record as a first run does. A name that left its tree
        before is then known to nothing, and a text that still says it is
        sent as it is (Runbook 34). The file goes first: a reset that stops
        half way leaves a state that still refuses."""
        state = self.load_state()
        marker = max(self._names_marker or 0, self._names_generation or 0)
        path = self._folder.resolve(self._masking_names_file())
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

    def forget_sources(
        self,
        state: Dict[str, Any],
        sources: Collection[str],
        forget_alert_window: bool,
        workspace_ids: Optional[Collection[str]] = None,
    ) -> None:
        """Takes what ``sources`` last synced out of ``state`` and saves it;
        their catalogues are the caller's to reduce first. ``workspace_ids``
        are the IDs of the workspace that was restored, where one was: what
        the last push named a source's nodes in another workspace is what
        that one still holds, and is kept."""
        buffers = state.get("pending_buffers")
        # No push is known to have left its Bronze copy: a tree stage that
        # tells from it what is gone spares everything until it has. Nor is
        # what the last push named a node what a restored workspace holds:
        # nothing is renamed on the strength of it.
        copies, named = state.get("tree_copies"), state.get("pushed_names")
        for source in sorted(sources):
            if is_json_object(buffers):
                buffers.pop(source, None)
            if is_json_object(copies):
                for key in [key for key in copies if key.endswith(f"|{source}")]:
                    del copies[key]
            if is_json_object(named):
                for key in [
                    key
                    for key in named
                    if (workspace_ids is None and key.endswith(f"|{source}"))
                    or key in {f"{at}|{source}" for at in workspace_ids or ()}
                ]:
                    del named[key]
        if forget_alert_window:
            for key in ("last_run_timestamp", "last_processed_date", "processed_alert_ids"):
                state.pop(key, None)
        self.save_state(state)
        self._log.info(
            "Sync state reset for %s - their next run pushes everything again.",
            ", ".join(sorted(sources)),
        )
        self._audit.log("state.reset", sources=",".join(sorted(sources)))

    def kept_by_a_reset(self) -> Dict[str, Any]:
        """What a reset of the whole state keeps of it: stale items, deletes,
        orphan marks and archive records, and the mark of the publishing
        target that wrote it. A state that cannot be read keeps
        nothing but the count of the record of the names of the masked trees."""
        try:
            state = self.load_state()
        except IntegrationError:
            # A damaged file is what a reset is for; its copy is kept beside it.
            state = {}
            self._keep_names_marker()
        kept = {key: state[key] for key in _RESET_KEEPS if isinstance(state.get(key), dict)}
        if PUBLISH_TARGET_STATE_KEY in state:
            # Which publishing target wrote the state (ADR 0072): a reset
            # empties what a state records and never whose it is, or the
            # other target would go on from what is left of it.
            kept[PUBLISH_TARGET_STATE_KEY] = state[PUBLISH_TARGET_STATE_KEY]
        return kept

    def save_reset(self, kept: Dict[str, Any]) -> None:
        """Saves ``kept`` as the whole state, once the catalogues are reduced."""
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

    def _is_kept_archive(self, path: Any) -> bool:
        """True for an existing file inside the storage base. State is read back from
        storage, so a recorded path outside the base is never trusted."""
        if not isinstance(path, str):
            return False
        try:
            return os.path.isfile(self._folder.resolve(path))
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
