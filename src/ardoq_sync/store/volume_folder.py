"""The folder a store keeps its files in, and the ways a file is written there.

Every path is resolved inside the folder before it is opened, a file is written
beside its place and renamed into it, so that a reader never finds part of one,
and a file that is written once is created exclusively. ``DatabricksStore``
holds one ``VolumeFolder`` and hands it to each of its collaborators.
"""

import hashlib
import json
import logging
import os
import re
import tempfile
from typing import Any, Callable, Iterable, Optional

from ardoq_sync.store.volume_files import TEMP_SUFFIX, oversize_marker
from ardoq_sync.utils.exceptions import IntegrationError, SecurityError
from ardoq_sync.utils.security import sanitize_for_log

# A backup's ID is its filename without ".json", and the API bounds it at 128
# characters; this leaves room for "_backup_delta_" and the stamp.
MAX_NAME_LENGTH: int = 96
NAME_DIGEST_HEX: int = 16
_TOKEN = re.compile(r"^[a-z0-9_-]+$")
_NOT_TOKEN_CHARS = re.compile(r"[^a-z0-9_-]")
# The shape of a digested token; a name that already has it is digested too, so it
# can never equal another name's digested form.
_DIGESTED = re.compile(rf"-[0-9a-f]{{{NAME_DIGEST_HEX}}}$")
_HASH_CHUNK_BYTES: int = 1024 * 1024


def _token(value: str, exact: str) -> str:
    """``exact`` when it is already a storage token; otherwise a readable prefix of
    it and a SHA-256 digest of ``value``, so that tokens made from different
    values differ unless the digest collides."""
    if len(exact) <= MAX_NAME_LENGTH and _TOKEN.fullmatch(exact) and (not _DIGESTED.search(exact)):
        return exact
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:NAME_DIGEST_HEX]
    room = MAX_NAME_LENGTH - NAME_DIGEST_HEX - 1
    prefix = _NOT_TOKEN_CHARS.sub("_", exact.lower())[:room].strip("_-")
    return f"{prefix or 'unnamed'}-{digest}"


def safe_name(value: str) -> str:
    """Filename token for a codebase-defined name (folded to lowercase)."""
    folded = value.strip().lower()
    return _token(value, folded) if folded else "unnamed"


def workspace_key(workspace_id: str) -> str:
    """Case-preserving filename token for a workspace's backups and archives."""
    if not workspace_id:
        raise IntegrationError("A workspace ID is required.")
    return _token(workspace_id, workspace_id)


class VolumeFolder:
    """The base folder of a store, composed inside ``DatabricksStore``."""

    def __init__(self, base_path: str, log: logging.Logger) -> None:
        self.base_path = base_path
        self._base_real = os.path.realpath(base_path)
        self._log = log

    def resolve(self, path: str) -> str:
        """Resolves ``path`` and asserts it stays inside the DBFS base directory."""
        resolved = os.path.realpath(path)
        if resolved != self._base_real and not resolved.startswith(self._base_real + os.sep):
            raise SecurityError(f"Storage path traversal detected: '{path}' is outside DBFS base.")
        return resolved

    def ensure_dir(self, path: str) -> str:
        resolved = self.resolve(path)
        if not os.path.isdir(resolved):
            try:
                os.makedirs(resolved, mode=0o700, exist_ok=True)
            except OSError as e:
                self._log.error("Failed to create storage directory.", exc_info=True)
                raise IntegrationError("Storage access failed.") from e
        return resolved

    def restrict_permissions(self, path: str, mode: int) -> None:
        """Best effort: object-store mounts such as Unity Catalog volumes may lack chmod."""
        try:
            os.chmod(path, mode)
        except OSError as e:
            self._log.debug(
                "Storage does not support POSIX permissions for %s: %s",
                os.path.basename(path),
                sanitize_for_log(e),
            )

    def check_file_size(self, path: str, limit: int) -> None:
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        if size > limit:
            raise IntegrationError(
                f"{os.path.basename(path)} exceeds maximum allowed size ({limit} bytes)."
            )

    def file_digest(self, filepath: str) -> str:
        digest = hashlib.sha256()
        try:
            with open(self.resolve(filepath), "rb") as f:
                for chunk in iter(lambda: f.read(_HASH_CHUNK_BYTES), b""):
                    digest.update(chunk)
        except OSError as e:
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        return digest.hexdigest()

    def atomic_write_jsonl(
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
        resolved = self.resolve(path)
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
                self.restrict_permissions(temp_name, 0o600)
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

            if os.path.islink(path) or self.resolve(path) != resolved:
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
            self.cleanup_temp(temp_name)

    def cleanup_temp(self, temp_name: Optional[str]) -> None:
        if not temp_name:
            return
        try:
            os.remove(temp_name)
        except OSError:
            self._log.debug("Temporary file '%s' could not be removed.", temp_name)

    def atomic_replace(
        self,
        filepath: str,
        write: Callable[[Any], None],
        before_replace: Optional[Callable[[], None]] = None,
    ) -> None:
        """Writes a file through ``write`` to a temporary file beside it, then renames
        it into place, so a reader never finds part of it. ``before_replace`` is
        called once the temporary file is written, last before the rename: what
        it raises leaves the file as it was."""
        resolved = self.resolve(filepath)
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
                self.restrict_permissions(temp_name, 0o600)
                write(tf)
                tf.flush()
                os.fsync(tf.fileno())

            if os.path.islink(filepath) or self.resolve(filepath) != resolved:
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
            self.cleanup_temp(temp_name)

    def atomic_write(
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

        self.atomic_replace(filepath, write)

    def write_exclusive(self, path: str, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            self.remove_quietly(path)
            raise
        self.restrict_permissions(path, 0o400)

    def remove_quietly(self, path: str) -> None:
        # A volume without POSIX permissions refuses the chmod; the file is still
        # removed there.
        self.restrict_permissions(path, 0o600)
        try:
            os.remove(path)
        except OSError:
            self._log.debug("Could not remove '%s'.", os.path.basename(path))
