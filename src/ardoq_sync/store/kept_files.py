"""What a store keeps for good: signed evidence, workspace backups and archives.

Evidence and archives are created exclusively and left read-only; a backup is
written beside its counts, so that listing the backups never loads one.
``DatabricksStore`` holds one ``KeptFiles``.
"""

import glob
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from ardoq_sync.store.evidence import build_envelope
from ardoq_sync.store.volume_folder import VolumeFolder, safe_name, workspace_key
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import redact_sensitive_fields, sanitize_for_log

# A backup holds a whole workspace: 50 MiB of indented JSON was about 25,000
# components and references. Written compact, this holds several hundred thousand.
MAX_BACKUP_FILE_BYTES: int = 512 * 1024 * 1024
BACKUP_COUNTS_SUFFIX = ".counts.json"
BACKUPS_DIRNAME: str = "backups"
EVIDENCE_DIRNAME: str = "evidence"
# Evidence larger than this is not published to Unity Catalog; it stays on the volume.
MAX_PUBLISHED_EVIDENCE_BYTES: int = 16 * 1024 * 1024
_EVIDENCE_ID = re.compile(r"^([0-9]{8}T[0-9]{12}Z)_[0-9a-f]{12}$")
ARCHIVES_DIRNAME: str = "archives"
BACKUP_KINDS = ("full", "delta")
# <workspace key>_backup_<kind>_<stamp>.json. The key is matched greedily, so a key
# that itself contains "_backup_" still parses to the whole key.
BACKUP_STAMP_FORMAT = "%Y%m%dT%H%M%SZ"
BACKUP_FILENAME = re.compile(
    r"^(?P<key>.+)_backup_(?P<kind>full|delta)_(?P<stamp>[0-9]{8}T[0-9]{6}Z)\.json$"
)


def _counts_path(backup_path: str) -> str:
    return f"{backup_path[: -len('.json')]}{BACKUP_COUNTS_SUFFIX}"


class KeptFiles:
    """The evidence, backups and archives of a store, composed inside
    ``DatabricksStore``."""

    def __init__(self, folder: VolumeFolder, log: logging.Logger, audit: AuditLogger) -> None:
        self._folder = folder
        self._log = log
        self._audit = audit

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
        directory = self._folder.ensure_dir(
            os.path.join(self._folder.base_path, EVIDENCE_DIRNAME, safe_name(category))
        )
        filename = f"{created_at.strftime('%Y%m%dT%H%M%S%fZ')}_{envelope['sha256'][:12]}.json"
        path = self._folder.resolve(os.path.join(directory, filename))
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle, separators=(",", ":"), sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            self._folder.restrict_permissions(path, 0o400)
        except FileExistsError as e:
            raise IntegrationError("Evidence file already exists; refusing to overwrite.") from e
        except (OSError, TypeError, ValueError) as e:
            self._log.error(
                "Failed to write evidence '%s': %s",
                os.path.basename(path),
                sanitize_for_log(e),
            )
            # Remove the partial file; it would fail verification.
            self._folder.cleanup_temp(path if os.path.exists(path) else None)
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
        root = os.path.join(self._folder.base_path, EVIDENCE_DIRNAME)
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

    def latest_evidence(self, category: str) -> Optional[str]:
        """The newest evidence file of ``category``, or None when it has none.
        An evidence file's name starts with the time it was written, so the
        greatest name is the newest."""
        directory = os.path.join(self._folder.base_path, EVIDENCE_DIRNAME, safe_name(category))
        found = [
            path
            for path in glob.glob(os.path.join(glob.escape(directory), "*.json"))
            if _EVIDENCE_ID.fullmatch(os.path.splitext(os.path.basename(path))[0])
        ]
        return max(found, key=os.path.basename) if found else None

    def read_evidence(self, path: str) -> str:
        """An evidence file's text exactly as written; refuses files over the publish limit."""
        resolved = self._folder.resolve(path)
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

    def _backups_dir(self, priority: Optional[int]) -> str:
        """``backups/`` for the highest-priority environment (``None``), else
        ``backups/env-<priority>/``, so existing backups keep their place."""
        root = os.path.join(self._folder.base_path, BACKUPS_DIRNAME)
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
        backups_dir = self._folder.ensure_dir(self._backups_dir(priority))
        # Names carry seconds, so a backup is stamped after the workspace's newest one:
        # two in one second would otherwise overwrite one another, or order a delta
        # before the full backup it was computed from.
        stamp = datetime.now(timezone.utc).replace(microsecond=0)
        newest = self._newest_backup_time(workspace_id, priority)
        if newest is not None and stamp <= newest:
            stamp = newest + timedelta(seconds=1)
        timestamp = stamp.strftime(BACKUP_STAMP_FORMAT)
        filename = f"{workspace_key(workspace_id)}_backup_{backup_type}_{timestamp}.json"
        path = os.path.join(backups_dir, filename)

        self._folder.atomic_write(
            path, redact_sensitive_fields(data), max_bytes=MAX_BACKUP_FILE_BYTES, compact=True
        )
        if counts is not None:
            try:
                self._folder.atomic_write(_counts_path(path), counts, compact=True)
            except IntegrationError:
                # A backup is listed by its counts; one without them is not kept.
                self._folder.remove_quietly(self._folder.resolve(path))
                raise
        self._log.info("Saved workspace backup (%s) to %s", backup_type, path)
        return path

    def backup_counts(self, filepath: str) -> Optional[Dict[str, int]]:
        """The counts saved beside a backup, or None when there are none to trust."""
        resolved = self._folder.resolve(_counts_path(filepath))
        try:
            self._folder.check_file_size(resolved, 4096)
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

        key = workspace_key(workspace_id) if workspace_id else None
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
        resolved = self._folder.resolve(filepath)
        if not os.path.exists(resolved):
            raise IntegrationError(f"Backup file not found: {os.path.basename(filepath)}")

        self._folder.check_file_size(resolved, MAX_BACKUP_FILE_BYTES)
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
        resolved = self._folder.resolve(filepath)
        counts = self._folder.resolve(_counts_path(filepath))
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
        directory = self._folder.ensure_dir(
            os.path.join(self._folder.base_path, ARCHIVES_DIRNAME, safe_name(environment))
        )
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        base = os.path.join(directory, f"{workspace_key(workspace_id)}_{stamp}")
        archive_path = self._folder.resolve(base + ".json")
        ledger_path = self._folder.resolve(base + ".html")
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
                self._folder.write_exclusive(path, text)
                written.append(path)
        except (OSError, TypeError, ValueError) as e:
            for path in written:
                self._folder.remove_quietly(path)
            self._log.error(
                "Failed to write archive '%s': %s", os.path.basename(base), sanitize_for_log(e)
            )
            raise IntegrationError(f"Storage Error: {sanitize_for_log(e)}") from e
        self._log.info("Saved archive and ledger to %s", os.path.dirname(archive_path))
        return archive_path
