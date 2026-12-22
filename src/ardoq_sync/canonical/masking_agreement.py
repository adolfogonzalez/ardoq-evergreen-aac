"""Refuses a canonical job whose masking does not agree with the sync's (ADR 0061).

The job that runs on its own takes its masking from its environment, the sync
from its named values. The sync refuses its own runs where the two differ
(``ardoq_sync.masking.agreement``), which protects what it pushes and nothing
the job publishes; so the job checks too, before it refreshes a view:

- a job that masks reads what the sync recorded of its own masking
  (``ardoq_sync.store.masking_record``) and refuses unless the sync masks with
  the same key. A job masked by its environment alone would otherwise hide a
  production deployment's views;
- a job that does not mask, and finds a view masked, refuses unless it was told
  that the masking was taken away: the settings going missing from its
  environment is not a decision to show the real values.

A job in a deployment that never masked reads and writes nothing for this.
"""

from typing import Optional

from ardoq_sync.masking.views import (
    MASKING_REMOVED_SETTING,
    SECRET_KEY_SETTING,
    SECRET_SCOPE_SETTING,
    UNMASKED_GROUP_SETTING,
)
from ardoq_sync.store.masking_record import MaskingRecord, MaskingSetting
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.logging import AuditLogger

_VIEW_SETTINGS = f"{SECRET_SCOPE_SETTING}, {SECRET_KEY_SETTING} and {UNMASKED_GROUP_SETTING}"


class SyncMasking:
    """What the sync of this deployment masks, as a job on its own must find it."""

    def __init__(
        self, client: SqlWarehouseClient, record: Optional[Relation], removed: bool = False
    ) -> None:
        """``record`` is the table the sync writes its setting to, None where the
        job was not told the read model's schema; ``removed`` says the masking
        of this deployment was taken away on purpose."""
        self._audit = AuditLogger("SyncMasking")
        self._client = client
        self._record = record
        self._removed = removed

    def _refused(self, reason: str, message: str) -> ConfigurationError:
        self._audit.log("canonical.masking.refused", reason=reason)
        return ConfigurationError(message)

    def agree(self, own: MaskingSetting) -> None:
        """Raises ConfigurationError unless the sync masks its read model with
        the key this job masks its views with."""
        if self._record is None:
            raise self._refused(
                "no_read_schema",
                "This job masks its views and was not told the schema of the read model "
                "(UNITY_CATALOG_SCHEMA), where the sync records what it masks.",
            )
        recorded = MaskingRecord(self._client, self._record).read()
        if recorded is None:
            raise self._refused(
                "no_sync_record",
                "This job masks its views and what the sync masks cannot be read: run the "
                "sync once, which writes it down before it checks this job, then grant the "
                "job SELECT on the table (apply the Terraform again).",
            )
        if not recorded.masked:
            raise self._refused(
                "sync_unmasked",
                "This job masks its views and the sync of this deployment does not mask its "
                f"read model: give both the same {_VIEW_SETTINGS}, or take them from the job.",
            )
        if recorded != own:
            raise self._refused(
                "sync_key",
                "This job and the sync do not mask with the same key: one thing would be "
                f"shown under two pseudonyms. Give both the same {_VIEW_SETTINGS}.",
            )

    def confirm_removed(self) -> None:
        """Raises ConfigurationError unless this job was told that the masking
        of the views it finds masked was taken away."""
        if not self._removed:
            raise self._refused(
                "views_masked",
                "The Gold views are masked and this job is not set to mask them: set "
                f"{_VIEW_SETTINGS} as the sync holds them or, to show the real values, "
                f"set {MASKING_REMOVED_SETTING} to true.",
            )
