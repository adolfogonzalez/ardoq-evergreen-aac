"""What each publisher of a masked deployment says of its masking, for the other
to check (ADR 0061).

The Gold views and the read model are masked by two processes with settings of
their own: the canonical job by its environment, the sync by its named values.
One masked and the other not would serve real values beside pseudonyms, and
two keys would give one thing two pseudonyms. So each writes down, each run,
whether it masks and the fingerprint of the key it masks with, never the key,
in one row of a table of its own schema: the sync in the read model's schema,
the canonical job in the Gold schema. The sync reads the job's row before it
pushes anything (``ardoq_sync.masking.agreement``), the job reads the sync's
before it refreshes a view (``ardoq_sync.canonical.gold_reconciliation``), and
each refuses a run that does not agree with the other.

A deployment that masks nothing writes and reads neither table.
"""

import logging
import re
from dataclasses import dataclass
from typing import Optional

from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.security import sanitize_for_log

TABLE_MASKING_RECORD = "masking_settings"
_FINGERPRINT = re.compile(r"^[0-9a-f]{16}$")
RECORD_CREATE = (
    "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (masked BOOLEAN NOT NULL, "
    "key_fingerprint STRING, recorded_at TIMESTAMP NOT NULL) COMMENT 'Whether the publisher "
    "of this schema masks its views, and the fingerprint of its masking key. Written by "
    "ardoq-sync each run; the other publisher of the deployment checks it.'"
)
RECORD_WRITE = (
    "INSERT OVERWRITE IDENTIFIER(:table) SELECT CAST(:masked AS BOOLEAN), "
    "NULLIF(:fingerprint, ''), current_timestamp()"
)
RECORD_READ = "SELECT masked, key_fingerprint FROM IDENTIFIER(:table) LIMIT 1"


@dataclass(frozen=True)
class MaskingSetting:
    """Whether a publisher masks its views, and the fingerprint of its key."""

    masked: bool
    key_fingerprint: Optional[str] = None


class MaskingRecord:
    """The one row of the table that holds a publisher's setting."""

    def __init__(self, client: SqlWarehouseClient, relation: Relation) -> None:
        self._log = logging.getLogger(f"{__name__}.MaskingRecord")
        self._client = client
        self._table = {"table": relation.quoted}
        self._created = False

    def write(self, setting: MaskingSetting) -> None:
        """Replaces the row. Raises as the warehouse does: a job that cannot say
        what it masks does not publish."""
        fingerprint = setting.key_fingerprint or ""
        if fingerprint and not _FINGERPRINT.fullmatch(fingerprint):
            raise IntegrationError("A masking key's fingerprint is 16 hexadecimal digits.")
        if not self._created:
            self._client.execute(RECORD_CREATE, self._table)
            self._created = True
        self._client.execute(
            RECORD_WRITE,
            {
                **self._table,
                "masked": "true" if setting.masked else "false",
                "fingerprint": fingerprint,
            },
        )

    def read(self) -> Optional[MaskingSetting]:
        """The row, or None when it cannot be read: the job has not run since it
        learnt to write it, or the reader has not been granted the table."""
        try:
            rows = self._client.execute(RECORD_READ, self._table)
        except (APIError, IntegrationError) as error:
            self._log.warning(
                "The masking record %s could not be read: %s",
                self._table["table"],
                sanitize_for_log(error),
            )
            return None
        if not rows or len(rows[0]) < 2:
            return None
        masked: object = rows[0][0]
        fingerprint: object = rows[0][1]
        return MaskingSetting(
            masked is True or str(masked).lower() == "true",
            fingerprint
            if isinstance(fingerprint, str) and _FINGERPRINT.fullmatch(fingerprint)
            else None,
        )
