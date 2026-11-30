"""Merge redirects shared by Task 5's facts (ADR 0015).

``redirects`` is ``m``: one row per ID a ``MERGE`` event retired that is still
``MERGED``, with the survivor Task 3 collapsed its chain to. A fact keeps the ID it
first named and resolves it through ``m`` to the entity it is now. ``TOUCHED`` is
every ID an event since the reconciliation watermark names, so only the facts that
name one are reconciled again.
"""

from ardoq_sync.canonical.identity_clustering import MERGE
from ardoq_sync.canonical.layout import MERGED


def redirects(history: str, canonical: str) -> str:
    """``m`` over ``history`` and ``canonical``: ``IDENTIFIER(:name)`` markers or
    quoted, validated names."""
    return (
        "SELECT h.retired_enterprise_id, c.surviving_enterprise_id FROM "  # noqa: S608
        f"(SELECT DISTINCT retired_enterprise_id FROM {history} WHERE event_type = '{MERGE}') h "
        f"JOIN {canonical} c ON c.enterprise_entity_id = h.retired_enterprise_id "
        f"AND c.record_status = '{MERGED}'"
    )


REDIRECTS = redirects("IDENTIFIER(:history)", "IDENTIFIER(:canonical)")
# Both IDs of every event since the watermark, plus the run being reconciled so an
# out-of-order replay below the watermark still reconciles its own merge events.
TOUCHED = (
    "SELECT retired_enterprise_id AS enterprise_entity_id FROM IDENTIFIER(:history) "
    "WHERE run_id >= :watermark OR run_id = :run_id UNION "
    "SELECT surviving_enterprise_id FROM IDENTIFIER(:history) "
    "WHERE run_id >= :watermark OR run_id = :run_id"
)
