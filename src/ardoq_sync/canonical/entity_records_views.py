"""The records of each enterprise entity, as a Gold view (ADR 0086).

One row for each record its source still holds, with the entity it is and the
rule that said so, and the last batch the Gold task finished. The sync reads it
to publish one component for each entity. It compares the batch of the records
with the finished one: records of a later batch mean that the canonical tasks
stopped part way, and nothing is to be decided on them.

Statement text is built only from constants and validated names.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.canonical.gold_reconciliation import RECONCILIATION_LOG_TABLE
from ardoq_sync.canonical.identity_tables import XREF_TABLE
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import quoted, validated_names
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

VIEW_ENTITY_RECORDS_CURRENT = "vw_entity_records_current"
ENTITY_RECORDS_VIEWS: Tuple[str, ...] = (VIEW_ENTITY_RECORDS_CURRENT,)

ENTITY_RECORDS_COLUMNS: Tuple[str, ...] = (
    "enterprise_entity_id",
    "source_system",
    "source_record_id",
    "match_rule",
    "batch_id",
    "finished_batch_id",
    "finished_at",
)

_COMMENTS: Mapping[str, str] = {
    "enterprise_entity_id": (
        "The entity the record is now. Join to vw_canonical_entity_current on enterprise_entity_id."
    ),
    "source_system": "The source that holds the record.",
    "source_record_id": "The ID its source gives the record.",
    "match_rule": (
        "The rule that put the record in the entity, or SINGLETON where no other record is in it."
    ),
    "batch_id": "The newest batch that held the record.",
    "finished_batch_id": (
        "The last batch the Gold task finished, the same on every row; null before the first. "
        "A record of a later batch was matched by a run that did not finish."
    ),
    "finished_at": "When that batch was finished, in UTC, the same on every row.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_ENTITY_RECORDS_CURRENT: semantics_for(
        "Each record a source holds in its newest batch, with the enterprise entity it is and "
        "the rule that matched it. Records of one entity are one real thing. A record its "
        "source no longer holds is left out.",
        ENTITY_RECORDS_COLUMNS,
        _COMMENTS,
    ),
}


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Dict[str, str]:
    """The view's body."""
    catalog, schemas = validated_names(catalog, schemas)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    log = quoted(catalog, schemas.gold, RECONCILIATION_LOG_TABLE)
    return {
        VIEW_ENTITY_RECORDS_CURRENT: (
            "SELECT x.enterprise_entity_id, x.source_system, x.source_record_id, "  # noqa: S608
            "x.match_rule, x.last_seen_batch_id AS batch_id, "
            "f.finished_batch_id, f.finished_at "
            f"FROM {xref} x JOIN (SELECT source_system, max(last_seen_batch_id) AS newest "
            f"FROM {xref} GROUP BY source_system) n "
            "ON n.source_system = x.source_system AND n.newest = x.last_seen_batch_id "
            "CROSS JOIN (SELECT max(run_id) AS finished_batch_id, "
            f"max_by(reconciled_at, run_id) AS finished_at FROM {log}) f"
        )
    }


class EntityRecordsViews:
    """The view as a set of derived views the Gold task refreshes. It owns no
    table and records nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in ENTITY_RECORDS_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the view reads the crosswalk as it is."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the view says nothing of a batch that is audited."""
