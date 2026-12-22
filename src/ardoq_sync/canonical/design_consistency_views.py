"""The architects' designs against what runs, as a Gold view (ADR 0065).

The sync compares the Lucidchart designs with the running sources of each run and
adds every difference to the Lucidchart tree as a record. The view reads those
records from the cleansed Lucidchart table: each difference of the newest batch a
row, with its kind, what it is about and the dog-tag key the two sides are joined
on. A second view holds the record of the comparison itself, one row: how
whole it was, or that it failed, and the totals of each kind, so that a view of
differences without a row is never taken for agreement. Both kinds of record are
of a class that is matched to nothing and is outside the estate, so the views
read the cleansed rows themselves.

A cleansed row outlives its record until retention removes it, so the view reads
the source's newest batch only: a difference that was closed is in no later batch
and is not shown. A read that was held back stages nothing, so the newest batch
is the last whole read.

The view is refreshed with the other Gold views whatever the sync's feature
flags say; while the design workspace is off the sync stages no difference, and
it is empty. Statement text is built only from constants and validated names.
"""

from typing import Mapping, Tuple

from ardoq_sync.canonical import dog_tags
from ardoq_sync.canonical.classification import DESIGN_CONSISTENCY_TYPE, DESIGN_FINDING_TYPE
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.lucid_design_attributes import (
    COMPARISON_STATUS_FIELD,
    ELEMENTS_COMPARED_FIELD,
    FINDING_COUNTERPART_FIELD,
    FINDING_DETAIL_FIELD,
    FINDING_KIND_FIELD,
    FINDING_SUBJECT_FIELD,
    TOTAL_FIELDS,
)
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

VIEW_DESIGN_CONSISTENCY_CURRENT = "vw_design_consistency_current"
VIEW_DESIGN_COMPARISON_CURRENT = "vw_design_comparison_current"
DESIGN_CONSISTENCY_VIEWS: Tuple[str, ...] = (
    VIEW_DESIGN_CONSISTENCY_CURRENT,
    VIEW_DESIGN_COMPARISON_CURRENT,
)
# The name the cleansed table of the designs is made from.
CLEANSED_SOURCE = "lucidchart"

_FINDING_FIELDS: Tuple[str, ...] = (
    FINDING_KIND_FIELD,
    FINDING_SUBJECT_FIELD,
    FINDING_COUNTERPART_FIELD,
    FINDING_DETAIL_FIELD,
    COMPARISON_STATUS_FIELD,
)
VIEW_COLUMNS: Tuple[str, ...] = (
    "finding_source_record_id",
    "finding_name",
    *_FINDING_FIELDS,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_FIELD,
    "batch_id",
)
_COMMENTS: Mapping[str, str] = {
    "finding_source_record_id": (
        "The record ID of the difference in the cleansed Lucidchart table."
    ),
    "finding_name": "The name of the difference: its kind and what it is about.",
    FINDING_KIND_FIELD: (
        "Designed, not running; Running, not designed; Relationship designed, not running; "
        "or Relationship running, not designed."
    ),
    FINDING_SUBJECT_FIELD: (
        "What the difference is about: a dog-tag key, the first key of a relationship, or "
        "the name of a design element bound to a resource."
    ),
    FINDING_COUNTERPART_FIELD: (
        "The other side: the design elements or the running application that carry the "
        "key, the second key of a relationship, or the ID a design element is bound to."
    ),
    FINDING_DETAIL_FIELD: "One sentence saying what was found.",
    COMPARISON_STATUS_FIELD: (
        "Compared with every running source, or Compared in part when a running source "
        "of the run was not read whole, and then nothing is called not running, or when "
        "the read of the designs was held back, and then nothing is called not designed."
    ),
    DOG_TAG_APM_FIELD: "The application key (APMnnnnn) the two sides are joined on, or null.",
    DOG_TAG_TRMP_FIELD: "The product key (TRMPnnnnn) the two sides are joined on, or null.",
    "batch_id": "The run the row was read in: the newest batch of the Lucidchart source.",
}
_COUNT_FIELDS: Tuple[str, ...] = (ELEMENTS_COMPARED_FIELD, *TOTAL_FIELDS.values())
COMPARISON_COLUMNS: Tuple[str, ...] = (
    "comparison_source_record_id",
    COMPARISON_STATUS_FIELD,
    "comparison_summary",
    *_COUNT_FIELDS,
    "batch_id",
)
_COMPARISON_COMMENTS: Mapping[str, str] = {
    "comparison_source_record_id": (
        "The record ID of the comparison in the cleansed Lucidchart table."
    ),
    COMPARISON_STATUS_FIELD: (
        "Compared with every running source; Compared in part, when a running source of "
        "the run was not read whole and nothing is called not running, or the read of the "
        "designs was held back and nothing is called not designed, which the summary says; "
        "or Comparison failed, when no difference could be worked out and none is listed."
    ),
    "comparison_summary": (
        "The totals of each kind of difference, the running sources that were not read "
        "and the documents left out, as one line."
    ),
    ELEMENTS_COMPARED_FIELD: "How many design elements were compared; null when it failed.",
    **{
        name: f"How many differences of the kind {kind} there are in all, listed or "
        "not; null when the comparison failed."
        for kind, name in TOTAL_FIELDS.items()
    },
    "batch_id": "The run the row was read in: the newest batch of the Lucidchart source.",
}
VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_DESIGN_COMPARISON_CURRENT: semantics_for(
        "The comparison of the C4 designs in Lucidchart with what runs, in the newest batch "
        "of the Lucidchart source: one row saying how whole it was and how many differences "
        "of each kind it found in all. Read it before the view of the differences. No row "
        "means no comparison was made in that batch, never that the two agree. Metadata only.",
        COMPARISON_COLUMNS,
        _COMPARISON_COMMENTS,
    ),
    VIEW_DESIGN_CONSISTENCY_CURRENT: semantics_for(
        "Each difference between the C4 designs the architects keep in Lucidchart and what the "
        "running sources hold, in the newest batch of the Lucidchart source, once. At most "
        "500 differences of a kind are listed; the record of the comparison in Ardoq counts "
        "them all, as does vw_design_comparison_current, which also says whether a "
        "comparison was made: without its row, no row here does not mean agreement. Empty "
        "while the design workspace is off. Count differences as rows. Metadata only.",
        VIEW_COLUMNS,
        _COMMENTS,
    ),
}

_IS_FINDING = f"lower(coalesce(entity_type, '')) = '{DESIGN_FINDING_TYPE}'"
_IS_COMPARISON = f"lower(coalesce(entity_type, '')) = '{DESIGN_CONSISTENCY_TYPE}'"


def _count(name: str) -> str:
    """A count the record of the comparison carries, as a number or null."""
    return f"try_cast(get_json_object(attributes_json, '$.extra_fields.{name}') AS BIGINT)"


def _field(name: str) -> str:
    """A published field of a cleansed row, read from its extra fields as text."""
    return f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """Each view's body: the differences of the newest Lucidchart batch, and the
    record of the comparison that found them."""
    catalog, schemas = validated_names(catalog, schemas)
    table = clean_table(catalog, schemas, CLEANSED_SOURCE)
    latest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[CLEANSED_SOURCE]
    )
    fields = ", ".join(f"{_field(name)} AS {name}" for name in _FINDING_FIELDS)
    counts = ", ".join(f"{_count(name)} AS {name}" for name in _COUNT_FIELDS)
    keys = (
        f"{dog_tags.primary_sql(CLEANSED_SOURCE, dog_tags.APM)} AS {DOG_TAG_APM_FIELD}, "
        f"{dog_tags.primary_sql(CLEANSED_SOURCE, dog_tags.TRMP)} AS {DOG_TAG_TRMP_FIELD}"
    )
    return {
        VIEW_DESIGN_CONSISTENCY_CURRENT: (
            "SELECT source_record_id AS finding_source_record_id, "  # noqa: S608
            f"natural_name AS finding_name, {fields}, {keys}, _ingest_batch_id AS batch_id "
            f"FROM {table} WHERE _ingest_batch_id = {latest} AND {_IS_FINDING}"
        ),
        VIEW_DESIGN_COMPARISON_CURRENT: (
            "SELECT source_record_id AS comparison_source_record_id, "  # noqa: S608
            f"{_field(COMPARISON_STATUS_FIELD)} AS {COMPARISON_STATUS_FIELD}, "
            f"{_field(FINDING_DETAIL_FIELD)} AS comparison_summary, "
            f"{counts}, _ingest_batch_id AS batch_id "
            f"FROM {table} WHERE _ingest_batch_id = {latest} AND {_IS_COMPARISON}"
        ),
    }


class DesignConsistencyViews:
    """The view as a set of derived views Task 5 refreshes. It owns no table and
    records nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in DESIGN_CONSISTENCY_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the view reads the cleansed table as it is."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the view says nothing of a batch that is audited."""
