"""The rows of the heavy Gold views, written once for each pass of Task 5 (ADR 0083).

A Gold view is a query over other Gold views, and a SQL warehouse plans the
whole stack again for each question a reader asks. A view named in the list a
``GoldReconciler`` is given (``ardoq_sync.canonical.stored_views``) has its
query run once, by the pass, into a table beside it, ``<view>__rows``, and the
view selects from that table. Its name, columns, comments and rows are those of
its query.

- **In order.** The views are written in the order they are refreshed, and the
  query of a later one reads the tables of the earlier ones, so the pass plans
  each part of the stack once too.
- **Whole or not at all.** One statement replaces a table and its rows. Until it
  has succeeded a reader is served the rows of the pass before.
- **Never as today's.** Each pass first writes down that it began, in the one
  row of ``stored_rows_newest``, and each stored row carries the pass that wrote
  it. A view whose rows are of another pass than that one, or of a run before
  the newest one loaded, says so in the words it has for what is not known
  (``StoredView.older``). A view without such words names the run of each row in
  a column of its own.
- **Not readable.** The tables hold the unmasked rows. No role is granted one:
  a reader needs SELECT on the view, which reads the table as its owner.
"""

import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.canonical.bronze_silver import batch_log_table, validate_run_id
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import Columns, column_list, create_table, quoted
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import (
    Relation,
    Semantics,
    UnityCatalogSemantics,
    checked_name,
    semantics_for,
)
from ardoq_sync.utils.exceptions import IntegrationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

# What the table of a view's stored rows adds to the view's name.
STORED_ROWS_SUFFIX = "__rows"
STORED_ROWS_NEWEST_TABLE = "stored_rows_newest"
# What every stored row carries of the pass that wrote it.
RUN_COLUMN = "_rows_run_id"
BEGAN_COLUMN = "_rows_began_at"
STORED_ROWS_NEWEST_COLUMNS: Columns = (("run_id", "STRING"), ("began_at", "TIMESTAMP"))
CREATE_STORED_ROWS_NEWEST = create_table(
    STORED_ROWS_NEWEST_COLUMNS, frozenset({"run_id", "began_at"})
)
# One row, whatever the table held: each pass takes the place of the one before.
STORED_ROWS_NEWEST_BEGIN = (
    f"INSERT OVERWRITE IDENTIFIER(:stored_rows_newest) ({column_list(STORED_ROWS_NEWEST_COLUMNS)}) "  # noqa: S608
    "SELECT CAST(:run_id AS STRING) AS run_id, CAST(:reconciled_at AS TIMESTAMP) AS began_at"
)
STORED_ROWS_NEWEST_SEMANTICS = semantics_for(
    "The pass of the canonical Gold task that began last: one row. A view whose stored rows "
    "are of an earlier one says so.",
    [name for name, _ in STORED_ROWS_NEWEST_COLUMNS],
    {
        "run_id": "The run the pass is of.",
        "began_at": "When the pass began, in UTC.",
    },
)
# How a column that can say it names the run its row is of.
ROWS_OLDER = "Rows of an older run"


@dataclass(frozen=True)
class StoredView:
    """A Gold view whose rows each pass writes down.

    ``older`` gives, for a column that says how sure its row is, what it says
    once the row is of an older pass; ``live`` gives, for a column that moves
    with the clock, how it is worked out when it is read. Both are SQL over
    ``r``, the stored row. A view that is not ``served`` keeps its own query
    for its readers: its rows are written for the views written after it.
    """

    name: str
    older: Mapping[str, str] = field(default_factory=dict[str, str])
    live: Mapping[str, str] = field(default_factory=dict[str, str])
    served: bool = True

    def __post_init__(self) -> None:
        for name in (self.name, *self.older, *self.live):
            checked_name(name)


def older_rows(row: str = "r") -> str:
    """The words for a row of an older pass, with the run it is of."""
    return f"concat('{ROWS_OLDER}: ', {row}.{RUN_COLUMN})"


class StoredRows:
    """Writes the rows of the views in ``views``, and says how each is served."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        catalog: str,
        schemas: CanonicalSchemas,
        views: Sequence[StoredView],
    ) -> None:
        self._client = client
        self._catalog = catalog
        self._schemas = schemas
        self._views = {view.name: view for view in views}
        if len(self._views) != len(views):
            raise ValueError("A stored view is named twice.")
        self._written: List[str] = []
        self._failure: Optional[IntegrationError] = None
        # What each row this pass writes carries of it, as SQL.
        self._stamp: Optional[str] = None
        self._log = logging.getLogger(f"{__name__}.StoredRows")
        self._audit = AuditLogger("StoredRows")

    @property
    def newest_table(self) -> str:
        return quoted(self._catalog, self._schemas.gold, STORED_ROWS_NEWEST_TABLE)

    @property
    def failure(self) -> Optional[IntegrationError]:
        """Why this pass could not write the rows of a view, if it could not."""
        return self._failure

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        relation = Relation(self._catalog, self._schemas.gold, STORED_ROWS_NEWEST_TABLE)
        return ((relation, CREATE_STORED_ROWS_NEWEST, STORED_ROWS_NEWEST_SEMANTICS),)

    def begin(self, run_id: str, reconciled_at: str) -> None:
        """Writes down that a pass began: from here on every stored row is of an
        older pass until this one has written it again."""
        self._written = []
        self._failure = None
        # Written out and not bound: up to Databricks Runtime 17.3 no parameter
        # may stand in a statement that creates a table. Each is of a form that
        # holds no quote: a run ID, and a time as Python writes one.
        run, began = validate_run_id(run_id), datetime.fromisoformat(reconciled_at).isoformat()
        self._stamp = f"'{run}' AS {RUN_COLUMN}, CAST('{began}' AS TIMESTAMP) AS {BEGAN_COLUMN}"
        self._client.execute(
            STORED_ROWS_NEWEST_BEGIN,
            {
                "stored_rows_newest": self.newest_table,
                "run_id": run_id,
                "reconciled_at": reconciled_at,
            },
        )

    def refresh(
        self, views: UnityCatalogSemantics, relation: Relation, body: str, semantics: Semantics
    ) -> None:
        """Writes the rows of ``relation`` when it is a stored view, and refreshes
        it after, so a view never reads a table that lacks one of its columns.

        Once a table could not be written the views after it keep the rows and
        the query they have: rows made of an older table would pass for new."""
        stored = self._views.get(relation.name)
        written = (
            stored is not None and self._failure is None and self._write(relation, body, semantics)
        )
        if stored is None or not stored.served:
            views.refresh_view(relation, body, semantics)
        elif written:
            views.refresh_view(
                relation,
                self._rows_of(relation, semantics),
                semantics,
                served=lambda query: self._served(stored, query, semantics),
            )

    def _write(self, relation: Relation, body: str, semantics: Semantics) -> bool:
        table = self._table(relation.name)
        for name in self._written:
            view = Relation(self._catalog, self._schemas.gold, name).quoted
            body = body.replace(view, self._table(name))
        if self._stamp is None:
            raise RuntimeError("Rows are stored by a pass that has begun.")
        # The names are declared and quoted; the values are those ``begin`` checked.
        statement = (
            f"CREATE OR REPLACE TABLE {table} COMMENT 'The rows of {relation.name}, "  # noqa: S608
            "written by ardoq-sync. Query the view instead.' AS "
            f"SELECT {_names(semantics, 'q')}, {self._stamp} FROM ({body}) q"
        )
        try:
            self._client.execute(statement)
        except IntegrationError as error:
            self._failure = error
            self._log.error(
                "Could not write the rows of %s; it and the stored views after it keep the "
                "rows of an older pass: %s",
                relation.quoted,
                sanitize_for_log(error),
            )
            self._audit.log(
                "canonical.stored_rows.failure",
                relation=relation.quoted,
                reason=type(error).__name__,
            )
            return False
        self._written.append(relation.name)
        return True

    def _table(self, view: str) -> str:
        return Relation(self._catalog, self._schemas.gold, view + STORED_ROWS_SUFFIX).quoted

    def _rows_of(self, relation: Relation, semantics: Semantics) -> str:
        """The stored rows with the pass each is of: what a masked deployment
        masks, so that a masked row too says which pass it is of."""
        return (
            f"SELECT {_names(semantics, 's')}, s.{RUN_COLUMN}, s.{BEGAN_COLUMN} "  # noqa: S608
            f"FROM {self._table(relation.name)} s"
        )

    def _served(self, stored: StoredView, query: str, semantics: Semantics) -> str:
        """What a reader is served of ``query``, the stored rows."""
        log = batch_log_table(self._catalog, self._schemas)
        columns: List[str] = []
        for name, _ in semantics.columns:
            value = stored.live.get(name, f"r.{name}")
            if name in stored.older:
                value = f"CASE WHEN r._older THEN {stored.older[name]} ELSE {value} END"
            columns.append(f"{value} AS {name}")
        if not stored.older:
            return f"SELECT {', '.join(columns)} FROM ({query}) r"  # noqa: S608
        # Another start and not only an earlier one: a clock that was set back
        # gives the newest pass a start before that of the pass it follows.
        return (
            f"SELECT {', '.join(columns)} FROM (SELECT w.*, "  # noqa: S608
            f"coalesce(w.{BEGAN_COLUMN} <> p.began_at, false) "
            f"OR coalesce(w.{RUN_COLUMN} < b.run_id, false) AS _older FROM ({query}) w "
            f"CROSS JOIN (SELECT max(began_at) AS began_at FROM {self.newest_table}) p "
            f"CROSS JOIN (SELECT max(_ingest_batch_id) AS run_id FROM {log}) b) r"
        )


def _names(semantics: Semantics, alias: str) -> str:
    return ", ".join(f"{alias}.{name}" for name, _ in semantics.columns)
