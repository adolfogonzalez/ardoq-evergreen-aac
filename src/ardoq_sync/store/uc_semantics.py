"""Unity Catalog semantics: comments, informational keys and metric views.

Readers, and Databricks Genie, learn what a table or view means from its comments,
how tables join from its informational keys, and which measures are governed from
its metric views. This module describes those objects and applies them cheaply and
idempotently:

- A view is refreshed with ``ALTER VIEW ... AS``, which keeps its grants but, like
  ``CREATE OR REPLACE VIEW``, leaves it without comments. A view is therefore
  refreshed only when the fingerprint of its body and comments, kept in the table
  property ``ardoq_sync.semantics_sha256``, differs from the one it holds; its
  comments are then set with ``COMMENT ON`` and the fingerprint last, so a view
  whose comments failed is refreshed again on the next run.
- A table keeps its comments, so they and its informational keys are applied when
  its fingerprint changes; a key ``information_schema.table_constraints`` already
  lists by name is not added again.
- A metric view (``WITH METRICS LANGUAGE YAML``) is refreshed the same way with
  ``ALTER VIEW ... AS $$yaml$$``; its comments live in its YAML.

Statement text holds only validated, backtick-quoted names, comment text checked
when it is declared, and hex fingerprints. Comments, keys and metric views
describe published data rather than being it, so failing to apply them is logged
and audited and never fails the publish; refreshing a view's body raises as before.

In a deployment whose read model is masked (ADR 0061) the publisher writes the
masked rows of each view into a table beside it, and the view serves those to
every reader outside one group (``ardoq_sync.masking.views``); the masking is
part of the fingerprint. ``materialise_masked`` writes the rows again once the
tables the views read have changed.
"""

import hashlib
import logging
import re
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

import yaml

from ardoq_sync.masking.views import MASKED_TABLE_SUFFIX, ViewMasking
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

SEMANTICS_PROPERTY = "ardoq_sync.semantics_sha256"
KEYS_PROPERTY = "ardoq_sync.keys_sha256"
MAX_COMMENT_LENGTH = 1000
# Metric view YAML version 1.1 (Databricks Runtime 17.2 and above); synonyms and
# display names need 17.3 and above.
METRIC_VIEW_VERSION = "1.1"
MAX_SYNONYMS = 10

# Comment text is a SQL string literal: no quote, backslash or control character.
_COMMENT = re.compile(rf"^[^'\\\x00-\x1f\x7f]{{1,{MAX_COMMENT_LENGTH}}}$")
_NAME_PART = re.compile(r"^[A-Za-z0-9_]{1,255}$")
_CONSTRAINT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,127}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
# A masked view's fingerprint starts with this mark, so that a publisher told
# to mask nothing learns, from the one read it makes of a view anyway, that it
# is about to take a view's masking away (ADR 0061).
MASKED_MARK = "m"
_VIEW_FINGERPRINT = re.compile(rf"^{MASKED_MARK}?[0-9a-f]{{64}}$")
# What a masked view holds when its comments failed: masked, and to be refreshed.
_MASKED_UNDESCRIBED = MASKED_MARK + "0" * 64

PROPERTY_READ = f"SHOW TBLPROPERTIES IDENTIFIER(:relation) ('{SEMANTICS_PROPERTY}')"
KEYS_PROPERTY_READ = f"SHOW TBLPROPERTIES IDENTIFIER(:relation) ('{KEYS_PROPERTY}')"
# The comment each column of a relation holds, so only a changed one is written:
# a statement a column, a relation of two hundred columns took two hundred
# round-trips whenever one of its comments changed.
COLUMN_COMMENTS_READ = (
    "SELECT column_name, comment FROM IDENTIFIER(:columns) "
    "WHERE table_schema = :schema AND table_name = :table"
)
CONSTRAINT_NAMES = (
    "SELECT constraint_name FROM IDENTIFIER(:constraints) "
    "WHERE table_schema = :schema AND table_name = :table "
    "AND constraint_type IN ('PRIMARY KEY', 'FOREIGN KEY')"
)
COLUMNS_READ = (
    "SELECT column_name FROM IDENTIFIER(:columns) "
    "WHERE table_schema = :schema AND table_name = :table_name"
)
ADD_COLUMNS_PREFIX = "ALTER TABLE IDENTIFIER(:table) ADD COLUMNS ("
SchemaColumns = Tuple[Tuple[str, str], ...]


def add_columns_statement(columns: SchemaColumns) -> str:
    """``ALTER TABLE`` statement adding ``columns`` from validated constant tuples."""
    for name, _ in columns:
        checked_name(name)
    return ADD_COLUMNS_PREFIX + ", ".join(f"{name} {kind}" for name, kind in columns) + ")"


def evolve_table(
    client: SqlWarehouseClient,
    catalog: str,
    schema: str,
    table: str,
    columns: SchemaColumns,
    *,
    log: Optional[logging.Logger] = None,
    audit: Optional[AuditLogger] = None,
    audit_event: str = "unity_catalog.schema.unreadable",
) -> Tuple[str, ...]:
    """Adds to ``catalog.schema.table`` each of ``columns`` it lacks, and returns their
    names. A table the information schema shows no column of is left alone, since
    what it lacks cannot be told, and that is logged and audited."""
    relation = Relation(catalog, schema, table)
    rows = client.execute(
        COLUMNS_READ,
        {
            "columns": relation.columns_view,
            "schema": schema,
            "table_name": table,
        },
    )
    present = {str(row[0]).lower() for row in rows if row and row[0] is not None}
    missing = tuple(column for column in columns if column[0].lower() not in present)
    if not present:
        (log or logging.getLogger(__name__)).error(
            "The information schema of %s shows no column of %s.%s; its columns were "
            "not checked. Grant the identity USE SCHEMA on it.",
            catalog,
            schema,
            table,
        )
        (audit or AuditLogger("UnityCatalogSemantics")).log(
            audit_event, catalog=catalog, schema=schema, table=table
        )
        return ()
    if not missing:
        return ()
    client.execute(add_columns_statement(missing), {"table": relation.quoted})
    return tuple(name for name, _ in missing)


def checked_comment(text: str) -> str:
    """``text`` when it can be a comment literal, else ValueError: declarations are
    constants, so a bad one is a defect caught by the tests."""
    if not _COMMENT.fullmatch(text):
        raise ValueError(f"Not a valid comment (no quotes or backslashes): {text[:60]!r}")
    return text


def checked_name(part: str) -> str:
    if not _NAME_PART.fullmatch(part):
        raise ValueError(f"Not a valid name part: {part!r}")
    return part


@dataclass(frozen=True)
class Relation:
    """A table or view, named by validated parts."""

    catalog: str
    schema: str
    name: str

    def __post_init__(self) -> None:
        for part in (self.catalog, self.schema, self.name):
            checked_name(part)

    @property
    def quoted(self) -> str:
        return f"`{self.catalog}`.`{self.schema}`.`{self.name}`"

    @property
    def constraints_view(self) -> str:
        return f"`{self.catalog}`.`information_schema`.`table_constraints`"

    @property
    def columns_view(self) -> str:
        return f"`{self.catalog}`.`information_schema`.`columns`"


@dataclass(frozen=True)
class Semantics:
    """A relation's comment and one comment per column, in column order."""

    comment: str
    columns: Tuple[Tuple[str, str], ...]

    def __post_init__(self) -> None:
        checked_comment(self.comment)
        for column, text in self.columns:
            checked_name(column)
            checked_comment(text)

    def key(self) -> str:
        return "\n".join([self.comment, *(f"{c}={t}" for c, t in self.columns)])


def semantics_for(comment: str, columns: Sequence[str], glossary: Mapping[str, str]) -> Semantics:
    """``Semantics`` with each column's comment from ``glossary``; KeyError names a
    column the glossary lacks, so every published column is described."""
    missing = [column for column in columns if column not in glossary]
    if missing:
        raise KeyError(f"No comment for column(s): {', '.join(missing)}")
    return Semantics(comment, tuple((column, glossary[column]) for column in columns))


def _check_constraint(name: str, columns: Sequence[str]) -> None:
    if not _CONSTRAINT_NAME.fullmatch(name):
        raise ValueError(f"Not a valid constraint name: {name!r}")
    if not columns:
        raise ValueError(f"Constraint {name} names no columns.")
    for column in columns:
        checked_name(column)


@dataclass(frozen=True)
class PrimaryKey:
    name: str
    columns: Tuple[str, ...]
    # The platform guarantees the key holds, so the optimizer may rely on it.
    rely: bool = True

    def __post_init__(self) -> None:
        _check_constraint(self.name, self.columns)

    def clause(self) -> str:
        option = "RELY" if self.rely else "NORELY"
        return f"PRIMARY KEY ({', '.join(self.columns)}) {option}"


@dataclass(frozen=True)
class ForeignKey:
    name: str
    columns: Tuple[str, ...]
    parent: Relation
    parent_columns: Tuple[str, ...]
    # NORELY unless every non-null value is certain to exist in the parent: with RELY
    # the optimizer may drop a join and return rows the parent does not hold.
    rely: bool = False

    def __post_init__(self) -> None:
        _check_constraint(self.name, (*self.columns, *self.parent_columns))
        if len(self.columns) != len(self.parent_columns):
            raise ValueError(f"Foreign key {self.name} pairs unequal column lists.")

    def clause(self) -> str:
        option = "RELY" if self.rely else "NORELY"
        return (
            f"FOREIGN KEY ({', '.join(self.columns)}) REFERENCES {self.parent.quoted} "
            f"({', '.join(self.parent_columns)}) NOT ENFORCED {option}"
        )


Key = Union[PrimaryKey, ForeignKey]


@dataclass(frozen=True)
class Dimension:
    """A metric view dimension; ``columns`` are the source columns ``expr`` reads."""

    name: str
    expr: str
    comment: str
    display_name: str
    columns: Tuple[str, ...]
    synonyms: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Measure:
    """A metric view measure; ``columns`` are the source columns ``expr`` reads, and
    ``measures`` the measures it composes with ``MEASURE()``."""

    name: str
    expr: str
    comment: str
    display_name: str
    columns: Tuple[str, ...] = ()
    measures: Tuple[str, ...] = ()
    synonyms: Tuple[str, ...] = ()


@dataclass(frozen=True)
class MetricView:
    """A governed Unity Catalog metric view over one source relation."""

    name: str
    comment: str
    source: Relation
    dimensions: Tuple[Dimension, ...]
    measures: Tuple[Measure, ...]
    filter: Optional[str] = None
    filter_columns: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        checked_name(self.name)
        checked_comment(self.comment)
        names = [d.name for d in self.dimensions] + [m.name for m in self.measures]
        if len(names) != len(set(names)):
            raise ValueError(f"Metric view {self.name} names a dimension or measure twice.")
        for field in self.fields():
            checked_name(field.name)
            checked_comment(field.comment)
            checked_comment(field.display_name)
            if len(field.synonyms) > MAX_SYNONYMS:
                raise ValueError(f"{self.name}.{field.name} has more than {MAX_SYNONYMS} synonyms.")
        measure_names = {m.name for m in self.measures}
        for measure in self.measures:
            unknown = set(measure.measures) - measure_names
            if unknown:
                raise ValueError(f"{self.name}.{measure.name} composes unknown {sorted(unknown)}.")

    def fields(self) -> Tuple[Union[Dimension, Measure], ...]:
        return (*self.dimensions, *self.measures)

    def document(self) -> Dict[str, Any]:
        def entry(field: Union[Dimension, Measure]) -> Dict[str, Any]:
            data: Dict[str, Any] = {
                "name": field.name,
                "expr": field.expr,
                "comment": field.comment,
                "display_name": field.display_name,
            }
            if field.synonyms:
                data["synonyms"] = list(field.synonyms)
            return data

        document: Dict[str, Any] = {
            "version": METRIC_VIEW_VERSION,
            "source": self.source.quoted,
            "comment": self.comment,
        }
        if self.filter:
            document["filter"] = self.filter
        document["dimensions"] = [entry(d) for d in self.dimensions]
        document["measures"] = [entry(m) for m in self.measures]
        return document

    def yaml(self) -> str:
        """The YAML definition, as ``CREATE VIEW ... WITH METRICS LANGUAGE YAML`` takes it."""
        # The stubs leave ``width`` partly unknown, which makes the whole overload so.
        text = yaml.safe_dump(  # pyright: ignore[reportUnknownMemberType]
            self.document(), sort_keys=False, width=1000, allow_unicode=False
        )
        if "$$" in text:
            raise ValueError(f"Metric view {self.name} YAML may not contain $$.")
        return text


def fingerprint(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()


class UnityCatalogSemantics:
    """Applies comments, keys and metric views through one warehouse client."""

    def __init__(
        self,
        client: SqlWarehouseClient,
        masking: Optional[ViewMasking] = None,
        unmasking: Optional[Callable[[], None]] = None,
    ) -> None:
        """``masking`` has every view serve, outside one group, rows with its
        sensitive columns replaced by pseudonyms (ADR 0061); without it a view
        is its query."""
        self._client = client
        self._masking = masking
        self._unmasking = unmasking
        self._unmasking_confirmed = False
        # Each view this object refreshed or found current, and its query.
        self._masked_views: Dict[Relation, str] = {}
        self._masked_schemas: Set[Tuple[str, str]] = set()
        self._reads_unmasked = False
        self._log = logging.getLogger(f"{__name__}.UnityCatalogSemantics")
        self._audit = AuditLogger("UnityCatalogSemantics")

    def refresh_view(
        self,
        relation: Relation,
        body: str,
        semantics: Semantics,
        served: Optional[Callable[[str], str]] = None,
    ) -> bool:
        """Creates the view when missing and refreshes it when its body or comments
        changed; True when it was refreshed. A failed refresh raises; failed comments do
        not, and leave the fingerprint unset so the next run refreshes the view again.

        The fingerprint is read first: an unchanged view, which holds it, costs that
        one read. The view is changed with ALTER VIEW and never replaced, because
        CREATE OR REPLACE VIEW drops its grants on a warehouse without COPY * and
        makes the caller its owner.

        ``served`` is put around the query once it is masked: what it adds holds
        for a masked reader as for any other, and has nothing to mask."""
        identifier = relation.quoted
        params = {"view": identifier}
        masking = self._masking.fingerprint() if self._masking is not None else ()
        whole = served(body) if served is not None else body
        expected = fingerprint("view", whole, semantics.key(), *masking)
        if self._masking is not None:
            self._masked_views[relation] = body
            expected = MASKED_MARK + expected
        current = self._current(identifier)
        if current == expected:
            return False
        if self._masking is None and current is not None and current.startswith(MASKED_MARK):
            self._confirm_unmasking()
        if self._masking is not None:
            body = self._masked(self._masking, relation, body)
        if served is not None:
            body = served(body)
        self._client.execute(f"CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS {body}", params)
        self._client.execute(f"ALTER VIEW IDENTIFIER(:view) AS {body}", params)
        if not self._describe(relation, "VIEW", semantics, (), expected) and self._masking:
            self._mark_masked(relation)
        return True

    def _confirm_unmasking(self) -> None:
        """Asks, once, whoever owns this publisher whether a masked view may be
        published unmasked; the owner raises to refuse."""
        if self._unmasking is not None and not self._unmasking_confirmed:
            self._unmasking()
        self._unmasking_confirmed = True

    def _mark_masked(self, relation: Relation) -> None:
        try:
            self._set_fingerprint(relation.quoted, "VIEW", _MASKED_UNDESCRIBED)
        except IntegrationError as error:
            self._failed(relation, "the masked mark", error)

    def _masked(self, masking: ViewMasking, relation: Relation, body: str) -> str:
        """The query of the masked view over ``body``, after writing the table of
        its masked rows; ``body`` itself when none of its columns is sensitive."""
        columns = self._columns(masking, relation, body)
        table = self._write_masked_rows(masking, relation, body, columns)
        return body if table is None else masking.guarded_body(body, table.quoted, columns)

    def _columns(
        self, masking: ViewMasking, relation: Relation, body: str
    ) -> List[Tuple[str, str]]:
        """What the warehouse says ``body`` returns, so each column is masked as
        its own type; the functions the masks call are made once for each schema."""
        self._check_reads_unmasked(masking)
        self._ensure_functions(masking, relation.catalog, relation.schema)
        described = self._client.execute(f"DESCRIBE QUERY {body}")
        return [
            (str(row[0]), str(row[1]).lower())
            for row in described
            if len(row) > 1 and row[0] and not str(row[0]).startswith("#")
        ]

    def _ensure_functions(self, masking: ViewMasking, catalog: str, schema: str) -> None:
        place = (catalog, schema)
        if place not in self._masked_schemas:
            for statement in masking.function_statements(*place):
                self._client.execute(statement)
            self._masked_schemas.add(place)

    def _write_masked_rows(
        self,
        masking: ViewMasking,
        relation: Relation,
        body: str,
        columns: Sequence[Tuple[str, str]],
    ) -> Optional[Relation]:
        """Writes the rows a masked reader is served of the view over ``body``
        into the table beside it, and returns the table when the view must read
        it: None for a view with no sensitive column, whose table holds the
        view's own rows and is read only by a copy of the view (a Lakebase
        synced table, which must not depend on who copies). The statement runs
        as the publisher, the one identity that reads the key."""
        select = masking.masked_select(relation.catalog, relation.schema, body, columns)
        table = Relation(relation.catalog, relation.schema, relation.name + MASKED_TABLE_SUFFIX)
        rows = select if select is not None else masking.copied_select(body, columns)
        self._client.execute(
            f"CREATE OR REPLACE TABLE {table.quoted} COMMENT 'The masked rows of "
            f"{relation.name}, written by ardoq-sync. Query the view instead.' AS {rows}"
        )
        return table if select is not None else None

    def materialise_masked(self, views: Optional[Collection[str]] = None) -> int:
        """Writes again the masked rows of each view this object refreshed, or
        of those named in ``views``: a publisher calls it once the tables its
        views read have changed, so a masked reader, and a copy, see them as of
        this publication. Returns how many were written; raises as a refresh does."""
        if self._masking is None:
            return 0
        written = 0
        for relation, body in self._masked_views.items():
            if views is not None and relation.name not in views:
                continue
            columns = self._columns(self._masking, relation, body)
            self._write_masked_rows(self._masking, relation, body, columns)
            written += 1
        if written:
            self._audit.log("unity_catalog.masked_rows.written", views=written)
        return written

    def key_fingerprint(self, catalog: str, schema: str) -> Optional[str]:
        """The fingerprint of the key the masking of this deployment's views
        reads, as the warehouse works it out for this identity; None when the
        views are not masked."""
        if self._masking is None:
            return None
        self._ensure_functions(self._masking, catalog, schema)
        rows = self._client.execute(self._masking.key_fingerprint_query(catalog, schema))
        found: object = rows[0][0] if rows and rows[0] else None
        if not isinstance(found, str) or not found:
            raise IntegrationError("The warehouse gave no fingerprint of the masking key.")
        return found

    def _check_reads_unmasked(self, masking: ViewMasking) -> None:
        """Refuses to mask unless the identity that publishes reads the views
        unmasked itself. The platform reads its own views; masked, it would
        write pseudonyms into its tables and send them to Ardoq."""
        if self._reads_unmasked:
            return
        rows = self._client.execute(masking.membership_probe())
        answer: object = rows[0][0] if rows and rows[0] else None
        if answer is not True and str(answer).lower() != "true":
            raise ConfigurationError(
                "The identity that publishes the views is not a member of the group "
                "READ_MODEL_UNMASKED_GROUP names; the views are not masked until it is, "
                "because the platform reads them itself."
            )
        self._reads_unmasked = True

    def describe_table(
        self,
        relation: Relation,
        semantics: Semantics,
        keys: Sequence[Key] = (),
    ) -> bool:
        """Sets the table's comments and reconciles its keys when they changed; True
        when they were applied. Never raises for warehouse errors."""
        key_clauses = tuple(f"{k.name}:{k.clause()}" for k in keys)
        expected = fingerprint("table", semantics.key(), *key_clauses)
        current = self._current(relation.quoted)
        if current == expected:
            return False
        changed = bool(current and _FINGERPRINT.fullmatch(current))
        expected_keys = fingerprint("keys", *key_clauses)
        current_keys = self._current(relation.quoted, KEYS_PROPERTY_READ) if changed else None
        has_keys_fp = bool(current_keys and _FINGERPRINT.fullmatch(current_keys))
        # A table described before its keys were fingerprinted says nothing of which
        # constraints are the platform's: only missing keys are added to it, and
        # nothing is dropped. Its fingerprint is written, so a later change is known.
        keys_changed = has_keys_fp and current_keys != expected_keys
        return self._describe(
            relation,
            "TABLE",
            semantics,
            keys,
            expected,
            changed=keys_changed,
            keys_fingerprint=expected_keys,
        )

    def refresh_metric_view(self, relation: Relation, view: MetricView) -> bool:
        """Creates or refreshes a metric view when its YAML changed; True when it was.
        Never raises for warehouse errors: a warehouse without metric views, for one,
        is logged and audited, and the data it would describe is published as ever."""
        identifier = relation.quoted
        body = view.yaml()
        expected = fingerprint("metric_view", body)
        params = {"view": identifier}
        if self._current(identifier) == expected:
            return False
        try:
            self._client.execute(
                "CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) WITH METRICS LANGUAGE YAML "
                f"AS $$\n{body}$$",
                params,
            )
            self._client.execute(f"ALTER VIEW IDENTIFIER(:view) AS $$\n{body}$$", params)
            self._set_fingerprint(identifier, "VIEW", expected)
        except IntegrationError as error:
            self._failed(relation, "metric view", error)
            return False
        self._audit.log("unity_catalog.semantics.applied", relation=identifier, kind="METRIC_VIEW")
        return True

    def _current(self, identifier: str, query: str = PROPERTY_READ) -> Optional[str]:
        """The fingerprint the relation holds; one without it reports a message in
        its place, which never equals a fingerprint. A SQL warehouse answers the
        key and the value for a table and the value alone for a view."""
        try:
            rows = self._client.execute(query, {"relation": identifier})
        except IntegrationError:
            # A view or table this warehouse cannot report on is described again.
            return None
        if not rows or not rows[0] or rows[0][-1] is None:
            return None
        return str(rows[0][-1])

    def _describe(
        self,
        relation: Relation,
        kind: str,
        semantics: Semantics,
        keys: Sequence[Key],
        expected: str,
        changed: bool = False,
        keys_fingerprint: Optional[str] = None,
    ) -> bool:
        identifier = relation.quoted
        try:
            self._client.execute(
                f"COMMENT ON TABLE {identifier} IS '{checked_comment(semantics.comment)}'"
            )
            held = self._column_comments(relation)
            for column, text in semantics.columns:
                if held.get(column.lower()) == text:
                    continue
                self._client.execute(
                    f"COMMENT ON COLUMN {identifier}.`{checked_name(column)}` "
                    f"IS '{checked_comment(text)}'"
                )
            if kind == "TABLE" and (keys or changed):
                self._add_keys(relation, keys, replace_existing=changed)
            self._set_fingerprint(identifier, kind, expected, keys_fingerprint=keys_fingerprint)
        except IntegrationError as error:
            self._failed(relation, "comments", error)
            return False
        self._audit.log("unity_catalog.semantics.applied", relation=identifier, kind=kind)
        return True

    def _column_comments(self, relation: Relation) -> Dict[str, str]:
        """The comment each column holds, by lowercase name; empty when they cannot
        be read, so every comment is then written."""
        try:
            rows = self._client.execute(
                COLUMN_COMMENTS_READ,
                {
                    "columns": relation.columns_view,
                    "schema": relation.schema,
                    "table": relation.name,
                },
            )
        except IntegrationError as error:
            self._log.warning(
                "Could not read the column comments of %s: %s",
                relation.quoted,
                sanitize_for_log(error),
            )
            return {}
        return {
            str(row[0]).lower(): str(row[1])
            for row in rows
            if len(row) > 1 and row[0] is not None and row[1] is not None
        }

    def _add_keys(
        self, relation: Relation, keys: Sequence[Key], replace_existing: bool = False
    ) -> None:
        rows = self._client.execute(
            CONSTRAINT_NAMES,
            {
                "constraints": relation.constraints_view,
                "schema": relation.schema,
                "table": relation.name,
            },
        )
        present = {str(row[0]).lower() for row in rows if row and row[0] is not None}
        params = {"relation": relation.quoted}
        if replace_existing:
            wanted = {key.name for key in keys}
            for stale in sorted(present - wanted):
                if _CONSTRAINT_NAME.fullmatch(stale):
                    self._client.execute(
                        f"ALTER TABLE IDENTIFIER(:relation) DROP CONSTRAINT IF EXISTS {stale}",
                        params,
                    )
            for key in keys:
                if key.name in present:
                    self._client.execute(
                        f"ALTER TABLE IDENTIFIER(:relation) DROP CONSTRAINT IF EXISTS {key.name}",
                        params,
                    )
                self._client.execute(
                    f"ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT {key.name} {key.clause()}",
                    params,
                )
            return
        for key in keys:
            if key.name not in present:
                self._client.execute(
                    f"ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT {key.name} {key.clause()}",
                    params,
                )

    def _set_fingerprint(
        self,
        identifier: str,
        kind: str,
        expected: str,
        *,
        keys_fingerprint: Optional[str] = None,
    ) -> None:
        shape = _VIEW_FINGERPRINT if kind == "VIEW" else _FINGERPRINT
        if not shape.fullmatch(expected) or kind not in ("TABLE", "VIEW"):
            raise ValueError("Invalid fingerprint or relation kind.")
        props = f"'{SEMANTICS_PROPERTY}' = '{expected}'"
        if kind == "TABLE" and keys_fingerprint is not None:
            if not _FINGERPRINT.fullmatch(keys_fingerprint):
                raise ValueError("Invalid keys fingerprint.")
            props = f"'{KEYS_PROPERTY}' = '{keys_fingerprint}', {props}"
        self._client.execute(
            f"ALTER {kind} IDENTIFIER(:relation) SET TBLPROPERTIES ({props})",
            {"relation": identifier},
        )

    def _failed(self, relation: Relation, what: str, error: Exception) -> None:
        self._log.error(
            "Could not apply %s to %s: %s", what, relation.quoted, sanitize_for_log(error)
        )
        self._audit.log(
            "unity_catalog.semantics.failure",
            relation=relation.quoted,
            what=what,
            reason=type(error).__name__,
        )
