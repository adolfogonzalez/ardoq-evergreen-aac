"""The two SQL dialects the API's readers are written in (ADR 0057).

The readers assemble one statement shape; a dialect supplies the parts that
differ between a Databricks SQL warehouse and Lakebase Postgres: how a value is
bound, how a view is named, null-safe equality, the text functions and the
order text sorts in. ``DATABRICKS`` writes what the readers always wrote.
``PostgresDialect`` names a view only when it is one of the served tables, and
refuses a column expression it has no Postgres form for, so nothing that was
not reviewed here reaches Postgres.
"""

import re
from dataclasses import dataclass
from typing import AbstractSet, Dict, Mapping, Optional, Protocol, Tuple

from ardoq_sync.api.core.lakebase import validate_postgres_identifier
from ardoq_sync.api.core.querying import FieldType
from ardoq_sync.store.uc_semantics import COLUMNS_READ, Relation
from ardoq_sync.utils.exceptions import ConfigurationError

_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_CAST_TO_STRING = re.compile(r"^CAST\(([a-z_][a-z0-9_]{0,62}) AS STRING\)$")
_TO_JSON = re.compile(r"^to_json\(([a-z_][a-z0-9_]{0,62})\)$")


class Dialect(Protocol):
    """What a reader asks of the store it writes a statement for."""

    def bound(self, name: str, field_type: FieldType) -> str:
        """The placeholder of parameter ``name``, typed as ``field_type``."""
        ...

    def named(self, name: str) -> str:
        """The placeholder of a text parameter ``name``."""
        ...

    def source(self, view: str, placeholder: str) -> Tuple[str, bool]:
        """What follows FROM for ``view``, and whether ``placeholder`` (the bound
        view name) is part of it and so must be sent."""
        ...

    def expression(self, expression: str) -> str:
        """A column expression of the readers in this dialect."""
        ...

    def ordered(self, expression: str, field_type: FieldType) -> str:
        """``expression`` as it is sorted and compared for order."""
        ...

    def null_safe_equal(self, left: str, right: str) -> str: ...

    def starts_with(self, expression: str, bound: str) -> str: ...

    def contains_ignoring_case(self, expression: str, bound: str) -> str: ...

    def array_contains(self, column: str, bound: str) -> str: ...

    def columns_read(
        self, catalog: str, schema: str, view: str
    ) -> Optional[Tuple[str, Dict[str, str]]]:
        """The statement that answers the names of the columns of ``view``, one a
        row, and its parameters; None where the store is not asked."""
        ...

    def text_of(self, expression: str) -> str:
        """``expression`` as a reader receives it as text."""
        ...


_DATABRICKS_TYPES: Mapping[FieldType, str] = {
    FieldType.BOOLEAN: "BOOLEAN",
    FieldType.DATETIME: "TIMESTAMP",
    FieldType.INTEGER: "BIGINT",
}


class DatabricksDialect:
    """Databricks SQL, as the warehouse reader has always written it."""

    def bound(self, name: str, field_type: FieldType) -> str:
        sql_type = _DATABRICKS_TYPES.get(field_type)
        return f"CAST(:{name} AS {sql_type})" if sql_type else f":{name}"

    def named(self, name: str) -> str:
        return f":{name}"

    def source(self, view: str, placeholder: str) -> Tuple[str, bool]:
        return f"IDENTIFIER({placeholder})", True

    def expression(self, expression: str) -> str:
        return expression

    def ordered(self, expression: str, field_type: FieldType) -> str:
        return expression

    def null_safe_equal(self, left: str, right: str) -> str:
        return f"{left} <=> {right}"

    def starts_with(self, expression: str, bound: str) -> str:
        return f"startswith({expression}, {bound})"

    def contains_ignoring_case(self, expression: str, bound: str) -> str:
        return f"contains(lower({expression}), lower({bound}))"

    def array_contains(self, column: str, bound: str) -> str:
        return f"array_contains({column}, {bound})"

    def text_of(self, expression: str) -> str:
        return f"CAST({expression} AS STRING)"

    def columns_read(
        self, catalog: str, schema: str, view: str
    ) -> Optional[Tuple[str, Dict[str, str]]]:
        # The catalog's information schema, as the engine reads a table's columns.
        columns = Relation(catalog, schema, view).columns_view
        return COLUMNS_READ, {"columns": columns, "schema": schema, "table_name": view}


DATABRICKS: Dialect = DatabricksDialect()

_POSTGRES_TYPES: Mapping[FieldType, str] = {
    FieldType.STRING: "TEXT",
    FieldType.BOOLEAN: "BOOLEAN",
    FieldType.DATETIME: "TIMESTAMPTZ",
    FieldType.INTEGER: "BIGINT",
}

# The readers' column expressions that are not a bare column name, each with its
# Postgres form. A synced table holds an ARRAY or a MAP as JSONB and a DECIMAL
# as NUMERIC, which is where they differ.
READINESS_ID = (
    "sha2(to_json(named_struct('environment', environment, 'workspace_role', "
    "workspace_role, 'kind', check_kind, 'name', name)), 256)"
)
# Compact JSON of the four key fields, null fields left out, as the warehouse's
# to_json(named_struct(...)) and the API's readiness_check_id write it.
_POSTGRES_READINESS_ID = (
    "encode(sha256(convert_to('{' || concat_ws(',', "
    "'\"environment\":' || CAST(to_json(environment) AS TEXT), "
    "'\"workspace_role\":' || CAST(to_json(workspace_role) AS TEXT), "
    "'\"kind\":' || CAST(to_json(check_kind) AS TEXT), "
    "'\"name\":' || CAST(to_json(name) AS TEXT)) || '}', 'UTF8')), 'hex')"
)
POSTGRES_EXPRESSIONS: Mapping[str, str] = {
    READINESS_ID: _POSTGRES_READINESS_ID,
    "array_join(use_cases, ',')": (
        "(SELECT string_agg(use_case.value, ',' ORDER BY use_case.position) FROM "
        "jsonb_array_elements_text(use_cases) WITH ORDINALITY AS use_case(value, position))"
    ),
    "coalesce(CASE WHEN stale THEN stale_since END, last_published_at)": (
        "coalesce(CASE WHEN stale THEN stale_since END, last_published_at)"
    ),
    "concat_ws('|', run_id, source_id, quarantine_layer, failure_reason)": (
        "concat_ws('|', run_id, source_id, quarantine_layer, failure_reason)"
    ),
    "COUNT(*)": "COUNT(*)",
}


@dataclass(frozen=True)
class PostgresDialect:
    """Postgres, reading the served tables of one schema.

    ``schema`` is the Postgres schema the synced tables are in and ``tables`` the
    names a statement may read: a view that is not among them has no source.
    Text is sorted and compared in the ``C`` collation, byte order, which is the
    order the warehouse and the in-memory repository sort in; a page read from
    one store then continues on the other.
    """

    schema: str
    tables: AbstractSet[str]

    def __post_init__(self) -> None:
        validate_postgres_identifier(self.schema, "The Lakebase schema")
        for table in self.tables:
            validate_postgres_identifier(table, "A served table")

    def bound(self, name: str, field_type: FieldType) -> str:
        return f"CAST(%({name})s AS {_POSTGRES_TYPES[field_type]})"

    def named(self, name: str) -> str:
        return f"CAST(%({name})s AS TEXT)"

    def source(self, view: str, placeholder: str) -> Tuple[str, bool]:
        # The readers name a view as catalog.schema.view, quoted or not; the
        # served table has the view's own name.
        table = view.rsplit(".", 1)[-1].strip("`")
        if table not in self.tables:
            raise ConfigurationError("The view is not one of the tables served from Lakebase.")
        return f'"{self.schema}"."{table}"', False

    def expression(self, expression: str) -> str:
        if _IDENTIFIER.fullmatch(expression):
            return expression
        known = POSTGRES_EXPRESSIONS.get(expression)
        if known is not None:
            return known
        for pattern in (_CAST_TO_STRING, _TO_JSON):
            found = pattern.fullmatch(expression)
            if found:
                # Read as the column's own type: the client writes a number or a
                # JSON value as the text the warehouse's cast gives.
                return found.group(1)
        raise ConfigurationError("A column expression has no Postgres form.")

    def ordered(self, expression: str, field_type: FieldType) -> str:
        if field_type is FieldType.STRING:
            return f'CAST({expression} AS TEXT) COLLATE "C"'
        return expression

    def null_safe_equal(self, left: str, right: str) -> str:
        return f"{left} IS NOT DISTINCT FROM {right}"

    def starts_with(self, expression: str, bound: str) -> str:
        return f"starts_with(CAST({expression} AS TEXT), {bound})"

    def contains_ignoring_case(self, expression: str, bound: str) -> str:
        return f"strpos(lower(CAST({expression} AS TEXT)), lower({bound})) > 0"

    def array_contains(self, column: str, bound: str) -> str:
        # A JSONB array contains a JSONB string that is one of its elements.
        return f"{column} @> to_jsonb({bound})"

    def text_of(self, expression: str) -> str:
        # Left as it is, for the same reason as a cast column above.
        return expression

    def columns_read(
        self, catalog: str, schema: str, view: str
    ) -> Optional[Tuple[str, Dict[str, str]]]:
        # The copy is not asked. A statement that names a column it does not
        # have yet is refused, the warehouse answers that read, and the view
        # there holds what the copy will (ADR 0057).
        return None
