"""DuckDB-backed stateful SQL warehouse for canonical pipeline unit & integration tests.

Every Databricks SQL statement the canonical pipeline executes (DDL, ``read_files``,
``INSERT OVERWRITE``, ``INSERT ... REPLACE WHERE``, ``MERGE INTO``, ``DELETE``, views,
and Gold data quality queries) is transpiled via ``sqlglot`` and executed directly
against an embedded in-memory DuckDB connection.
"""

import functools
import json
import re
import threading
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

import duckdb
import sqlglot
from _fakewarehouse_state import (
    Row,
    WarehouseState,
    result_cell,
    split_column_defs,
    stored_cell,
)
from sqlglot import exp

from ardoq_sync.canonical import survivorship as task4
from ardoq_sync.canonical.layout import THREAT_INTEL_PROVIDERS
from ardoq_sync.canonical.statements import (
    ADD_COLUMNS_PREFIX,
    CHANGE_DATA_FEED_CHECK,
    COLUMNS_READ,
)
from ardoq_sync.store import uc_semantics
from ardoq_sync.utils.json_types import is_json_object

THREAT_INTEL = THREAT_INTEL_PROVIDERS

_RELATION = re.compile(r"`(\w+)`\.`(\w+)`\.`(\w+)`")
_IDENTIFIER_CLAUSE = re.compile(r"IDENTIFIER\(:(\w+)\)")
# A table written whole by the query it holds the rows of.
REPLACED_TABLE = re.compile(r"CREATE OR REPLACE TABLE (`\w+`\.`\w+`\.`\w+`) COMMENT '[^']*' AS ")
_READ_FILES = re.compile(r"read_files\(:(\w+),\s*format\s*=>\s*'json',\s*schema\s*=>\s*'([^']*)'\)")
_DUCKDB_PARAM = re.compile(r"\$([a-z_][a-z0-9_]*)")
# A relation named ``catalog.schema.name`` without backticks, as the read model
# and the API name theirs; IDENTIFIER() takes both forms.
_DOTTED_RELATION = re.compile(r"^(\w+)\.(\w+)\.(\w+)$")

DIVIDE_BY_ZERO = "DIVIDE_BY_ZERO"
REMAINDER_BY_ZERO = "REMAINDER_BY_ZERO"
INVALID_ARRAY_INDEX = "INVALID_ARRAY_INDEX"
INVALID_ARRAY_INDEX_IN_ELEMENT_AT = "INVALID_ARRAY_INDEX_IN_ELEMENT_AT"
INVALID_INDEX_OF_ZERO = "INVALID_INDEX_OF_ZERO"
CAST_INVALID_INPUT = "CAST_INVALID_INPUT"
TEXT_INDEX_OF_AN_ARRAY = "DATATYPE_MISMATCH.UNEXPECTED_INPUT_TYPE"
SLICE_FROM_ZERO = "INVALID_PARAMETER_VALUE.START"
SLICE_OF_NEGATIVE_LENGTH = "INVALID_PARAMETER_VALUE.LENGTH"
UNRESOLVED_COLUMN = "UNRESOLVED_COLUMN.WITH_SUGGESTION"
TEXT_LIMIT = "INVALID_LIMIT_LIKE_EXPRESSION.DATA_TYPE"
PARSE_SYNTAX_ERROR = "PARSE_SYNTAX_ERROR"
TOO_MANY_NAME_PARTS = "IDENTIFIER_TOO_MANY_NAME_PARTS"
UNSUPPORTED_SUBQUERY = "DELTA_UNSUPPORTED_SUBQUERY"
REPLACE_WHERE_MISMATCH = "DELTA_REPLACE_WHERE_MISMATCH"
MATCHED_TWICE = "DELTA_MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW_IN_MERGE"
# What DuckDB answers and a SQL warehouse, which runs in ANSI mode, refuses while
# the statement runs. Each is named as the warehouse names it, and raised from the
# translated statement with DuckDB's error().
ANSI_REFUSALS: Mapping[str, str] = {
    DIVIDE_BY_ZERO: "the statement divides by zero; write try_divide",
    REMAINDER_BY_ZERO: "the statement takes a remainder by zero; write try_mod",
    INVALID_ARRAY_INDEX: "the statement reads an array past its end with [n]; write get",
    INVALID_ARRAY_INDEX_IN_ELEMENT_AT: (
        "the statement reads an array past its end with element_at; write try_element_at"
    ),
    INVALID_INDEX_OF_ZERO: "element_at counts an array from one and takes no zero",
    CAST_INVALID_INPUT: (
        "the statement casts text that is not a value of the type; write try_cast"
    ),
    TEXT_INDEX_OF_AN_ARRAY: "the statement reads an array by a text index",
    SLICE_FROM_ZERO: "slice counts an array from one and takes no start of zero",
    SLICE_OF_NEGATIVE_LENGTH: "slice takes no negative length",
}

_WHOLE_NUMBER_TEXT = r"\s*[+-]?\d+\s*"
# A date as a SQL warehouse reads one from text: a year, a year and a month, or
# a full date, which alone may be followed by a time.
_DATE_TEXT = r"^(\d{4})(-(\d{1,2})(-(\d{1,2})([ T].*)?)?)?$"
_DATE_ALONE_TEXT = r"^\d{4}(-\d{1,2}(-\d{1,2})?)?$"
_DATE_FORMATS = "['%Y-%m-%d', '%Y-%m', '%Y']"
_WHOLE_NUMBER_TYPES: Mapping[Any, str] = {
    exp.DataType.Type.TINYINT: "tinyint",
    exp.DataType.Type.SMALLINT: "smallint",
    exp.DataType.Type.INT: "int",
    exp.DataType.Type.BIGINT: "bigint",
}
_ANSI_CASTS: Mapping[Any, str] = {
    **_WHOLE_NUMBER_TYPES,
    exp.DataType.Type.DATE: "date",
    exp.DataType.Type.TIMESTAMP: "timestamp",
    exp.DataType.Type.TIMESTAMPTZ: "timestamp",
}


def _cast_macros() -> List[str]:
    """Casts as a SQL warehouse makes them and DuckDB does not. A fraction cast to
    a whole number is cut, not rounded. Text is a whole number only as digits
    under a sign, and a date or a timestamp only in ISO form; other text is
    refused by CAST and NULL under try_cast. Text that names an offset is the
    instant it names, where DuckDB drops the offset."""

    def once(name: str, body: str) -> str:
        # A macro is written out wherever it is used, and its argument with it. A
        # cast of a long expression that named the argument five times made the
        # statement five times as long; under a lambda it is written once.
        return f"{name}(x) AS list_transform([x], lambda v: {body})[1]"

    macros: List[str] = []
    for safe in (False, True):
        prefix = "try_ansi" if safe else "ansi"
        cast = "TRY_CAST" if safe else "CAST"
        unreadable = "NULL" if safe else f"error('{CAST_INVALID_INPUT}')"
        for name in _WHOLE_NUMBER_TYPES.values():
            macros.append(
                once(
                    f"{prefix}_{name}",
                    f"CASE WHEN typeof(v) = 'VARCHAR' AND NOT regexp_full_match("
                    f"CAST(v AS VARCHAR), '{_WHOLE_NUMBER_TEXT}') THEN {unreadable} "
                    f"WHEN typeof(v) IN ('DOUBLE', 'FLOAT') "
                    f"THEN {cast}(trunc(TRY_CAST(v AS DOUBLE)) AS {name}) "
                    f"WHEN typeof(v) LIKE 'DECIMAL%' "
                    f"THEN {cast}(regexp_replace(CAST(v AS VARCHAR), '\\..*$', '') AS {name}) "
                    f"ELSE {cast}(v AS {name}) END",
                )
            )
            macros.append(
                f"{prefix}_text_{name}(x) AS CASE "
                f"WHEN regexp_full_match(x, '{_WHOLE_NUMBER_TEXT}') THEN {cast}(x AS {name}) "
                + ("END" if safe else f"WHEN x IS NOT NULL THEN {unreadable} END")
            )
        text = "trim(CAST(v AS VARCHAR))"
        parsed = f"{'try_strptime' if safe else 'strptime'}({{}}, {_DATE_FORMATS})"
        for name, read in (
            (
                "date",
                f"WHEN regexp_full_match({text}, '{_DATE_TEXT}') "
                f"THEN CAST({parsed.format(f"regexp_extract({text}, '^[^ T]+')")} AS DATE)",
            ),
            (
                "timestamp",
                f"WHEN regexp_full_match({text}, '{_DATE_ALONE_TEXT}') THEN {parsed.format(text)} "
                f"WHEN regexp_full_match({text}, '{_DATE_TEXT}') "
                f"THEN CAST({cast}({text} AS TIMESTAMPTZ) AS TIMESTAMP)",
            ),
        ):
            macros.append(
                once(
                    f"{prefix}_{name}",
                    f"CASE WHEN typeof(v) <> 'VARCHAR' THEN {cast}(v AS {name}) "
                    f"WHEN v IS NULL THEN NULL {read} ELSE {unreadable} END",
                )
            )
    return macros


# A double rounded to decimal places as a SQL warehouse rounds it: half away
# from zero, over the digits the double is written with, so that 90.55 is 90.6
# and 2.675 is 2.68. DuckDB rounds the binary value, which lies just under
# either, to 90.5 and 2.67. The digits are read as a decimal wide enough to
# hold every one of them; a double too large for that has no fraction to
# round. A decimal or a whole number is rounded by DuckDB, which rounds it as
# the warehouse does, and the answer has the type DuckDB gives it: the double's
# answer is the second place of a list whose first holds DuckDB's own, and a
# list has the type of what it was made of.
_ROUNDED_DOUBLE = "CAST(round(CAST(CAST(v AS VARCHAR) AS DECIMAL(38, {scale})), d) AS DOUBLE)"
_SPARK_ROUND = (
    "spark_round(x, d) AS list_transform([x], lambda v: list_transform("
    "[list_resize([round(v, d)], 2, CASE "
    "WHEN typeof(v) NOT IN ('DOUBLE', 'FLOAT') OR NOT isfinite(CAST(v AS DOUBLE)) "
    "OR abs(v) >= 1e15 THEN NULL "
    f"WHEN abs(v) >= 1 THEN {_ROUNDED_DOUBLE.format(scale=22)} "
    f"ELSE {_ROUNDED_DOUBLE.format(scale=37)} END)], "
    "lambda two: coalesce(two[2], two[1]))[1])[1]"
)
SPARK_MACROS: Tuple[str, ...] = (
    *_cast_macros(),
    _SPARK_ROUND,
    "try_to_timestamp(x) AS try_ansi_timestamp(x)",
    "try_to_date(x) AS try_ansi_date(x)",
    "arrays_overlap(a, b) AS list_has_any(a, b)",
)


def connect() -> "duckdb.DuckDBPyConnection":
    """A DuckDB connection that answers as a SQL warehouse's session does: in UTC,
    with the functions DuckDB lacks and the casts it makes differently."""
    connection = duckdb.connect()
    connection.execute("SET TimeZone = 'UTC'")
    for macro in SPARK_MACROS:
        connection.execute(f"CREATE MACRO {macro}")
    return connection


def flat_relation_name(quoted_three_part: str) -> str:
    """Maps `` `catalog`.`schema`.`table` `` to ``schema__table``."""
    parts = re.findall(r"`(\w+)`", quoted_three_part)
    if len(parts) == 3:
        return f"{parts[1]}__{parts[2]}"
    return "__".join(parts) if parts else quoted_three_part.strip('`"')


def duckdb_json_spec(dtype: exp.DataType) -> Any:
    """Converts a Databricks ``DataType`` AST into a DuckDB ``from_json`` structure spec."""
    kind = dtype.this
    if kind == exp.DataType.Type.ARRAY:
        return [duckdb_json_spec(dtype.expressions[0])]
    if kind == exp.DataType.Type.STRUCT:
        out: Dict[str, Any] = {}
        for field in dtype.expressions:
            name = field.this.name if isinstance(field.this, exp.Identifier) else str(field.this)
            out[name] = duckdb_json_spec(field.kind)
        return out
    if kind == exp.DataType.Type.MAP:
        key_type = dtype.expressions[0].sql("duckdb")
        val_type = dtype.expressions[1].sql("duckdb")
        return f"MAP({key_type}, {val_type})"
    return dtype.sql("duckdb")


_DECLARED = (
    "SELECT (SELECT sum(hash(table_name, sql)) FROM duckdb_tables()), "
    "(SELECT sum(hash(view_name, sql)) FROM duckdb_views() WHERE NOT internal)"
)
_WHOLE_NUMBERS_KEPT: Set[Tuple[str, str]] = set()


class DeltaRefusal(AssertionError):
    """A statement DuckDB runs and a SQL warehouse or Delta refuses."""


_WIDE_INTEGERS = frozenset(
    {
        exp.DataType.Type.INT128,
        exp.DataType.Type.UINT128,
        exp.DataType.Type.INT256,
        exp.DataType.Type.UINT256,
    }
)
_NUMBER_AS_TEXT = re.compile(r"\s*[+-]?\d+\s*")


def duckdb_only_forms(sql: str, trees: Sequence[exp.Expr]) -> List[str]:
    """What sqlglot reads under its Databricks dialect and DuckDB runs, and a SQL
    warehouse refuses: DuckDB's own syntax, and a LIMIT or OFFSET given as a bare
    parameter, which is always text. Each begins with the warehouse's own name
    for the refusal."""
    found: List[str] = []
    tokens = sqlglot.tokenize(sql, read="databricks")
    for token, following in zip(tokens, [*tokens[1:], None], strict=True):
        kind = token.token_type.name
        after = "" if following is None else following.text.upper()
        after_kind = "" if following is None else following.token_type.name
        if kind == "STAR" and after == "EXCLUDE":
            found.append(f"{PARSE_SYNTAX_ERROR}: SELECT * EXCLUDE is DuckDB's; write EXCEPT")
        elif kind == "USING" and after == "SAMPLE":
            found.append(f"{PARSE_SYNTAX_ERROR}: USING SAMPLE is DuckDB's; write TABLESAMPLE")
        elif kind in ("PIVOT", "UNPIVOT") and after_kind != "L_PAREN":
            found.append(
                f"{PARSE_SYNTAX_ERROR}: {kind} ... ON is DuckDB's; write {kind} (...) after "
                "the relation"
            )
        elif kind == "PARAMETER":
            found.append(f"{PARSE_SYNTAX_ERROR}: a $ parameter is DuckDB's; write :name")
    for tree in trees:
        for node in tree.walk():
            if isinstance(node, exp.DataType) and node.this in _WIDE_INTEGERS:
                found.append("UNSUPPORTED_DATATYPE: HUGEINT is DuckDB's; BIGINT is the widest")
            elif isinstance(node, exp.Array) and node.args.get("value_constructor") is not None:
                found.append(f"{PARSE_SYNTAX_ERROR}: a [...] list is DuckDB's; write array(...)")
            elif isinstance(node, exp.Insert) and node.args.get("alternative"):
                found.append(
                    f"{PARSE_SYNTAX_ERROR}: INSERT OR ... is DuckDB's; write MERGE or REPLACE WHERE"
                )
            elif isinstance(node, exp.ReadCSV):
                found.append(
                    "UNRESOLVABLE_TABLE_VALUED_FUNCTION: read_csv is DuckDB's; write read_files"
                )
            elif isinstance(node, exp.List):
                found.append("UNRESOLVED_ROUTINE: list() is DuckDB's; write collect_list or array")
            elif isinstance(node, (exp.Limit, exp.Offset)) and isinstance(
                node.expression, exp.Placeholder
            ):
                found.append(
                    f"{TEXT_LIMIT}: {node.key.upper()} takes no bare parameter, which is "
                    "text; write CAST(:n AS INT)"
                )
    return found


def number_as_text_keys(trees: Iterable[exp.Expr]) -> List[str]:
    """Each subscript or ``element_at`` whose key is text that looks like a number.
    A map takes a text key and an array takes none, and the text does not say
    which is read."""
    return [
        f"{node.sql('databricks')!r} reads by text that looks like a number: an array takes "
        "no text index"
        for tree in trees
        for node in tree.find_all(exp.Bracket)
        if len(node.expressions) == 1
        and isinstance(node.expressions[0], exp.Literal)
        and node.expressions[0].is_string
        and _NUMBER_AS_TEXT.fullmatch(node.expressions[0].name) is not None
    ]


def _refusing(name: str) -> exp.Expr:
    return exp.Anonymous(this="error", expressions=[exp.Literal.string(name)])


def _case(refusals: Sequence[Tuple[str, str]], otherwise: exp.Expr) -> exp.Expr:
    """``otherwise``, unless a condition of ``refusals``, in DuckDB's text, holds."""
    return exp.Case(
        ifs=[
            exp.If(this=sqlglot.parse_one(condition, read="duckdb"), true=_refusing(name))
            for condition, name in refusals
        ],
        default=otherwise,
    )


def is_unsafe_array_read(node: exp.Expr) -> bool:
    """A subscript or ``element_at`` that may be of an array: not the ``try_``
    form, and not a text key, which only a map takes."""
    if not isinstance(node, exp.Bracket) or node.args.get("safe"):
        return False
    keys = node.expressions
    return len(keys) == 1 and not (isinstance(keys[0], exp.Literal) and keys[0].is_string)


def _bounded_array_read(node: exp.Bracket) -> exp.Expr:
    """The read as a SQL warehouse makes it. An array is told from a map by its
    type when the statement runs. An array read past its end is refused, unless
    the read is ``try_element_at``; so is one by a text index, in every form.
    ``element_at`` counts an array from one, or from the end when negative, and
    never takes zero; ``[n]`` counts it from zero. A map is read by its key."""
    held = node.this.transform(_transform_spark_node).sql("duckdb")
    key = node.expressions[0]
    index = key.transform(_transform_spark_node).sql("duckdb")
    is_array = f"typeof({held}) LIKE '%[]'"
    if isinstance(key, exp.Literal) and key.is_string:
        read = sqlglot.parse_one(f"({held})[{index}]", read="duckdb")
        return _case([(is_array, TEXT_INDEX_OF_AN_ARRAY)], read)
    at, size = f"TRY_CAST({index} AS BIGINT)", f"cardinality({held})"
    by_text = (f"{is_array} AND typeof({index}) = 'VARCHAR'", TEXT_INDEX_OF_AN_ARRAY)
    # Written as DuckDB's own text: sqlglot moves a subscript between a zero-based
    # and a one-based engine only when the index is a literal of a plain subject.
    if node.args.get("safe"):
        return _case([by_text], sqlglot.parse_one(f"({held})[{index}]", read="duckdb"))
    if node.args.get("source_offset"):
        return _case(
            [
                by_text,
                (f"{is_array} AND {at} = 0", INVALID_INDEX_OF_ZERO),
                (f"{is_array} AND abs({at}) > {size}", INVALID_ARRAY_INDEX_IN_ELEMENT_AT),
            ],
            sqlglot.parse_one(f"({held})[{index}]", read="duckdb"),
        )
    read = sqlglot.parse_one(
        f"CASE WHEN typeof({held}) LIKE 'MAP%' THEN ({held})[{index}] "
        f"ELSE ({held})[({index}) + 1] END",
        read="duckdb",
    )
    return _case(
        [by_text, (f"{is_array} AND ({at} < 0 OR {at} >= {size})", INVALID_ARRAY_INDEX)], read
    )


_ALWAYS_TEXT = (
    exp.JSONExtractScalar,
    exp.Substring,
    exp.Trim,
    exp.Upper,
    exp.Lower,
    exp.Concat,
    exp.DPipe,
)


def _is_text(node: exp.Expr) -> bool:
    """Whether the expression is text whatever it reads, as far as its own words say."""
    if isinstance(node, exp.Paren):
        return _is_text(node.this)
    if isinstance(node, exp.Cast):
        return node.to.this in exp.DataType.TEXT_TYPES
    if isinstance(node, exp.Coalesce):
        return all(_is_text(each) for each in (node.this, *node.expressions))
    if isinstance(node, exp.Nullif):
        return _is_text(node.this)
    return isinstance(node, _ALWAYS_TEXT) or (isinstance(node, exp.Literal) and node.is_string)


def _ansi_cast(node: exp.Cast) -> Optional[exp.Expr]:
    """The cast through the macro that makes it as a SQL warehouse does. The macro
    asks what it was given, which costs every statement that holds it, so a cast
    of NULL or of a whole number is left as it is, and a cast of what can only be
    text to a whole number goes through the macro that asks nothing."""
    kind = node.to.this
    if node.args.get("format") or node.to.expressions or kind not in _ANSI_CASTS:
        return None
    if isinstance(node.this, exp.Null) or (isinstance(node.this, exp.Literal) and node.this.is_int):
        return None
    prefix = "try_ansi" if isinstance(node, exp.TryCast) else "ansi"
    if kind in _WHOLE_NUMBER_TYPES and _is_text(node.this):
        prefix = f"{prefix}_text"
    return exp.Anonymous(
        this=f"{prefix}_{_ANSI_CASTS[kind]}",
        expressions=[node.this.transform(_transform_spark_node)],
    )


def _bounded_slice(node: exp.ArraySlice) -> exp.Expr:
    sliced = node.copy()
    for name in ("this", "start", "end"):
        sliced.set(name, node.args[name].transform(_transform_spark_node))
    start = sliced.args["start"].sql("duckdb")
    length = sliced.args["end"].sql("duckdb")
    return _case(
        [(f"({start}) = 0", SLICE_FROM_ZERO), (f"({length}) < 0", SLICE_OF_NEGATIVE_LENGTH)],
        sliced,
    )


def _transform_spark_node(node: exp.Expr) -> exp.Expr:
    if isinstance(node, (exp.Div, exp.IntDiv, exp.Mod)):
        # A SQL warehouse runs in ANSI mode and fails a statement that divides by
        # zero, with /, DIV or %; DuckDB answers NULL. try_divide is the one that
        # answers NULL on both.
        # A node that is replaced is not descended into, so the operands are
        # translated here.
        dividend = node.this.transform(_transform_spark_node)
        divisor = node.expression.transform(_transform_spark_node)
        divided = node.copy()
        divided.set("this", dividend)
        divided.set("expression", divisor)
        return exp.Case(
            ifs=[
                exp.If(
                    this=exp.EQ(this=exp.paren(divisor.copy()), expression=exp.Literal.number(0)),
                    true=_refusing(
                        REMAINDER_BY_ZERO if isinstance(node, exp.Mod) else DIVIDE_BY_ZERO
                    ),
                )
            ],
            default=divided,
        )
    if isinstance(node, exp.Bracket) and len(node.expressions) == 1:
        return _bounded_array_read(node)
    if isinstance(node, exp.Round) and node.args.get("decimals") is not None:
        return exp.Anonymous(
            this="spark_round",
            expressions=[
                node.this.transform(_transform_spark_node),
                node.args["decimals"].transform(_transform_spark_node),
            ],
        )
    if isinstance(node, exp.Cast):
        cast = _ansi_cast(node)
        if cast is not None:
            return cast
    if isinstance(node, exp.TsOrDsToDate) and not node.args.get("format"):
        return exp.Anonymous(
            this="ansi_date", expressions=[node.this.transform(_transform_spark_node)]
        )
    if isinstance(node, exp.ArraySlice) and node.args.get("is_length"):
        return _bounded_slice(node)
    if isinstance(node, exp.DataType) and node.this == exp.DataType.Type.TIMESTAMPTZ:
        return exp.DataType.build("TIMESTAMP", dialect="duckdb")
    if isinstance(node, exp.CurrentTimestamp) and not isinstance(node.parent, exp.Cast):
        return exp.Cast(this=exp.CurrentTimestamp(), to=exp.DataType.build("TIMESTAMP"))
    schema = node.args.get("expression")
    if isinstance(node, exp.FromJson) and isinstance(schema, exp.Literal):
        dtype = exp.DataType.build(schema.name, dialect="databricks")
        spec = json.dumps(duckdb_json_spec(dtype))
        return exp.Anonymous(
            this="from_json",
            expressions=[
                exp.TryCast(this=node.this, to=exp.DataType.build("JSON")),
                exp.Literal.string(spec),
            ],
        )
    if isinstance(node, exp.JSONExtractScalar) and not isinstance(node.this, exp.TryCast):
        updated = node.copy()
        updated.set("this", exp.TryCast(this=node.this, to=exp.DataType.build("JSON")))
        return updated
    if isinstance(node, exp.Anonymous) and node.name.lower() == "get":
        array, index = node.expressions
        return exp.Anonymous(
            this="list_extract",
            expressions=[array, exp.Add(this=index, expression=exp.Literal.number(1))],
        )
    if isinstance(node, exp.ArraySize) and "_attr_provenance" in node.this.sql("duckdb"):
        return exp.Anonymous(this="cardinality", expressions=[node.this])
    if isinstance(node, exp.JSONFormat) and isinstance(node.this, exp.Struct):
        parts: List[str] = []
        for prop in node.this.expressions:
            if isinstance(prop, exp.PropertyEQ):
                key_name = prop.this.name
                val_sql = prop.expression.sql("duckdb")
                parts.append(
                    f"CASE WHEN ({val_sql}) IS NOT NULL THEN "
                    f"'\"{key_name}\":' || CAST(to_json({val_sql}) AS VARCHAR) END"
                )
        expr_sql = (
            "'{' || array_to_string(list_filter(["
            + ", ".join(parts)
            + "], _p -> _p IS NOT NULL), ',') || '}'"
        )
        return sqlglot.parse_one(expr_sql, read="duckdb")
    return node


_NAME_PART = r"(?:`[^`]+`|\w+)"
_NAME = re.compile(rf"{_NAME_PART}(?:\.{_NAME_PART})*")
_NO_SUCH_COLUMN = "No matching columns found that match regex"
_WHOLE_NUMBER_COLUMNS = frozenset({"TINYINT", "SMALLINT", "INTEGER", "BIGINT"})
_FRACTION = re.compile(r"DOUBLE|FLOAT|DECIMAL\(\d+,\s*[1-9]\d*\)")


def _translated(sql: str, identifiers: Mapping[str, str], strict: bool) -> exp.Expr:
    """The statement as a DuckDB tree, refused first when it is in a form only
    DuckDB takes. ``strict`` asks for a value for every IDENTIFIER() clause."""
    substituted = _IDENTIFIER_CLAUSE.sub(
        lambda m: (
            identifiers[m.group(1)] if strict or m.group(1) in identifiers else f"`{m.group(1)}`"
        ),
        sql,
    )
    flat = _RELATION.sub(lambda m: f"`{m.group(2)}__{m.group(3)}`", substituted)
    tree = sqlglot.parse_one(flat, read="databricks")
    forms = duckdb_only_forms(flat, [tree])
    if forms:
        raise DeltaRefusal(f"{forms[0]}. A SQL warehouse refuses the statement.")
    return tree.transform(_transform_spark_node)


def _where_alias_probe(tree: exp.Expr) -> Optional[str]:
    """The statement with each name in a WHERE that is also a name of its select
    list made to resolve against the columns of FROM alone, as a SQL warehouse
    resolves it: DuckDB falls back to the select list. It is only explained, never
    run; None when no WHERE holds such a name."""
    if isinstance(tree, exp.Insert):
        if tree.expression is None:
            return None
        tree = tree.expression
    probe = tree.copy()
    found = False
    for select in probe.find_all(exp.Select):
        where = select.args.get("where")
        if where is None:
            continue
        named = {item.alias.lower() for item in select.expressions if isinstance(item, exp.Alias)}
        for column in list(where.find_all(exp.Column)):
            if (
                column.table
                or column.name.lower() not in named
                or column.find_ancestor(exp.Select) is not select
            ):
                continue
            pattern = exp.Literal.string(f"(?i)^{re.escape(column.name)}$")
            column.replace(exp.Anonymous(this="COLUMNS", expressions=[pattern]))
            found = True
    return f"EXPLAIN {probe.sql('duckdb')}" if found else None


@functools.lru_cache(maxsize=512)
def _cached_for_duckdb(
    sql: str, id_items: Tuple[Tuple[str, str], ...]
) -> Tuple[str, Optional[str]]:
    tree = _translated(sql, dict(id_items), strict=False)
    return tree.sql("duckdb"), _where_alias_probe(tree)


def for_duckdb(sql: str, identifiers: Optional[Mapping[str, str]] = None) -> str:
    """Transpiles a single Databricks SQL statement or query to DuckDB SQL."""
    items = tuple(sorted(identifiers.items())) if identifiers else ()
    return _cached_for_duckdb(sql, items)[0]


@dataclass(frozen=True)
class _Stored:
    """The values a statement stores, as a query DuckDB can describe, and the
    columns of ``target`` they go to: those named, those of the query's own names,
    or the table's in its order."""

    query: str
    target: str
    columns: Optional[Tuple[str, ...]] = None
    by_name: bool = False


@dataclass(frozen=True)
class _Dml:
    statements: Tuple[str, ...]
    # Counts the target's rows outside a REPLACE WHERE predicate: the insert may add none.
    outside_predicate: Optional[str] = None
    # Counts the target rows a MERGE source matches more than once.
    matched_twice: Optional[str] = None
    # Fails to bind when a WHERE names a column of its select list.
    alias_probe: Optional[str] = None
    stored: Tuple[_Stored, ...] = ()


def _refuse_nested_subqueries(tree: exp.Expr, conditions: Sequence[exp.Expr]) -> None:
    """Delta refuses a subquery inside a subquery in the condition of a MERGE; the
    same shape is refused here in a DELETE and an UPDATE, which a SQL warehouse of
    2026 takes."""
    for condition in conditions:
        for outer in condition.find_all(exp.Select):
            if any(inner is not outer for inner in outer.find_all(exp.Select)):
                raise DeltaRefusal(
                    f"{UNSUPPORTED_SUBQUERY}: {tree.key.upper()} condition nests a subquery "
                    "inside a subquery, which Delta refuses."
                )


def _merge_conditions(tree: exp.Merge) -> List[exp.Expr]:
    conditions: List[exp.Expr] = [tree.args["on"]]
    for when in tree.args["whens"].expressions:
        condition = when.args.get("condition")
        if condition is not None:
            conditions.append(condition)
    return conditions


def _count_sql(target: exp.Expr, where: exp.Expr) -> str:
    return (
        exp.select(exp.Count(this=exp.Star()))
        .from_(target.copy())
        .where(exp.not_(exp.func("coalesce", where.copy(), exp.false())))
        .sql("duckdb")
    )


def _matched_twice_sql(tree: exp.Merge) -> Optional[str]:
    matched = [when for when in tree.args["whens"].expressions if when.args.get("matched")]
    # Delta lets a source match a target row twice when every match is deleted.
    if all(
        when.args.get("condition") is None and when.args["then"].name.upper() == "DELETE"
        for when in matched
    ):
        return None
    target = tree.this
    alias = target.alias_or_name
    matches: exp.Expr = tree.args["on"].copy()
    conditions = [when.args.get("condition") for when in matched]
    if all(condition is not None for condition in conditions):
        # When every WHEN MATCHED clause has a condition, a source row counts as a
        # match only where one of them holds: the conditions narrow the match.
        narrowed = exp.or_(*[exp.paren(condition.copy()) for condition in conditions if condition])
        matches = exp.and_(exp.paren(matches), exp.paren(narrowed))
    twice = (
        exp.select(exp.column("rowid", table=alias))
        .from_(target.copy())
        .join(tree.args["using"].copy(), on=matches)
        .group_by(exp.column("rowid", table=alias))
        .having(exp.Count(this=exp.Star()) > 1)
    )
    return exp.select(exp.Count(this=exp.Star())).from_(twice.subquery("m")).sql("duckdb")


def _values_query(pairs: Sequence[Tuple[str, exp.Expr]], *sources: exp.Expr) -> exp.Select:
    query = exp.select(
        *[exp.alias_(value.copy(), f"_v{index}") for index, (_, value) in enumerate(pairs)]
    ).from_(sources[0].copy())
    for source in sources[1:]:
        query = query.join(source.copy(), join_type="cross")
    return query


def _assignments(update: exp.Expr) -> List[Tuple[str, exp.Expr]]:
    return [
        (item.this.name, item.expression) for item in update.expressions if type(item) is exp.EQ
    ]


def _stored(tree: exp.Expr) -> Tuple[_Stored, ...]:
    """What an INSERT, an UPDATE or a MERGE stores, for the check that no fraction
    goes to a whole-number column."""
    if isinstance(tree, exp.Insert) and tree.expression is not None:
        listed = isinstance(tree.this, exp.Schema)
        target = tree.this.this if listed else tree.this
        return (
            _Stored(
                tree.expression.sql("duckdb"),
                target.name,
                tuple(column.name for column in tree.this.expressions) if listed else None,
                bool(tree.args.get("by_name")),
            ),
        )
    if isinstance(tree, exp.Update):
        assigned = _assignments(tree)
        query = _values_query(assigned, tree.this).sql("duckdb")
        return (_Stored(query, tree.this.name, tuple(name for name, _ in assigned)),)
    if isinstance(tree, exp.Merge):
        target, source = tree.this, tree.args["using"]
        pairs: List[Tuple[str, exp.Expr]] = []
        whole_rows = False
        for when in tree.args["whens"].expressions:
            then = when.args["then"]
            if isinstance(then, exp.Update):
                pairs += _assignments(then)
                whole_rows = whole_rows or any(isinstance(i, exp.Star) for i in then.expressions)
            elif isinstance(then, exp.Insert):
                if isinstance(then.this, exp.Tuple) and isinstance(then.expression, exp.Tuple):
                    names = [column.name for column in then.this.expressions]
                    pairs += list(zip(names, then.expression.expressions, strict=True))
                whole_rows = whole_rows or isinstance(then.this, exp.Star)
        found: List[_Stored] = []
        if pairs:
            query = _values_query(pairs, target, source).sql("duckdb")
            found.append(_Stored(query, target.name, tuple(name for name, _ in pairs)))
        if whole_rows:
            rows = exp.select("*").from_(source.copy()).sql("duckdb")
            found.append(_Stored(rows, target.name, by_name=True))
        return tuple(found)
    return ()


@functools.lru_cache(maxsize=512)
def _cached_transpile_dml(sql: str, id_items: Tuple[Tuple[str, str], ...]) -> _Dml:
    tree = _translated(sql, dict(id_items), strict=True)
    probe, stored = _where_alias_probe(tree), _stored(tree)
    if isinstance(tree, (exp.Delete, exp.Update)):
        where = tree.args.get("where")
        _refuse_nested_subqueries(tree, [where] if where is not None else [])
    if isinstance(tree, exp.Merge):
        _refuse_nested_subqueries(tree, _merge_conditions(tree))
        return _Dml(
            (tree.sql("duckdb"),),
            matched_twice=_matched_twice_sql(tree),
            alias_probe=probe,
            stored=stored,
        )
    if isinstance(tree, exp.Insert):
        target = tree.this.this if isinstance(tree.this, exp.Schema) else tree.this
        if tree.args.get("overwrite"):
            cleaned = tree.copy()
            cleaned.set("overwrite", False)
            return _Dml(
                (exp.Delete(this=target.copy()).sql("duckdb"), cleaned.sql("duckdb")),
                alias_probe=probe,
                stored=stored,
            )
        where = tree.args.get("where")
        if where is not None:
            if isinstance(tree.this, exp.Schema):
                raise DeltaRefusal(
                    "A column list before REPLACE WHERE needs Databricks Runtime 19; write "
                    "INSERT INTO t BY NAME REPLACE WHERE."
                )
            cleaned = tree.copy()
            cleaned.set("where", None)
            cond = where.this if isinstance(where, exp.Where) else where
            return _Dml(
                (
                    exp.Delete(this=target.copy(), where=exp.Where(this=cond.copy())).sql("duckdb"),
                    cleaned.sql("duckdb"),
                ),
                outside_predicate=_count_sql(target, cond),
                alias_probe=probe,
                stored=stored,
            )
    return _Dml((tree.sql("duckdb"),), alias_probe=probe, stored=stored)


def _transpile_dml(sql: str, identifiers: Mapping[str, str]) -> _Dml:
    """Transpiles Databricks SQL (including INSERT OVERWRITE and REPLACE WHERE) into
    one or two atomic DuckDB statements, with the checks Delta makes and DuckDB does
    not."""
    return _cached_transpile_dml(sql, tuple(sorted(identifiers.items())))


class StatefulWarehouse(WarehouseState):
    """Executes canonical SQL statements against an embedded DuckDB engine."""

    def __init__(self, plan: Optional[task4.SurvivorshipPlan] = None) -> None:
        super().__init__(plan)
        self._db = connect()
        # The probes that passed; a statement is probed once.
        self._probed: Set[str] = set()
        self._flat_to_quoted: Dict[str, str] = {}
        self._rf_counter = 0
        # The API and the MCP tools read from worker threads; one connection serves
        # one statement at a time.
        self._lock = threading.RLock()

    def execute(
        self, statement: str, params: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        """Executes ``statement`` and formats cells as Databricks ``JSON_ARRAY`` text."""
        with self._lock:
            return [[result_cell(cell) for cell in row] for row in self._run(statement, params)]

    def _run(self, statement: str, params: Optional[Mapping[str, str]] = None) -> List[List[Any]]:
        values = dict(params or {})
        for name in _IDENTIFIER_CLAUSE.findall(statement):
            dotted = _DOTTED_RELATION.fullmatch(values.get(name, ""))
            if dotted:
                values[name] = "`" + "`.`".join(dotted.groups()) + "`"
        self.executed.append(statement)
        self._refuse_what_is_no_name(statement, values)
        if statement == CHANGE_DATA_FEED_CHECK:
            return self._cdf_check(values)
        if statement == COLUMNS_READ:
            return self._columns_read(values)
        if statement.startswith("CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("):
            return self._create_table(statement, values)
        if statement.startswith(ADD_COLUMNS_PREFIX):
            return self._add_columns(statement, values)
        replaced = REPLACED_TABLE.match(statement)
        if replaced is not None:
            return self._replace_table(replaced.group(1), statement[replaced.end() :])
        semantic = self._semantic(statement, values)
        if semantic is not None:
            return semantic
        if statement.startswith(
            ("CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS ", "ALTER VIEW IDENTIFIER(:view) AS ")
        ):
            return self._refresh_view(statement, values)
        try:
            return self._execute_sql(statement, values)
        except duckdb.InvalidInputException as error:
            # Only the error the translated statement itself raised: DuckDB quotes
            # the statement in its other errors, and with it these names.
            for name, why in ANSI_REFUSALS.items():
                if str(error) == f"Invalid Input Error: {name}":
                    raise DeltaRefusal(
                        f"{name}: {why}. A SQL warehouse refuses it in ANSI mode."
                    ) from error
            raise

    @staticmethod
    def _refuse_what_is_no_name(statement: str, values: Mapping[str, str]) -> None:
        """IDENTIFIER() takes a name of one to three parts and nothing else; the
        value is written into the statement DuckDB runs."""
        for name in _IDENTIFIER_CLAUSE.findall(statement):
            value = values.get(name)
            if value is None:
                continue
            if not _NAME.fullmatch(value):
                raise DeltaRefusal(
                    f"{PARSE_SYNTAX_ERROR}: IDENTIFIER(:{name}) takes a name, plain or in "
                    "backticks, and no other text."
                )
            if len(re.findall(_NAME_PART, value)) > 3:
                raise DeltaRefusal(
                    f"{TOO_MANY_NAME_PARTS}: IDENTIFIER(:{name}) names more than a catalog, "
                    "a schema and a relation."
                )

    def _bound(self, sql: str, scalar_params: Mapping[str, str]) -> Dict[str, str]:
        used = set(_DUCKDB_PARAM.findall(sql))
        return {name: scalar_params[name] for name in used if name in scalar_params}

    def _refuse_alias_in_where(self, probe: Optional[str], params: Mapping[str, str]) -> None:
        if probe is None or probe in self._probed:
            return
        try:
            self._db.execute(probe, self._bound(probe, params))
        except duckdb.BinderException as error:
            if _NO_SUCH_COLUMN in str(error):
                raise DeltaRefusal(
                    f"{UNRESOLVED_COLUMN}: a WHERE clause names a column of its own "
                    "list of results. A SQL warehouse resolves the clause against the "
                    "columns of FROM alone."
                ) from error
        except duckdb.Error:
            # Whatever else is wrong, the statement itself says.
            return
        self._probed.add(probe)

    def _refuse_fraction_stored(self, stored: _Stored, params: Mapping[str, str]) -> None:
        """A SQL warehouse cuts a fraction stored in a whole-number column and
        DuckDB rounds it, so the statement is refused: it casts the value itself."""
        described = f"DESCRIBE SELECT * FROM ({stored.query}) AS _stored"  # noqa: S608
        key = f"{stored.target}: {described}"
        if key in self._probed:
            return
        # Describing a statement plans it, which for a statement over the views
        # costs as much as running it. What it answers follows from the statement
        # and from the tables and views as they are declared, so one that passed
        # over the same declarations, in any warehouse of this process, passes.
        declared = (str(self._db.execute(_DECLARED).fetchall()), key)
        if declared in _WHOLE_NUMBERS_KEPT:
            self._probed.add(key)
            return
        try:
            table = self._db.execute(f'PRAGMA table_info("{stored.target}")').fetchall()
            values = self._db.execute(described, self._bound(described, params)).fetchall()
        except duckdb.Error:
            return
        kinds = {str(row[1]).lower(): str(row[2]) for row in table}
        if stored.columns is not None:
            names = list(stored.columns)
        elif stored.by_name:
            names = [str(row[0]) for row in values]
        else:
            names = [str(row[1]) for row in table]
        for name, value in zip(names, values, strict=False):
            if kinds.get(name.lower()) in _WHOLE_NUMBER_COLUMNS and _FRACTION.fullmatch(
                str(value[1])
            ):
                raise DeltaRefusal(
                    f"a {value[1]} is stored in the whole-number column {name}: a SQL "
                    "warehouse cuts the fraction and DuckDB rounds it. Cast the value."
                )
        self._probed.add(key)
        _WHOLE_NUMBERS_KEPT.add(declared)

    def _create_table(self, statement: str, p: Mapping[str, str]) -> List[List[Any]]:
        table = p["table"]
        flat = flat_relation_name(table)
        self._flat_to_quoted[flat] = table
        if table not in self.columns:
            body = statement.split("IDENTIFIER(:table) (", 1)[1].rsplit(") COMMENT", 1)[0]
            defs = split_column_defs(body)
            self.columns[table] = [name for name, _ in defs]
            self.change_data_feed[table] = "'delta.enableChangeDataFeed' = 'true'" in statement
            self.tables.setdefault(table, [])
            ddl = re.sub(r"\) COMMENT '.*$", ")", statement, flags=re.S)
            self._db.execute(for_duckdb(ddl, {"table": table}))
            if self.tables[table]:
                self._flush_table_to_db(table)
            self._dirty_from_python.discard(table)
        return []

    def _replace_table(self, table: str, select: str) -> List[List[Any]]:
        """A table and its rows replaced by those of ``select``, in one step."""
        self._sync_dirty_to_db()
        self._refuse_alias_in_where(_cached_for_duckdb(select, ())[1], {})
        flat = flat_relation_name(table)
        self._db.execute(f'CREATE OR REPLACE TABLE "{flat}" AS {for_duckdb(select)}')
        return []

    def _add_columns(self, statement: str, p: Mapping[str, str]) -> List[List[Any]]:
        table = p["table"]
        flat = flat_relation_name(table)
        body = statement.split(" ADD COLUMNS (", 1)[1].rsplit(")", 1)[0]
        defs = split_column_defs(body)
        existing = {c.lower() for c in self.columns[table]}
        db_cols = {
            str(r[1]).lower() for r in self._db.execute(f'PRAGMA table_info("{flat}")').fetchall()
        }
        for name, dtype_str in defs:
            if name.lower() in existing:
                raise AssertionError(f"Column {name} already exists")
            self.columns[table].append(name)
            for row in self.tables.setdefault(table, []):
                row[name] = None
            if name.lower() not in db_cols:
                duck_type = exp.DataType.build(dtype_str, dialect="databricks").sql("duckdb")
                self._db.execute(f'ALTER TABLE "{flat}" ADD COLUMN "{name}" {duck_type}')
        return []

    def _columns_read(self, p: Mapping[str, str]) -> List[List[Any]]:
        """A view's columns are listed in the information schema as a table's are."""
        catalog = p["columns"].split(".", 1)[0]
        view = f"{catalog}.`{p['schema']}`.`{p['table_name']}`"
        if view in self.columns or view not in self.views:
            return super()._columns_read(p)
        described = self._db.execute(f'PRAGMA table_info("{flat_relation_name(view)}")')
        return [[str(row[1]).lower()] for row in described.fetchall()]

    def _refresh_view(self, statement: str, p: Mapping[str, str]) -> List[List[Any]]:
        view = p["view"]
        body = statement.split(" AS ", 1)[1]
        if statement.startswith("ALTER") or view not in self.views:
            self.views[view] = body
            flat = flat_relation_name(view)
            self._db.execute(f'CREATE OR REPLACE VIEW "{flat}" AS {for_duckdb(body)}')
            self._refuse_alias_in_where(_cached_for_duckdb(body, ())[1], {})
        return []

    def _flush_table_to_db(self, table: str) -> None:
        if table not in self.columns:
            return
        flat = flat_relation_name(table)
        cols = self.columns[table]
        db_cols = [str(r[1]) for r in self._db.execute(f'PRAGMA table_info("{flat}")').fetchall()]
        active_cols = [c for c in cols if c in db_cols]
        self._db.execute(f'DELETE FROM "{flat}"')  # noqa: S608
        rows = self.tables.get(table, [])
        if rows and active_cols:
            col_sql = ", ".join(f'"{c}"' for c in active_cols)
            placeholders = ", ".join("?" for _ in active_cols)
            payload = [[row.get(c) for c in active_cols] for row in rows]
            self._db.executemany(
                f'INSERT INTO "{flat}" ({col_sql}) VALUES ({placeholders})',  # noqa: S608
                payload,
            )

    def _sync_dirty_to_db(self) -> None:
        for table in list(self._dirty_from_python):
            if table in self.columns:
                self._flush_table_to_db(table)
                self._dirty_from_python.discard(table)

    def _refresh_table_from_db(self, table: str) -> None:
        if table not in self.columns:
            return
        flat = flat_relation_name(table)
        cursor = self._db.execute(f'SELECT * FROM "{flat}"')  # noqa: S608
        db_names = [d[0] for d in cursor.description]
        declared = self.columns[table]
        fetched = cursor.fetchall()
        out: List[Row] = []
        for raw_row in fetched:
            by_name = {k: stored_cell(v) for k, v in zip(db_names, raw_row, strict=True)}
            out.append({col: by_name.get(col) for col in declared})
        self.tables[table] = out
        self._dirty_from_python.discard(table)

    def _stage_read_files(self, sql: str, params: Dict[str, str]) -> Tuple[str, List[str]]:
        temps: List[str] = []
        slot = 0

        def replace_rf(match: "re.Match[str]") -> str:
            nonlocal slot
            param_name, schema_text = match.group(1), match.group(2)
            path = params[param_name]
            assert self.volume is not None, "StatefulWarehouse.volume is required for read_files"
            file_rows = self.volume.files[path]
            defs = split_column_defs(schema_text)
            temp_name = f"_rf_{slot}"
            slot += 1
            temps.append(temp_name)
            self._db.execute(f'DROP TABLE IF EXISTS "{temp_name}"')
            col_defs = ", ".join(
                f'"{name}" {exp.DataType.build(dtype, dialect="databricks").sql("duckdb")}'
                for name, dtype in defs
            )
            self._db.execute(f'CREATE TEMP TABLE "{temp_name}" ({col_defs})')
            if file_rows and defs:
                placeholders = ", ".join("?" for _ in defs)
                payload: List[List[Any]] = []
                for item in file_rows:
                    row_vals: List[Any] = []
                    for name, dtype in defs:
                        val = item.get(name) if is_json_object(item) else None
                        if (
                            val is not None
                            and dtype.upper() == "STRING"
                            and not isinstance(val, str)
                        ):
                            val = result_cell(val)
                        row_vals.append(val)
                    payload.append(row_vals)
                self._db.executemany(
                    f'INSERT INTO "{temp_name}" VALUES ({placeholders})',  # noqa: S608
                    payload,
                )
            return f"`{temp_name}`"

        return _READ_FILES.sub(replace_rf, sql), temps

    def _target_table(self, statement: str, params: Mapping[str, str]) -> Optional[str]:
        head = statement.lstrip()
        if not head.startswith(("INSERT ", "MERGE INTO ", "DELETE FROM ", "UPDATE ")):
            return None
        match = _IDENTIFIER_CLAUSE.search(head.split("USING", 1)[0].split("SELECT", 1)[0])
        if match and match.group(1) in params:
            return params[match.group(1)]
        rel_match = _RELATION.search(head)
        return rel_match.group(0) if rel_match else None

    def _execute_sql(self, statement: str, values: Dict[str, str]) -> List[List[Any]]:
        self._sync_dirty_to_db()
        id_names = set(_IDENTIFIER_CLAUSE.findall(statement))
        identifiers = {k: values[k] for k in id_names}
        scalar_params = {k: v for k, v in values.items() if k not in id_names}
        prepared, temps = self._stage_read_files(statement, scalar_params)
        target = self._target_table(statement, values)
        try:
            dml = _transpile_dml(prepared, identifiers)
            stmts = dml.statements
            self._refuse_alias_in_where(dml.alias_probe, scalar_params)
            for stored in dml.stored:
                self._refuse_fraction_stored(stored, scalar_params)
            rows: List[List[Any]] = []
            if dml.matched_twice is not None and self._count(dml.matched_twice, scalar_params):
                raise DeltaRefusal(
                    f"{MATCHED_TWICE}: the MERGE source matches one target row more than once."
                )
            if len(stmts) > 1:
                self._db.execute("BEGIN TRANSACTION")
            try:
                for index, duck_sql in enumerate(stmts):
                    outside = 0
                    last = index == len(stmts) - 1
                    if last and dml.outside_predicate is not None:
                        outside = self._count(dml.outside_predicate, scalar_params)
                    cursor = self._db.execute(duck_sql, self._bound(duck_sql, scalar_params))
                    head = duck_sql.lstrip().upper()
                    if head.startswith(("SELECT", "WITH")):
                        rows = [list(r) for r in cursor.fetchall()]
                    elif last and head.startswith(("DELETE", "UPDATE", "MERGE")):
                        # num_affected_rows, as the warehouse answers a DML statement.
                        rows = [list(r) for r in cursor.fetchall()]
                    if (
                        last
                        and dml.outside_predicate is not None
                        and self._count(dml.outside_predicate, scalar_params) != outside
                    ):
                        raise DeltaRefusal(
                            f"{REPLACE_WHERE_MISMATCH}: an inserted row is outside the "
                            "REPLACE WHERE predicate."
                        )
                if len(stmts) > 1:
                    self._db.execute("COMMIT")
            except Exception:
                if len(stmts) > 1:
                    self._db.execute("ROLLBACK")
                raise
        finally:
            for temp_name in temps:
                self._db.execute(f'DROP TABLE IF EXISTS "{temp_name}"')
        if target is not None and target in self.columns:
            self._refresh_table_from_db(target)
        return rows

    def _count(self, sql: str, scalar_params: Mapping[str, str]) -> int:
        used = set(_DUCKDB_PARAM.findall(sql))
        row = self._db.execute(sql, {k: scalar_params[k] for k in used}).fetchone()
        assert row is not None
        return int(row[0])

    def _semantic(self, statement: str, p: Mapping[str, str]) -> Optional[List[List[Any]]]:
        """Unity Catalog metadata/property/comment/constraint statements."""
        prop = uc_semantics.SEMANTICS_PROPERTY
        keys_prop = uc_semantics.KEYS_PROPERTY
        if statement == uc_semantics.PROPERTY_READ:
            value = self.semantics.get(p["relation"], f"Table does not have property: {prop}")
            # A SQL warehouse answers a view's property without its name.
            return [[value]] if p["relation"] in self.views else [[prop, value]]
        if statement == uc_semantics.KEYS_PROPERTY_READ:
            value = self.semantics.get(
                f"{p['relation']}#keys", f"Table does not have property: {keys_prop}"
            )
            return [[keys_prop, value]]
        if statement == uc_semantics.COLUMN_COMMENTS_READ:
            prefix = (
                f"COMMENT ON COLUMN `{p['columns'].split('`')[1]}`.`{p['schema']}`.`{p['table']}`.`"
            )
            held: Dict[str, str] = {}
            for comment in self.comments:
                if comment.startswith(prefix):
                    column, text = comment[len(prefix) :].split("` IS '", 1)
                    held[column] = text[:-1]
            return [[column, text] for column, text in held.items()]
        if statement.startswith("COMMENT ON "):
            self.comments.append(statement)
            return []
        marker = f"'{prop}' = '"
        if " SET TBLPROPERTIES (" in statement and marker in statement:
            self.semantics[p["relation"]] = statement.split(marker, 1)[1].split("'", 1)[0]
            keys_marker = f"'{keys_prop}' = '"
            if keys_marker in statement:
                self.semantics[f"{p['relation']}#keys"] = statement.split(keys_marker, 1)[1].split(
                    "'", 1
                )[0]
            return []
        if statement == uc_semantics.CONSTRAINT_NAMES:
            suffix = f"`{p['schema']}`.`{p['table']}`"
            return [
                [name]
                for relation, names in self.constraints.items()
                if relation.endswith(suffix)
                for name in names
            ]
        if statement.startswith("ALTER TABLE IDENTIFIER(:relation) DROP CONSTRAINT IF EXISTS "):
            dropped = statement.rsplit(" ", 1)[1].lower()
            existing = self.constraints.get(p["relation"], [])
            self.constraints[p["relation"]] = [c for c in existing if c.lower() != dropped]
            return []
        if statement.startswith("ALTER TABLE IDENTIFIER(:relation) ADD CONSTRAINT "):
            name = statement.split(" ADD CONSTRAINT ", 1)[1].split(" ", 1)[0]
            self.constraints.setdefault(p["relation"], []).append(name)
            return []
        if " WITH METRICS LANGUAGE YAML AS $$" in statement:
            self.metric_views.setdefault(p["view"], statement.split("$$", 1)[1])
            return []
        if statement.startswith("ALTER VIEW IDENTIFIER(:view) AS $$"):
            self.metric_views[p["view"]] = statement.split("$$", 1)[1]
            return []
        return None

    def close(self) -> None:
        self._db.close()

    def relation_columns(self, relation: str) -> List[str]:
        """The columns of a table or view, in order, as DuckDB holds it."""
        with self._lock:
            self.refresh_views()
            flat = flat_relation_name(relation)
            cursor = self._db.execute(f'SELECT * FROM "{flat}" LIMIT 0')  # noqa: S608
            return [column[0] for column in cursor.description]

    def relation_types(self, relation: str) -> List[Tuple[str, str]]:
        """The columns of a table or view, in order, each with its type as a SQL
        warehouse's ``DESCRIBE QUERY`` writes it."""
        with self._lock:
            self.refresh_views()
            described = self._db.execute(f'DESCRIBE "{flat_relation_name(relation)}"').fetchall()
            return [
                (
                    str(row[0]),
                    exp.DataType.build(str(row[1]), dialect="duckdb").sql("databricks").lower(),
                )
                for row in described
            ]

    def refresh_views(self) -> None:
        """Binds every view again to its tables as they are now, in the order the
        views were created: a table that gained a column since leaves a view of
        DuckDB's stale, where a warehouse reads the table as it is."""
        with self._lock:
            self._sync_dirty_to_db()
            for view, body in self.views.items():
                flat = flat_relation_name(view)
                self._db.execute(f'CREATE OR REPLACE VIEW "{flat}" AS {for_duckdb(body)}')

    def view_rows(self, view: str) -> List[Row]:
        """Executes the stored Gold or DQ view directly in DuckDB."""
        self._sync_dirty_to_db()
        flat = flat_relation_name(view)
        if view in self.views:
            self._db.execute(f'CREATE OR REPLACE VIEW "{flat}" AS {for_duckdb(self.views[view])}')
        cursor = self._db.execute(f'SELECT * FROM "{flat}"')  # noqa: S608
        names = [d[0] for d in cursor.description]
        return [
            {k: stored_cell(v) for k, v in zip(names, values, strict=True)}
            for values in cursor.fetchall()
        ]


def eval_cleansed_sql(expr_sql: str, rows: Sequence[Mapping[str, Any]]) -> List[Any]:
    """Evaluates a Databricks SQL expression over cleansed rows directly in DuckDB."""
    if not rows:
        return []
    conn = connect()
    try:
        conn.execute(
            "CREATE TABLE r (n INT, source_record_id VARCHAR, entity_type VARCHAR, "
            "c4_level VARCHAR, csdm_class VARCHAR, attributes_json VARCHAR)"
        )
        payload = [
            [
                idx,
                row.get("source_record_id"),
                row.get("entity_type"),
                row.get("c4_level"),
                row.get("csdm_class"),
                row.get("attributes_json"),
            ]
            for idx, row in enumerate(rows)
        ]
        conn.executemany("INSERT INTO r VALUES (?, ?, ?, ?, ?, ?)", payload)
        duck_expr = for_duckdb(f"SELECT {expr_sql} FROM r ORDER BY n")  # noqa: S608
        return [stored_cell(val) for (val,) in conn.execute(duck_expr).fetchall()]
    finally:
        conn.close()


def duckdb_snapshot(
    plan: task4.SurvivorshipPlan, rows: Sequence[Mapping[str, Any]]
) -> List[Dict[str, Any]]:
    """Evaluates ``SurvivorshipPlan`` SQL over pivot ``rows`` directly in DuckDB."""
    if not rows:
        return []
    pivot_cols = ["enterprise_entity_id", "contributing_sources", "last_seen_batch_id"] + [
        rule.column(source) for rule in plan.rules for source in rule.sources
    ]
    # A value its source rolled up, and the rank that came with it, a number.
    ranks = {rule.rolled_up_columns()[1] for rule in plan.rules if rule.rolled_up_columns()}
    pivot_cols += [column for rule in plan.rules for column in rule.rolled_up_columns()]
    conn = connect()
    try:
        col_defs = ", ".join(
            f'"{c}" VARCHAR[]'
            if c == "contributing_sources"
            else f'"{c}" INT'
            if c in ranks
            else f'"{c}" VARCHAR'
            for c in pivot_cols
        )
        conn.execute(f'CREATE TABLE "pivot" (n INT, {col_defs})')
        placeholders = ", ".join("?" for _ in range(len(pivot_cols) + 1))
        payload = [[idx, *(r.get(c) for c in pivot_cols)] for idx, r in enumerate(rows)]
        conn.executemany(f'INSERT INTO "pivot" VALUES ({placeholders})', payload)  # noqa: S608
        query = for_duckdb(
            f"SELECT {plan.snapshot_columns_sql()} FROM "  # noqa: S608
            f"(SELECT n, {plan.survived_sql()} FROM `pivot`) s ORDER BY s.n"
        )
        cursor = conn.execute(query)
        names = [d[0] for d in cursor.description]
        out: List[Dict[str, Any]] = []
        for raw_vals in cursor.fetchall():
            item = {k: stored_cell(v) for k, v in zip(names, raw_vals, strict=True)}
            prov = item.get("_attr_provenance")
            if isinstance(prov, dict):
                item["_attr_provenance"] = {
                    attr: prov[attr] for attr in task4.ENTITY_ATTRIBUTES if attr in prov
                }
            out.append(item)
        return out
    finally:
        conn.close()
