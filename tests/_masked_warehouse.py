"""The stateful warehouse of ``_fakewarehouse`` with what a masked publication
needs (ADR 0061): it describes a query, writes the table of a view's masked
rows, and answers a view as a member of the unmasked group or as anyone else.

DuckDB cannot run the bodies of the masking functions, which are Databricks
SQL (``secret()``, ``conv``, look-behind patterns). Here each is a macro that
looks its argument up in a table this warehouse fills, before a statement that
calls it, with what the SQL function returns: the pseudonyms of
``ardoq_sync.masking.pseudonyms`` and, for free text, the placeholders of
``SQL_EMBEDDED``. That the two agree is checked on a live warehouse
(``docs/testing.md``); what runs here for real is everything around them: which
column of which view is masked and how, the table the rows are written to and
the view that chooses between it and its own query.
"""

import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from _fakewarehouse import StatefulWarehouse, flat_relation_name, for_duckdb
from sqlglot import exp

from ardoq_sync.canonical import survivorship as task4
from ardoq_sync.masking.names import is_placeholder
from ardoq_sync.masking.pseudonyms import KIND_ID, NAME_DIGITS, NAME_PREFIX, Pseudonymizer
from ardoq_sync.masking.text_patterns import (
    HIDDEN_PART,
    IPV6_PATTERN,
    KEPT_ADDRESSES,
    MAC_PATTERN,
    SHOWN_LAST,
    SHOWN_LAST_VALUES,
)
from ardoq_sync.masking.views import FUNCTION_PREFIX, MASKED_TABLE_SUFFIX, SQL_EMBEDDED

KEY = bytes(range(32))
_FUNCTION = re.compile(rf"`\w+`\.`\w+`\.`({FUNCTION_PREFIX}\w+)`")
_CREATE_FUNCTION = "CREATE OR REPLACE FUNCTION "
_DESCRIBE = "DESCRIBE QUERY "
_MASKED_TABLE = re.compile(r"^CREATE OR REPLACE TABLE (`\w+`\.`\w+`\.`\w+`) COMMENT '[^']*' AS ")
_CALL = re.compile(rf"`{FUNCTION_PREFIX}(\w+)`\(`(\w+)`\)")
_FINGERPRINT = re.compile(
    rf"^SELECT substr\(`\w+`\.`\w+`\.`{FUNCTION_PREFIX}digest`\('(\w+)', '([\w-]+)'\), 1, (\d+)\)$"
)
_PLAIN = re.compile(r"^\w+\.\w+\.\w+$")
_MEMBER = "ardoq_test_member"
_MAP = "ardoq_test_map_"
_IPV4 = re.compile(r"^[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,3}(/[0-9]{1,2})?$")


def scrubbed(value: str) -> str:
    """Free text as the SQL text function leaves it."""
    for pattern, placeholder in SQL_EMBEDDED:
        # The warehouse writes a group ``$1``, Python ``\\g<1>``.
        value = re.sub(pattern, re.sub(r"[$]([0-9])", r"\\g<\1>", placeholder), value)
    return value


def masked_id(pseudonyms: Pseudonymizer, value: str) -> str:
    """An identifier as the SQL id function returns it."""
    for kind, pattern in SHOWN_LAST_VALUES.items():
        if re.fullmatch(pattern, value):
            return HIDDEN_PART[kind] + value[-SHOWN_LAST:]
    return NAME_PREFIX + pseudonyms.digest(KIND_ID, value.lower())[:NAME_DIGITS]


def masked_ip(pseudonyms: Pseudonymizer, value: str) -> str:
    """An address, or text that holds some, as the SQL ip function returns it."""
    if value in KEPT_ADDRESSES or re.fullmatch(MAC_PATTERN, value):
        return value
    if re.fullmatch(IPV6_PATTERN, value) or _IPV4.match(value):
        return pseudonyms.address(value)
    return scrubbed(value)


def _kept(function: Callable[[str], str]) -> Callable[[str], str]:
    """``function`` for any value but a source's word for having none, which
    every SQL masking function returns as it is."""
    return lambda value: value if is_placeholder(value) else function(value)


def masking_functions(pseudonyms: Pseudonymizer) -> Dict[str, Callable[[str], str]]:
    """What each SQL masking function returns for a value that is neither null
    nor empty, by the function's name after ``FUNCTION_PREFIX``, for the key
    ``pseudonyms`` holds."""
    return {
        "name": _kept(pseudonyms.name),
        "email": _kept(pseudonyms.email),
        "id": _kept(lambda value: masked_id(pseudonyms, value)),
        "text": _kept(scrubbed),
        "ip": _kept(lambda value: masked_ip(pseudonyms, value)),
    }


class MaskedWarehouse(StatefulWarehouse):
    """A warehouse whose reader is, or is not, in the unmasked group."""

    def __init__(self, plan: Optional[task4.SurvivorshipPlan] = None) -> None:
        super().__init__(plan)
        self.pseudonyms = Pseudonymizer(KEY)
        self.masked_tables: List[str] = []
        self._db.execute(f"CREATE TABLE {_MEMBER} (member BOOLEAN)")
        self._db.execute(f"INSERT INTO {_MEMBER} VALUES (TRUE)")  # noqa: S608
        self._db.execute(
            f"CREATE MACRO is_account_group_member(g) AS (SELECT member FROM {_MEMBER})"  # noqa: S608
        )
        self._db.execute("CREATE MACRO bround(x) AS round_even(x, 0)")
        factor = repr(self.pseudonyms.cost_factor)
        self._db.execute(f"CREATE MACRO {FUNCTION_PREFIX}cost_factor() AS CAST({factor} AS DOUBLE)")
        self._functions = masking_functions(self.pseudonyms)
        for name in self._functions:
            self._db.execute(f"CREATE TABLE {_MAP}{name} (v VARCHAR, m VARCHAR)")
            self._db.execute(
                f"CREATE MACRO {FUNCTION_PREFIX}{name}(x) AS CASE WHEN x IS NULL OR x = '' "  # noqa: S608
                f"THEN x ELSE (SELECT any_value(m) FROM {_MAP}{name} WHERE v = x) END"
            )

    def read_as(self, member: bool) -> None:
        """Who reads from now on: a member of the unmasked group, or not."""
        self._db.execute(f"UPDATE {_MEMBER} SET member = ?", [member])  # noqa: S608

    def _run(self, statement: str, params: Optional[Mapping[str, str]] = None) -> List[List[Any]]:
        if statement.startswith(_CREATE_FUNCTION):
            self.executed.append(statement)
            return []
        if statement.startswith(_DESCRIBE):
            self.executed.append(statement)
            return self._describe(statement[len(_DESCRIBE) :])
        fingerprint = _FINGERPRINT.match(statement)
        if fingerprint is not None:
            self.executed.append(statement)
            kind, of, digits = fingerprint.groups()
            return [[self.pseudonyms.digest(kind, of)[: int(digits)]]]
        written = _MASKED_TABLE.match(statement)
        if written is not None:
            self.executed.append(statement)
            return self._write(written.group(1), statement[written.end() :])
        # The sync names a relation without quotes; the model holds it quoted.
        named = {
            name: "`" + "`.`".join(value.split(".")) + "`" if _PLAIN.fullmatch(value) else value
            for name, value in (params or {}).items()
        }
        return super()._run(_FUNCTION.sub(r"\1", statement), named)

    def _describe(self, body: str) -> List[List[Any]]:
        self._sync_dirty_to_db()
        described = self._db.execute(f"DESCRIBE {for_duckdb(body)}").fetchall()
        return [
            [str(row[0]), exp.DataType.build(str(row[1]), dialect="duckdb").sql("databricks")]
            for row in described
        ]

    def _write(self, table: str, select: str) -> List[List[Any]]:
        self._sync_dirty_to_db()
        query = for_duckdb(_FUNCTION.sub(r"\1", select))
        self._learn(select)
        self._db.execute(f'CREATE OR REPLACE TABLE "{flat_relation_name(table)}" AS {query}')
        # The stored rows of a view are written by a statement of the same form
        # and are not masked.
        if table.endswith(f"{MASKED_TABLE_SUFFIX}`") and table not in self.masked_tables:
            self.masked_tables.append(table)
        return []

    def _learn(self, select: str) -> None:
        """Works out, for each value a masking function is about to be given,
        what it returns: in every column the statement gives it, so each
        function's table is emptied once, before any of them is read."""
        source = for_duckdb("SELECT * " + select[select.index(" FROM (") :])  # noqa: S608
        calls = set(_CALL.findall(select))
        for name in {name for name, _ in calls}:
            self._db.execute(f"DELETE FROM {_MAP}{name}")  # noqa: S608
        for name, column in calls:
            values = self._db.execute(
                f'SELECT DISTINCT "{column}" FROM ({source}) WHERE "{column}" <> \'\''  # noqa: S608
            ).fetchall()
            function = self._functions[name]
            if values:
                self._db.executemany(
                    f"INSERT INTO {_MAP}{name} VALUES (?, ?)",  # noqa: S608
                    [[str(value), function(str(value))] for (value,) in values],
                )

    def table_rows(self, relation: str) -> List[List[Any]]:
        """Every row of a table or a view, as whoever reads now is served it."""
        self._sync_dirty_to_db()
        return [
            list(row)
            for row in self._db.execute(
                f'SELECT * FROM "{flat_relation_name(relation)}"'  # noqa: S608
            ).fetchall()
        ]

    def described(self, relation: str) -> List[Tuple[str, str]]:
        """The columns of a table or a view, each with its DuckDB type."""
        self._sync_dirty_to_db()
        rows = self._db.execute(f'DESCRIBE "{flat_relation_name(relation)}"').fetchall()
        return [(str(row[0]), str(row[1])) for row in rows]

    def seed(self, table: str, like: str, rows: Sequence[Sequence[Any]]) -> None:
        """Makes ``table`` with the columns of the relation ``like`` and gives
        it ``rows``."""
        flat = flat_relation_name(table)
        self._db.execute(
            f'CREATE OR REPLACE TABLE "{flat}" AS '  # noqa: S608
            f'SELECT * FROM "{flat_relation_name(like)}" LIMIT 0'
        )
        for row in rows:
            marks = ", ".join("?" for _ in row)
            self._db.execute(f'INSERT INTO "{flat}" VALUES ({marks})', list(row))  # noqa: S608

    def add_row(self, table: str, row: Mapping[str, Any]) -> None:
        """Adds one row to ``table``, as an earlier publication left it; a
        column the row does not name is null."""
        names = ", ".join(f'"{column}"' for column in row)
        marks = ", ".join("?" for _ in row)
        self._db.execute(
            f'INSERT INTO "{flat_relation_name(table)}" ({names}) VALUES ({marks})',  # noqa: S608
            list(row.values()),
        )
