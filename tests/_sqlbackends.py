"""One harness for a test whose SQL runs on either back end (ADR 0058).

A test body written against ``SqlBackend`` runs on the embedded DuckDB model of
``_fakewarehouse`` and, unchanged, on a real Databricks SQL warehouse. The DuckDB
back end needs nothing and is what CI runs. The warehouse back end is built only
when the variables of the live suite are set (``_live``, ``docs/testing.md``): it
signs in as whoever runs it, creates schemas of the run's own under one prefix in
the test catalog, and drops them afterwards, also when a test fails.

Every value a statement carries is a named parameter. A relation is named through
``IDENTIFIER(:name)`` with a name this module quoted, and a column or measure
name is written into a statement only after ``checked_identifier`` took it.
"""

import json
import logging
import re
import unittest
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from decimal import ROUND_HALF_UP, Decimal
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Type,
    cast,
)

from _fakewarehouse import DeltaRefusal, StatefulWarehouse
from _fakewarehouse_state import FakeVolume
from _live import (
    DATABRICKS_CATALOG,
    DATABRICKS_HOST,
    DATABRICKS_WAREHOUSE_ID,
    LiveVolume,
    Workspace,
    have,
    setting,
    unique_prefix,
)

from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import TABLE_COMMENT, quoted
from ardoq_sync.canonical.survivorship import SurvivorshipPlan
from ardoq_sync.registries import RegistryManager
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient, validate_schema_name
from ardoq_sync.store.uc_semantics import MetricView
from ardoq_sync.utils.exceptions import StatementRefusedError

DUCKDB = "duckdb"
DATABRICKS = "databricks"
LIVE_VARIABLES = (DATABRICKS_HOST, DATABRICKS_WAREHOUSE_ID, DATABRICKS_CATALOG)
requires_workspace = unittest.skipUnless(
    have(*LIVE_VARIABLES), f"set {', '.join(LIVE_VARIABLES)} to run on a SQL warehouse"
)
# Statements wait for a warehouse that may be starting.
STATEMENT_WAIT_SECONDS = 900
# The schema the read model and its views are published to, beside the five layers.
READ_MODEL = "read_model"
FILES = "files"
EXPRESSION_TABLE = "expression_cases"
EXPRESSION_COLUMNS: Tuple[str, ...] = (
    "source_record_id",
    "entity_type",
    "c4_level",
    "csdm_class",
    "attributes_json",
)
_IDENTIFIER = re.compile(r"^[A-Za-z0-9_]{1,128}$")
_PREFIX = re.compile(r"^live_[0-9a-f]{8}$")
_MEASURE = re.compile(r"MEASURE\(\s*`?(\w+)`?\s*\)", re.I)
_PAGE = 50
# A number as either back end writes one: no leading zero, sign or space that
# Python's own reading of a number would let pass.
_NUMBER = re.compile(r"-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?")
# As many digits as two engines agree on when each adds doubles in its own order.
_SIGNIFICANT_DIGITS = 12
# A number with a fractional part and no exponent, the form of a decimal.
_PLAIN_FRACTION = re.compile(r"-?(0|[1-9]\d*)\.\d+")
# The fewest decimal places a SQL warehouse keeps when a decimal quotient would
# need more digits than its type holds.
_DECIMAL_SCALE_KEPT = 6
_ERROR_NAME = re.compile(r"\[([A-Z][A-Z0-9_.]+)\]")
# A name of an error class, with its subclass after a dot, as either back end
# writes it in the text ``refusal`` answers.
_CLASS_NAME = re.compile(r"[A-Z][A-Z0-9_]*(?:\.[A-Z][A-Z0-9_]*)*")

Rows = List[Dict[str, Optional[str]]]


def refused_as(said: str, named: str) -> bool:
    """Whether ``said``, what a back end's ``refusal`` answered, names the error
    class ``named`` or a subclass of it: ``INVALID_ARRAY_INDEX`` is not
    ``INVALID_ARRAY_INDEX_IN_ELEMENT_AT``, and ``UNRESOLVED_COLUMN`` is
    ``UNRESOLVED_COLUMN.WITH_SUGGESTION``."""
    return any(name == named or name.startswith(f"{named}.") for name in _CLASS_NAME.findall(said))


def checked_identifier(name: str) -> str:
    """``name`` when it is a plain column, measure or schema name; text of any
    other shape never reaches a statement."""
    if not _IDENTIFIER.fullmatch(name):
        raise ValueError(f"not an identifier: {name!r}")
    return name


def text_cells(rows: Sequence[Sequence[Any]]) -> List[List[Optional[str]]]:
    return [[None if cell is None else str(cell) for cell in row] for row in rows]


def comparable(value: Optional[str]) -> Any:
    """A result cell in a form that is equal on both back ends: a number as a
    number, a timestamp as its instant to the millisecond, which is as far as a
    SQL warehouse answers one, a JSON object or array whatever the order of its
    keys, and any other text as it is. A whole number is compared exactly and a
    fraction to twelve significant digits."""
    if value is None:
        return None
    if _NUMBER.fullmatch(value):
        number = Decimal(value)
        if number == number.to_integral_value() and number.adjusted() < 40:
            return int(number)
        return Decimal(f"{number:.{_SIGNIFICANT_DIGITS - 1}e}")
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:", value):
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return value
        if moment.tzinfo is not None:
            moment = moment.astimezone(timezone.utc).replace(tzinfo=None)
        return moment.replace(microsecond=moment.microsecond // 1000 * 1000).isoformat()
    if value[:1] in "{[":
        try:
            return json.dumps(json.loads(value), sort_keys=True, separators=(",", ":"))
        except ValueError:
            return value
    return value


def same_measure(one: Optional[str], other: Optional[str]) -> bool:
    """Whether two answers of one measure are equal: as ``comparable`` holds them,
    or, for two fractions written without an exponent and each with at least six
    decimal places, to the places of the one written with fewer. A SQL warehouse
    answers a decimal quotient to the scale of its type, rounding half up
    (``try_divide`` of two sums of ``DECIMAL(19,4)`` is a ``DECIMAL(38,9)``), and
    keeps at least six places when it narrows one, where the model answers a
    double. A whole number, or a fraction with fewer places, is compared as
    ``comparable`` compares it."""
    if comparable(one) == comparable(other):
        return True
    if one is None or other is None:
        return False
    if not (_PLAIN_FRACTION.fullmatch(one) and _PLAIN_FRACTION.fullmatch(other)):
        return False
    scale = min(len(one.split(".")[1]), len(other.split(".")[1]))
    if scale < _DECIMAL_SCALE_KEPT:
        return False
    places = Decimal(1).scaleb(-scale)
    return Decimal(one).quantize(places, ROUND_HALF_UP) == Decimal(other).quantize(
        places, ROUND_HALF_UP
    )


def comparable_rows(rows: Rows) -> List[str]:
    return sorted(repr(sorted((k, comparable(v)) for k, v in row.items())) for row in rows)


def differing_rows(got: Rows, expected: Rows, shown: int = 3) -> str:
    """Nothing when the two hold the same rows; otherwise how many rows each
    holds alone, and the first few of each."""
    mine, theirs = comparable_rows(got), comparable_rows(expected)
    if mine == theirs:
        return ""
    held_here, held_there = set(mine), set(theirs)
    only_mine = [row for row in mine if row not in held_there]
    only_theirs = [row for row in theirs if row not in held_here]
    return (
        f"{len(mine)} rows against {len(theirs)}; {len(only_mine)} only here: "
        f"{only_mine[:shown]}; {len(only_theirs)} only there: {only_theirs[:shown]}"
    )


def expanded_measure(metric: MetricView, name: str, depth: int = 0) -> str:
    """A measure's expression with each ``MEASURE(other)`` it holds replaced by
    that measure's own expression, so an engine without metric views evaluates a
    measure made of measures over the view's source."""
    if depth > 8:
        raise ValueError(f"measure {name} refers to itself")
    expression = next(m.expr for m in metric.measures if m.name == name)
    return _MEASURE.sub(
        lambda match: f"({expanded_measure(metric, match.group(1), depth + 1)})", expression
    )


class SqlBackend(ABC):
    """A warehouse and a volume the product's own statements run on, in schemas
    of this run's own."""

    name: str
    catalog: str
    schemas: CanonicalSchemas
    read_model_schema: str

    @property
    @abstractmethod
    def client(self) -> SqlWarehouseClient:
        """The warehouse, as the product's code is handed it."""

    @property
    @abstractmethod
    def store(self) -> DatabricksStore:
        """The volume, as the product's code is handed it."""

    @abstractmethod
    def open(self) -> None:
        """Creates what the run needs."""

    @abstractmethod
    def close(self) -> None:
        """Removes everything ``open`` and the run created."""

    @abstractmethod
    def staged(self) -> List[str]:
        """The staged files the tasks have not consumed."""

    @abstractmethod
    def metric_measures(
        self, schema: str, metric: MetricView, names: Sequence[str]
    ) -> Dict[str, Optional[str]]:
        """Measures of a metric view over all of its rows."""

    @abstractmethod
    def described(self, schema: str, name: str) -> List[Tuple[str, str]]:
        """The columns of a table or view, in its order, each with its type as
        the warehouse's ``DESCRIBE QUERY`` writes it, as a publisher of masked
        views reads them."""

    @abstractmethod
    def _before_read(self) -> None:
        """Whatever the back end needs before a view is read."""

    @property
    @abstractmethod
    def executed(self) -> Sequence[str]:
        """Every statement sent to the engine so far, in order."""

    @abstractmethod
    def refusal(self, statement: str, parameters: Optional[Mapping[str, str]] = None) -> str:
        """Why the engine refuses ``statement``: text that holds the name a SQL
        warehouse gives the error. Fails when the statement runs."""

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Optional[str]]]:
        """Runs one statement; every cell of its result as the text a SQL
        warehouse answers, or None."""
        return text_cells(self.client.execute(statement, parameters))

    def relation(self, schema: str, name: str) -> str:
        return quoted(self.catalog, checked_identifier(schema), checked_identifier(name))

    def read_model_name(self) -> str:
        """``<catalog>.<schema>`` of the read model, as its publisher is given it."""
        return f"{self.catalog}.{self.read_model_schema}"

    def select(
        self, schema: str, name: str, columns: Sequence[str], where: str = "", **values: str
    ) -> Rows:
        """The rows of a table or view by the columns named. ``where`` is text of
        the test itself with named parameters for its ``values``."""
        self._before_read()
        listed = ", ".join(f"`{checked_identifier(column)}`" for column in columns)
        condition = f" WHERE {where}" if where else ""
        rows = self.execute(
            f"SELECT {listed} FROM IDENTIFIER(:relation){condition}",  # noqa: S608 - checked names
            {"relation": self.relation(schema, name), **values},
        )
        return [dict(zip(columns, row, strict=True)) for row in rows]

    def count(self, schema: str, name: str) -> int:
        self._before_read()
        rows = self.execute(
            "SELECT count(*) FROM IDENTIFIER(:relation)",  # noqa: S608 - a parameter
            {"relation": self.relation(schema, name)},
        )
        return int(str(rows[0][0]))

    def read_whole(self, schema: str, name: str) -> List[List[Optional[str]]]:
        """Every row of a table or view with every column it has, so that each
        column's expression is evaluated over each row."""
        self._before_read()
        return self.execute(
            "SELECT * FROM IDENTIFIER(:relation)",  # noqa: S608 - a parameter
            {"relation": self.relation(schema, name)},
        )

    def evaluate(
        self, expressions: Sequence[str], rows: Sequence[Mapping[str, Optional[str]]]
    ) -> List[List[Optional[str]]]:
        """Each of the product's SQL ``expressions`` over cleansed ``rows``, one
        answer row for each, in order. The rows are bound as parameters; the
        expressions are the package's own text."""
        table = self.relation(self.schemas.silver_cleansed, EXPRESSION_TABLE)
        columns = ", ".join(f"{column} STRING" for column in EXPRESSION_COLUMNS)
        self.client.execute(
            f"CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) (n INT, {columns}) {TABLE_COMMENT}",
            {"table": table},
        )
        self.client.execute("DELETE FROM IDENTIFIER(:table)", {"table": table})  # noqa: S608
        for start in range(0, len(rows), _PAGE):
            values: Dict[str, str] = {"table": table}
            tuples: List[str] = []
            for offset, row in enumerate(rows[start : start + _PAGE]):
                n = start + offset
                cells = [f"CAST(:n{n} AS INT)"]
                values[f"n{n}"] = str(n)
                for index, column in enumerate(EXPRESSION_COLUMNS):
                    value = row.get(column)
                    if value is None:
                        cells.append("CAST(NULL AS STRING)")
                    else:
                        values[f"v{n}_{index}"] = value
                        cells.append(f":v{n}_{index}")
                tuples.append(f"({', '.join(cells)})")
            self.client.execute(
                f"INSERT INTO IDENTIFIER(:table) VALUES {', '.join(tuples)}",  # noqa: S608
                values,
            )
        selected = ", ".join(f"{text} AS e{i}" for i, text in enumerate(expressions))
        answered = self.execute(
            f"SELECT {selected} FROM IDENTIFIER(:table) ORDER BY n",  # noqa: S608 - package SQL
            {"table": table},
        )
        return answered


class DuckDbBackend(SqlBackend):
    """The embedded DuckDB model and an in-memory volume."""

    name = DUCKDB

    def __init__(self) -> None:
        self.catalog = "arch"
        self.schemas = CanonicalSchemas()
        self.read_model_schema = READ_MODEL
        self.volume = FakeVolume()
        self.warehouse = StatefulWarehouse(
            SurvivorshipPlan(RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY)
        )
        self.warehouse.volume = self.volume

    @property
    def client(self) -> SqlWarehouseClient:
        return cast(SqlWarehouseClient, self.warehouse)

    @property
    def store(self) -> DatabricksStore:
        return cast(DatabricksStore, self.volume)

    def open(self) -> None:
        """Nothing: DuckDB creates a relation where it is first named."""

    def close(self) -> None:
        self.warehouse.close()

    def staged(self) -> List[str]:
        return self.volume.staged()

    def _before_read(self) -> None:
        self.warehouse.refresh_views()

    @property
    def executed(self) -> Sequence[str]:
        return self.warehouse.executed

    def refusal(self, statement: str, parameters: Optional[Mapping[str, str]] = None) -> str:
        try:
            self.warehouse.execute(statement, parameters)
        except DeltaRefusal as refused:
            return str(refused)
        raise AssertionError("the model ran a statement it was to refuse")

    def columns(self, schema: str, name: str) -> List[str]:
        """The columns of a table or view, in its order."""
        self._before_read()
        return self.warehouse.relation_columns(self.relation(schema, name))

    def described(self, schema: str, name: str) -> List[Tuple[str, str]]:
        self._before_read()
        return self.warehouse.relation_types(self.relation(schema, name))

    def metric_measures(
        self, schema: str, metric: MetricView, names: Sequence[str]
    ) -> Dict[str, Optional[str]]:
        """DuckDB has no metric views: each measure's expression, with the measures
        it is made of written out, is evaluated over the view's source under the
        view's own filter."""
        self._before_read()
        found: Dict[str, Optional[str]] = {}
        for name in names:
            expression = expanded_measure(metric, checked_identifier(name))
            rows = self.execute(
                f"SELECT {expression} FROM IDENTIFIER(:source) "  # noqa: S608 - package SQL
                f"WHERE {metric.filter or 'true'}",
                {"source": metric.source.quoted},
            )
            found[name] = rows[0][0]
        return found


class _Recorded:
    """A warehouse client that keeps the text of each statement it is given; every
    other call goes to the client as it is."""

    def __init__(self, client: SqlWarehouseClient) -> None:
        self._client = client
        self.executed: List[str] = []

    def execute(
        self, statement: str, parameters: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        self.executed.append(statement)
        return self._client.execute(statement, parameters)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)


class _Said(logging.Handler):
    """Keeps what a logger said."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class WarehouseBackend(SqlBackend):
    """A real SQL warehouse and volume, in schemas named ``live_`` and eight
    hexadecimal digits that this run creates and drops."""

    name = DATABRICKS

    def __init__(self, extra_schemas: Sequence[str] = ()) -> None:
        self.prefix = unique_prefix()
        if not _PREFIX.fullmatch(self.prefix):
            raise ValueError("the run's prefix is not live_ and eight hexadecimal digits")
        self.catalog = checked_identifier(setting(DATABRICKS_CATALOG))
        self.schemas = CanonicalSchemas(
            bronze=f"{self.prefix}_bronze",
            silver_cleansed=f"{self.prefix}_cleansed",
            silver_identity=f"{self.prefix}_identity",
            silver_canonical=f"{self.prefix}_canonical",
            gold=f"{self.prefix}_gold",
        )
        self.read_model_schema = f"{self.prefix}_{READ_MODEL}"
        self.files_schema = f"{self.prefix}_{FILES}"
        self.extra = {name: f"{self.prefix}_{checked_identifier(name)}" for name in extra_schemas}
        for schema in self.all_schemas():
            validate_schema_name(f"{self.catalog}.{schema}")
        self.workspace = Workspace.from_environment()
        try:
            self._recorded = _Recorded(
                SqlWarehouseClient(
                    self.workspace.host,
                    setting(DATABRICKS_WAREHOUSE_ID),
                    self.workspace.credential,
                    max_wait_seconds=STATEMENT_WAIT_SECONDS,
                )
            )
        except BaseException:
            self.workspace.close()
            raise
        self._client = cast(SqlWarehouseClient, self._recorded)
        self.volume = LiveVolume(
            self.workspace, f"/Volumes/{self.catalog}/{self.files_schema}/stage"
        )
        self.created: List[str] = []

    @property
    def client(self) -> SqlWarehouseClient:
        return self._client

    @property
    def store(self) -> DatabricksStore:
        return cast(DatabricksStore, self.volume)

    def all_schemas(self) -> List[str]:
        layers = self.schemas
        return [
            layers.bronze,
            layers.silver_cleansed,
            layers.silver_identity,
            layers.silver_canonical,
            layers.gold,
            self.read_model_schema,
            self.files_schema,
            *self.extra.values(),
        ]

    def open(self) -> None:
        for schema in self.all_schemas():
            self._client.execute(
                "CREATE SCHEMA IDENTIFIER(:schema)", {"schema": quoted(self.catalog, schema)}
            )
            # Recorded once it exists: a schema this run failed to create, because
            # one of that name was there, is another's and is never dropped.
            self.created.append(schema)
        self._client.execute(
            "CREATE VOLUME IDENTIFIER(:volume)",
            {"volume": quoted(self.catalog, self.files_schema, "stage")},
        )

    def close(self) -> None:
        failures: List[str] = []
        interruption: Optional[BaseException] = None
        try:
            for schema in self.created:
                try:
                    self._client.execute(
                        "DROP SCHEMA IF EXISTS IDENTIFIER(:schema) CASCADE",
                        {"schema": quoted(self.catalog, schema)},
                    )
                except Exception as error:  # noqa: BLE001 - every schema is tried
                    failures.append(f"{schema}: {type(error).__name__}")
                except BaseException as error:  # noqa: BLE001 - raised again below
                    # An interruption: the schemas left are still tried.
                    interruption = interruption or error
        finally:
            self._client.close()
            self.workspace.close()
        if interruption is not None:
            raise interruption
        if failures:
            raise AssertionError(f"schemas left behind in {self.catalog}: {failures}")

    def staged(self) -> List[str]:
        return self.volume.staged()

    def _before_read(self) -> None:
        """Nothing: a warehouse reads a view over its tables as they are."""

    @property
    def executed(self) -> Sequence[str]:
        return self._recorded.executed

    def refusal(self, statement: str, parameters: Optional[Mapping[str, str]] = None) -> str:
        """The names of the error, as ``[NAME]`` in what the warehouse said. The
        client raises one error for every statement that fails and says why only
        in its log, so the names are read from there."""
        said = _Said()
        log = logging.getLogger(f"{SqlWarehouseClient.__module__}.{SqlWarehouseClient.__name__}")
        log.addHandler(said)
        try:
            self._client.execute(statement, parameters)
        except StatementRefusedError:
            return " ".join(_ERROR_NAME.findall(" ".join(said.messages)))
        finally:
            log.removeHandler(said)
        raise AssertionError("the warehouse ran a statement it was to refuse")

    def described(self, schema: str, name: str) -> List[Tuple[str, str]]:
        rows = self.execute(
            f"DESCRIBE QUERY SELECT * FROM {self.relation(schema, name)}"  # noqa: S608 - checked names
        )
        return [
            (str(row[0]), str(row[1]).lower())
            for row in rows
            if len(row) > 1 and row[0] and not str(row[0]).startswith("#")
        ]

    def metric_measures(
        self, schema: str, metric: MetricView, names: Sequence[str]
    ) -> Dict[str, Optional[str]]:
        listed = ", ".join(f"MEASURE(`{checked_identifier(name)}`)" for name in names)
        rows = self.execute(
            f"SELECT {listed} FROM IDENTIFIER(:relation)",  # noqa: S608 - checked names
            {"relation": self.relation(schema, metric.name)},
        )
        return dict(zip(names, rows[0], strict=True))


BACKENDS: Mapping[str, Type[SqlBackend]] = {DUCKDB: DuckDbBackend, DATABRICKS: WarehouseBackend}


def open_backend(name: str) -> SqlBackend:
    """The named back end, opened. The caller closes it."""
    backend = BACKENDS[name]()
    try:
        backend.open()
    except BaseException:
        backend.close()
        raise
    return backend


if TYPE_CHECKING:
    _CaseBase = unittest.TestCase
else:
    _CaseBase = object


class BackendCases(_CaseBase):
    """Test methods that run on a back end named by the class. It is no test case
    by itself, so no runner collects it: ``on_both_backends`` makes the two that
    are."""

    backend_name: ClassVar[str]


def on_both_backends(
    cases: Type[BackendCases],
) -> Tuple[Type[unittest.TestCase], Type[unittest.TestCase]]:
    """``cases`` as two test cases: one on DuckDB, which every run of the suite
    runs, and one on a SQL warehouse, skipped unless the live variables are set."""
    stem = cases.__name__.removesuffix("Cases")

    def case(suffix: str, backend: str) -> Type[unittest.TestCase]:
        return cast(
            Type[unittest.TestCase],
            type(
                f"Test{stem}On{suffix}",
                (cases, unittest.TestCase),
                {"backend_name": backend, "__module__": cases.__module__, "__doc__": cases.__doc__},
            ),
        )

    return case("DuckDb", DUCKDB), requires_workspace(case("Databricks", DATABRICKS))
