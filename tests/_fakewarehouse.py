"""DuckDB-backed stateful SQL warehouse for canonical pipeline unit & integration tests.

Every Databricks SQL statement the canonical pipeline executes (DDL, ``read_files``,
``INSERT OVERWRITE``, ``INSERT ... REPLACE WHERE``, ``MERGE INTO``, ``DELETE``, views,
and Gold data quality queries) is transpiled via ``sqlglot`` and executed directly
against an embedded in-memory DuckDB connection.
"""

import functools
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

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
_READ_FILES = re.compile(r"read_files\(:(\w+),\s*format\s*=>\s*'json',\s*schema\s*=>\s*'([^']*)'\)")
_DUCKDB_PARAM = re.compile(r"\$([a-z_][a-z0-9_]*)")

SPARK_MACROS: Tuple[str, ...] = (
    "try_to_timestamp(x) AS TRY_CAST(x AS TIMESTAMP)",
    "try_to_date(x) AS TRY_CAST(x AS DATE)",
    "arrays_overlap(a, b) AS list_has_any(a, b)",
)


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


def _transform_spark_node(node: exp.Expr) -> exp.Expr:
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


@functools.lru_cache(maxsize=512)
def _cached_for_duckdb(sql: str, id_items: Tuple[Tuple[str, str], ...]) -> str:
    identifiers = dict(id_items)
    substituted = _IDENTIFIER_CLAUSE.sub(
        lambda m: identifiers[m.group(1)] if m.group(1) in identifiers else f"`{m.group(1)}`",
        sql,
    )
    flat = _RELATION.sub(lambda m: f"`{m.group(2)}__{m.group(3)}`", substituted)
    tree = sqlglot.parse_one(flat, read="databricks").transform(_transform_spark_node)
    return tree.sql("duckdb")


def for_duckdb(sql: str, identifiers: Optional[Mapping[str, str]] = None) -> str:
    """Transpiles a single Databricks SQL statement or query to DuckDB SQL."""
    items = tuple(sorted(identifiers.items())) if identifiers else ()
    return _cached_for_duckdb(sql, items)


class DeltaRefusal(AssertionError):
    """A statement DuckDB runs and Delta refuses."""


@dataclass(frozen=True)
class _Dml:
    statements: Tuple[str, ...]
    # Counts the target's rows outside a REPLACE WHERE predicate: the insert may add none.
    outside_predicate: Optional[str] = None
    # Counts the target rows a MERGE source matches more than once.
    matched_twice: Optional[str] = None


def _refuse_nested_subqueries(tree: exp.Expr, conditions: Sequence[exp.Expr]) -> None:
    """Delta refuses a subquery inside a subquery in the condition of a DELETE or an
    UPDATE; the same shape is refused here in a MERGE condition."""
    for condition in conditions:
        for outer in condition.find_all(exp.Select):
            if any(inner is not outer for inner in outer.find_all(exp.Select)):
                raise DeltaRefusal(
                    f"{tree.key.upper()} condition nests a subquery inside a subquery, which "
                    "Delta refuses."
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
    matches = (
        exp.select(exp.column("rowid", table=alias))
        .from_(target.copy())
        .join(tree.args["using"].copy(), on=tree.args["on"].copy())
        .group_by(exp.column("rowid", table=alias))
        .having(exp.Count(this=exp.Star()) > 1)
    )
    return exp.select(exp.Count(this=exp.Star())).from_(matches.subquery("m")).sql("duckdb")


@functools.lru_cache(maxsize=512)
def _cached_transpile_dml(sql: str, id_items: Tuple[Tuple[str, str], ...]) -> _Dml:
    identifiers = dict(id_items)
    substituted = _IDENTIFIER_CLAUSE.sub(lambda m: identifiers[m.group(1)], sql)
    flat = _RELATION.sub(lambda m: f"`{m.group(2)}__{m.group(3)}`", substituted)
    tree = sqlglot.parse_one(flat, read="databricks").transform(_transform_spark_node)
    if isinstance(tree, (exp.Delete, exp.Update)):
        where = tree.args.get("where")
        _refuse_nested_subqueries(tree, [where] if where is not None else [])
    if isinstance(tree, exp.Merge):
        _refuse_nested_subqueries(tree, _merge_conditions(tree))
        return _Dml((tree.sql("duckdb"),), matched_twice=_matched_twice_sql(tree))
    if isinstance(tree, exp.Insert):
        target = tree.this.this if isinstance(tree.this, exp.Schema) else tree.this
        if tree.args.get("overwrite"):
            cleaned = tree.copy()
            cleaned.set("overwrite", False)
            return _Dml((exp.Delete(this=target.copy()).sql("duckdb"), cleaned.sql("duckdb")))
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
            )
    return _Dml((tree.sql("duckdb"),))


def _transpile_dml(sql: str, identifiers: Mapping[str, str]) -> _Dml:
    """Transpiles Databricks SQL (including INSERT OVERWRITE and REPLACE WHERE) into
    one or two atomic DuckDB statements, with the checks Delta makes and DuckDB does
    not."""
    return _cached_transpile_dml(sql, tuple(sorted(identifiers.items())))


class StatefulWarehouse(WarehouseState):
    """Executes canonical SQL statements against an embedded DuckDB engine."""

    def __init__(self, plan: Optional[task4.SurvivorshipPlan] = None) -> None:
        super().__init__(plan)
        self._db = duckdb.connect()
        for macro in SPARK_MACROS:
            self._db.execute(f"CREATE MACRO {macro}")
        self._flat_to_quoted: Dict[str, str] = {}
        self._rf_counter = 0

    def execute(
        self, statement: str, params: Optional[Mapping[str, str]] = None
    ) -> List[List[Any]]:
        """Executes ``statement`` and formats cells as Databricks ``JSON_ARRAY`` text."""
        return [[result_cell(cell) for cell in row] for row in self._run(statement, params)]

    def _run(self, statement: str, params: Optional[Mapping[str, str]] = None) -> List[List[Any]]:
        values = dict(params or {})
        self.executed.append(statement)
        if statement == CHANGE_DATA_FEED_CHECK:
            return self._cdf_check(values)
        if statement == COLUMNS_READ:
            return self._columns_read(values)
        if statement.startswith("CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("):
            return self._create_table(statement, values)
        if statement.startswith(ADD_COLUMNS_PREFIX):
            return self._add_columns(statement, values)
        semantic = self._semantic(statement, values)
        if semantic is not None:
            return semantic
        if statement.startswith(
            ("CREATE VIEW IF NOT EXISTS IDENTIFIER(:view) AS ", "ALTER VIEW IDENTIFIER(:view) AS ")
        ):
            return self._refresh_view(statement, values)
        return self._execute_sql(statement, values)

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

    def _refresh_view(self, statement: str, p: Mapping[str, str]) -> List[List[Any]]:
        view = p["view"]
        body = statement.split(" AS ", 1)[1]
        if statement.startswith("ALTER") or view not in self.views:
            self.views[view] = body
            flat = flat_relation_name(view)
            self._db.execute(f'CREATE OR REPLACE VIEW "{flat}" AS {for_duckdb(body)}')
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
            rows: List[List[Any]] = []
            if dml.matched_twice is not None and self._count(dml.matched_twice, scalar_params):
                raise DeltaRefusal(
                    "DELTA_MULTIPLE_SOURCE_ROW_MATCHING_TARGET_ROW_IN_MERGE: the MERGE source "
                    "matches one target row more than once."
                )
            if len(stmts) > 1:
                self._db.execute("BEGIN TRANSACTION")
            try:
                for index, duck_sql in enumerate(stmts):
                    outside = 0
                    last = index == len(stmts) - 1
                    if last and dml.outside_predicate is not None:
                        outside = self._count(dml.outside_predicate, scalar_params)
                    used = set(_DUCKDB_PARAM.findall(duck_sql))
                    bound = {k: scalar_params[k] for k in used if k in scalar_params}
                    cursor = self._db.execute(duck_sql, bound)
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
                            "DELTA_REPLACE_WHERE_MISMATCH: an inserted row is outside the "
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
            return [[prop, value]]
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
    conn = duckdb.connect()
    try:
        for macro in SPARK_MACROS:
            conn.execute(f"CREATE MACRO {macro}")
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
    conn = duckdb.connect()
    try:
        for macro in SPARK_MACROS:
            conn.execute(f"CREATE MACRO {macro}")
        col_defs = ", ".join(
            f'"{c}" VARCHAR[]' if c == "contributing_sources" else f'"{c}" VARCHAR'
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
