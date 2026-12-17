"""The canonical survivorship pipeline on Lakeflow."""

import json
import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from unittest.mock import patch

import duckdb
from _fakewarehouse import SPARK_MACROS, duckdb_snapshot, for_duckdb, stored_cell
from test_canonical_survivorship import generated_rows
from test_sql_databricks_dialect import SCHEMAS, _canonical_tables

from ardoq_sync.canonical import bronze_silver
from ardoq_sync.canonical.dlt_pipeline import (
    CATALOG_KEY,
    CHANGE_DATA_FEED_PROPERTIES,
    MAX_REGISTRY_BYTES,
    PIPELINE_MODULES,
    SCHEMA_KEYS,
    SURVIVORSHIP_KEY,
    DatasetDecorator,
    DatasetFunction,
    PipelineDatasets,
    PipelineSettings,
    SparkConf,
    SparkDataFrame,
    define_pipeline,
    pipeline_modules,
    register,
    settings_from_conf,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import inlined
from ardoq_sync.canonical.survivorship import (
    ALL_RULES,
    ENTITY_ATTRIBUTES,
    ENTITY_RULES,
    FAILURE_REASON,
    SurvivorshipPlan,
    survivorship_tables,
)
from ardoq_sync.registries import RegistryManager
from ardoq_sync.utils.exceptions import ConfigurationError, ValidationError
from ardoq_sync.utils.registry_validator import RegistryValidationError

DEFAULTS = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
SNAPSHOT = "canonical_entity_survivorship"
QUARANTINE = "canonical_entity_survivorship_quarantine"


@dataclass
class RecordedDataset:
    name: str
    kind: str
    comment: str
    table_properties: Mapping[str, str]
    function: DatasetFunction
    expectations: List[Tuple[str, str]] = field(default_factory=list[Tuple[str, str]])


class StubPipelines:
    """Minimal Lakeflow/DLT decorator recorder."""

    def __init__(self) -> None:
        self.datasets: Dict[str, RecordedDataset] = {}
        self._pending: Dict[DatasetFunction, List[Tuple[str, str]]] = {}

    def _decorator(self, kind: str) -> DatasetDecorator:
        def outer(
            *,
            name: str,
            comment: str,
            table_properties: Mapping[str, str],
        ) -> Callable[[DatasetFunction], DatasetFunction]:
            def attach(fn: DatasetFunction) -> DatasetFunction:
                expectations = self._pending.pop(fn, [])
                self.datasets[name] = RecordedDataset(
                    name=name,
                    kind=kind,
                    comment=comment,
                    table_properties=table_properties,
                    function=fn,
                    expectations=expectations,
                )
                return fn

            return attach

        return outer

    @property
    def table(self) -> DatasetDecorator:
        return self._decorator("table")

    def expect_or_drop(self, name: str, inv: str) -> Callable[[DatasetFunction], DatasetFunction]:
        def wrap(fn: DatasetFunction) -> DatasetFunction:
            prior = self._pending.pop(fn, [])

            def inner() -> SparkDataFrame:
                # As the pipeline does: a row that breaks the rule is dropped.
                result = fn()
                return result.where(inv) if isinstance(result, DuckDataFrame) else result

            self._pending[inner] = [*prior, (name, inv)]
            return inner

        return wrap

    def unattached(self) -> int:
        return len(self._pending)


class StubCurrentPipelines(StubPipelines):
    @property
    def materialized_view(self) -> DatasetDecorator:
        return self._decorator("materialized_view")


_NO_DEFAULT: Any = object()


class StubConf(SparkConf):
    """Like spark.conf: a key that is not set raises unless a default is passed,
    None included."""

    def __init__(self, values: Optional[Mapping[str, str]] = None) -> None:
        self._values = dict(values or {})

    def get(self, key: str, default: Optional[str] = _NO_DEFAULT) -> Optional[str]:
        if key in self._values:
            return self._values[key]
        if default is _NO_DEFAULT:
            raise KeyError(f"[SQL_CONF_NOT_FOUND] The SQL config {key!r} cannot be found.")
        return default


@dataclass
class DuckDataFrame:
    rows: List[Dict[str, Any]]
    sql_query: str
    session: Optional["DuckSparkSession"] = None

    def where(self, condition: str) -> "DuckDataFrame":
        """The rows of this query that meet ``condition``, read again."""
        if self.session is None:
            return self
        filtered = f"SELECT * FROM ({self.sql_query}) WHERE {condition}"  # noqa: S608
        result = self.session.sql(filtered)
        assert isinstance(result, DuckDataFrame)
        return result


class DuckSparkSession:
    """SparkSession double that executes ``spark.sql(...)`` directly in DuckDB."""

    def __init__(
        self,
        connection: Optional["duckdb.DuckDBPyConnection"] = None,
        conf: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._conf = StubConf(conf)
        self._connection = connection
        self.queries: List[str] = []

    @property
    def conf(self) -> SparkConf:
        return self._conf

    def sql(self, sqlQuery: str) -> SparkDataFrame:
        """The query alone, as ``spark.sql`` takes it inside a pipeline: ``args`` there
        is a TypeError."""
        self.queries.append(sqlQuery)
        if self._connection is None:
            return DuckDataFrame(rows=[], sql_query=sqlQuery)
        duck_sql = for_duckdb(sqlQuery)
        cursor = self._connection.execute(duck_sql)
        names = [d[0] for d in cursor.description]
        rows: List[Dict[str, Any]] = []
        for raw in cursor.fetchall():
            item = {k: stored_cell(v) for k, v in zip(names, raw, strict=True)}
            prov = item.get("_attr_provenance")
            if isinstance(prov, dict):
                item["_attr_provenance"] = {
                    attr: prov[attr] for attr in ENTITY_ATTRIBUTES if attr in prov
                }
            rows.append(item)
        return DuckDataFrame(rows=rows, sql_query=sqlQuery, session=self)


def settings(**registry: List[str]) -> PipelineSettings:
    return PipelineSettings("arch", CanonicalSchemas(), {**DEFAULTS, **registry})


def defined(
    connection: Optional["duckdb.DuckDBPyConnection"] = None, **registry: List[str]
) -> "Tuple[StubPipelines, DuckSparkSession, PipelineDatasets]":
    pipelines = StubPipelines()
    spark = DuckSparkSession(connection=connection)
    names = define_pipeline(pipelines, spark, settings(**registry))
    return pipelines, spark, names


def run(pipelines: StubPipelines, name: str) -> DuckDataFrame:
    result = pipelines.datasets[name].function()
    assert isinstance(result, DuckDataFrame)
    return result


class TestDefinePipeline(unittest.TestCase):
    def test_it_defines_the_snapshot_and_its_quarantine(self):
        pipelines, _, names = defined()
        self.assertEqual(names, PipelineDatasets(SNAPSHOT, QUARANTINE))
        self.assertEqual(sorted(pipelines.datasets), sorted([SNAPSHOT, QUARANTINE]))
        self.assertEqual(pipelines.unattached(), 0)

    def test_datasets_are_named_without_a_schema_that_may_begin_with_digits(self):
        _, _, names = defined()
        self.assertTrue(all("." not in name for name in (names.snapshot, names.quarantine)))
        terraform = (
            Path(__file__).resolve().parent.parent / "infra" / "terraform" / "databricks.tf"
        ).read_text(encoding="utf-8")
        block = terraform.split('resource "databricks_pipeline"', 1)[1].split("\n}\n", 1)[0]
        self.assertRegex(block, r"\n  catalog\s+= var\.unity_catalog_catalog\n")
        self.assertRegex(block, r"\n  schema\s+= local\.canonical_schemas\.silver_canonical\n")
        self.assertRegex(block, r'"ardoq_sync\.canonical\.catalog"\s+= var\.unity_catalog_catalog')

    def test_the_snapshot_has_change_data_feed(self):
        pipelines, _, _ = defined()
        self.assertEqual(
            pipelines.datasets[SNAPSHOT].table_properties, {"delta.enableChangeDataFeed": "true"}
        )
        self.assertEqual(dict(CHANGE_DATA_FEED_PROPERTIES), {"delta.enableChangeDataFeed": "true"})

    def test_every_rule_is_an_expect_or_drop_on_the_snapshot(self):
        pipelines, _, _ = defined()
        self.assertEqual(
            sorted(pipelines.datasets[SNAPSHOT].expectations), sorted(ENTITY_RULES.items())
        )
        self.assertEqual(pipelines.datasets[QUARANTINE].expectations, [])

    def test_the_snapshot_sql_is_the_warehouse_plan_with_its_table_names_written_in(self):
        pipelines, spark, _ = defined()
        run(pipelines, SNAPSHOT)
        plan = SurvivorshipPlan(DEFAULTS)
        tables = survivorship_tables("arch", CanonicalSchemas()).values()
        self.assertEqual(spark.queries, [inlined(plan.snapshot_select(), tables)])
        self.assertIn("JOIN `arch`.`03_silver_canonical`.`entity_xref` x", spark.queries[0])
        self.assertNotIn("IDENTIFIER(", spark.queries[0])

    def test_a_dataset_query_is_sent_without_arguments(self):
        class PipelineSession(DuckSparkSession):
            """Refuses ``args`` as the pipeline runtime's ``spark.sql`` does."""

            def sql(self, sqlQuery: str, **refused: Any) -> SparkDataFrame:
                if refused:
                    raise TypeError("_dlt_sql_fn() got an unexpected keyword argument 'args'")
                return super().sql(sqlQuery)

        pipelines = StubPipelines()
        define_pipeline(pipelines, PipelineSession(), settings())
        for name in (SNAPSHOT, QUARANTINE):
            run(pipelines, name)


class TestInlined(unittest.TestCase):
    def test_each_identifier_parameter_becomes_its_quoted_name(self):
        text = inlined(
            "SELECT 1 FROM IDENTIFIER(:a) x JOIN IDENTIFIER(:b) y JOIN IDENTIFIER(:a) z",
            {"a": "`c`.`s`.`t`", "b": "`c`.`s`.`u`", "unused": "ignored"},
        )
        self.assertEqual(text, "SELECT 1 FROM `c`.`s`.`t` x JOIN `c`.`s`.`u` y JOIN `c`.`s`.`t` z")

    def test_a_value_that_is_not_a_quoted_name_is_refused(self):
        for value in ("c.s.t", "`c`.`s`.`t`; DROP TABLE x", "`c`.`s`.`t` x", "", "`a``b`"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                inlined("SELECT 1 FROM IDENTIFIER(:a)", {"a": value})

    def test_a_parameter_used_as_a_value_is_refused(self):
        with self.assertRaises(ValidationError):
            inlined("SELECT 1 FROM IDENTIFIER(:a) WHERE n = :name", {"a": "`c`.`s`.`t`"})

    def test_a_parameter_without_a_name_is_the_callers_defect(self):
        with self.assertRaises(KeyError):
            inlined("SELECT 1 FROM IDENTIFIER(:a)", {})

    def test_survivorship_sql_handles_generated_rows_and_registry_overrides_in_duckdb(self):
        for override in ({}, {"canonical_name": ["GitHub", "Entrio"]}):
            plan = SurvivorshipPlan({**DEFAULTS, **override})
            rows = generated_rows(plan, count=30)
            evaluated = duckdb_snapshot(plan, rows)
            self.assertEqual(len(evaluated), 30)
            if override:
                sample = duckdb_snapshot(
                    plan,
                    [
                        {
                            **rows[0],
                            "canonical_name__github": "gh-win",
                            "canonical_name__entrio": "entrio-lose",
                        }
                    ],
                )[0]
                self.assertEqual(sample["canonical_name"], "gh-win")
                self.assertEqual(sample["_attr_provenance"]["canonical_name"], "GitHub")


class TestSettings(unittest.TestCase):
    def conf(self, **values: str) -> DuckSparkSession:
        return DuckSparkSession(conf={CATALOG_KEY: "arch", **values})

    def test_defaults_are_the_medallion_schemas_and_registry(self):
        result = settings_from_conf(self.conf().conf)
        self.assertEqual(result.catalog, "arch")
        self.assertEqual(result.schemas, CanonicalSchemas())
        self.assertEqual(dict(result.survivorship_registry), DEFAULTS)

    def test_a_setting_that_is_not_set_is_read_without_an_error(self):
        conf = StubConf({CATALOG_KEY: "arch"})
        with self.assertRaises(KeyError):
            conf.get(SURVIVORSHIP_KEY)
        self.assertEqual(dict(settings_from_conf(conf).survivorship_registry), DEFAULTS)

    def test_schemas_and_overrides_come_from_the_pipeline_configuration(self):
        values = {
            SCHEMA_KEYS["silver_canonical"]: " canonical ",
            SURVIVORSHIP_KEY: json.dumps({"owner_email": ["Collibra"]}),
        }
        result = settings_from_conf(self.conf(**values).conf)
        self.assertEqual(result.schemas.silver_canonical, "canonical")
        self.assertEqual(result.survivorship_registry["owner_email"], ["Collibra"])
        self.assertEqual(result.survivorship_registry["canonical_name"], DEFAULTS["canonical_name"])

    def test_bad_settings_are_refused(self) -> None:
        cases: List[Dict[str, str]] = [
            {CATALOG_KEY: ""},
            {CATALOG_KEY: "Arch"},
            {SCHEMA_KEYS["gold"]: "02_silver_cleansed"},
            {SCHEMA_KEYS["bronze"]: "123"},
            {SURVIVORSHIP_KEY: "{not json"},
            {SURVIVORSHIP_KEY: json.dumps({"owner_email": ["x" * MAX_REGISTRY_BYTES]})},
        ]
        for values in cases:
            with self.subTest(values=list(values)), self.assertRaises(ConfigurationError):
                settings_from_conf(self.conf(**values).conf)
        with self.assertRaises(ConfigurationError):
            settings_from_conf(DuckSparkSession().conf)

    def test_an_invalid_registry_is_refused(self):
        for registry in ({"owner_email": ["Trello"]}, ["Azure"], {"colour": ["Azure"]}):
            with self.subTest(registry=registry), self.assertRaises(RegistryValidationError):
                settings_from_conf(self.conf(**{SURVIVORSHIP_KEY: json.dumps(registry)}).conf)


class TestRuntimeModules(unittest.TestCase):
    def test_the_current_module_is_preferred_to_legacy_dlt(self):
        self.assertEqual(PIPELINE_MODULES, ("pyspark.pipelines", "dlt"))

    def test_off_the_runtime_registration_is_refused(self):
        with patch("ardoq_sync.canonical.dlt_pipeline.optional", return_value=None):
            with self.assertRaisesRegex(ConfigurationError, "pipeline runtime"):
                register(DuckSparkSession(conf={CATALOG_KEY: "arch"}))

    def test_legacy_dlt_is_used_when_pyspark_pipelines_is_missing(self):
        legacy = StubPipelines()
        modules = {"pyspark.pipelines": None, "dlt": legacy}
        with patch("ardoq_sync.canonical.dlt_pipeline.optional", side_effect=modules.get):
            self.assertEqual(pipeline_modules(), legacy)
            names = register(DuckSparkSession(conf={CATALOG_KEY: "arch"}))
        self.assertEqual(sorted(legacy.datasets), sorted([names.snapshot, names.quarantine]))

    def test_pyspark_pipelines_is_used_when_present(self):
        current, legacy = StubCurrentPipelines(), StubPipelines()
        modules = {"pyspark.pipelines": current, "dlt": legacy}
        with patch("ardoq_sync.canonical.dlt_pipeline.optional", side_effect=modules.get):
            register(DuckSparkSession(conf={CATALOG_KEY: "arch"}))
        self.assertEqual(len(current.datasets), 2)
        self.assertEqual(legacy.datasets, {})

    def test_batch_datasets_are_materialized_views_where_the_module_has_them(self):
        current, legacy = StubCurrentPipelines(), StubPipelines()
        for pipelines, kind in ((current, "materialized_view"), (legacy, "table")):
            define_pipeline(pipelines, DuckSparkSession(), settings())
            with self.subTest(kind=kind):
                self.assertEqual({d.kind for d in pipelines.datasets.values()}, {kind})
                self.assertEqual(
                    pipelines.datasets[SNAPSHOT].table_properties, CHANGE_DATA_FEED_PROPERTIES
                )


class TestThePipelineSqlRunsOverRows(unittest.TestCase):
    """Executes both ``define_pipeline`` datasets and expectations directly in DuckDB."""

    connection: "duckdb.DuckDBPyConnection"

    @classmethod
    def setUpClass(cls) -> None:
        cls.connection = duckdb.connect()
        for macro in SPARK_MACROS:
            cls.connection.execute(f"CREATE MACRO {macro}")
        tables = {
            **_canonical_tables(),
            f"{SCHEMAS.silver_cleansed}__exposures_clean": bronze_silver.CREATE_EXPOSURES,
            f"{SCHEMAS.silver_cleansed}__canonical_batches_clean": bronze_silver.CREATE_BATCH_LOG,
        }
        for name, statement in tables.items():
            ddl = re.sub(r"\) COMMENT '.*$", ")", statement, flags=re.S)
            cls.connection.execute(for_duckdb(ddl.replace("IDENTIFIER(:table)", f"`{name}`")))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.connection.close()

    def add(
        self,
        token: str,
        source: str,
        record: str,
        kind: str,
        document: Dict[str, Any],
        entity_id: Optional[str] = None,
    ) -> None:
        level = document.get("c4_level")
        self.connection.execute(
            f'INSERT INTO "{SCHEMAS.silver_cleansed}__{token}_clean" VALUES (?, ?, ?, ?, ?, ?, '  # noqa: S608
            "NULL, NULL, 'h', ?, NULL, 'b1', 'p')",
            [source, record, record.title(), record, kind, level, json.dumps(document)],
        )
        self.connection.execute(
            f'INSERT INTO "{SCHEMAS.silver_canonical}__entity_xref" VALUES (?, ?, ?, '  # noqa: S608
            "'NEW', 'b1', 'b1', NULL, TIMESTAMP '2026-11-01 00:00:00')",
            [source, record, entity_id or f"ENT-{record}"],
        )

    def test_the_pipeline_datasets_run_before_a_source_has_ever_been_read(self) -> None:
        pipelines, _, _ = defined(self.connection)
        self.assertEqual(run(pipelines, SNAPSHOT).rows, [])
        self.assertEqual(run(pipelines, QUARANTINE).rows, [])

    def test_snapshot_and_quarantine_datasets_execute_end_to_end_in_duckdb(self) -> None:
        self.add(
            "lucidchart",
            "Lucidchart",
            "shape1",
            "lucidchartshape",
            {"depth": 2, "c4_level": "Container", "extra_fields": {"owner_email": "A@b.example"}},
        )
        self.add("servicenow", "ServiceNow", "app1", "businessapplication", {"depth": 2})
        self.add(
            "architectureascode",
            "ArchitectureAsCode",
            "bad-conf",
            "service",
            {"depth": 1, "c4_level": "Container", "pattern_conformance": "InvalidValue"},
            entity_id="ENT-bad",
        )
        try:
            pipelines, _, _ = defined(self.connection)
            snapshot_rows = {r["enterprise_entity_id"]: r for r in run(pipelines, SNAPSHOT).rows}
            quarantined_rows = {
                r["enterprise_entity_id"]: r for r in run(pipelines, QUARANTINE).rows
            }
        finally:
            for table in (
                f"{SCHEMAS.silver_cleansed}__lucidchart_clean",
                f"{SCHEMAS.silver_cleansed}__servicenow_clean",
                f"{SCHEMAS.silver_cleansed}__architectureascode_clean",
                f"{SCHEMAS.silver_canonical}__entity_xref",
            ):
                self.connection.execute(f'DELETE FROM "{table}"')  # noqa: S608
        # The expectations are applied: the row that breaks one is in the
        # quarantine and not in the snapshot.
        self.assertEqual(sorted(snapshot_rows), ["ENT-app1", "ENT-shape1"])
        drawn = snapshot_rows["ENT-shape1"]
        self.assertEqual(drawn["contributing_sources"], ["Lucidchart"])
        self.assertEqual(drawn["entity_type"], "lucidchartshape")
        self.assertEqual(drawn["c4_level"], "Container")
        self.assertEqual(drawn["owner_email"], "a@b.example")
        self.assertEqual(drawn["csdm_class"], "Application Service")
        self.assertEqual(snapshot_rows["ENT-app1"]["entity_type"], "businessapplication")
        self.assertEqual(list(quarantined_rows), ["ENT-bad"])
        self.assertEqual(quarantined_rows["ENT-bad"]["failure_reason"], "known_pattern_conformance")
        self.assertIsNotNone(quarantined_rows["ENT-bad"]["quarantined_at"])

    def test_the_expectations_pass_a_whole_row_and_name_what_a_broken_one_fails(self) -> None:
        keys = ", ".join(f"'k{n}'" for n in range(len(ENTITY_ATTRIBUTES)))
        values = ", ".join("'x'" for _ in range(len(ENTITY_ATTRIBUTES)))
        whole = (
            "'ENT-1' AS enterprise_entity_id, ['AWS'] AS contributing_sources, "
            f"map([{keys}], [{values}]) AS _attr_provenance, 40 AS inherent_risk_score, "
            "'Container' AS c4_level, CAST(NULL AS VARCHAR) AS pattern_conformance, "
            "CAST(NULL AS VARCHAR) AS ai_risk_tier, "
            "CAST(NULL AS VARCHAR) AS license_compliance_status, "
            "CAST(NULL AS VARCHAR) AS vr_remediation_status, "
            "CAST(NULL AS BIGINT) AS vr_max_risk_score, "
            "CAST(NULL AS VARCHAR) AS active_state, "
            "CAST(NULL AS BIGINT) AS rotation_max_interval_days, "
            "CAST(NULL AS BIGINT) AS rotation_min_soak_hours"
        )
        cases = {
            "": None,
            "'bad-id' AS enterprise_entity_id": "valid_enterprise_id",
            "CAST([] AS VARCHAR[]) AS contributing_sources": "has_contributing_sources",
            "map(['k'], ['x']) AS _attr_provenance": "complete_provenance",
            "101 AS inherent_risk_score": "risk_score_in_range",
            "CAST(NULL AS BIGINT) AS inherent_risk_score": "risk_score_in_range",
            "'Box' AS c4_level": "known_c4_level",
            "'Maybe' AS pattern_conformance": "known_pattern_conformance",
            "'HIGH' AS ai_risk_tier": None,
            "'UNACCEPTABLE' AS ai_risk_tier": None,
            "'SEVERE' AS ai_risk_tier": "known_ai_risk_tier",
            "'high' AS ai_risk_tier": "known_ai_risk_tier",
            "'NON_COMPLIANT' AS license_compliance_status": None,
            "'non_compliant' AS license_compliance_status": "known_license_compliance_status",
            "'WITHIN_TTR' AS vr_remediation_status": None,
            "'LATE' AS vr_remediation_status": "known_vr_remediation_status",
            "100 AS vr_max_risk_score": None,
            "101 AS vr_max_risk_score": "vr_risk_score_in_range",
            "'STANDBY' AS active_state": None,
            "'standby' AS active_state": "known_active_state",
            "'DRAINING' AS active_state": "known_active_state",
            "1 AS rotation_max_interval_days": None,
            "3650 AS rotation_max_interval_days": None,
            "0 AS rotation_max_interval_days": "rotation_interval_in_range",
            "3651 AS rotation_max_interval_days": "rotation_interval_in_range",
            "0 AS rotation_min_soak_hours": None,
            "8760 AS rotation_min_soak_hours": None,
            "-1 AS rotation_min_soak_hours": "rotation_soak_in_range",
            "8761 AS rotation_min_soak_hours": "rotation_soak_in_range",
        }
        rules = for_duckdb(f"SELECT ({ALL_RULES}) AS ok, {FAILURE_REASON} AS why FROM t")  # noqa: S608
        self.assertIn(f"size(_attr_provenance) = {len(ENTITY_ATTRIBUTES)}", ALL_RULES)
        self.assertIn(f"cardinality(_attr_provenance) = {len(ENTITY_ATTRIBUTES)}", rules.lower())
        for change, reason in cases.items():
            column = change.rsplit(" AS ", 1)[-1] if change else ""
            replaced = f"* REPLACE ({change})" if change else "*"
            source = f"(SELECT {replaced} FROM (SELECT {whole}))"  # noqa: S608
            with self.subTest(broken=column or "nothing"):
                found = self.connection.execute(rules.replace(" t", f" {source} AS t")).fetchall()
                self.assertEqual(found, [(reason is None, reason)])


if __name__ == "__main__":
    unittest.main()
