"""The six extended DAMA dimensions, the bad-data exceptions view and its report
(ADR 0023): what each check reads, the findings the view names, the counts Task 5
audits and signs, the evidence view, and the API that lists the findings."""

import re
import unittest
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast
from unittest import mock
from unittest.mock import MagicMock

from _api_support import READ, ApiTestCase, auth
from test_api_unity_catalog_data import FakeWarehouse as ApiWarehouse
from test_canonical_gold_reconciliation import FakeWarehouse

from ardoq_sync.api.core.querying import Query, SortKey
from ardoq_sync.api.core.sql_dialect import PostgresDialect
from ardoq_sync.api.service import unity_catalog_data
from ardoq_sync.api.service.quality import EXCEPTION_SPEC
from ardoq_sync.api.service.unity_catalog_data import UnityCatalogData
from ardoq_sync.api.settings import validate_gold_schema
from ardoq_sync.canonical import dq_exceptions
from ardoq_sync.canonical.data_quality import (
    CLASS_ATTRIBUTES,
    DATA_QUALITY_VIEW_SEMANTICS,
    DATA_QUALITY_VIEWS,
    DIMENSIONS_READ,
    GoldDataQuality,
    data_quality_dimensions_refresh,
    data_quality_exceptions_refresh,
    data_quality_views,
)
from ardoq_sync.canonical.dq_dimensions import (
    CONSISTENT_ATTRIBUTES,
    DIMENSIONS_REFRESH_CLOSING,
    DIMENSIONS_REFRESH_OPENING,
)
from ardoq_sync.canonical.dq_exceptions import (
    ANOMALY_CODES,
    EXCEPTION_COLUMNS,
    EXCEPTIONS_READ,
    EXCEPTIONS_REFRESH_CLOSING,
    EXCEPTIONS_REFRESH_OPENING,
    VIEW_DQ_EXCEPTIONS,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.site_rotation_views import ROTATION_ANOMALY_CODES
from ardoq_sync.read_surface import CANONICAL_DATA_QUALITY_CATEGORY
from ardoq_sync.setting_parsers import DEFAULT_STALE_DISCOVERY_DAYS, canonical_layout
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.store.evidence_views import DATA_QUALITY_VIEW
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import COLUMNS_READ
from ardoq_sync.utils.exceptions import APIError, ConfigurationError, StatementRefusedError

SCHEMAS = CanonicalSchemas()
RUN = "20261122T120000Z-0123abcd"


def bodies(stale_days: int = DEFAULT_STALE_DISCOVERY_DAYS) -> Dict[str, str]:
    return {
        relation.name: body for relation, body, _ in data_quality_views("arch", SCHEMAS, stale_days)
    }


def findings(stale_days: int = DEFAULT_STALE_DISCOVERY_DAYS) -> str:
    """The query Task 5 writes fact_data_quality_exceptions with."""
    statement = data_quality_exceptions_refresh("arch", SCHEMAS, stale_days, rotation=True)
    return statement.removeprefix(EXCEPTIONS_REFRESH_OPENING).removesuffix(
        EXCEPTIONS_REFRESH_CLOSING
    )


def dimensions_sql(stale_days: int = DEFAULT_STALE_DISCOVERY_DAYS) -> str:
    """The query Task 5 writes fact_data_quality_dimension_scores with."""
    statement = data_quality_dimensions_refresh("arch", SCHEMAS, stale_days)
    return statement.removeprefix(DIMENSIONS_REFRESH_OPENING).removesuffix(
        DIMENSIONS_REFRESH_CLOSING
    )


def run_of(codes: Tuple[str, ...]) -> Tuple[str, ...]:
    """The stretch of the registry that starts at the first of ``codes`` and is as
    long as they are: theirs, in their order, when they are one run of it. A
    family of findings added after them does not move it."""
    first = ANOMALY_CODES.index(codes[0])
    return ANOMALY_CODES[first : first + len(codes)]


ANOMALY_CODE_NAMES = frozenset(
    {
        "AMBIGUOUS_NAME",
        "CRITICAL_COMPLETENESS_GAP",
        "CROSS_SOURCE_ATTRIBUTE_CONFLICT",
        "DOG_TAG_CMDB_REL_CONFLICT",
        "DUPLICATE_BUSINESS_KEY",
        "EOL_ASSET_IN_PROD",
        "EXPIRED_VULNERABILITY_DEFERRAL",
        "HARDWARE_ASSET_WITHOUT_CI",
        "INVALID_CSDM_LIFECYCLE",
        "MALFORMED_DOG_TAG",
        "MISSING_DOG_TAG",
        "ORPHAN_APM_DOG_TAG",
        "ORPHAN_TRMP_DOG_TAG",
        "OVERDUE_APP_SITE_ROTATION",
        "OVERDUE_CRITICAL_VULNERABILITY",
        "OVERDUE_ESXI_HOST_ROTATION",
        "OVERDUE_NAME_CORRECTION",
        "PHANTOM_CMDB_CI",
        "QUARANTINED_ENTITY",
        "QUARANTINED_RECORD",
        "RESTRICTED_DATA_TO_EXTERNAL_AI",
        "SHADOW_AI_RESOURCE",
        "STALE_DISCOVERY_CI",
        "UNALLOCATED_FINOPS_COST",
        "UNAPPROVED_AI_IN_PROD",
        "UNCONFIRMED_SHORT_SOAK_ROTATION",
        "UNLICENSED_SOFTWARE_EXPOSURE",
        "UNRESOLVED_NAME",
        "UNTRACKED_CLOUD_RESOURCE",
        "VENDOR_NAME_MISMATCH",
        "ZOMBIE_DISPOSED_HARDWARE",
    }
)


class TestDimensions(unittest.TestCase):
    def setUp(self) -> None:
        self.body = dimensions_sql()

    def test_consistency_checks_dog_tags_tower_and_references(self) -> None:
        self.assertEqual(CONSISTENT_ATTRIBUTES[-3:], ("dog_tag_apm", "dog_tag_trmp", "tbm_tower"))
        for name in CONSISTENT_ATTRIBUTES:
            self.assertIn(f"count(DISTINCT a.{name}) <= 1", self.body)
        self.assertIn("NOT IN (SELECT dog_tag_apm FROM apps)", self.body)
        self.assertIn("NOT IN (SELECT dog_tag_trmp FROM products)", self.body)
        self.assertIn("LEFT JOIN conflicts c ON c.enterprise_entity_id", self.body)

    def test_validity_and_uniqueness_count_tags_lifecycles_keys_and_costs(self) -> None:
        self.assertIn("OR invalid_lifecycle IS NOT NULL) AS malformed_records", self.body)
        self.assertIn("- coalesce(x.malformed_records, 0) + coalesce(k.cost_rows, 0)", self.body)
        self.assertIn("count(1) OVER (PARTITION BY source_system, kind, own_key)", self.body)
        self.assertIn("- coalesce(dk.duplicate_key_records, 0)", self.body)
        self.assertIn("ON q.source_id = concat(b.source_system, '-finops')", self.body)

    def test_accuracy_scores_discovery_cis_of_providers_with_records(self) -> None:
        aws = "`arch`.`02_silver_cleansed`.`aws_clean`"
        self.assertIn(f"AND EXISTS (SELECT 1 FROM {aws}) THEN", self.body)  # noqa: S608
        self.assertIn("'$.extra_fields.runtime_resource_id'", self.body)
        self.assertEqual(self.body.count("'$.runtime.resourceId'"), 1)

    def test_untrusted_text_is_cast_with_the_try_functions(self) -> None:
        # Under ANSI mode one malformed value failed the view.
        scorecard = bodies()["vw_data_quality_entity_scorecard"]
        self.assertIn("try_to_timestamp(", scorecard + self.body)
        self.assertNotRegex(self.body, r"(?<!try_)to_timestamp\(get_json_object")
        self.assertIn("max(try_to_date(concat(fiscal_period, '-01')))", self.body)

    def test_cost_freshness_reads_the_latest_cost_batch_and_its_newest_month(self) -> None:
        # Cost rows were compared with the latest records batch,
        # and each historical month counted as stale.
        self.assertIn("LEFT JOIN cost_batches l ON l.source_system = f.source_system", self.body)
        self.assertIn(
            "months_between(to_date(substr(f.batch_id, 1, 8), 'yyyyMMdd'), n.newest_month) <= 3",
            self.body,
        )

    def test_timeliness_reads_discovery_age_and_cost_periods(self) -> None:
        self.assertIn("datediff(current_date(), to_date(last_discovered)) <= 14", self.body)
        self.assertIn(
            "datediff(current_date(), to_date(last_discovered)) <= 30",
            dimensions_sql(30),
        )
        self.assertIn("months_between(", self.body)
        self.assertIn("`arch`.`04_gold_architecture`.`fact_entity_finops_costs`", self.body)
        with self.assertRaises(ValueError):
            dimensions_sql(0)

    def test_completeness_expects_what_each_csdm_class_needs(self) -> None:
        scorecard = bodies()["vw_data_quality_entity_scorecard"]
        self.assertEqual(
            CLASS_ATTRIBUTES["Business Application"],
            ("dog_tag_apm", "csdm_lifecycle_stage", "csdm_lifecycle_status", "tbm_tower"),
        )
        self.assertIn(
            "WHEN 'Technology Product Model' THEN array('dog_tag_trmp', "
            "'csdm_lifecycle_stage', 'tbm_tower')",
            scorecard,
        )
        self.assertIn("WHEN 'Infrastructure CI' THEN array('dog_tag_apm')", scorecard)


class TestExceptionsView(unittest.TestCase):
    def setUp(self) -> None:
        self.body = findings()

    def test_it_is_the_last_data_quality_view_and_is_described(self) -> None:
        self.assertEqual(DATA_QUALITY_VIEWS[-1], VIEW_DQ_EXCEPTIONS)
        semantics = DATA_QUALITY_VIEW_SEMANTICS[VIEW_DQ_EXCEPTIONS]
        self.assertEqual(tuple(c for c, _ in semantics.columns), EXCEPTION_COLUMNS)
        self.assertIn("payload", semantics.comment)

    def test_every_anomaly_code_is_reported(self) -> None:
        self.assertEqual(sorted(ANOMALY_CODES), sorted(ANOMALY_CODE_NAMES))
        for code in ANOMALY_CODES:
            with self.subTest(code=code):
                self.assertIn(f"'{code}' AS anomaly_code", self.body)
                self.assertTrue(dq_exceptions._REMEDIATION[code])

    def test_the_asset_and_exposure_findings_have_their_dimension_and_severity(self) -> None:
        expected = {
            "ZOMBIE_DISPOSED_HARDWARE": ("accuracy", "HIGH"),
            "HARDWARE_ASSET_WITHOUT_CI": ("completeness", "MEDIUM"),
            "UNLICENSED_SOFTWARE_EXPOSURE": ("validity", "HIGH"),
            "EOL_ASSET_IN_PROD": ("timeliness", "HIGH"),
            "OVERDUE_CRITICAL_VULNERABILITY": ("timeliness", "HIGH"),
            "EXPIRED_VULNERABILITY_DEFERRAL": ("validity", "HIGH"),
        }
        self.assertEqual(run_of(tuple(expected)), tuple(expected))
        for code, (dimension, severity) in expected.items():
            with self.subTest(code=code):
                self.assertIn(
                    f"'{dimension}' AS dama_dimension, '{severity}' AS severity, "
                    f"'{code}' AS anomaly_code",
                    self.body,
                )

    def test_the_rotation_findings_have_their_dimension_and_severity(self) -> None:
        expected = {
            "OVERDUE_APP_SITE_ROTATION": ("timeliness", "HIGH"),
            "OVERDUE_ESXI_HOST_ROTATION": ("timeliness", "MEDIUM"),
            "UNCONFIRMED_SHORT_SOAK_ROTATION": ("validity", "MEDIUM"),
        }
        self.assertEqual(run_of(tuple(expected)), tuple(expected))
        self.assertEqual(ROTATION_ANOMALY_CODES, tuple(expected))
        for code, (dimension, severity) in expected.items():
            with self.subTest(code=code):
                self.assertIn(
                    f"'{dimension}' AS dama_dimension, '{severity}' AS severity, "
                    f"'{code}' AS anomaly_code",
                    self.body,
                )

    def test_the_findings_on_names_have_their_dimension_and_severity(self) -> None:
        expected = {
            "UNRESOLVED_NAME": (
                "completeness",
                "LOW",
                "n.name_match_status = 'No match' "
                "AND coalesce(n.application_sourcing, '') <> 'In-House'",
            ),
            "AMBIGUOUS_NAME": ("uniqueness", "MEDIUM", "n.name_match_candidates > 1"),
            "VENDOR_NAME_MISMATCH": (
                "consistency",
                "MEDIUM",
                "n.vendor_name_comparison = 'Differ'",
            ),
            "OVERDUE_NAME_CORRECTION": (
                "timeliness",
                "LOW",
                "n.name_correction IN ('Pending', 'Refused', 'Not held') "
                "AND n.name_correction_runs > 3",
            ),
        }
        self.assertEqual(run_of(tuple(expected)), tuple(expected))
        for code, (dimension, severity, condition) in expected.items():
            with self.subTest(code=code):
                self.assertIn(
                    f"'{dimension}' AS dama_dimension, '{severity}' AS severity, "
                    f"'{code}' AS anomaly_code",
                    self.body,
                )
                self.assertIn(f"WHERE {condition}", self.body)
        # The findings read the newest ServiceNow batch's stamped records, by name.
        self.assertIn("name_records AS (SELECT source_record_id, natural_name", self.body)
        self.assertEqual(self.body.count("`servicenow_clean` WHERE _ingest_batch_id = ("), 1)
        self.assertIn("FROM name_records n LEFT JOIN located a", self.body)

    def test_the_rotation_findings_are_read_only_where_the_ledger_is_kept(self) -> None:
        without = data_quality_exceptions_refresh("arch", SCHEMAS)
        for code in ROTATION_ANOMALY_CODES:
            with self.subTest(code=code):
                self.assertNotIn(code, without)
        self.assertNotIn("vw_app_site_rotation_compliance", without)
        gold = "`arch`.`04_gold_architecture`"
        self.assertIn(
            f"FROM {gold}.`vw_app_site_rotation_compliance` c "
            "WHERE c.in_rotation_scope AND c.rotation_compliance_status = 'OVERDUE'",
            self.body,
        )
        self.assertIn(
            "WHERE c.in_rotation_scope AND c.has_esxi_workload "
            "AND c.days_since_last_host_rotation > c.sla_days",
            self.body,
        )
        self.assertIn(
            f"FROM {gold}.`vw_fact_app_site_rotations_current` r LEFT JOIN "
            f"{gold}.`vw_app_site_rotation_compliance` c ON c.dog_tag_apm = r.dog_tag_apm "
            "WHERE NOT r.soak_open AND NOT r.soak_met",
            self.body,
        )

    def test_findings_that_agree_on_every_part_get_their_own_ids(self) -> None:
        # Two quarantined records without an ID shared one
        # exception_id, so a cursor page dropped one of them.
        self.assertIn("row_number() OVER (PARTITION BY anomaly_code,", self.body)
        self.assertIn("CASE WHEN ordinal = 1 THEN sha2(concat_ws('|', anomaly_code,", self.body)
        self.assertIn("CAST(ordinal AS STRING)), 256) END AS exception_id", self.body)

    def test_a_cost_row_set_aside_names_no_record_entity(self) -> None:
        self.assertIn(
            "ON x.source_system = q.source_id AND NOT endswith(q.source_id, '-finops')",
            self.body,
        )

    def test_it_selects_its_columns_and_never_a_payload(self) -> None:
        # The sentence a masked reader is served is the summary where the
        # finding wrote no other.
        served = "coalesce(masked_issue_summary, issue_summary) AS masked_issue_summary"
        chosen = [served if c == "masked_issue_summary" else c for c in EXCEPTION_COLUMNS[1:]]
        outer = f" AS exception_id, {', '.join(chosen)} FROM ("
        self.assertEqual(self.body.count(outer), 1)
        self.assertTrue(self.body.endswith(") findings"))
        self.assertNotIn("raw_payload", self.body)
        self.assertNotIn("SELECT attributes_json", self.body)
        self.assertNotIn("\\", self.body)
        self.assertIsNone(re.search(r"(?<![\w:]):[a-z_]", self.body))
        self.assertEqual(self.body.count("("), self.body.count(")"))

    def test_untracked_resources_wait_for_servicenow_and_phantoms_for_a_connector(self) -> None:
        self.assertIn(
            "AND EXISTS (SELECT 1 FROM located s WHERE s.source_system = 'ServiceNow')", self.body
        )
        self.assertIn(
            "NOT coalesce(array_contains(a.contributing_sources, CASE a.runtime_provider",
            self.body,
        )

    def test_the_stale_threshold_is_the_setting(self) -> None:
        self.assertIn("to_date(a.last_discovered)) > 14", self.body)
        self.assertIn("to_date(a.last_discovered)) > 21", findings(21))


class TestEvaluation(unittest.TestCase):
    def test_counts_by_code_and_dimension_are_audited_and_signed(self) -> None:
        warehouse = FakeWarehouse(
            {
                DIMENSIONS_READ: [],
                EXCEPTIONS_READ: [
                    ["MALFORMED_DOG_TAG", "validity", "3"],
                    ["PHANTOM_CMDB_CI", "accuracy", "2"],
                    ["QUARANTINED_RECORD", "uniqueness", "1"],
                    ["QUARANTINED_RECORD", "validity", "4"],
                ],
            }
        )
        store = MagicMock()
        with mock.patch("ardoq_sync.canonical.data_quality.AuditLogger") as audit:
            GoldDataQuality(
                cast(SqlWarehouseClient, warehouse), "arch", SCHEMAS, store, "key"
            ).evaluate(RUN)
        kwargs = audit.return_value.log.call_args.kwargs
        self.assertEqual(kwargs["exceptions"], 10)
        self.assertEqual(
            kwargs["exception_codes"], "MALFORMED_DOG_TAG=3,PHANTOM_CMDB_CI=2,QUARANTINED_RECORD=5"
        )
        self.assertEqual(kwargs["exception_dimensions"], "accuracy=2,uniqueness=1,validity=7")
        content = store.write_evidence.call_args.args[2]
        self.assertEqual(
            content["exceptions"][0],
            {"anomaly_code": "MALFORMED_DOG_TAG", "dama_dimension": "validity", "count": 3},
        )
        params = dict(warehouse.calls)[EXCEPTIONS_READ]
        self.assertEqual(params["view"], f"`arch`.`04_gold_architecture`.`{VIEW_DQ_EXCEPTIONS}`")

    def test_the_evidence_view_reads_the_signed_counts(self) -> None:
        array = next(a for a in DATA_QUALITY_VIEW.arrays if a.path == "exceptions")
        self.assertEqual(array.categories, (CANONICAL_DATA_QUALITY_CATEGORY,))
        self.assertEqual(
            [name for name, _ in array.fields], ["anomaly_code", "dama_dimension", "count"]
        )
        self.assertEqual(array.select["exception_count"], "f.count")


class TestStaleSetting(unittest.TestCase):
    def layout(self, value: str) -> int:
        source = EnvironmentSettings({"CANONICAL_STALE_DISCOVERY_DAYS": value})
        return canonical_layout(source, None).stale_discovery_days

    def test_it_defaults_to_two_weeks_and_is_bounded(self) -> None:
        self.assertEqual(self.layout(""), 14)
        self.assertEqual(self.layout("30"), 30)
        for bad in ("0", "3651", "soon"):
            with self.subTest(value=bad), self.assertRaises(ConfigurationError):
                self.layout(bad)


class Clock:
    """A monotonic clock a test moves."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class ViewWarehouse(ApiWarehouse):
    """Answers the columns of the exceptions view as ``columns``, and one finding
    with a value for each column a statement reads by name."""

    def __init__(self, columns: List[str]) -> None:
        super().__init__([])
        self.columns = columns
        # What the store raises in place of an answer about the columns.
        self.refusal: Optional[Exception] = None

    def execute(
        self,
        statement: str,
        parameters: Optional[Mapping[str, str]] = None,
        cancel_event: Any = None,
    ) -> List[List[Any]]:
        super().execute(statement, parameters, cancel_event)
        if statement == COLUMNS_READ:
            if self.refusal is not None:
                raise self.refusal
            return [[name] for name in self.columns]
        selected = statement.split(" FROM ", 1)[0].removeprefix("SELECT ").split(", ")
        values = {
            "exception_id": "e" * 64,
            "issue_summary": "summary",
            "subject_id": "i-0dead",
            "subject_name": "name",
        }
        return [[values.get(one.split(" AS ")[0]) for one in selected]]


class TestApiRepository(unittest.IsolatedAsyncioTestCase):
    def test_the_api_reads_the_columns_the_view_has(self) -> None:
        columns = unity_catalog_data.EXCEPTION_COLUMNS
        self.assertEqual(columns["id"][0], "exception_id")
        # Every column but the sentence prepared for a masked reader, which the
        # view serves that reader as the summary (ADR 0070).
        self.assertEqual(
            tuple(expression for expression, _ in columns.values()),
            tuple(c for c in EXCEPTION_COLUMNS if c != "masked_issue_summary"),
        )
        self.assertEqual(
            EXCEPTION_COLUMNS[-3:], ("masked_issue_summary", "subject_id", "subject_name")
        )
        self.assertEqual(unity_catalog_data.VIEW_DATA_QUALITY_EXCEPTIONS, VIEW_DQ_EXCEPTIONS)

    async def test_the_gold_view_is_read_by_a_quoted_name(self) -> None:
        warehouse = ApiWarehouse(
            [["e" * 64, RUN, "accuracy", "HIGH", "PHANTOM_CMDB_CI"] + [None] * 10]
        )
        data = UnityCatalogData(warehouse, "main.ardoq", "main.04_gold_architecture")
        query = Query(filters=(), sort=(SortKey("anomaly_code"), SortKey("id")), limit=10)
        (record,) = await data.data_quality_exceptions().fetch(query)
        self.assertEqual((record["id"], record["severity"]), ("e" * 64, "HIGH"))
        _, parameters = warehouse.calls[-1]
        self.assertIn(
            "`main`.`04_gold_architecture`.`vw_data_quality_exceptions`", parameters.values()
        )

    async def test_a_view_of_an_earlier_release_is_read_without_the_columns_it_lacks(
        self,
    ) -> None:
        # The API may be deployed before the canonical job has run on the
        # release that writes a finding's subject: the view then has the
        # thirteen columns of the release before, written out here.
        earlier = [
            "exception_id",
            "run_id",
            "dama_dimension",
            "severity",
            "anomaly_code",
            "source_system",
            "source_record_id",
            "enterprise_entity_id",
            "canonical_name",
            "dog_tag",
            "field_name",
            "issue_summary",
            "remediation_action",
        ]
        clock = Clock()
        warehouse = ViewWarehouse(earlier)
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        data = UnityCatalogData(warehouse, "main.ardoq", "main.04_gold_architecture")
        data._missing_columns._clock = clock
        with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
            (record,) = await data.data_quality_exceptions().fetch(query)
            await data.data_quality_exceptions().fetch(query)
        self.assertEqual(len(said.records), 1)
        self.assertIn("no column subject_id, subject_name yet", said.output[0])
        self.assertEqual((record["id"], record["issue_summary"]), ("e" * 64, "summary"))
        self.assertNotIn("subject_id", record)
        asked, read, again = warehouse.calls
        self.assertEqual(
            asked,
            (
                COLUMNS_READ,
                {
                    "columns": "`main`.`information_schema`.`columns`",
                    "schema": "04_gold_architecture",
                    "table_name": "vw_data_quality_exceptions",
                },
            ),
        )
        for statement, _ in (read, again):
            self.assertIn("issue_summary AS issue_summary, ", statement)
            self.assertIn(
                "CAST(NULL AS STRING) AS subject_id, CAST(NULL AS STRING) AS subject_name "
                "FROM IDENTIFIER(",
                statement,
            )
        # The view is asked again a minute later, and read by name from
        # the moment it has the columns; it is then asked no more.
        self.assertEqual(unity_catalog_data.LATE_COLUMN_SECONDS, 60.0)
        clock.now = 59.0
        await data.data_quality_exceptions().fetch(query)
        self.assertEqual(len(warehouse.calls), 4)
        warehouse.columns = [*earlier, "subject_id"]
        clock.now = 60.0
        with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
            await data.data_quality_exceptions().fetch(query)
        self.assertIn("no column subject_name yet", said.output[0])
        self.assertEqual(warehouse.calls[-2][0], COLUMNS_READ)
        self.assertIn(
            "subject_id AS subject_id, CAST(NULL AS STRING) AS subject_name FROM",
            warehouse.calls[-1][0],
        )
        warehouse.columns = [*earlier, "MASKED_ISSUE_SUMMARY", "Subject_Id", "SUBJECT_NAME"]
        clock.now = 120.0
        with self.assertNoLogs(unity_catalog_data.__name__, level="WARNING"):
            (record,) = await data.data_quality_exceptions().fetch(query)
        self.assertEqual((record["subject_id"], record["subject_name"]), ("i-0dead", "name"))
        self.assertIn(
            "subject_id AS subject_id, subject_name AS subject_name FROM",
            warehouse.calls[-1][0],
        )
        before = len(warehouse.calls)
        clock.now = 100000.0
        await data.data_quality_exceptions().fetch(query)
        self.assertEqual(
            [statement == COLUMNS_READ for statement, _ in warehouse.calls[before:]], [False]
        )

    async def test_a_view_the_store_shows_no_column_of_is_read_by_name(self) -> None:
        # What it lacks cannot be told, so nothing is read as NULL in its place.
        clock = Clock()
        warehouse = ViewWarehouse([])
        data = UnityCatalogData(warehouse, "main.ardoq", "main.04_gold_architecture")
        data._missing_columns._clock = clock
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        with self.assertNoLogs(unity_catalog_data.__name__, level="WARNING"):
            (record,) = await data.data_quality_exceptions().fetch(query)
        self.assertEqual(record["subject_id"], "i-0dead")
        self.assertNotIn("NULL AS", warehouse.calls[-1][0])
        # Nor is such a view taken to have every column: it is asked again a
        # minute later, and what it then shows it lacks is read as NULL.
        warehouse.columns = ["exception_id", "issue_summary"]
        clock.now = 59.0
        (record,) = await data.data_quality_exceptions().fetch(query)
        self.assertEqual(record["subject_id"], "i-0dead")
        clock.now = 61.0
        with self.assertLogs(unity_catalog_data.__name__, level="WARNING"):
            (record,) = await data.data_quality_exceptions().fetch(query)
        self.assertNotIn("subject_id", record)
        self.assertEqual([asked for asked, _ in warehouse.calls].count(COLUMNS_READ), 2)

    async def test_a_store_that_will_not_say_the_columns_leaves_the_view_read_by_name(
        self,
    ) -> None:
        # An identity the information schema is closed to is refused the
        # statement (SQLSTATE 42501). That is no failure of the read of the
        # findings: the view is read by name, as it was before a column could
        # be late, and the refused statement is not sent with every request.
        told = "SQL statement ended FAILED (INSUFFICIENT_PERMISSIONS).\n\x1b[31m42501 " + "x" * 400
        for refusal in (StatementRefusedError(told), APIError(told)):
            with self.subTest(refusal=type(refusal).__name__):
                clock = Clock()
                warehouse = ViewWarehouse(["exception_id"])
                warehouse.refusal = refusal
                data = UnityCatalogData(warehouse, "main.ardoq", "main.04_gold_architecture")
                data._missing_columns._clock = clock
                query = Query(filters=(), sort=(SortKey("id"),), limit=10)
                with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
                    for _ in range(3):
                        (record,) = await data.data_quality_exceptions().fetch(query)
                        self.assertEqual(
                            (record["subject_id"], record["subject_name"]), ("i-0dead", "name")
                        )
                asked = [statement for statement, _ in warehouse.calls]
                self.assertEqual(asked.count(COLUMNS_READ), 1)
                self.assertEqual(len(asked), 4)
                for statement in asked[1:]:
                    # Every column by its name: one the view lacks is then the
                    # warehouse's to refuse, as it was before a column could be late.
                    self.assertIn(
                        "subject_id AS subject_id, subject_name AS subject_name", statement
                    )
                    self.assertNotIn("NULL AS", statement)
                # One line, through the class's logger, that says what is done
                # and holds what the store said without its line breaks, its
                # escapes or its length.
                (line,) = said.records
                self.assertEqual(line.name, f"{unity_catalog_data.__name__}.UnityCatalogData")
                written = line.getMessage()
                self.assertIn("The columns of the Gold view vw_data_quality_exceptions", written)
                self.assertIn("INSUFFICIENT_PERMISSIONS", written)
                self.assertIn("asked for again every 60 seconds", written)
                self.assertNotIn(told, written)
                self.assertNotIn("\n", written)
                self.assertNotIn("\x1b", written)
                self.assertIn("[TRUNCATED]", written)
                self.assertLess(len(written), 450)
                # Kept as long as an answer that names a missing column, and
                # no longer: a minute later the store is asked again, and a
                # second refusal is not logged again.
                clock.now = 59.0
                await data.data_quality_exceptions().fetch(query)
                self.assertEqual([s for s, _ in warehouse.calls].count(COLUMNS_READ), 1)
                clock.now = 61.0
                with self.assertNoLogs(unity_catalog_data.__name__, level="WARNING"):
                    await data.data_quality_exceptions().fetch(query)
                self.assertEqual([s for s, _ in warehouse.calls].count(COLUMNS_READ), 2)
                # Once it answers, what the view lacks is read as NULL; and a
                # refusal after an answer is logged as the first was.
                warehouse.refusal = None
                clock.now = 122.0
                with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
                    (record,) = await data.data_quality_exceptions().fetch(query)
                self.assertIn("has no column subject_id, subject_name yet", said.output[0])
                self.assertNotIn("subject_id", record)
                warehouse.refusal = refusal
                clock.now = 183.0
                with self.assertLogs(unity_catalog_data.__name__, level="WARNING") as said:
                    (record,) = await data.data_quality_exceptions().fetch(query)
                self.assertIn("could not be read", said.output[0])
                self.assertEqual(record["subject_id"], "i-0dead")

    async def test_a_failure_that_is_not_the_store_s_own_is_not_taken_for_a_refusal(self) -> None:
        warehouse = ViewWarehouse(["exception_id"])
        warehouse.refusal = RuntimeError("not the store's")
        data = UnityCatalogData(warehouse, "main.ardoq", "main.04_gold_architecture")
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        with self.assertRaises(RuntimeError):
            await data.data_quality_exceptions().fetch(query)

    async def test_the_copy_is_not_asked_for_its_columns_and_is_read_by_name(self) -> None:
        # A copy that lacks a column refuses the statement that names it, and
        # the warehouse answers that read (ADR 0057): the copy never serves a
        # NULL where the view holds a value.
        dialect = PostgresDialect("served", frozenset({"vw_data_quality_exceptions"}))
        self.assertIsNone(dialect.columns_read("main", "04_gold_architecture", "anything"))
        warehouse = ViewWarehouse(["exception_id"])
        data = UnityCatalogData(
            warehouse, "main.ardoq", "main.04_gold_architecture", dialect=dialect
        )
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        await data.data_quality_exceptions().fetch(query)
        ((statement, _),) = warehouse.calls
        self.assertIn("subject_id AS subject_id, subject_name AS subject_name FROM", statement)
        self.assertNotIn("NULL AS", statement)

    async def test_without_a_gold_schema_there_are_no_exceptions(self) -> None:
        data = UnityCatalogData(ApiWarehouse([]), "main.ardoq")
        query = Query(filters=(), sort=(SortKey("id"),), limit=10)
        self.assertEqual(await data.data_quality_exceptions().fetch(query), [])

    def test_the_gold_schema_setting_is_validated(self) -> None:
        self.assertEqual(
            validate_gold_schema("arch.04_gold_architecture"), "arch.04_gold_architecture"
        )
        for bad in ("arch", "arch.0001", "Arch.gold", "arch.gold;drop"):
            with self.subTest(name=bad), self.assertRaises(ConfigurationError):
                validate_gold_schema(bad)


class TestApiRoute(ApiTestCase):
    async def test_lists_filters_and_needs_the_read_scope(self) -> None:
        path = "/api/v1/data-quality-exceptions"
        self.assertEqual((await self.client.get(path)).status_code, 401)
        page = await self.client.get(path, headers=auth(READ))
        self.assertEqual(page.status_code, 200)
        codes: List[str] = [row["anomaly_code"] for row in page.json()["data"]]
        self.assertEqual(codes, sorted(codes))
        self.assertIn("PHANTOM_CMDB_CI", codes)
        # What a summary names is also in a field of its own (ADR 0070).
        (phantom,) = [r for r in page.json()["data"] if r["anomaly_code"] == "PHANTOM_CMDB_CI"]
        self.assertEqual(
            phantom["issue_summary"],
            "The CI names aws resource i-0dead, which its connector did not discover.",
        )
        self.assertEqual(phantom["subject_id"], "i-0dead")
        self.assertNotIn("subject_name", phantom)
        for field in ("subject_id", "subject_name"):
            refused = await self.client.get(path, headers=auth(READ), params={f"{field}[eq]": "x"})
            self.assertEqual(refused.status_code, 400)
        high = await self.client.get(path, headers=auth(READ), params={"severity[eq]": "HIGH"})
        rows: List[Dict[str, Any]] = high.json()["data"]
        self.assertEqual({row["severity"] for row in rows}, {"HIGH"})
        bad = await self.client.get(path, headers=auth(READ), params={"issue_summary[eq]": "x"})
        self.assertEqual(bad.status_code, 400)

    async def test_what_a_summary_holds_or_names_is_no_sort_key(self) -> None:
        # A page ordered by a masked sentence, ID or name would tell a masked
        # reader the order of the real ones, and a view of an earlier release
        # has no column to order by (ADR 0070).
        path = "/api/v1/data-quality-exceptions"
        for field in ("subject_id", "subject_name", "issue_summary"):
            for sort in (field, f"-{field}", f"severity,{field}"):
                with self.subTest(sort=sort):
                    refused = await self.client.get(path, headers=auth(READ), params={"sort": sort})
                    self.assertEqual(refused.status_code, 400)
                    self.assertEqual(refused.json()["code"], "invalid-query")
                    self.assertIn(field, refused.json()["detail"])
        sorted_by = [n for n, spec in EXCEPTION_SPEC.fields.items() if spec.sortable]
        self.assertEqual(
            sorted_by,
            ["id", "run_id", "dama_dimension", "severity", "anomaly_code", "source_system"],
        )
        taken = await self.client.get(path, headers=auth(READ), params={"sort": "-severity,id"})
        self.assertEqual(taken.status_code, 200)


if __name__ == "__main__":
    unittest.main()
