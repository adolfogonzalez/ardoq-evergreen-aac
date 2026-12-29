"""Data quality: each pushed node's completeness stamps and the sync's signed
summary of them, and the canonical model's six-dimension Gold views, metric view
and the audit Task 5 makes of them."""

import re
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, cast
from unittest import mock
from unittest.mock import MagicMock

from _fakewarehouse import connect, for_duckdb
from _testsupport import as_mock, setting
from test_canonical_gold_reconciliation import FakeWarehouse, is_semantic
from test_genie_ontology import columns_read
from test_manager import bare_manager

from ardoq_sync.architecture.drift import PROVIDER_ID_FIELDS
from ardoq_sync.canonical import survivorship
from ardoq_sync.canonical.bronze_silver import (
    CONFLICTING_DUPLICATE,
    FAILURE_REASONS,
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.classification import STATEMENT_TOKENS
from ardoq_sync.canonical.data_quality import (
    BAND_COMPLETE,
    BAND_PARTIAL,
    CANONICAL_DATA_QUALITY_CATEGORY,
    DATA_QUALITY_VIEW_SEMANTICS,
    DATA_QUALITY_VIEWS,
    DIMENSIONS_READ,
    ENTITY_GAPS_READ,
    QUARANTINE_SUMMARY_COLUMNS,
    RUN_QUARANTINE_READ,
    SCORECARD_COLUMNS,
    VIEW_DQ_DIMENSIONS,
    VIEW_DQ_SCORECARD,
    GoldDataQuality,
    data_quality_dimensions_refresh,
    data_quality_exceptions_refresh,
    data_quality_metric_view,
    data_quality_views,
    quarantine_summary_body,
)
from ardoq_sync.canonical.dq_dimensions import (
    DIMENSION_COLUMNS,
    DIMENSION_WEIGHTS,
    DIMENSIONS,
    DIMENSIONS_REFRESH_CLOSING,
    DIMENSIONS_REFRESH_OPENING,
    DQ_DIMENSIONS_TABLE,
    VALIDITY_REASONS,
)
from ardoq_sync.canonical.dq_exceptions import (
    CREATE_EXCEPTIONS_TABLE,
    DQ_EXCEPTIONS_TABLE,
    EXCEPTION_COLUMNS,
    EXCEPTIONS_READ,
    EXCEPTIONS_REFRESH_CLOSING,
    EXCEPTIONS_REFRESH_OPENING,
    VIEW_DQ_EXCEPTIONS,
)
from ardoq_sync.canonical.gold_reconciliation import (
    GOLD_VIEWS,
    LOG_MERGE,
    VIEW_ENTITY_CURRENT,
    GoldReconciler,
)
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS, CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import _record_select, attribute_extraction
from ardoq_sync.config import Config
from ardoq_sync.models import RISK_TYPE, ResourceNode
from ardoq_sync.quality_bands import COMPLETE_SCORE, PARTIAL_FLOOR
from ardoq_sync.read_surface import CANONICAL_DATA_QUALITY_CATEGORY as READ_MODEL_CANONICAL_CATEGORY
from ardoq_sync.read_surface import DATA_QUALITY_CATEGORY
from ardoq_sync.source_descriptors import RUNTIME_SOURCES
from ardoq_sync.store.evidence_views import DATA_QUALITY_VIEW
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.manager import SyncManager
from ardoq_sync.sync.manager_handoff import (
    DATA_QUALITY_EVIDENCE_CATEGORY,
    DATA_QUALITY_EVIDENCE_SOURCE,
)
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.node_quality import (
    STATUS_COMPLETE,
    STATUS_CRITICAL_GAP,
    STATUS_INCOMPLETE,
    NodeQuality,
    SourceQuality,
    percentage,
    status,
)
from ardoq_sync.sync.run_records import score_nodes

RUN = "20261122T120000Z-0123abcd"
SCHEMAS = CanonicalSchemas()
SCORED_TOKENS = tuple(t for t in SOURCE_TABLE_TOKENS.values() if t not in STATEMENT_TOKENS)
OWNER = {"Owner": "team@example.com"}
CLASSIFIED = {"application_criticality": "TIER_1", "data_sensitivity": "Confidential"}


def node(
    source: str = "AWS",
    extra: Optional[Dict[str, Any]] = None,
    **fields: Any,
) -> ResourceNode:
    return ResourceNode(
        id=fields.pop("id", "n-1"),
        name="n",
        depth=fields.pop("depth", 0),
        source=source,
        extra_fields=dict(extra or {}),
        **fields,
    )


def score(item: ResourceNode) -> Optional[NodeQuality]:
    return ArdoqModelMapper.node_quality(item)


class TestNodeQuality(unittest.TestCase):
    def test_a_runtime_node_with_every_attribute_is_complete(self) -> None:
        quality = score(node(extra={**OWNER, **CLASSIFIED, "region": "eu-west-1"}))
        self.assertEqual(quality, NodeQuality(100, STATUS_COMPLETE, ()))
        assert quality is not None
        self.assertEqual(
            quality.fields(),
            {
                "data_quality_score": 100,
                "data_quality_status": "Complete",
                "missing_required_fields": "",
            },
        )

    def test_a_datacenter_or_a_bound_runtime_region_is_a_region(self) -> None:
        # VMware nodes and bound architecture elements always
        # scored the Region as missing.
        for extra in ({"datacenter": "DC West"}, {"runtime_region": "eu-west-1"}):
            with self.subTest(extra=extra):
                quality = score(node(extra={**OWNER, **CLASSIFIED, **extra}))
                self.assertEqual(quality, NodeQuality(100, STATUS_COMPLETE, ()))

    def test_missing_attributes_are_named_sorted(self) -> None:
        quality = score(node(extra=CLASSIFIED))
        self.assertEqual(quality, NodeQuality(50, STATUS_INCOMPLETE, ("Owner", "Region")))
        assert quality is not None
        self.assertEqual(quality.fields()["missing_required_fields"], "Owner, Region")

    def test_a_default_is_no_answer(self) -> None:
        extra = {
            **OWNER,
            "region": "eastus",
            "application_criticality": "UNSPECIFIED",
            "data_sensitivity": "Unclassified",
        }
        quality = score(node("Azure", extra))
        assert quality is not None
        self.assertEqual(quality.missing, ("Application_Criticality", "Data_Sensitivity"))

    def test_an_owner_must_be_an_address(self) -> None:
        quality = score(node("GitHub", {"Owner": "the platform team", **CLASSIFIED}))
        assert quality is not None
        self.assertEqual((quality.score, quality.missing), (67, ("Owner",)))

    def test_only_runtime_and_hosting_nodes_need_a_region(self) -> None:
        github = score(node("GitHub", {**OWNER, **CLASSIFIED}))
        assert github is not None
        self.assertEqual(github.score, 100)
        hosting = score(
            node(
                "ArchitectureAsCode",
                {**OWNER, **CLASSIFIED},
                c4_level="DeploymentNode",
                technologies=[{"name": "Kubernetes"}],
            )
        )
        assert hosting is not None
        self.assertEqual(hosting.missing, ("Region",))
        self.assertEqual(RUNTIME_SOURCES, ("AWS", "Azure", "GCP", "OCI", "VMware"))

    def test_an_element_needs_a_c4_level_and_technologies_and_a_tier_is_a_criticality(
        self,
    ) -> None:
        element = node(
            "ArchitectureAsCode",
            {**OWNER, "data_sensitivity": "Internal"},
            nfr_requirements={"tier": 1},
        )
        quality = score(element)
        assert quality is not None
        self.assertEqual(quality.missing, ("C4_Level", "Technologies"))
        self.assertEqual((quality.score, quality.status), (60, STATUS_INCOMPLETE))

    def test_below_half_is_a_critical_gap(self) -> None:
        quality = score(node("Collibra"))
        self.assertEqual(
            quality,
            NodeQuality(
                0, STATUS_CRITICAL_GAP, ("Application_Criticality", "Data_Sensitivity", "Owner")
            ),
        )

    def test_what_a_repository_publishes_about_other_things_is_not_scored(self) -> None:
        self.assertIsNone(score(node("ArchitectureAsCode", resource_type=RISK_TYPE)))

    def test_a_drawing_is_scored_only_where_it_declares_a_c4_level(self) -> None:
        for resource_type in (
            "LucidchartDocument",
            "LucidchartPage",
            "LucidchartGroup",
            "LucidchartShape",
        ):
            with self.subTest(resource_type=resource_type):
                self.assertIsNone(score(node("Lucidchart", resource_type=resource_type)))
        drawn = node(
            "Lucidchart",
            {**OWNER, **CLASSIFIED},
            resource_type="LucidchartShape",
            c4_level="DeploymentNode",
        )
        quality = score(drawn)
        assert quality is not None
        # No region: a drawing does not say where a node runs.
        self.assertEqual((quality.score, quality.missing), (100, ()))
        self.assertEqual(score_nodes("Lucidchart", [drawn, node("Lucidchart")]).nodes, 1)

    def test_work_on_the_estate_is_not_scored(self) -> None:
        for resource_type in ("JiraSite", "JiraProject", "JiraEpic"):
            with self.subTest(resource_type=resource_type):
                self.assertIsNone(score(node("Jira", resource_type=resource_type)))
        self.assertEqual(score_nodes("Jira", [node("Jira", resource_type="JiraEpic")]).nodes, 0)

    def test_the_runtime_sources_are_the_canonical_sources_drift_reads(self) -> None:
        self.assertEqual(
            RUNTIME_SOURCES,
            tuple(sorted(s for s, t in SOURCE_TABLE_TOKENS.items() if t in PROVIDER_ID_FIELDS)),
        )

    def test_a_discovered_resource_needs_a_dog_tag(self) -> None:
        bare = score(node(extra={**OWNER, **CLASSIFIED, "region": "eu"}, depth=2))
        assert bare is not None
        self.assertEqual(bare.missing, ("Dog_Tag",))
        tagged = score(
            node(extra={**OWNER, **CLASSIFIED, "region": "eu", "dog_tag_apm": "APM12345"}, depth=2)
        )
        assert tagged is not None
        self.assertEqual(tagged.status, STATUS_COMPLETE)

    def test_a_malformed_dog_tag_is_reported_beside_a_valid_one(self) -> None:
        quality = score(
            node(
                extra={**OWNER, **CLASSIFIED, "region": "eu", "dog_tag_apm": "APM12345"}
                | {"dog_tag_invalid": ["TBD"]},
                depth=2,
            )
        )
        assert quality is not None
        self.assertEqual(quality.missing, ("Invalid_Dog_Tag",))

    def test_a_servicenow_application_needs_its_key_lifecycle_and_tower(self) -> None:
        app = score(
            node(
                "ServiceNow",
                extra={**OWNER, **CLASSIFIED, "csdm_lifecycle_stage": "Operational"},
                resource_type="BusinessApplication",
                depth=2,
            )
        )
        assert app is not None
        self.assertEqual(app.missing, ("CSDM_Lifecycle_Status", "Dog_Tag_APM", "TBM_Tower"))
        server = score(
            node(
                "ServiceNow", extra={**OWNER, **CLASSIFIED}, resource_type="cmdb_ci_server", depth=2
            )
        )
        assert server is not None
        self.assertIn("Dog_Tag", server.missing)

    def test_percentages_round_halves_up_and_bands_split_at_100_and_50(self) -> None:
        self.assertEqual(
            [percentage(1, 2), percentage(2, 3), percentage(1, 3), percentage(5, 6)],
            [50, 67, 33, 83],
        )
        self.assertEqual(
            [status(100), status(99), status(50), status(49)],
            [STATUS_COMPLETE, STATUS_INCOMPLETE, STATUS_INCOMPLETE, STATUS_CRITICAL_GAP],
        )


class TestRegistrySources(unittest.TestCase):
    REGISTRY = {
        "data_quality_score": "Data_Quality_Score",
        "data_quality_status": "Data_Quality_Status",
        "missing_required_fields": "Missing_Required_Fields",
    }

    def fields(self, item: ResourceNode) -> Dict[str, Any]:
        with setting("ATTRIBUTE_REGISTRY", self.REGISTRY):
            return ArdoqModelMapper()._build_mapped_fields(item)

    def test_mapped_stamps_reach_the_payload(self) -> None:
        mapped = self.fields(node(extra=CLASSIFIED))
        self.assertEqual(mapped["Data_Quality_Score"], 50)
        self.assertEqual(mapped["Data_Quality_Status"], "Incomplete")
        self.assertEqual(mapped["Missing_Required_Fields"], "Owner, Region")

    def test_unmapped_stamps_are_not_published(self) -> None:
        mapped = ArdoqModelMapper()._build_mapped_fields(node(extra=CLASSIFIED))
        self.assertFalse({"data_quality_score", "Data_Quality_Score"} & set(mapped))

    def test_an_extra_field_of_the_same_name_wins(self) -> None:
        mapped = self.fields(node(extra={**CLASSIFIED, "data_quality_score": 7}))
        self.assertEqual(mapped["Data_Quality_Score"], 7)

    def test_an_unscored_node_carries_no_stamp(self) -> None:
        mapped = self.fields(node("ArchitectureAsCode", resource_type=RISK_TYPE))
        self.assertNotIn("Data_Quality_Score", mapped)


class TestSignedSummary(unittest.TestCase):
    def manager(self) -> SyncManager:
        mgr = bare_manager()
        mgr.state.run_id = RUN
        mgr.state.store = MagicMock()
        return mgr

    def written(self, mgr: SyncManager) -> Dict[str, Any]:
        call = as_mock(mgr.state.store.write_evidence).call_args
        self.assertEqual(
            call.args[:2], (DATA_QUALITY_EVIDENCE_CATEGORY, DATA_QUALITY_EVIDENCE_SOURCE)
        )
        self.assertEqual(call.kwargs, {"signing_key": Config.HMAC_SALT_KEY})
        return cast(Dict[str, Any], call.args[2])

    def test_each_pushed_source_is_summarised_and_signed(self) -> None:
        mgr = self.manager()
        nodes = [
            node(extra={**OWNER, **CLASSIFIED, "region": "eu-west-1"}, id="a"),
            node(extra=CLASSIFIED, id="b"),
            node("ThreatIntel", id="intel"),
        ]
        mgr.state.node_quality = {"AWS": score_nodes("AWS", nodes)}
        mgr.state.unresolved_links = 2
        mgr.handoff.record_data_quality_evidence()
        content = self.written(mgr)
        self.assertEqual(content["runId"], RUN)
        self.assertEqual(content["unresolvedLinks"], 2)
        (aws,) = content["sources"]
        self.assertEqual(
            {k: aws[k] for k in ("source", "scoredNodes", "averageScore", "missingOwner")},
            {"source": "AWS", "scoredNodes": 2, "averageScore": 75.0, "missingOwner": 1},
        )
        self.assertEqual(aws["missing"], {"Owner": 1, "Region": 1})

    def test_a_run_that_pushed_nothing_writes_nothing(self) -> None:
        mgr = self.manager()
        mgr.handoff.record_data_quality_evidence()
        as_mock(mgr.state.store.write_evidence).assert_not_called()

    def test_a_failed_write_never_fails_the_run(self) -> None:
        mgr = self.manager()
        mgr.state.node_quality = {"AWS": SourceQuality("AWS")}
        as_mock(mgr.state.store.write_evidence).side_effect = OSError("volume gone")
        mgr.state.log = MagicMock()
        mgr.handoff.record_data_quality_evidence()
        as_mock(mgr.state.log).error.assert_called_once()

    def test_the_typed_view_reads_what_the_summary_writes(self) -> None:
        summary = SourceQuality("AWS")
        summary.add(NodeQuality(50, STATUS_INCOMPLETE, ("Owner",)))
        written: Set[str] = set(summary.to_dict())
        array = DATA_QUALITY_VIEW.arrays[0]
        self.assertEqual(array.path, "sources")
        self.assertEqual(sorted({name for name, _ in array.fields} - written), [])
        self.assertEqual(array.categories, (DATA_QUALITY_EVIDENCE_CATEGORY,))
        self.assertEqual(DATA_QUALITY_CATEGORY, DATA_QUALITY_EVIDENCE_CATEGORY)
        self.assertIn("$.content.unresolvedLinks", DATA_QUALITY_VIEW.body("`a`.`b`.`evidence`"))


_QUOTED = re.compile(r"`[a-z0-9_]+`\.`[a-z0-9_]+`\.`[a-z0-9_]+`")


class TestGoldViews(unittest.TestCase):
    def bodies(self) -> Dict[str, str]:
        return {relation.name: body for relation, body, _ in data_quality_views("arch", SCHEMAS)}

    def dimensions_body(self) -> str:
        refresh = data_quality_dimensions_refresh("arch", SCHEMAS)
        return refresh.removeprefix(DIMENSIONS_REFRESH_OPENING).removesuffix(
            DIMENSIONS_REFRESH_CLOSING
        )

    def allowed(self) -> Set[str]:
        return {
            quoted("arch", SCHEMAS.gold, VIEW_ENTITY_CURRENT),
            quoted("arch", SCHEMAS.gold, VIEW_DQ_SCORECARD),
            quoted("arch", SCHEMAS.silver_cleansed, "quarantine_items"),
            batch_log_table("arch", SCHEMAS),
            quoted("arch", SCHEMAS.silver_canonical, "canonical_entity_survivorship_quarantine"),
            quoted("arch", SCHEMAS.silver_canonical, "entity_xref"),
            *(clean_table("arch", SCHEMAS, token) for token in SOURCE_TABLE_TOKENS.values()),
            # The TBM cost rows and facts, and the relationships the CMDB check reads.
            quoted("arch", SCHEMAS.silver_cleansed, "finops_costs_clean"),
            quoted("arch", SCHEMAS.gold, "fact_entity_finops_costs"),
            quoted("arch", SCHEMAS.gold, "vw_fact_entity_finops_current"),
            quoted("arch", SCHEMAS.gold, "vw_fact_entity_relationships_current"),
            quoted("arch", SCHEMAS.gold, DQ_DIMENSIONS_TABLE),
            quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE),
        }

    def test_the_views_are_created_in_dependency_order_in_gold(self) -> None:
        views = data_quality_views("arch", SCHEMAS)
        self.assertEqual(tuple(r.name for r, _, _ in views), DATA_QUALITY_VIEWS)
        self.assertTrue(all(r.schema == SCHEMAS.gold for r, _, _ in views))
        self.assertEqual(DATA_QUALITY_VIEWS[0], VIEW_DQ_SCORECARD)

    def test_bodies_name_only_canonical_relations_and_take_no_parameter(self) -> None:
        for name, body in self.bodies().items():
            with self.subTest(view=name):
                self.assertEqual(sorted(set(_QUOTED.findall(body)) - self.allowed()), [])
                self.assertNotIn("IDENTIFIER(", body)
                self.assertIsNone(re.search(r"(?<![\w:]):[a-z_]", body))
                self.assertEqual(body.count("("), body.count(")"))
                self.assertNotIn("payload", body)

    def test_the_exceptions_view_reads_the_table_task_5_writes(self) -> None:
        # Every API read of the view re-ran a 16-branch union over
        # every cleansed table.
        table = quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        self.assertEqual(
            self.bodies()[VIEW_DQ_EXCEPTIONS],
            f"SELECT {', '.join(EXCEPTION_COLUMNS)} FROM {table}",  # noqa: S608
        )
        refresh = data_quality_exceptions_refresh("arch", SCHEMAS)
        self.assertTrue(refresh.startswith(EXCEPTIONS_REFRESH_OPENING + "WITH "))
        self.assertTrue(
            EXCEPTIONS_REFRESH_OPENING.startswith(
                f"INSERT OVERWRITE IDENTIFIER(:table) ({', '.join(EXCEPTION_COLUMNS)}) SELECT "
            )
        )
        body = refresh.removeprefix(EXCEPTIONS_REFRESH_OPENING).removesuffix(
            EXCEPTIONS_REFRESH_CLOSING
        )
        self.assertEqual(sorted(set(_QUOTED.findall(body)) - self.allowed()), [])
        self.assertNotIn(table, body)
        self.assertNotIn("IDENTIFIER(", body)
        self.assertIsNone(re.search(r"(?<![\w:]):[a-z_]", body))
        self.assertEqual(
            CREATE_EXCEPTIONS_TABLE,
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
            + ", ".join(f"{name} STRING" for name in EXCEPTION_COLUMNS)
            + ")",
        )

    def test_every_declared_column_is_selected_and_described(self) -> None:
        declared = {
            "vw_data_quality_entity_scorecard": SCORECARD_COLUMNS,
            "vw_data_quality_quarantine_summary": QUARANTINE_SUMMARY_COLUMNS,
            VIEW_DQ_DIMENSIONS: DIMENSION_COLUMNS,
            VIEW_DQ_EXCEPTIONS: EXCEPTION_COLUMNS,
        }
        for name, body in self.bodies().items():
            with self.subTest(view=name):
                whole = name in (VIEW_DQ_DIMENSIONS, VIEW_DQ_EXCEPTIONS)
                tail = body if whole else body.rsplit(" FROM (", 1)[0]
                for column in declared[name]:
                    self.assertRegex(tail, rf"\b{column}\b")
                semantics = DATA_QUALITY_VIEW_SEMANTICS[name]
                self.assertEqual(tuple(c for c, _ in semantics.columns), declared[name])

    def test_the_scorecard_bands_match_the_node_statuses(self) -> None:
        body = self.bodies()[VIEW_DQ_SCORECARD]
        self.assertIn(f"completeness_score >= {COMPLETE_SCORE} THEN '{BAND_COMPLETE}'", body)
        self.assertIn(f"completeness_score >= {PARTIAL_FLOOR} THEN '{BAND_PARTIAL}'", body)
        self.assertIn("WHERE enterprise_entity_id = current_enterprise_entity_id", body)
        self.assertIn("'DEFAULT_POLICY'", body)

    def test_the_reasons_split_every_cleansing_failure(self) -> None:
        self.assertEqual(
            sorted((*VALIDITY_REASONS, CONFLICTING_DUPLICATE)), sorted(FAILURE_REASONS)
        )

    def test_consistency_reads_each_attribute_as_survivorship_does(self) -> None:
        dim_table = quoted("arch", SCHEMAS.gold, DQ_DIMENSIONS_TABLE)
        self.assertEqual(
            self.bodies()[VIEW_DQ_DIMENSIONS],
            f"SELECT {', '.join(DIMENSION_COLUMNS)} FROM {dim_table}",  # noqa: S608
        )
        body = self.dimensions_body()
        self.assertEqual(sorted(set(_QUOTED.findall(body)) - self.allowed()), [])
        self.assertNotIn("IDENTIFIER(", body)
        self.assertIsNone(re.search(r"(?<![\w:]):[a-z_]", body))
        # A source of statements about applications is no part of the estate.
        for token in STATEMENT_TOKENS:
            self.assertNotIn(clean_table("arch", SCHEMAS, token), body)
        for token in SCORED_TOKENS:
            with self.subTest(token=token):
                self.assertIn(attribute_extraction(token, "owner_email"), body)
                self.assertIn(clean_table("arch", SCHEMAS, token), body)

    def test_consistency_and_accuracy_read_the_records_survivorship_reads(self) -> None:
        body = self.dimensions_body()
        for token in SCORED_TOKENS:
            source_name = TOKEN_SOURCES[token]
            with self.subTest(token=token):
                expected_surv = (
                    "_ingest_batch_id = "
                    + latest_source_batch_sql(
                        KIND_RECORDS,
                        f"IDENTIFIER(:clean_{token})",
                        "IDENTIFIER(:batch_log)",
                        source_name,
                    )
                    + " AS _is_present"
                )
                expected_dim = (
                    "_ingest_batch_id = "
                    + latest_source_batch_sql(
                        KIND_RECORDS,
                        clean_table("arch", SCHEMAS, token),
                        batch_log_table("arch", SCHEMAS),
                        source_name,
                    )
                    + " AS _is_present"
                )
                self.assertIn(expected_surv, _record_select(token))
                self.assertIn(expected_dim, body)
        rule = "WHERE r._is_present OR r._entity_present = 0"
        self.assertIn(rule, Path(survivorship.__file__).read_text(encoding="utf-8"))
        self.assertIn(rule, body)
        self.assertIn("FROM records a GROUP BY enterprise_entity_id", body)
        self.assertIn(
            "SELECT DISTINCT enterprise_entity_id, source_system, runtime_provider "
            "FROM records WHERE runtime_resource_id IS NOT NULL",
            body,
        )
        # Only an architecture element declares the resource it runs as.
        self.assertEqual(body.count("'$.runtime.resourceId'"), 1)

    def test_a_batch_set_aside_whole_is_the_source_s_latest(self) -> None:
        body = self.dimensions_body()
        quarantine = quoted("arch", SCHEMAS.silver_cleansed, "quarantine_items")
        self.assertIn(f"SELECT source_id, max(run_id) FROM {quarantine}", body)  # noqa: S608
        self.assertIn("coalesce(c.cleansed_records, 0) AS cleansed_records", body)
        self.assertIn("ON q.source_id = l.source_system AND q.run_id = l.batch_id", body)
        # A source whose every record was set aside is still scored.
        self.assertIn("UNION ALL SELECT source_system FROM latest", body)

    def test_entities_task_four_set_aside_are_quarantined_and_lower_validity(self) -> None:
        body = self.dimensions_body()
        unsurvived = quoted(
            "arch", SCHEMAS.silver_canonical, "canonical_entity_survivorship_quarantine"
        )
        self.assertIn(f"explode(contributing_sources) AS source_system FROM {unsurvived}", body)
        self.assertIn(
            "greatest(coalesce(l.cleansed_records, 0) - coalesce(u.unsurvived_entities, 0) "
            "- coalesce(x.malformed_records, 0) + coalesce(k.cost_rows, 0), 0)",
            body,
        )
        # A source without a latest records batch, whose cost rows
        # remain, had a null validity and uniqueness.
        self.assertIn(
            "nullif(coalesce(l.cleansed_records, 0) + coalesce(r.invalid_records, 0)", body
        )
        self.assertIn("coalesce(r.duplicate_records, 0)", body)
        self.assertIn(
            "coalesce(r.quarantined_records, 0) + coalesce(u.unsurvived_entities, 0)", body
        )

    def test_each_part_of_the_dimensions_follows_what_it_reads(self) -> None:
        body = self.dimensions_body()
        order = [
            "cleansed",
            "batches",
            "latest",
            "sources",
            "rejected",
            "attributes",
            "records",
            "agreement",
            "bound",
        ]
        positions = [body.index(f" {name} AS (") for name in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_overall_score_weighs_every_dimension(self) -> None:
        self.assertEqual(tuple(DIMENSION_WEIGHTS), DIMENSIONS)
        body = self.dimensions_body()
        for name in DIMENSIONS:
            self.assertIn(f"{name}_pct IS NULL THEN 0", body)

    def test_the_metric_view_measures_each_dimension(self) -> None:
        relation, view = data_quality_metric_view("arch", SCHEMAS)
        self.assertEqual((relation.schema, view.source.name), (SCHEMAS.gold, VIEW_DQ_DIMENSIONS))
        self.assertLessEqual(columns_read(view), set(DIMENSION_COLUMNS))
        names = {m.name for m in view.measures}
        self.assertLessEqual({f"{d}_score" for d in DIMENSIONS}, names)


AWS_ROW = ["AWS", "10", "3", "2", "1", "4", "90.0", "100.0", "95.5", "80.0", None, "70.0", "87.1"]
GCP_ROW = ["GCP", "4", "0", "0", "0", "0", "70.0", "90.0", "100.0", None, None, "100.0", "90.0"]
KEY = "canonical-own-key"


class TestTheQuarantineSummaryHasAKey(unittest.TestCase):
    """The copy of the view in Lakebase is keyed on ``quarantine_summary_id``
    (ADR 0057). A row with a null in its key is left out of a copy and two rows
    with one key stop it, so each group has a digest of its own whichever of its
    four columns is null."""

    def rows(self) -> List[Dict[str, Any]]:
        connection = connect()
        self.addCleanup(connection.close)
        connection.execute(
            "CREATE TABLE cleanse (run_id VARCHAR, source_id VARCHAR, failure_reason VARCHAR, "
            "quarantined_at TIMESTAMP)"
        )
        connection.execute(
            "CREATE TABLE survivorship (last_seen_batch_id VARCHAR, failure_reason VARCHAR, "
            "quarantined_at TIMESTAMP, contributing_sources VARCHAR[])"
        )
        at = "TIMESTAMP '2026-12-20 10:00:00'"
        connection.execute(
            "INSERT INTO cleanse VALUES "  # noqa: S608
            f"('r1', 'aws', 'BAD', {at}), ('r1', 'aws', 'BAD', {at}), ('r1', NULL, 'BAD', {at}), "
            f"('r1', 'aws', NULL, {at}), (NULL, 'aws', 'BAD', {at}), (NULL, NULL, NULL, {at}), "
            f"('r1', '', 'BAD', {at}), ('r1', 'BAD', 'aws', {at}), ('r1,aws', NULL, 'BAD', {at})"
        )
        connection.execute(
            "INSERT INTO survivorship VALUES "  # noqa: S608
            f"('r1', 'BAD', {at}, ['aws', NULL]), ('r1', NULL, {at}, ['aws']), "
            f"(NULL, NULL, {at}, [NULL])"
        )
        cursor = connection.execute(for_duckdb(quarantine_summary_body("cleanse", "survivorship")))
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]

    def test_every_group_has_a_digest_of_its_own_and_none_is_null(self) -> None:
        rows = self.rows()
        groups = {
            (r["run_id"], r["source_id"], r["quarantine_layer"], r["failure_reason"]) for r in rows
        }
        # Eight groups of the cleansing rows and four of survivorship's, with a
        # null in each of the columns somewhere.
        self.assertEqual((len(rows), len(groups)), (12, 12))
        for column in ("run_id", "source_id", "failure_reason"):
            self.assertTrue(any(row[column] is None for row in rows), column)
        digests = [row["quarantine_summary_id"] for row in rows]
        self.assertEqual(len(set(digests)), len(rows))
        for digest in digests:
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_the_digest_is_the_same_from_one_run_of_the_view_to_the_next(self) -> None:
        def by_group(rows: List[Dict[str, Any]]) -> Dict[Any, str]:
            return {
                (r["run_id"], r["source_id"], r["quarantine_layer"], r["failure_reason"]): r[
                    "quarantine_summary_id"
                ]
                for r in rows
            }

        self.assertEqual(by_group(self.rows()), by_group(self.rows()))

    def test_the_view_declares_the_column_last(self) -> None:
        self.assertEqual(QUARANTINE_SUMMARY_COLUMNS[-1], "quarantine_summary_id")


class TestTaskFive(unittest.TestCase):
    def reconcile(
        self,
        warehouse: FakeWarehouse,
        store: Optional[MagicMock] = None,
        signing_key: Optional[str] = KEY,
    ) -> List[str]:
        client = cast(SqlWarehouseClient, warehouse)
        reconciler = GoldReconciler(
            client,
            "arch",
            SCHEMAS,
            clock=lambda: datetime(2026, 11, 22, 12, tzinfo=timezone.utc),
            derived=GoldDataQuality(client, "arch", SCHEMAS, store, signing_key),
        )
        reconciler._audit = MagicMock()
        self.assertTrue(reconciler.reconcile(RUN).ok)
        return warehouse.statements()

    def scored(self) -> FakeWarehouse:
        return FakeWarehouse(
            {
                DIMENSIONS_READ: [AWS_ROW, GCP_ROW],
                ENTITY_GAPS_READ: [["10", "3", "2", "5"]],
                RUN_QUARANTINE_READ: [["MALFORMED_RECORD", "2"], ["has_contributing_sources", "1"]],
            }
        )

    def test_the_views_follow_the_redirect_views_and_are_read_before_the_log(self) -> None:
        statements = self.reconcile(FakeWarehouse())
        created = [
            s
            for s in statements
            if s.startswith("CREATE VIEW IF NOT EXISTS") and not is_semantic(s)
        ]
        self.assertEqual(len(created), len(GOLD_VIEWS) + len(DATA_QUALITY_VIEWS))
        reads = [
            statements.index(q) for q in (DIMENSIONS_READ, ENTITY_GAPS_READ, RUN_QUARANTINE_READ)
        ]
        self.assertLess(max(reads), statements.index(LOG_MERGE))
        last_view = max(
            i for i, s in enumerate(statements) if s.startswith("ALTER VIEW IDENTIFIER(:view) AS")
        )
        self.assertLess(last_view, min(reads))

    def test_the_exceptions_are_written_after_the_views_and_before_they_are_read(self) -> None:
        warehouse = FakeWarehouse()
        statements = self.reconcile(warehouse)
        table = quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        refresh = data_quality_exceptions_refresh("arch", SCHEMAS)
        created = statements.index(CREATE_EXCEPTIONS_TABLE)
        view_created = next(
            i
            for i, s in enumerate(statements)
            if s.startswith("CREATE VIEW IF NOT EXISTS") and s.endswith(f" FROM {table}")
        )
        last_view = max(
            i for i, s in enumerate(statements) if s.startswith("ALTER VIEW IDENTIFIER(:view) AS")
        )
        self.assertLess(created, view_created)
        self.assertLess(last_view, statements.index(refresh))
        self.assertLess(statements.index(refresh), statements.index(EXCEPTIONS_READ))
        self.assertEqual(statements.count(refresh), 1)
        self.assertEqual(dict(warehouse.calls)[refresh], {"table": table})
        described = [s for s, p in warehouse.calls if is_semantic(s) and p.get("relation") == table]
        self.assertTrue(described)

    def test_a_failed_rewrite_fails_the_task_at_its_stage(self) -> None:
        warehouse = FakeWarehouse(fail_on=EXCEPTIONS_REFRESH_OPENING)
        client = cast(SqlWarehouseClient, warehouse)
        reconciler = GoldReconciler(
            client, "arch", SCHEMAS, derived=GoldDataQuality(client, "arch", SCHEMAS)
        )
        reconciler._audit = MagicMock()
        result = reconciler.reconcile(RUN)
        self.assertFalse(result.ok)
        self.assertEqual(result.failed_stage, "data_quality")
        self.assertNotIn(EXCEPTIONS_READ, warehouse.statements())

    def test_the_rotation_findings_are_read_only_when_the_ledger_is_kept(self) -> None:
        def rewrite(rotation: bool = False) -> str:
            warehouse = self.scored()
            client = cast(SqlWarehouseClient, warehouse)
            GoldDataQuality(client, "arch", SCHEMAS, rotation=rotation).materialise()
            return next(
                s for s in warehouse.statements() if s.startswith(EXCEPTIONS_REFRESH_OPENING)
            )

        self.assertNotIn("vw_app_site_rotation_compliance", rewrite())
        kept = rewrite(rotation=True)
        self.assertIn("`vw_app_site_rotation_compliance` c WHERE c.in_rotation_scope", kept)
        self.assertIn("'UNCONFIRMED_SHORT_SOAK_ROTATION' AS anomaly_code", kept)

    def test_the_run_is_audited_with_the_mean_of_each_dimension(self) -> None:
        warehouse = self.scored()
        with mock.patch("ardoq_sync.canonical.data_quality.AuditLogger") as audit:
            self.reconcile(warehouse)
        event = audit.return_value.log.call_args
        self.assertEqual(event.args, ("data_quality.evaluated",))
        self.assertEqual(
            {k: event.kwargs[k] for k in ("sources", "completeness_pct", "accuracy_pct")},
            {"sources": 2, "completeness_pct": 80.0, "accuracy_pct": None},
        )
        self.assertEqual(event.kwargs["consistency_pct"], 80.0)
        self.assertEqual(event.kwargs["missing_owner_entities"], 3)
        self.assertEqual(event.kwargs["quarantined"], 3)
        self.assertEqual(event.kwargs["reasons"], "MALFORMED_RECORD=2,has_contributing_sources=1")
        self.assertEqual(dict(warehouse.calls)[RUN_QUARANTINE_READ]["run_id"], RUN)

    def test_every_source_is_signed_with_the_canonical_key(self) -> None:
        store = MagicMock()
        self.reconcile(self.scored(), store)
        call = as_mock(store.write_evidence).call_args
        self.assertEqual(call.args[:2], (CANONICAL_DATA_QUALITY_CATEGORY, "GoldDataQuality"))
        self.assertEqual(call.kwargs, {"signing_key": KEY})
        content = call.args[2]
        self.assertEqual(content["runId"], RUN)
        aws, gcp = content["sources"]
        self.assertEqual(
            (aws["source_system"], aws["active_entities"], aws["uniqueness_pct"]),
            ("AWS", 10, 95.5),
        )
        self.assertIsNone(gcp["consistency_pct"])
        self.assertEqual(content["entities"]["missingOwner"], 3)
        self.assertEqual(
            content["quarantinedByReason"], {"MALFORMED_RECORD": 2, "has_contributing_sources": 1}
        )

    def test_without_a_key_the_envelope_is_unsigned_and_said_so(self) -> None:
        store = MagicMock()
        with self.assertLogs("ardoq_sync.canonical.data_quality", "WARNING") as logs:
            self.reconcile(self.scored(), store, signing_key=None)
        self.assertIn("CANONICAL_EVIDENCE_SIGNING_KEY", logs.output[0])
        self.assertEqual(as_mock(store.write_evidence).call_args.kwargs, {"signing_key": None})

    def test_a_failed_write_or_read_never_fails_the_task(self) -> None:
        store = MagicMock()
        as_mock(store.write_evidence).side_effect = OSError("volume gone")
        with self.assertLogs("ardoq_sync.canonical.data_quality", "ERROR"):
            self.assertIn(LOG_MERGE, self.reconcile(self.scored(), store))
        for warehouse in (
            FakeWarehouse(fail_on="SELECT source_system,"),
            FakeWarehouse({DIMENSIONS_READ: [["AWS", "1"]]}),
        ):
            with (
                self.subTest(warehouse=warehouse.results),
                self.assertLogs("ardoq_sync.canonical.data_quality", "ERROR"),
            ):
                self.assertIn(LOG_MERGE, self.reconcile(warehouse, MagicMock()))

    def test_an_empty_view_audits_no_sources(self) -> None:
        with mock.patch("ardoq_sync.canonical.data_quality.AuditLogger") as audit:
            self.reconcile(FakeWarehouse())
        kwargs = audit.return_value.log.call_args.kwargs
        self.assertEqual((kwargs["sources"], kwargs["overall_dq_score"]), (0, None))

    def test_the_typed_view_reads_what_task_five_signs(self) -> None:
        store = MagicMock()
        self.reconcile(self.scored(), store)
        written = set(as_mock(store.write_evidence).call_args.args[2]["sources"][0])
        canonical = next(
            a
            for a in DATA_QUALITY_VIEW.arrays
            if a.categories == (CANONICAL_DATA_QUALITY_CATEGORY,)
        )
        self.assertEqual(sorted({name for name, _ in canonical.fields} - written), [])
        self.assertEqual(READ_MODEL_CANONICAL_CATEGORY, CANONICAL_DATA_QUALITY_CATEGORY)


if __name__ == "__main__":
    unittest.main()


class TestWhatCannotBeCheckedIsNotScored(unittest.TestCase):
    def test_a_binding_to_a_provider_without_records_is_no_claim(self) -> None:
        from ardoq_sync.canonical import dq_dimensions

        clean = {"aws": "`c`.`s`.`aws_clean`"}
        for token in ("architectureascode", "servicenow"):
            provider, resource = dq_dimensions._runtime(token, clean)
            with self.subTest(token=token):
                self.assertIn("EXISTS (SELECT 1 FROM `c`.`s`.`aws_clean`)", provider)
                self.assertNotIn("azure", provider)
                self.assertTrue(resource.startswith("CASE WHEN CASE WHEN"))
        self.assertEqual(
            dq_dimensions._runtime("architectureascode", {}),
            (
                "CAST(NULL AS STRING)",
                "CASE WHEN CAST(NULL AS STRING) IS NOT NULL THEN "
                + dq_dimensions._text("$.runtime.resourceId")
                + " END",
            ),
        )
        self.assertEqual(dq_dimensions._runtime("github", clean)[0], "CAST(NULL AS STRING)")

    def test_a_gcp_label_carries_the_tbm_placement_and_cost_center(self) -> None:
        from ardoq_sync.canonical import survivorship

        for name in survivorship.TBM_FIELDS:
            self.assertIn(f"'$.extra_fields.labels.{name}'", survivorship._EXTRACTIONS[name])
            self.assertIn(f"'$.extra_fields.tags.{name}'", survivorship._EXTRACTIONS[name])
        self.assertIn(
            "'$.extra_fields.labels.cost_center'", survivorship._EXTRACTIONS["cost_center"]
        )
