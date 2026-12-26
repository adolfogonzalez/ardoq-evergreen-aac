"""AI governance in the canonical model (ADR 0030), executed by DuckDB: what makes
a record or an entity an AI one, the four survived attributes and who owns them,
the grounding relationship, the three AI findings, each for its seeded case only,
and the posture measures over ``vw_ai_governance_current``. The scenario runs the
real five tasks on the stateful warehouse of ``_fakewarehouse``."""

import json
import unittest
from datetime import timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast

import duckdb
import sqlglot
from _fakewarehouse import eval_cleansed_sql
from test_canonical_finops import cost
from test_canonical_resolution_scenarios import DEFAULTS, SCHEMAS, START, Records, run_id
from test_canonical_servicenow import ServiceNowScenario, cloud, snow
from test_canonical_survivorship import PLAN, pivot_row, snapshot_row

from ardoq_sync.architecture.ai_policy import is_restricted
from ardoq_sync.canonical import ai_governance as ai
from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.bronze_silver import BronzeSilverIngestor
from ardoq_sync.canonical.csdm import csdm_class_sql
from ardoq_sync.canonical.data_quality import GoldDataQuality
from ardoq_sync.canonical.dq_dimensions import DQ_DIMENSIONS_TABLE
from ardoq_sync.canonical.dq_exceptions import (
    ANOMALY_CODES,
    DQ_EXCEPTIONS_TABLE,
    VIEW_DQ_EXCEPTIONS,
)
from ardoq_sync.canonical.genie_metric_views import (
    METRIC_VIEW_AI_GOVERNANCE,
    ai_governance_metric_view,
    canonical_metric_views,
)
from ardoq_sync.canonical.gold_reconciliation import EvolvedTables, GoldReconciler
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.layout import EXECUTION_SYNC
from ardoq_sync.canonical.orchestrator import CanonicalPipelineOrchestrator, DerivedChain
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.canonical.survivorship import (
    CANONICAL_ENTITY_COLUMNS,
    CANONICAL_ENTITY_TABLE,
    QUARANTINE_TABLE,
    CanonicalSurvivorship,
)
from ardoq_sync.canonical.tombstone import CanonicalTombstoneSynchronizer
from ardoq_sync.connectors.architecture_as_code import component_node_id
from ardoq_sync.csdm import (
    AI_APPLICATION,
    AI_APPLICATION_CLASS,
    AI_DIGITAL_ASSET,
    AI_DIGITAL_ASSET_TYPE,
    AI_FUNCTION,
    AI_FUNCTION_CLASS,
    AI_PRODUCT_MODEL,
    AI_PRODUCT_MODEL_TYPE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import COLUMNS_READ, Relation, Semantics

COGNITIVE_ACCOUNT = "Microsoft.CognitiveServices/accounts"
BEDROCK_AGENT = "AWS::Bedrock::Agent"


def row(document: Mapping[str, Any], **columns: Any) -> Dict[str, Any]:
    return {"attributes_json": json.dumps(document), **columns}


def record(entity_type: Optional[str], /, **document: Any) -> Dict[str, Any]:
    """A cleansed row of a record two levels down, its type lower-cased as cleansing does."""
    return row({"depth": 2, **document}, entity_type=entity_type.lower() if entity_type else None)


def evaluated(expression: str, cleansed: Mapping[str, Any]) -> Any:
    return eval_cleansed_sql(expression, [cleansed])[0]


def agent(record: str, identifier: str) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=identifier,
        depth=2,
        source="AWS",
        resource_type=BEDROCK_AGENT,
        extra_fields={"identifier": identifier},
    )


def account(record: str, name: str, kind: str) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source="Azure",
        resource_type=COGNITIVE_ACCOUNT,
        extra_fields={"kind": kind},
    )


def element(
    name: str, kind: str = "Software System", grounded_on: Sequence[str] = (), **fields: str
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "id": component_node_id(name),
        "name": name.replace("-", " ").title(),
        "resource_type": kind,
        "extra_fields": dict(fields),
    }
    if grounded_on:
        record["groundedOn"] = [component_node_id(dataset) for dataset in grounded_on]
    return record


class NoDerivedTables:
    """Derived views with no table of their own."""

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def materialise(self) -> None:
        return None

    def evaluate(self, run_id: str) -> None:
        return None


class EvolvingTables(NoDerivedTables):
    """Derived views whose tables gain columns: says when it was asked to add them."""

    def __init__(self, name: str, asked: List[str]) -> None:
        self._name, self._asked = name, asked

    def evolve(self) -> None:
        self._asked.append(self._name)


class TestDerivedChain(unittest.TestCase):
    def test_a_chain_evolves_each_part_that_has_columns_to_add_in_order(self) -> None:
        asked: List[str] = []
        chain = DerivedChain(
            EvolvingTables("first", asked), NoDerivedTables(), EvolvingTables("last", asked)
        )
        # Task 5 asks a chain as it asks one set of views.
        self.assertIsInstance(chain, EvolvedTables)
        self.assertNotIsInstance(NoDerivedTables(), EvolvedTables)
        chain.evolve()
        self.assertEqual(asked, ["first", "last"])


class AiScenario(ServiceNowScenario):
    """The five tasks with Task 5's data quality tables and metric views."""

    def sync(self, run: int, batches: Records, finops: Optional[Records] = None) -> None:
        self.now = START + timedelta(days=run)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        orchestrator = CanonicalPipelineOrchestrator(
            client,
            store,
            "arch",
            SCHEMAS,
            ingestor=BronzeSilverIngestor(client, store, "arch", SCHEMAS, clock=self.clock),
            resolver=self.resolver,
            tombstones=CanonicalTombstoneSynchronizer(
                client, store, "arch", SCHEMAS, clock=self.clock
            ),
            survivorship=CanonicalSurvivorship(client, "arch", SCHEMAS, DEFAULTS, clock=self.clock),
            gold=GoldReconciler(
                client,
                "arch",
                SCHEMAS,
                clock=self.clock,
                metric_views=canonical_metric_views,
                derived=GoldDataQuality(client, "arch", SCHEMAS),
            ),
            execution=EXECUTION_SYNC,
        )
        outcome = orchestrator.publish(run_id(run), batches, finops=finops)
        assert outcome.ok, outcome

    def findings(self, code: str) -> List[Dict[str, Any]]:
        table = quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        return [r for r in self.warehouse.rows(table) if r["anomaly_code"] == code]

    def posture(self) -> List[Dict[str, Any]]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, ai.VIEW_AI_GOVERNANCE_CURRENT))

    def measure(self, name: str, where: str = "true") -> Any:
        """A measure of the posture metric view, evaluated over its source view."""
        _, view = ai_governance_metric_view("arch", SCHEMAS)
        expression = next(m.expr for m in view.measures if m.name == name)
        source = quoted("arch", SCHEMAS.gold, ai.VIEW_AI_GOVERNANCE_CURRENT)
        # The posture view is refreshed in DuckDB before it is read.
        self.posture()
        return self.warehouse.execute(
            f"SELECT {expression} FROM {source} WHERE {where}"  # noqa: S608
        )[0][0]


def estate() -> Dict[str, List[object]]:
    return {
        "ServiceNow": [
            snow(
                "claims",
                AI_APPLICATION_CLASS,
                ai_risk_tier="High",
                ai_approval_status="approved",
                ai_hosting_type="external",
                ai_model_family="Aurora",
                runtime_bindings=["aws|agent-claims"],
            ),
            snow(
                "rejected",
                AI_FUNCTION_CLASS,
                ai_risk_tier="Medium",
                ai_approval_status="Rejected",
                ai_hosting_type="Self_Hosted",
            ),
            snow("prohibited", AI_APPLICATION_CLASS, ai_risk_tier="unacceptable"),
            snow("model", AI_PRODUCT_MODEL_TYPE, dog_tag_trmp="TRMP00031"),
            snow(
                "asset",
                AI_DIGITAL_ASSET_TYPE,
                ai_approval_status="Rejected",
                cmdb_relationships=[
                    ["servicenow-rejected", "DEPLOYED_AS"],
                    ["servicenow-model", "INSTANCE_OF"],
                    ["servicenow-unread", "DEPLOYED_AS"],
                ],
            ),
            snow("crm", "BusinessApplication", dog_tag_apm="APM00001"),
        ],
        "AWS": [
            agent("aws-agent-claims", "agent-claims"),
            agent("aws-agent-shadow", "agent-shadow"),
            cloud("aws-i-0abc", "i-0abc"),
        ],
        "Azure": [
            account("az-openai", "claims-openai", "OpenAI"),
            account("az-text", "claims-text", "TextAnalytics"),
        ],
        "ArchitectureAsCode": [
            element(
                "external-assistant",
                grounded_on=("claims-data", "public-data"),
                ai_hosting_type="EXTERNAL",
                ai_risk_tier="LOW",
                ai_approval_status="APPROVED",
            ),
            element(
                "internal-assistant",
                grounded_on=("claims-data",),
                ai_hosting_type="Self_Hosted",
                ai_risk_tier="LOW",
                ai_approval_status="APPROVED",
            ),
            element("claims-data", "dataset"),
            element("public-data", "dataset"),
        ],
        "Collibra": [
            {
                "id": "col-claims",
                "name": "Claims Data",
                "resource_type": "dataset",
                "data_sensitivity": "restricted",
            },
            {
                "id": "col-public",
                "name": "Public Data",
                "resource_type": "dataset",
                "data_sensitivity": "public",
            },
        ],
    }


class TestAiRecords(unittest.TestCase):
    def test_the_control_tower_tables_have_their_own_classes(self) -> None:
        for kind, entity_class, csdm_class in (
            (AI_PRODUCT_MODEL_TYPE, classes.AI_PRODUCT_MODEL, AI_PRODUCT_MODEL),
            (AI_DIGITAL_ASSET_TYPE, classes.AI_DIGITAL_ASSET, AI_DIGITAL_ASSET),
            (AI_FUNCTION_CLASS, classes.AI_FUNCTION, AI_FUNCTION),
            (AI_APPLICATION_CLASS, classes.AI_APPLICATION, AI_APPLICATION),
        ):
            cleansed = record(kind)
            with self.subTest(kind=kind):
                self.assertEqual(evaluated(classes.class_sql("servicenow"), cleansed), entity_class)
                self.assertEqual(evaluated(csdm_class_sql("servicenow"), cleansed), csdm_class)

    def test_a_running_ai_system_is_a_function_an_application_or_an_ai_resource(self) -> None:
        cases: Tuple[Tuple[str, Dict[str, Any], bool], ...] = (
            ("servicenow", record(AI_APPLICATION_CLASS), True),
            ("servicenow", record(AI_FUNCTION_CLASS), True),
            ("servicenow", record(AI_PRODUCT_MODEL_TYPE), False),
            ("servicenow", record(AI_DIGITAL_ASSET_TYPE), False),
            ("servicenow", record(None), False),
            ("aws", record(BEDROCK_AGENT), True),
            ("aws", record("AWS::Bedrock::KnowledgeBase"), True),
            ("aws", record("AWS::EC2::Instance"), False),
            ("aws", record(None), False),
            (
                "azure",
                record(COGNITIVE_ACCOUNT, extra_fields={"kind": " OpenAI "}),
                True,
            ),
            ("azure", record(COGNITIVE_ACCOUNT, kind="AIServices"), True),
            ("azure", record(COGNITIVE_ACCOUNT, kind="TextAnalytics"), False),
            ("azure", record(COGNITIVE_ACCOUNT), False),
            # No other source discovers AI resources, whatever its records say.
            ("collibra", record(BEDROCK_AGENT), False),
        )
        for token, cleansed, expected in cases:
            with self.subTest(token=token, type=cleansed["entity_type"]):
                self.assertIs(evaluated(ai.ai_runtime_record_sql(token), cleansed), expected)

    def test_the_vocabulary_holds_no_quote(self) -> None:
        self.assertEqual(ai.sql_list(("A", "B")), "'A', 'B'")
        for unsafe in ("it's", "back\\slash"):
            with self.assertRaises(ValueError):
                ai.sql_list((unsafe,))


class TestAiSurvivorship(unittest.TestCase):
    def test_servicenow_owns_each_attribute_ahead_of_the_architecture(self) -> None:
        for name in ai.AI_ATTRIBUTES:
            rule = PLAN.rule(name)
            with self.subTest(attribute=name):
                self.assertLess(
                    rule.sources.index("ServiceNow"), rule.sources.index("ArchitectureAsCode")
                )
                both = snapshot_row(
                    PLAN,
                    pivot_row(
                        **{
                            rule.column("ServiceNow"): "HIGH",
                            rule.column("ArchitectureAsCode"): "LOW",
                        }
                    ),
                )
                self.assertEqual(both[name], "HIGH")
                self.assertEqual(both["_attr_provenance"][name], "ServiceNow")
                declared = snapshot_row(
                    PLAN, pivot_row(**{rule.column("ArchitectureAsCode"): "LOW"})
                )
                self.assertEqual(declared[name], "LOW")
                self.assertEqual(declared["_attr_provenance"][name], "ArchitectureAsCode")
                self.assertIsNone(snapshot_row(PLAN, pivot_row())[name])

    def test_azure_supplies_only_the_model_family_and_last(self) -> None:
        self.assertEqual(PLAN.rule(ai.AI_MODEL_FAMILY).sources[-1], "Azure")
        for name in (ai.AI_RISK_TIER, ai.AI_APPROVAL_STATUS, ai.AI_HOSTING_TYPE):
            self.assertNotIn("Azure", PLAN.rule(name).sources)


class TestAiPosture(unittest.TestCase):
    scenario: AiScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = AiScenario()
        costs = [
            cost("claims-oct", ci_sys_id="claims", actual_cost="100.25"),
            cost("claims-nov", ci_sys_id="claims", fiscal_period="2026-11", actual_cost="50"),
            cost("crm-oct", dog_tag_apm="APM00001", actual_cost="900"),
            cost("orphan", dog_tag_apm="APM09999", actual_cost="7"),
        ]
        cls.scenario.sync(0, estate(), {"ServiceNow": costs})

    def entity(self, source: str, record: str) -> str:
        return self.scenario.entity(source, record)

    def canonical(self, source: str, record: str) -> Dict[str, Any]:
        return self.scenario.canonical(source, record)

    def subjects(self, code: str) -> Set[str]:
        return {str(r["enterprise_entity_id"]) for r in self.scenario.findings(code)}

    def test_the_attributes_survive_upper_cased_with_their_source(self) -> None:
        claims = self.canonical("ServiceNow", "servicenow-claims")
        self.assertEqual(
            [claims[name] for name in ai.AI_ATTRIBUTES], ["HIGH", "APPROVED", "Aurora", "EXTERNAL"]
        )
        self.assertEqual(claims["csdm_class"], AI_APPLICATION)
        self.assertEqual(claims["csdm_domain"], "Service Delivery")
        self.assertEqual(
            self.canonical("ServiceNow", "servicenow-model")["csdm_domain"], "Foundation"
        )
        self.assertEqual(
            self.canonical("ServiceNow", "servicenow-asset")["csdm_domain"],
            "Build and Integration",
        )
        for name in ai.AI_ATTRIBUTES:
            self.assertEqual(claims["_attr_provenance"][name], "ServiceNow")
        declared = self.canonical("ArchitectureAsCode", component_node_id("external-assistant"))
        self.assertEqual(declared[ai.AI_HOSTING_TYPE], "EXTERNAL")
        self.assertEqual(declared["_attr_provenance"][ai.AI_HOSTING_TYPE], "ArchitectureAsCode")

    def test_an_azure_ai_account_takes_its_model_family_from_its_kind(self) -> None:
        self.assertEqual(self.canonical("Azure", "az-openai")[ai.AI_MODEL_FAMILY], "openai")
        self.assertIsNone(self.canonical("Azure", "az-text")[ai.AI_MODEL_FAMILY])

    def test_an_unknown_risk_tier_is_quarantined_not_survived(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"ServiceNow": [snow("odd", AI_APPLICATION_CLASS, ai_risk_tier="Severe")]})
        quarantined = scenario.table(SCHEMAS.silver_canonical, QUARANTINE_TABLE)
        self.assertEqual(len(quarantined), 1, quarantined)
        self.assertIn("known_ai_risk_tier", str(quarantined[0]["failure_reason"]))
        self.assertEqual(scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE), [])

    def test_an_element_is_grounded_on_the_datasets_it_names(self) -> None:
        grounded = {
            (source, target)
            for source, kind, target in self.scenario.relationships()
            if kind == ai.GROUNDED_ON
        }
        external = self.entity("ArchitectureAsCode", component_node_id("external-assistant"))
        internal = self.entity("ArchitectureAsCode", component_node_id("internal-assistant"))
        claims = self.entity("Collibra", "col-claims")
        public = self.entity("Collibra", "col-public")
        self.assertEqual(grounded, {(external, claims), (external, public), (internal, claims)})

    def test_shadow_ai_is_a_discovered_ai_resource_servicenow_does_not_hold(self) -> None:
        self.assertEqual(
            self.subjects(ai.SHADOW_AI_RESOURCE),
            {self.entity("AWS", "aws-agent-shadow"), self.entity("Azure", "az-openai")},
        )
        self.assertEqual(
            self.entity("AWS", "aws-agent-claims"), self.entity("ServiceNow", "servicenow-claims")
        )

    def test_no_resource_is_shadow_ai_before_servicenow_has_records(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"AWS": [agent("aws-agent-shadow", "agent-shadow")]})
        self.assertEqual(scenario.findings(ai.SHADOW_AI_RESOURCE), [])

    def test_unapproved_ai_is_a_running_system_rejected_or_of_the_unacceptable_tier(self) -> None:
        found = {
            str(r["enterprise_entity_id"]): r["field_name"]
            for r in self.scenario.findings(ai.UNAPPROVED_AI_IN_PROD)
        }
        # The rejected digital asset runs nowhere, so it is not reported.
        self.assertEqual(
            found,
            {
                self.entity("ServiceNow", "servicenow-rejected"): "ai_approval_status",
                self.entity("ServiceNow", "servicenow-prohibited"): "ai_risk_tier",
            },
        )

    def test_restricted_data_reaches_only_the_external_system_grounded_on_it(self) -> None:
        found = self.scenario.findings(ai.RESTRICTED_DATA_TO_EXTERNAL_AI)
        self.assertEqual(
            [r["enterprise_entity_id"] for r in found],
            [self.entity("ArchitectureAsCode", component_node_id("external-assistant"))],
        )
        summary = str(found[0]["issue_summary"])
        self.assertIn("RESTRICTED data of Claims Data", summary)
        self.assertIn(self.entity("Collibra", "col-claims"), summary)
        # What the summary names is also in columns a masked deployment masks as
        # an ID and a name, beside the sentence it serves without them (ADR 0070).
        self.assertEqual(found[0]["subject_id"], self.entity("Collibra", "col-claims"))
        self.assertEqual(found[0]["subject_name"], "Claims Data")
        self.assertEqual(
            found[0]["masked_issue_summary"],
            "The externally hosted AI system reads RESTRICTED data of the entity in "
            "subject_id and subject_name.",
        )

    def test_a_table_of_an_earlier_release_gains_its_columns_before_a_view_reads_them(
        self,
    ) -> None:
        # The findings table as it was before a summary's subject had columns
        # of its own. Task 5 refreshes the view, which selects every column by
        # name, before it rewrites the table: the columns are added first.
        earlier = (
            "exception_id, run_id, dama_dimension, severity, anomaly_code, source_system, "
            "source_record_id, enterprise_entity_id, canonical_name, dog_tag, field_name, "
            "issue_summary, remediation_action"
        )
        scenario = AiScenario()
        table = quoted("arch", SCHEMAS.gold, DQ_EXCEPTIONS_TABLE)
        columns = ", ".join(f"{name} STRING" for name in earlier.split(", "))
        scenario.warehouse.execute(
            f"CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ({columns})", {"table": table}
        )
        self.assertNotIn("subject_id", scenario.warehouse.columns[table])
        self.assertIn("issue_summary", scenario.warehouse.columns[table])
        scenario.sync(0, estate())
        self.assertIn("subject_id", scenario.warehouse.columns[table])
        found = scenario.findings(ai.RESTRICTED_DATA_TO_EXTERNAL_AI)
        self.assertEqual([r["subject_name"] for r in found], ["Claims Data"])
        view = quoted("arch", SCHEMAS.gold, VIEW_DQ_EXCEPTIONS)
        served = [
            r
            for r in scenario.warehouse.view_rows(view)
            if r["anomaly_code"] == ai.RESTRICTED_DATA_TO_EXTERNAL_AI
        ]
        self.assertEqual([r["subject_id"] for r in served], [r["subject_id"] for r in found])
        # A finding that names nothing is served its summary as it is.
        for row in scenario.warehouse.view_rows(view):
            if row["subject_id"] is None:
                self.assertEqual(row["masked_issue_summary"], row["issue_summary"])

    def test_the_tables_are_evolved_once_for_one_object(self) -> None:
        # Task 5 asks before it refreshes the views and the rewrite asks again:
        # the second call reads no column and adds none.
        sent: List[Tuple[str, Mapping[str, str]]] = []

        class Earlier:
            """A warehouse whose two tables hold one column each."""

            def execute(
                self, statement: str, parameters: Optional[Mapping[str, str]] = None
            ) -> List[List[Any]]:
                sent.append((statement, dict(parameters or {})))
                return [["run_id"]] if statement == COLUMNS_READ else []

        quality = GoldDataQuality(cast(SqlWarehouseClient, Earlier()), "arch", SCHEMAS)
        quality.evolve()
        reads = [values["table_name"] for statement, values in sent if statement == COLUMNS_READ]
        self.assertEqual(reads, [DQ_DIMENSIONS_TABLE, DQ_EXCEPTIONS_TABLE])
        added = [statement for statement, _ in sent if statement != COLUMNS_READ]
        self.assertEqual(len(added), 2)
        self.assertTrue(all(one.startswith("ALTER TABLE ") for one in added), added)
        self.assertIn("subject_id", added[1])
        first = list(sent)
        quality.evolve()
        quality.evolve()
        self.assertEqual(sent, first)

    def test_every_ai_finding_is_a_known_high_severity_code(self) -> None:
        for code in ai.AI_ANOMALY_CODES:
            self.assertIn(code, ANOMALY_CODES)
            for found in self.scenario.findings(code):
                self.assertEqual(found["severity"], "HIGH")

    def test_the_posture_view_holds_each_ai_entity_once_per_cost_period(self) -> None:
        rows = self.scenario.posture()
        self.assertEqual(set(rows[0]), set(ai.VIEW_AI_GOVERNANCE_COLUMNS))
        claims = self.entity("ServiceNow", "servicenow-claims")
        self.assertEqual(
            sorted(
                (r["fiscal_period"], str(r["actual_cost"]))
                for r in rows
                if r["enterprise_entity_id"] == claims
            ),
            [("2026-10", "100.2500"), ("2026-11", "50.0000")],
        )
        entities = {r["enterprise_entity_id"] for r in rows}
        self.assertNotIn(self.entity("ServiceNow", "servicenow-crm"), entities)
        self.assertNotIn(self.entity("AWS", "aws-i-0abc"), entities)
        self.assertNotIn(self.entity("Azure", "az-text"), entities)
        self.assertNotIn(self.entity("Collibra", "col-claims"), entities)

    def test_an_asset_is_related_only_to_the_records_that_resolved(self) -> None:
        asset = self.entity("ServiceNow", "servicenow-asset")
        found = {
            (kind, target)
            for source, kind, target in self.scenario.relationships()
            if source == asset
        }
        # The link to a record no table held resolves to no entity and is not kept.
        self.assertEqual(
            found,
            {
                ("DEPLOYED_AS", self.entity("ServiceNow", "servicenow-rejected")),
                ("INSTANCE_OF", self.entity("ServiceNow", "servicenow-model")),
            },
        )

    def test_a_finding_names_identifiers_and_fields_never_a_payload(self) -> None:
        payloads = ("attributes_json", "extra_fields", "runtime_bindings", "{", "arn:")
        for code in ai.AI_ANOMALY_CODES:
            for found in self.scenario.findings(code):
                text = " ".join(str(value) for value in found.values() if value is not None)
                for payload in payloads:
                    with self.subTest(code=code, payload=payload):
                        self.assertNotIn(payload, text)

    def test_every_dimension_of_the_metric_view_is_a_column_of_its_source(self) -> None:
        _, view = ai_governance_metric_view("arch", SCHEMAS)
        rows = self.scenario.posture()
        for dimension in view.dimensions:
            with self.subTest(dimension=dimension.name):
                self.assertIn(dimension.expr, rows[0])
        by_tier: Dict[Optional[str], Set[str]] = {}
        for found in rows:
            by_tier.setdefault(found["ai_risk_tier"], set()).add(found["enterprise_entity_id"])
        self.assertEqual(
            {tier: len(entities) for tier, entities in by_tier.items()},
            {"HIGH": 1, "MEDIUM": 1, "UNACCEPTABLE": 1, "LOW": 2, None: 4},
        )

    def test_the_measures_equal_the_seeded_counts(self) -> None:
        # Six ServiceNow AI records less the non-AI application, two shadow resources
        # and two declared assistants.
        self.assertEqual(self.scenario.measure("active_ai_entities"), "9")
        # The measures count what the findings of the same name report: the two
        # discovered resources ServiceNow does not hold, and the two running systems
        # that may not run. The declared assistants and the rejected asset are neither.
        self.assertEqual(
            self.scenario.measure("shadow_ai_entities"),
            str(len(self.subjects(ai.SHADOW_AI_RESOURCE))),
        )
        self.assertEqual(self.scenario.measure("shadow_ai_entities"), "2")
        self.assertEqual(
            self.scenario.measure("unapproved_ai_entities"),
            str(len(self.subjects(ai.UNAPPROVED_AI_IN_PROD))),
        )
        self.assertEqual(self.scenario.measure("unapproved_ai_entities"), "2")
        self.assertEqual(self.scenario.measure("high_risk_ai_entities"), "2")
        self.assertEqual(
            self.scenario.measure("ai_actual_spend", "fiscal_period = '2026-10'"), "100.2500"
        )
        self.assertEqual(self.scenario.measure("ai_actual_spend"), "150.2500")
        created = self.scenario.warehouse.metric_views
        self.assertIn(quoted("arch", SCHEMAS.gold, METRIC_VIEW_AI_GOVERNANCE), created)


class TestAiPostureEdges(unittest.TestCase):
    def test_nothing_is_shadow_ai_in_the_view_before_servicenow_has_records(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, {"AWS": [agent("aws-agent-shadow", "agent-shadow")]})
        self.assertEqual(scenario.measure("active_ai_entities"), "1")
        self.assertEqual(scenario.measure("shadow_ai_entities"), "0")
        self.assertEqual([r["is_shadow_ai"] for r in scenario.posture()], [False])

    def test_the_cost_of_what_is_no_ai_entity_is_never_aggregated(self) -> None:
        body = ai.ai_governance_view_body("SELECT 1 AS e", "SELECT 2 AS f")
        costs = body[body.index("(SELECT 2 AS f)") :]
        # The cost rows are narrowed to the AI entities before they are grouped.
        self.assertLess(
            costs.index("IN (SELECT enterprise_entity_id FROM ai)"), costs.index("GROUP BY")
        )

    def test_a_key_a_product_and_an_ai_model_share_is_reported(self) -> None:
        scenario = AiScenario()
        scenario.sync(
            0,
            {
                "ServiceNow": [
                    snow("model", AI_PRODUCT_MODEL_TYPE, dog_tag_trmp="TRMP00031"),
                    snow("product", "TechnologyProduct", dog_tag_trmp="TRMP00031"),
                    snow("other", AI_PRODUCT_MODEL_TYPE, dog_tag_trmp="TRMP00032"),
                ]
            },
        )
        found = {r["source_record_id"] for r in scenario.findings("DUPLICATE_BUSINESS_KEY")}
        self.assertEqual(found, {"servicenow-model", "servicenow-product"})


def flows() -> Dict[str, List[object]]:
    """An external AI function that consumes, depends on and merely connects to
    data of each sensitivity, and a running system nobody approved."""
    return {
        "ServiceNow": [
            snow(
                "fn",
                AI_FUNCTION_CLASS,
                ai_hosting_type="EXTERNAL",
                ai_approval_status="APPROVED",
                cmdb_relationships=[
                    ["servicenow-vault", "CONSUMES"],
                    ["servicenow-ledger", "DEPENDS_ON"],
                    ["servicenow-open", "DEPENDS_ON"],
                    ["servicenow-linked", "CONNECTS"],
                ],
            ),
            snow("vault", "cmdb_ci_db_instance", data_sensitivity="Top Secret"),
            snow("ledger", "cmdb_ci_db_instance", data_sensitivity="restricted"),
            snow("open", "cmdb_ci_db_instance", data_sensitivity="Unrestricted"),
            snow("linked", "cmdb_ci_db_instance", data_sensitivity="Secret"),
            snow("waiting", AI_APPLICATION_CLASS, ai_approval_status="UNAPPROVED"),
            snow("pending", AI_APPLICATION_CLASS, ai_approval_status="PENDING"),
        ]
    }


class TestAiDataFlows(unittest.TestCase):
    def reads(self, scenario: AiScenario) -> Dict[str, str]:
        return {
            str(r["issue_summary"]).split(" data of ")[1].split(" (")[0]: str(r["exception_id"])
            for r in scenario.findings(ai.RESTRICTED_DATA_TO_EXTERNAL_AI)
        }

    def test_every_data_flow_to_restricted_or_secret_data_is_reported(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, flows())
        found = self.reads(scenario)
        # CONNECTS is no data flow; unrestricted data is not restricted.
        self.assertEqual(set(found), {"ServiceNow vault", "ServiceNow ledger"})
        self.assertEqual(len(set(found.values())), 2)

    def test_a_finding_keeps_its_id_when_another_dataset_goes(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, flows())
        before = self.reads(scenario)
        later = flows()
        # The ledger sorts ahead of the vault: its going may not renumber the vault's.
        later["ServiceNow"] = [
            r for r in later["ServiceNow"] if getattr(r, "id", "") != "servicenow-ledger"
        ]
        # Absent for more than a week of the source's batches, the ledger is stale.
        scenario.sync(8, later)
        after = self.reads(scenario)
        # A dataset that is no longer active is no longer read.
        self.assertEqual(set(after), {"ServiceNow vault"})
        self.assertEqual(after["ServiceNow vault"], before["ServiceNow vault"])

    def test_an_unapproved_running_system_is_reported_a_pending_one_is_not(self) -> None:
        scenario = AiScenario()
        scenario.sync(0, flows())
        found = {str(r["canonical_name"]) for r in scenario.findings(ai.UNAPPROVED_AI_IN_PROD)}
        self.assertEqual(found, {"ServiceNow waiting"})

    def test_the_canonical_model_and_the_gate_agree_on_what_is_restricted(self) -> None:
        statement = sqlglot.transpile(
            f"SELECT {ai.restricted_sensitivity_sql()} "  # noqa: S608
            "FROM (SELECT ? AS data_sensitivity)",
            read="databricks",
            write="duckdb",
        )[0]
        for label in (
            "Restricted",
            "SECRET",
            "Top Secret",
            "top_secret",
            "top-secret",
            "RESTRICTED_PII",
            "Highly Restricted",
            "Unrestricted",
            "non-secret",
            "not restricted",
            "non_restricted",
            "un-restricted",
            # Only the negated occurrence is set aside.
            "Restricted (not secret)",
            "Secret / unrestricted distribution",
            "Restricted;Non-Secret",
            "unsecret unsecret",
            # No other character joins a negation to its word.
            "not.secret",
            "not/restricted",
            "not\tsecret",
            # The word ends where the label or another word begins.
            "secrets",
            "restricted1",
            # Only the first hundred characters are read.
            "x" * 98 + " secret",
            "Confidential",
            "public",
            "",
        ):
            with self.subTest(label=label):
                # Survivorship holds the label upper-cased; an empty one is null.
                found = duckdb.execute(statement, [label.upper() or None]).fetchall()
                self.assertIs(found[0][0], is_restricted({"data_sensitivity": label}))


class TestAiSchemaEvolution(unittest.TestCase):
    def test_a_table_created_before_the_ai_attributes_gains_them(self) -> None:
        scenario = AiScenario()
        canonical = quoted("arch", SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
        old = tuple(c for c in CANONICAL_ENTITY_COLUMNS if c[0] not in ai.AI_ATTRIBUTES)
        scenario.warehouse.execute(
            "CREATE TABLE IF NOT EXISTS IDENTIFIER(:table) ("
            + ", ".join(f"{name} {kind}" for name, kind in old)
            + ") COMMENT 'old' TBLPROPERTIES ('delta.enableChangeDataFeed' = 'true')",
            {"table": canonical},
        )
        # A row written before the upgrade keeps every value it had.
        kept: Dict[str, Any] = {name: None for name, _ in old}
        kept.update(enterprise_entity_id="ent-old", canonical_name="Old", record_status="ACTIVE")
        scenario.warehouse.tables[canonical].append(kept)
        scenario.warehouse._dirty_from_python.add(canonical)  # pyright: ignore[reportPrivateUsage]
        scenario.sync(0, {"ServiceNow": [snow("bot", AI_FUNCTION_CLASS, ai_risk_tier="low")]})
        self.assertEqual(scenario.warehouse.columns[canonical][len(old) :], list(ai.AI_ATTRIBUTES))
        before = next(
            r
            for r in scenario.table(SCHEMAS.silver_canonical, CANONICAL_ENTITY_TABLE)
            if r["enterprise_entity_id"] == "ent-old"
        )
        self.assertEqual(before["canonical_name"], "Old")
        self.assertEqual([before[name] for name in ai.AI_ATTRIBUTES], [None] * 4)
        self.assertEqual(scenario.canonical("ServiceNow", "servicenow-bot")["ai_risk_tier"], "LOW")


if __name__ == "__main__":
    unittest.main()
