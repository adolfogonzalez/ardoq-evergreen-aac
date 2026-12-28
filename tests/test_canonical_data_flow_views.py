"""The Gold views of data flows and connections, run on the five tasks (ADR 0074).

The records are nodes as the sources stage them (``_flow_records``), loaded by
the real tasks into DuckDB and read back through the views' own SQL: what the
CMDB records, what an architecture file declares, lineage, what the machines
were seen to call and what an identity may reach, each with its grade.
"""

import dataclasses
import unittest
from typing import Any, ClassVar, Dict, List, Mapping, Optional, Sequence, Tuple

import _flow_records as records
from test_canonical_resolution_scenarios import SCHEMAS, run_id
from test_canonical_vmware_guest_views import GuestScenario

from ardoq_sync import collibra_relation_rules as collibra_rules
from ardoq_sync.canonical import data_flow_views as views
from ardoq_sync.canonical.genie_ontology import PERSONA_ARB, genie_space
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.layout import ACTIVE, STALE, CanonicalSchemas
from ardoq_sync.canonical.observed_connection_sql import VMWARE_SOURCE, VMWARE_WINDOW_DAYS
from ardoq_sync.canonical.relationships import CANONICAL_RELATIONSHIP_TABLE, CONNECTS
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.connectors.azure_migrate_dependencies import WINDOW_DAYS
from ardoq_sync.data_architecture import model as lineage_model
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.data_flows.rules import (
    DEPENDENCY,
    FEEDS,
    LINEAGE,
    NOT_REPORTED,
    OBSERVED_CONNECTION,
    OBSERVED_TYPE,
    PERMITTED,
    RECORDED,
)
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import (
    KIND_ID,
    KIND_IP,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
)
from ardoq_sync.messaging import model as messaging_model
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import ValidationError

Row = Dict[str, Any]


class FlowScenario(GuestScenario):
    """The five tasks, with the flow views among the Gold task's derived views."""

    def load(self, batches: Mapping[str, Sequence[object]], run: int = 0) -> "FlowScenario":
        self.sync(run, {source: list(nodes) for source, nodes in batches.items()})
        return self

    def view(self, name: str) -> List[Row]:
        return self.warehouse.view_rows(quoted("arch", SCHEMAS.gold, name))

    def names(self) -> Dict[str, str]:
        """Each current entity's name, by its ID."""
        return {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in self.view(VIEW_ENTITY_CURRENT)
            if row["canonical_name"] is not None
        }

    def named(self, name: str) -> List[Row]:
        """A view's rows with every entity ID read as the name of its entity."""
        known = self.names()
        return [
            {
                column: known.get(str(value), value) if column.endswith("_entity_id") else value
                for column, value in row.items()
            }
            for row in self.view(name)
        ]

    def flows(self) -> List[Row]:
        return self.named(views.VIEW_DATA_FLOWS_CURRENT)

    def pairs(self) -> Dict[Tuple[str, str], Row]:
        return {
            (
                str(row["application_enterprise_entity_id"]),
                str(row["counterpart_enterprise_entity_id"]),
            ): row
            for row in self.named(views.VIEW_APPLICATION_DATA_FLOWS_CURRENT)
        }

    def coverage(self) -> Dict[str, Row]:
        return {
            str(row["application_enterprise_entity_id"]): row
            for row in self.named(views.VIEW_APPLICATION_FLOW_COVERAGE_CURRENT)
        }


def ends(row: Row) -> Tuple[Any, Any]:
    return row["from_enterprise_entity_id"], row["to_enterprise_entity_id"]


def one(rows: Sequence[Row], **wanted: Any) -> Row:
    """The one row that holds every wanted value."""
    found = [row for row in rows if all(row[key] == value for key, value in wanted.items())]
    assert len(found) == 1, (wanted, found)
    return found[0]


class TestTheEstate(unittest.TestCase):
    """One estate with a row of every grade, read through each view."""

    scenario: ClassVar[FlowScenario]
    flows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FlowScenario().load(records.estate())
        cls.flows = cls.scenario.flows()

    def test_each_row_has_the_columns_of_its_view_in_order(self) -> None:
        for name in views.DATA_FLOW_VIEWS:
            rows = self.scenario.view(name)
            self.assertTrue(rows, name)
            self.assertEqual(tuple(rows[0]), views.VIEW_COLUMNS[name], name)

    def test_a_recorded_flow_runs_from_the_sender_the_cmdb_names(self) -> None:
        # Payments "receives data from" Orders: the relationship starts at
        # Payments, the data at Orders.
        row = one(self.flows, relationship_type="RECEIVES_DATA_FROM")
        self.assertEqual(ends(row), ("Orders", "Payments"))
        self.assertEqual(row["evidence_grade"], RECORDED)
        self.assertEqual(row["basis"], flow_rules.BASIS_DECLARED)
        self.assertEqual(row["data_direction"], views.DIRECTION_FROM_TO)
        self.assertEqual(row["contributing_sources"], ["ServiceNow"])
        self.assertEqual(row["last_seen_batch_id"], run_id(0))
        self.assertIsNotNone(row["first_seen_at"])
        self.assertIsNone(row["observed_window_days"])
        for column in ("data_exchanged", "flow_sensitivity", "flow_style", "flow_protocol"):
            self.assertEqual(row[column], NOT_REPORTED, column)

    def test_a_dependency_claims_no_data(self) -> None:
        row = one(self.flows, evidence_grade=DEPENDENCY)
        self.assertEqual(ends(row), ("Payments", "Ledger"))
        self.assertEqual(row["relationship_type"], "DEPENDS_ON")
        self.assertEqual(row["data_direction"], NOT_REPORTED)
        self.assertEqual(row["data_exchanged"], NOT_REPORTED)

    def test_an_observed_connection_names_the_caller_and_says_nothing_of_the_data(self) -> None:
        row = one(self.flows, destination_address="10.0.0.9")
        self.assertEqual(ends(row), ("pay-web-01", "ord-db-01"))
        self.assertEqual(row["evidence_grade"], OBSERVED_CONNECTION)
        self.assertEqual(row["relationship_type"], OBSERVED_TYPE)
        self.assertEqual(row["basis"], flow_rules.BASIS_OBSERVED)
        # The caller is not taken for the sender.
        self.assertEqual(row["data_direction"], NOT_REPORTED)
        self.assertEqual(row["data_exchanged"], NOT_REPORTED)
        self.assertEqual(row["flow_sensitivity"], NOT_REPORTED)
        self.assertEqual(row["destination_ports"], "1433")
        self.assertEqual(row["source_processes"], "w3wp.exe")
        self.assertEqual(row["destination_processes"], "sqlservr.exe")
        self.assertEqual(row["observations"], 3)
        self.assertEqual(row["contributing_sources"], [VMWARE_SOURCE])
        self.assertEqual(row["observed_window_days"], WINDOW_DAYS)
        self.assertEqual(row["last_seen_batch_id"], run_id(0))
        self.assertIsNone(row["first_seen_at"])

    def test_a_connection_is_lifted_to_the_applications_of_its_two_machines(self) -> None:
        row = one(self.flows, destination_address="10.0.0.9")
        self.assertEqual(row["from_application_enterprise_entity_id"], "Payments")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Orders")
        self.assertEqual(row["application_attribution"], views.ATTRIBUTED)
        self.assertEqual(row["to_identified_by"], views.BY_RECORD)

    def test_an_outside_address_is_the_one_cmdb_record_that_holds_it(self) -> None:
        row = one(self.flows, destination_address=records.GATEWAY_ADDRESS)
        self.assertEqual(ends(row), ("pay-web-01", "edge-gateway"))
        self.assertEqual(row["to_identified_by"], views.BY_ADDRESS)
        self.assertIsNone(row["to_application_enterprise_entity_id"])
        self.assertEqual(row["application_attribution"], views.NOT_ATTRIBUTED)

    def test_an_address_two_records_hold_or_none_holds_is_unidentified(self) -> None:
        for address in (records.SHARED_ADDRESS, records.UNKNOWN_ADDRESS):
            row = one(self.flows, destination_address=address)
            self.assertEqual(ends(row), ("pay-web-01", None), address)
            self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED, address)
            self.assertIsNone(row["shared_service"], address)

    def test_a_connection_to_a_shared_service_is_marked_and_kept(self) -> None:
        row = one(self.flows, destination_address=records.NAME_SERVER_ADDRESS)
        self.assertEqual(row["shared_service"], "DNS")
        self.assertEqual(row["evidence_grade"], OBSERVED_CONNECTION)
        marked = [flow for flow in self.flows if flow["shared_service"] is not None]
        self.assertEqual(len(marked), 1)

    def test_a_recorded_flow_and_a_connection_between_two_applications_are_compared(self) -> None:
        pairs = self.scenario.pairs()
        self.assertEqual(
            sorted(pairs),
            [
                ("Ledger", "Payments"),
                ("Orders", "Payments"),
                ("Payments", "Ledger"),
                ("Payments", "Orders"),
            ],
        )
        seen = pairs[("Payments", "Orders")]
        self.assertEqual(seen["comparison"], views.RECORDED_AND_OBSERVED)
        self.assertEqual(
            (seen["recorded_flows"], seen["observed_connections"], seen["recorded_dependencies"]),
            (1, 1, 0),
        )
        # Orders sends and Payments receives, as recorded; the connection the
        # other way round changes neither count.
        self.assertEqual((seen["outbound_flows"], seen["inbound_flows"]), (0, 1))
        other = pairs[("Orders", "Payments")]
        self.assertEqual((other["outbound_flows"], other["inbound_flows"]), (1, 0))
        self.assertEqual(other["comparison"], views.RECORDED_AND_OBSERVED)
        self.assertEqual(seen["contributing_sources"], ["ServiceNow", VMWARE_SOURCE])
        self.assertEqual(seen["observed_window_days"], WINDOW_DAYS)
        self.assertEqual(seen["ambiguous_attribution"], views.NO)
        self.assertEqual(seen["last_seen_batch_id"], run_id(0))
        needed = pairs[("Payments", "Ledger")]
        self.assertEqual(needed["comparison"], views.DEPENDENCY_ONLY)
        self.assertEqual((needed["outbound_flows"], needed["inbound_flows"]), (0, 0))
        self.assertIsNone(needed["observed_window_days"])

    def test_the_summary_holds_no_address_port_or_process(self) -> None:
        known = load_classification()
        for name in views.DATA_FLOW_SHARED_VIEWS:
            columns = views.VIEW_COLUMNS[name]
            self.assertFalse(set(columns) & {"destination_address", "destination_ports"}, name)
            self.assertFalse([c for c in columns if "process" in c or "address" in c[:8]], name)
            self.assertNotIn(KIND_IP, {known.column_kind(column) for column in columns}, name)
            for row in self.scenario.view(name):
                text = " ".join(str(value) for value in row.values())
                for secret in (
                    "10.0.0.9",
                    records.GATEWAY_ADDRESS,
                    "w3wp",
                    "sqlservr",
                    "pay-web-01",
                ):
                    self.assertNotIn(secret, text, name)

    def test_the_coverage_tells_reported_from_not_reported_from_not_read(self) -> None:
        coverage = self.scenario.coverage()
        self.assertEqual(sorted(coverage), ["Ledger", "Orders", "Payments"])
        payments, orders, ledger = (coverage[name] for name in ("Payments", "Orders", "Ledger"))
        self.assertEqual(payments["observation_status"], "Reported")
        self.assertEqual((payments["machines"], payments["machines_reported"]), (1, 1))
        self.assertEqual(payments["observed_window_days"], WINDOW_DAYS)
        self.assertEqual(payments["recorded_status"], views.FOUND)
        # Of five calls one is to a shared service: counted apart, and its
        # address is not one that is unexplained.
        self.assertEqual(payments["observed_connections"], 4)
        self.assertEqual(payments["shared_service_connections"], 1)
        self.assertEqual(payments["unidentified_addresses"], 2)
        self.assertEqual((payments["recorded_flows"], payments["recorded_dependencies"]), (1, 1))
        # A machine nobody analysed: not reported, never no connections.
        self.assertEqual(orders["observation_status"], NOT_REPORTED)
        self.assertEqual((orders["machines"], orders["machines_reported"]), (1, 0))
        self.assertIsNone(orders["observed_window_days"])
        self.assertEqual(orders["recorded_status"], views.FOUND)
        # No machine of it is in a source that observes: not read.
        self.assertEqual(ledger["observation_status"], views.NOT_READ)
        # The CMDB read its flow types and holds none of Ledger: none found.
        self.assertEqual(ledger["recorded_status"], views.NONE_FOUND)
        self.assertEqual(ledger["flow_sources_read"], "ServiceNow")
        self.assertEqual(payments["hosts_not_observed"], 0)
        self.assertEqual(ledger["recorded_dependencies"], 1)
        self.assertEqual(ledger["machines"], 0)

    def test_a_permission_is_listed_apart_and_is_no_flow(self) -> None:
        permitted = self.scenario.named(views.VIEW_PERMITTED_ACCESS_CURRENT)
        self.assertEqual(len(permitted), 1)
        row = permitted[0]
        identity, api = (
            self.scenario.entity("EntraID", record) for record in ("entra-client", "entra-api")
        )
        self.assertEqual(ends(row), (identity, api))
        self.assertEqual(row["evidence_grade"], PERMITTED)
        # A permission rests on no statement that data moves, and says so.
        self.assertEqual(row["basis"], flow_rules.BASIS_PERMISSION)
        self.assertNotEqual(row["basis"], flow_rules.BASIS_DECLARED)
        self.assertEqual(row["relationship_type"], CONNECTS)
        self.assertEqual(row["contributing_sources"], ["EntraID"])
        self.assertEqual(row["from_application_enterprise_entity_id"], "Payments")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Ledger")
        self.assertEqual(row["application_attribution"], views.ATTRIBUTED)
        self.assertEqual(row["last_seen_batch_id"], run_id(0))
        # In no view of flows, under any grade.
        self.assertNotIn(PERMITTED, {flow["evidence_grade"] for flow in self.flows})
        named = {name for flow in self.flows for name in ends(flow)}
        self.assertFalse(named & {identity, api})
        for pair in self.scenario.pairs():
            self.assertFalse(set(pair) & {identity, api})

    def test_a_plain_connection_of_another_source_is_no_permission(self) -> None:
        scenario = FlowScenario().load(
            {"Azure": [dataclasses.replace(node, source="Azure") for node in records.identities()]}
        )
        self.assertEqual(scenario.view(views.VIEW_PERMITTED_ACCESS_CURRENT), [])
        self.assertEqual(scenario.view(views.VIEW_DATA_FLOWS_CURRENT), [])


class TestTheOtherCmdbTypes(unittest.TestCase):
    def test_each_type_starts_from_the_end_the_rules_name(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(
                        "a",
                        "APM00001",
                        "Alpha",
                        cmdb_relationships=[
                            ["servicenow-b", "EXCHANGES_DATA_WITH"],
                            ["servicenow-c", "CONNECTS_TO"],
                            ["servicenow-d", "CONNECTED_BY"],
                            ["servicenow-e", "CONSUMES"],
                            ["servicenow-f", "RUNS_ON"],
                        ],
                    ),
                    *(
                        records.application(key, f"APM0000{number}", name)
                        for number, (key, name) in enumerate(
                            (("b", "Beta"), ("c", "Gamma"), ("d", "Delta"), ("e", "Epsilon")), 2
                        )
                    ),
                    records.snow("f", "cmdb_ci_server", "host-f"),
                ]
            }
        )
        found = {
            row["relationship_type"]: (*ends(row), row["evidence_grade"], row["data_direction"])
            for row in scenario.flows()
        }
        self.assertEqual(
            found,
            {
                "EXCHANGES_DATA_WITH": ("Alpha", "Beta", RECORDED, views.DIRECTION_BOTH_WAYS),
                "CONNECTS_TO": ("Alpha", "Gamma", DEPENDENCY, NOT_REPORTED),
                # Delta is the end that connects.
                "CONNECTED_BY": ("Delta", "Alpha", DEPENDENCY, NOT_REPORTED),
                "CONSUMES": ("Alpha", "Epsilon", DEPENDENCY, NOT_REPORTED),
            },
        )
        pairs = scenario.pairs()
        both = pairs[("Alpha", "Beta")]
        self.assertEqual(both["comparison"], views.RECORDED_ONLY)
        # Data moves both ways: each side sends and receives.
        self.assertEqual((both["outbound_flows"], both["inbound_flows"]), (1, 1))
        self.assertEqual(
            (pairs[("Beta", "Alpha")]["outbound_flows"], pairs[("Beta", "Alpha")]["inbound_flows"]),
            (1, 1),
        )


def declared(target: str, kind: str = "Flows To", **block: str) -> Dict[str, str]:
    return {"target": target, "type": kind, **block}


class TestDeclaredFlows(unittest.TestCase):
    scenario: ClassVar[FlowScenario]
    flows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        full = declared(
            "arch-api",
            data="Card payments",
            sensitivity="CONFIDENTIAL",
            style="synchronous",
            protocol="HTTPS",
            authentication="OAuth2",
            purpose="Authorise a payment",
        )
        cls.scenario = FlowScenario().load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-gw",
                        "Gateway",
                        relationships=[("arch-api", "Flows To"), ("arch-db", "Flows To")],
                        flows=[full],
                    ),
                    records.element(
                        "arch-api",
                        "API",
                        relationships=[("arch-db", "Uses"), ("arch-gw", "Uses")],
                        flows=[
                            # Outside the vocabulary: never shown.
                            declared("arch-db", "Uses", sensitivity="TOP SECRET", style="carrier"),
                        ],
                    ),
                    records.element("arch-db", "Database", kind="Database"),
                ]
            }
        )
        cls.flows = cls.scenario.flows()

    def test_a_declared_flow_is_recorded_with_what_the_file_says(self) -> None:
        row = one(self.flows, to_enterprise_entity_id="API")
        self.assertEqual(row["from_enterprise_entity_id"], "Gateway")
        self.assertEqual(row["evidence_grade"], RECORDED)
        self.assertEqual(
            [row[column] for column in ("data_exchanged", "flow_sensitivity", "flow_style")],
            ["Card payments", "CONFIDENTIAL", "synchronous"],
        )
        self.assertEqual(
            [row[c] for c in ("flow_protocol", "flow_authentication", "flow_purpose")],
            ["HTTPS", "OAuth2", "Authorise a payment"],
        )
        self.assertEqual(row["contributing_sources"], ["ArchitectureAsCode"])
        # A stated sensitivity leaves nothing to suggest.
        self.assertIsNone(row["suggested_sensitivity"])

    def test_a_flow_without_a_block_says_not_reported(self) -> None:
        row = one(
            self.flows, from_enterprise_entity_id="Gateway", to_enterprise_entity_id="Database"
        )
        self.assertEqual(row["evidence_grade"], RECORDED)
        self.assertEqual(row["flow_protocol"], NOT_REPORTED)
        self.assertEqual(row["flow_sensitivity"], NOT_REPORTED)

    def test_a_block_makes_a_relationship_of_any_type_a_recorded_flow(self) -> None:
        row = one(self.flows, from_enterprise_entity_id="API", to_enterprise_entity_id="Database")
        self.assertEqual(row["relationship_type"], "Uses")
        self.assertEqual(row["evidence_grade"], RECORDED)
        self.assertEqual(row["data_direction"], views.DIRECTION_FROM_TO)
        # A value outside the vocabulary is no value.
        self.assertEqual(row["flow_sensitivity"], NOT_REPORTED)
        self.assertEqual(row["flow_style"], NOT_REPORTED)

    def test_a_relationship_without_a_block_and_of_no_flow_type_is_no_flow(self) -> None:
        self.assertEqual(len(self.flows), 3)
        self.assertFalse([flow for flow in self.flows if ends(flow) == ("API", "Gateway")])


class TestLineage(unittest.TestCase):
    def test_lineage_keeps_its_type_and_the_plain_connection_goes_stale(self) -> None:
        scenario = FlowScenario()
        plain = [
            records.schema("dbx-raw", "raw"),
            records.schema("dbx-curated", "curated"),
            records.schema("dbx-other", "other"),
        ]
        # First as an earlier release staged it: connections alone.
        plain[0].connections = ["dbx-curated", "dbx-other"]
        scenario.load({"Databricks": plain})
        self.assertEqual(scenario.flows(), [])
        before = {
            row["relationship_type"]: row
            for row in scenario.named(VIEW_RELATIONSHIPS_CURRENT)
            if row["target_enterprise_entity_id"] == "curated"
        }
        self.assertEqual(sorted(before), [CONNECTS])

        typed = [
            records.schema("dbx-raw", "raw", feeds=["dbx-curated"]),
            records.schema("dbx-curated", "curated"),
            records.schema("dbx-other", "other"),
        ]
        typed[0].connections = ["dbx-curated", "dbx-other"]
        scenario.load({"Databricks": typed}, run=1)
        current = sorted(
            (row["relationship_type"], row["target_enterprise_entity_id"])
            for row in scenario.named(VIEW_RELATIONSHIPS_CURRENT)
        )
        # The pair is a flow and no longer a plain connection too; the record's
        # other connection stays plain.
        self.assertEqual(current, [(CONNECTS, "other"), (FEEDS, "curated")])
        held = scenario.table(SCHEMAS.silver_canonical, CANONICAL_RELATIONSHIP_TABLE)
        names = scenario.names()
        to_curated = {
            row["relationship_type"]: row
            for row in held
            if names[row["target_enterprise_entity_id"]] == "curated"
        }
        self.assertEqual(to_curated[CONNECTS]["record_status"], STALE)
        self.assertEqual(to_curated[FEEDS]["record_status"], ACTIVE)
        self.assertNotEqual(
            to_curated[CONNECTS]["relationship_id"], to_curated[FEEDS]["relationship_id"]
        )
        self.assertEqual(
            to_curated[CONNECTS]["relationship_id"], before[CONNECTS]["relationship_id"]
        )
        flows = scenario.flows()
        self.assertEqual(len(flows), 1)
        self.assertEqual(ends(flows[0]), ("raw", "curated"))
        self.assertEqual(flows[0]["evidence_grade"], LINEAGE)
        self.assertEqual(flows[0]["basis"], flow_rules.BASIS_LINEAGE)
        self.assertEqual(flows[0]["data_direction"], views.DIRECTION_FROM_TO)
        self.assertEqual(flows[0]["last_seen_batch_id"], run_id(1))


def asset(record: str, name: str, key: str, flows_to: Sequence[str] = ()) -> ResourceNode:
    """A catalogue asset of an application, as the Collibra connector stages it:
    its connections, and the typed list that says which of them is a flow."""
    fields: Dict[str, Any] = {"dog_tag_apm": key}
    if flows_to:
        fields["collibra_relationships"] = [[target, "Flows To"] for target in flows_to]
    return ResourceNode(
        id=record,
        name=name,
        depth=1,
        source="Collibra",
        resource_type="CollibraDataset",
        extra_fields=fields,
        connections=list(flows_to),
    )


class TestCatalogueFlows(unittest.TestCase):
    """A flow the data catalogue records between two assets (ADR 0073) is a
    recorded flow, and one between the applications the assets belong to."""

    scenario: ClassVar[FlowScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application("pay", records.PAYMENTS, "Payments"),
                    records.application("ord", records.ORDERS, "Orders"),
                ],
                "Collibra": [
                    asset("collibra-t1", "payments", records.PAYMENTS, ["collibra-t2"]),
                    asset("collibra-t2", "orders", records.ORDERS),
                ],
            }
        )

    def test_the_flow_is_recorded_and_runs_as_the_catalogue_says(self) -> None:
        flow = one(self.scenario.flows(), relationship_type="Flows To")
        self.assertEqual(ends(flow), ("payments", "orders"))
        self.assertEqual(flow["evidence_grade"], RECORDED)
        self.assertEqual(flow["basis"], flow_rules.BASIS_DECLARED)
        self.assertEqual(flow["data_direction"], views.DIRECTION_FROM_TO)
        self.assertEqual(flow["contributing_sources"], ["Collibra"])
        self.assertEqual(flow["last_seen_batch_id"], run_id(0))
        self.assertEqual(flow["flow_protocol"], NOT_REPORTED)
        self.assertIsNone(flow["observed_window_days"])
        # Stated once: the pair is no plain connection beside the flow.
        self.assertEqual(len(self.scenario.flows()), 1)
        current = [
            row["relationship_type"]
            for row in self.scenario.named(VIEW_RELATIONSHIPS_CURRENT)
            if (row["source_enterprise_entity_id"], row["target_enterprise_entity_id"])
            == ("payments", "orders")
        ]
        self.assertEqual(current, ["Flows To"])

    def test_it_is_a_flow_between_the_applications_of_the_two_assets(self) -> None:
        flow = one(self.scenario.flows(), relationship_type="Flows To")
        self.assertEqual(flow["from_application_enterprise_entity_id"], "Payments")
        self.assertEqual(flow["to_application_enterprise_entity_id"], "Orders")
        self.assertEqual(flow["application_attribution"], views.ATTRIBUTED)
        pair = self.scenario.pairs()[("Payments", "Orders")]
        self.assertEqual(pair["comparison"], views.RECORDED_ONLY)
        self.assertEqual((pair["recorded_flows"], pair["outbound_flows"]), (1, 1))
        self.assertEqual(self.scenario.pairs()[("Orders", "Payments")]["inbound_flows"], 1)
        covered = self.scenario.coverage()["Payments"]
        self.assertEqual(covered["recorded_status"], views.FOUND)
        self.assertEqual(covered["observation_status"], views.NOT_READ)


def system(record: str, name: str, level: str, rolled_up: Optional[int] = None) -> ResourceNode:
    """A catalogue system with a sensitivity, stated of it or rolled up from
    the tables it holds, as the Collibra connector says which."""
    fields: Dict[str, Any] = {"Data_Sensitivity": level}
    if rolled_up is not None:
        fields["collibra_rolled_up_sensitivity_rank"] = rolled_up
    return ResourceNode(
        id=record,
        name=name,
        depth=0,
        source="Collibra",
        resource_type="CollibraSystem",
        extra_fields=fields,
    )


class TestARolledUpSensitivity(unittest.TestCase):
    """A level a catalogue rolled up from a system's tables (ADR 0073) may be
    suggested of a flow and is never worded as stated of the system, and no
    suggestion is ever the sensitivity of the flow."""

    def test_the_suggestion_says_the_level_was_rolled_up(self) -> None:
        scenario = FlowScenario().load(
            {
                "Collibra": [
                    asset(
                        "collibra-t1", "payments", records.PAYMENTS, ["collibra-s1", "collibra-s2"]
                    ),
                    system("collibra-s1", "ledger", "Confidential", rolled_up=2),
                    system("collibra-s2", "archive", "Confidential"),
                ],
            }
        )
        # As shipped, nothing is suggested from an application: only from a store.
        for row in scenario.flows():
            self.assertIsNone(row["suggested_sensitivity"])
            self.assertIsNone(row["suggestion_basis"])
        # The rules are a file a site edits: with the class of a system among
        # those suggested from, the wording still tells the two apart.
        shipped = flow_rules.load_rules()
        wider = dataclasses.replace(
            shipped, suggest_from_classes=(*shipped.suggest_from_classes, "Business Application")
        )
        name = quoted("arch", SCHEMAS.gold, views.VIEW_DATA_FLOWS_CURRENT)
        scenario.warehouse.views[name] = views.view_bodies("arch", SCHEMAS, wider)[
            views.VIEW_DATA_FLOWS_CURRENT
        ]
        flows = {row["to_enterprise_entity_id"]: row for row in scenario.flows()}
        self.assertEqual(sorted(flows), ["archive", "ledger"])
        for row in flows.values():
            self.assertEqual(row["suggested_sensitivity"], "may carry CONFIDENTIAL data")
            # Suggested, never stated: the flow's own sensitivity is not reported.
            self.assertEqual(row["flow_sensitivity"], NOT_REPORTED)
        rolled, stated = flows["ledger"]["suggestion_basis"], flows["archive"]["suggestion_basis"]
        self.assertIn("states the level of the tables it holds and none of the entity", rolled)
        self.assertNotIn("is classified", rolled)
        self.assertIn("is classified CONFIDENTIAL by Collibra", stated)
        self.assertNotIn("tables it holds", stated)


class TestAmbiguityAndSuggestions(unittest.TestCase):
    scenario: ClassVar[FlowScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application("pay", records.PAYMENTS, "Payments"),
                    records.application("ord", records.ORDERS, "Orders"),
                    # The CMDB says where Ledger runs, and what that server holds.
                    records.application(
                        "led",
                        records.LEDGER,
                        "Ledger",
                        cmdb_relationships=[["servicenow-store", "RUNS_ON"]],
                    ),
                    records.snow(
                        "store",
                        "cmdb_ci_server",
                        "store-db",
                        ip_address="10.0.0.20",
                        data_classification="Confidential",
                    ),
                ],
                "VMware": [
                    # One server that carries two applications.
                    records.machine(
                        "vm-shared",
                        "shared-01",
                        dog_tag_apm=records.PAYMENTS,
                        dog_tag_apm_all=[records.PAYMENTS, records.ORDERS],
                        **records.analysed(
                            [
                                records.call("10.0.0.20", "5432"),
                                records.call("10.0.0.21", "5432", "vm-plain", "plain-01"),
                            ]
                        ),
                    ),
                    # Two machines of Ledger: one analysed, one not.
                    records.machine(
                        "vm-led", "led-01", dog_tag_apm=records.LEDGER, **records.analysed([])
                    ),
                    records.machine(
                        "vm-plain", "plain-01", dog_tag_apm=records.LEDGER, **records.not_analysed()
                    ),
                ],
            }
        )

    def test_a_server_of_several_applications_gives_a_row_for_each_marked_ambiguous(self) -> None:
        rows = [
            flow for flow in self.scenario.flows() if flow["destination_address"] == "10.0.0.20"
        ]
        self.assertEqual(
            sorted(row["from_application_enterprise_entity_id"] for row in rows),
            ["Orders", "Payments"],
        )
        for row in rows:
            self.assertEqual(row["application_attribution"], views.AMBIGUOUS)
            self.assertEqual(row["to_application_enterprise_entity_id"], "Ledger")
        pairs = self.scenario.pairs()
        for application in ("Orders", "Payments"):
            pair = pairs[(application, "Ledger")]
            self.assertEqual(pair["comparison"], views.OBSERVED_ONLY)
            self.assertEqual(pair["ambiguous_attribution"], views.YES)
            self.assertEqual(pair["data_exchanged"], NOT_REPORTED)
            self.assertEqual((pair["outbound_flows"], pair["inbound_flows"]), (0, 0))

    def test_a_known_classification_of_the_end_reached_is_suggested_never_asserted(self) -> None:
        flows = self.scenario.flows()
        reached = [flow for flow in flows if flow["destination_address"] == "10.0.0.20"]
        for row in reached:
            self.assertEqual(row["flow_sensitivity"], NOT_REPORTED)
            self.assertEqual(row["suggested_sensitivity"], "may carry CONFIDENTIAL data")
            self.assertIn("classified CONFIDENTIAL by ServiceNow", row["suggestion_basis"])
            self.assertEqual(row["to_identified_by"], views.BY_ADDRESS)
            # The server is lifted to the application the CMDB says runs on it.
            self.assertEqual(row["to_application_enterprise_entity_id"], "Ledger")
        # A default is no classification: nothing is suggested from it.
        plain = [flow for flow in flows if flow["destination_address"] == "10.0.0.21"]
        self.assertTrue(plain)
        for row in plain:
            self.assertIsNone(row["suggested_sensitivity"])
            self.assertIsNone(row["suggestion_basis"])
        pair = self.scenario.pairs()[("Payments", "Ledger")]
        self.assertEqual(pair["flow_sensitivity"], NOT_REPORTED)
        self.assertEqual(pair["suggested_sensitivity"], "may carry CONFIDENTIAL data")

    def test_machines_partly_analysed_say_so(self) -> None:
        coverage = self.scenario.coverage()
        self.assertEqual(coverage["Ledger"]["observation_status"], views.PARTLY_REPORTED)
        self.assertEqual(
            (coverage["Ledger"]["machines"], coverage["Ledger"]["machines_reported"]), (2, 1)
        )
        # Beside the two machines Ledger runs on a server no source observes.
        self.assertEqual(coverage["Ledger"]["hosts_not_observed"], 1)
        # Analysed, and nothing was seen to leave it: reported, not unknown.
        self.assertEqual(coverage["Payments"]["observation_status"], "Reported")
        # No source that records flows read them here: that is no finding of none.
        self.assertEqual(coverage["Payments"]["recorded_status"], views.NOT_READ)
        self.assertEqual(coverage["Payments"]["flow_sources_read"], views.NO_SOURCE)


class TestSharedServiceRules(unittest.TestCase):
    def rules(self, **service: Any) -> flow_rules.FlowRules:
        shipped = flow_rules.load_rules()
        return dataclasses.replace(
            shipped,
            shared_services=(
                flow_rules.SharedService(
                    service.get("category", "Backup"),
                    tuple(service.get("ports", ())),
                    tuple(service.get("applications", ())),
                ),
            ),
        )

    def marked(self, rules: flow_rules.FlowRules) -> Dict[Optional[str], Any]:
        scenario = FlowScenario().load(records.estate())
        body = views.view_bodies("arch", SCHEMAS, rules)[views.VIEW_DATA_FLOWS_CURRENT]
        name = quoted("arch", SCHEMAS.gold, views.VIEW_DATA_FLOWS_CURRENT)
        scenario.warehouse.views[name] = body
        return {
            row["destination_address"] or row["relationship_type"]: row["shared_service"]
            for row in scenario.view(views.VIEW_DATA_FLOWS_CURRENT)
        }

    def test_every_port_seen_must_be_the_service_s(self) -> None:
        marked = self.marked(self.rules(ports=(443, 8443)))
        self.assertEqual(marked[records.GATEWAY_ADDRESS], "Backup")
        self.assertEqual(marked[records.UNKNOWN_ADDRESS], "Backup")
        self.assertIsNone(marked["10.0.0.9"])
        # 53 is no longer a port of any service.
        self.assertIsNone(marked[records.NAME_SERVER_ADDRESS])
        self.assertEqual(
            views._ports_pattern(self.rules(ports=(53,)).shared_services[0]), "^(53)(, (53))*$"
        )  # pyright: ignore[reportPrivateUsage]

    def test_an_application_named_by_key_or_by_name_is_the_service(self) -> None:
        for named in ("orders", records.ORDERS.lower()):
            marked = self.marked(self.rules(applications=(named,)))
            self.assertEqual(marked["10.0.0.9"], "Backup", named)
            # The recorded flow between the two is marked as well.
            self.assertEqual(marked["RECEIVES_DATA_FROM"], "Backup", named)
            self.assertIsNone(marked["DEPENDS_ON"], named)
            self.assertIsNone(marked[records.UNKNOWN_ADDRESS], named)

    def test_no_rule_marks_nothing(self) -> None:
        marked = self.marked(dataclasses.replace(flow_rules.load_rules(), shared_services=()))
        self.assertEqual(set(marked.values()), {None})


def rebuilt(scenario: FlowScenario, rules: flow_rules.FlowRules) -> FlowScenario:
    """The scenario with the four views built from other rules."""
    for name, body in views.view_bodies("arch", SCHEMAS, rules).items():
        scenario.warehouse.views[quoted("arch", SCHEMAS.gold, name)] = body
    # The stand-in rebuilds a view when it is read, and the other three read this one.
    scenario.view(views.VIEW_DATA_FLOWS_CURRENT)
    return scenario


class TestWhatARuleMayNotClaim(unittest.TestCase):
    def test_lineage_alone_between_two_applications_is_recorded_only(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application("pay", records.PAYMENTS, "Payments"),
                    records.application("ord", records.ORDERS, "Orders"),
                ],
                "Databricks": [
                    records.schema(
                        "dbx-raw", "raw", feeds=["dbx-curated"], dog_tag_apm=records.PAYMENTS
                    ),
                    records.schema("dbx-curated", "curated", dog_tag_apm=records.ORDERS),
                ],
            }
        )
        pair = scenario.pairs()[("Payments", "Orders")]
        self.assertEqual(pair["comparison"], views.RECORDED_ONLY)
        self.assertEqual((pair["recorded_flows"], pair["lineage_flows"]), (0, 1))
        self.assertEqual((pair["outbound_flows"], pair["inbound_flows"]), (1, 0))
        self.assertEqual(scenario.coverage()["Payments"]["recorded_status"], views.FOUND)

    def test_a_dependency_given_a_direction_is_still_no_flow_of_data(self) -> None:
        shipped = flow_rules.load_rules()
        pointed = dataclasses.replace(
            shipped,
            types=tuple(
                dataclasses.replace(rule, data=flow_rules.DATA_FROM_TO)
                if rule.grade == DEPENDENCY
                else rule
                for rule in shipped.types
            ),
        )
        scenario = rebuilt(FlowScenario().load(records.estate()), pointed)
        pair = scenario.pairs()[("Payments", "Ledger")]
        self.assertEqual(pair["comparison"], views.DEPENDENCY_ONLY)
        self.assertEqual((pair["outbound_flows"], pair["inbound_flows"]), (0, 0))

    def test_a_shared_application_is_left_out_of_the_summary_and_counted(self) -> None:
        shipped = flow_rules.load_rules()
        shared = dataclasses.replace(
            shipped,
            shared_services=(flow_rules.SharedService("Backup", (), (records.ORDERS.lower(),)),),
        )
        scenario = rebuilt(FlowScenario().load(records.estate()), shared)
        self.assertEqual(sorted(scenario.pairs()), [("Ledger", "Payments"), ("Payments", "Ledger")])
        kept = [flow for flow in scenario.flows() if flow["shared_service"] == "Backup"]
        self.assertEqual(len(kept), 2)
        # What is recorded of Payments is recorded of it whoever the other end
        # is; only the connection that was seen is counted apart.
        payments = scenario.coverage()["Payments"]
        self.assertEqual(payments["recorded_status"], views.FOUND)
        self.assertEqual(payments["recorded_flows"], 1)
        self.assertEqual(payments["shared_service_connections"], 1)
        self.assertEqual(payments["observed_connections"], 4)

    def test_a_dependency_on_a_shared_application_is_still_a_dependency_of_the_other(self) -> None:
        shared = dataclasses.replace(
            flow_rules.load_rules(),
            shared_services=(flow_rules.SharedService("Backup", (), (records.LEDGER.lower(),)),),
        )
        scenario = rebuilt(FlowScenario().load(records.estate()), shared)
        self.assertNotIn(("Payments", "Ledger"), scenario.pairs())
        # The CMDB says Payments depends on Ledger: that is counted for Payments.
        self.assertEqual(scenario.coverage()["Payments"]["recorded_dependencies"], 1)

    def test_lineage_to_a_shared_application_is_still_lineage_of_the_other(self) -> None:
        shared = dataclasses.replace(
            flow_rules.load_rules(),
            shared_services=(flow_rules.SharedService("Backup", (), (records.ORDERS.lower(),)),),
        )
        loaded = FlowScenario().load(
            {
                "ServiceNow": pay_and_orders(),
                "Databricks": [
                    records.schema(
                        "dbx-raw", "raw", feeds=["dbx-curated"], dog_tag_apm=records.PAYMENTS
                    ),
                    records.schema("dbx-curated", "curated", dog_tag_apm=records.ORDERS),
                ],
            }
        )
        scenario = rebuilt(loaded, shared)
        self.assertEqual(scenario.pairs(), {})
        payments = scenario.coverage()["Payments"]
        self.assertEqual(payments["lineage_flows"], 1)
        self.assertEqual(payments["recorded_status"], views.FOUND)

    def test_a_sensitivity_a_person_declared_leaves_nothing_to_suggest(self) -> None:
        store = records.element(
            "arch-db", "store-db", kind="Database", data_classification="Restricted"
        )
        scenario = FlowScenario().load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-gw",
                        "Gateway",
                        relationships=[("arch-db", "Flows To")],
                        flows=[declared("arch-db", sensitivity="INTERNAL")],
                    ),
                    records.element("arch-job", "Job", relationships=[("arch-db", "Flows To")]),
                    store,
                ]
            }
        )
        stated = one(scenario.flows(), from_enterprise_entity_id="Gateway")
        self.assertEqual(stated["flow_sensitivity"], "INTERNAL")
        self.assertIsNone(stated["suggested_sensitivity"])
        self.assertIsNone(stated["suggestion_basis"])
        # The same store, reached by a flow that states nothing: a suggestion.
        silent = one(scenario.flows(), from_enterprise_entity_id="Job")
        self.assertEqual(silent["flow_sensitivity"], NOT_REPORTED)
        self.assertEqual(silent["suggested_sensitivity"], "may carry RESTRICTED data")

    def test_a_default_suggests_nothing_even_where_the_rules_name_its_value(self) -> None:
        shipped = flow_rules.load_rules()
        widened = dataclasses.replace(
            shipped, sensitivities=(*shipped.sensitivities, "UNCLASSIFIED")
        )
        scenario = rebuilt(FlowScenario().load(records.estate()), widened)
        reached = one(scenario.flows(), destination_address=records.GATEWAY_ADDRESS)
        self.assertEqual(reached["to_enterprise_entity_id"], "edge-gateway")
        self.assertIsNone(reached["suggested_sensitivity"])
        self.assertIsNone(reached["suggestion_basis"])

    def test_a_machine_that_calls_itself_is_no_flow(self) -> None:
        scenario = FlowScenario().load(
            {
                "VMware": [
                    records.machine(
                        "vm-self",
                        "self-01",
                        **records.analysed(
                            [records.call("10.0.0.30", "8080", "vm-self", "self-01")]
                        ),
                    )
                ]
            }
        )
        self.assertEqual(scenario.flows(), [])


def pay_and_orders(**payments: Any) -> List[ResourceNode]:
    return [
        records.application("pay", records.PAYMENTS, "Payments", **payments),
        records.application("ord", records.ORDERS, "Orders"),
    ]


class TestWhatWasSeenIsNotMoreThanItIs(unittest.TestCase):
    def test_a_recorded_flow_seen_only_on_a_shared_service_s_ports_says_so(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": pay_and_orders(
                    cmdb_relationships=[["servicenow-ord", "RECEIVES_DATA_FROM"]]
                ),
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        **records.analysed(
                            [records.call("10.0.0.9", "389, 636", "vm-ord", "ord-db-01")]
                        ),
                    ),
                    records.machine(
                        "vm-ord", "ord-db-01", dog_tag_apm=records.ORDERS, **records.not_analysed()
                    ),
                ],
            }
        )
        for pair in scenario.pairs().values():
            # A directory lookup shows the two talk, not that the flow runs.
            self.assertEqual(pair["comparison"], views.RECORDED_SHARED_ONLY)
            self.assertEqual((pair["recorded_flows"], pair["observed_connections"]), (1, 0), pair)
            self.assertEqual(pair["shared_service_connections"], 1)
        self.assertEqual(len(scenario.pairs()), 2)

    def test_a_pair_only_a_shared_service_ties_together_is_no_pair(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": pay_and_orders(),
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        **records.analysed([records.call("10.0.0.9", "53", "vm-ord", "ord-01")]),
                    ),
                    records.machine(
                        "vm-ord", "ord-01", dog_tag_apm=records.ORDERS, **records.not_analysed()
                    ),
                ],
            }
        )
        self.assertEqual(scenario.pairs(), {})
        self.assertEqual(scenario.coverage()["Payments"]["shared_service_connections"], 1)
        self.assertEqual(scenario.coverage()["Payments"]["observed_connections"], 0)

    def test_a_connection_to_a_server_of_two_applications_is_one_connection(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(),
                    records.application("led", records.LEDGER, "Ledger"),
                ],
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        **records.analysed([records.call("10.0.0.8", "5432", "vm-two", "two-01")]),
                    ),
                    records.machine(
                        "vm-two",
                        "two-01",
                        dog_tag_apm=records.ORDERS,
                        dog_tag_apm_all=[records.ORDERS, records.LEDGER],
                        **records.not_analysed(),
                    ),
                ],
            }
        )
        rows = scenario.flows()
        # The end reached is tied to two applications: a row for each, none certain.
        self.assertEqual(
            sorted(row["to_application_enterprise_entity_id"] for row in rows),
            ["Ledger", "Orders"],
        )
        self.assertEqual({row["application_attribution"] for row in rows}, {views.AMBIGUOUS})
        coverage = scenario.coverage()
        # Two rows of the detail, one connection the machine made.
        self.assertEqual(coverage["Payments"]["observed_connections"], 1)
        self.assertEqual(coverage["Orders"]["observed_connections"], 1)
        pairs = scenario.pairs()
        self.assertEqual(pairs[("Payments", "Orders")]["ambiguous_attribution"], views.YES)

    def test_a_shared_service_row_says_nothing_of_how_certain_a_pair_is(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(cmdb_relationships=[["servicenow-ord", "RECEIVES_DATA_FROM"]]),
                    records.application("led", records.LEDGER, "Ledger"),
                ],
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        # A name lookup on a server Orders and Ledger share.
                        **records.analysed([records.call("10.0.0.8", "53", "vm-two", "two-01")]),
                    ),
                    records.machine(
                        "vm-two",
                        "two-01",
                        dog_tag_apm=records.ORDERS,
                        dog_tag_apm_all=[records.ORDERS, records.LEDGER],
                        **records.not_analysed(),
                    ),
                ],
            }
        )
        pair = scenario.pairs()[("Payments", "Orders")]
        self.assertEqual(pair["comparison"], views.RECORDED_SHARED_ONLY)
        self.assertEqual(pair["shared_service_connections"], 1)
        # The recorded flow is between the two applications themselves: the
        # lookup, which is in no count of the pair, does not make it uncertain.
        self.assertEqual(pair["ambiguous_attribution"], views.NO)
        # Ledger is tied to Payments by the lookup alone, which is no pair.
        self.assertNotIn(("Payments", "Ledger"), scenario.pairs())

    def test_one_certain_row_does_not_make_a_pair_certain(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(cmdb_relationships=[["servicenow-ord", "DEPENDS_ON"]]),
                    records.application("led", records.LEDGER, "Ledger"),
                ],
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        **records.analysed([records.call("10.0.0.8", "5432", "vm-two", "two-01")]),
                    ),
                    records.machine(
                        "vm-two",
                        "two-01",
                        dog_tag_apm=records.ORDERS,
                        dog_tag_apm_all=[records.ORDERS, records.LEDGER],
                        **records.not_analysed(),
                    ),
                ],
            }
        )
        pair = scenario.pairs()[("Payments", "Orders")]
        self.assertEqual((pair["recorded_dependencies"], pair["observed_connections"]), (1, 1))
        self.assertEqual(pair["ambiguous_attribution"], views.YES)
        self.assertEqual(pair["inherited_attribution"], views.NO)

    def test_the_boards_example_tells_what_was_observed_and_is_recorded_nowhere(self) -> None:
        def seen(name: str, key: str, *calls: str) -> ResourceNode:
            hosts = [records.call("10.0.0.8", "5432", f"vm-{to}", f"{to}-01") for to in calls]
            return records.machine(
                f"vm-{name}", f"{name}-01", dog_tag_apm=key, **records.analysed(hosts)
            )

        def unseen(name: str, key: str) -> ResourceNode:
            return records.machine(
                f"vm-{name}", f"{name}-01", dog_tag_apm=key, **records.not_analysed()
            )

        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(cmdb_relationships=[["servicenow-ord", "DEPENDS_ON"]]),
                    records.application("led", records.LEDGER, "Ledger"),
                    records.application("quiet", "APM00904", "Quiet"),
                    records.application("half", "APM00905", "Half"),
                    records.application("away", "APM00906", "Away"),
                    records.application("silent", "APM00907", "Silent"),
                    records.application(
                        "feed",
                        "APM00908",
                        "Feed",
                        cmdb_relationships=[["servicenow-led", "RECEIVES_DATA_FROM"]],
                    ),
                ],
                "VMware": [
                    seen("web", records.PAYMENTS, "ord", "led"),
                    unseen("ord", records.ORDERS),
                    unseen("led", records.LEDGER),
                    seen("quiet", "APM00904"),
                    seen("feed", "APM00908", "led"),
                    seen("half", "APM00905"),
                    unseen("rest", "APM00905"),
                    unseen("silent", "APM00907"),
                ],
            }
        )
        pairs = scenario.pairs()
        self.assertEqual(
            {pairs[("Payments", to)]["comparison"] for to in ("Orders", "Ledger")},
            {views.OBSERVED_ONLY},
        )
        (sql,) = (
            example["sql"][0]
            for example in genie_space(PERSONA_ARB, "arch", SCHEMAS, "inventory")["instructions"][
                "example_question_sqls"
            ]
            if example["question"][0].startswith("Which connections between applications")
        )
        example = quoted("arch", SCHEMAS.gold, "an_example")
        scenario.warehouse.views[example] = sql
        told = scenario.warehouse.view_rows(example)
        self.assertEqual(pairs[("Feed", "Ledger")]["comparison"], views.RECORDED_AND_OBSERVED)
        # The CMDB holds that Payments depends on Orders, and that Ledger feeds
        # Feed: both are recorded.
        self.assertEqual(
            {
                (row["application"], row["connected_to"], row["observed_connections"])
                for row in told
                if row["connected_to"]
            },
            {("Payments", "Ledger", 1), ("Ledger", "Payments", 1)},
        )
        self.assertEqual(
            {row["application"]: row["looked_for"] for row in told},
            {
                "Payments": "Yes",
                "Quiet": "Yes",
                "Feed": "Yes",
                "Half": "In part",
                # Called by Payments, and not analysed themselves.
                "Orders": "No: none was analysed",
                "Ledger": "No: none was analysed",
                "Silent": "No: none was analysed",
                "Away": "No: nothing was read",
            },
        )
        # Nothing seen is nothing seen in so many days.
        (quiet,) = (row for row in told if row["application"] == "Quiet")
        self.assertEqual(quiet["observed_window_days"], VMWARE_WINDOW_DAYS)

    def test_what_stays_inside_one_application_is_no_pair_and_is_counted_once(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                "Databricks": [
                    records.schema(
                        "dbx-raw", "raw", feeds=["dbx-curated"], dog_tag_apm=records.PAYMENTS
                    ),
                    records.schema("dbx-curated", "curated", dog_tag_apm=records.PAYMENTS),
                ],
            }
        )
        self.assertEqual(len(scenario.flows()), 1)
        self.assertEqual(scenario.pairs(), {})
        self.assertEqual(scenario.coverage()["Payments"]["lineage_flows"], 1)


class TestAddresses(unittest.TestCase):
    def reached(self, held: Sequence[ResourceNode], called: str) -> Row:
        scenario = FlowScenario().load(
            {
                "ServiceNow": list(held),
                "VMware": [
                    records.machine(
                        "vm-web", "web-01", **records.analysed([records.call(called, "443")])
                    )
                ],
            }
        )
        return one(scenario.flows())

    def test_one_address_written_two_ways_is_one_address(self) -> None:
        for held, called in (
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:DB8::1"),
            ("010.001.001.001", "10.1.1.1"),
            ("  10.3.3.3 ", "10.3.3.3"),
            # A zone is compared in lower case, as the address is.
            ("FE80::1%Eth0", "fe80::1%eth0"),
            # An address that maps an IPv4 one has one writing, whoever wrote it.
            ("::FFFF:A01:101", "::ffff:10.1.1.1"),
            ("::ffff:10.1.1.2", "::ffff:10.1.1.2"),
        ):
            row = self.reached(
                [records.snow("a", "cmdb_ci_server", "held", ip_address=held)], called
            )
            self.assertEqual(row["to_identified_by"], views.BY_ADDRESS, held)
            self.assertEqual(row["to_enterprise_entity_id"], "held", held)

    def test_a_call_kept_before_the_one_writing_is_compared_in_lower_case(self) -> None:
        kept = {**records.call("2001:db8::7", "443"), "destination_address": "2001:DB8::7"}
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.snow("a", "cmdb_ci_server", "held", ip_address="2001:db8::7")
                ],
                "VMware": [records.machine("vm-web", "web-01", **records.analysed([kept]))],
            }
        )
        row = one(scenario.flows())
        self.assertEqual(row["destination_address"], "2001:DB8::7")
        self.assertEqual(row["to_identified_by"], views.BY_ADDRESS)

    def test_a_record_staged_before_the_one_writing_is_compared_in_lower_case(self) -> None:
        old = records.snow("a", "cmdb_ci_server", "held", canonical=False, ip_address="2001:DB8::1")
        self.assertNotIn(flow_rules.CMDB_CANONICAL_ADDRESS_FIELD, old.extra_fields)
        self.assertEqual(self.reached([old], "2001:db8::1")["to_identified_by"], views.BY_ADDRESS)

    def test_a_zone_kept_before_the_one_writing_is_compared_in_lower_case(self) -> None:
        kept = {**records.call("fe80::1%eth0", "443"), "destination_address": "FE80::1%Eth0"}
        old = records.snow(
            "a", "cmdb_ci_server", "held", canonical=False, ip_address="fe80::1%ETH0"
        )
        scenario = FlowScenario().load(
            {
                "ServiceNow": [old],
                "VMware": [records.machine("vm-web", "web-01", **records.analysed([kept]))],
            }
        )
        self.assertEqual(one(scenario.flows())["to_identified_by"], views.BY_ADDRESS)

    def test_two_records_that_hold_one_address_in_two_writings_name_neither(self) -> None:
        held = [
            records.snow("a", "cmdb_ci_server", "upper", ip_address="2001:DB8::1"),
            records.snow("b", "cmdb_ci_server", "long", ip_address="2001:0db8::0001"),
        ]
        row = self.reached(held, "2001:db8::1")
        self.assertEqual(row["to_identified_by"], views.UNIDENTIFIED)
        self.assertIsNone(row["to_enterprise_entity_id"])

    def test_a_list_of_addresses_names_no_record(self) -> None:
        held = [records.snow("a", "cmdb_ci_server", "multi", ip_address="10.2.2.2, 10.2.2.3")]
        self.assertEqual(self.reached(held, "10.2.2.2")["to_identified_by"], views.UNIDENTIFIED)


class TestLifting(unittest.TestCase):
    """Which application an end is tied to, and how that is known."""

    scenario: ClassVar[FlowScenario]
    flows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    # Payments runs on a host, which contains a guest; it is also
                    # linked to another application, Orders, which contains a part.
                    records.application(
                        "pay",
                        records.PAYMENTS,
                        "Payments",
                        cmdb_relationships=[
                            ["servicenow-host", "RUNS_ON"],
                            ["servicenow-ord", "RUNS_ON"],
                            ["servicenow-led", "RECEIVES_DATA_FROM"],
                        ],
                    ),
                    records.application(
                        "ord",
                        records.ORDERS,
                        "Orders",
                        cmdb_relationships=[["servicenow-part", "CONTAINS"]],
                    ),
                    records.application("led", records.LEDGER, "Ledger"),
                    records.snow(
                        "host",
                        "cmdb_ci_server",
                        "host-01",
                        cmdb_relationships=[
                            ["servicenow-guest", "CONTAINS"],
                            ["servicenow-led", "CONTAINS"],
                        ],
                    ),
                    records.snow("guest", "cmdb_ci_server", "guest-01"),
                    records.snow("part", "cmdb_ci_server", "part-01"),
                    # A server something that is no application runs on.
                    records.snow(
                        "tool",
                        "cmdb_ci_service_auto",
                        "tool",
                        cmdb_relationships=[["servicenow-lone", "RUNS_ON"]],
                    ),
                    records.snow("lone", "cmdb_ci_server", "lone-01"),
                    # What sends to each of them.
                    records.snow(
                        "feed",
                        "cmdb_ci_server",
                        "feed-01",
                        cmdb_relationships=[
                            [f"servicenow-{name}", "EXCHANGES_DATA_WITH"]
                            for name in ("host", "guest", "ord", "part", "led", "lone")
                        ],
                    ),
                ]
            }
        )
        cls.flows = cls.scenario.flows()

    def to(self, name: str) -> Row:
        return one(self.flows, from_enterprise_entity_id="feed-01", to_enterprise_entity_id=name)

    def test_what_a_source_links_to_an_application_is_its_own(self) -> None:
        row = self.to("host-01")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Payments")
        # The other end has no application.
        self.assertEqual(row["application_attribution"], views.NOT_ATTRIBUTED)
        self.assertIsNone(row["from_application_enterprise_entity_id"])

    def test_what_its_parent_is_linked_to_is_inherited_and_says_so(self) -> None:
        guest = [flow for flow in self.flows if flow["to_enterprise_entity_id"] == "guest-01"]
        self.assertEqual(
            [row["to_application_enterprise_entity_id"] for row in guest], ["Payments"]
        )
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(
                        "pay",
                        records.PAYMENTS,
                        "Payments",
                        cmdb_relationships=[["servicenow-host", "RUNS_ON"]],
                    ),
                    records.application(
                        "ord",
                        records.ORDERS,
                        "Orders",
                        cmdb_relationships=[["servicenow-guest", "RECEIVES_DATA_FROM"]],
                    ),
                    records.snow(
                        "host",
                        "cmdb_ci_server",
                        "host-01",
                        cmdb_relationships=[["servicenow-guest", "CONTAINS"]],
                    ),
                    records.snow("guest", "cmdb_ci_server", "guest-01"),
                ]
            }
        )
        row = one(scenario.flows())
        self.assertEqual(row["from_application_enterprise_entity_id"], "Payments")
        # No source states the guest is of Payments: its host is.
        self.assertEqual(row["application_attribution"], views.INHERITED)
        pair = scenario.pairs()[("Orders", "Payments")]
        self.assertEqual(pair["inherited_attribution"], views.YES)
        self.assertEqual(pair["ambiguous_attribution"], views.NO)

    def test_what_a_source_links_as_well_as_its_parent_is_not_inherited(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    # Payments runs on the host and, as the CMDB says itself, on
                    # the guest the host contains.
                    records.application(
                        "pay",
                        records.PAYMENTS,
                        "Payments",
                        cmdb_relationships=[
                            ["servicenow-host", "RUNS_ON"],
                            ["servicenow-guest", "RUNS_ON"],
                        ],
                    ),
                    records.application(
                        "ord",
                        records.ORDERS,
                        "Orders",
                        cmdb_relationships=[["servicenow-guest", "RECEIVES_DATA_FROM"]],
                    ),
                    records.snow(
                        "host",
                        "cmdb_ci_server",
                        "host-01",
                        cmdb_relationships=[["servicenow-guest", "CONTAINS"]],
                    ),
                    records.snow("guest", "cmdb_ci_server", "guest-01"),
                ]
            }
        )
        row = one(scenario.flows())
        self.assertEqual(row["from_application_enterprise_entity_id"], "Payments")
        # The nearest tie says how: a source states the guest is of Payments.
        self.assertEqual(row["application_attribution"], views.ATTRIBUTED)
        self.assertEqual(
            scenario.pairs()[("Orders", "Payments")]["inherited_attribution"], views.NO
        )

    def test_an_application_linked_to_another_stays_its_own(self) -> None:
        row = self.to("Orders")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Orders")

    def test_the_part_of_a_linked_application_is_that_application_s_alone(self) -> None:
        row = self.to("part-01")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Orders")

    def test_an_application_inside_a_host_is_not_its_host_s_application(self) -> None:
        row = self.to("Ledger")
        self.assertEqual(row["to_application_enterprise_entity_id"], "Ledger")

    def test_what_no_application_is_linked_to_has_none(self) -> None:
        row = self.to("lone-01")
        self.assertIsNone(row["to_application_enterprise_entity_id"])
        self.assertEqual(row["application_attribution"], views.NOT_ATTRIBUTED)

    def test_an_end_of_more_applications_than_the_limit_is_kept_once_and_counted(self) -> None:
        shared = records.machine(
            "vm-shared",
            "shared-01",
            dog_tag_apm=records.PAYMENTS,
            dog_tag_apm_all=[records.PAYMENTS, records.ORDERS, records.LEDGER],
            **records.analysed([records.call("10.0.0.9", "1433", "vm-ord", "ord-db-01")]),
        )
        loaded = {
            "ServiceNow": [
                *pay_and_orders(),
                records.application("led", records.LEDGER, "Ledger"),
            ],
            "VMware": [
                shared,
                records.machine(
                    "vm-ord", "ord-db-01", dog_tag_apm=records.ORDERS, **records.not_analysed()
                ),
            ],
        }
        # Within the limit: a row for each application of the machine.
        self.assertEqual(len(FlowScenario().load(loaded).flows()), 3)
        capped = dataclasses.replace(flow_rules.load_rules(), max_applications_per_end=2)
        scenario = rebuilt(FlowScenario().load(loaded), capped)
        row = one(scenario.flows())
        self.assertEqual(row["application_attribution"], f"{views.MANY_APPLICATIONS} (3)")
        self.assertIsNone(row["from_application_enterprise_entity_id"])
        self.assertEqual(row["to_application_enterprise_entity_id"], "Orders")
        self.assertEqual(scenario.pairs(), {})
        # At the limit an end is still multiplied, and says only that it is ambiguous.
        at = dataclasses.replace(flow_rules.load_rules(), max_applications_per_end=3)
        rows = rebuilt(FlowScenario().load(loaded), at).flows()
        self.assertEqual(len(rows), 3)
        self.assertEqual({row["application_attribution"] for row in rows}, {views.AMBIGUOUS})


class TestAMachineOfManyApplications(unittest.TestCase):
    """What a machine of more applications than the limit was seen to call is
    in no pair, and is still counted for each of its applications."""

    KEYS: ClassVar[Tuple[str, ...]] = tuple(f"APM0090{place}" for place in range(7))

    def scenario(self, applications: int) -> FlowScenario:
        tagged = {
            "dog_tag_apm": self.KEYS[0],
            "dog_tag_apm_all": list(self.KEYS[:applications]),
        }
        calls = [
            records.call("10.0.0.7", "8080", "vm-other", "other-01"),
            records.call("10.0.0.7", "8443", "vm-other", "other-01"),
        ]
        return FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(f"a{place}", key, f"App{place}")
                    for place, key in enumerate(self.KEYS)
                ],
                "VMware": [
                    records.machine("vm-shared", "shared-01", **tagged, **records.analysed(calls)),
                    records.machine(
                        "vm-other", "other-01", dog_tag_apm=self.KEYS[6], **records.analysed([])
                    ),
                ],
            }
        )

    def test_the_shipped_limit_is_five(self) -> None:
        self.assertEqual(flow_rules.load_rules().max_applications_per_end, 5)

    def test_at_the_limit_each_application_has_its_rows_and_its_count(self) -> None:
        scenario = self.scenario(5)
        rows = scenario.flows()
        self.assertEqual(len(rows), 10)
        self.assertEqual({row["application_attribution"] for row in rows}, {views.AMBIGUOUS})
        coverage = scenario.coverage()
        for place in range(5):
            self.assertEqual(coverage[f"App{place}"]["observed_connections"], 2, place)
            self.assertIn((f"App{place}", "App6"), scenario.pairs())
        self.assertEqual(coverage["App5"]["observed_connections"], 0)
        self.assertEqual(coverage["App5"]["observation_status"], views.NOT_READ)
        self.assertEqual(coverage["App6"]["observed_connections"], 2)

    def test_above_the_limit_no_application_is_said_to_have_no_connection(self) -> None:
        scenario = self.scenario(6)
        rows = scenario.flows()
        # The row is kept once for each call and names no application of the machine.
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(row["application_attribution"], f"{views.MANY_APPLICATIONS} (6)")
            self.assertIsNone(row["from_application_enterprise_entity_id"])
            self.assertEqual(row["to_application_enterprise_entity_id"], "App6")
        self.assertEqual(scenario.pairs(), {})
        coverage = scenario.coverage()
        for place in range(6):
            row = coverage[f"App{place}"]
            self.assertEqual(row["observation_status"], flow_rules.STATE_REPORTED, place)
            self.assertEqual((row["machines"], row["machines_reported"]), (1, 1), place)
            # Reported with no connection would read as none seen: two were.
            self.assertEqual(row["observed_connections"], 2, place)
        # The other end is one application's, and each call is counted once for it.
        self.assertEqual(coverage["App6"]["observed_connections"], 2)

    def test_a_call_to_such_a_machine_is_each_of_its_applications_too(self) -> None:
        keys = list(self.KEYS[:6])
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(f"a{place}", key, f"App{place}")
                    for place, key in enumerate(self.KEYS)
                ],
                "VMware": [
                    records.machine(
                        "vm-caller",
                        "caller-01",
                        dog_tag_apm=self.KEYS[6],
                        **records.analysed(
                            [records.call("10.0.0.8", "8080", "vm-shared", "shared-01")]
                        ),
                    ),
                    records.machine(
                        "vm-shared",
                        "shared-01",
                        dog_tag_apm=keys[0],
                        dog_tag_apm_all=keys,
                        **records.analysed([]),
                    ),
                ],
            }
        )
        row = one(scenario.flows())
        self.assertEqual(row["from_application_enterprise_entity_id"], "App6")
        self.assertIsNone(row["to_application_enterprise_entity_id"])
        coverage = scenario.coverage()
        for place in range(7):
            self.assertEqual(coverage[f"App{place}"]["observed_connections"], 1, place)

    def test_a_recorded_flow_of_such_an_entity_is_each_application_s_too(self) -> None:
        keys = list(self.KEYS[:6])
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(f"a{place}", key, f"App{place}")
                    for place, key in enumerate(self.KEYS)
                ],
                "ArchitectureAsCode": [
                    records.element(
                        "arch-hub",
                        "Hub",
                        dog_tag_apm=keys[0],
                        dog_tag_apm_all=keys,
                        relationships=[("arch-far", "Flows To")],
                    ),
                    records.element("arch-far", "Far", dog_tag_apm=self.KEYS[6]),
                ],
            }
        )
        self.assertEqual(scenario.pairs(), {})
        coverage = scenario.coverage()
        for place in range(7):
            row = coverage[f"App{place}"]
            self.assertEqual(row["recorded_flows"], 1, place)
            self.assertEqual(row["recorded_status"], views.FOUND, place)


class TestWhatAFileDeclares(unittest.TestCase):
    def flows_of(self, *flows: Dict[str, str], kinds: Sequence[str] = ("Flows To",)) -> List[Row]:
        scenario = FlowScenario().load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-a",
                        "A",
                        relationships=[("arch-b", kind) for kind in kinds],
                        flows=list(flows),
                    ),
                    records.element("arch-b", "B"),
                ]
            }
        )
        return scenario.flows()

    def test_two_declarations_of_one_relationship_are_never_mixed(self) -> None:
        rows = self.flows_of(
            declared("arch-b", data="Zeta feed", sensitivity="SECRET", purpose="one"),
            declared("arch-b", data="Alpha feed", sensitivity="CONFIDENTIAL", protocol="SFTP"),
        )
        self.assertEqual(
            sorted(
                (
                    row["data_exchanged"],
                    row["flow_sensitivity"],
                    row["flow_purpose"],
                    row["flow_protocol"],
                )
                for row in rows
            ),
            [
                ("Alpha feed", "CONFIDENTIAL", NOT_REPORTED, "SFTP"),
                ("Zeta feed", "SECRET", "one", NOT_REPORTED),
            ],
        )

    def test_a_declaration_is_of_the_type_it_names_alone(self) -> None:
        scenario = FlowScenario().load(
            {
                "ArchitectureAsCode": [
                    records.element(
                        "arch-a",
                        "A",
                        # Two relationships to one target; the file declares a
                        # flow on one of them.
                        relationships=[("arch-b", "Flows To"), ("arch-b", "DEPENDS_ON")],
                        flows=[declared("arch-b", data="Orders")],
                    ),
                    records.element("arch-b", "B"),
                ]
            }
        )
        rows = {row["relationship_type"]: row for row in scenario.flows()}
        self.assertEqual(sorted(rows), ["DEPENDS_ON", "Flows To"])
        self.assertEqual(
            (rows["Flows To"]["evidence_grade"], rows["Flows To"]["data_exchanged"]),
            (RECORDED, "Orders"),
        )
        self.assertEqual(
            (rows["DEPENDS_ON"]["evidence_grade"], rows["DEPENDS_ON"]["data_exchanged"]),
            (DEPENDENCY, NOT_REPORTED),
        )

    def test_the_same_declaration_twice_is_one_row(self) -> None:
        same = declared("arch-b", data="Feed")
        self.assertEqual(len(self.flows_of(same, dict(same))), 1)

    def test_a_declared_flow_is_recorded_whatever_the_type_of_its_relationship(self) -> None:
        for kind in ("DEPENDS_ON", "CONNECTS_TO", FEEDS, CONNECTS):
            row = one(
                self.flows_of(
                    declared("arch-b", kind, data="Ledger entries", sensitivity="SECRET"),
                    kinds=(kind,),
                )
            )
            self.assertEqual(row["evidence_grade"], RECORDED, kind)
            self.assertEqual(row["basis"], flow_rules.BASIS_DECLARED, kind)
            self.assertEqual(row["relationship_type"], kind)
            self.assertEqual(
                (row["data_exchanged"], row["flow_sensitivity"]), ("Ledger entries", "SECRET")
            )
            # A type that states no direction runs the way the relationship points.
            self.assertEqual(row["data_direction"], views.DIRECTION_FROM_TO, kind)
            self.assertEqual(ends(row), ("A", "B"), kind)

    def test_a_dependency_no_file_declares_a_flow_on_stays_a_dependency(self) -> None:
        row = one(self.flows_of(kinds=("DEPENDS_ON",)))
        self.assertEqual(row["evidence_grade"], DEPENDENCY)
        self.assertEqual(row["data_direction"], NOT_REPORTED)
        self.assertEqual(row["data_exchanged"], NOT_REPORTED)

    def test_a_type_that_starts_at_its_target_keeps_its_start_when_declared(self) -> None:
        row = one(
            self.flows_of(
                declared("arch-b", "RECEIVES_DATA_FROM", data="Orders"),
                kinds=("RECEIVES_DATA_FROM",),
            )
        )
        self.assertEqual(ends(row), ("B", "A"))
        self.assertEqual(row["data_direction"], views.DIRECTION_FROM_TO)
        both = one(
            self.flows_of(
                declared("arch-b", "EXCHANGES_DATA_WITH", data="Orders"),
                kinds=("EXCHANGES_DATA_WITH",),
            )
        )
        self.assertEqual(both["data_direction"], views.DIRECTION_BOTH_WAYS)

    def test_a_stated_direction_decides_the_ends_and_the_way(self) -> None:
        cases = {
            flow_rules.FLOW_FROM_TO: (("A", "B"), views.DIRECTION_FROM_TO),
            flow_rules.FLOW_TO_FROM: (("B", "A"), views.DIRECTION_FROM_TO),
            flow_rules.FLOW_BOTH: (("A", "B"), views.DIRECTION_BOTH_WAYS),
        }
        for kind in ("Flows To", "RECEIVES_DATA_FROM", "DEPENDS_ON"):
            for stated, (expected, way) in cases.items():
                row = one(
                    self.flows_of(
                        declared("arch-b", kind, data="d", direction=stated), kinds=(kind,)
                    )
                )
                self.assertEqual(
                    (ends(row), row["data_direction"]), (expected, way), (kind, stated)
                )
        # A direction outside the vocabulary is none: the type decides.
        row = one(self.flows_of(declared("arch-b", data="d", direction="sideways")))
        self.assertEqual((ends(row), row["data_direction"]), (("A", "B"), views.DIRECTION_FROM_TO))

    def test_a_protocol_is_one_of_the_closed_list_or_another(self) -> None:
        cases = {
            "https": ("HTTPS", "https"),
            "mTLS": ("mTLS", "mTLS"),
            "Carrier pigeon": (flow_rules.OTHER_PROTOCOL, "Carrier pigeon"),
        }
        for written, expected in cases.items():
            row = one(self.flows_of(declared("arch-b", data="d", protocol=written)))
            self.assertEqual((row["flow_protocol"], row["flow_protocol_declared"]), expected)
        row = one(self.flows_of(declared("arch-b", data="d")))
        self.assertEqual(
            (row["flow_protocol"], row["flow_protocol_declared"]), (NOT_REPORTED, None)
        )
        none = dataclasses.replace(flow_rules.load_rules(), protocols=())
        body = views.view_bodies("arch", SCHEMAS, none)[views.VIEW_DATA_FLOWS_CURRENT]
        self.assertNotIn("WHEN 'https'", body)
        self.assertIn(f"THEN '{flow_rules.OTHER_PROTOCOL}' END", body)


class TestWhatWasLookedFor(unittest.TestCase):
    def test_a_source_that_recorded_none_is_told_from_one_that_did_not_read(self) -> None:
        def asset_of(key: str, state: Optional[str]) -> ResourceNode:
            fields: Dict[str, Any] = {"dog_tag_apm": key}
            if state is not None:
                fields["collibra_flows"] = state
            return ResourceNode(
                id=f"collibra-{key}",
                name=f"table of {key}",
                depth=2,
                source="Collibra",
                resource_type="CollibraTable",
                extra_fields=fields,
            )

        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(),
                    records.application("led", records.LEDGER, "Ledger"),
                    records.application("gen", "APM00774", "General", **records.flows_read(False)),
                ],
                "Collibra": [
                    asset_of(records.PAYMENTS, "None found"),
                    asset_of(records.ORDERS, "Not reported: its flows join no two tables"),
                    asset_of(records.LEDGER, "Not read: no relation type is configured"),
                ],
            }
        )
        coverage = scenario.coverage()
        self.assertEqual(
            {name: row["recorded_status"] for name, row in coverage.items()},
            {
                "Payments": views.NONE_FOUND,
                "Orders": NOT_REPORTED,
                "Ledger": views.NOT_READ,
                "General": views.NONE_FOUND,
            },
        )
        self.assertEqual(
            {name: row["flow_sources_read"] for name, row in coverage.items()},
            {
                "Payments": "Collibra",
                "Orders": "Collibra",
                "Ledger": views.NO_SOURCE,
                "General": "ServiceNow",
            },
        )

    def lineage(
        self, *states: Tuple[str, Optional[str]], **more: Sequence[object]
    ) -> Dict[str, Row]:
        """The coverage of applications App0, App1 and so on, each with one
        lakehouse schema whose lineage status is the state given; ``None``
        for a schema that says nothing."""
        keys = [f"APM0080{place}" for place in range(len(states))]
        loaded: Dict[str, Sequence[object]] = {
            "ServiceNow": [
                records.application(f"a{place}", key, f"App{place}")
                for place, key in enumerate(keys)
            ],
            "Databricks": [
                records.schema(
                    f"dbx-{place}",
                    f"schema-{place}",
                    dog_tag_apm=keys[place],
                    **({} if state is None else {source_field: state}),
                )
                for place, (source_field, state) in enumerate(states)
            ],
            **more,
        }
        return FlowScenario().load(loaded).coverage()

    def test_only_a_word_that_says_the_flows_were_read_is_a_finding_of_none(self) -> None:
        field = "data_lineage_status"
        cases: Tuple[Tuple[Optional[str], str, str], ...] = (
            (lineage_model.READ, views.NONE_FOUND, "Databricks"),
            (flow_rules.STATE_REPORTED, views.NONE_FOUND, "Databricks"),
            (flow_rules.STATE_FOUND, views.NONE_FOUND, "Databricks"),
            (flow_rules.STATE_NONE_FOUND, views.NONE_FOUND, "Databricks"),
            (lineage_model.PARTLY_READ, views.PARTLY_READ, "Databricks (partly)"),
            (lineage_model.NOT_REPORTED, NOT_REPORTED, "Databricks"),
            ("Not reported: nothing of a configured type", NOT_REPORTED, "Databricks"),
            ("Not read: the read was cut", views.NOT_READ, views.NO_SOURCE),
            (flow_rules.STATE_NOT_READ, views.NOT_READ, views.NO_SOURCE),
            (None, views.NOT_READ, views.NO_SOURCE),
            # A word the list does not know is never taken for a read.
            ("Mostly read", views.NOT_READ, views.NO_SOURCE),
            ("read", views.NOT_READ, views.NO_SOURCE),
            ("Read whole", views.NOT_READ, views.NO_SOURCE),
            ("Partly read, mostly", views.NOT_READ, views.NO_SOURCE),
            ("Not reportedly", views.NOT_READ, views.NO_SOURCE),
        )
        coverage = self.lineage(*((field, state) for state, _, _ in cases))
        for place, (state, status, sources) in enumerate(cases):
            row = coverage[f"App{place}"]
            self.assertEqual(row["recorded_status"], status, state)
            self.assertEqual(row["flow_sources_read"], sources, state)
            self.assertEqual(row["recorded_flows"] + row["lineage_flows"], 0, state)

    def test_every_word_a_source_writes_is_one_the_ranking_knows(self) -> None:
        self.assertEqual(
            flow_rules.READ_STATES,
            (
                flow_rules.STATE_REPORTED,
                flow_rules.STATE_FOUND,
                flow_rules.STATE_NONE_FOUND,
                flow_rules.STATE_READ,
            ),
        )
        self.assertEqual(views.PARTLY_READ, "Partly read")
        written = {
            *collibra_rules.STATES,
            lineage_model.READ,
            lineage_model.PARTLY_READ,
            lineage_model.NOT_REPORTED,
            messaging_model.READ,
            messaging_model.PARTLY_READ,
            messaging_model.NOT_REPORTED,
            flow_rules.STATE_FOUND,
            flow_rules.STATE_NONE_FOUND,
        }
        for state in written:
            self.assertTrue(
                state in flow_rules.READ_STATES
                or state == flow_rules.STATE_PARTLY_READ
                or state == NOT_REPORTED
                or state.startswith((f"{NOT_REPORTED}: ", f"{flow_rules.STATE_NOT_READ}: ")),
                state,
            )

    def test_a_part_read_beside_a_whole_read_is_said_beside_the_source(self) -> None:
        coverage = self.lineage(
            ("data_lineage_status", lineage_model.PARTLY_READ),
            ("data_lineage_status", lineage_model.PARTLY_READ),
            ArchitectureAsCode=[records.element("arch-a", "A", dog_tag_apm="APM00800")],
        )
        # Another source read the application whole: none found, and the part says so.
        self.assertEqual(coverage["App0"]["recorded_status"], views.NONE_FOUND)
        self.assertEqual(
            coverage["App0"]["flow_sources_read"], "ArchitectureAsCode, Databricks (partly)"
        )
        self.assertEqual(coverage["App1"]["recorded_status"], views.PARTLY_READ)

    def test_a_part_read_says_more_than_a_source_with_nothing_to_report(self) -> None:
        unreported = ResourceNode(
            id="collibra-1",
            name="table",
            depth=2,
            source="Collibra",
            resource_type="CollibraTable",
            extra_fields={
                "dog_tag_apm": "APM00800",
                "collibra_flows": collibra_rules.NOT_REPORTED_NO_TYPE,
            },
        )
        coverage = self.lineage(
            ("data_lineage_status", lineage_model.PARTLY_READ), Collibra=[unreported]
        )
        self.assertEqual(coverage["App0"]["recorded_status"], views.PARTLY_READ)
        self.assertEqual(coverage["App0"]["flow_sources_read"], "Collibra, Databricks (partly)")

    def test_a_flow_found_in_a_part_read_is_found(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": pay_and_orders(),
                "Databricks": [
                    records.schema(
                        "dbx-pay",
                        "pay",
                        feeds=["dbx-ord"],
                        dog_tag_apm=records.PAYMENTS,
                        data_lineage_status=lineage_model.PARTLY_READ,
                    ),
                    records.schema("dbx-ord", "ord", dog_tag_apm=records.ORDERS),
                ],
            }
        )
        coverage = scenario.coverage()
        self.assertEqual(coverage["Payments"]["recorded_status"], views.FOUND)
        self.assertEqual(coverage["Payments"]["flow_sources_read"], "Databricks (partly)")
        self.assertEqual(coverage["Orders"]["recorded_status"], views.FOUND)

    def test_a_channel_that_was_read_and_delivers_nowhere_is_a_finding_of_none(self) -> None:
        def queue(record: str, key: str, state: Optional[str]) -> ResourceNode:
            fields: Dict[str, Any] = {"dog_tag_apm": key}
            if state is not None:
                fields[messaging_model.READ_STATUS_FIELD] = state
            return ResourceNode(
                id=record,
                name=record,
                depth=2,
                source="AWS",
                resource_type="AWS::SQS::Queue",
                extra_fields=fields,
            )

        self.assertEqual(
            {
                stated.source: stated.state_field
                for stated in flow_rules.load_rules().recording_sources
                if stated.source in messaging_model.MESSAGING_SOURCES
            },
            dict.fromkeys(messaging_model.MESSAGING_SOURCES, messaging_model.READ_STATUS_FIELD),
        )
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(),
                    records.application("led", records.LEDGER, "Ledger"),
                ],
                "AWS": [
                    queue("aws-q-pay", records.PAYMENTS, messaging_model.READ),
                    queue("aws-q-ord", records.ORDERS, messaging_model.PARTLY_READ),
                    # A resource that is no channel says nothing of flows.
                    queue("aws-i-led", records.LEDGER, None),
                ],
            }
        )
        coverage = scenario.coverage()
        self.assertEqual(
            {
                name: (row["recorded_status"], row["flow_sources_read"])
                for name, row in coverage.items()
            },
            {
                "Payments": (views.NONE_FOUND, "AWS"),
                "Orders": (views.PARTLY_READ, "AWS (partly)"),
                "Ledger": (views.NOT_READ, views.NO_SOURCE),
            },
        )

    def test_an_architecture_file_that_declares_none_was_read(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                "ArchitectureAsCode": [
                    records.element("arch-a", "A", dog_tag_apm=records.PAYMENTS),
                ],
            }
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual(payments["recorded_status"], views.NONE_FOUND)
        self.assertEqual(payments["flow_sources_read"], "ArchitectureAsCode")

    def test_no_source_that_records_flows_is_no_finding_of_none(self) -> None:
        scenario = FlowScenario().load(
            {"ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")]}
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual(payments["recorded_status"], views.NOT_READ)
        self.assertEqual(payments["observation_status"], views.NOT_READ)
        self.assertEqual(payments["flow_sources_read"], views.NO_SOURCE)

    def test_one_analysed_machine_does_not_speak_for_the_hosts_nothing_observes(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    records.application(
                        "pay",
                        records.PAYMENTS,
                        "Payments",
                        cmdb_relationships=[
                            [f"servicenow-cloud-{number}", "RUNS_ON"] for number in range(3)
                        ],
                    ),
                    *(
                        records.snow(f"cloud-{number}", "cmdb_ci_vm_instance", f"cloud-{number}")
                        for number in range(3)
                    ),
                ],
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        **records.analysed([]),
                    )
                ],
            }
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual((payments["machines"], payments["machines_reported"]), (1, 1))
        self.assertEqual(payments["hosts_not_observed"], 3)
        self.assertEqual(payments["observation_status"], views.PARTLY_REPORTED)

    def test_one_analysed_machine_does_not_speak_for_one_that_was_not(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                "VMware": [
                    records.machine(
                        "vm-web", "pay-web-01", dog_tag_apm=records.PAYMENTS, **records.analysed([])
                    ),
                    records.machine(
                        "vm-db", "pay-db-01", dog_tag_apm=records.PAYMENTS, **records.not_analysed()
                    ),
                ],
            }
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual((payments["machines"], payments["machines_reported"]), (2, 1))
        self.assertEqual(payments["hosts_not_observed"], 0)
        self.assertEqual(payments["observation_status"], views.PARTLY_REPORTED)

    def test_a_machine_whose_record_says_neither_was_not_read(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                "VMware": [
                    records.machine(
                        "vm-web",
                        "pay-web-01",
                        dog_tag_apm=records.PAYMENTS,
                        vmware_dependency_status="Not read: the export failed",
                    )
                ],
            }
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual((payments["machines"], payments["machines_reported"]), (1, 0))
        self.assertEqual(payments["observation_status"], views.NOT_READ)
        self.assertIsNone(payments["observed_window_days"])

    def test_a_machine_whose_record_says_nothing_of_the_analysis_is_no_machine_read(self) -> None:
        scenario = FlowScenario().load(
            {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                # Staged without the dependency analysis: the record has no such field.
                "VMware": [records.machine("vm-web", "pay-web-01", dog_tag_apm=records.PAYMENTS)],
            }
        )
        payments = scenario.coverage()["Payments"]
        self.assertEqual((payments["machines"], payments["machines_reported"]), (0, 0))
        self.assertEqual(payments["observation_status"], views.NOT_READ)

    def test_another_source_that_observes_is_a_row_of_the_rules(self) -> None:
        def instance(state: str) -> ResourceNode:
            return ResourceNode(
                id="gcp-i-1",
                name="pay-cloud-01",
                depth=2,
                source="GCP",
                resource_type="compute.googleapis.com/Instance",
                extra_fields={"dog_tag_apm": records.PAYMENTS, "flow_log_status": state},
            )

        def loaded(state: str) -> Dict[str, List[object]]:
            return {
                "ServiceNow": [records.application("pay", records.PAYMENTS, "Payments")],
                "GCP": [instance(state)],
            }

        shipped = flow_rules.load_rules()
        # As shipped nothing observes an instance there: its application was not read.
        payments = FlowScenario().load(loaded("Reported")).coverage()["Payments"]
        self.assertEqual(payments["observation_status"], views.NOT_READ)
        self.assertEqual(payments["machines"], 0)
        watched = dataclasses.replace(
            shipped,
            observing_sources=(
                *shipped.observing_sources,
                flow_rules.StatedSource("GCP", "flow_log_status"),
            ),
        )
        for state, status, reported in (
            ("Reported", flow_rules.STATE_REPORTED, 1),
            ("Not reported", NOT_REPORTED, 0),
        ):
            scenario = rebuilt(FlowScenario().load(loaded(state)), watched)
            payments = scenario.coverage()["Payments"]
            self.assertEqual(payments["observation_status"], status, state)
            self.assertEqual((payments["machines"], payments["machines_reported"]), (1, reported))
            self.assertEqual(payments["hosts_not_observed"], 0)

    def test_a_source_the_model_does_not_read_is_refused(self) -> None:
        unknown = dataclasses.replace(
            flow_rules.load_rules(),
            observing_sources=(flow_rules.StatedSource("Nowhere", "state"),),
        )
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", SCHEMAS, unknown)

    def test_no_source_named_gives_statements_that_still_run(self) -> None:
        none = dataclasses.replace(
            flow_rules.load_rules(),
            recording_sources=(),
            observing_sources=(),
            permitted_sources=(),
        )
        scenario = rebuilt(FlowScenario().load(records.estate()), none)
        coverage = scenario.coverage()
        self.assertEqual(coverage["Ledger"]["recorded_status"], views.NOT_READ)
        self.assertEqual(coverage["Payments"]["observation_status"], views.NOT_READ)
        self.assertEqual(scenario.view(views.VIEW_PERMITTED_ACCESS_CURRENT), [])


class TestWhatIsGranted(unittest.TestCase):
    def test_only_a_grant_the_source_states_is_permitted(self) -> None:
        def identity(record: str, name: str, key: str, **extra: Any) -> ResourceNode:
            return ResourceNode(
                id=record,
                name=name,
                depth=1,
                source="EntraID",
                resource_type="EntraApplication",
                extra_fields={"dog_tag_apm": key, **extra},
            )

        api = identity("entra-api", "Ledger API", records.LEDGER)
        # A registration that asks for the API, and a policy scoped to it.
        asks = identity("entra-app", "payments-registration", records.PAYMENTS)
        asks.connections = [api.id]
        policy = identity("entra-policy", "Require MFA", records.PAYMENTS)
        policy.connections = [api.id, asks.id]
        # A principal granted the API, also connected to what it is not granted.
        holds = identity(
            "entra-sp",
            "payments-principal",
            records.PAYMENTS,
            **{flow_rules.ACCESS_GRANTS_FIELD: [api.id, "entra-gone"]},
        )
        holds.connections = [api.id, asks.id]
        scenario = FlowScenario().load(
            {
                "ServiceNow": [
                    *pay_and_orders(),
                    records.application("led", records.LEDGER, "Ledger"),
                ],
                "EntraID": [api, asks, policy, holds],
            }
        )
        permitted = scenario.named(views.VIEW_PERMITTED_ACCESS_CURRENT)
        principal, reached = (scenario.entity("EntraID", record) for record in (holds.id, api.id))
        self.assertEqual([ends(row) for row in permitted], [(principal, reached)])
        # The connections are all still relationships of the model.
        connected = [
            row
            for row in scenario.named(VIEW_RELATIONSHIPS_CURRENT)
            if row["relationship_type"] == CONNECTS
        ]
        self.assertEqual(len(connected), 5)


# What a masked reader is served instead of the value, by column.
MASKED_COLUMNS: Mapping[str, str] = {
    "from_enterprise_entity_id": KIND_ID,
    "to_enterprise_entity_id": KIND_ID,
    "from_application_enterprise_entity_id": KIND_ID,
    "to_application_enterprise_entity_id": KIND_ID,
    "application_enterprise_entity_id": KIND_ID,
    "counterpart_enterprise_entity_id": KIND_ID,
    "data_exchanged": KIND_TEXT,
    "flow_protocol_declared": KIND_TEXT,
    "flow_authentication": KIND_TEXT,
    "flow_purpose": KIND_TEXT,
    "destination_address": KIND_IP,
    "destination_name": KIND_NAME,
    "source_processes": KIND_TEXT,
    "destination_processes": KIND_TEXT,
}


class TestTheStatements(unittest.TestCase):
    def test_every_column_is_classified_and_masked_as_its_kind(self) -> None:
        known = load_classification()
        for name, columns in views.VIEW_COLUMNS.items():
            kinds = {column: known.column_kind(column) for column in columns}
            self.assertNotIn(KIND_UNCLASSIFIED, kinds.values(), name)
            masked = {column: kind for column, kind in kinds.items() if kind != KIND_PLAIN}
            self.assertEqual(
                masked, {c: k for c, k in MASKED_COLUMNS.items() if c in columns}, name
            )

    def test_the_views_are_the_four_named_and_own_no_table(self) -> None:
        derived = views.DataFlowViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        made = derived.views()
        self.assertEqual(tuple(relation.name for relation, _, _ in made), views.DATA_FLOW_VIEWS)
        # The detail is made first: the summary and the coverage read it.
        self.assertEqual(views.DATA_FLOW_VIEWS[0], views.VIEW_DATA_FLOWS_CURRENT)
        self.assertEqual(views.DATA_FLOW_DETAIL_VIEWS, (views.VIEW_DATA_FLOWS_CURRENT,))
        self.assertEqual(
            set(views.DATA_FLOW_SHARED_VIEWS) | set(views.DATA_FLOW_DETAIL_VIEWS),
            set(views.DATA_FLOW_VIEWS),
        )
        for relation, body, semantics in made:
            self.assertEqual(relation.schema, SCHEMAS.gold)
            self.assertTrue(body.startswith(("WITH ", "SELECT ")))
            self.assertTrue(semantics.comment)
        derived.materialise()
        derived.evaluate(run_id(0))

    def test_every_column_is_described(self) -> None:
        for name, columns in views.VIEW_COLUMNS.items():
            described = dict(views.VIEW_SEMANTICS[name].columns)
            self.assertEqual(tuple(described), columns)
            for column in columns:
                self.assertTrue(described[column], column)

    def test_the_comments_name_the_rules_as_the_file_holds_them(self) -> None:
        rules = flow_rules.load_rules()
        described = dict(views.VIEW_SEMANTICS[views.VIEW_DATA_FLOWS_CURRENT].columns)
        for rule in rules.types:
            self.assertIn(rule.relationship_type, described["evidence_grade"])
        for service in rules.shared_services:
            self.assertIn(service.category, described["shared_service"])
        for link in rules.application_links:
            self.assertIn(link, described["from_application_enterprise_entity_id"])
        permitted = views.VIEW_SEMANTICS[views.VIEW_PERMITTED_ACCESS_CURRENT].comment
        for source in rules.permitted_sources:
            self.assertIn(source, permitted)

    def test_the_window_is_the_one_the_dependency_analysis_exports(self) -> None:
        self.assertEqual(VMWARE_WINDOW_DAYS, WINDOW_DAYS)

    def test_a_name_that_is_not_one_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.DataFlowViews("arch; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", CanonicalSchemas(gold="gold x"))

    def test_a_statement_holds_only_words_of_the_checked_rules(self) -> None:
        # A rules file cannot put a quote, a backslash or a pattern's own
        # characters into a statement: it is refused when read.
        shipped = flow_rules.load_rules()
        for body in views.view_bodies("arch", SCHEMAS, shipped).values():
            self.assertNotIn("\\", body)
            self.assertNotIn(";", body.replace("'; '", "").replace("'; no source", ""))


if __name__ == "__main__":
    unittest.main()
