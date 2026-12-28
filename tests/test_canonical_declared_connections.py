"""A connection a design declares and none of its flows covers, in the views of
data flows (ADR 0083): it is listed with a grade of its own, says nothing of
the data, is counted apart and is never taken for a flow. The records are nodes
as the architecture source stages them, loaded by the real tasks into DuckDB.
"""

import unittest
from typing import Any, ClassVar, Dict, List, Optional, Sequence

import _flow_records as records
from test_canonical_data_flow_views import FlowScenario, Row, ends, one

from ardoq_sync.canonical import data_flow_views as views
from ardoq_sync.data_flows.rules import (
    DECLARED_CONNECTION,
    DECLARED_CONNECTIONS_FIELD,
    NOT_REPORTED,
    RECORDED,
)
from ardoq_sync.models import ResourceNode

SHOP, LEDGER = "Shop", "Ledger"


def connection(target: str, kind: str = "Uses", protocol: Optional[str] = None) -> Dict[str, str]:
    found = {"target": target, "type": kind}
    return {**found, "protocol": protocol} if protocol else found


def system(record: str, name: str, key: str) -> ResourceNode:
    return records.element(record, name, "Software System", "Context", dog_tag_apm=key)


def shop(
    *declared: Dict[str, str],
    relationships: Sequence[Sequence[str]] = (("arch-cache", "Uses"),),
    **more: Any,
) -> List[ResourceNode]:
    """An API of Shop, its cache and a system of another application."""
    connections: Dict[str, Any] = {DECLARED_CONNECTIONS_FIELD: list(declared)}
    return [
        system("arch-shop", SHOP, "APM00011"),
        records.element(
            "arch-api",
            "API",
            parent="arch-shop",
            relationships=relationships,
            **connections,
            **more,
        ),
        records.element("arch-cache", "Cache", parent="arch-shop"),
        system("arch-ledger", LEDGER, "APM00012"),
        records.element("arch-risk", "R-1", "Risk", relationships=[("arch-api", "Uses")]),
    ]


def cmdb() -> List[ResourceNode]:
    return [
        records.application("shop", "APM00011", SHOP),
        records.application("ledger", "APM00012", LEDGER),
    ]


def loaded(nodes: Sequence[ResourceNode], **others: Sequence[ResourceNode]) -> FlowScenario:
    return FlowScenario().load({"ServiceNow": cmdb(), "ArchitectureAsCode": [*nodes], **others})


class TestInsideOneApplication(unittest.TestCase):
    scenario: ClassVar[FlowScenario]
    flows: ClassVar[List[Row]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = loaded(
            shop(
                connection("arch-cache", protocol="tcp"),
                relationships=[("arch-cache", "Uses"), ("arch-ledger", "Uses")],
            )
        )
        cls.flows = cls.scenario.flows()

    def test_it_is_a_row_that_says_the_two_connect_and_no_more(self) -> None:
        row = one(self.flows, evidence_grade=DECLARED_CONNECTION)
        self.assertEqual(ends(row), ("API", "Cache"))
        self.assertEqual(row["basis"], "declared")
        self.assertEqual(row["relationship_type"], "Uses")
        self.assertEqual(row["to_identified_by"], views.BY_RECORD)
        self.assertEqual((row["flow_protocol"], row["flow_protocol_declared"]), ("TCP", "tcp"))
        self.assertEqual(row["from_application_enterprise_entity_id"], SHOP)
        self.assertEqual(row["to_application_enterprise_entity_id"], SHOP)
        for column in ("data_direction", "data_exchanged", "flow_sensitivity", "flow_style"):
            self.assertEqual(row[column], NOT_REPORTED, column)
        self.assertEqual(row["contributing_sources"], ["ArchitectureAsCode"])
        self.assertIsNotNone(row["last_seen_batch_id"])

    def test_a_link_of_the_same_type_that_is_not_declared_as_one_is_no_row(self) -> None:
        # The risk and the element of Ledger are tied by the same type.
        self.assertEqual(len(self.flows), 1)

    def test_the_coverage_counts_it_apart_and_calls_it_no_flow(self) -> None:
        row = self.scenario.coverage()[SHOP]
        self.assertEqual(row["declared_connections"], 1)
        self.assertEqual((row["recorded_flows"], row["recorded_dependencies"]), (0, 0))
        self.assertEqual(row["recorded_status"], views.NONE_FOUND)
        self.assertEqual(self.scenario.coverage()[LEDGER]["declared_connections"], 0)

    def test_what_stays_inside_one_application_is_no_pair(self) -> None:
        self.assertEqual(self.scenario.pairs(), {})


class TestBetweenTwoApplications(unittest.TestCase):
    def pair(self, nodes: Sequence[ResourceNode], *machines: ResourceNode) -> Row:
        others = {"VMware": machines} if machines else {}
        pairs = loaded(nodes, **others).pairs()
        self.assertEqual(set(pairs), {(SHOP, LEDGER), (LEDGER, SHOP)})
        return pairs[SHOP, LEDGER]

    def machines(self) -> List[ResourceNode]:
        call = records.call("10.0.0.9", "8443", "vm-ledger", "ledger-01")
        return [
            records.machine(
                "vm-shop", "shop-01", dog_tag_apm="APM00011", **records.analysed([call])
            ),
            records.machine(
                "vm-ledger", "ledger-01", dog_tag_apm="APM00012", **records.analysed([])
            ),
        ]

    def test_it_is_compared_with_what_was_seen(self) -> None:
        nodes = shop(connection("arch-ledger"), relationships=[("arch-ledger", "Uses")])
        row = self.pair(nodes)
        self.assertEqual(row["comparison"], views.CONNECTION_ONLY)
        self.assertEqual((row["declared_connections"], row["recorded_flows"]), (1, 0))
        self.assertEqual((row["outbound_flows"], row["inbound_flows"]), (0, 0))
        self.assertEqual(row["data_exchanged"], NOT_REPORTED)
        row = self.pair(nodes, *self.machines())
        self.assertEqual(row["comparison"], views.CONNECTION_OBSERVED)
        self.assertEqual(row["observed_connections"], 1)
        # Seen and declared by nobody stays what it was.
        self.assertEqual(
            self.pair(shop(relationships=()), *self.machines())["comparison"], views.OBSERVED_ONLY
        )

    def test_a_recorded_flow_beside_it_decides_the_comparison(self) -> None:
        nodes = shop(
            connection("arch-ledger", protocol="SFTP"),
            relationships=[("arch-ledger", "Uses"), ("arch-ledger", "Flows To")],
        )
        row = self.pair(nodes)
        self.assertEqual(row["comparison"], views.RECORDED_ONLY)
        self.assertEqual((row["declared_connections"], row["recorded_flows"]), (1, 1))


class TestWhatIsNoRow(unittest.TestCase):
    def grades(self, *nodes: ResourceNode) -> List[str]:
        return sorted(row["evidence_grade"] for row in loaded(nodes).flows())

    def test_a_type_with_a_grade_keeps_its_grade_and_its_one_row(self) -> None:
        for kind, grade in (("Flows To", RECORDED), ("DEPENDS_ON", "DEPENDENCY")):
            with self.subTest(kind=kind):
                nodes = shop(connection("arch-cache", kind), relationships=[("arch-cache", kind)])
                self.assertEqual(self.grades(*nodes), [grade])

    def test_a_connection_of_a_relationship_that_is_not_there_is_none(self) -> None:
        self.assertEqual(self.grades(*shop(connection("arch-cache"), relationships=())), [])
        gone = shop(connection("arch-gone"), relationships=())
        self.assertEqual(self.grades(*gone), [])

    def test_another_relationship_of_the_same_two_is_not_declared_with_it(self) -> None:
        both = [("arch-cache", "Uses"), ("arch-cache", "Hosted On")]
        nodes = shop(connection("arch-cache"), relationships=both)
        (row,) = loaded(nodes).flows()
        self.assertEqual(row["relationship_type"], "Uses")

    def test_the_same_connection_twice_is_one_row_and_two_protocols_are_two(self) -> None:
        tcp, sftp = (connection("arch-cache", protocol=name) for name in ("TCP", "SFTP"))
        self.assertEqual(self.grades(*shop(tcp, tcp)), [DECLARED_CONNECTION])
        self.assertEqual(self.grades(*shop(tcp, sftp)), [DECLARED_CONNECTION] * 2)

    def test_only_the_newest_design_declares(self) -> None:
        scenario = loaded(shop(connection("arch-cache")))
        self.assertEqual(len(scenario.flows()), 1)
        scenario.load({"ServiceNow": cmdb(), "ArchitectureAsCode": shop()}, run=1)
        self.assertEqual(scenario.flows(), [])


if __name__ == "__main__":
    unittest.main()
