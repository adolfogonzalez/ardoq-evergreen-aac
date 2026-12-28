"""A person of a design is no application, in any view (ADR 0083)."""

import unittest
from typing import ClassVar, Dict, List, Sequence

from _flow_records import application, element
from test_canonical_impact_coverage_views import ImpactScenario

from ardoq_sync.canonical import classification as classes
from ardoq_sync.canonical.application_build_sql import AREA_COMPONENTS
from ardoq_sync.canonical.application_build_views import (
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_COMPONENTS_CURRENT,
)
from ardoq_sync.canonical.csdm import ENTITY_CLASS_CSDM
from ardoq_sync.canonical.data_flow_views import FOUND, NOT_ATTRIBUTED
from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_clustering import SPLIT
from ardoq_sync.canonical.relationships import REALIZED_BY, SUPPORTED_BY
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.models import ResourceNode

PAYMENTS, ORDERS = "APM00001", "APM00002"
SHOP = "ArchitectureAsCode"
CUSTOMER, TAGGED, PORTAL, API = "aac-customer", "aac-clerk", "aac-portal", "aac-api"


def design(kind: str = "Person") -> List[ResourceNode]:
    """A portal of an application, the API it calls, a customer who uses it and a
    clerk whose record carries the key of the application."""
    return [
        element(PORTAL, "Payments", "System", "Context", dog_tag_apm=PAYMENTS),
        element(API, "Payments API", parent=PORTAL, relationships=[("aac-orders", "DEPENDS_ON")]),
        element("aac-orders", "Orders", "System", "Context", dog_tag_apm=ORDERS),
        element(
            CUSTOMER,
            "Customer",
            kind,
            "Context",
            relationships=[(API, "Flows To"), (API, "DEPENDS_ON")],
        ),
        element(
            TAGGED,
            "Clerk",
            kind,
            "Context",
            PORTAL,
            dog_tag_apm=PAYMENTS,
            relationships=[(API, "DEPENDS_ON")],
        ),
    ]


def estate(kind: str = "Person") -> Dict[str, Sequence[object]]:
    return {
        "ServiceNow": [
            application("pay", PAYMENTS, "Payments"),
            application("ord", ORDERS, "Orders"),
        ],
        SHOP: design(kind),
    }


class TestAPersonIsNoApplication(unittest.TestCase):
    scenario: ClassVar[ImpactScenario]

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = ImpactScenario().load(estate())

    def id_of(self, record: str) -> str:
        return self.scenario.entity(SHOP, record)

    def test_a_person_has_no_csdm_class_and_an_application_keeps_its_own(self) -> None:
        self.assertNotIn(classes.PERSON, ENTITY_CLASS_CSDM)
        held = {
            row["enterprise_entity_id"]: row["csdm_class"]
            for row in self.scenario.view(VIEW_ENTITY_CURRENT)
        }
        self.assertIsNone(held[self.id_of(CUSTOMER)])
        self.assertIsNone(held[self.id_of(TAGGED)])
        self.assertEqual(held[self.id_of(PORTAL)], BUSINESS_APPLICATION)

    def test_the_applications_of_every_view_are_the_applications(self) -> None:
        self.assertEqual(set(self.scenario.applications()), {"Payments", "Orders"})
        self.assertEqual(set(self.scenario.coverage()), {"Payments", "Orders"})
        self.assertEqual({name for name, _ in self.scenario.answers()}, {"Payments", "Orders"})

    def test_a_failure_reaches_a_person_and_counts_no_application_for_it(self) -> None:
        reached = self.scenario.reached("Orders")
        self.assertIn("Customer", reached)
        affected = self.scenario.applications()["Orders"]
        counted = affected["applications_affected"] + affected["applications_possibly_affected"]
        self.assertEqual(counted, 1)

    def test_the_flow_of_a_person_is_still_listed(self) -> None:
        flow = next(
            row
            for row in self.scenario.flows()
            if row["from_enterprise_entity_id"] == "Customer"
            and row["relationship_type"] == "Flows To"
        )
        self.assertEqual(flow["to_application_enterprise_entity_id"], "Payments")
        self.assertIsNone(flow["from_application_enterprise_entity_id"])
        self.assertEqual(flow["application_attribution"], NOT_ATTRIBUTED)

    def test_the_key_a_person_carries_ties_it_to_no_application(self) -> None:
        self.assertNotEqual(
            self.id_of(TAGGED), self.scenario.entity("ServiceNow", "servicenow-pay")
        )
        tied = {
            row["target_enterprise_entity_id"]: row["relationship_type"]
            for row in self.scenario.view(VIEW_RELATIONSHIPS_CURRENT)
            if row["relationship_type"] in (REALIZED_BY, SUPPORTED_BY)
        }
        self.assertNotIn(self.id_of(TAGGED), tied)

    def test_a_person_is_no_component(self) -> None:
        listed = {
            row["element_enterprise_entity_id"]
            for row in self.scenario.view(VIEW_APPLICATION_COMPONENTS_CURRENT)
        }
        self.assertIn(self.id_of(API), listed)
        self.assertFalse(listed & {self.id_of(CUSTOMER), self.id_of(TAGGED)})
        found = [
            row["facts_found"]
            for row in self.scenario.view(VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
            if row["build_area"] == AREA_COMPONENTS and row["application_key"] == PAYMENTS
        ]
        self.assertEqual(found, [1])
        found = [
            row
            for row in self.scenario.named(VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
            if row["build_area"] == "components"
            and row["application_enterprise_entity_id"] == "Payments"
        ]
        self.assertEqual([(row["build_status"], row["facts_found"]) for row in found], [(FOUND, 1)])


class TestAnEstateStagedBefore(unittest.TestCase):
    """What the release that gives a person its class does to the entities there are."""

    def test_only_a_person_that_was_taken_for_the_application_gets_an_id_of_its_own(self) -> None:
        # A system of a design has the class every person had before.
        scenario = ImpactScenario().load(estate("System"))
        before = _ids(scenario)
        self.assertEqual(before[TAGGED], before["pay"])
        scenario.load(estate(), run=1)
        after = _ids(scenario)
        # The ID stays with the record it was made from, as after any split. The
        # record of the CMDB joins the design's system it was kept apart from.
        self.assertEqual(after["pay"], after[PORTAL])
        kept = {record: entity for record, entity in after.items() if record != "pay"}
        self.assertEqual(kept, {record: before[record] for record in kept})
        events = [
            (row["retired_enterprise_id"], row["surviving_enterprise_id"])
            for row in scenario.history()
            if row["event_type"] == SPLIT
        ]
        self.assertEqual(events, [(before["pay"], after["pay"])])


def _ids(scenario: ImpactScenario) -> Dict[str, str]:
    held = {record: scenario.entity(SHOP, record) for record in (CUSTOMER, TAGGED, PORTAL, API)}
    held["pay"] = scenario.entity("ServiceNow", "servicenow-pay")
    return held


if __name__ == "__main__":
    unittest.main()
