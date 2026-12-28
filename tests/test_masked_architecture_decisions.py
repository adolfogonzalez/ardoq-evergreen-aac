"""The architecture decisions as a reader outside the unmasked group is served
them (ADR 0061, ADR 0084).

A tester has to read what a decision is called and where it stands, so those
stay in plain words. Who owns it is a person's address and is masked, and the
address that opens it holds the name of the instance.

The view is published masked on the stateful warehouse and read as a member of
the unmasked group and as anyone else.
"""

import unittest
from typing import Any, ClassVar, Dict, List

import _decision_records as records
from _flow_records import PAYMENTS, application, snow
from _masked_warehouse import MaskedWarehouse
from test_masked_view_rows import CATALOG, KNOWN, SCHEMAS, published, readable

from ardoq_sync.canonical.architecture_decisions_sql import VIEW_APPLICATION_DECISIONS_CURRENT
from ardoq_sync.masking.pseudonyms import KIND_EMAIL, KIND_ID, KIND_NAME, KIND_TEXT

Row = Dict[str, Any]


def governed() -> List[Any]:
    """Payments, the host of two applications and the decisions on both."""
    on_the_host: Dict[str, Any] = {"cmdb_relationships": [["servicenow-shared", "RUNS_ON"]]}
    return [
        application("pay", PAYMENTS, "Payments"),
        application("shop", "APM00881", "Shop", **on_the_host),
        application("bill", "APM00882", "Billing", **on_the_host),
        snow("shared", "cmdb_ci_server", "shared-host-01"),
        *records.published(),
    ]


class MaskedArchitectureDecisions(unittest.TestCase):
    warehouse: ClassVar[MaskedWarehouse]

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published({"ServiceNow": governed()})

    def setUp(self) -> None:
        self.addCleanup(self.warehouse.read_as, True)

    def rows(self, member: bool) -> Dict[str, Row]:
        relation = f"`{CATALOG}`.`{SCHEMAS.gold}`.`{VIEW_APPLICATION_DECISIONS_CURRENT}`"
        self.warehouse.read_as(member)
        names = [name for name, _ in self.warehouse.described(relation)]
        rows = [dict(zip(names, row, strict=True)) for row in self.warehouse.table_rows(relation)]
        return {str(row["decision_title"]): row for row in rows}

    def test_the_owner_is_masked_and_what_a_tester_reads_is_not(self) -> None:
        title = "Keep one ledger of payments"
        inside, outside = self.rows(member=True), self.rows(member=False)
        # The titles are the same either way.
        self.assertEqual(sorted(outside), sorted(inside))
        self.assertEqual(inside[title]["owner_email"], records.DECISION_OWNER)
        self.assertNotIn(records.DECISION_OWNER, readable([list(outside[title].values())]))
        self.assertTrue(outside[title]["owner_email"])
        for column in (
            "decision_tie",
            "governed_class",
            "decision_state",
            "decision_version",
            "newer_version",
            "newer_version_state",
            "document_state",
            "decision_category",
            "untied_reason",
            "targets_not_found",
            "source_system",
        ):
            for named, row in outside.items():
                with self.subTest(column=column, decision=named):
                    self.assertEqual(row[column], inside[named][column])
        self.assertEqual(
            (outside[title]["decision_state"], outside[title]["decision_version"]),
            ("Approved", "3.0"),
        )

    def test_the_address_and_the_ids_are_masked(self) -> None:
        for column, kind in (
            ("owner_email", KIND_EMAIL),
            ("decision_address", KIND_NAME),
            ("decision_enterprise_entity_id", KIND_ID),
            # What an instance calls a version is free text.
            ("decision_version", KIND_TEXT),
            ("newer_version", KIND_TEXT),
        ):
            with self.subTest(column=column):
                self.assertEqual(KNOWN.column_kind(column), kind)
        inside, outside = self.rows(member=True), self.rows(member=False)
        served = readable([list(row.values()) for row in outside.values()])
        self.assertNotIn("cmdb.example.com", served)
        for title, row in inside.items():
            for column in ("decision_enterprise_entity_id", "application_enterprise_entity_id"):
                if row[column]:
                    with self.subTest(decision=title, column=column):
                        self.assertNotIn(str(row[column]), served)


if __name__ == "__main__":
    unittest.main()
