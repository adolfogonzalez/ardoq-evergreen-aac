"""The scorecards and the product capabilities as a reader outside the unmasked
group is served them (ADR 0061, ADR 0090).

A tester has to read the scores, the rules and which capability is in use, so
those stay as they are. The names of the resources that fail a rule or lack a
capability are masked with the ID of the application.
"""

import unittest
from typing import Any, ClassVar, Dict, List, Tuple

import _scorecard_records as records
from _masked_warehouse import MaskedWarehouse
from test_masked_view_rows import CATALOG, KNOWN, SCHEMAS, published, readable

from ardoq_sync.canonical import scorecard_capability_sql as sql
from ardoq_sync.canonical import scorecard_capability_views as views
from ardoq_sync.masking.pseudonyms import KIND_ID, KIND_NAME, KIND_PLAIN

Row = Dict[str, Any]
# What tells a row of each view from the others, all of it readable by both.
PLACES: Dict[str, Tuple[str, ...]] = {
    sql.VIEW_APPLICATION_SCORECARDS_CURRENT: ("application_key",),
    sql.VIEW_APPLICATION_SCORECARD_FINDINGS_CURRENT: ("application_key", "rule_id"),
    sql.VIEW_APPLICATION_PRODUCT_CAPABILITIES_CURRENT: (
        "application_key",
        "provider",
        "resource_type",
        "capability",
    ),
}
MASKED = {
    "application_enterprise_entity_id": KIND_ID,
    "failing_sample": KIND_NAME,
    "resources_without": KIND_NAME,
}


class MaskedScorecards(unittest.TestCase):
    warehouse: ClassVar[MaskedWarehouse]

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published(records.estate())

    def setUp(self) -> None:
        self.addCleanup(self.warehouse.read_as, True)

    def rows(self, view: str, member: bool) -> Dict[Tuple[str, ...], Row]:
        relation = f"`{CATALOG}`.`{SCHEMAS.gold}`.`{view}`"
        self.warehouse.read_as(member)
        names = [name for name, _ in self.warehouse.described(relation)]
        read = [dict(zip(names, row, strict=True)) for row in self.warehouse.table_rows(relation)]
        found = {tuple(str(row[name]) for name in PLACES[view]): row for row in read}
        self.assertEqual(len(found), len(read))
        return found

    def test_the_views_are_the_three_and_each_column_is_masked_or_plain(self) -> None:
        self.assertEqual(tuple(PLACES), views.SCORECARD_CAPABILITY_VIEWS)
        for columns in views.VIEW_COLUMNS.values():
            for name in columns:
                with self.subTest(column=name):
                    self.assertEqual(KNOWN.column_kind(name), MASKED.get(name, KIND_PLAIN))

    def test_what_a_tester_reads_is_as_it_is_and_the_names_are_not(self) -> None:
        for view in PLACES:
            inside, outside = self.rows(view, member=True), self.rows(view, member=False)
            self.assertTrue(inside)
            self.assertEqual(set(outside), set(inside))
            for place, row in inside.items():
                for name, value in row.items():
                    with self.subTest(view=view, place=place, column=name):
                        if name not in MASKED or value is None:
                            self.assertEqual(outside[place][name], value)
                        else:
                            self.assertTrue(outside[place][name])
                            self.assertNotEqual(outside[place][name], value)

    def test_no_name_of_a_resource_is_served(self) -> None:
        named = {node.name for nodes in records.clouds().values() for node in nodes}
        inside: List[str] = []
        for view in PLACES:
            outside = readable([list(row.values()) for row in self.rows(view, False).values()])
            inside.append(readable([list(row.values()) for row in self.rows(view, True).values()]))
            for name in named:
                with self.subTest(view=view, name=name):
                    self.assertNotIn(name, outside)
        self.assertTrue(any(name in text for name in named for text in inside))


if __name__ == "__main__":
    unittest.main()
