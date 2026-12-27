"""The policy and drift findings as a reader outside the unmasked group is
served them (ADR 0061, ADR 0079).

A finding's ID is a digest without a key over what the finding says, the ID of
its resource among it: whoever can guess those can confirm the guess. It is
therefore an identifier in the masked views, as the enterprise entity ID is
(ADR 0070), and replaced whole by its keyed pseudonym. The two views that hold
it are read together by it, so the pseudonym of an ID is the same in both.

The views are published masked on the stateful warehouse, over the findings of
``_findings_records``, and read as a member of the unmasked group and as
anyone else.
"""

import re
import unittest
from typing import Any, ClassVar, Dict, List, Sequence, Set, Tuple

import _findings_records as records
import _hosting_records as hosting
from _masked_warehouse import MaskedWarehouse
from test_masked_view_rows import CATALOG, KNOWN, SCHEMAS, published, readable

from ardoq_sync import architecture_findings as staged
from ardoq_sync.canonical.architecture_findings_sql import (
    VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
    VIEW_ARCHITECTURE_FINDINGS_CURRENT,
)
from ardoq_sync.masking.pseudonyms import KIND_ID, KIND_TEXT

SHOWN = re.compile(r"masked-[0-9a-f]{12}")
KEY_ARN = f"arn:aws:kms:eu-west-1:{hosting.ACCOUNT}:key/demo"
Row = Dict[str, Any]


def with_an_account_among_the_values() -> List[Any]:
    content = records.drift_content()
    content["configuration"].append(
        {"elementId": "pay-api", "attribute": "kmsKey", "declared": KEY_ARN, "actual": "none"}
    )
    return records.staged(drift=content)


class MaskedArchitectureFindings(unittest.TestCase):
    warehouse: ClassVar[MaskedWarehouse]

    @classmethod
    def setUpClass(cls) -> None:
        cls.warehouse = published(records.estate(with_an_account_among_the_values()))

    def setUp(self) -> None:
        self.addCleanup(self.warehouse.read_as, True)

    def rows(self, view: str, member: bool) -> List[Row]:
        relation = f"`{CATALOG}`.`{SCHEMAS.gold}`.`{view}`"
        self.warehouse.read_as(member)
        names = [name for name, _ in self.warehouse.described(relation)]
        return [dict(zip(names, row, strict=True)) for row in self.warehouse.table_rows(relation)]

    def joined(self, member: bool) -> List[Tuple[Any, ...]]:
        """The rows of the two views that share a finding, by what neither
        view masks."""
        findings = self.rows(VIEW_ARCHITECTURE_FINDINGS_CURRENT, member)
        resources = self.rows(VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT, member)
        return sorted(
            (
                str(finding["finding_kind"]),
                str(finding["element_id"]),
                str(resource["finding_kind"]),
                str(resource["element_id"]),
                str(resource["provider"]),
            )
            for finding in findings
            for resource in resources
            if finding["finding_id"] == resource["finding_id"]
        )

    def ids(self, rows: Sequence[Row]) -> Set[str]:
        return {str(row["finding_id"]) for row in rows}

    def test_the_id_is_replaced_whole_in_both_views(self) -> None:
        self.assertEqual(KNOWN.column_kind("finding_id"), KIND_ID)
        for view in (
            VIEW_ARCHITECTURE_FINDINGS_CURRENT,
            VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT,
        ):
            with self.subTest(view=view):
                real = self.rows(view, member=True)
                served = self.rows(view, member=False)
                self.assertEqual(len(served), len(real))
                for held in self.ids(real):
                    self.assertTrue(held.startswith(staged.FINDING_ID_PREFIX), held)
                for held in self.ids(served):
                    self.assertRegex(held, SHOWN)
                # Two findings never read alike.
                self.assertEqual(len(self.ids(served)), len(self.ids(real)))
                text = readable([list(row.values()) for row in served])
                for held in self.ids(real):
                    self.assertNotIn(held, text)
                    self.assertNotIn(held.removeprefix(staged.FINDING_ID_PREFIX), text)

    def test_the_two_views_are_joined_by_the_id_either_way(self) -> None:
        inside, outside = self.joined(member=True), self.joined(member=False)
        self.assertGreater(len(inside), 5)
        self.assertEqual(outside, inside)
        for finding_kind, finding_element, resource_kind, resource_element, _ in outside:
            self.assertEqual((finding_kind, finding_element), (resource_kind, resource_element))

    def test_a_value_that_differs_is_masked_as_text(self) -> None:
        for column in ("declared_value", "observed_value"):
            self.assertEqual(KNOWN.column_kind(column), KIND_TEXT)

        def declared(member: bool) -> Set[Any]:
            return {
                row["declared_value"]
                for row in self.rows(VIEW_ARCHITECTURE_FINDING_RESOURCES_CURRENT, member)
            }

        self.assertIn(KEY_ARN, declared(member=True))
        shown = declared(member=False)
        # A size keeps its words, and an account written into a value does not.
        self.assertIn("D2", shown)
        self.assertFalse([value for value in shown if hosting.ACCOUNT in str(value)])


if __name__ == "__main__":
    unittest.main()
