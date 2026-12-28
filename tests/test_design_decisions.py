"""The decision files of a design as staged records (ADR 0084): what each says,
what it is related to, and that none is part of the design's tree."""

import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from ardoq_sync.architecture.design_decisions import MAX_NAME, design_records
from ardoq_sync.architecture.manifest_parser import load_manifest_path
from ardoq_sync.architecture_decisions import (
    DESIGN_DECISION_ID_PREFIX,
    DESIGN_DECISION_TYPE,
    DESIGN_SOURCE,
    FILE_FIELD,
    GOVERNS,
    NOT_REPORTED,
    NUMBER_FIELD,
    RECORD_ID_PREFIX,
    STATE_FIELD,
)

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@dataclass(frozen=True)
class File:
    path: str
    doc_id: Optional[str]
    title: Optional[str]
    status: Optional[str] = None
    element_ids: Tuple[str, ...] = ()


class DesignRecords(unittest.TestCase):
    def test_a_decision_is_one_record_beside_the_tree(self) -> None:
        (record,) = design_records(
            [File("09-decisions/0007-a.md", "0007", "Use one bus", "accepted", ("b", "a", "b"))]
        )
        self.assertEqual(
            record,
            {
                "id": f"{DESIGN_DECISION_ID_PREFIX}0007",
                "name": "Use one bus",
                "depth": 0,
                "source": DESIGN_SOURCE,
                "parent_id": None,
                "resource_type": DESIGN_DECISION_TYPE,
                "c4_level": None,
                "relationships": [
                    [f"{RECORD_ID_PREFIX}a", GOVERNS],
                    [f"{RECORD_ID_PREFIX}b", GOVERNS],
                ],
                "extra_fields": {
                    NUMBER_FIELD: "0007",
                    STATE_FIELD: "accepted",
                    FILE_FIELD: "09-decisions/0007-a.md",
                },
            },
        )

    def test_a_status_the_file_does_not_state_is_not_reported(self) -> None:
        (record,) = design_records([File("a.md", "1", "A")])
        self.assertEqual(record["extra_fields"][STATE_FIELD], NOT_REPORTED)
        self.assertEqual(record["relationships"], [])

    def test_the_order_is_that_of_the_numbers_whatever_order_they_come_in(self) -> None:
        files = [File(f"{number}.md", number, number) for number in ("0002", "0001", "0003")]
        self.assertEqual(design_records(files), design_records(reversed(files)))
        self.assertEqual(
            [record["name"] for record in design_records(files)], ["0001", "0002", "0003"]
        )

    def test_a_long_title_is_cut(self) -> None:
        (record,) = design_records([File("a.md", "1", "word " * 100)])
        self.assertLessEqual(len(record["name"]), MAX_NAME)

    def test_the_reference_design_states_its_decision_and_nothing_of_its_text(self) -> None:
        design = load_manifest_path(str(EXAMPLES / "calm-architecture")).repository
        assert design is not None
        (record,) = design_records(design.decisions)
        self.assertEqual(record["name"], "Describe the payments platform in FINOS CALM")
        self.assertEqual(
            record["relationships"], [[f"{RECORD_ID_PREFIX}payments-platform", GOVERNS]]
        )
        self.assertNotIn("Context and Problem Statement", str(record))


if __name__ == "__main__":
    unittest.main()
