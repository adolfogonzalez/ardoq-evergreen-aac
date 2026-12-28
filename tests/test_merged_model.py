"""When the merged model may be relied on (ADR 0086)."""

import json
import unittest
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, cast
from unittest.mock import patch

from ardoq_sync.canonical.layout import CANONICAL_ATTRIBUTES
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync import merged_model
from ardoq_sync.sync.fold_plan import SettledRecord
from ardoq_sync.sync.merged_model import MergedModel, MergedValue, ModelRead
from ardoq_sync.utils.exceptions import APIError

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
VIEW = Relation("cat", "gold", merged_model.VIEW_ENTITY_RECORDS)
ENTITIES = Relation("cat", "gold", merged_model.VIEW_ENTITIES)
BATCH = "20261228T060000Z"


def row(source: str, record: str, batch: str = BATCH, finished: Optional[str] = BATCH) -> List[Any]:
    at = "2026-12-28T06:30:00.000Z" if finished else None
    return [source, record, f"ENT-{record}", batch, finished, at]


def values_row(entity: str, provenance: Dict[str, str], **held: Any) -> List[Any]:
    return [
        entity,
        *(held.get(name) for name in merged_model.MERGED_ATTRIBUTES),
        json.dumps(provenance),
    ]


class Warehouse:
    """Answers one page a call, as the views would for the key it is asked after."""

    def __init__(
        self,
        rows: List[List[Any]],
        values: Sequence[List[Any]] = (),
        finished: str = BATCH,
    ) -> None:
        self.rows = rows
        self.values = list(values)
        self.finished = finished
        self.asked: List[Dict[str, str]] = []

    def execute(self, statement: str, parameters: Dict[str, str]) -> List[List[Any]]:
        self.asked.append(parameters)
        if statement == merged_model.FINISHED:
            return [[self.finished]]
        if statement == merged_model.VALUES_PAGE:
            left = [held for held in self.values if held[0] > parameters["after"]]
            return left[: merged_model.PAGE_ROWS]
        after = (parameters["after_source"], parameters["after_record"])
        rest = [held for held in self.rows if (held[0], held[1]) > after]
        return rest[: merged_model.PAGE_ROWS]


def read(warehouse: object, now: datetime = NOW) -> Optional[ModelRead]:
    client = cast(SqlWarehouseClient, warehouse)
    return MergedModel(lambda: client, VIEW, ENTITIES).read(now)


def settled(warehouse: object, now: datetime = NOW) -> Optional[List[SettledRecord]]:
    found = read(warehouse, now)
    return list(found.records) if found else None


class TestTheMergedModel(unittest.TestCase):
    def refused(self, warehouse: object, why: str, now: datetime = NOW) -> None:
        with self.assertLogs("ardoq_sync.sync.merged_model", "WARNING") as logs:
            self.assertIsNone(settled(warehouse, now))
        self.assertIn(why, logs.output[0])

    def test_every_page_is_read(self) -> None:
        rows = [row("Azure", f"vm-{n}") for n in range(5)]
        wanted = [SettledRecord(("Azure", f"vm-{n}"), f"ENT-vm-{n}") for n in range(5)]
        for size in (1, 2, 5, 6):
            with self.subTest(size=size), patch.object(merged_model, "PAGE_ROWS", size):
                self.assertEqual(wanted, settled(Warehouse(rows)))

    def test_a_record_of_an_older_batch_is_settled(self) -> None:
        self.assertIsNotNone(settled(Warehouse([row("Azure", "vm-1", batch="20261227T060000Z")])))

    def test_a_batch_that_did_not_finish_is_not_used(self) -> None:
        rows = [row("Ansible", "h"), row("Azure", "vm-1", batch="20261228T090000Z")]
        self.refused(Warehouse(rows), "did not finish")

    def test_a_model_without_a_finished_batch_is_not_used(self) -> None:
        self.refused(Warehouse([row("Azure", "vm-1", finished=None)]), "no batch of it is finished")

    def test_a_batch_that_changes_while_it_is_read_is_not_used(self) -> None:
        rows = [row("Ansible", "h"), row("Azure", "vm-1", finished="20261228T070000Z")]
        self.refused(Warehouse(rows), "while it was read")

    def test_a_model_is_too_old_after_three_days(self) -> None:
        finished = datetime(2026, 12, 28, 6, 30, tzinfo=timezone.utc)
        rows = [row("Azure", "vm-1")]
        self.assertIsNotNone(settled(Warehouse(rows), finished + timedelta(days=3)))
        self.refused(Warehouse(rows), "older than 3 days", finished + timedelta(days=3, seconds=1))

    def test_an_empty_model_says_nothing(self) -> None:
        self.refused(Warehouse([]), "holds no record")

    def test_more_records_than_an_estate_has_are_not_used(self) -> None:
        with patch.object(merged_model, "MAX_RECORDS", 1):
            self.refused(Warehouse([row("Azure", "a"), row("Azure", "b")]), "more than 1 records")

    def test_a_warehouse_that_fails_and_no_catalog_are_said(self) -> None:
        class Down:
            def execute(self, *_: object) -> List[List[Any]]:
                raise APIError("warehouse stopped")

        self.refused(Down(), "warehouse stopped")
        with self.assertLogs("ardoq_sync.sync.merged_model", "WARNING") as logs:
            self.assertIsNone(
                MergedModel(lambda: cast(SqlWarehouseClient, Down()), None, None).read(NOW)
            )
        self.assertIn("no Unity Catalog catalog", logs.output[0])

    def test_a_batch_finished_after_the_records_were_read_is_not_used(self) -> None:
        warehouse = Warehouse([row("Azure", "vm-1")], finished="20261228T090000Z")
        self.refused(warehouse, "while it was read")

    def test_only_a_value_a_source_supplied_is_given(self) -> None:
        said = {
            "owner_email": "ServiceNow",
            "region": "Azure",
            "vr_open_vit_count": "ServiceNow",
            "application_criticality": "DEFAULT_POLICY",
            "tbm_tower": "NONE",
            "dog_tag_apm": "DERIVED",
        }
        held = values_row(
            "ENT-1",
            said,
            owner_email="team@example.com",
            region="eastus",
            vr_open_vit_count="4",
            application_criticality="Unclassified",
            tbm_tower="Compute",
            dog_tag_apm="APM1",
            asset_tag="no source is named for it",
        )
        found = read(Warehouse([row("Azure", "vm-1")], [held]))
        assert found is not None
        self.assertEqual(
            found.values,
            {
                "ENT-1": {
                    "owner_email": MergedValue("team@example.com", "ServiceNow"),
                    "region": MergedValue("eastus", "Azure"),
                    "vr_open_vit_count": MergedValue(4, "ServiceNow"),
                }
            },
        )

    def test_every_page_of_values_is_read(self) -> None:
        rows = [values_row(f"ENT-{n}", {"region": "Azure"}, region=f"r{n}") for n in range(5)]
        for size in (1, 2, 5, 6):
            with self.subTest(size=size), patch.object(merged_model, "VALUE_ROWS", size):
                found = read(Warehouse([row("Azure", "vm-1")], rows))
                assert found is not None
                self.assertEqual(sorted(found.values), [f"ENT-{n}" for n in range(5)])

    def test_values_without_their_sources_are_not_used(self) -> None:
        held = values_row("ENT-1", {}, region="eastus")
        held[-1] = None
        self.refused(Warehouse([row("Azure", "vm-1")], [held]), "which source supplied")

    def test_every_attribute_of_the_merged_record_is_given_or_left_out_by_name(self) -> None:
        left_out = {
            # The home's own.
            "canonical_name",
            "entity_type",
            "c4_level",
            # What the model works out, or a design states.
            "exploitation_state",
            "pattern_conformance",
            "pattern_id",
            "pattern_role",
        }
        given = set(merged_model.MERGED_ATTRIBUTES)
        self.assertEqual(len(given), len(merged_model.MERGED_ATTRIBUTES))
        self.assertEqual(given | left_out, set(CANONICAL_ATTRIBUTES))
        self.assertFalse(given & left_out)


if __name__ == "__main__":
    unittest.main()
