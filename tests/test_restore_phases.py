"""The phases a large restore is sent in, and its check once sent."""

import unittest
from typing import Any, Dict, List, Optional

from ardoq_sync.sync.restore_phases import restore_phases, unrestored


def delete(kind: str, record_id: str) -> Dict[str, Any]:
    return {"op": "delete", "type": kind, "match": {"type": kind, "where": {"_id": record_id}}}


def create(kind: str, batch_id: Optional[str] = None, **data: Any) -> Dict[str, Any]:
    op: Dict[str, Any] = {"op": "create", "type": kind, "data": data}
    if batch_id:
        op["batchId"] = batch_id
    return op


def update(kind: str, record_id: str, **data: Any) -> Dict[str, Any]:
    return {"op": "update", "type": kind, "match": {"where": {"_id": record_id}}, "data": data}


def component(cid: str, name: str, parent: Optional[str] = None) -> Dict[str, Any]:
    return {"_id": cid, "name": name, "typeId": "t", "parent": parent}


LIVE = [
    component("root", "Root"),
    component("rogue", "Rogue", "root"),
    component("rogue-child", "Rogue child", "rogue"),
    component("kept", "Kept", "rogue"),
]


class TestPhases(unittest.TestCase):
    def setUp(self) -> None:
        self.ops: List[Dict[str, Any]] = [
            delete("component", "rogue"),
            delete("reference", "r-old"),
            delete("component", "rogue-child"),
            update("component", "kept", parent="root"),
            create("component", "lost", name="Lost", parent="root"),
            create("component", "lost-child", name="Lost child", parent="lost"),
            update("component", "kept-2", parent="lost"),
            create("reference", source="lost", target="kept", type=1),
            create("reference", source="root", target="kept", type=1),
        ]
        self.phases = restore_phases(self.ops, LIVE)

    def test_the_phases_come_in_an_order_each_can_be_sent_in(self) -> None:
        self.assertEqual(
            [phase.name for phase in self.phases],
            [
                "reference deletes",
                "updates",
                "creates",
                "component deletes at depth 2",
                "component deletes at depth 1",
            ],
        )

    def test_every_create_and_what_refers_to_one_is_one_transaction(self) -> None:
        creates = next(phase for phase in self.phases if phase.name == "creates")
        self.assertTrue(creates.atomic)
        self.assertEqual(creates.operations, self.ops[4:8])
        self.assertTrue(all(not p.atomic for p in self.phases if p is not creates))

    def test_updates_and_references_between_existing_components_go_first(self) -> None:
        updates = next(phase for phase in self.phases if phase.name == "updates")
        self.assertEqual(updates.operations, [self.ops[3], self.ops[8]])

    def test_every_operation_is_sent_once(self) -> None:
        sent = [op for phase in self.phases for op in phase.operations]
        self.assertEqual(sorted(map(repr, sent)), sorted(map(repr, self.ops)))

    def test_a_phase_with_nothing_to_send_is_left_out(self) -> None:
        phases = restore_phases([update("component", "kept", name="Kept")], LIVE)
        self.assertEqual([phase.name for phase in phases], ["updates"])


class TestCheck(unittest.TestCase):
    def test_the_same_shape_under_new_ids_is_restored(self) -> None:
        backup = [component("a", "A"), component("b", "B", "a")]
        live = [component("a2", "A"), component("b", "B", "a2")]
        references = [{"source": "a", "target": "b", "type": 1}]
        live_references = [{"source": "a2", "target": "b", "type": 1}]
        self.assertEqual(unrestored(backup, references, live, live_references), 0)

    def test_each_missing_or_extra_record_counts(self) -> None:
        backup = [component("a", "A"), component("b", "B", "a")]
        live = [component("a", "A"), component("x", "Extra")]
        references = [{"source": "a", "target": "b", "type": 1}]
        self.assertEqual(unrestored(backup, references, live, []), 3)


if __name__ == "__main__":
    unittest.main()
