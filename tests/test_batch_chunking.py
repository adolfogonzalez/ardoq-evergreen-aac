"""Chunking must produce self-contained requests.

A batchId is a correlation id scoped to one request, so any operation naming one
has to travel with the operation that defines it.
"""

import unittest
from typing import Any, Dict, List, Optional, Set

from ardoq_sync.sync import batch_ops
from ardoq_sync.sync.batch_ops import batch_dependencies, component_depths

# Small enough that a few hundred operations cross several chunk boundaries.
SIZE = 100


def chunk_operations(operations: List[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    return batch_ops.chunk_operations(operations, SIZE)


def component(batch_id: str, parent: Optional[str] = None):
    data = {"rootWorkspace": "ws", "name": batch_id}
    if parent:
        data["parent"] = parent
    return {"op": "upsert", "type": "component", "batchId": batch_id, "data": data}


def reference(source: str, target: str):
    return {
        "op": "upsert",
        "type": "reference",
        "data": {"rootWorkspace": "ws", "source": source, "target": target, "type": "Contains"},
    }


def unresolved_in(chunk: List[Dict[str, Any]]) -> List[str]:
    """batchIds a chunk refers to but never defines."""
    defined: Set[str] = set()
    missing: List[str] = []
    for op in chunk:
        for dep in batch_dependencies(op):
            if dep not in defined:
                missing.append(dep)
        if op.get("batchId"):
            defined.add(op["batchId"])
    return missing


class TestChunkingBasics(unittest.TestCase):
    def test_operations_without_dependencies_chunk_by_size(self) -> None:
        ops: List[Dict[str, Any]] = [
            {"op": "delete", "type": "component", "match": {}} for _ in range(250)
        ]
        chunks = chunk_operations(ops)
        self.assertEqual([len(c) for c in chunks], [100, 100, 50])

    def test_the_default_size_is_five_hundred(self) -> None:
        ops: List[Dict[str, Any]] = [
            {"op": "delete", "type": "component", "match": {}} for _ in range(1_100)
        ]
        self.assertEqual([len(c) for c in batch_ops.chunk_operations(ops)], [500, 500, 100])

    def test_a_small_batch_is_a_single_chunk(self):
        self.assertEqual(len(chunk_operations([component("a")])), 1)

    def test_empty_input_yields_no_chunks(self):
        self.assertEqual(chunk_operations([]), [])

    def test_every_operation_is_sent_at_least_once(self):
        ops = [component(f"c{i}") for i in range(250)]
        sent = {op["batchId"] for chunk in chunk_operations(ops) for op in chunk}
        self.assertEqual(sent, {f"c{i}" for i in range(250)})

    def test_chunks_respect_the_size_limit(self):
        ops = [component("root")] + [component(f"c{i}", parent="root") for i in range(250)]
        ops += [reference("root", f"c{i}") for i in range(250)]
        for chunk in chunk_operations(ops):
            self.assertLessEqual(len(chunk), SIZE)


class TestSelfContainment(unittest.TestCase):
    def test_a_dependency_in_an_earlier_chunk_is_repeated(self):
        ops = [component("root")]
        ops += [component(f"c{i}", parent="root") for i in range(150)]
        chunks = chunk_operations(ops)
        self.assertGreater(len(chunks), 1)
        for chunk in chunks:
            self.assertEqual(unresolved_in(chunk), [])

    def test_references_carry_both_endpoints(self):
        ops = [component(f"c{i}") for i in range(120)]
        ops += [reference("c0", f"c{i}") for i in range(1, 120)]
        for chunk in chunk_operations(ops):
            self.assertEqual(unresolved_in(chunk), [])

    def test_ancestor_chains_are_pulled_in_transitively(self):
        ops = [
            component("a"),
            component("b", parent="a"),
            component("c", parent="b"),
            component("d", parent="c"),
        ]
        ops += [{"op": "delete", "type": "component", "match": {}} for _ in range(99)]
        ops.append(reference("a", "d"))
        for chunk in chunk_operations(ops):
            self.assertEqual(unresolved_in(chunk), [])

    def test_a_large_tree_is_fully_self_contained(self):
        ops = [component("root")]
        ops += [component(f"r{i}", parent="root") for i in range(20)]
        ops += [component(f"n{i}", parent=f"r{i % 20}") for i in range(500)]
        ops += [reference(f"r{i % 20}", f"n{i}") for i in range(500)]
        chunks = chunk_operations(ops)
        for chunk in chunks:
            self.assertEqual(unresolved_in(chunk), [])
        self.assertGreater(len(chunks), 5)

    def test_references_to_real_component_ids_need_no_definition(self):
        # Restore operations address existing components by _id, not batchId.
        ops = [reference("c-123", "c-456") for _ in range(150)]
        chunks = chunk_operations(ops)
        self.assertEqual([len(c) for c in chunks], [100, 50])


class TestOperationOrdering(unittest.TestCase):
    def test_a_definition_always_precedes_its_use(self) -> None:
        ops = [component("root")]
        ops += [component(f"c{i}", parent="root") for i in range(150)]
        ops += [reference("root", f"c{i}") for i in range(150)]
        for chunk in chunk_operations(ops):
            defined: Set[str] = set()
            for op in chunk:
                for dep in batch_dependencies(op):
                    if dep in {o.get("batchId") for o in chunk if o.get("batchId")}:
                        self.assertIn(dep, defined)
                if op.get("batchId"):
                    defined.add(op["batchId"])

    def test_siblings_of_an_earlier_chunk_bring_their_ancestors_first(self) -> None:
        # A reference between two siblings whose shared ancestor
        # sat in an earlier chunk was repeated as [child1, root, child2], so child1
        # named root's batchId before root defined it.
        ops = [component("root"), component("child1", "root"), component("child2", "root")]
        ops += [component(f"filler{i}") for i in range(SIZE)]
        ops.append(reference("child1", "child2"))
        chunks = chunk_operations(ops)
        repeated = [
            op.get("batchId")
            for op in chunks[-1]
            if not str(op.get("batchId")).startswith("filler")
        ]
        self.assertEqual(repeated, ["root", "child1", "child2", None])
        for chunk in chunks:
            with self.subTest(chunk=len(chunk)):
                self.assertEqual(unresolved_in(chunk), [])

    def test_a_deep_chain_is_repeated_root_first(self) -> None:
        ops = [component("a"), component("b", "a"), component("c", "b"), component("d", "c")]
        ops += [component(f"filler{i}") for i in range(SIZE)]
        ops.append(reference("d", "a"))
        last = chunk_operations(ops)[-1]
        repeated = [
            op.get("batchId") for op in last if not str(op.get("batchId")).startswith("filler")
        ]
        self.assertEqual(repeated, ["a", "b", "c", "d", None])
        self.assertEqual(unresolved_in(last), [])

    def test_a_parent_cycle_ends(self) -> None:
        ops = [component("a", "b"), component("b", "a")]
        ops += [component(f"filler{i}") for i in range(SIZE)]
        ops.append(reference("a", "b"))
        self.assertTrue(chunk_operations(ops))

    def test_dependency_extraction_ignores_non_string_values(self):
        op = {"data": {"parent": None, "source": 42, "target": "t"}}
        self.assertEqual(batch_dependencies(op), ["t"])

    def test_operations_without_data_have_no_dependencies(self):
        self.assertEqual(batch_dependencies({"op": "delete"}), [])


class TestComponentDepths(unittest.TestCase):
    def test_each_component_is_as_deep_as_its_ancestors_are_many(self) -> None:
        components: List[Dict[str, Any]] = [
            {"_id": "leaf", "parent": "mid"},
            {"_id": "mid", "parent": "root"},
            {"_id": "root", "parent": None},
            {"_id": "stray", "parent": "not-in-the-workspace"},
            {"name": "no id"},
        ]
        self.assertEqual(component_depths(components), {"leaf": 2, "mid": 1, "root": 0, "stray": 0})

    def test_a_cycle_ends_the_walk(self) -> None:
        depths = component_depths(
            [{"_id": "a", "parent": "b"}, {"_id": "b", "parent": "a"}, {"_id": "c", "parent": "a"}]
        )
        self.assertEqual(sorted(depths), ["a", "b", "c"])
        self.assertEqual(depths["c"], depths["a"] + 1)

    def test_a_chain_deeper_than_the_recursion_limit_is_walked_once(self) -> None:
        depth = 50_000
        chain: List[Dict[str, Any]] = [
            {"_id": str(i), "parent": str(i - 1) if i else None} for i in reversed(range(depth))
        ]
        depths = component_depths(chain)
        self.assertEqual((depths["0"], depths[str(depth - 1)]), (0, depth - 1))


if __name__ == "__main__":
    unittest.main()
