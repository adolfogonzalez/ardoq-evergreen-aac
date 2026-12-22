"""The in-memory Ardoq the tests push to: a refused batch request leaves nothing
behind (assumption A15), and the look-ups its upserts read see what a test wrote
to the stores directly."""

import copy
import unittest
from typing import Any, Dict, List, Tuple, Type

from _fake_ardoq import FakeArdoq, UnresolvedBatchIdError

BY_NAME = ["name", "rootWorkspace"]
BY_ENDS = ["source", "target", "type"]


def component(name: str, workspace: str, batch_id: str = "", **body: Any) -> Dict[str, Any]:
    entry: Dict[str, Any] = {
        "uniqueBy": BY_NAME,
        "body": {"rootWorkspace": workspace, "name": name, "typeId": "ct-general", **body},
    }
    if batch_id:
        entry["batchId"] = batch_id
    return entry


def reference(source: str, target: str, kind: Any = 1, **body: Any) -> Dict[str, Any]:
    return {"uniqueBy": BY_ENDS, "body": {"source": source, "target": target, "type": kind, **body}}


def held(server: FakeArdoq) -> Tuple[List[Any], List[Any], int]:
    """Everything a request may change, order included, as a copy."""
    return copy.deepcopy(
        (
            list(server.components.items()),
            list(server.references.items()),
            server._seq,  # pyright: ignore[reportPrivateUsage]
        )
    )


class FakeCase(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Estate")

    def apply(self, request: Dict[str, Any]) -> None:
        self.server._apply_batch(request)  # pyright: ignore[reportPrivateUsage]

    def upsert(self, *entries: Dict[str, Any]) -> None:
        self.apply({"components": {"upsert": list(entries)}})

    def link(self, *entries: Dict[str, Any]) -> None:
        self.apply({"references": {"upsert": list(entries)}})

    def id_of(self, name: str) -> str:
        found = self.server.component_named(self.ws, name)
        assert found is not None, name
        return str(found["_id"])

    def seeded(self) -> Dict[str, str]:
        """A parent with two children, a loose component and two references."""
        self.upsert(
            component("parent", self.ws, "p", customFields={"Owner": "kept"}),
            component("first", self.ws, "a", parent="p"),
            component("second", self.ws, "b", parent="p"),
            component("loose", self.ws),
        )
        ids = {name: self.id_of(name) for name in ("parent", "first", "second", "loose")}
        self.link(
            reference(ids["first"], ids["second"], description="as synced"),
            reference(ids["loose"], ids["first"]),
        )
        return ids


class RollbackTest(FakeCase):
    def refused(
        self, request: Dict[str, Any], message: str, error: Type[Exception] = ValueError
    ) -> None:
        before = held(self.server)
        stores = (self.server.components, self.server.references)
        with self.assertRaisesRegex(error, message):
            self.apply(request)
        self.assertEqual(held(self.server), before)
        # As with the copy the fake once restored, each store is a new mapping.
        self.assertIsNot(self.server.components, stores[0])
        self.assertIsNot(self.server.references, stores[1])
        self.assertEqual(self.server.batch_requests[-1], request)

    def test_a_request_refused_at_its_last_upsert_leaves_no_earlier_one(self) -> None:
        ids = self.seeded()
        self.refused(
            {
                "components": {
                    "upsert": [
                        component("new", self.ws, "n", parent=ids["parent"]),
                        component("first", self.ws, description="changed"),
                        component("first", self.ws, description="changed again"),
                        component("parent", self.ws, customFields={"Owner": None, "Tier": 1}),
                        component("no type", self.ws) | {"uniqueBy": ["name"]},
                    ]
                }
            },
            "Unsupported component uniqueBy",
        )
        self.assertIsNone(self.server.component_named(self.ws, "new"))

    def test_a_request_refused_at_a_reference_leaves_no_component_or_reference(self) -> None:
        ids = self.seeded()
        self.refused(
            {
                "components": {"upsert": [component("new", self.ws, "n")]},
                "references": {
                    "upsert": [
                        reference("n", ids["loose"]),
                        reference(ids["first"], ids["second"], description="changed"),
                        reference("never defined", ids["loose"]),
                    ]
                },
            },
            "neither a batchId",
            UnresolvedBatchIdError,
        )

    def test_a_request_refused_after_its_updates_and_creates_leaves_none(self) -> None:
        ids = self.seeded()
        reference_id = next(iter(self.server.references))
        self.refused(
            {
                "components": {
                    "create": [component("made", self.ws, "m") | {"uniqueBy": None}],
                    "update": [
                        {
                            "id": ids["parent"],
                            "ifVersionMatch": "latest",
                            "body": {"description": "changed", "customFields": {"Owner": "x"}},
                        }
                    ],
                },
                "references": {
                    "create": [{"body": {"source": "m", "target": ids["loose"], "type": 2}}],
                    "update": [
                        {
                            "id": reference_id,
                            "ifVersionMatch": "latest",
                            "body": {"target": ids["loose"], "description": "moved"},
                        },
                        {"id": "r-none", "ifVersionMatch": "latest", "body": {}},
                    ],
                },
            },
            "No record 'r-none' to update",
        )

    def test_a_request_refused_after_its_deletes_puts_them_back_where_they_were(self) -> None:
        ids = self.seeded()
        # The rename is checked last (A15), after every delete was made: the
        # first child, the two references that end at it (A13) and the one the
        # request names are gone by then.
        self.upsert(component("third", self.ws))
        self.link(reference(ids["loose"], ids["second"], 2))
        self.refused(
            {
                "components": {
                    "update": [
                        {
                            "id": ids["second"],
                            "ifVersionMatch": "latest",
                            "body": {"name": "loose"},
                        }
                    ],
                    "delete": [{"id": ids["first"]}],
                },
                "references": {"delete": [{"match": {"type": 2}}]},
            },
            "Duplicate component name 'loose'",
        )
        self.assertEqual(
            [c["name"] for c in self.server.components.values()],
            ["parent", "first", "second", "loose", "third"],
        )

    def test_a_delete_refused_for_the_child_it_would_orphan_removes_nothing(self) -> None:
        ids = self.seeded()
        self.refused(
            {"components": {"delete": [{"id": ids["parent"]}, {"id": ids["first"]}]}},
            "Deleting a parent of",
        )

    def test_a_refused_request_gives_back_the_ids_it_took(self) -> None:
        self.seeded()
        with self.assertRaises(ValueError):
            self.upsert(component("one", self.ws), component("two", self.ws) | {"uniqueBy": []})
        self.upsert(component("three", self.ws))
        self.assertEqual(self.id_of("three"), "c-8")

    def test_a_request_that_is_applied_keeps_its_stores(self) -> None:
        stores = (self.server.components, self.server.references)
        self.seeded()
        self.assertIs(self.server.components, stores[0])
        self.assertIs(self.server.references, stores[1])

    def test_a_refused_request_puts_records_back_in_the_order_they_were_written(self) -> None:
        # Written by hand under keys whose order is not the order they sort in.
        for key in ("zeta", "alpha", "mid"):
            self.server.components[key] = {
                "_id": key,
                "rootWorkspace": self.ws,
                "name": key,
                "typeId": "ct-general",
            }
        for key, source in (("r-late", "zeta"), ("r-early", "alpha")):
            self.server.references[key] = {
                "_id": key,
                "source": source,
                "target": "mid",
                "type": 1,
                "rootWorkspace": self.ws,
            }
        update = {"id": "mid", "ifVersionMatch": "latest", "body": {"name": "zeta"}}
        self.refused(
            {"components": {"update": [update], "delete": [{"id": "alpha"}]}},
            "Duplicate component name 'zeta'",
        )
        self.assertEqual(list(self.server.components), ["zeta", "alpha", "mid"])
        self.assertEqual(list(self.server.references), ["r-late", "r-early"])
        # And when the request removed nothing before it was refused.
        self.refused({"components": {"update": [update]}}, "Duplicate component name 'zeta'")
        self.assertEqual(list(self.server.components), ["zeta", "alpha", "mid"])

    def test_a_record_held_from_before_a_refused_request_is_no_longer_the_store_s(self) -> None:
        ids = self.seeded()
        reference_id = next(iter(self.server.references))
        untouched = self.server.components[ids["loose"]]
        changed = self.server.components[ids["parent"]]
        fields = changed["customFields"]
        linked = self.server.references[reference_id]
        with self.assertRaises(ValueError):
            self.upsert(
                component("parent", self.ws, description="changed"),
                component("no type", self.ws) | {"uniqueBy": ["name"]},
            )
        for kept, key in ((untouched, ids["loose"]), (changed, ids["parent"])):
            self.assertIsNot(self.server.components[key], kept)
        self.assertIsNot(self.server.components[ids["parent"]]["customFields"], fields)
        self.assertIsNot(self.server.references[reference_id], linked)
        # Writing to what was held changes nothing the fake answers with.
        untouched["name"] = "written after"
        fields["Owner"] = "written after"
        linked["description"] = "written after"
        self.assertEqual(self.server.components[ids["loose"]]["name"], "loose")
        self.assertEqual(self.server.components[ids["parent"]]["customFields"], {"Owner": "kept"})
        self.assertEqual(self.server.references[reference_id]["description"], "as synced")

    def test_a_record_held_across_an_applied_request_is_still_the_store_s(self) -> None:
        ids = self.seeded()
        untouched = self.server.components[ids["loose"]]
        self.upsert(component("parent", self.ws, description="changed"))
        self.assertIs(self.server.components[ids["loose"]], untouched)


class PlantedValueTest(FakeCase):
    """A test may write anything to a store. A ``parent``, ``source`` or
    ``target`` that cannot be looked up refuses the next request, whether or not
    it deletes anything, and the request leaves nothing behind."""

    def refused_for(self, request: Dict[str, Any]) -> None:
        before = held(self.server)
        with self.assertRaisesRegex(TypeError, "unhashable"):
            self.apply(request)
        self.assertEqual(held(self.server), before)

    def test_a_parent_that_cannot_be_looked_up_refuses_a_request(self) -> None:
        ids = self.seeded()
        create = {"create": [component("new", self.ws) | {"uniqueBy": None}]}
        for planted in (["x"], {"x": 1}):
            self.server.components[ids["second"]]["parent"] = planted
            for request in (
                {"components": create},
                {"components": {"upsert": [component("new", self.ws)]}},
                {"components": {"delete": [{"id": ids["loose"]}]}},
                {"references": {"delete": [{"match": {"type": 1}}]}},
            ):
                with self.subTest(
                    planted=planted,
                    request=sorted(request["components"])
                    if "components" in request
                    else "references",
                ):
                    self.refused_for(request)
        self.server.components[ids["second"]]["parent"] = ids["parent"]
        self.apply({"components": create})
        self.assertIsNotNone(self.server.component_named(self.ws, "new"))

    def test_an_end_that_cannot_be_looked_up_refuses_a_request(self) -> None:
        ids = self.seeded()
        reference_id = next(iter(self.server.references))
        for end in ("source", "target"):
            kept = self.server.references[reference_id][end]
            self.server.references[reference_id][end] = ["x"]
            for request in (
                {"components": {"upsert": [component("new", self.ws)]}},
                {"components": {"delete": [{"id": ids["loose"]}]}},
            ):
                with self.subTest(end=end, request=sorted(request["components"])):
                    self.refused_for(request)
            self.server.references[reference_id][end] = kept
        self.upsert(component("new", self.ws))


class LookUpTest(FakeCase):
    def test_an_upsert_finds_a_component_a_test_renamed_or_wrote_by_hand(self) -> None:
        ids = self.seeded()
        self.server.components[ids["loose"]]["name"] = "renamed by hand"
        self.server.components["by-hand"] = {
            "_id": "by-hand",
            "rootWorkspace": self.ws,
            "name": "written by hand",
            "typeId": "ct-general",
        }
        self.upsert(
            component("renamed by hand", self.ws, description="found"),
            component("written by hand", self.ws, description="found"),
            component("loose", self.ws),
        )
        self.assertEqual(self.server.components[ids["loose"]]["description"], "found")
        self.assertEqual(self.server.components["by-hand"]["description"], "found")
        self.assertEqual(len(self.server.components), 6)

    def test_an_upsert_does_not_find_a_component_a_test_removed(self) -> None:
        ids = self.seeded()
        del self.server.components[ids["loose"]]
        self.upsert(component("loose", self.ws))
        self.assertNotEqual(self.id_of("loose"), ids["loose"])

    def test_an_upsert_of_a_name_two_components_hold_is_refused(self) -> None:
        ids = self.seeded()
        self.server.components["twin"] = {**self.server.components[ids["loose"]], "_id": "twin"}
        with self.assertRaisesRegex(ValueError, "Ambiguous component upsert for name 'loose'"):
            self.upsert(component("loose", self.ws))

    def test_a_name_is_looked_up_in_its_own_workspace(self) -> None:
        other = self.server.create_workspace("Other")
        self.upsert(component("same", self.ws), component("same", other))
        self.upsert(component("same", other, description="the other"))
        self.assertEqual(len(self.server.components), 2)
        self.assertNotIn("description", self.server.components[self.id_of("same")])

    def test_a_name_sent_as_a_number_is_not_the_text_it_reads_as(self) -> None:
        # The first upsert finds the component named "5" and leaves it named 5,
        # which the second, asking for "5" as every upsert does, no longer finds.
        self.upsert(component("5", self.ws))
        number: Any = 5
        self.upsert(component(number, self.ws), component(number, self.ws))
        self.assertEqual([c["name"] for c in self.server.components.values()], [5, 5])

    def test_a_component_held_under_no_text_is_passed_over(self) -> None:
        # Neither can be a key of the look-up, and neither is what an upsert asks for.
        self.server.components["listed"] = {"_id": "listed", "rootWorkspace": self.ws, "name": []}
        self.server.components["placed"] = {"_id": "placed", "rootWorkspace": {}, "name": "x"}
        self.upsert(component("x", self.ws))
        self.assertEqual(len(self.server.components), 3)

    def test_a_request_s_later_upsert_finds_what_its_earlier_one_made(self) -> None:
        self.upsert(
            component("same", self.ws, "s", description="first"),
            component("same", self.ws, "s", description="second"),
        )
        self.assertEqual([c["description"] for c in self.server.components.values()], ["second"])

    def test_an_upsert_finds_what_the_request_created(self) -> None:
        ids = self.seeded()
        self.apply(
            {
                "references": {
                    "create": [
                        {"body": {"source": ids["parent"], "target": ids["loose"], "type": 3}}
                    ]
                }
            }
        )
        self.link(reference(ids["parent"], ids["loose"], 3, description="found"))
        self.assertEqual(len(self.server.references), 3)
        self.assertEqual(list(self.server.references.values())[-1]["description"], "found")

    def test_a_reference_upsert_changes_the_first_of_two_alike(self) -> None:
        ids = self.seeded()
        first = next(iter(self.server.references))
        self.server.references["twin"] = {**self.server.references[first], "_id": "twin"}
        self.link(reference(ids["first"], ids["second"], description="changed"))
        self.assertEqual(self.server.references[first]["description"], "changed")
        self.assertEqual(self.server.references["twin"]["description"], "as synced")

    def test_a_request_s_later_reference_upsert_finds_its_earlier_one(self) -> None:
        ids = self.seeded()
        self.link(
            reference(ids["parent"], ids["loose"], 4, description="first"),
            reference(ids["parent"], ids["loose"], 4, description="second"),
            reference(ids["parent"], ids["loose"], 5),
        )
        kinds = [(r["type"], r.get("description")) for r in self.server.references.values()]
        self.assertEqual(kinds[2:], [(4, "second"), (5, None)])

    def test_a_reference_type_that_cannot_be_looked_up_is_still_matched(self) -> None:
        ids = self.seeded()
        kind = {"name": "depends"}
        self.link(reference(ids["parent"], ids["loose"], kind, description="first"))
        self.link(
            reference(ids["parent"], ids["loose"], kind, description="second"),
            reference(ids["first"], ids["second"], description="changed"),
        )
        self.assertEqual(len(self.server.references), 3)
        self.assertEqual(
            [r.get("description") for r in self.server.references.values()],
            ["changed", None, "second"],
        )


if __name__ == "__main__":
    unittest.main()
