"""A part of a listed component that its source could not read this run is
shown as last read (ADR 0064): its fields and its connections come back in the
tree with the day they were read, and only a run that reads the part again
changes them.

This is about the tree a run hands to Ardoq, to Bronze and to the read model.
A reference that leaves the tree leaves the fields and the read model; the one
Ardoq already holds for it goes only after two whole reads that do not state
it (tests/test_azure_migrate_runs.py)."""

import dataclasses
import hashlib
import json
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags
from test_azure_migrate_dependencies import (
    ROWS,
    VM_202,
    VM_303,
    ExportArm,
    FakeStorage,
    accepted,
    answer,
    calls,
    csv_file,
    succeeded,
    three_machines,
    with_dependencies,
)
from test_azure_migrate_vmware import MigrateTestCase, tree
from test_connector_vmware import VM_101
from test_manager import TreeStub
from test_unread_kinds import Memory, RunnerCase

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.models import CarriedFacet, FacetJoiner, ResourceNode
from ardoq_sync.sync.carried_facets import carry_facets, facets_of
from ardoq_sync.sync.unread_kinds import DIGEST, FACETS, facet_file, forget
from ardoq_sync.utils.exceptions import IntegrationError

KEY = "ws|Estate"
SERVER = "Server"
FACET = CarriedFacet(
    name="calls",
    resource_type=SERVER,
    unread_field="calls_unread",
    since_field="calls_last_read",
    fields=("calls_status", "calls_count"),
    connection_prefix="server-",
)
FILE = facet_file(KEY, FACET.name)
DAY1, DAY2 = "2026-12-01", "2026-12-02"


def server(node_id: str, calls: Sequence[str] = (), **fields: Any) -> ResourceNode:
    return ResourceNode(
        id=node_id,
        name=node_id,
        depth=1,
        source="Estate",
        parent_id="root",
        resource_type=SERVER,
        connections=["host-1", *calls],
        extra_fields=dict(fields),
    )


def read() -> List[ResourceNode]:
    return [
        server("server-a", ["server-b"], calls_status="Reported", calls_count=1),
        server("server-b", calls_status="Reported", calls_count=0),
    ]


def unread() -> List[ResourceNode]:
    return [
        server("server-a", calls_status="Not reported", calls_unread=True),
        server("server-b", calls_status="Not reported", calls_unread=True),
    ]


class TestCarriedFacets(unittest.TestCase):
    def setUp(self) -> None:
        self.memory = Memory()
        self.entry: Dict[str, Any] = {}

    def carry(self, nodes: Sequence[ResourceNode], day: str = DAY1, facets: Any = (FACET,)):
        return carry_facets(self.entry, KEY, nodes, facets, day, self.memory)

    def test_what_was_read_is_kept_and_given_back_when_the_part_is_not_read(self) -> None:
        self.assertEqual(self.carry(read()), ({"calls": 0}, []))
        nodes = unread()
        self.assertEqual(self.carry(nodes, DAY2), ({"calls": 2}, []))
        first, second = nodes
        self.assertEqual(first.connections, ["host-1", "server-b"])
        self.assertEqual(
            first.extra_fields,
            # The status the connector wrote this run stands.
            {"calls_status": "Not reported", "calls_count": 1, "calls_last_read": DAY1},
        )
        self.assertEqual(second.connections, ["host-1"])
        self.assertEqual(second.extra_fields["calls_last_read"], DAY1)
        self.assertEqual(self.entry[FACETS]["calls"]["carried"], 2)
        # A third run that cannot read it either still shows the first day's.
        again = unread()
        self.carry(again, "2026-12-03")
        self.assertEqual(again[0].connections, ["host-1", "server-b"])
        self.assertEqual(again[0].extra_fields["calls_last_read"], DAY1)

    def test_only_a_read_takes_a_connection_out_of_the_tree(self) -> None:
        self.carry(read())
        self.carry(unread(), DAY2)
        nodes = [
            server("server-a", calls_status="Reported", calls_count=0),
            server("server-b", calls_status="Reported", calls_count=0),
        ]
        self.assertEqual(self.carry(nodes, "2026-12-03"), ({"calls": 0}, []))
        self.assertEqual(nodes[0].connections, ["host-1"])
        self.assertNotIn("calls_last_read", nodes[0].extra_fields)
        # And a later run that cannot read it shows that read, not the first.
        later = unread()
        self.carry(later, "2026-12-04")
        self.assertEqual(later[0].connections, ["host-1"])
        self.assertEqual(later[0].extra_fields["calls_last_read"], "2026-12-03")

    def test_one_node_unread_does_not_touch_the_others(self) -> None:
        self.carry(read())
        nodes = [unread()[0], server("server-b", calls_status="Reported", calls_count=3)]
        self.assertEqual(self.carry(nodes, DAY2), ({"calls": 1}, []))
        self.assertEqual(nodes[0].connections, ["host-1", "server-b"])
        self.assertEqual(nodes[1].extra_fields, {"calls_status": "Reported", "calls_count": 3})
        kept = json.loads(self.memory.kinds[FILE])
        self.assertEqual((kept["server-a"]["day"], kept["server-b"]["day"]), (DAY1, DAY2))

    def test_a_reference_to_a_node_the_tree_no_longer_holds_is_not_drawn(self) -> None:
        self.carry(read())
        nodes = unread()[:1]
        self.carry(nodes, DAY2)
        self.assertEqual(nodes[0].connections, ["host-1"])
        self.assertEqual(nodes[0].extra_fields["calls_count"], 1)

    def test_a_node_nothing_was_kept_of_is_given_nothing(self) -> None:
        nodes = unread()
        self.assertEqual(self.carry(nodes), ({"calls": 0}, []))
        self.assertEqual(nodes[0].extra_fields, {"calls_status": "Not reported"})
        self.assertEqual(nodes[0].connections, ["host-1"])

    def test_a_node_of_another_kind_or_a_carried_one_is_left_alone(self) -> None:
        other = server("server-c", ["server-a"], calls_unread=True)
        other.resource_type = "Router"
        self.carry([*read(), other])
        self.assertNotIn("server-c", json.loads(self.memory.kinds[FILE]))
        self.assertTrue(other.extra_fields["calls_unread"])

    def test_a_file_that_is_not_what_was_kept_gives_nothing_back(self) -> None:
        for spoiled in (
            None,
            "not json",
            json.dumps({"server-a": {"day": DAY1, "fields": {}, "connections": ["server-z"]}}),
        ):
            with self.subTest(spoiled=spoiled):
                self.memory, self.entry = Memory(), {}
                self.carry(read())
                if spoiled is None:
                    del self.memory.kinds[FILE]
                else:
                    self.memory.kinds[FILE] = spoiled
                nodes = unread()
                self.assertEqual(self.carry(nodes, DAY2), ({"calls": 0}, []))
                self.assertEqual(nodes[0].connections, ["host-1"])

    def test_a_kept_text_of_another_shape_gives_nothing_back(self) -> None:
        for text in (
            "[]",
            '{"server-a": []}',
            '{"server-a": {"day": 1, "fields": {}, "connections": []}}',
            '{"server-a": {"day": "2026-12-01", "fields": {}, "connections": [7]}}',
        ):
            with self.subTest(text=text):
                self.memory.kinds[FILE] = text
                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                self.entry = {FACETS: {"calls": {DIGEST: digest}}}
                nodes = unread()
                self.assertEqual(self.carry(nodes, DAY2)[0], {"calls": 0})
                self.assertEqual(nodes[0].connections, ["host-1"])

    def test_a_store_that_fails_is_said_and_never_raises(self) -> None:
        store = MagicMock()
        store.load_carried_kind.side_effect = IntegrationError("down")
        store.save_carried_kind.side_effect = OSError("full")
        store.delete_carried_kind.side_effect = OSError("full")
        shown, unkept = carry_facets(self.entry, KEY, read(), (FACET,), DAY1, store)
        self.assertEqual((shown, unkept), ({"calls": 0}, ["calls"]))
        self.assertNotIn(DIGEST, self.entry[FACETS]["calls"])

    def test_a_facet_no_longer_named_is_forgotten_with_its_file(self) -> None:
        self.carry(read())
        self.assertIn(FILE, self.memory.kinds)
        self.assertEqual(self.carry(read(), DAY2, facets=()), ({}, []))
        self.assertNotIn(FILE, self.memory.kinds)
        self.assertNotIn(FACETS, self.entry)

    def test_a_source_that_is_gone_is_forgotten_with_what_was_kept(self) -> None:
        self.carry(read())
        state = {KEY: self.entry}
        self.assertEqual(forget(state, set(), self.memory), [KEY])
        self.assertEqual(self.memory.kinds, {})

    def test_a_facet_of_a_reference_type_keeps_and_gives_back_that_type_alone(self) -> None:
        typed = dataclasses.replace(FACET, reference_type="Calls")

        def node(**fields: Any) -> ResourceNode:
            made = server("server-a", **fields)
            # A reference of another type to a server is no part of the facet.
            made.relationships = [("server-c", "Runs On")]
            return made

        first = node(calls_status="Reported")
        first.relationships.append(("server-b", "Calls"))
        self.carry([first, server("server-b"), server("server-c")], facets=(typed,))
        kept = json.loads(self.memory.kinds[FILE])
        self.assertEqual(kept["server-a"]["connections"], ["server-b"])
        later = node(calls_status="Not reported", calls_unread=True)
        self.carry([later, server("server-b"), server("server-c")], DAY2, facets=(typed,))
        self.assertEqual(later.relationships, [("server-c", "Runs On"), ("server-b", "Calls")])
        self.assertEqual(later.connections, ["host-1"])

    def test_what_a_marked_node_says_this_run_is_kept_with_the_older_day(self) -> None:
        self.carry(read())
        # server-a's part is not read; it says a count others saw this run.
        nodes = [server("server-a", calls_count=5, calls_unread=True), read()[1]]
        self.carry(nodes, DAY2)
        self.assertEqual(nodes[0].extra_fields["calls_count"], 5)
        self.assertEqual(nodes[0].extra_fields["calls_last_read"], DAY1)
        kept = json.loads(self.memory.kinds[FILE])["server-a"]
        self.assertEqual((kept["day"], kept["fields"]["calls_count"]), (DAY1, 5))
        later = unread()
        self.carry(later, "2026-12-03")
        self.assertEqual(later[0].extra_fields["calls_count"], 5)
        self.assertEqual(later[0].extra_fields["calls_last_read"], DAY1)

    def test_a_facet_s_join_shows_and_keeps_what_it_makes_of_both(self) -> None:
        seen: List[Tuple[List[str], str, Dict[str, Any], str, Dict[str, Any]]] = []

        def join(nodes: Sequence[ResourceNode]) -> FacetJoiner:
            held = sorted(node.id for node in nodes)

            def joiner(
                node: ResourceNode,
                kept: Mapping[str, Any],
                kept_day: str,
                said: Mapping[str, Any],
                only: Optional[FrozenSet[str]] = None,
            ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
                self.assertIsNone(only)
                seen.append((held, node.id, dict(kept), kept_day, dict(said)))
                total = int(kept.get("calls_count", 0)) + int(said.get("calls_count", 0))
                return {"calls_count": total, "calls_status": "Kept"}, {"calls_count": total}

            return joiner

        joined = dataclasses.replace(FACET, join=join)
        self.carry(read(), facets=(joined,))
        self.assertEqual(seen, [])
        host = server("host-1")
        host.resource_type = "Host"
        nodes = [
            server("server-a", calls_count=2, calls_unread=True),
            server("server-b", calls_status="Reported", calls_count=0),
            server("server-c", calls_unread=True),
            host,
        ]
        self.carry(nodes, DAY2, facets=(joined,))
        # Made once from the whole tree, for the marked node of which something
        # was kept, with what was kept and what the node itself says this run.
        self.assertEqual(
            seen,
            [
                (
                    ["host-1", "server-a", "server-b", "server-c"],
                    "server-a",
                    {"calls_status": "Reported", "calls_count": 1},
                    DAY1,
                    {"calls_count": 2},
                )
            ],
        )
        # What it shows stands for the part: a field it does not show is gone.
        self.assertEqual(nodes[0].extra_fields, {"calls_count": 3, "calls_last_read": DAY1})
        self.assertEqual(nodes[0].connections, ["host-1", "server-b"])
        kept = json.loads(self.memory.kinds[FILE])["server-a"]
        self.assertEqual(kept["fields"], {"calls_count": 3, "calls_status": "Kept"})
        self.assertEqual(kept["day"], DAY1)

    def test_a_node_read_whole_joins_what_it_kept_of_nodes_no_read_names(self) -> None:
        seen: List[Tuple[str, Dict[str, Any], str, Dict[str, Any], Optional[FrozenSet[str]]]] = []

        def join(nodes: Sequence[ResourceNode]) -> FacetJoiner:
            def joiner(
                node: ResourceNode,
                kept: Mapping[str, Any],
                kept_day: str,
                said: Mapping[str, Any],
                only: Optional[FrozenSet[str]] = None,
            ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
                seen.append((node.id, dict(kept), kept_day, dict(said), only))
                count = int(said.get("calls_count", 0)) + len(only or ())
                return {"calls_count": count, "calls_status": "Joined"}, {"calls_count": count}

            return joiner

        joined = dataclasses.replace(FACET, unnamed_field="calls_unnamed", join=join)
        self.carry(
            [
                server(
                    "server-a", ["server-b", "server-c"], calls_status="Reported", calls_count=2
                ),
                server("server-b", calls_status="Reported", calls_count=0),
                server("server-c"),
            ],
            facets=(joined,),
        )
        self.assertEqual(seen, [])
        # server-c is still in the tree, but no read can name it: server-a,
        # read whole, no longer says it calls it, and server-b never did.
        nodes = [
            server("server-a", ["server-b"], calls_status="Reported", calls_count=1),
            server("server-b", calls_status="Reported", calls_count=0),
            server("server-c", calls_unread=True, calls_unnamed=True),
        ]
        self.carry(nodes, DAY2, facets=(joined,))
        said = {"calls_status": "Reported", "calls_count": 1}
        self.assertEqual(
            seen,
            [
                (
                    "server-a",
                    {"calls_status": "Reported", "calls_count": 2},
                    DAY1,
                    said,
                    frozenset({"server-c"}),
                )
            ],
        )
        # The reference stays, and the fields its join makes stand for the part.
        self.assertEqual(nodes[0].connections, ["host-1", "server-b", "server-c"])
        self.assertEqual(nodes[0].extra_fields, {"calls_count": 2})
        kept = json.loads(self.memory.kinds[FILE])["server-a"]
        self.assertEqual(
            kept,
            {
                "day": DAY2,
                "fields": {"calls_count": 2, "calls_status": "Joined"},
                "connections": ["server-b", "server-c"],
            },
        )

    def test_only_a_tuple_of_facets_names_any(self) -> None:
        self.assertEqual(facets_of((FACET, "calls")), (FACET,))
        self.assertEqual(facets_of([FACET]), ())
        self.assertEqual(facets_of(MagicMock()), ())


class Faceted(TreeStub):
    """A source whose only gap is a facet: it lists every kind it reads."""

    def __init__(self, nodes: List[ResourceNode]) -> None:
        super().__init__(nodes, "Estate", workspace="ws")
        self._report = dataclasses.replace(self._report, carried_facets=(FACET,))


def rooted(nodes: List[ResourceNode]) -> List[ResourceNode]:
    root = ResourceNode(id="root", name="root", depth=0, source="Estate", resource_type="Root")
    return [root, *nodes]


class TestAnEmptyTreeBesideAFacet(RunnerCase):
    """A source that lists every kind it reads and carries a facet, run after
    run through the tree runner: a run that returns no tree keeps what was read
    of the facet for the run that reads the tree again."""

    def test_what_was_read_outlives_a_run_with_no_tree(self) -> None:
        self.run_with(Faceted(rooted(read())))
        self.assertIn(FILE, self.memory.kinds)
        self.run_with(Faceted([]))
        self.assertIn(KEY, self.state)
        self.assertIn(FILE, self.memory.kinds)
        mgr, _ = self.run_with(Faceted(rooted(unread())))
        given = self.sent(mgr)["server-a"]
        self.assertIn("server-b", given["connections"])
        self.assertEqual(given["extra_fields"]["calls_count"], 1)


class Estate(TreeStub):
    """The VMware source as the tree runner sees it: the tree and the facets
    are the connector's own."""

    def __init__(self, source: VMwareConnector) -> None:
        super().__init__(list(tree(source).values()), "VMware", workspace="ws-vmware")
        self._report = dataclasses.replace(
            self._report, carried_facets=source.read_report().carried_facets
        )


class TestAnExportThatWasNotRead(RunnerCase, MigrateTestCase):
    """Through the tree runner: the tree keeps a machine's dependencies as last
    read until an export that was read no longer lists the pair."""

    def setUp(self) -> None:
        MigrateTestCase.setUp(self)
        RunnerCase.setUp(self)

    def run_on(self, day: int, export: Sequence[Any], served: Optional[bytes] = None):
        arm = ExportArm(export, [succeeded()], three_machines())
        storage = FakeStorage(*([] if served is None else [served]))
        source = VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, storage)
        )
        now = datetime(2026, 12, day, 8, tzinfo=timezone.utc)
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=now):
            mgr, logged = self.run_with(Estate(source))
        return self.sent(mgr), logged

    def test_a_connection_leaves_the_tree_only_with_an_export_that_was_read(self) -> None:
        nodes, logged = self.run_on(1, [accepted()], csv_file(*ROWS))
        web = nodes[VM_101]
        self.assertIn(VM_202, calls(web))
        self.assertEqual(
            web["extra_fields"][names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED
        )
        self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, web["extra_fields"])
        self.assertNotIn("shown as last read", logged)
        read_fields = dict(web["extra_fields"])

        # Refused, timed out, over a bound or unreadable: each is an export
        # that was not read, and none of them takes the connection out.
        failures: Sequence[Any] = (
            ([answer(403)], None),
            ([accepted()], b"not the file"),
            ([accepted()], answer(403)),
            ([TimeoutError("timed out")], None),
        )
        for offset, (export, served) in enumerate(failures):
            with self.subTest(export=export, served=served):
                nodes, logged = self.run_on(2 + offset, export, served)
                web = nodes[VM_101]["extra_fields"]
                self.assertIn(VM_202, calls(nodes[VM_101]))
                self.assertEqual(web[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
                self.assertEqual(web[names.DEPENDENCY_LAST_READ_FIELD], "2026-12-01")
                kept = {
                    name: value
                    for name, value in read_fields.items()
                    if name != names.DEPENDENCY_STATUS_FIELD
                }
                self.assertEqual({name: web.get(name) for name in kept}, kept)
                database = nodes[VM_202]["extra_fields"]
                self.assertEqual(database[names.DEPENDENCY_INBOUND_FIELD], 1)
                self.assertEqual(database[names.DEPENDENCY_LAST_READ_FIELD], "2026-12-01")
                # app-01 was not watched: nothing was read of it, so no day.
                application = nodes[VM_303]["extra_fields"]
                self.assertEqual(application[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
                self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, application)
                self.assertIn("shown as last read", logged)
                for held in nodes.values():
                    self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, held["extra_fields"])
                for record in self.memory.bronze["VMware_tree"]:
                    self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, json.dumps(record))

        # Read again, and web-01 no longer calls db-01: the tree says so. The
        # reference Ardoq holds goes after a second whole read
        # (tests/test_azure_migrate_runs.py).
        nodes, logged = self.run_on(9, [accepted()], csv_file(ROWS[3]))
        web = nodes[VM_101]
        self.assertNotIn(VM_202, calls(web))
        self.assertEqual(
            web["extra_fields"][names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED
        )
        self.assertEqual(web["extra_fields"][names.DEPENDENCY_OUTBOUND_FIELD], 0)
        self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, web["extra_fields"])
        self.assertNotIn(names.DEPENDENCY_TARGETS_FIELD, web["extra_fields"])
        self.assertNotIn("shown as last read", logged)

        # And an export not read after that shows that read, not the first.
        nodes, _ = self.run_on(10, [answer(403)])
        self.assertNotIn(VM_202, calls(nodes[VM_101]))
        self.assertEqual(
            nodes[VM_101]["extra_fields"][names.DEPENDENCY_LAST_READ_FIELD], "2026-12-09"
        )

    def test_a_machine_never_read_shows_nothing_and_no_day(self) -> None:
        nodes, logged = self.run_on(1, [answer(403)])
        for key in (VM_101, VM_202, VM_303):
            extra = nodes[key]["extra_fields"]
            self.assertEqual(extra[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
            self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, extra)
            self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, extra)
        self.assertNotIn("shown as last read", logged)

    def test_the_connector_names_the_facet_only_when_it_exports(self) -> None:
        self.assertEqual(
            VMwareConnector(MagicMock(), "https://vc.example.com").read_report().carried_facets, ()
        )
        arm = ExportArm([], [], three_machines())
        source = VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, FakeStorage())
        )
        (facet,) = source.read_report().carried_facets
        self.assertEqual(facet.resource_type, "VMwareVirtualMachine")
        self.assertEqual(facet.connection_prefix, "vmware-vm-")
        self.assertEqual(facet.since_field, names.DEPENDENCY_LAST_READ_FIELD)
        self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, facet.fields)
        self.assertIn(names.DEPENDENCIES_FIELD, facet.fields)
        self.assertEqual(
            set(facet.fields) - {names.DEPENDENCIES_FIELD},
            set(names.AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES)
            - {names.DEPENDENCY_STATUS_FIELD, names.DEPENDENCY_LAST_READ_FIELD},
        )
