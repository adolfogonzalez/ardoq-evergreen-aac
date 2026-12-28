"""Rows ServiceNow holds back, run after run against the stand-in for Ardoq
(ADR 0085): what they were pushed as stays, unmarked and saying it was not read,
for as long as they are held back; what a whole read lacks still goes."""

import unittest
from datetime import timedelta
from typing import Any, Dict, List, Optional, Sequence, Set
from unittest.mock import MagicMock, patch

from _catalog_doubles import MemoryCatalogs
from _testsupport import FakeFlags, make_node
from test_azure_migrate_runs import DAY, Runs
from test_connector_servicenow import INSTANCE, TABLES, field, row, session, table_rows
from test_connector_servicenow_business import BusinessApi
from test_manager import bare_manager

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.servicenow_vocabulary import record_node_id
from ardoq_sync.source_descriptors import THREAT_INTEL_SOURCE
from ardoq_sync.sync.lifecycle import LifecycleOrchestrator
from ardoq_sync.sync.link_steps import LINK_STEPS
from ardoq_sync.sync.unread_kinds import NOT_READ_SINCE_FIELD
from ardoq_sync.utils.exceptions import APIError

SERVER, LINUX = TABLES.ci_classes
UNIX = "cmdb_ci_unix_server"
APPS = TABLES.business_apps
Rows = Dict[str, List[Dict[str, Any]]]
# Longer than a component that is gone is kept.
DAYS = range(1, GC_STALE_DAYS_LIMIT + 4)


def estate() -> Rows:
    """Enough applications that a few records are no share of the workspace at
    which the sync withholds a deletion of its own accord, two Linux servers and
    one server of a class that is read through its parent's table alone."""
    rows = table_rows()
    rows[APPS] = [
        *rows[APPS],
        *(
            row(
                sys_id=f"zapp{n:02d}",
                sys_class_name=field(APPS, "Business Application"),
                name=f"Application {n:02d}",
            )
            for n in range(40)
        ),
    ]
    second = row(sys_id="c2", sys_class_name=LINUX, name="web02")
    unix = row(sys_id="c3", sys_class_name=UNIX, name="db01")
    rows[LINUX] = [*rows[LINUX], second]
    rows[SERVER] = [*rows[SERVER], second, unix]
    return rows


def without(rows: Rows, *gone: str) -> Rows:
    return {t: [r for r in held if r["sys_id"]["value"] not in gone] for t, held in rows.items()}


class HeldBackRuns(Runs):
    def day(
        self, day: int, rows: Optional[Rows] = None, hidden: Sequence[str] = ()
    ) -> ServiceNowConnector:
        api = BusinessApi(estate() if rows is None else rows)
        api.hidden_ids.update(hidden)
        source = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=FakeFlags())
        return self.run_once(source, day)

    def said_of(self, name: str) -> str:
        (component,) = [c for c in self.server.components_in(self.workspace) if c["name"] == name]
        return str(component.get("description"))

    def assert_held(self, name: str, table: str) -> None:
        self.assertIn(name, self.names_held())
        self.assertEqual(self.marked(), set())
        self.assertIn(f"not every row of {table} is known to have been given", self.said_of(name))
        self.assert_curated(name)

    def assert_curated(self, name: str) -> None:
        """The curated data was handed the record too, saying it was not read."""
        (record,) = [r for r in self.handed.call_args.args[1] if r["name"] == name]
        self.assertTrue(record["extra_fields"][NOT_READ_SINCE_FIELD])

    def test_an_application_held_back_stays_for_as_long_as_it_is(self) -> None:
        self.day(0)
        for day in DAYS:
            self.day(day, hidden=("zapp07",))
            self.assert_held("Application 07", APPS)
        self.day(DAYS.stop)
        self.assertNotIn("Not read since", self.said_of("Application 07"))
        self.assertEqual(self.marked(), set())

    def test_an_application_a_whole_read_lacks_goes(self) -> None:
        """So the run above keeps it for the reason it says."""
        self.day(0)
        self.day(1, without(estate(), "zapp07"))
        self.assertEqual(self.marked(), {"Application 07"})
        for day in DAYS[1:]:
            self.day(day, without(estate(), "zapp07"))
        self.assertNotIn("Application 07", self.names_held())

    def test_a_record_deleted_while_another_is_held_back_goes_once_all_are_given(self) -> None:
        """It cannot be told from one held back until then."""
        self.day(0)
        gone = without(estate(), "zapp08")
        for day in DAYS:
            self.day(day, gone, hidden=("zapp07",))
            self.assertLessEqual({"Application 07", "Application 08"}, self.names_held())
            self.assertEqual(self.marked(), set())
        self.day(DAYS.stop, gone)
        self.assertEqual(self.marked(), {"Application 08"})

    def test_the_last_record_of_a_class_that_extends_another_stays(self) -> None:
        """No row of its class is read, so only the last copy names its type."""
        self.day(0)
        for day in DAYS:
            self.day(day, hidden=("c3",))
            self.assert_held("db01", SERVER)
            self.assertIn(UNIX, self.names_held())

    def test_a_record_of_a_table_that_was_given_whole_still_goes(self) -> None:
        self.day(0)
        self.day(1, without(estate(), "c2", "zapp07"), hidden=("c3",))
        self.assertEqual(self.marked(), {"web02", "Application 07"})

    def test_a_table_held_back_whole_keeps_every_record(self) -> None:
        self.day(0)
        everything = [str(r["sys_id"]["value"]) for r in estate()[APPS]]
        for day in DAYS:
            self.day(day, hidden=everything)
            self.assert_held("Application 07", APPS)
            self.assert_held("Orders", APPS)

    def test_with_the_last_copy_lost_the_type_is_the_one_ardoq_names(self) -> None:
        """Neither the tree nor the copies written since hold a record of it."""
        self.day(0)
        self.memory.bronze.clear()
        for day in DAYS:
            self.day(day, hidden=("c3",))
            self.assertIn("db01", self.names_held())
            self.assertEqual(self.marked(), set())
        self.assertIn(f"not every row of {SERVER}", self.said_of("db01"))
        self.day(DAYS.stop, without(estate(), "c3"))
        # The group of its class goes with the last record of it.
        self.assertEqual(self.marked(), {"db01", UNIX})

    def test_a_kept_component_says_since_when(self) -> None:
        self.day(0)
        for day in (1, 2):
            self.day(day, hidden=("zapp07",))
        since = (DAY + timedelta(days=1)).date().isoformat()
        self.assertIn(f"Not read since {since}:", self.said_of("Application 07"))

    def test_a_kept_item_is_still_the_resource_it_was_read_to_be(self) -> None:
        """The links it has are held, and the resource keeps what is installed on it:
        nothing says that either is gone (ADR 0022, ADR 0032)."""
        self.day(0)
        self.assertEqual(self.manager.state.kept_nodes, {})
        self.day(1, hidden=("c1",))
        ((source, kept),) = self.manager.state.kept_nodes.items()
        self.assertEqual((source, [node.name for node in kept]), ("ServiceNow", ["web01"]))
        run = self.manager.trees.run
        with patch("ardoq_sync.sync.link_steps.ServiceNowLinks") as links:
            (step,) = [s for s in LINK_STEPS if s.name == "servicenow"]
            step.reconcile(run)
        self.assertEqual(links.return_value.reconcile.call_args.args[2], {source: kept})

    def test_a_kept_item_keeps_its_threat_intelligence(self) -> None:
        """It is looked up with the tree, and only a whole lookup removes any."""
        rows = estate()
        self.day(0, rows)
        looked_up: List[str] = []
        intel = make_node("ti-1", "CVE-2026-0001", source=THREAT_INTEL_SOURCE)

        def enrich(nodes: List[ResourceNode]) -> Any:
            looked_up[:] = [node.name for node in nodes]
            intel.relationships = [(record_node_id("c1"), "Affects"), ("sn-other", "Affects")]
            return [intel], MagicMock(is_empty=True, errors=[])

        def with_enricher(connectors: Any, flags: Any) -> Any:
            manager = bare_manager(connectors, flags)
            manager.state.intel_enricher = MagicMock()
            manager.state.intel_enricher.enrich.side_effect = enrich
            return manager

        with (
            patch("test_azure_migrate_runs.bare_manager", with_enricher),
        ):
            self.day(1, rows, hidden=("c1",))
        self.assertIn("web01", looked_up)
        self.assertEqual(intel.relationships, [("sn-other", "Affects")])

    def test_the_stored_catalogue_asks_what_the_read_may_lack(self) -> None:
        """The run hands the source's own answer to the catalogue."""
        store = MemoryCatalogs()
        lifecycle = LifecycleOrchestrator(store)
        stale: Dict[str, Dict[str, Any]] = {}

        def extract(day: int, rows: Rows, hidden: Sequence[str] = ()) -> Set[str]:
            api = BusinessApi(rows)
            api.hidden_ids.update(hidden)
            source = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=FakeFlags())
            manager = bare_manager([source], FakeFlags())
            manager.state.lifecycle = lifecycle
            _, deletes, markers = manager._process_connector(
                source, DAY + timedelta(days=day), None, set(), stale
            )
            lifecycle.commit_catalogs()
            stale["ServiceNow"] = markers
            return {str(item["id"]) for item in deletes}

        extract(0, estate())
        for day in DAYS:
            self.assertEqual(extract(day, estate(), hidden=("zapp07",)), set())
            self.assertEqual(stale["ServiceNow"], {})
        gone = [extract(DAYS.stop + n, without(estate(), "zapp07")) for n in range(8)]
        self.assertEqual(gone, [*[set[str]()] * 7, {"zapp07"}])

    def test_many_records_held_back_stop_no_update_of_the_others(self) -> None:
        store = MemoryCatalogs()
        lifecycle = LifecycleOrchestrator(store)
        hidden = [f"zapp{n:02d}" for n in range(15)]
        for held in ((), hidden):
            api = BusinessApi(estate())
            api.hidden_ids.update(held)
            source = ServiceNowConnector(session(api), INSTANCE, TABLES, flags=FakeFlags())
            read = source.fetch_data()
            lifecycle.process_catalog_diff("ServiceNow", read, {}, DAY, source.read_report())
            lifecycle.commit_catalogs()
        self.assertEqual(lifecycle.tripped_sources, frozenset())

    def test_without_the_last_copy_nothing_of_the_source_goes(self) -> None:
        """A type Ardoq alone holds cannot be named, so none is taken for gone."""
        self.day(0)
        with patch.object(self.memory, "read_source_raw", side_effect=APIError("no warehouse")):
            self.day(1, without(estate(), "zapp07"), hidden=("c3",))
        self.assertEqual(self.marked(), set())
        self.assertLessEqual({"db01", "Application 07"}, self.names_held())


if __name__ == "__main__":
    unittest.main()
