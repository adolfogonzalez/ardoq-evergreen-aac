"""The VMware source with Azure Migrate's discovery, run after run, through the
real tree stage, client and aligner against the fake Ardoq (ADR 0064).

- A dependency between two servers that a later export no longer lists leaves
  Ardoq after two whole reads; a reference a person drew stays, and so does
  every dependency of a read that was not whole: an export refused or with a
  row left out, a name two servers come to share, or a server whose
  dependency analysis was switched off.
- While Azure Migrate cannot be read beside vCenter, what it alone drew of
  other vCenters is spared, and vCenter's own tree is judged by what vCenter
  read.
"""

import copy
import json
import logging
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, TypeVar, Union
from unittest.mock import MagicMock, patch

from _catalog_doubles import doubled, scripted
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session
from _testsupport import FakeFlags, as_mock
from test_azure_migrate_dependencies import (
    MACHINE_303,
    UUID_303,
    VM_202,
    ExportArm,
    FakeStorage,
    accepted,
    answer,
    csv_file,
    routes_with,
    succeeded,
    with_dependencies,
)
from test_azure_migrate_vcenter_identity import beside, vcenter
from test_azure_migrate_vmware import (
    MACHINE_101,
    MACHINE_202,
    PROVIDER,
    SITE,
    UUID_101,
    UUID_202,
    FakeArm,
    MigrateTestCase,
    arm_routes,
    listing,
    machine,
    migrate_only,
)
from test_canonical_vmware_guest_views import GuestScenario
from test_connector_vmware import BASE_URL as VCENTER_URL
from test_connector_vmware import VM_DETAIL, vcenter_routes
from test_manager import bare_manager
from test_unread_kinds import Memory

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors.azure_migrate_dependencies import SiteDependencies, parse_export
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.vmware import UNREAD_ELSEWHERE, VMwareConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.state_file import redact_state
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.manager_tree_gaps import TREE_COPY_STATE_KEY
from ardoq_sync.sync.tree_references import is_owned, owned_description
from ardoq_sync.sync.unread_kinds import UNREAD_STATE_KEY

DAY = datetime(2026, 12, 1, 8, tzinfo=timezone.utc)
SOURCE = "VMware"
Source = TypeVar("Source", bound=SourceConnector)
MARKERS = (names.DEPENDENCIES_UNREAD_FIELD, names.DEPENDENCIES_UNNAMED_FIELD)
DEPENDS_ON = names.DEPENDENCY_REFERENCE_NAME
HEADER = (
    "Timeslot,Source server name,Source IP,Source application,Source process,"
    "Destination server name,Destination IP,Destination application,Destination process,"
    "Destination port"
)
WEB_TO_DB = "2026-12-19 00:00,web-01,10.0.0.5,IIS,w3wp.exe,db-01,10.0.0.9,SQL,sqlservr.exe,1433"
APP_TO_DB = "2026-12-19 00:00,app-01,10.0.1.7,App,app.exe,db-01,10.0.0.9,SQL,sqlservr.exe,1433"
# The same call, its destination named by its address alone.
WEB_TO_DB_ADDRESS = "2026-12-19 00:00,web-01,10.0.0.5,IIS,w3wp.exe,,10.0.0.9,SQL,sqlservr.exe,1433"
WEB_OUT = "2026-12-19 06:00,web-01,10.0.0.5,IIS,w3wp.exe,,203.0.113.7,,,443"


def servers(app_analysis: str = "Enabled", app_address: str = "10.0.1.7") -> Dict[str, Any]:
    """web-01, db-01 and app-01 of one site, web-01 and db-01 with dependency
    analysis on, and app-01 as ``app_analysis`` says, at ``app_address``."""
    return routes_with(
        machine(MACHINE_101, UUID_101, "web-01", dependencyMapping="Enabled"),
        machine(
            MACHINE_202,
            UUID_202,
            "db-01",
            networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
            dependencyMapping="Enabled",
        ),
        machine(
            MACHINE_303,
            UUID_303,
            "app-01",
            networkAdapters=[{"ipAddressList": [app_address]}],
            dependencyMapping=app_analysis,
        ),
    )


class Runs(MigrateTestCase):
    """One source pushed run after run into one workspace."""

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset()
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-general"
        Config.ARDOQ_REFERENCE_TYPE_CONTAINS = "Contains"
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.server = FakeArdoq()
        self.workspace = self.server.create_workspace(SOURCE)
        self.client = ArdoqClient(
            base_url_override=BASE_URL, token_override="t", session=fake_session(self.server)
        )
        self.memory = Memory()
        self.unread: Dict[str, Any] = {}
        self.marks: Dict[str, Any] = {}
        self.copies: Dict[str, Any] = {}
        self.disk: Dict[str, Any] = {}
        self.audit = MagicMock()

    def run_once(self, source: Source, day: int, tripped: bool = False) -> Source:
        """One run on ``day``; the next starts from the state this one saved.
        ``tripped``: the deletion breaker holds the source's read back."""
        workspace = self.workspace
        source.get_ardoq_workspace_id = lambda: workspace  # type: ignore[method-assign]
        manager = bare_manager([source], FakeFlags())
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.ardoq = self.client  # type: ignore[assignment]
        manager.state.unread_kinds = self.unread
        manager.state.orphan_marks = self.marks
        manager.state.tree_copies = self.copies
        if tripped:
            scripted(manager.state.lifecycle).tripped_sources = frozenset({SOURCE})
        manager.state.canonical = MagicMock()
        manager.state.audit = self.audit
        manager.handoff.keep_canonical = MagicMock()  # type: ignore[method-assign]
        self.handed = as_mock(manager.handoff.keep_canonical)
        self.memory.attach(manager)
        store = doubled(manager.state.store).other
        store.load_state.side_effect = lambda: copy.deepcopy(self.disk)
        store.save_state.side_effect = self.save_state
        self.audit.reset_mock()
        with (
            patch("ardoq_sync.sync.manager_trees.utc_now", return_value=DAY + timedelta(days=day)),
            patch.object(self.client, "push_model_tree", wraps=self.client.push_model_tree) as push,
            self.assertLogs(level=logging.INFO) as logged,
        ):
            manager.trees.push_model_trees()
        self.pushed: Dict[str, ResourceNode] = {
            node.id: node for call in push.call_args_list for node in call.args[0]
        }
        self.save_state(
            {
                **self.disk,
                UNREAD_STATE_KEY: self.unread,
                ORPHAN_STATE_KEY: self.marks,
                TREE_COPY_STATE_KEY: self.copies,
            }
        )
        for held, key in (
            (self.unread, UNREAD_STATE_KEY),
            (self.marks, ORPHAN_STATE_KEY),
            (self.copies, TREE_COPY_STATE_KEY),
        ):
            held.clear()
            held.update(copy.deepcopy(self.disk.get(key) or {}))
        self.logged = "\n".join(logged.output)
        failed = set(manager.state.failed_sources) | set(manager.state.push_failures)
        self.assertEqual(failed, set())
        return source

    def save_state(self, state: Mapping[str, Any]) -> None:
        self.disk = json.loads(json.dumps(redact_state(state), default=str))

    def names_held(self) -> Set[str]:
        return {str(c["name"]) for c in self.server.components_in(self.workspace)}

    def marked(self) -> Set[str]:
        return {name for marks in self.marks.values() for name in marks}

    def references(self, kind: Union[int, str] = DEPENDS_ON) -> List[Tuple[str, str]]:
        named = {str(c["_id"]): str(c["name"]) for c in self.server.components_in(self.workspace)}
        return sorted(
            (named.get(str(r["source"]), "?"), named.get(str(r["target"]), "?"))
            for r in self.server.references_in(self.workspace)
            if r.get("type") == kind
        )

    def described(self, kind: Union[int, str] = DEPENDS_ON) -> List[str]:
        return [
            str(r.get("description"))
            for r in self.server.references_in(self.workspace)
            if r.get("type") == kind
        ]

    def events(self, name: str) -> List[Any]:
        return [call.kwargs for call in self.audit.log.call_args_list if call.args[0] == name]

    def assert_no_marker_left(self) -> None:
        """No marker of the run's own reaches the nodes pushed, Ardoq, Bronze or
        the canonical model."""
        self.assertTrue(self.pushed)
        for node in self.pushed.values():
            for marker in MARKERS:
                self.assertNotIn(marker, node.extra_fields, node.name)
        held = (
            self.server.components_in(self.workspace),
            self.memory.bronze,
            [call.args for call in self.handed.call_args_list],
        )
        for text in (json.dumps(found, default=str) for found in held):
            for marker in MARKERS:
                self.assertNotIn(marker, text)


class ExportRuns(Runs):
    """Azure Migrate alone, with the dependency export, run after run."""

    def exported(
        self,
        *rows: str,
        routes: Optional[Dict[str, Any]] = None,
        refused: bool = False,
    ) -> VMwareConnector:
        """Azure Migrate alone, whose export of the site holds ``rows``, or which
        refuses the export."""
        arm = ExportArm(
            [answer(403)] if refused else [accepted()],
            [] if refused else [succeeded()],
            routes or servers(),
        )
        storage = FakeStorage(*(() if refused else (csv_file(*rows, header=HEADER),)))
        return VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, storage)
        )

    def day(self, day: int, *rows: str, **how: Any) -> VMwareConnector:
        source = self.run_once(self.exported(*rows, **how), day)
        if how.get("refused"):
            self.assertIn("dependencies", self.logged)
        return source


class DependencyRuns(ExportRuns):
    """The references between servers that the dependency export draws."""

    def test_a_dependency_no_export_lists_goes_after_two_whole_reads(self) -> None:
        source = self.day(0, WEB_TO_DB, APP_TO_DB, WEB_OUT)
        self.assertEqual(source.read_report().owned_reference_types, (DEPENDS_ON,))
        self.assertEqual(self.references(), [("app-01", "db-01"), ("web-01", "db-01")])
        self.assertEqual(self.described(), [owned_description(DEPENDS_ON, SOURCE)] * 2)
        # The first whole read without web-01's call: it stays and says so.
        self.day(1, APP_TO_DB, WEB_OUT)
        self.assertEqual(self.references(), [("app-01", "db-01"), ("web-01", "db-01")])
        said = sorted(self.described())
        self.assertIn("Not stated since 2026-12-02", said[1])
        self.assertTrue(is_owned(said[1], SOURCE))
        self.assertEqual(self.events("sync.tree_references.removed"), [])
        # The second: it goes, and the call still listed stays as written.
        self.day(2, APP_TO_DB, WEB_OUT)
        self.assertEqual(self.references(), [("app-01", "db-01")])
        self.assertEqual(self.described(), [owned_description(DEPENDS_ON, SOURCE)])
        self.assertEqual(
            self.events("sync.tree_references.removed"), [{"source": SOURCE, "count": 1}]
        )
        # The servers and their other references are where they were.
        self.assertLessEqual({"web-01", "db-01", "app-01"}, self.names_held())
        self.assertEqual(self.marked(), set())

    def test_a_type_the_model_names_is_pushed_and_removed_by_its_id(self) -> None:
        # The setting holds the label; the workspace's model gives its ID.
        self.server.reference_types = [
            {"id": 1, "name": "Contains"},
            {"id": 2, "name": "Connects"},
            {"id": 25, "name": DEPENDS_ON},
        ]
        self.day(0, WEB_TO_DB, APP_TO_DB)
        self.assertEqual(self.references(DEPENDS_ON), [])
        self.assertEqual(self.references(25), [("app-01", "db-01"), ("web-01", "db-01")])
        self.day(1, APP_TO_DB)
        self.assertEqual(len([text for text in self.described(25) if "Not stated" in text]), 1)
        self.day(2, APP_TO_DB)
        self.assertEqual(self.references(25), [("app-01", "db-01")])

    def test_a_refused_export_removes_nothing(self) -> None:
        self.day(0, WEB_TO_DB, APP_TO_DB)
        for day in (1, 2, 3):
            source = self.day(day, refused=True)
            self.assertEqual(source.read_report().owned_reference_types, ())
            self.assertEqual(self.references(), [("app-01", "db-01"), ("web-01", "db-01")])
            self.assertFalse([text for text in self.described() if "Not stated" in text])

    def test_an_export_with_a_row_left_out_removes_nothing(self) -> None:
        self.day(0, WEB_TO_DB, APP_TO_DB)
        told = SiteDependencies(flows=parse_export(csv_file(APP_TO_DB, header=HEADER)).flows)
        told.skipped = 1
        for day in (1, 2, 3):
            with patch.object(dependencies, "parse_export", return_value=told):
                source = self.run_once(self.exported(APP_TO_DB), day)
            self.assertIn("1 rows of an Azure Migrate export", self.logged)
            self.assertEqual(source.read_report().owned_reference_types, ())
            self.assertIn(("web-01", "db-01"), self.references())
            self.assertFalse([text for text in self.described() if "Not stated" in text])

    def test_a_reference_drawn_by_hand_is_never_removed(self) -> None:
        self.day(0, WEB_TO_DB)
        held = {str(c["name"]): str(c["_id"]) for c in self.server.components_in(self.workspace)}
        drawn = "Planned call, drawn by an architect"
        identifiers: Set[str] = set()
        for start, end, description in (
            ("db-01", "web-01", drawn),
            ("app-01", "web-01", None),
            ("db-01", "app-01", owned_description(DEPENDS_ON, "Other")),
        ):
            identifier = f"r-drawn-{len(self.server.references)}"
            self.server.references[identifier] = {
                "_id": identifier,
                "source": held[start],
                "target": held[end],
                "type": DEPENDS_ON,
                "rootWorkspace": self.workspace,
                **({} if description is None else {"description": description}),
            }
            identifiers.add(identifier)
        for day in (1, 2, 3):
            self.day(day, WEB_TO_DB)
            self.assertLessEqual(identifiers, set(self.server.references), day)
            self.assertEqual(
                self.events("sync.tree_references.by_hand"), [{"source": SOURCE, "count": 3}]
            )
            self.assertEqual(self.events("sync.tree_references.removed"), [])
        self.assertIn(drawn, self.described())
        self.assertIn(("web-01", "db-01"), self.references())

    def test_a_server_whose_analysis_is_switched_off_keeps_its_dependencies(self) -> None:
        self.day(0, WEB_TO_DB, APP_TO_DB)
        # app-01's analysis is off from here on: its calls are not recorded,
        # which says nothing of whether they have ended.
        for day in (1, 2, 3):
            source = self.day(day, WEB_TO_DB, routes=servers(app_analysis="Disabled"))
            self.assertEqual(source.read_report().owned_reference_types, (DEPENDS_ON,))
            self.assertEqual(self.references(), [("app-01", "db-01"), ("web-01", "db-01")])
            self.assertFalse([text for text in self.described() if "Not stated" in text])

    def test_an_address_two_servers_come_to_share_removes_nothing(self) -> None:
        self.day(0, WEB_TO_DB_ADDRESS)
        self.assertEqual(self.references(), [("web-01", "db-01")])
        # app-01 takes db-01's address: a row that names the address alone
        # names neither server, and web-01's call is not drawn.
        for day in (1, 2, 3):
            source = self.day(day, WEB_TO_DB_ADDRESS, routes=servers(app_address="10.0.0.9"))
            self.assertFalse(source.last_dependencies.whole)
            self.assertEqual(source.read_report().owned_reference_types, ())
            self.assertIn(("web-01", "db-01"), self.references())
            self.assertFalse([text for text in self.described() if "Not stated" in text])

    def test_a_source_read_again_owns_only_what_that_read_allows(self) -> None:
        # What an earlier read of the same source allowed does not stand for
        # a read whose export was refused.
        source = self.exported(refused=True)
        source._report = replace(source._report, owned_reference_types=(DEPENDS_ON,))
        source._report = replace(
            source._report,
            unread_resource_types_by_root={UNREAD_ELSEWHERE: frozenset({"VMwareHost"})},
        )
        self.run_once(source, 0)
        self.assertEqual(source.read_report().owned_reference_types, ())
        self.assertEqual(source.read_report().unread_resource_types_by_root, {})

    def test_without_the_dependencies_flag_nothing_is_owned(self) -> None:
        source = self.run_once(migrate_only(FakeArm(servers())), 0)
        self.assertEqual(source.read_report().owned_reference_types, ())
        self.assertEqual(self.references(), [])


class OtherVCentersRuns(Runs):
    """Beside vCenter, while Azure Migrate cannot be read."""

    def vcenter_listing(self, *machines: str) -> Any:
        """vCenter with ``web`` (UUID_101) and ``app`` (UUID_303), as listed, and
        thirty machines more: what another vCenter loses is then fewer than the
        aligner's breaker withholds, as it is in an estate of any size."""
        routes = vcenter_routes()
        every = {"web": ("vm-101", UUID_101), "app": ("vm-103", UUID_303)}
        every.update(
            {
                f"spare-{n:02d}": (f"vm-5{n:02d}", f"50000000-0000-0000-0000-0000000005{n:02d}")
                for n in range(30)
            }
        )
        listed = [*machines, *(name for name in every if name.startswith("spare-"))]
        routes["vm?hosts=host-10"] = [
            {"vm": every[name][0], "name": name, "power_state": "POWERED_ON"} for name in listed
        ]
        for vm, uuid in every.values():
            routes[f"vm/{vm}"] = {**VM_DETAIL, "identity": {"instance_uuid": uuid}}
        return vcenter(routes=routes)

    @staticmethod
    def discovery(refused: Sequence[str] = ()) -> Dict[str, Any]:
        """Azure Migrate's discovery of web-01 in the vCenter read and of db-01
        in another vCenter, with each path of ``refused`` refused."""
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            machine(
                MACHINE_202,
                UUID_202,
                "db-01",
                vCenterId=f"{SITE}/vcenters/vc2",
                vCenterFqdn="vcenter2.example.com",
                dataCenterScope="DC9",
                hostName="esx-90.example.com",
                networkAdapters=[{"networkName": "Remote Network", "ipAddressList": []}],
            ),
        )
        for path in refused:
            routes[path] = 403
        return routes

    def day(self, day: int, *listed: str, refused: Sequence[str] = ()) -> VMwareConnector:
        source = self.run_once(beside(self.vcenter_listing(*listed), self.discovery(refused)), day)
        if refused:
            self.assertIn("Continuing without Azure Migrate", self.logged)
        return source

    def other_vcenter(self) -> Set[str]:
        """The components of the other vCenter's tree, by name."""
        return {
            "db-01",
            "DC9",
            "esx-90.example.com",
            "DC9 (clusters not reported)",
            "Remote Network",
        }

    def test_another_vcenter_s_tree_is_spared_and_vcenter_s_own_is_judged(self) -> None:
        self.day(0, "web", "app")
        self.assertLessEqual(self.other_vcenter() | {"web", "app"}, self.names_held())
        # Azure Migrate cannot be read from here on, and vCenter no longer lists app.
        refused = (f"{PROVIDER}/vmwareSites",)
        source = self.day(1, "web", refused=refused)
        self.assertEqual(self.marked(), {"app"})
        self.assertEqual(self.marked() & self.other_vcenter(), set())
        self.assertNotIn("VMwareVirtualMachine", source.read_report().unread_resource_types)
        bronze = {
            str(r["name"]): r.get("extra_fields", {}).get("not_read_since")
            for r in self.memory.bronze[f"{SOURCE}_tree"]
        }
        for name in self.other_vcenter():
            self.assertIn(name, bronze)
            self.assertTrue(bronze[name], name)
        last = 1 + GC_STALE_DAYS_LIMIT
        held: Set[str] = set()
        for day in range(2, last + 1):
            self.day(day, "web", refused=refused)
            held = self.names_held()
        self.assertNotIn("app", held)
        self.assertLessEqual(self.other_vcenter() | {"web"}, held)
        # Read again, the other vCenter's tree is this run's read of it.
        self.day(last + 1, "web")
        self.assertLessEqual(self.other_vcenter(), self.names_held())
        self.assertEqual(self.marked(), set())

    def test_a_machine_vcenter_dropped_goes_although_azure_migrate_fails_now_and_then(
        self,
    ) -> None:
        self.day(0, "web", "app")
        # vCenter stops listing app on a day Azure Migrate is read; from then
        # on Azure Migrate fails every other day.
        self.day(1, "web")
        self.assertEqual(self.marked(), {"app"})
        marked = dict(self.marks[f"{self.workspace}|{SOURCE}"])
        refused = (f"{PROVIDER}/vmwareSites",)
        last = 1 + GC_STALE_DAYS_LIMIT
        for day in range(2, last + 1):
            self.day(day, "web", refused=() if day % 2 else refused)
            self.assertIn("app", self.names_held(), day)
            self.assertEqual(dict(self.marks[f"{self.workspace}|{SOURCE}"]), marked, day)
        # Its grace period ended on a day that spared it; the next read takes it.
        self.day(last + 1, "web")
        self.assertNotIn("app", self.names_held())
        self.assertEqual(self.marked(), set())
        self.assertLessEqual(self.other_vcenter() | {"web"}, self.names_held())

    def test_refused_hosts_spare_the_datastores_of_other_vcenters(self) -> None:
        routes = self.discovery()
        machines: List[Dict[str, Any]] = routes[f"{SITE}/machines"]["value"]
        machines[1]["properties"]["disks"] = [
            {"maxSizeInBytes": 1024**3, "path": "[remote-store] db/db.vmdk"}
        ]
        hosts: Dict[str, Any] = routes[f"{SITE}/hosts"]
        hosts["value"][0]["properties"]["vcenterId"] = f"{SITE}/vcenters/vc2"
        hosts["value"][0]["properties"]["datastores"][0]["symbolicName"] = "remote-store"
        source = beside(self.vcenter_listing("web"), routes)
        self.run_once(source, 0)
        self.assertIn("remote-store", self.names_held())
        refused = dict(routes)
        refused[f"{SITE}/hosts"] = 403
        for day in range(1, 2 + GC_STALE_DAYS_LIMIT):
            self.run_once(beside(self.vcenter_listing("web"), refused), day)
            self.assertNotIn("remote-store", self.marked(), day)
            self.assertIn("remote-store", self.names_held(), day)


WEB_TO_APP = "2026-12-19 00:00,web-01,10.0.0.5,IIS,w3wp.exe,app-01,10.0.1.7,App,app.exe,8080"
SITE_2 = f"{PROVIDER}/VMwareSites/site2"
UUID_X = "50077777-0000-1111-2222-c0ae87309b4f"
X_TO_DB = "2026-12-19 00:00,x-01,10.9.0.5,App,x.exe,db-01,10.9.0.9,SQL,sqlservr.exe,1433"
WEB_TO_X = "2026-12-19 00:00,web-01,10.0.0.5,IIS,w3wp.exe,x-01,10.9.0.5,App,x.exe,8080"
OTHER_VCENTER = {
    "vCenterId": f"{SITE}/vcenters/vc2",
    "vCenterFqdn": "vcenter2.example.com",
    "dataCenterScope": "DC9",
    "hostName": "esx-90.example.com",
}


def analysed(web: str, db: str, app: str) -> Dict[str, Any]:
    """web-01, db-01 and app-01 of one site, each with its dependency analysis
    as given, and each with its address."""
    return routes_with(
        machine(
            MACHINE_101,
            UUID_101,
            "web-01",
            networkAdapters=[{"ipAddressList": ["10.0.0.5"]}],
            dependencyMapping=web,
        ),
        machine(
            MACHINE_202,
            UUID_202,
            "db-01",
            networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
            dependencyMapping=db,
        ),
        machine(
            MACHINE_303,
            UUID_303,
            "app-01",
            networkAdapters=[{"ipAddressList": ["10.0.1.7"]}],
            dependencyMapping=app,
        ),
    )


class CallsNoExportJudges(ExportRuns):
    """Calls a whole read cannot tell have ended: to a server no export can
    name, or that only the other end ever recorded."""

    def unstated(self) -> List[str]:
        return [text for text in self.described() if "Not stated" in text]

    def beside_vcenter(self, routes: Dict[str, Any], *rows: str) -> VMwareConnector:
        """vCenter listing web (UUID_101) and db (UUID_202), beside Azure
        Migrate's discovery ``routes`` and its export of ``rows``."""
        listed = vcenter_routes()
        listed["vm?hosts=host-10"] = [
            {"vm": "vm-101", "name": "web", "power_state": "POWERED_ON"},
            {"vm": "vm-102", "name": "db", "power_state": "POWERED_ON"},
        ]
        listed["vm/vm-101"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}}
        listed["vm/vm-102"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_202}}
        arm = ExportArm([accepted()], [succeeded()], routes)
        storage = FakeStorage(csv_file(*rows, header=HEADER))
        return VMwareConnector(
            vcenter(routes=listed),
            VCENTER_URL,
            token="configured-token",
            flags=FakeFlags(),
            migrate=with_dependencies(arm, storage, alone=False),
        )

    def test_a_call_to_a_server_azure_migrate_stops_discovering_is_kept(self) -> None:
        for deleted in (False, True):
            with self.subTest(deleted=deleted):
                self.setUp()
                web = machine(MACHINE_101, UUID_101, "web-01", dependencyMapping="Enabled")
                db = machine(
                    MACHINE_202,
                    UUID_202,
                    "db-01",
                    networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
                    dependencyMapping="Enabled",
                )
                self.run_once(self.beside_vcenter(routes_with(web, db), WEB_TO_DB), 0)
                self.assertEqual(self.references(), [("web", "db")])
                # vCenter still lists db, and web's export still records the
                # call, by db's address alone: Azure Migrate no longer
                # discovers db, or lists it as deleted.
                gone = {**db, "properties": {**db["properties"], "isDeleted": True}}
                later = routes_with(web, *([gone] if deleted else []))
                for day in (1, 2, 3):
                    source = self.run_once(self.beside_vcenter(later, WEB_TO_DB), day)
                    self.assertTrue(source.last_dependencies.whole, day)
                    self.assertEqual(source.read_report().owned_reference_types, (DEPENDS_ON,))
                    self.assertEqual(self.references(), [("web", "db")], day)
                    self.assertEqual(self.unstated(), [], day)
                    self.assertEqual(source.last_dependencies.unnamed, {UUID_202})
                    self.assert_no_marker_left()
                # A breaker that holds the read back carries nothing: the
                # markers are taken off all the same.
                self.run_once(self.beside_vcenter(later, WEB_TO_DB), 4, tripped=True)
                self.assertIn("deletion breaker tripped", self.logged)
                self.assert_no_marker_left()
                self.assertEqual(self.references(), [("web", "db")])

    def test_a_kept_call_to_a_server_no_export_names_is_counted_as_one_to_it(self) -> None:
        web = machine(MACHINE_101, UUID_101, "web-01", dependencyMapping="Enabled")
        db = machine(
            MACHINE_202,
            UUID_202,
            "db-01",
            networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
            dependencyMapping="Enabled",
        )
        gold = GuestScenario()
        self.run_once(self.beside_vcenter(routes_with(web, db), WEB_TO_DB, WEB_OUT), 0)
        first = dict(self.pushed[f"vmware-vm-{UUID_101}"].extra_fields)
        self.assertEqual(first[names.DEPENDENCY_OUTBOUND_FIELD], 1)
        # From day 1 Azure Migrate no longer discovers db, which vCenter still
        # lists: web's export records the call by db's address on days 1 and
        # 2, and not at all on day 3.
        plan = [(1, (WEB_TO_DB, WEB_OUT)), (2, (WEB_TO_DB, WEB_OUT)), (3, (WEB_OUT,))]
        for day, rows in plan:
            self.run_once(self.beside_vcenter(routes_with(web), *rows), day)
            self.assertEqual(self.references(), [("web", "db")], day)
            shown = self.pushed[f"vmware-vm-{UUID_101}"].extra_fields
            # One machine called, as last read, and one address outside.
            for name in (
                names.DEPENDENCY_OUTBOUND_FIELD,
                names.DEPENDENCY_EXTERNAL_FIELD,
                names.DEPENDENCY_TARGETS_FIELD,
                names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD,
            ):
                self.assertEqual(shown[name], first[name], (day, name))
            self.assertEqual(shown[names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD], "203.0.113.7")
            self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, shown)
            listed = [
                (
                    entry["destination_record_id"],
                    entry["destination_address"],
                    entry.get("last_read"),
                )
                for entry in shown[names.DEPENDENCIES_FIELD]
            ]
            self.assertEqual(
                listed,
                [(VM_202, "10.0.0.9", "2026-12-01"), (None, "203.0.113.7", None)],
                day,
            )
            # The read model holds what Ardoq shows.
            gold.sync(day, {SOURCE: list(self.handed.call_args.args[1])})
            rows_of_web = sorted(
                (
                    (r["destination_record_id"], r["destination_address"], r["last_read"])
                    for r in gold.dependencies()
                    if r["machine_source_record_id"] == f"vmware-vm-{UUID_101}"
                ),
                key=str,
            )
            self.assertEqual(rows_of_web, sorted(listed, key=str), day)
            web_row = gold.machines()["web"]
            self.assertEqual(web_row[names.DEPENDENCY_OUTBOUND_FIELD], 1, day)
            self.assertEqual(web_row[names.DEPENDENCY_EXTERNAL_FIELD], 1, day)
            self.assertIsNone(web_row[names.DEPENDENCY_LAST_READ_FIELD], day)

    def test_a_call_to_a_server_another_site_discovers_is_drawn(self) -> None:
        def discovery(db_site: str) -> Dict[str, Any]:
            routes = arm_routes()
            sites: List[Dict[str, Any]] = routes[f"{PROVIDER}/vmwareSites"]["value"]
            sites.append({**copy.deepcopy(sites[0]), "id": SITE_2, "name": "site2"})
            web = machine(
                MACHINE_101,
                UUID_101,
                "web-01",
                networkAdapters=[{"ipAddressList": ["10.0.0.5"]}],
                dependencyMapping="Enabled",
            )
            where = SITE if db_site == "site1" else SITE_2
            db = machine(
                f"{where}/machines/vc1_{UUID_202}",
                UUID_202,
                "db-01",
                networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
                dependencyMapping="Enabled",
            )
            routes[f"{SITE}/machines"] = listing(web, *([db] if db_site == "site1" else []))
            routes[f"{SITE_2}/machines"] = listing(*([db] if db_site == "site2" else []))
            routes[f"{SITE_2}/vcenters"] = copy.deepcopy(routes[f"{SITE}/vcenters"])
            routes[f"{SITE_2}/vcenters"]["value"][0]["id"] = f"{SITE_2}/vcenters/vc1"
            routes[f"{SITE_2}/hosts"] = listing()
            routes[f"{PROVIDER}/masterSites"] = listing()
            return routes

        def read(routes: Dict[str, Any]) -> VMwareConnector:
            arm = ExportArm([accepted(), accepted()], [succeeded(), succeeded()], routes)
            storage = FakeStorage(csv_file(WEB_TO_DB, header=HEADER), csv_file(header=HEADER))
            return VMwareConnector(
                MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, storage)
            )

        self.run_once(read(discovery("site1")), 0)
        self.assertEqual(self.references(), [("web-01", "db-01")])
        # A second appliance discovers db-01 from day 1; web-01's site still
        # records the call.
        for day in (1, 2, 3):
            source = self.run_once(read(discovery("site2")), day)
            self.assertTrue(source.last_dependencies.whole, day)
            self.assertEqual(self.references(), [("web-01", "db-01")], day)
            self.assertEqual(self.unstated(), [], day)

    def test_calls_others_saw_of_a_server_join_what_was_kept_of_it(self) -> None:
        # Analysis switched on and off in waves: web-01's own on day 0 only,
        # app-01's on day 1 only, which records web-01's call to it.
        plan = [
            (analysed("Enabled", "Enabled", "Disabled"), (WEB_TO_DB,)),
            (analysed("Disabled", "Enabled", "Enabled"), (WEB_TO_DB, WEB_TO_APP)),
            (analysed("Disabled", "Enabled", "Disabled"), (WEB_TO_DB,)),
            (analysed("Disabled", "Enabled", "Disabled"), (WEB_TO_DB,)),
        ]
        for day, (routes, rows) in enumerate(plan):
            source = self.day(day, *rows, routes=routes)
            self.assertEqual(source.read_report().owned_reference_types, (DEPENDS_ON,))
        self.assertEqual(self.references(), [("web-01", "app-01"), ("web-01", "db-01")])
        self.assertEqual(self.unstated(), [])

    def test_a_call_only_its_end_recorded_stays_once_that_end_stops(self) -> None:
        # web-01's own analysis is never on; app-01's is on day 0 alone.
        self.day(0, WEB_TO_APP, routes=analysed("Disabled", "Enabled", "Enabled"))
        self.assertEqual(self.references(), [("web-01", "app-01")])
        for day in (1, 2, 3):
            self.day(day, routes=analysed("Disabled", "Enabled", "Disabled"))
            self.assertEqual(self.references(), [("web-01", "app-01")], day)
            self.assertEqual(self.unstated(), [], day)

    @staticmethod
    def x_and_db(x_analysis: str, refused: bool = False) -> Dict[str, Any]:
        """Azure Migrate's discovery beside vCenter: web-01 of vCenter's, and
        x-01 and db-01 of another vCenter's, x-01's analysis as given; or a
        discovery that is refused."""
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", dependencyMapping="Enabled"),
            machine(
                MACHINE_202,
                UUID_202,
                "db-01",
                networkAdapters=[{"ipAddressList": ["10.9.0.9"]}],
                dependencyMapping="Disabled",
                **OTHER_VCENTER,
            ),
            machine(
                f"{SITE}/machines/vc2_{UUID_X}",
                UUID_X,
                "x-01",
                networkAdapters=[{"ipAddressList": ["10.9.0.5"]}],
                dependencyMapping=x_analysis,
                **OTHER_VCENTER,
            ),
        )
        if refused:
            routes[f"{PROVIDER}/vmwareSites"] = 403
        return routes

    def test_what_was_kept_of_another_vcenter_s_server_outlives_a_refusal(self) -> None:
        discovery = self.x_and_db
        self.run_once(self.beside_vcenter(discovery("Enabled"), X_TO_DB), 0)
        self.assertEqual(self.references(), [("x-01", "db-01")])
        # Azure Migrate cannot be read on day 1; from day 2 x-01's analysis is
        # off, and the call is shown as it was last read.
        self.run_once(self.beside_vcenter(discovery("Enabled", refused=True), X_TO_DB), 1)
        for day in (2, 3, 4):
            source = self.run_once(self.beside_vcenter(discovery("Disabled")), day)
            self.assertTrue(source.last_dependencies.whole, day)
            self.assertEqual(self.references(), [("x-01", "db-01")], day)
            self.assertEqual(self.unstated(), [], day)

    def test_a_call_kept_through_refusals_and_a_spell_unwatched_goes_once_read_ended(
        self,
    ) -> None:
        self.run_once(self.beside_vcenter(self.x_and_db("Enabled"), X_TO_DB), 0)
        # Azure Migrate cannot be read two days running, then x-01's analysis
        # is off for three: the call is shown as it was last read.
        for day in (1, 2):
            self.run_once(self.beside_vcenter(self.x_and_db("Enabled", refused=True)), day)
        for day in (3, 4, 5):
            source = self.run_once(self.beside_vcenter(self.x_and_db("Disabled")), day)
            self.assertTrue(source.last_dependencies.whole, day)
            self.assertEqual(self.references(), [("x-01", "db-01")], day)
            self.assertEqual(self.unstated(), [], day)
        # x-01 is watched again and calls db-01 no more. A machine no export
        # can name keeps the references to it, and no other: this one says
        # so on the first whole read and goes on the second.
        source = self.run_once(self.beside_vcenter(self.x_and_db("Enabled")), 6)
        self.assertTrue(source.last_dependencies.unnamed)
        self.assertEqual(self.references(), [("x-01", "db-01")])
        self.assertEqual(len(self.unstated()), 1)
        self.run_once(self.beside_vcenter(self.x_and_db("Enabled")), 7)
        self.assertEqual(self.references(), [])

    def test_a_kept_call_to_another_vcenter_s_server_outlives_a_refusal(self) -> None:
        def discovery(analysis: str, refused: bool = False) -> Dict[str, Any]:
            routes = arm_routes()
            routes[f"{SITE}/machines"] = listing(
                machine(
                    MACHINE_101,
                    UUID_101,
                    "web-01",
                    networkAdapters=[{"ipAddressList": ["10.0.0.5"]}],
                    dependencyMapping=analysis,
                ),
                machine(
                    f"{SITE}/machines/vc2_{UUID_X}",
                    UUID_X,
                    "x-01",
                    networkAdapters=[{"ipAddressList": ["10.9.0.5"]}],
                    dependencyMapping=analysis,
                    **OTHER_VCENTER,
                ),
            )
            if refused:
                routes[f"{PROVIDER}/vmwareSites"] = 403
            return routes

        self.run_once(self.beside_vcenter(discovery("Enabled"), WEB_TO_X), 0)
        self.assertEqual(self.references(), [("web", "x-01")])
        # Azure Migrate cannot be read on day 1, so x-01 is not drawn and web
        # keeps its call to it; from day 2 neither server's analysis is on.
        self.run_once(self.beside_vcenter(discovery("Enabled", refused=True), WEB_TO_X), 1)
        self.assertEqual(self.references(), [("web", "x-01")])
        for day in (2, 3, 4):
            source = self.run_once(self.beside_vcenter(discovery("Disabled")), day)
            self.assertTrue(source.last_dependencies.whole, day)
            self.assertEqual(self.references(), [("web", "x-01")], day)
            self.assertEqual(self.unstated(), [], day)


def row(source: str, source_address: str, target: str, target_address: str) -> str:
    """One row of the export: ``source`` called ``target`` on port 1433."""
    return (
        f"2026-12-19 00:00,{source},{source_address},App,a.exe,"
        f"{target},{target_address},App,b.exe,1433"
    )


class SitesRuns(ExportRuns):
    """Two sites, whose machines may share names and private addresses."""

    def two_sites(
        self, first: Sequence[Dict[str, Any]], second: Sequence[Dict[str, Any]], *rows: str
    ) -> VMwareConnector:
        """Azure Migrate alone with two sites, the first's export holding
        ``rows`` and the second's none."""
        routes = arm_routes()
        sites: List[Dict[str, Any]] = routes[f"{PROVIDER}/vmwareSites"]["value"]
        sites.append({**copy.deepcopy(sites[0]), "id": SITE_2, "name": "site2"})
        routes[f"{SITE}/machines"] = listing(*first)
        routes[f"{SITE_2}/machines"] = listing(*second)
        routes[f"{SITE_2}/vcenters"] = copy.deepcopy(routes[f"{SITE}/vcenters"])
        routes[f"{SITE_2}/vcenters"]["value"][0]["id"] = f"{SITE_2}/vcenters/vc1"
        routes[f"{SITE_2}/hosts"] = listing()
        routes[f"{PROVIDER}/masterSites"] = listing()
        arm = ExportArm([accepted(), accepted()], [succeeded(), succeeded()], routes)
        storage = FakeStorage(csv_file(*rows, header=HEADER), csv_file(header=HEADER))
        return VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, storage)
        )

    def test_a_call_ends_while_another_site_holds_a_namesake_of_a_peer(self) -> None:
        site = [
            machine(
                MACHINE_101,
                UUID_101,
                "web-01",
                networkAdapters=[{"ipAddressList": ["10.0.0.5"]}],
                dependencyMapping="Enabled",
            ),
            machine(
                MACHINE_202,
                UUID_202,
                "db-01",
                networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
                dependencyMapping="Enabled",
            ),
            machine(
                MACHINE_303,
                UUID_303,
                "app-01",
                networkAdapters=[{"ipAddressList": ["10.0.1.7"]}],
                dependencyMapping="Enabled",
            ),
        ]
        # Another vCenter's db-01, at the same private address, on site 2.
        namesake = machine(
            f"{SITE_2}/machines/vc2_{UUID_X}",
            UUID_X,
            "db-01",
            networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
            dependencyMapping="Disabled",
            **OTHER_VCENTER,
        )
        to_db = row("web-01", "10.0.0.5", "db-01", "10.0.0.9")
        to_app = row("web-01", "10.0.0.5", "app-01", "10.0.1.7")
        web, db, app = (f"vmware-vm-{uuid}" for uuid in (UUID_101, UUID_202, UUID_303))

        def drawn() -> Set[str]:
            return {peer for peer, kind in self.pushed[web].relationships if kind == DEPENDS_ON}

        self.run_once(self.two_sites(site, [], to_db, to_app), 0)
        source = self.run_once(self.two_sites(site, [namesake], to_db, to_app), 1)
        self.assertTrue(source.last_dependencies.whole)
        self.assertEqual(drawn(), {db, app})
        # web-01 stops calling app-01: the reference says so on the first
        # whole read and goes on the second, while web-01's call to its own
        # site's db-01 stays drawn.
        for day in (2, 3):
            source = self.run_once(self.two_sites(site, [namesake], to_db), day)
            self.assertTrue(source.last_dependencies.whole, day)
            self.assertFalse(source.last_dependencies.ambiguous, day)
            self.assertEqual(drawn(), {db}, day)
        self.assertNotIn(("web-01", "app-01"), self.references())


RING = {
    name: (f"10.0.0.{n}", f"50000000-aaaa-0000-0000-00000000000{n}")
    for n, name in enumerate("abcd", start=1)
}


class JoinedFieldsRuns(ExportRuns):
    """A machine whose own analysis is off shows what was last read of it with
    what its peers' analyses report of it since, as one, in its fields and in
    the read model's list as in its references."""

    def ring(self, watched: str, *calls: str) -> VMwareConnector:
        """Four machines, those ``watched`` names with their analysis on; the
        export holds each call of ``calls`` (``"a>b"``) a watched end saw."""
        machines = [
            machine(
                f"{SITE}/machines/vc1_{uuid}",
                uuid,
                f"{name}-01",
                networkAdapters=[{"ipAddressList": [address]}],
                dependencyMapping="Enabled" if name in watched else "Disabled",
            )
            for name, (address, uuid) in RING.items()
        ]
        rows = [
            row(f"{source}-01", RING[source][0], f"{target}-01", RING[target][0])
            for source, target in (call.split(">") for call in calls)
            if source in watched or target in watched
        ]
        return self.exported(*rows, routes=routes_with(*machines))

    def fields(self, name: str) -> Dict[str, Any]:
        return self.pushed[f"vmware-vm-{RING[name][1]}"].extra_fields

    def listed(self, name: str) -> List[str]:
        return [
            str(entry["destination_name"]) for entry in self.fields(name)[names.DEPENDENCIES_FIELD]
        ]

    def test_a_machine_unwatched_shows_its_last_read_joined_by_its_peers(self) -> None:
        self.run_once(self.ring("abcd", "a>b", "a>c"), 0)
        self.assertEqual(self.listed("a"), ["b-01", "c-01"])
        # a-01's analysis is off: c-01's sees one of its calls, and d-01's,
        # from day 2, a new one.
        plan = [(1, "c", ["b-01", "c-01"]), (2, "cd", ["b-01", "c-01", "d-01"])]
        for day, watched, listed in plan:
            self.run_once(self.ring(watched, "a>b", "a>c", "a>d"), day)
            a = self.fields("a")
            self.assertEqual(self.listed("a"), listed, day)
            self.assertEqual(a[names.DEPENDENCY_OUTBOUND_FIELD], len(listed), day)
            self.assertEqual(
                a[names.DEPENDENCY_TARGETS_FIELD],
                "; ".join(f"{target}: 1433" for target in listed),
                day,
            )
            self.assertEqual(a[names.DEPENDENCY_PORTS_FIELD], "1433", day)
            self.assertEqual(a[names.DEPENDENCY_PROCESSES_FIELD], "a.exe", day)
            # The day of the oldest read the fields join: all reads since
            # have added to them.
            self.assertEqual(a[names.DEPENDENCY_LAST_READ_FIELD], "2026-12-01", day)
            self.assertEqual(
                sorted(self.references()),
                sorted(("a-01", target) for target in listed),
                day,
            )
            # b-01 is unwatched as well: the machines that call it are those
            # the tree draws calling it.
            self.assertEqual(self.fields("b")[names.DEPENDENCY_INBOUND_FIELD], 1, day)
        # Watched again, a-01 calls c-01 alone: the fields are that read's.
        self.run_once(self.ring("a", "a>c"), 3)
        a = self.fields("a")
        self.assertEqual(self.listed("a"), ["c-01"])
        self.assertEqual(a[names.DEPENDENCY_OUTBOUND_FIELD], 1)
        self.assertNotIn(names.DEPENDENCY_LAST_READ_FIELD, a)
