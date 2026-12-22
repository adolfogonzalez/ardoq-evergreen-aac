"""What a reading of Azure Migrate that is partial, or switched on over an
estate vCenter already filled, leaves as it was (ADR 0064).

A listing that is refused, fails or is cut says nothing of the components it
would have named, so the run keeps the last read of each kind. A machine is
keyed by its instance UUID only with Azure Migrate's flag on, and keeps the
component Ardoq already holds for it when that flag is switched on. Machines of
two vCenters that share an instance UUID stay two. And the run's own marker of
what it could not read reaches neither Ardoq nor the raw copy.

``FakeArm`` answers with the shapes Microsoft documents; what stays unverified
is listed in ``docs/testing.md``.
"""

import json
import tracemalloc
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

import test_unread_kinds as runner
from _fake_ardoq import BASE_URL as ARDOQ_URL
from _fake_ardoq import FakeArdoq, fake_session
from _testsupport import FakeFlags, as_mock
from test_azure_migrate_dependencies import (
    ROWS,
    UUID_303,
    VM_202,
    ExportArm,
    FakeStorage,
    accepted,
    answer,
    csv_file,
    succeeded,
    three_machines,
    with_dependencies,
)
from test_azure_migrate_vmware import (
    MACHINE_101,
    MACHINE_202,
    MASTER,
    PROVIDER,
    SHAPING_LOGGER,
    SITE,
    SQL_SERVER,
    SQL_SITE,
    UUID_101,
    UUID_202,
    FakeArm,
    MigrateTestCase,
    arm_routes,
    both,
    listing,
    machine,
    migrate_only,
    tree,
)
from test_connector_vmware import (
    BASE_URL,
    VM_101,
    VM_DETAIL,
    VMS,
    connector,
    http_session,
    vcenter_routes,
)
from test_manager import TreeStub

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors import azure_migrate_vmware as shaping
from ardoq_sync.connectors.azure_migrate_dependencies import parse_export
from ardoq_sync.connectors.azure_migrate_reader import arm_key
from ardoq_sync.connectors.vmware import UNREAD_ELSEWHERE, VMwareConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.unread_kinds import NOT_READ_SINCE_FIELD
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_VMWARE, FF_FEATURE_VMWARE_AZURE_MIGRATE

SOURCE = "VMware"
MACHINE = "VMwareVirtualMachine"
DATASTORE = "VMwareDatastore"
WORKLOADS = frozenset(
    {names.SQL_INSTANCE_TYPE, names.SQL_DATABASE_TYPE, names.WEB_APPLICATION_TYPE}
)
VCENTER_2 = f"{SITE}/vcenters/vc2"
NotRead = dependencies._NotRead  # pyright: ignore[reportPrivateUsage]


def of_type(nodes: Mapping[str, ResourceNode], kind: str) -> List[str]:
    return sorted(key for key, node in nodes.items() if node.resource_type == kind)


def root_of(nodes: Mapping[str, ResourceNode], key: str) -> str:
    """The id of the root of the tree ``key`` stands in."""
    while nodes[key].parent_id is not None:
        key = str(nodes[key].parent_id)
    return key


class Read(TreeStub):
    """One read of the VMware source, as the tree runner is given it: the tree,
    and what the source says it could not read of it."""

    def __init__(self, source: VMwareConnector) -> None:
        super().__init__(list(tree(source).values()), SOURCE, workspace="ws-vmware")
        self._report = source.read_report()


class TestWithTheFlagOff(MigrateTestCase):
    """A source that reads vCenter alone is what it was."""

    def test_a_machine_is_keyed_by_vcenters_id_and_its_record_holds_no_other_key(self) -> None:
        source = connector(http_session())
        records = source.fetch_data()
        (machine_record,) = [record for record in records if record["kind"] == "vm"]
        self.assertNotIn("key", machine_record)
        self.assertEqual(machine_record["id"], "vm-101")
        nodes = {node.id: node for node in source.resource_tree_from(records)}
        self.assertEqual(of_type(nodes, MACHINE), ["vmware-vm-vm-101"])
        self.assertEqual(nodes["vmware-vm-vm-101"].extra_fields["vmware_id"], "vm-101")
        # Nor does it ask the run to keep or to carry anything.
        self.assertEqual(source.read_report().carried_facets, ())
        self.assertEqual(source.read_report().optional_resource_types, frozenset())
        self.assertEqual(source.read_report().unread_resource_types, frozenset())
        for node in nodes.values():
            self.assertFalse([name for name in node.extra_fields if name.startswith("vmware_dep")])
            self.assertNotIn(names.DISCOVERY_SOURCE_FIELD, node.extra_fields)

    def test_create_keys_by_instance_uuid_only_with_the_flag_on(self) -> None:
        Config.VMWARE_VCENTER_URL = BASE_URL
        Config.VMWARE_API_TOKEN = "configured-token"
        Config.AZURE_MIGRATE_SUBSCRIPTION_ID = None
        off = VMwareConnector.create(FakeFlags(**{FF_CONNECTOR_VMWARE: True}), http_session())
        assert isinstance(off, VMwareConnector)
        self.assertEqual(of_type(tree(off), MACHINE), ["vmware-vm-vm-101"])
        # On, a machine is keyed as Azure Migrate will key it, even on a run
        # whose reader could not be built: its key does not go back and forth.
        flags = FakeFlags(**{FF_CONNECTOR_VMWARE: True, FF_FEATURE_VMWARE_AZURE_MIGRATE: True})
        with self.assertLogs(level="WARNING"):
            on = VMwareConnector.create(flags, http_session())
        assert isinstance(on, VMwareConnector)
        self.assertEqual(of_type(tree(on), MACHINE), [VM_101])


class TestSwitchingTheFlagOn(MigrateTestCase):
    """Through the real client and aligner: the components
    Ardoq holds are found again by name, and the names are kept."""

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
        self.ws = self.server.create_workspace("VMware")
        client = ArdoqClient(
            base_url_override=ARDOQ_URL, token_override="t", session=fake_session(self.server)
        )
        self.aligner = ModelAligner(client)

    def vcenter(self) -> Dict[str, Any]:
        """Two machines of one name on one host: the pair a digest of the node's
        ID tells apart in Ardoq, and so the pair whose names a new ID changes."""
        routes = vcenter_routes()
        routes["vm?hosts=host-10"] = [*VMS, {**VMS[0], "vm": "vm-102"}]
        routes["vm/vm-102"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_202}}
        return routes

    def push(self, nodes: Mapping[str, ResourceNode], day: int) -> Dict[str, str]:
        now = datetime(2026, 12, day, 8, tzinfo=timezone.utc)
        self.aligner.align_workspace(self.ws, list(nodes.values()), SOURCE, {}, now)
        return {held["name"]: held["_id"] for held in self.server.components_in(self.ws)}

    def test_every_component_keeps_its_identity_and_its_name(self) -> None:
        before_nodes = tree(connector(http_session(self.vcenter())))
        before = self.push(before_nodes, 1)
        self.assertEqual(of_type(before_nodes, MACHINE), ["vmware-vm-vm-101", "vmware-vm-vm-102"])
        twins = sorted(name for name in before if name.startswith("web"))
        self.assertEqual(len(twins), 2)
        self.server.batch_requests.clear()

        after_nodes = tree(both(FakeArm(), self.vcenter()))
        # The node IDs are others now, and with them the records of Bronze.
        self.assertEqual(of_type(after_nodes, MACHINE), sorted([VM_101, VM_202]))
        self.assertEqual(
            after_nodes[VM_101].extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH
        )
        after = self.push(after_nodes, 2)
        # Matched by name within the workspace: the same components, not new ones.
        for name, held in before.items():
            self.assertEqual(after.get(name), held, name)
        added = {
            node.name: node.resource_type
            for node in after_nodes.values()
            if node.name not in before
        }
        self.assertEqual(set(added.values()), set(WORKLOADS))
        self.assertEqual(sorted(after), sorted([*before, *added]))
        deletes = [
            entry
            for request in self.server.batch_requests
            for entry in request.get("components", {}).get("delete", [])
        ]
        self.assertEqual(deletes, [])
        # Each twin is still the machine it was: vCenter's own ID says which.
        by_name = {node.name: node for node in after_nodes.values()}
        was = {node.name: node.extra_fields.get("vmware_id") for node in before_nodes.values()}
        for name in twins:
            self.assertEqual(by_name[name].extra_fields["vmware_id"], was[name], name)

    def test_a_third_run_changes_nothing_more(self) -> None:
        self.push(tree(connector(http_session(self.vcenter()))), 1)
        second = self.push(tree(both(FakeArm(), self.vcenter())), 2)
        third = self.push(tree(both(FakeArm(), self.vcenter())), 3)
        self.assertEqual(second, third)

    def test_a_machine_only_azure_migrate_reads_is_named_as_any_node_is(self) -> None:
        nodes = tree(migrate_only(FakeArm()))
        self.assertEqual(nodes[VM_101].name, "web-01")


class RunnerCase(runner.RunnerCase, MigrateTestCase):
    def setUp(self) -> None:
        MigrateTestCase.setUp(self)
        runner.RunnerCase.setUp(self)

    def run_read(
        self, source: VMwareConnector, day: int = 1, tripped: bool = False
    ) -> Tuple[Dict[str, ResourceNode], VMwareConnector, str]:
        build = runner.bare_manager

        def manager(connectors: Any, flags: Any) -> Any:
            made = build(connectors, flags)
            if tripped:
                made.state.lifecycle = MagicMock()
                made.state.lifecycle.tripped_sources = frozenset({SOURCE})
            return made

        now = datetime(2026, 12, day, 8, tzinfo=timezone.utc)
        with patch("ardoq_sync.sync.manager_trees.utc_now", return_value=now):
            with patch.object(runner, "bare_manager", manager):
                mgr, logged = self.run_with(Read(source))
        # The tree as it was handed to the push, held back or not.
        sent: List[ResourceNode] = as_mock(mgr.ardoq.push_model_tree).call_args.args[0]
        return {node.id: node for node in sent}, source, logged

    def refused(self, *paths: str, routes: Optional[Dict[str, Any]] = None) -> FakeArm:
        held = dict(routes or arm_routes())
        for path in paths:
            held[path] = 403
        return FakeArm(held)

    def assert_carried(self, nodes: Mapping[str, ResourceNode], keys: Sequence[str]) -> None:
        for key in keys:
            self.assertIn(key, nodes)
            self.assertEqual(nodes[key].extra_fields.get(NOT_READ_SINCE_FIELD), "2026-12-01", key)
        for key, node in nodes.items():
            if key not in keys:
                self.assertNotIn(NOT_READ_SINCE_FIELD, node.extra_fields, key)


class TestAListingThatWasNotRead(RunnerCase):
    """The kinds a listing would have named are said unread,
    and the run keeps the components last read of them."""

    def test_a_whole_read_names_nothing_unread_and_says_what_may_be(self) -> None:
        alone = migrate_only(FakeArm())
        tree(alone)
        self.assertEqual(alone.read_report().unread_resource_types, frozenset())
        self.assertEqual(alone.read_report().optional_resource_types, WORKLOADS | {DATASTORE})
        # Beside vCenter only the kinds Azure Migrate alone reads: a kind
        # vCenter reads too is judged by what vCenter read.
        beside = both(FakeArm())
        self.assertEqual(beside.read_report().optional_resource_types, WORKLOADS)
        tree(beside)
        self.assertEqual(beside.read_report().unread_resource_types, frozenset())

    def test_refused_workloads_are_kept_as_last_read(self) -> None:
        whole, _, _ = self.run_read(migrate_only(FakeArm()))
        workloads = [key for kind in sorted(WORKLOADS) for key in of_type(whole, kind)]
        self.assertEqual(len(workloads), 3)
        self.assert_carried(whole, [])
        nodes, source, logged = self.run_read(
            migrate_only(self.refused(f"{PROVIDER}/masterSites")), day=2
        )
        self.assertEqual(source.read_report().unread_resource_types, WORKLOADS)
        self.assert_carried(nodes, workloads)
        self.assertEqual(sorted(nodes), sorted(whole))
        self.assertIn("could not be listed", logged)
        # Read again, each is its own read once more.
        again, source, _ = self.run_read(migrate_only(FakeArm()), day=3)
        self.assertEqual(source.read_report().unread_resource_types, frozenset())
        self.assert_carried(again, [])

    def test_a_read_that_fails_leaves_nothing_of_the_read_before_it_in_the_report(self) -> None:
        """The report is of the latest read. One that failed read no kind, and
        says nothing the read before it said: not what that one could not
        list, and not the reference type it stated whole."""
        arm = self.refused(f"{PROVIDER}/masterSites")
        source = migrate_only(arm)
        tree(source)
        self.assertEqual(source.read_report().unread_resource_types, WORKLOADS)
        arm.routes[f"{SITE}/vcenters"] = 403
        with self.assertLogs(level="ERROR"), self.assertRaises(APIError):
            tree(source)
        report = source.read_report()
        self.assertEqual(report.unread_resource_types, frozenset())
        self.assertEqual(report.unread_resource_types_by_root, {})
        self.assertEqual(report.owned_reference_types, ())
        self.assertEqual(report.optional_resource_types, WORKLOADS | {DATASTORE})

    def test_beside_vcenter_a_read_that_fails_names_no_root_the_read_before_it_named(
        self,
    ) -> None:
        source = both(self.refused(f"{SITE}/vcenters"))
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            tree(source)
        self.assertIn(UNREAD_ELSEWHERE, source.read_report().unread_resource_types_by_root)
        reader = source._migrate
        assert reader is not None
        with patch.object(reader, "read", side_effect=RuntimeError("stopped")):
            with self.assertRaises(RuntimeError):
                tree(source)
        self.assertEqual(source.read_report().unread_resource_types_by_root, {})
        self.assertEqual(source.read_report().unread_resource_types, frozenset())

    def test_each_listing_names_the_kinds_it_would_have_filled(self) -> None:
        cases: Sequence[Tuple[str, frozenset[str]]] = (
            (f"{MASTER}/sqlSites", frozenset({names.SQL_INSTANCE_TYPE, names.SQL_DATABASE_TYPE})),
            (
                f"{SQL_SITE}/sqlServers",
                frozenset({names.SQL_INSTANCE_TYPE, names.SQL_DATABASE_TYPE}),
            ),
            (f"{SQL_SITE}/sqlDatabases", frozenset({names.SQL_DATABASE_TYPE})),
            (f"{MASTER}/webAppSites", frozenset({names.WEB_APPLICATION_TYPE})),
            (f"{SITE}/hosts", frozenset({DATASTORE})),
        )
        for path, unread in cases:
            with self.subTest(path=path.rsplit("/", 1)[1]):
                # Each case from a first day of its own on which all was read.
                runner.RunnerCase.setUp(self)
                whole, _, _ = self.run_read(migrate_only(FakeArm()))
                nodes, source, _ = self.run_read(migrate_only(self.refused(path)), day=2)
                self.assertEqual(source.read_report().unread_resource_types, unread)
                self.assertEqual(sorted(nodes), sorted(whole))
                kept = [key for kind in sorted(unread) for key in of_type(whole, kind)]
                self.assert_carried(nodes, kept)

    def test_databases_that_are_cut_are_not_taken_for_all_there_are(self) -> None:
        routes = arm_routes()
        routes[f"{SQL_SITE}/sqlDatabases"] = listing(
            *(
                {
                    "id": f"{SQL_SITE}/sqlDatabases/db{number}",
                    "properties": {"databaseName": f"db{number}", "sqlServerArmId": SQL_SERVER},
                }
                for number in range(3)
            )
        )
        whole, _, _ = self.run_read(migrate_only(FakeArm(routes)))
        databases = of_type(whole, names.SQL_DATABASE_TYPE)
        self.assertEqual(len(databases), 3)
        with patch.object(shaping, "MAX_DATABASES_PER_INSTANCE", 2):
            nodes, source, _ = self.run_read(migrate_only(FakeArm(routes)), day=2)
        self.assertEqual(
            source.read_report().unread_resource_types, frozenset({names.SQL_DATABASE_TYPE})
        )
        self.assertEqual(of_type(nodes, names.SQL_DATABASE_TYPE), databases)
        carried = [key for key in databases if NOT_READ_SINCE_FIELD in nodes[key].extra_fields]
        self.assertEqual(len(carried), 1)

    def test_a_refused_listing_of_vcenters_gives_no_node_another_id(self) -> None:
        # A vCenter's instance UUID keys the tree of its machines, so a read
        # without the vCenters is no read: alone the source fails, and pushes
        # nothing; beside vCenter the run goes on without Azure Migrate.
        with self.assertLogs(level="ERROR"), self.assertRaises(APIError):
            tree(migrate_only(self.refused(f"{SITE}/vcenters")))
        beside = both(self.refused(f"{SITE}/vcenters"))
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING") as logs:
            nodes = tree(beside)
        self.assertIn("Continuing without Azure Migrate", "\n".join(logs.output))
        self.assertEqual(
            sorted(nodes), sorted(tree(connector(http_session(), by_instance_uuid=True)))
        )
        self.assertEqual(beside.read_report().unread_resource_types, WORKLOADS)

    def test_beside_vcenter_refused_hosts_hold_datastores_of_other_vcenters_alone(self) -> None:
        beside = self.beside(self.refused(f"{SITE}/hosts", routes=self.other_vcenter()))
        nodes = tree(beside)
        # No kind is unread everywhere: vCenter read its own datastores.
        self.assertEqual(beside.read_report().unread_resource_types, frozenset())
        own, other = root_of(nodes, VM_101), root_of(nodes, VM_202)
        self.assertNotEqual(own, other)
        self.assertEqual(
            beside.read_report().unread_resource_types_by_root,
            {
                own: frozenset(),
                other: frozenset({DATASTORE}),
                UNREAD_ELSEWHERE: frozenset({DATASTORE}),
            },
        )
        # Read whole, every datacenter is named with nothing unread under it.
        whole = self.beside(FakeArm(self.other_vcenter()))
        tree(whole)
        self.assertEqual(
            whole.read_report().unread_resource_types_by_root,
            {own: frozenset(), other: frozenset()},
        )

    def other_vcenter(self) -> Dict[str, Any]:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            machine(
                MACHINE_202,
                UUID_202,
                "db-01",
                vCenterId=VCENTER_2,
                vCenterFqdn="vcenter2.example.com",
            ),
        )
        return routes

    def beside(self, arm: FakeArm) -> VMwareConnector:
        routes = vcenter_routes()
        routes["vm/vm-101"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}}
        return both(arm, routes)

    def test_beside_vcenter_a_discovery_that_fails_keeps_what_only_it_reads(self) -> None:
        whole, _, _ = self.run_read(self.beside(FakeArm(self.other_vcenter())))
        vcenters_own = tree(connector(http_session(), by_instance_uuid=True))
        (web_app,) = of_type(whole, names.WEB_APPLICATION_TYPE)
        self.assertEqual(whole[web_app].parent_id, VM_101)
        failed = self.beside(self.refused(f"{PROVIDER}/vmwareSites", routes=self.other_vcenter()))
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            nodes, source, _ = self.run_read(failed, day=2)
        # Unread are the kinds only Azure Migrate reads, and no kind of vCenter's.
        self.assertEqual(source.read_report().unread_resource_types, WORKLOADS)
        self.assertEqual(source.read_report().optional_resource_types, WORKLOADS)
        # The workload on vCenter's own machine is shown as last read.
        self.assert_carried(nodes, [web_app])
        # vCenter's own tree is this run's read of it.
        self.assertEqual(sorted(set(nodes) - {web_app}), sorted(vcenters_own))
        self.assertEqual(nodes[VM_101].extra_fields["vmware_id"], "vm-101")

    def test_the_tree_of_another_vcenter_is_held_while_azure_migrate_is_unread(self) -> None:
        # The kinds of another vCenter's tree are vCenter's too: they are held
        # unread under every datacenter this run does not draw, and judged by
        # what vCenter read under its own. What Azure Migrate drew of another
        # vCenter is spared, in Ardoq and in Bronze, while it cannot be read
        # (the whole run, through the aligner, in tests/test_azure_migrate_runs.py).
        whole, _, _ = self.run_read(self.beside(FakeArm(self.other_vcenter())))
        self.assertIn(VM_202, whole)
        own = root_of(whole, VM_101)
        failed = self.beside(self.refused(f"{PROVIDER}/vmwareSites", routes=self.other_vcenter()))
        with self.assertLogs("ardoq_sync.connectors.vmware.VMwareConnector", "WARNING"):
            _, source, _ = self.run_read(failed, day=2)
        self.assertNotIn(MACHINE, source.read_report().unread_resource_types)
        shared = frozenset(
            {
                MACHINE,
                DATASTORE,
                "VMwareDatacenter",
                "VMwareESXiHost",
                "VMwareNetwork",
                "VMwareStandaloneGroup",
            }
        )
        self.assertEqual(
            source.read_report().unread_resource_types_by_root,
            {own: frozenset(), UNREAD_ELSEWHERE: shared},
        )
        # Not drawn this run, the other vCenter's machine stays in Bronze,
        # marked as not read since the day it was.
        bronze = {record["id"]: record for record in self.memory.bronze[f"{SOURCE}_tree"]}
        self.assertTrue(bronze[VM_202]["extra_fields"][NOT_READ_SINCE_FIELD])


class TestMachinesOfTwoVCenters(MigrateTestCase):
    """An instance UUID is unique within one vCenter only."""

    def vcenter(self) -> Dict[str, Any]:
        routes = vcenter_routes()
        routes["vm/vm-101"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}}
        return routes

    def elsewhere(self, resource_id: str = MACHINE_202) -> Dict[str, Any]:
        """A machine of another vCenter with the instance UUID of ``vm-101``."""
        return machine(
            resource_id,
            UUID_101,
            "clone-01",
            vCenterId=VCENTER_2,
            vCenterFqdn="vcenter2.example.com",
        )

    def read(self, *machines: Dict[str, Any]) -> Tuple[Dict[str, ResourceNode], str]:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(*machines)
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            nodes = tree(both(FakeArm(routes), self.vcenter()))
        return nodes, "\n".join(logs.output)

    def test_a_machine_of_another_vcenter_with_the_same_uuid_stays_another(self) -> None:
        nodes, logged = self.read(self.elsewhere())
        apart = f"{VM_101}-{shaping.digest(arm_key(VCENTER_2))}"
        self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, apart]))
        own, other = nodes[VM_101], nodes[apart]
        # vCenter's machine is given nothing of the other's guest.
        self.assertEqual(own.name, "web")
        self.assertEqual(own.extra_fields["vmware_id"], "vm-101")
        self.assertNotEqual(own.extra_fields.get(names.DISCOVERY_SOURCE_FIELD), names.FROM_BOTH)
        self.assertNotIn(names.GUEST_FQDN_FIELD, own.extra_fields)
        self.assertNotIn(names.SOFTWARE_COUNT_FIELD, own.extra_fields)
        self.assertEqual(other.name, "clone-01")
        self.assertEqual(other.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_MIGRATE)
        self.assertEqual(other.extra_fields[names.VCENTER_FIELD], "vcenter2.example.com")
        self.assertNotEqual(other.parent_id, own.parent_id)
        self.assertIn("1 Azure Migrate machine(s) hold the instance UUID", logged)
        self.assertIn("VMWARE_VCENTER_URL", logged)
        self.assertNotIn(UUID_101, logged)

    def test_the_machine_of_the_vcenter_read_is_the_one_that_merges(self) -> None:
        # Whichever sorts first by its resource ID.
        for other_id in (f"{SITE}/machines/aaa", f"{SITE}/machines/zzz"):
            with self.subTest(other=other_id.rsplit("/", 1)[1]):
                nodes, _ = self.read(
                    self.elsewhere(other_id), machine(MACHINE_101, UUID_101, "web-01")
                )
                self.assertEqual(len(of_type(nodes, MACHINE)), 2)
                merged = nodes[VM_101].extra_fields
                self.assertEqual(merged[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
                self.assertEqual(merged[names.GUEST_FQDN_FIELD], "web-01.corp.example.com")
                self.assertEqual(merged["vmware_id"], "vm-101")

    def test_a_web_application_is_drawn_on_the_machine_that_runs_it(self) -> None:
        routes_machine = self.elsewhere(MACHINE_101)
        nodes, _ = self.read(routes_machine)
        apart = f"{VM_101}-{shaping.digest(arm_key(VCENTER_2))}"
        (app,) = [n for n in nodes.values() if n.resource_type == names.WEB_APPLICATION_TYPE]
        # The fake's application names MACHINE_101, here the other vCenter's.
        self.assertEqual(app.parent_id, apart)

    def test_machines_that_share_no_uuid_are_not_warned_of(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            machine(
                MACHINE_202, UUID_202, "db-01", vCenterId=VCENTER_2, vCenterFqdn="vc2.example.com"
            ),
        )
        with self.assertNoLogs(SHAPING_LOGGER, "WARNING"):
            nodes = tree(both(FakeArm(routes), self.vcenter()))
        self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, VM_202]))

    def test_alone_two_machines_with_one_uuid_are_keyed_apart_as_before(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"), self.elsewhere()
        )
        nodes = tree(migrate_only(FakeArm(routes)))
        apart = f"{VM_101}-{shaping.digest(arm_key(VCENTER_2))}"
        self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, apart]))


class TestTheRunsOwnMarker(RunnerCase):
    """The mark of what a read could not read is for
    the run alone."""

    def exporting(self, export: Sequence[Any], served: Optional[bytes] = None) -> VMwareConnector:
        arm = ExportArm(export, [succeeded()], three_machines())
        storage = FakeStorage(*([] if served is None else [served]))
        return VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(arm, storage)
        )

    def test_a_read_a_breaker_holds_back_is_pushed_without_it(self) -> None:
        self.run_read(self.exporting([accepted()], csv_file(*ROWS)))
        with self.assertLogs(level="WARNING"):
            nodes, source, logged = self.run_read(
                self.exporting([answer(403)]), day=2, tripped=True
            )
        self.assertEqual(source.last_dependencies.unread, {UUID_101, UUID_202, UUID_303})
        for key, node in nodes.items():
            self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, node.extra_fields, key)
        # Nothing was carried either: the read is held back as it is.
        self.assertNotIn("shown as last read", logged)
        self.assertNotIn(VM_202, [peer for peer, _ in nodes[VM_101].relationships])
        self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, json.dumps(self.memory.bronze))

    def test_no_record_of_the_raw_copy_holds_it(self) -> None:
        with self.assertLogs(level="WARNING"):
            refused = self.exporting([answer(403)])
            records = refused.fetch_data()
        self.assertEqual(refused.last_dependencies.unread, {UUID_101, UUID_202, UUID_303})
        self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, json.dumps(records))
        # The node says it, for the run to show what was last read and take it off.
        marked = [
            node.id
            for node in refused.resource_tree_from(records)
            if node.extra_fields.get(names.DEPENDENCIES_UNREAD_FIELD) is True
        ]
        self.assertEqual(len(marked), 3)

    def test_nor_does_one_of_a_discovery_that_failed_beside_vcenter(self) -> None:
        arm = ExportArm([accepted()], [succeeded()], {f"{PROVIDER}/vmwareSites": 403})
        routes = vcenter_routes()
        source = VMwareConnector(
            http_session(routes),
            BASE_URL,
            token="t",
            flags=FakeFlags(),
            migrate=with_dependencies(arm, FakeStorage(), alone=False),
        )
        with self.assertLogs(level="WARNING"):
            records = source.fetch_data()
        self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, json.dumps(records))
        self.assertEqual(source.last_dependencies.unread, {UUID_101})
        self.assertFalse(source.last_dependencies.whole)
        (node,) = [n for n in source.resource_tree_from(records) if n.resource_type == MACHINE]
        self.assertIs(node.extra_fields[names.DEPENDENCIES_UNREAD_FIELD], True)
        self.assertEqual(node.extra_fields[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)

    def test_a_read_that_fails_owns_no_reference_type_the_read_before_it_owned(self) -> None:
        """A reference of a type the report owns is deleted once two reads do
        not state it: a read that failed stated none, and owns none."""
        source = self.exporting([accepted()], csv_file(*ROWS))
        tree(source)
        self.assertEqual(len(source.read_report().owned_reference_types), 1)
        reader = source._migrate
        assert reader is not None
        with patch.object(reader, "read", side_effect=APIError("refused")):
            with self.assertRaises(APIError):
                tree(source)
        self.assertEqual(source.read_report().owned_reference_types, ())

    def test_a_read_says_whether_its_exports_were_whole(self) -> None:
        read = self.exporting([accepted()], csv_file(*ROWS))
        tree(read)
        self.assertTrue(read.last_dependencies.whole)
        with self.assertLogs(level="WARNING"):
            refused = self.exporting([answer(403)])
            tree(refused)
        self.assertFalse(refused.last_dependencies.whole)
        # Dependencies that were never asked for say nothing of what has ended.
        unasked = migrate_only(FakeArm())
        tree(unasked)
        self.assertFalse(unasked.last_dependencies.whole)
        with patch.object(dependencies, "MAX_TARGETS", 0):
            cut = self.exporting([accepted()], csv_file(*ROWS))
            tree(cut)
        self.assertTrue(cut.last_dependencies.cut)
        self.assertFalse(cut.last_dependencies.whole)


class TestTheFileIsReadTheSameWhateverItsOrder(unittest.TestCase):
    """The same file in any order of its rows, and a file no row of which is one."""

    def rows(self) -> List[str]:
        return [
            f"t,web-01,10.0.0.5,,p{number:02}.exe,db-01,10.0.0.9,,q{number:02}.exe,{1000 + number}"
            for number in range(40)
        ]

    def test_the_ports_and_processes_kept_of_a_pair_do_not_depend_on_row_order(self) -> None:
        rows = self.rows()
        kept: List[Tuple[Set[str], Set[str], Set[str]]] = []
        for ordered in (rows, rows[::-1], rows[20:] + rows[:20]):
            flow = next(iter(parse_export(csv_file(*ordered)).flows.values()))
            kept.append((flow.ports, flow.source_processes, flow.destination_processes))
            self.assertEqual(flow.observations, 40)
        self.assertEqual(kept[0], kept[1])
        self.assertEqual(kept[0], kept[2])
        # The lowest: ports by number, names by their letters.
        self.assertEqual(kept[0][0], {str(1000 + number) for number in range(20)})
        self.assertEqual(kept[0][1], {f"p{number:02}.exe" for number in range(20)})

    def test_ports_are_ordered_as_numbers_and_written_one_way(self) -> None:
        rows = [f"t,web-01,10.0.0.5,,,db-01,10.0.0.9,,,{port}" for port in (*range(90, 130), 9)]
        flow = next(iter(parse_export(csv_file(*rows)).flows.values()))
        self.assertEqual(flow.ports, {"9", *(str(port) for port in range(90, 109))})
        same = parse_export(csv_file("t,a,,,,b,,,,0443", "t,a,,,,b,,,,443", "t,a,,,,b,,,,443\n"))
        self.assertEqual(next(iter(same.flows.values())).ports, {"443"})

    def test_a_line_longer_than_any_row_is_refused_before_it_is_held(self) -> None:
        self.assertEqual((dependencies.MAX_LINE_CHARS, dependencies.MAX_CELLS), (16_384, 64))
        size = 8 * 1024 * 1024
        hostile = csv_file("," * size)
        tracemalloc.start()
        try:
            with self.assertRaises(NotRead) as refused:
                parse_export(hostile)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertIn("a line of more than 16384 characters", str(refused.exception))
        # Read whole, the line became a cell for each comma: thirteen times its size.
        self.assertLess(peak, 3 * size)

    def test_a_row_of_more_cells_than_any_row_has_is_refused(self) -> None:
        with self.assertRaises(NotRead) as refused:
            parse_export(csv_file(ROWS[0], "," * 100))
        self.assertIn("a row of more than 64 cells", str(refused.exception))
        # A row a little wider than the ten columns is read by the columns it has.
        wide = parse_export(csv_file(ROWS[0] + ",x,y,z"))
        self.assertEqual(len(wide.flows), 1)

    def test_a_long_header_is_refused_as_a_long_row_is(self) -> None:
        for header in ("," * 100_000, "x" * 100_000):
            with self.assertRaises(NotRead):
                parse_export(csv_file(ROWS[0], header=header))


if __name__ == "__main__":
    unittest.main()
