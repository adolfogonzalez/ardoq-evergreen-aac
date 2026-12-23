"""Which vCenter a machine of Azure Migrate belongs to, and where a listing of
it may be read (ADR 0064).

A vCenter is known by its own instance UUID: Azure Migrate's listing of
vCenters carries it and vCenter reports it of itself. By it a machine is one of
the vCenter the source reads whatever name Azure Migrate has for that vCenter,
a machine of another vCenter with the same instance UUID stays another, and a
vCenter two sites discovered is one. Only where either side gives none does the
name decide. A listing's next page is read within the subscription asked, and
vCenter's own removals are applied whatever Azure Migrate could not say.

``FakeArm`` answers with the shapes Microsoft documents; what stays unverified
is listed in ``docs/testing.md``.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple

import requests
from _fake_ardoq import BASE_URL as ARDOQ_URL
from _fake_ardoq import FakeArdoq, fake_session
from _testsupport import FakeFlags, FakeResponse
from test_azure_migrate_vmware import (
    ARM_BASE_URL,
    BY_SUBSCRIPTION,
    GROUP,
    LOGGER,
    MACHINE_101,
    MACHINE_202,
    PROVIDER,
    SHAPING_LOGGER,
    SITE,
    SUBSCRIPTION,
    UUID_101,
    UUID_202,
    VCENTER_ID,
    VCENTER_UUID,
    WEB_SITE,
    FakeArm,
    MigrateTestCase,
    arm_routes,
    listing,
    machine,
    migrate_only,
    reader,
    tree,
)
from test_connector_vmware import BASE_URL, VM_101, VM_DETAIL, http_session, vcenter_routes

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure_migrate_vmware as shaping
from ardoq_sync.connectors.azure_migrate_reader import arm_key
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.connectors.vmware_properties import SERVICE_CONTENT_PATH
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.microsoft_paging import PagedReader

MACHINE = "VMwareVirtualMachine"
DATACENTER = "VMwareDatacenter"
OTHER_UUID = "9a1c7d10-52f3-4b8e-8e0a-1f2b3c4d5e6f"
VCENTER_2 = f"{SITE}/vcenters/vc2"
ADDRESS = "10.1.1.10"
SITE_2 = f"{PROVIDER}/VMwareSites/site2"
VM_202 = f"vmware-vm-{UUID_202}"
UUID_303 = "50063baa-0000-1111-2222-c0ae87309b4f"


def of_type(nodes: Mapping[str, ResourceNode], kind: str) -> List[str]:
    return sorted(key for key, node in nodes.items() if node.resource_type == kind)


def vcenter(uuid: Optional[str] = VCENTER_UUID, routes: Optional[Dict[str, Any]] = None) -> Any:
    """The vCenter read at ``vcenter.example.com``, which lists ``vm-101`` and
    says ``uuid`` of itself, or serves no such answer when there is none."""
    held = routes if routes is not None else vcenter_routes()
    held.setdefault("vm/vm-101", {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}})
    session = http_session(held)
    session.fake.about = None if uuid is None else {"instanceUuid": uuid, "version": "8.0.3"}
    return session


def answering(answer: Any) -> Any:
    """The vCenter read, whose other API answers with ``answer`` or fails with it."""
    session = vcenter()
    inventory = session.get.side_effect

    def get(url: str, *args: Any, **kwargs: Any) -> Any:
        if "/sdk/vim25/" not in url:
            return inventory(url, *args, **kwargs)
        if isinstance(answer, Exception):
            raise answer
        return answer

    session.get.side_effect = get
    return session


def beside(session: Any, routes: Mapping[str, Any]) -> VMwareConnector:
    return VMwareConnector(
        session,
        BASE_URL,
        token="configured-token",
        flags=FakeFlags(),
        migrate=reader(FakeArm(routes), alone=False),
    )


def known_as(name: str, uuid: Optional[str] = VCENTER_UUID) -> Dict[str, Any]:
    """Azure Migrate's discovery of the two machines of one vCenter, which it
    knows as ``name`` and by ``uuid``."""
    routes = arm_routes()
    routes[f"{SITE}/machines"] = listing(
        machine(MACHINE_101, UUID_101, "web-01", vCenterFqdn=name),
        machine(MACHINE_202, UUID_202, "db-01", vCenterFqdn=name),
    )
    properties = {"fqdn": name, "version": "8.0.3"}
    if uuid is not None:
        properties["instanceUuid"] = uuid
    routes[f"{SITE}/vcenters"] = listing({"id": VCENTER_ID, "properties": properties})
    return routes


def with_a_clone(uuid: Optional[str], name: str) -> Dict[str, Any]:
    """The vCenter read, and a second one that holds a machine with the instance
    UUID of ``vm-101``."""
    routes = arm_routes()
    routes[f"{SITE}/machines"] = listing(
        machine(MACHINE_101, UUID_101, "web-01"),
        machine(MACHINE_202, UUID_101, "clone-01", vCenterId=VCENTER_2, vCenterFqdn=name),
    )
    second = {"fqdn": name, **({"instanceUuid": uuid} if uuid is not None else {})}
    routes[f"{SITE}/vcenters"] = listing(
        {
            "id": VCENTER_ID,
            "properties": {"fqdn": "vcenter.example.com", "instanceUuid": VCENTER_UUID},
        },
        {"id": VCENTER_2, "properties": second},
    )
    return routes


class TestTheVCenterReadIsKnownByItsInstanceUuid(MigrateTestCase):
    def read(self, session: Any, routes: Mapping[str, Any]) -> Tuple[Dict[str, ResourceNode], str]:
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            nodes = tree(beside(session, routes))
        return nodes, "\n".join(logs.output)

    def test_the_same_vcenter_under_an_address_is_one_and_its_machines_merge(self) -> None:
        # vCenter is read at its DNS name; Azure Migrate's appliance was given
        # its IP address, which no setting of the URL could be made to match.
        nodes, logged = self.read(vcenter(), known_as(ADDRESS))
        self.assertEqual(of_type(nodes, MACHINE), [VM_101])
        merged = nodes[VM_101].extra_fields
        self.assertEqual(merged[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
        self.assertEqual(merged["vmware_id"], "vm-101")
        self.assertEqual(merged[names.GUEST_FQDN_FIELD], "web-01.corp.example.com")
        # No second tree for the vCenter that was read.
        self.assertEqual(of_type(nodes, DATACENTER), ["vmware-dc-datacenter-1"])
        self.assertIn("1 Azure Migrate machine(s) were matched to the vCenter read", logged)
        self.assertIn("instance UUID", logged)
        self.assertNotIn("kept apart", logged)
        # db-01, which vCenter no longer lists, is its own to let go of.
        self.assertIn("1 that the vCenter read no longer lists", logged)
        for never in (VCENTER_UUID, UUID_101, ADDRESS):
            self.assertNotIn(never, logged)

    def test_under_the_name_it_is_read_at_nothing_is_warned_of(self) -> None:
        routes = known_as("vcenter.example.com")
        routes[f"{SITE}/machines"] = listing(machine(MACHINE_101, UUID_101, "web-01"))
        with self.assertNoLogs(SHAPING_LOGGER, "WARNING"):
            nodes = tree(beside(vcenter(), routes))
        self.assertEqual(nodes[VM_101].extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)

    def test_another_vcenter_with_a_clashing_machine_stays_apart_whatever_its_name(self) -> None:
        # The second vCenter even has the name of the first: its instance UUID
        # says it is another.
        for name in ("vcenter2.example.com", "vcenter.example.com"):
            with self.subTest(name=name):
                nodes, logged = self.read(vcenter(), with_a_clone(OTHER_UUID, name))
                apart = f"{VM_101}-{shaping.digest(OTHER_UUID)}"
                self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, apart]))
                own, other = nodes[VM_101], nodes[apart]
                self.assertEqual(own.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
                self.assertEqual(
                    own.extra_fields[names.GUEST_FQDN_FIELD], "web-01.corp.example.com"
                )
                self.assertEqual(other.name, "clone-01")
                self.assertEqual(
                    other.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_MIGRATE
                )
                self.assertNotEqual(other.parent_id, own.parent_id)
                self.assertIn("1 Azure Migrate machine(s) hold the instance UUID", logged)
                self.assertIn("belong to another vCenter", logged)
                # Nothing to set right: the two were compared by what they are.
                self.assertNotIn("VMWARE_VCENTER_URL", logged)
                self.assertNotIn(OTHER_UUID, logged)

    def test_a_vcenter_of_the_same_name_and_another_uuid_is_not_the_one_read(self) -> None:
        # A vCenter set up anew under the old name: Azure Migrate still holds
        # the machines of the old one.
        nodes, _ = self.read(vcenter(OTHER_UUID), known_as("vcenter.example.com"))
        self.assertNotEqual(
            nodes[VM_101].extra_fields.get(names.DISCOVERY_SOURCE_FIELD), names.FROM_BOTH
        )
        self.assertEqual(len(of_type(nodes, MACHINE)), 3)

    def test_without_vcenters_uuid_the_name_decides(self) -> None:
        # A vCenter before 8.0 Update 1 does not serve the answer.
        nodes, _ = self.read(vcenter(None), known_as("vcenter.example.com"))
        self.assertEqual(of_type(nodes, MACHINE), [VM_101])
        self.assertEqual(nodes[VM_101].extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
        nodes, logged = self.read(vcenter(None), known_as(ADDRESS))
        self.assertEqual(len(of_type(nodes, MACHINE)), 3)
        self.assertIn("1 Azure Migrate machine(s) hold the instance UUID", logged)
        self.assertIn("vCenter of another name", logged)
        self.assertIn("could not be compared by instance UUID", logged)
        self.assertIn("VMWARE_VCENTER_URL", logged)

    def test_without_azure_migrates_uuid_the_name_decides(self) -> None:
        for uuid in (None, "not-a-uuid"):
            with self.subTest(uuid=uuid):
                nodes, _ = self.read(vcenter(), known_as("vcenter.example.com", uuid))
                self.assertEqual(of_type(nodes, MACHINE), [VM_101])
                nodes, logged = self.read(vcenter(), known_as(ADDRESS, uuid))
                self.assertEqual(len(of_type(nodes, MACHINE)), 3)
                self.assertIn("vCenter of another name", logged)

    def test_a_clash_with_a_vcenter_that_has_no_uuid_is_told_by_name(self) -> None:
        nodes, logged = self.read(vcenter(), with_a_clone(None, "vcenter2.example.com"))
        apart = f"{VM_101}-{shaping.digest(arm_key(VCENTER_2))}"
        self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, apart]))
        self.assertIn("vCenter of another name", logged)


class TestVCenterIsAskedWhatItIs(MigrateTestCase):
    def asked(self, session: Any) -> List[str]:
        return [path for path in session.fake.requested if "ServiceInstance" in path]

    def test_once_and_only_when_azure_migrate_is_read_beside_it(self) -> None:
        session = vcenter()
        tree(beside(session, arm_routes()))
        self.assertEqual(self.asked(session), [SERVICE_CONTENT_PATH.split("/sdk/vim25/", 1)[1]])
        self.assertEqual(
            SERVICE_CONTENT_PATH, "/sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content"
        )
        # Not with the flag off, however vCenter's machines are keyed.
        for by_instance_uuid in (False, True):
            session = vcenter()
            tree(VMwareConnector(session, BASE_URL, token="t", by_instance_uuid=by_instance_uuid))
            self.assertEqual(self.asked(session), [])

    def test_an_answer_that_cannot_be_read_leaves_the_name_to_decide(self) -> None:
        answers: Tuple[Any, ...] = (
            FakeResponse(status_code=500),
            FakeResponse(status_code=403),
            FakeResponse(payload=[]),
            FakeResponse(payload={"about": "8.0.3"}),
            FakeResponse(payload={"about": {"instanceUuid": 7}}),
            FakeResponse(payload={"about": {"instanceUuid": "not-a-uuid"}}),
            requests.ConnectionError("no route"),
            ValueError("not JSON"),
        )
        for answer in answers:
            with self.subTest(answer=answer):
                session = answering(answer)
                nodes = tree(beside(session, known_as("vcenter.example.com")))
                self.assertEqual(
                    nodes[VM_101].extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH
                )

    def test_what_vcenter_says_is_not_logged(self) -> None:
        with self.assertLogs(level="DEBUG") as logs:
            tree(beside(vcenter(), known_as(ADDRESS)))
        self.assertNotIn(VCENTER_UUID, "\n".join(logs.output))


def two_sites(uuid_1: Optional[str], uuid_2: Optional[str]) -> Dict[str, Any]:
    """One vCenter that two sites discovered: each holds it as a resource of
    its own, and lists ``web-01`` under an ID of its own."""
    routes = arm_routes()
    routes[f"{PROVIDER}/vmwareSites"] = listing(
        {"id": SITE, "name": "site1", "properties": {}},
        {"id": SITE_2, "name": "site2", "properties": {}},
    )
    vcenter_2 = f"{SITE_2}/vcenters/vc1"
    routes[f"{SITE_2}/machines"] = listing(
        machine(f"{SITE_2}/machines/vc1_{UUID_101}", UUID_101, "web-01", vCenterId=vcenter_2)
    )
    for site, resource, uuid in ((SITE, VCENTER_ID, uuid_1), (SITE_2, vcenter_2, uuid_2)):
        held = {"fqdn": "vcenter.example.com", **({"instanceUuid": uuid} if uuid else {})}
        routes[f"{site}/vcenters"] = listing({"id": resource, "properties": held})
    routes[f"{SITE_2}/hosts"] = listing()
    return routes


class TestAVCenterTwoSitesDiscovered(MigrateTestCase):
    def test_alone_it_is_one_tree_and_each_machine_is_drawn_once(self) -> None:
        one_site = tree(migrate_only(FakeArm()))
        nodes = tree(migrate_only(FakeArm(two_sites(VCENTER_UUID, VCENTER_UUID.upper()))))
        self.assertEqual(sorted(nodes), sorted(one_site))
        self.assertEqual(of_type(nodes, MACHINE), sorted([VM_101, VM_202]))
        self.assertEqual(len(of_type(nodes, DATACENTER)), 1)

    def test_a_workload_either_site_names_is_on_the_one_machine(self) -> None:
        routes = two_sites(VCENTER_UUID, VCENTER_UUID)
        app = routes[f"{WEB_SITE}/iisWebApplications"]["value"][0]
        app["properties"]["machineArmIds"] = [f"{SITE_2}/machines/vc1_{UUID_101}"]
        nodes = tree(migrate_only(FakeArm(routes)))
        (web_app,) = of_type(nodes, names.WEB_APPLICATION_TYPE)
        self.assertEqual(nodes[web_app].parent_id, VM_101)
        self.assertEqual(nodes[VM_101].extra_fields[names.WEB_APP_COUNT_FIELD], 1)

    def test_two_vcenters_are_two_trees(self) -> None:
        nodes = tree(migrate_only(FakeArm(two_sites(VCENTER_UUID, OTHER_UUID))))
        self.assertEqual(len(of_type(nodes, MACHINE)), 3)
        self.assertEqual(len(of_type(nodes, DATACENTER)), 2)
        self.assertIn(f"{VM_101}-{shaping.digest(OTHER_UUID)}", nodes)

    def test_without_an_instance_uuid_each_sites_vcenter_is_its_own(self) -> None:
        # Nothing says the two resources are one vCenter.
        for uuids in ((None, None), (VCENTER_UUID, None)):
            with self.subTest(uuids=uuids):
                nodes = tree(migrate_only(FakeArm(two_sites(*uuids))))
                self.assertEqual(len(of_type(nodes, MACHINE)), 3)
                self.assertEqual(len(of_type(nodes, DATACENTER)), 2)

    def test_two_resources_of_one_site_with_one_uuid_stay_two_machines(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"), machine(MACHINE_202, UUID_101, "web-02")
        )
        nodes = tree(migrate_only(FakeArm(routes)))
        self.assertEqual(len(of_type(nodes, MACHINE)), 2)

    def test_beside_vcenter_its_machine_two_sites_list_is_one(self) -> None:
        with self.assertNoLogs(SHAPING_LOGGER, "WARNING"):
            routes = two_sites(VCENTER_UUID, VCENTER_UUID)
            routes[f"{SITE}/machines"] = listing(machine(MACHINE_101, UUID_101, "web-01"))
            nodes = tree(beside(vcenter(), routes))
        self.assertEqual(of_type(nodes, MACHINE), [VM_101])
        self.assertEqual(nodes[VM_101].extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)


OTHER_SUBSCRIPTION = "99999999-8888-7777-6666-555555555555"


class TestANextPageStaysInScope(MigrateTestCase):
    """Resource Manager serves every subscription from one host."""

    def next_page(self, link: str, group: Optional[str] = GROUP) -> FakeArm:
        routes = arm_routes()
        sites = f"{PROVIDER if group else BY_SUBSCRIPTION}/vmwareSites"
        routes[sites] = routes[f"{PROVIDER}/vmwareSites"]
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"), next_link=link
        )
        return FakeArm(routes)

    def test_a_page_of_another_subscription_is_refused_and_never_asked_for(self) -> None:
        foreign = (
            f"/subscriptions/{OTHER_SUBSCRIPTION}/resourceGroups/{GROUP}/providers/"
            "Microsoft.OffAzure/VMwareSites/s/machines"
        )
        arm = self.next_page(f"{ARM_BASE_URL}{foreign}?page=2")
        arm.routes[foreign] = listing(machine(f"{foreign}/m9", UUID_202, "foreign-01"))
        with self.assertRaisesRegex(APIError, "outside its scope"):
            reader(arm).read()
        self.assertFalse([path for path in arm.paths() if OTHER_SUBSCRIPTION in path])

    def test_a_page_of_another_resource_group_is_refused_when_one_is_configured(self) -> None:
        elsewhere = SITE.replace(f"/resourceGroups/{GROUP}/", "/resourceGroups/rg-other/")
        link = f"{ARM_BASE_URL}{elsewhere}/machines?page=2"
        arm = self.next_page(link)
        arm.routes[f"{elsewhere}/machines"] = listing(machine(MACHINE_202, UUID_202, "db-01"))
        with self.assertRaisesRegex(APIError, "outside its scope"):
            reader(arm).read()
        self.assertFalse([path for path in arm.paths() if "rg-other" in path])
        # Read by subscription, the other group is in scope.
        arm = self.next_page(link, group=None)
        arm.routes[f"{elsewhere}/machines"] = listing(machine(MACHINE_202, UUID_202, "db-01"))
        self.assertEqual(len(reader(arm, group=None).read().machines), 2)

    def test_a_page_in_scope_is_read_whatever_the_case_of_its_path(self) -> None:
        page = f"{SITE.upper()}/machines"
        arm = self.next_page(f"{ARM_BASE_URL}{page}?page=2")
        arm.routes[page] = listing(machine(MACHINE_202, UUID_202, "db-01"))
        self.assertEqual(len(reader(arm).read().machines), 2)

    def test_a_path_that_may_be_sent_as_another_is_refused(self) -> None:
        inside = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}"
        outside = f"subscriptions/{OTHER_SUBSCRIPTION}/resourceGroups/x"
        for path in (
            f"{inside}/../../../{outside}",
            f"{inside}/%2e%2e/%2e%2e/%2e%2e/{outside}",
            f"{inside}/.hidden",
            f"{inside}//{outside}",
            f"{inside}\\..\\..\\{outside}",
            f"/subscriptions/{SUBSCRIPTION}",
            f"/subscriptions/{SUBSCRIPTION}x/resourceGroups/{GROUP}/y",
        ):
            with self.subTest(path=path):
                arm = self.next_page(f"{ARM_BASE_URL}{path}?page=2")
                with self.assertRaisesRegex(APIError, "scope"):
                    reader(arm).read()
                self.assertEqual(len([p for p in arm.paths() if p.endswith("/machines")]), 1)

    def test_a_resource_of_another_group_is_not_read_under(self) -> None:
        routes = arm_routes()
        elsewhere = SITE.replace(f"/resourceGroups/{GROUP}/", "/resourceGroups/rg-other/")
        routes[f"{PROVIDER}/vmwareSites"] = listing({"id": elsewhere, "name": "site1"})
        arm = FakeArm(routes)
        with self.assertLogs(level="WARNING"), self.assertRaises(APIError):
            reader(arm).read()
        self.assertFalse([path for path in arm.paths() if "rg-other" in path])

    def test_a_reader_given_no_scope_follows_its_host_as_before(self) -> None:
        arm = FakeArm(
            {
                "/v1.0/users": listing({"id": "u1"}, next_link=f"{ARM_BASE_URL}/v1.0/other?page=2"),
                "/v1.0/other": listing({"id": "u2"}),
            }
        )
        paged = PagedReader(
            arm,  # type: ignore[arg-type]
            ARM_BASE_URL,
            lambda: "token",
            logging.getLogger(LOGGER),
        )
        self.assertEqual(len(paged.listing("/v1.0/users", "users")), 2)


class TestVCentersOwnRemovalsAreApplied(MigrateTestCase):
    """Through the real client and aligner: a machine vCenter no longer lists
    goes as any component gone does, while Azure Migrate cannot be read."""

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
        self.marks: Dict[str, Any] = {}

    def run_day(self, source: VMwareConnector, day: int) -> List[str]:
        nodes = list(tree(source).values())
        now = datetime(2026, 12, day, 8, tzinfo=timezone.utc)
        marks = self.aligner.align_workspace(
            self.ws,
            nodes,
            "VMware",
            self.marks,
            now,
            unread_types=source.read_report().unread_resource_types,
        )
        self.marks = dict(marks or {})
        return sorted(held["name"] for held in self.server.components_in(self.ws))

    def vcenter_with(self, *machines: str) -> Any:
        """vCenter with ``web``, which Azure Migrate draws a web application on,
        ``db``, which it draws a SQL Server instance on, and ``app``, which it
        draws nothing on."""
        routes = vcenter_routes()
        every = {
            "web": ("vm-101", UUID_101),
            "db": ("vm-102", UUID_202),
            "app": ("vm-103", UUID_303),
        }
        routes["vm?hosts=host-10"] = [
            {"vm": every[name][0], "name": name, "power_state": "POWERED_ON"} for name in machines
        ]
        for vm, uuid in every.values():
            routes[f"vm/{vm}"] = {**VM_DETAIL, "identity": {"instance_uuid": uuid}}
        return vcenter(routes=routes)

    def refused(self) -> Dict[str, Any]:
        routes = arm_routes()
        routes[f"{PROVIDER}/vmwareSites"] = 403
        return routes

    def without_azure_migrate(self, *machines: str, day: int) -> List[str]:
        source = beside(self.vcenter_with(*machines), self.refused())
        with self.assertLogs(LOGGER, "WARNING"):
            held = self.run_day(source, day)
        self.assertEqual(
            source.read_report().unread_resource_types,
            {names.SQL_INSTANCE_TYPE, names.SQL_DATABASE_TYPE, names.WEB_APPLICATION_TYPE},
        )
        return held

    def test_a_machine_vcenter_stopped_listing_goes_after_the_grace_period(self) -> None:
        held = self.run_day(beside(self.vcenter_with("web", "db", "app"), arm_routes()), 1)
        self.assertLessEqual({"web", "db", "app", "Default Web Site"}, set(held))
        # Azure Migrate is refused from here on, and vCenter no longer lists app.
        gone_since = 2
        held = self.without_azure_migrate("web", "db", day=gone_since)
        self.assertNotIn("app", self.aligner.last_spared)
        self.assertEqual(sorted(self.marks), ["app"])
        self.assertIn("app", held)
        last = gone_since + GC_STALE_DAYS_LIMIT
        self.assertIn("app", self.without_azure_migrate("web", "db", day=last - 1))
        held = self.without_azure_migrate("web", "db", day=last)
        self.assertNotIn("app", held)
        self.assertLessEqual({"web", "db", "Default Web Site"}, set(held))

    def test_what_only_azure_migrate_reads_is_spared_meanwhile(self) -> None:
        self.run_day(beside(self.vcenter_with("web", "db", "app"), arm_routes()), 1)
        for day in (2, 2 + GC_STALE_DAYS_LIMIT):
            held = self.without_azure_migrate("web", "db", "app", day=day)
            self.assertIn("Default Web Site", held)
            self.assertIn("Default Web Site", self.aligner.last_spared)
            self.assertEqual(self.marks, {})

    def test_a_machine_that_holds_a_spared_workload_waits_for_azure_migrate(self) -> None:
        # Ardoq deletes a component with all it holds, so the aligner leaves a
        # machine whose workload it spares. It goes once Azure Migrate is read
        # again and no longer draws the workload.
        self.run_day(beside(self.vcenter_with("web", "db", "app"), arm_routes()), 1)
        for day in (2, 2 + GC_STALE_DAYS_LIMIT):
            held = self.without_azure_migrate("web", "app", day=day)
            self.assertIn("db", held)
        self.assertNotIn(MACHINE, self.aligner.last_spared_kinds)
        self.assertTrue([name for name in self.aligner.last_spared if "MSSQLSERVER" in name])
