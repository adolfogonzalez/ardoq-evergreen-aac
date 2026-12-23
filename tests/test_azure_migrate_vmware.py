"""The VMware estate read from Azure Migrate's discovery (ADR 0064).

No Azure Migrate appliance was available to run against. ``FakeArm`` answers
with the shapes Microsoft documents for the ``Microsoft.OffAzure`` resource
provider at version 2023-06-06; the empty listings, with ``nextLink`` as null or
as an empty string, are what a live subscription returned on 2026-12-20. What
stays unverified is listed in ``docs/testing.md``.
"""

import json
import logging
import sys
import types
import unittest
from typing import Any, Dict, List, Mapping, Optional
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, every_gated_flag_on
from test_connector_vmware import BASE_URL, VM_101, VM_DETAIL, http_session, vcenter_routes

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure_migrate_vmware as shaping
from ardoq_sync.connectors import vmware
from ardoq_sync.connectors.azure_migrate_reader import (
    API_VERSION,
    ARM_BASE_URL,
    IIS,
    MAX_SOFTWARE_READS,
    AzureMigrateReader,
    Discovery,
    LeftOut,
    arm_key,
    words_of,
)
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_TYPE_NAMES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS, products_switched_on
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_VMWARE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.microsoft_paging import PagedReader
from ardoq_sync.vmware_property_fields import IN_SERVICE, NOT_REPORTED

SUBSCRIPTION = "00000000-1111-2222-3333-444444444444"
GROUP = "rg-migrate"
PROVIDER = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{GROUP}/providers/Microsoft.OffAzure"
BY_SUBSCRIPTION = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.OffAzure"
SITE = f"{PROVIDER}/VMwareSites/site1"
MASTER = f"{PROVIDER}/MasterSites/master1"
SQL_SITE = f"{MASTER}/SqlSites/sql1"
WEB_SITE = f"{MASTER}/WebAppSites/web1"
VCENTER_ID = f"{SITE}/vcenters/vc1"
VCENTER_UUID = "6f5e3b29-29ad-4e62-abbd-6cd33c4183ef"
# The machine vCenter's fake lists as vm-101, by the same instance UUID.
UUID_101 = "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4"
UUID_202 = "50063baa-9806-d6d6-7e09-c0ae87309b4f"
MACHINE_101 = f"{SITE}/machines/vc1_{UUID_101}"
MACHINE_202 = f"{SITE}/machines/vc1_{UUID_202}"
SQL_SERVER = f"{SQL_SITE}/sqlServers/sqlsrv1"
LOGGER = "ardoq_sync.connectors.vmware.VMwareConnector"
READER_LOGGER = "ardoq_sync.connectors.azure_migrate_reader.AzureMigrateReader"
SHAPING_LOGGER = "ardoq_sync.connectors.azure_migrate_vmware"


def machine(resource_id: str, uuid: str, name: str, **properties: Any) -> Dict[str, Any]:
    """A discovered machine, as ``VmwareMachineProperties`` documents it."""
    held: Dict[str, Any] = {
        "vCenterFqdn": "vcenter.example.com",
        "vCenterId": VCENTER_ID,
        "instanceUuid": uuid,
        "dataCenterScope": "DC1",
        "hostName": "esx-10.example.com",
        "hostPowerState": "poweredOn",
        "hostVersion": "8.0.3",
        "hostInMaintenanceMode": False,
        "displayName": name,
        "powerStatus": "ON",
        "firmware": "efi",
        "vmFqdn": f"{name}.corp.example.com",
        "vMwareToolsStatus": "OK",
        "altGuestName": "windows2019srv_64Guest",
        "numberOfProcessorCore": 4,
        "allocatedMemoryInMb": 8192,
        "biosGuid": "4210a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4",
        "isDeleted": False,
        "guestDetailsDiscoveryTimestamp": "2026-12-19T04:00:00Z",
        "guestOsDetails": {"osName": "Windows Server 2019 Standard", "osVersion": "10.0.17763"},
        "productSupportStatus": {
            "supportStatus": "Extended",
            "supportEndDate": "2029-01-09T00:00:00Z",
        },
        "disks": [
            {"maxSizeInBytes": 64 * 1024**3, "path": "[datastore1] web/web.vmdk"},
            {"maxSizeInBytes": 32 * 1024**3, "path": "[datastore1] web/web_1.vmdk"},
        ],
        "networkAdapters": [
            {"networkName": "VM Network", "ipAddressList": ["10.0.0.5", "fe80::1"]},
        ],
        "numberOfApplications": 2,
        "appsAndRoles": {
            "applications": [
                {"name": "Contoso Agent", "version": "1.2", "provider": "Contoso"},
                {"name": "7-Zip", "version": "23.01", "provider": "Igor Pavlov"},
            ],
            "sqlServers": [{"name": "MSSQLSERVER", "edition": "Standard", "version": "15.0"}],
            "webApplications": [{"name": "Default Web Site", "platform": "IIS"}],
        },
        "tags": {"dog-tag": "APM12345"},
        # Never kept: the account the appliance signs in to the guest with.
        "runAsAccountId": f"{SITE}/runasaccounts/guest",
    }
    held.update(properties)
    return {"id": resource_id, "name": resource_id.rsplit("/", 1)[1], "properties": held}


def listing(*rows: Mapping[str, Any], next_link: Any = None) -> Dict[str, Any]:
    return {"value": list(rows), "nextLink": next_link}


def arm_routes() -> Dict[str, Any]:
    """One site with two machines, their vCenter and host, a SQL Server instance
    with a database, and an IIS and a Tomcat web application."""
    return {
        f"{PROVIDER}/vmwareSites": listing(
            {
                "id": SITE,
                "name": "site1",
                "properties": {
                    "servicePrincipalIdentityDetails": {"rawCertData": "CERTIFICATE-BYTES"},
                    "agentDetails": {"keyVaultUri": "https://kv.example.net"},
                },
            }
        ),
        f"{SITE}/machines": listing(
            machine(MACHINE_101, UUID_101.upper(), "web-01"),
            machine(MACHINE_202, UUID_202, "db-01", tags=None),
        ),
        f"{SITE}/vcenters": listing(
            {
                "id": VCENTER_ID,
                "properties": {
                    "fqdn": "vcenter.example.com",
                    "version": "8.0.3",
                    "instanceUuid": VCENTER_UUID,
                },
            }
        ),
        f"{SITE}/hosts": listing(
            {
                "id": f"{SITE}/hosts/h1",
                "properties": {
                    "vcenterId": VCENTER_ID.lower(),
                    "datastores": [
                        {
                            "uuid": "5f8a-1",
                            "symbolicName": "datastore1",
                            "type": "VMFS",
                            "capacityInGb": 100,
                            "freeSpaceInGb": 40,
                        }
                    ],
                },
            },
            next_link="",
        ),
        f"{PROVIDER}/masterSites": listing({"id": MASTER, "name": "master1", "properties": {}}),
        f"{MASTER}/sqlSites": listing({"id": SQL_SITE, "properties": {}}, next_link=""),
        f"{MASTER}/webAppSites": listing({"id": WEB_SITE, "properties": {}}, next_link=""),
        f"{SQL_SITE}/sqlServers": listing(
            {
                "id": SQL_SERVER,
                "name": "sqlsrv1",
                "properties": {
                    "sqlServerName": "DB-01\\\\MSSQLSERVER",
                    "edition": "Standard Edition",
                    "version": "15.0.2000.5",
                    "numberOfUserDatabases": 1,
                    "isHighAvailabilityEnabled": False,
                    "productSupportStatus": {"supportStatus": "Mainstream"},
                    "machineArmIds": [MACHINE_202.upper()],
                    "isDeleted": False,
                },
            }
        ),
        f"{SQL_SITE}/sqlDatabases": listing(
            {
                "id": f"{SQL_SITE}/sqlDatabases/db1",
                "properties": {
                    "databaseName": "Orders",
                    "sqlServerArmId": SQL_SERVER,
                    "sizeMb": 2048.26,
                    "compatibilityLevel": "150",
                    "status": "ONLINE",
                },
            }
        ),
        f"{WEB_SITE}/iisWebApplications": listing(
            {
                "id": f"{WEB_SITE}/iisWebApplications/app1",
                "properties": {
                    "displayName": "Default Web Site",
                    "webServerName": "web-01",
                    "machineArmIds": [MACHINE_101],
                    "bindings": [{"protocol": "https", "hostName": "shop", "port": "443"}],
                    "frameworks": [{"name": ".NET", "version": "4.8"}],
                },
            }
        ),
        f"{WEB_SITE}/tomcatWebApplications": listing(),
    }


class FakeArm:
    """Answers Azure Resource Manager's listings from ``routes``, by path, and
    records each request. A path that is not routed answers 404."""

    def __init__(self, routes: Optional[Mapping[str, Any]] = None) -> None:
        self.routes: Dict[str, Any] = dict(arm_routes() if routes is None else routes)
        self.calls: List[Dict[str, Any]] = []
        self.headers: Dict[str, str] = {}
        self.closed = False

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        path = url.removeprefix(ARM_BASE_URL).split("?", 1)[0]
        answer = self.routes.get(path)
        if answer is None:
            return FakeResponse(status_code=404, payload={"error": {"code": "NotFound"}})
        if isinstance(answer, int):
            return FakeResponse(status_code=answer, payload={"error": {"code": "Refused"}})
        return FakeResponse(payload=answer)

    def close(self) -> None:
        self.closed = True

    def paths(self) -> List[str]:
        return [call["url"].removeprefix(ARM_BASE_URL).split("?", 1)[0] for call in self.calls]


def reader(arm: FakeArm, alone: bool = True, group: Optional[str] = GROUP) -> AzureMigrateReader:
    paged = PagedReader(
        arm,  # type: ignore[arg-type]
        ARM_BASE_URL,
        lambda: "arm-token",
        logging.getLogger(LOGGER),
        "AzureMigrate",
        required=alone,
    )
    return AzureMigrateReader(paged, SUBSCRIPTION, group)


def migrate_only(arm: FakeArm, **flags: bool) -> VMwareConnector:
    return VMwareConnector(
        MagicMock(), "", flags=FakeFlags(**flags), migrate=reader(arm, alone=True)
    )


def both(
    arm: FakeArm, routes: Optional[Mapping[str, Any]] = None, **flags: bool
) -> VMwareConnector:
    return VMwareConnector(
        http_session(routes),
        BASE_URL,
        token="configured-token",
        flags=FakeFlags(**flags),
        migrate=reader(arm, alone=False),
    )


def tree(source: VMwareConnector) -> Dict[str, ResourceNode]:
    nodes = source.fetch_resource_tree()
    by_id = {node.id: node for node in nodes}
    # No two records of a tree may name one component.
    assert len(by_id) == len(nodes), sorted(node.id for node in nodes)
    return by_id


class MigrateTestCase(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.VMWARE_VCENTER_URL = None
        Config.VMWARE_ARDOQ_WORKSPACE_ID = "ws-vmware"
        Config.VMWARE_API_USER = None
        Config.VMWARE_API_PASSWORD = None
        Config.VMWARE_API_TOKEN = None
        Config.AZURE_MIGRATE_SUBSCRIPTION_ID = SUBSCRIPTION
        Config.AZURE_MIGRATE_RESOURCE_GROUP = GROUP


class TestReader(unittest.TestCase):
    def test_every_request_is_a_get_of_the_stable_version_as_the_identity(self) -> None:
        arm = FakeArm()
        discovery = reader(arm).read()
        self.assertEqual(len(discovery.machines), 2)
        for call in arm.calls:
            self.assertEqual(call["method"], "GET")
            self.assertTrue(call["url"].startswith(f"{ARM_BASE_URL}/subscriptions/"))
            self.assertEqual(call["params"], {"api-version": API_VERSION})
            self.assertEqual(call["headers"], {"Authorization": "Bearer arm-token"})
            self.assertIs(call["allow_redirects"], False)
            self.assertIsNone(call["json"])
        self.assertEqual(API_VERSION, "2023-06-06")

    def test_nothing_is_exported_and_no_run_as_account_is_listed(self) -> None:
        arm = FakeArm()
        reader(arm).read()
        asked = " ".join(arm.paths()).lower()
        for never in ("runasaccount", "export", "dependenc", "refresh", "summary", "update"):
            self.assertNotIn(never, asked)

    def test_a_site_gives_its_name_and_nothing_of_its_appliance(self) -> None:
        discovery = reader(FakeArm()).read()
        self.assertNotIn("CERTIFICATE-BYTES", repr(discovery))
        self.assertNotIn("kv.example.net", repr(discovery))

    def test_a_subscription_is_read_whole_without_a_resource_group(self) -> None:
        routes = arm_routes()
        routes[f"{BY_SUBSCRIPTION}/vmwareSites"] = routes.pop(f"{PROVIDER}/vmwareSites")
        routes[f"{BY_SUBSCRIPTION}/masterSites"] = routes.pop(f"{PROVIDER}/masterSites")
        arm = FakeArm(routes)
        self.assertEqual(len(reader(arm, group=None).read().machines), 2)
        self.assertIn(f"{BY_SUBSCRIPTION}/vmwareSites", arm.paths())

    def test_an_empty_subscription_is_an_empty_estate(self) -> None:
        # What a live subscription with no project answered on 2026-12-20.
        arm = FakeArm({f"{PROVIDER}/vmwareSites": listing(), f"{PROVIDER}/masterSites": listing()})
        discovery = reader(arm).read()
        self.assertEqual(discovery.machines, [])
        # Read, and empty: that is none, not "not reported".
        self.assertEqual(discovery.sql_servers, [])
        self.assertEqual(discovery.web_apps, [])

    def test_machines_are_read_page_by_page(self) -> None:
        routes = arm_routes()
        second = f"{SITE}/machines/page2"
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            next_link=f"{ARM_BASE_URL}{second}?api-version={API_VERSION}&continuationToken=t",
        )
        routes[second] = listing(machine(MACHINE_202, UUID_202, "db-01"))
        self.assertEqual(len(reader(FakeArm(routes)).read().machines), 2)

    def test_a_next_page_on_another_host_fails_the_read(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(next_link="https://evil.example.com/next")
        arm = FakeArm(routes)
        with self.assertRaisesRegex(APIError, "another host"):
            reader(arm).read()
        self.assertFalse([call for call in arm.calls if "evil" in call["url"]])

    def test_sites_machines_or_vcenters_that_cannot_be_read_fail_the_read(self) -> None:
        # The vCenters too: a vCenter's instance UUID keys the tree of its machines.
        for path in (f"{PROVIDER}/vmwareSites", f"{SITE}/machines", f"{SITE}/vcenters"):
            with self.subTest(path=path):
                routes = arm_routes()
                routes[path] = 403
                with self.assertLogs(LOGGER, "ERROR"), self.assertRaises(APIError):
                    reader(FakeArm(routes)).read()

    def test_a_refused_enrichment_is_not_read_and_the_machines_still_are(self) -> None:
        for path, field in (
            (f"{SITE}/hosts", None),
            (f"{PROVIDER}/masterSites", "sql_servers"),
            (f"{MASTER}/sqlSites", "sql_servers"),
            (f"{SQL_SITE}/sqlServers", "sql_servers"),
            (f"{SQL_SITE}/sqlDatabases", "sql_databases"),
            (f"{WEB_SITE}/tomcatWebApplications", "web_apps"),
        ):
            with self.subTest(path=path):
                routes = arm_routes()
                routes[path] = 403
                with self.assertLogs(LOGGER, "WARNING"):
                    discovery = reader(FakeArm(routes)).read()
                self.assertEqual(len(discovery.machines), 2)
                if field is not None:
                    self.assertIsNone(getattr(discovery, field))

    def test_a_site_outside_the_subscription_is_never_asked_for(self) -> None:
        elsewhere = "/subscriptions/99999999-1111-2222-3333-444444444444"
        for bad in (
            f"{elsewhere}/resourceGroups/x/providers/Microsoft.OffAzure/VMwareSites/s",
            f"{SITE}/../../../../providers/Microsoft.KeyVault/vaults/v",
            f"{SITE}?x=1",
            # A name that is a dot segment would climb out of its parent.
            f"{PROVIDER}/VMwareSites/..",
            f"{PROVIDER}/VMwareSites/.hidden",
            "https://evil.example.com/sites/s",
            None,
        ):
            with self.subTest(bad=bad):
                routes = arm_routes()
                routes[f"{PROVIDER}/vmwareSites"] = listing({"id": bad, "properties": {}})
                arm = FakeArm(routes)
                with self.assertLogs(READER_LOGGER, "WARNING"), self.assertRaises(APIError):
                    reader(arm).read()
                self.assertEqual(arm.paths(), [f"{PROVIDER}/vmwareSites"])

    def test_software_missing_from_the_listing_is_asked_of_the_machine(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", appsAndRoles=None, numberOfApplications=1),
            machine(MACHINE_202, UUID_202, "db-01", appsAndRoles=None, numberOfApplications=0),
        )
        routes[f"{MACHINE_101}/softwareinventories"] = listing(
            {"properties": {"appsAndRoles": {"applications": [{"name": "nginx", "version": "1"}]}}}
        )
        arm = FakeArm(routes)
        discovery = reader(arm).read()
        self.assertEqual(list(discovery.software), [MACHINE_101.lower()])
        self.assertNotIn(f"{MACHINE_202}/softwareinventories", arm.paths())
        fields = shaping.guest_fields(discovery.machines[0], discovery)
        self.assertEqual(fields[names.SOFTWARE_COUNT_FIELD], 1)
        self.assertEqual(fields[names.INSTALLED_SOFTWARE_FIELD], ["nginx 1"])

    def test_the_first_software_read_that_fails_ends_the_asking(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", appsAndRoles=None),
            machine(MACHINE_202, UUID_202, "db-01", appsAndRoles=None),
        )
        routes[f"{MACHINE_101}/softwareinventories"] = 400
        arm = FakeArm(routes)
        with self.assertLogs(LOGGER, "WARNING"):
            discovery = reader(arm).read()
        self.assertEqual(discovery.software, {})
        self.assertNotIn(f"{MACHINE_202}/softwareinventories", arm.paths())
        # The count Azure Migrate gave stands alone.
        fields = shaping.guest_fields(discovery.machines[0], discovery)
        self.assertEqual(fields[names.SOFTWARE_COUNT_FIELD], 2)
        self.assertNotIn(names.INSTALLED_SOFTWARE_FIELD, fields)

    def test_software_is_asked_of_a_bounded_number_of_machines(self) -> None:
        self.assertEqual(MAX_SOFTWARE_READS, 2000)
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", appsAndRoles=None),
            machine(MACHINE_202, UUID_202, "db-01", appsAndRoles=None),
        )
        routes[f"{MACHINE_101}/softwareinventories"] = listing()
        arm = FakeArm(routes)
        with patch("ardoq_sync.connectors.azure_migrate_reader.MAX_SOFTWARE_READS", 1):
            with self.assertLogs(READER_LOGGER, "WARNING"):
                reader(arm).read()
        self.assertNotIn(f"{MACHINE_202}/softwareinventories", arm.paths())

    def test_a_subscription_or_group_that_is_not_one_is_refused(self) -> None:
        paged = MagicMock(spec=PagedReader)
        for subscription, group in (
            ("not-a-subscription", None),
            (f"{SUBSCRIPTION}/providers/x", None),
            (SUBSCRIPTION, "rg/../../x"),
            (SUBSCRIPTION, "rg?x=1"),
        ):
            with self.subTest(subscription=subscription, group=group):
                with self.assertRaises(ValueError):
                    AzureMigrateReader(paged, subscription, group)


class TestMigrateAlone(MigrateTestCase):
    """Azure Migrate as the only reading of the estate."""

    def setUp(self) -> None:
        super().setUp()
        self.arm = FakeArm()
        self.nodes = tree(migrate_only(self.arm))

    def test_a_machine_is_the_component_vcenter_would_make_of_it(self) -> None:
        # The same key, though Azure Migrate reported the UUID in capitals.
        self.assertIn(VM_101, self.nodes)
        # vCenter keys it so with Azure Migrate's flag on, read or not.
        from_vcenter = {
            node.id
            for node in VMwareConnector(
                http_session(), BASE_URL, token="configured-token", by_instance_uuid=True
            ).fetch_resource_tree()
            if node.resource_type == "VMwareVirtualMachine"
        }
        self.assertEqual(from_vcenter, {VM_101})
        machine_node = self.nodes[VM_101]
        self.assertEqual(machine_node.resource_type, "VMwareVirtualMachine")
        self.assertEqual(machine_node.source, "VMware")
        self.assertEqual(machine_node.depth, 2)

    def test_the_tree_is_a_vmware_tree_whose_every_parent_is_in_it(self) -> None:
        types_found = {node.resource_type for node in self.nodes.values()}
        self.assertEqual(
            types_found,
            {
                "VMwareDatacenter",
                "VMwareStandaloneGroup",
                "VMwareESXiHost",
                "VMwareVirtualMachine",
                "VMwareDatastore",
                "VMwareNetwork",
                names.SQL_INSTANCE_TYPE,
                names.SQL_DATABASE_TYPE,
                names.WEB_APPLICATION_TYPE,
            },
        )
        for node in self.nodes.values():
            if node.parent_id is not None:
                self.assertIn(node.parent_id, self.nodes)
            for target in node.connections:
                self.assertIn(target, self.nodes)
        group = next(n for n in self.nodes.values() if n.resource_type == "VMwareStandaloneGroup")
        self.assertEqual(group.name, "DC1 (clusters not reported)")

    def test_a_machine_carries_what_vcenter_would_and_what_only_azure_migrate_knows(self) -> None:
        extra = self.nodes[VM_101].extra_fields
        expected = {
            "vmware_id": UUID_101,
            "instance_uuid": UUID_101,
            "datacenter": "DC1",
            "power_state": "POWERED_ON",
            "cpu_count": 4,
            "memory_size_mib": 8192,
            "guest_os": "windows2019srv_64Guest",
            names.DISCOVERY_SOURCE_FIELD: names.FROM_MIGRATE,
            names.VCENTER_FIELD: "vcenter.example.com",
            names.GUEST_OS_VERSION_FIELD: "Windows Server 2019 Standard 10.0.17763",
            names.OS_SUPPORT_STATUS_FIELD: "Extended",
            names.OS_SUPPORT_END_FIELD: "2029-01-09",
            names.GUEST_FQDN_FIELD: "web-01.corp.example.com",
            names.IP_ADDRESSES_FIELD: "10.0.0.5, fe80::1",
            names.TOOLS_STATUS_FIELD: "OK",
            names.DISK_COUNT_FIELD: 2,
            names.DISK_CAPACITY_FIELD: 96.0,
            names.NIC_COUNT_FIELD: 1,
            names.SOFTWARE_COUNT_FIELD: 2,
            names.INSTALLED_SOFTWARE_FIELD: [
                "7-Zip 23.01 (Igor Pavlov)",
                "Contoso Agent 1.2 (Contoso)",
            ],
            names.SERVER_SOFTWARE_FIELD: "IIS, SQL Server Standard 15.0",
            names.SQL_INSTANCE_COUNT_FIELD: 0,
            names.WEB_APP_COUNT_FIELD: 1,
            names.SHARED_FIRMWARE_FIELD: "efi",
            "dog_tag_apm": "APM12345",
        }
        for name, value in expected.items():
            self.assertEqual(extra.get(name), value, name)
        # Kept only with the state links and the platform properties on (ADR 0053).
        self.assertNotIn("bios_uuid", extra)
        self.assertNotIn("runAsAccountId", json.dumps(extra))
        self.assertNotIn("runasaccounts", json.dumps(extra))

    def test_the_host_the_datastore_and_the_network_are_what_the_machines_name(self) -> None:
        host = next(n for n in self.nodes.values() if n.resource_type == "VMwareESXiHost")
        self.assertEqual(host.name, "esx-10.example.com")
        self.assertEqual(host.extra_fields["power_state"], "POWERED_ON")
        self.assertEqual(host.extra_fields[names.SHARED_MAINTENANCE_FIELD], IN_SERVICE)
        self.assertEqual(host.extra_fields[names.SHARED_ESXI_VERSION_FIELD], "8.0.3")
        store = next(n for n in self.nodes.values() if n.resource_type == "VMwareDatastore")
        self.assertEqual(store.name, "datastore1")
        self.assertEqual(store.extra_fields["datastore_type"], "VMFS")
        self.assertEqual(store.extra_fields["capacity_bytes"], 100 * 1024**3)
        self.assertEqual(store.extra_fields["free_space_bytes"], 40 * 1024**3)
        network = next(n for n in self.nodes.values() if n.resource_type == "VMwareNetwork")
        self.assertEqual(network.name, "VM Network")
        self.assertEqual(
            sorted(self.nodes[VM_101].connections), sorted([host.id, store.id, network.id])
        )
        datacenter = next(n for n in self.nodes.values() if n.resource_type == "VMwareDatacenter")
        self.assertEqual(datacenter.extra_fields[names.VCENTER_VERSION_FIELD], "8.0.3")
        # Named by the vCenter's own instance UUID, which is the same under
        # whatever resource a site holds the vCenter.
        token = shaping.digest(VCENTER_UUID)
        self.assertTrue(datacenter.id.startswith(f"vmware-dc-{token}-"))
        self.assertNotIn(VCENTER_UUID, datacenter.id)

    def test_a_vcenter_without_an_instance_uuid_is_known_by_its_resource(self) -> None:
        for held in ({"fqdn": "vcenter.example.com"}, {"instanceUuid": "not-a-uuid"}):
            with self.subTest(held=held):
                routes = arm_routes()
                routes[f"{SITE}/vcenters"] = listing({"id": VCENTER_ID, "properties": held})
                nodes = tree(migrate_only(FakeArm(routes)))
                datacenter = next(
                    n for n in nodes.values() if n.resource_type == "VMwareDatacenter"
                )
                token = shaping.digest(arm_key(VCENTER_ID))
                self.assertTrue(datacenter.id.startswith(f"vmware-dc-{token}-"))

    def test_the_bios_uuid_follows_the_rule_of_the_platform_properties(self) -> None:
        on = {FF_FEATURE_TERRAFORM_STATE_LINKS: True, FF_FEATURE_VMWARE_PLATFORM_PROPERTIES: True}
        source = migrate_only(FakeArm(), **on)
        extra = tree(source)[VM_101].extra_fields
        self.assertEqual(extra["bios_uuid"], "4210a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4")
        # No vCenter is asked for its properties when none is read.
        source.session.post.assert_not_called()
        source.session.get.assert_not_called()

    def test_two_runs_give_the_same_tree(self) -> None:
        again = tree(migrate_only(FakeArm()))
        self.assertEqual(
            {key: (node.name, node.parent_id, node.extra_fields) for key, node in again.items()},
            {
                key: (node.name, node.parent_id, node.extra_fields)
                for key, node in self.nodes.items()
            },
        )

    def test_a_deleted_machine_and_one_without_a_uuid_are_left_out(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", isDeleted=True),
            machine(MACHINE_202, "not-a-uuid", "db-01"),
        )
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            nodes = tree(migrate_only(FakeArm(routes)))
        self.assertEqual(nodes, {})
        self.assertIn("1 without an instance UUID", logs.output[0])

    def test_two_machines_with_one_uuid_are_two_components(self) -> None:
        routes = arm_routes()
        other = f"{SITE}/vcenters/vc2"
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            machine(MACHINE_202, UUID_101, "web-01-copy", vCenterId=other),
        )
        machines = [
            node
            for node in tree(migrate_only(FakeArm(routes))).values()
            if node.resource_type == "VMwareVirtualMachine"
        ]
        self.assertEqual(len(machines), 2)
        self.assertIn(VM_101, {node.id for node in machines})
        # Whatever order the listing gives them in, each keeps its key.
        routes[f"{SITE}/machines"]["value"].reverse()
        again = tree(migrate_only(FakeArm(routes)))
        self.assertEqual(
            {node.id: node.name for node in machines},
            {n.id: n.name for n in again.values() if n.resource_type == "VMwareVirtualMachine"},
        )
        # A third, in the same vCenter as the second, is a component too.
        routes[f"{SITE}/machines"]["value"].append(
            machine(f"{SITE}/machines/vc2_third", UUID_101, "web-01-third", vCenterId=other)
        )
        three = tree(migrate_only(FakeArm(routes)))
        found = [n for n in three.values() if n.resource_type == "VMwareVirtualMachine"]
        self.assertEqual(len(found), 3)

    def test_a_read_that_fails_fails_the_source(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = 500
        with self.assertLogs(LOGGER, "ERROR"):
            with self.assertRaisesRegex(APIError, "VMware Fetch Failed"):
                migrate_only(FakeArm(routes)).fetch_data()

    def test_text_azure_migrate_reports_is_bounded_and_one_line(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web\r\n-01" + "x" * 500, vmFqdn=["not", "text"])
        )
        node = tree(migrate_only(FakeArm(routes)))[VM_101]
        self.assertNotIn("\n", node.name)
        self.assertLessEqual(len(node.name), shaping.MAX_TEXT)
        self.assertNotIn(names.GUEST_FQDN_FIELD, node.extra_fields)


class TestWorkloads(MigrateTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.nodes = tree(migrate_only(FakeArm()))
        self.db_machine = f"vmware-vm-{UUID_202}"

    def test_a_sql_server_instance_sits_on_its_machine_with_its_databases(self) -> None:
        instance = next(
            n for n in self.nodes.values() if n.resource_type == names.SQL_INSTANCE_TYPE
        )
        self.assertEqual(instance.parent_id, self.db_machine)
        self.assertEqual(instance.depth, 3)
        self.assertEqual(
            {
                name: instance.extra_fields.get(name)
                for name in (
                    names.SQL_EDITION_FIELD,
                    names.SQL_VERSION_FIELD,
                    names.SQL_SUPPORT_STATUS_FIELD,
                    names.SQL_DATABASE_COUNT_FIELD,
                    names.SQL_HIGH_AVAILABILITY_FIELD,
                )
            },
            {
                names.SQL_EDITION_FIELD: "Standard Edition",
                names.SQL_VERSION_FIELD: "15.0.2000.5",
                names.SQL_SUPPORT_STATUS_FIELD: "Mainstream",
                names.SQL_DATABASE_COUNT_FIELD: 1,
                names.SQL_HIGH_AVAILABILITY_FIELD: names.DISABLED,
            },
        )
        database = next(
            n for n in self.nodes.values() if n.resource_type == names.SQL_DATABASE_TYPE
        )
        self.assertEqual(
            (database.name, database.parent_id, database.depth), ("Orders", instance.id, 4)
        )
        self.assertEqual(database.extra_fields[names.SQL_DATABASE_SIZE_FIELD], 2048.3)
        self.assertEqual(database.extra_fields[names.SQL_DATABASE_STATUS_FIELD], "ONLINE")
        self.assertEqual(
            self.nodes[self.db_machine].extra_fields[names.SQL_INSTANCE_COUNT_FIELD], 1
        )

    def test_a_web_application_sits_on_its_machine(self) -> None:
        app = next(n for n in self.nodes.values() if n.resource_type == names.WEB_APPLICATION_TYPE)
        self.assertEqual(app.parent_id, VM_101)
        self.assertEqual(app.extra_fields[names.WEB_SERVER_TYPE_FIELD], names.IIS)
        self.assertEqual(app.extra_fields[names.WEB_BINDINGS_FIELD], "https://shop:443")
        self.assertEqual(app.extra_fields[names.WEB_FRAMEWORKS_FIELD], ".NET 4.8")
        self.assertEqual(self.nodes[self.db_machine].extra_fields[names.WEB_APP_COUNT_FIELD], 0)

    def test_a_listing_that_was_not_read_says_nothing_not_zero(self) -> None:
        routes = arm_routes()
        routes[f"{PROVIDER}/masterSites"] = 403
        with self.assertLogs(LOGGER, "WARNING"):
            nodes = tree(migrate_only(FakeArm(routes)))
        for name in (names.SQL_INSTANCE_COUNT_FIELD, names.WEB_APP_COUNT_FIELD):
            self.assertNotIn(name, nodes[VM_101].extra_fields)
        self.assertFalse([n for n in nodes.values() if n.resource_type == names.SQL_INSTANCE_TYPE])

    def test_a_failover_instance_links_to_its_other_machines(self) -> None:
        routes = arm_routes()
        server = routes[f"{SQL_SITE}/sqlServers"]["value"][0]
        server["properties"]["machineArmIds"] = []
        server["properties"]["machineOverviewList"] = [
            {"machineArmId": MACHINE_202},
            {"machineArmId": MACHINE_101},
        ]
        nodes = tree(migrate_only(FakeArm(routes)))
        instance = next(n for n in nodes.values() if n.resource_type == names.SQL_INSTANCE_TYPE)
        self.assertEqual(instance.parent_id, VM_101)
        self.assertEqual(instance.connections, [self.db_machine])
        self.assertEqual(nodes[VM_101].extra_fields[names.SQL_INSTANCE_COUNT_FIELD], 1)

    def test_a_workload_on_a_machine_outside_the_tree_or_deleted_is_left_out(self) -> None:
        routes = arm_routes()
        server = routes[f"{SQL_SITE}/sqlServers"]["value"][0]
        server["properties"]["machineArmIds"] = [f"{PROVIDER}/HyperVSites/h/machines/m"]
        routes[f"{WEB_SITE}/iisWebApplications"]["value"][0]["properties"]["isDeleted"] = True
        nodes = tree(migrate_only(FakeArm(routes)))
        self.assertEqual(
            {n.resource_type for n in nodes.values()}
            & {names.SQL_INSTANCE_TYPE, names.SQL_DATABASE_TYPE, names.WEB_APPLICATION_TYPE},
            set(),
        )

    def test_databases_drawn_for_an_instance_are_bounded(self) -> None:
        routes = arm_routes()
        routes[f"{SQL_SITE}/sqlDatabases"] = listing(
            *(
                {
                    "id": f"{SQL_SITE}/sqlDatabases/db{number}",
                    "properties": {"databaseName": f"db{number}", "sqlServerArmId": SQL_SERVER},
                }
                for number in range(4)
            )
        )
        with patch.object(shaping, "MAX_DATABASES_PER_INSTANCE", 3):
            with self.assertLogs(SHAPING_LOGGER, "WARNING"):
                nodes = tree(migrate_only(FakeArm(routes)))
        drawn = [n for n in nodes.values() if n.resource_type == names.SQL_DATABASE_TYPE]
        self.assertEqual(len(drawn), 3)

    def test_a_record_that_names_no_parent_is_no_node(self) -> None:
        with self.assertLogs(SHAPING_LOGGER, "WARNING"):
            self.assertIsNone(
                shaping.workload_node({"kind": shaping.SQL_INSTANCE, "id": "x"}, "VMware")
            )


def _with(held: Any, key: str, value: str) -> Any:
    """``held`` with ``value`` under every ``key`` in it, at any depth."""
    if is_json_object(held):
        return {
            name: value if name == key else _with(found, key, value) for name, found in held.items()
        }
    if is_json_array(held):
        return [_with(found, key, value) for found in held]
    return held


class TestTextsOfSeveralWords(MigrateTestCase):
    """A system's name and an edition are cut between two words (ADR 0067)."""

    LONG = "Windows Server " * 13 + "2019"

    def test_a_guest_system_s_name_ends_on_a_word(self) -> None:
        self.assertEqual(len(self.LONG), 199)
        nodes = tree(migrate_only(FakeArm(_with(arm_routes(), "altGuestName", self.LONG + " x y"))))
        self.assertEqual(nodes[VM_101].extra_fields["guest_os"], self.LONG)
        nodes = tree(migrate_only(FakeArm(_with(arm_routes(), "altGuestName", self.LONG + "xx y"))))
        self.assertEqual(nodes[VM_101].extra_fields["guest_os"], self.LONG[:-5])
        nodes = tree(migrate_only(FakeArm(_with(arm_routes(), "altGuestName", "x" * 300))))
        self.assertNotIn("guest_os", nodes[VM_101].extra_fields)

    def test_a_sql_server_s_edition_ends_on_a_word(self) -> None:
        nodes = tree(migrate_only(FakeArm(_with(arm_routes(), "edition", self.LONG + "xx y"))))
        instance = next(n for n in nodes.values() if n.resource_type == names.SQL_INSTANCE_TYPE)
        self.assertEqual(instance.extra_fields[names.SQL_EDITION_FIELD], self.LONG[:-5])


class TestBesideVCenter(MigrateTestCase):
    """Both readings on: one owner for each field, and no machine twice."""

    def routes(self) -> Dict[str, Any]:
        routes = vcenter_routes()
        routes["vm/vm-101"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}}
        return routes

    def test_a_machine_both_read_is_one_component_with_each_owners_fields(self) -> None:
        alone = tree(
            VMwareConnector(http_session(self.routes()), BASE_URL, token="t", by_instance_uuid=True)
        )
        nodes = tree(both(FakeArm(), self.routes()))
        machines = [n for n in nodes.values() if n.resource_type == "VMwareVirtualMachine"]
        self.assertEqual([n.id for n in machines], [VM_101])
        merged, plain = nodes[VM_101], alone[VM_101]
        # vCenter owns the tree and every field its API returned.
        self.assertEqual(merged.parent_id, plain.parent_id)
        self.assertEqual(merged.connections, plain.connections)
        for name, value in plain.extra_fields.items():
            self.assertEqual(merged.extra_fields[name], value, name)
        self.assertEqual(merged.extra_fields["vmware_id"], "vm-101")
        # Azure Migrate owns what only it knows.
        self.assertEqual(merged.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
        self.assertEqual(merged.extra_fields[names.SOFTWARE_COUNT_FIELD], 2)
        self.assertEqual(merged.extra_fields[names.WEB_APP_COUNT_FIELD], 1)
        self.assertEqual(merged.extra_fields[names.SHARED_FIRMWARE_FIELD], "efi")
        app = next(n for n in nodes.values() if n.resource_type == names.WEB_APPLICATION_TYPE)
        self.assertEqual(app.parent_id, VM_101)
        # Its tags are vCenter's to give: Azure Migrate's are not read beside it.
        self.assertNotIn("dog_tag_apm", merged.extra_fields)

    def test_vcenters_own_nodes_say_they_are_vcenters(self) -> None:
        nodes = tree(both(FakeArm(), self.routes()))
        host = nodes["vmware-host-host-10"]
        self.assertEqual(host.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_VCENTER)
        self.assertEqual(host.extra_fields[names.SHARED_ESXI_VERSION_FIELD], "8.0.3")
        # No second datacenter, host, datastore or network for a machine vCenter lists.
        self.assertEqual(
            [n.id for n in nodes.values() if n.resource_type == "VMwareDatacenter"],
            ["vmware-dc-datacenter-1"],
        )

    def test_a_machine_vcenter_no_longer_lists_is_not_brought_back(self) -> None:
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            nodes = tree(both(FakeArm(), self.routes()))
        self.assertNotIn(f"vmware-vm-{UUID_202}", nodes)
        self.assertIn("1 that the vCenter read no longer lists", logs.output[0])
        # Nor is the SQL Server instance that was on it.
        self.assertFalse([n for n in nodes.values() if n.resource_type == names.SQL_INSTANCE_TYPE])

    def test_a_vcenter_that_lists_nothing_has_no_machine_brought_back(self) -> None:
        discovery = reader(FakeArm(), alone=False).read()
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            records = shaping.merge([], discovery, BASE_URL)
        self.assertEqual(records, [])
        self.assertIn("2 that the vCenter read no longer lists", logs.output[0])

    def test_a_machine_of_another_vcenter_is_added_with_its_own_tree(self) -> None:
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01"),
            machine(
                MACHINE_202,
                UUID_202,
                "db-01",
                vCenterId=f"{SITE}/vcenters/vc2",
                vCenterFqdn="vcenter2.example.com",
            ),
        )
        nodes = tree(both(FakeArm(routes), self.routes()))
        added = nodes[f"vmware-vm-{UUID_202}"]
        self.assertEqual(added.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_MIGRATE)
        self.assertEqual(
            len([n for n in nodes.values() if n.resource_type == "VMwareDatacenter"]), 2
        )

    def test_a_field_the_platform_properties_read_is_theirs(self) -> None:
        discovery = Discovery(machines=[machine(MACHINE_101, UUID_101, "web-01")])
        read = {
            "id": "vm-101",
            "kind": "vm",
            "instance_uuid": UUID_101,
            "key": UUID_101,
            "host": "h",
        }
        host = {"id": "h", "kind": "host"}
        for held, expected in (("bios", "bios"), (NOT_REPORTED, "efi"), (None, "efi")):
            with self.subTest(held=held):
                record = {**read, names.SHARED_FIRMWARE_FIELD: held}
                host_record = {**host, names.SHARED_ESXI_VERSION_FIELD: "7.0.3"}
                shaping.merge([record, host_record], discovery, BASE_URL)
                self.assertEqual(record[names.SHARED_FIRMWARE_FIELD], expected)
                self.assertEqual(host_record[names.SHARED_ESXI_VERSION_FIELD], "7.0.3")
                self.assertEqual(host_record[names.SHARED_MAINTENANCE_FIELD], IN_SERVICE)

    def test_azure_migrate_that_cannot_be_read_leaves_vcenters_tree(self) -> None:
        routes = arm_routes()
        routes[f"{PROVIDER}/vmwareSites"] = 403
        plain = tree(
            VMwareConnector(http_session(self.routes()), BASE_URL, token="t", by_instance_uuid=True)
        )
        with self.assertLogs(LOGGER, "WARNING") as logs:
            nodes = tree(both(FakeArm(routes), self.routes()))
        self.assertIn("Continuing without Azure Migrate", "".join(logs.output))
        self.assertEqual(set(nodes), set(plain))
        self.assertNotIn(names.DISCOVERY_SOURCE_FIELD, nodes[VM_101].extra_fields)

    def test_a_vcenter_machine_without_a_uuid_keeps_vcenters_id(self) -> None:
        routes = vcenter_routes()
        routes["vm/vm-101"] = {key: value for key, value in VM_DETAIL.items() if key != "identity"}
        nodes = tree(VMwareConnector(http_session(routes), BASE_URL, token="t"))
        self.assertIn("vmware-vm-vm-101", nodes)

    def test_two_vcenter_machines_with_one_uuid_stay_two_components(self) -> None:
        source = VMwareConnector(http_session(), BASE_URL, token="t")
        records: List[Dict[str, Any]] = [
            {"id": "vm-1", "kind": "vm", "key": UUID_101},
            {"id": "vm-2", "kind": "vm", "key": UUID_101},
            {"id": "vm-3", "kind": "vm", "key": UUID_202},
            {"id": "host-1", "kind": "host"},
        ]
        with self.assertLogs(LOGGER, "WARNING"):
            source._keep_keys_unique(records)  # pyright: ignore[reportPrivateUsage]
        # Both, so neither's key depends on which vCenter listed first.
        self.assertEqual([record.get("key") for record in records], [None, None, UUID_202, None])


class FakeCredential:
    def __init__(self) -> None:
        self.scopes: List[str] = []
        self.closed = False

    def get_token(self, scope: str) -> Any:
        self.scopes.append(scope)
        return types.SimpleNamespace(token="arm-token")

    def close(self) -> None:
        self.closed = True


class TestCreate(MigrateTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.credential = FakeCredential()
        identity = types.ModuleType("azure.identity")
        identity.DefaultAzureCredential = lambda: self.credential  # type: ignore[attr-defined]
        package = types.ModuleType("azure")
        package.identity = identity  # type: ignore[attr-defined]
        modules = patch.dict(sys.modules, {"azure": package, "azure.identity": identity})
        modules.start()
        self.addCleanup(modules.stop)
        self.arm = FakeArm()
        sessions = patch.object(vmware, "create_session_with_retries", return_value=self.arm)
        self.sessions = sessions.start()
        self.addCleanup(sessions.stop)

    def flags(self, **more: bool) -> FakeFlags:
        return FakeFlags(
            **{FF_CONNECTOR_VMWARE: True, FF_FEATURE_VMWARE_AZURE_MIGRATE: True, **more}
        )

    def test_the_flag_is_off_by_default_and_then_no_vcenter_means_no_source(self) -> None:
        off = FakeFlags(**{FF_CONNECTOR_VMWARE: True})
        self.assertIsNone(VMwareConnector.create(off, session=MagicMock()))
        self.assertEqual(off.calls.count(FF_FEATURE_VMWARE_AZURE_MIGRATE), 1)
        self.sessions.assert_not_called()

    def test_azure_migrate_alone_is_read_as_the_process_identity(self) -> None:
        created = VMwareConnector.create(self.flags(), session=http_session())
        assert isinstance(created, VMwareConnector)
        self.assertEqual(created.base_url, "")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-vmware")
        nodes = tree(created)
        self.assertIn(VM_101, nodes)
        self.assertEqual(self.credential.scopes[0], "https://management.azure.com/.default")
        created.close()
        self.assertTrue(self.credential.closed)
        self.assertTrue(self.arm.closed)

    def test_vcenters_session_token_never_goes_to_azure(self) -> None:
        Config.VMWARE_VCENTER_URL = BASE_URL
        Config.VMWARE_API_TOKEN = "vcenter-session-token"
        session = http_session()
        created = VMwareConnector.create(self.flags(), session=session)
        assert isinstance(created, VMwareConnector)
        tree(created)
        self.assertIsNot(created.session, self.arm)
        self.assertNotIn(vmware.SESSION_HEADER, self.arm.headers)
        for call in self.arm.calls:
            self.assertNotIn("vcenter-session-token", json.dumps(call["headers"]))
        for call in session.get.call_args_list:
            self.assertTrue(call.args[0].startswith(BASE_URL))

    def test_without_a_subscription_azure_migrate_is_not_read(self) -> None:
        Config.AZURE_MIGRATE_SUBSCRIPTION_ID = None
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(VMwareConnector.create(self.flags(), session=MagicMock()))

    def test_a_setting_that_is_not_a_subscription_is_refused_and_released(self) -> None:
        Config.AZURE_MIGRATE_SUBSCRIPTION_ID = "../../providers/Microsoft.KeyVault"
        with self.assertLogs(LOGGER, "ERROR"):
            self.assertIsNone(VMwareConnector.create(self.flags(), session=MagicMock()))
        self.assertTrue(self.credential.closed)

    def test_a_vcenter_without_credentials_leaves_azure_migrate_alone(self) -> None:
        Config.VMWARE_VCENTER_URL = BASE_URL
        with self.assertLogs(LOGGER, "WARNING") as logs:
            created = VMwareConnector.create(self.flags(), session=http_session())
        assert isinstance(created, VMwareConnector)
        self.assertIn("reading Azure Migrate alone", logs.output[0])
        self.assertEqual(created.base_url, "")

    def test_without_the_azure_library_it_is_not_read(self) -> None:
        with patch.dict(sys.modules, {"azure.identity": None}):
            with self.assertLogs(LOGGER, "ERROR"):
                self.assertIsNone(VMwareConnector.create(self.flags(), session=MagicMock()))


class TestArdoq(unittest.TestCase):
    """The fields, types, report and viewpoint, and their gate."""

    FIELDS = frozenset(names.AZURE_MIGRATE_OWN_FIELDS.values())

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> set[str]:
        return {settings.attribute_registry[name] for name in settings.attribute_registry_defaults}

    def test_every_attribute_has_a_field_and_a_product(self) -> None:
        for attribute, field in names.AZURE_MIGRATE_OWN_FIELDS.items():
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[attribute], field)
            self.assertEqual(PRODUCT_ATTRIBUTES[attribute], (names.PRODUCT_AZURE_MIGRATE,))
            self.assertTrue(field.startswith("VMware_"))
        for attribute in names.SHARED_PLATFORM_FIELDS:
            self.assertEqual(
                set(PRODUCT_ATTRIBUTES[attribute]), {"vmware", names.PRODUCT_AZURE_MIGRATE}
            )
        # The list of software is for the read model, not a field in Ardoq.
        self.assertNotIn(names.INSTALLED_SOFTWARE_FIELD, DEFAULT_ATTRIBUTE_REGISTRY)

    def test_the_types_reach_ardoq_only_with_the_product(self) -> None:
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY[f"VMware_{names.SQL_INSTANCE_TYPE}"], "Database Server"
        )
        self.assertEqual(DEFAULT_TYPE_REGISTRY[f"VMware_{names.SQL_DATABASE_TYPE}"], "Database")
        self.assertEqual(
            DEFAULT_TYPE_REGISTRY[f"VMware_{names.WEB_APPLICATION_TYPE}"], "Web Application"
        )
        self.assertEqual(
            PRODUCT_TYPE_NAMES[names.PRODUCT_AZURE_MIGRATE], names.AZURE_MIGRATE_TYPE_NAMES
        )
        self.assertIn(names.PRODUCT_AZURE_MIGRATE, SERVICENOW_PRODUCTS)

    def test_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        on = every_gated_flag_on()
        off = ardoq_settings(FakeFlags(**{**on, FF_FEATURE_VMWARE_AZURE_MIGRATE: False}), full)
        self.assertEqual(self.owned(off) & self.FIELDS, set())
        for attribute in names.AZURE_MIGRATE_OWN_ATTRIBUTES:
            self.assertNotIn(attribute, off.attribute_registry)
        # Nothing else changes but the dependencies' fields, which are read only
        # with the discovery: the three shared fields stay vCenter's.
        dependencies = set(names.AZURE_MIGRATE_DEPENDENCY_FIELDS.values())
        self.assertEqual(self.owned(full) - self.owned(off), set(self.FIELDS) | dependencies)
        # As shipped, with every gated feature off, they are withheld too.
        shipped = ardoq_settings(FakeFlags(), full)
        self.assertEqual(self.owned(shipped) & self.FIELDS, set())
        for attribute in names.AZURE_MIGRATE_ATTRIBUTES:
            self.assertNotIn(attribute, shipped.attribute_registry)

    def test_on_the_sync_owns_its_fields_and_the_three_it_shares(self) -> None:
        on = ardoq_settings(FakeFlags(**{FF_FEATURE_VMWARE_AZURE_MIGRATE: True}), self.settings())
        shared = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in names.SHARED_PLATFORM_FIELDS}
        self.assertEqual(
            {name for name in self.owned(on) if name.startswith("VMware_")}, self.FIELDS | shared
        )

    def test_the_flag_switches_the_product_on(self) -> None:
        self.assertIn((names.PRODUCT_AZURE_MIGRATE, FF_FEATURE_VMWARE_AZURE_MIGRATE), PRODUCT_FLAGS)
        self.assertNotIn(names.PRODUCT_AZURE_MIGRATE, products_switched_on(FakeFlags()))
        on = products_switched_on(FakeFlags(**{FF_FEATURE_VMWARE_AZURE_MIGRATE: True}))
        self.assertEqual(tuple(on), (names.PRODUCT_AZURE_MIGRATE,))

    def test_the_blueprint_holds_the_feature_only_with_the_product(self) -> None:
        off = json.dumps(build_blueprint(products=()))
        for name in (*self.FIELDS, names.AZURE_MIGRATE_REPORT_NAME, "Database Server"):
            self.assertNotIn(name, off)
        on = build_blueprint(products=(names.PRODUCT_AZURE_MIGRATE,))
        fields = {field["name"]: field for field in on["workspaces"]["vmware"]["fields"]}
        self.assertLessEqual(self.FIELDS, set(fields))
        self.assertEqual(fields["VMware_Installed_Software_Count"]["type"], "Number")
        self.assertEqual(fields["VMware_Discovery_Source"]["type"], "List")
        reports = {report["name"]: report for report in on["reports"]}
        for name, workspace, columns in names.AZURE_MIGRATE_REPORTS:
            self.assertEqual(reports[name]["workspace"], workspace)
            self.assertEqual(tuple(reports[name]["columns"]), columns)
            self.assertLessEqual(set(columns), set(fields))
        viewpoint = next(v for v in on["viewpoints"] if v["name"] == "VMware Guest Workloads")
        self.assertIn("Database Server", json.dumps(viewpoint))
        text = json.dumps(on)
        self.assertTrue(names.AZURE_MIGRATE_BROADCASTS)
        for broadcast in names.AZURE_MIGRATE_BROADCASTS:
            self.assertIn(broadcast[0], text)
        # The three shared fields come with either product.
        self.assertIn("VMware_ESXi_Version", fields)


def web_site(*bindings: Mapping[str, Any]) -> Dict[str, Any]:
    """An IIS web site on web-01 that answers on ``bindings``."""
    return {
        "id": f"{WEB_SITE}/iisWebApplications/app1",
        "properties": {
            "displayName": "Default Web Site",
            "machineArmIds": [MACHINE_101],
            "bindings": list(bindings),
        },
    }


def bindings_written(*bindings: Mapping[str, Any], left_out: Optional[LeftOut] = None) -> str:
    """The text of a web site's bindings the VMware source writes."""
    records = shaping._web_records(
        Discovery(web_apps=[(IIS, web_site(*bindings))]),
        {MACHINE_101.lower(): "k101"},
        {"k101": {}},
        left_out if left_out is not None else LeftOut(),
    )
    return str(records[0][names.WEB_BINDINGS_FIELD])


def https(host: str) -> Dict[str, str]:
    return {"protocol": "https", "hostName": host, "port": "443"}


class TestValuesKeptWholeOrCounted(unittest.TestCase):
    """Masking replaces a name only whole, so a value is never cut inside a
    word: a list keeps whole entries and counts the rest, a value that cannot
    be kept whole is left out and counted, and each kind of value left out is
    logged once a run by its count, never by the value."""

    def test_a_value_is_cut_between_two_words_or_not_at_all(self) -> None:
        self.assertEqual(words_of("alpha betagamma", 10), "alpha")
        self.assertEqual(words_of("alpha beta", 10), "alpha beta")
        self.assertEqual(words_of("alpha beta gamma", 10), "alpha beta")
        self.assertEqual(words_of("a" * 81, 80), "")
        self.assertEqual(words_of(" alpha\x00beta ", 20), "alpha beta")
        self.assertEqual(words_of(7, 20), "")
        self.assertEqual(words_of("alpha\tbeta\ngamma", 12), "alpha beta")

    def test_only_ascii_s_space_is_a_place_to_cut(self) -> None:
        # A no-break space joins two words into one for this reader, as it
        # always did: a value whose first ASCII space lies past the limit is
        # left out whole, and one is cut at an ASCII space alone.
        self.assertEqual(words_of("alpha\u00a0betagamma delta", 8), "")
        self.assertEqual(words_of("alpha\u3000beta", 8), "")
        self.assertEqual(words_of("alpha\u00a0beta gamma", 12), "alpha\u00a0beta")
        self.assertEqual(words_of("alpha beta\u00a0gamma", 12), "alpha")
        # Within the limit the value is kept as it stands, as it always was.
        self.assertEqual(words_of("alpha\u00a0beta", 20), "alpha\u00a0beta")

    def test_a_site_lists_ten_bindings_and_counts_the_rest(self) -> None:
        text = bindings_written(*(https(f"shop{number:02d}") for number in range(1, 12)))
        shown = ", ".join(f"https://shop{number:02d}:443" for number in range(1, 11))
        self.assertEqual(text, f"{shown} ... and 1 more")

    def test_long_bindings_are_listed_whole_within_the_bound(self) -> None:
        hosts = [f"storefront-{number:02d}-" + "segment-" * 14 + "x" for number in range(1, 7)]
        text = bindings_written(*(https(host) for host in hosts))
        listed, count = text.rsplit(" ... and ", 1)
        entries = listed.split(", ")
        self.assertLessEqual(len(listed), shaping.MAX_LIST_TEXT)
        self.assertEqual(entries, [f"https://{host}:443" for host in hosts[: len(entries)]])
        self.assertEqual(count, f"{len(hosts) - len(entries)} more")
        self.assertEqual(len(entries), 3)

    def test_an_ipv6_host_is_bracketed_once_and_no_other_host_holds_a_colon(self) -> None:
        left_out = LeftOut()
        text = bindings_written(
            https("2001:db8::7"),
            https("[2001:db8::8]"),
            {"protocol": "http", "hostName": "*:80:intranet", "port": "80"},
            https("shop:8443"),
            left_out=left_out,
        )
        self.assertEqual(
            text, "https://[2001:db8::7]:443, https://[2001:db8::8]:443 ... and 2 more"
        )
        self.assertEqual(left_out.counts, {"web binding": 2})

    def test_a_binding_with_a_part_too_long_or_spaced_is_left_out_and_counted(self) -> None:
        left_out = LeftOut()
        text = bindings_written(
            https("shop"),
            https("a" * (shaping.MAX_HOST_NAME + 1)),
            https("two words"),
            {"protocol": "p" * 21, "hostName": "cart", "port": "443"},
            {"protocol": "https", "hostName": "cart", "port": "4" * 11},
            left_out=left_out,
        )
        self.assertEqual(text, "https://shop:443 ... and 4 more")
        self.assertEqual(left_out.counts, {"web binding": 4})
        self.assertEqual(
            bindings_written(https("a" * shaping.MAX_HOST_NAME)),
            f"https://{'a' * shaping.MAX_HOST_NAME}:443",
        )

    def test_the_software_count_is_what_azure_migrate_reported(self) -> None:
        name = "Contoso" + "x" * 238
        left_out = LeftOut()
        held = machine(
            MACHINE_101,
            UUID_101,
            "web-01",
            appsAndRoles={"applications": [{"name": name}, {"name": "7-Zip", "version": "23.01"}]},
        )
        fields = shaping.guest_fields(held, Discovery(), left_out)
        self.assertEqual(len(name), 245)
        self.assertEqual(fields[names.SOFTWARE_COUNT_FIELD], 2)
        self.assertEqual(fields[names.INSTALLED_SOFTWARE_FIELD], ["7-Zip 23.01"])
        self.assertEqual(left_out.counts, {"application name": 1})

    def test_a_vcenter_name_is_written_whole_or_not_at_all(self) -> None:
        label = "vc-" + "segment-" * 8 + "end"

        def of_length(length: int) -> str:
            return f"vc.{'a' * 60}.{'b' * 60}.{'c' * 60}.{'d' * (length - 198)}.example.com"

        kept = of_length(shaping.MAX_TEXT)
        cases = {
            # A label longer than DNS allows is found in no text by its shape.
            f"{label}.{label}.example.com": "",
            f"vc.{'a' * 64}.example.com": "",
            of_length(shaping.MAX_TEXT + 1): "",
            "vcenter 01.example.com": "",
            "vc..example.com": "",
            "vcenter.example.com.": "vcenter.example.com.",
            f"vc.{'a' * 63}.example.com": f"vc.{'a' * 63}.example.com",
            kept: kept,
        }
        for fqdn, written in cases.items():
            with self.subTest(fqdn=fqdn):
                left_out = LeftOut()
                said = shaping.vcenter_name({"vCenterFqdn": fqdn}, Discovery(), left_out)
                self.assertEqual(said, written)
                self.assertEqual(left_out.counts, {} if written else {"vCenter name": 1})
        self.assertEqual(len(kept), shaping.MAX_TEXT)

    def test_a_vcenter_name_left_out_names_no_datacenter_by_a_part_of_it(self) -> None:
        label = "vc-" + "segment-" * 8 + "end"
        fqdn = f"{label}.{label}.example.com"
        routes = arm_routes()
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", vCenterFqdn=fqdn, dataCenterScope=None),
            machine(MACHINE_202, UUID_202, "db-01", vCenterFqdn=fqdn, dataCenterScope=None),
        )
        routes[f"{SITE}/vcenters"] = listing(
            {"id": VCENTER_ID, "properties": {"fqdn": fqdn, "instanceUuid": VCENTER_UUID}}
        )
        discovery = reader(FakeArm(routes)).read()
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            records = shaping.merge([], discovery, "")
        self.assertNotIn("segment", json.dumps(records))
        datacenter = next(record for record in records if record["kind"] == "datacenter")
        self.assertEqual(datacenter["name"], "Datacenter not reported")
        said = [line for line in logs.output if "left out whole" in line]
        # Two machines name the vCenter: it is one name left out.
        self.assertEqual(
            said,
            [
                f"WARNING:{SHAPING_LOGGER}:Azure Migrate: 1 vCenter name value(s) were left out "
                "whole: each is longer than 200 characters, holds a space, or has a label that "
                "is empty or longer than 63 characters."
            ],
        )
        self.assertNotIn("segment", "".join(logs.output))

    def test_each_vcenter_left_out_is_counted_once(self) -> None:
        left_out = LeftOut()
        for vcenter, fqdn in (("vc1", "vc 01.example.com"), ("vc2", "vc 02.example.com")):
            for _ in range(2):
                held = {"vCenterId": f"{SITE}/vcenters/{vcenter}", "vCenterFqdn": fqdn}
                self.assertEqual(shaping.vcenter_name(held, Discovery(), left_out), "")
        self.assertEqual(left_out.counts, {"vCenter name": 2})

    def test_each_kind_left_out_is_logged_once_a_run_by_its_count(self) -> None:
        long_name = "Contoso" + "x" * 238
        routes = arm_routes()
        apps = {"applications": [{"name": long_name}, {"name": "7-Zip"}]}
        routes[f"{SITE}/machines"] = listing(
            machine(MACHINE_101, UUID_101, "web-01", appsAndRoles=apps),
            machine(MACHINE_202, UUID_202, "db-01", appsAndRoles=apps),
        )
        routes[f"{WEB_SITE}/iisWebApplications"] = listing(
            web_site(https("shop"), https("*:443:intranet"), https("b" * 254))
        )
        discovery = reader(FakeArm(routes)).read()
        with self.assertLogs(SHAPING_LOGGER, "WARNING") as logs:
            records = shaping.merge([], discovery, "")
        said = [line for line in logs.output if "left out whole" in line]
        self.assertEqual(
            said,
            [
                f"WARNING:{SHAPING_LOGGER}:Azure Migrate: 2 application name value(s) were left "
                "out whole: each begins with a word longer than such a value is kept, and no "
                "word is cut.",
                f"WARNING:{SHAPING_LOGGER}:Azure Migrate: 2 web binding value(s) were left out "
                "whole: each has a part longer than such a part can be, a space in a part, or a "
                "host that holds a colon and is no IPv6 address.",
            ],
        )
        site = next(record for record in records if record["kind"] == shaping.WEB_APP)
        self.assertEqual(site[names.WEB_BINDINGS_FIELD], "https://shop:443 ... and 2 more")
        for record in records:
            if record["kind"] == "vm":
                self.assertEqual(record[names.SOFTWARE_COUNT_FIELD], 2)
        self.assertNotIn("intranet", "".join(logs.output))
        self.assertNotIn("Contosox", "".join(logs.output))


if __name__ == "__main__":
    unittest.main()
