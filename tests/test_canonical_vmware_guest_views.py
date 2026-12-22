"""The Gold views of the VMware guest inventory, run on the five tasks (ADR 0064).

The records are the ones the sync stages: the tree the VMware source builds from
Azure Migrate's discovery, loaded by the real tasks into DuckDB, and read back
through the views' own SQL.
"""

import unittest
from datetime import timedelta
from typing import Any, Dict, List, Mapping, Optional, Sequence, cast
from unittest.mock import MagicMock

from _testsupport import FakeFlags
from test_azure_migrate_dependencies import (
    ROWS,
    VM_202,
    VM_303,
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
    UUID_101,
    UUID_202,
    FakeArm,
    MigrateTestCase,
    arm_routes,
    listing,
    machine,
    migrate_only,
)
from test_canonical_resolution_scenarios import SCHEMAS, START, Records, Scenario, run_id
from test_canonical_security_findings_views import gold_tasks
from test_connector_vmware import BASE_URL, VM_101, http_session
from test_unread_kinds import Memory

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.canonical import vmware_guest_views as views
from ardoq_sync.canonical.identity_resolution import IdentityResolver
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.connectors.azure_migrate_dependencies import dependency_facet
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.views import FUNCTION_PREFIX, ViewMasking
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.sync.carried_facets import carry_facets
from ardoq_sync.utils.exceptions import ValidationError


class GuestScenario(Scenario):
    """The five tasks, with the guest views among the Gold task's derived views."""

    def sync(self, run: int, batches: Records, finops: Optional[Records] = None) -> None:
        self.now = START + timedelta(days=run)
        client = cast(SqlWarehouseClient, self.warehouse)
        store = cast(DatabricksStore, self.volume)
        self.resolver = IdentityResolver(
            client, store, "arch", SCHEMAS, self.match_registry, clock=self.clock
        )
        orchestrator = gold_tasks(client, store, "arch", SCHEMAS, self.clock, self.resolver)
        outcome = orchestrator.publish(run_id(run), batches, finops=finops)
        assert outcome.ok, outcome

    def machines(self) -> Dict[str, Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_MACHINES_CURRENT)
        return {r["machine_name"]: r for r in self.warehouse.view_rows(name)}

    def software(self) -> List[Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_INSTALLED_SOFTWARE_CURRENT)
        return self.warehouse.view_rows(name)

    def dependencies(self) -> List[Dict[str, Any]]:
        name = quoted("arch", SCHEMAS.gold, views.VIEW_DEPENDENCIES_CURRENT)
        return self.warehouse.view_rows(name)


def discovered(routes: Optional[Dict[str, Any]] = None) -> List[ResourceNode]:
    """The tree the source hands the run when Azure Migrate is its only reading."""
    return migrate_only(FakeArm(routes)).fetch_resource_tree()


class TestTheViewsOverAzureMigrate(MigrateTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.scenario = GuestScenario()
        self.scenario.sync(0, {"VMware": cast(List[object], discovered())})

    def test_each_machine_is_a_row_with_its_guest(self) -> None:
        rows = self.scenario.machines()
        # A host, a datastore, a network, a SQL Server instance and a web
        # application are in the tree and are no machine.
        self.assertEqual(sorted(rows), ["db-01", "web-01"])
        row = rows["web-01"]
        self.assertEqual(tuple(row), views.VIEW_MACHINES_COLUMNS)
        self.assertEqual(
            {name: None if row[name] is None else str(row[name]) for name in row},
            {
                "machine_source_record_id": VM_101,
                "machine_name": "web-01",
                "instance_uuid": UUID_101,
                "dog_tag_apm": "APM12345",
                "dog_tag_trmp": None,
                names.DISCOVERY_SOURCE_FIELD: names.FROM_MIGRATE,
                names.VCENTER_FIELD: "vcenter.example.com",
                "power_state": "POWERED_ON",
                "cpu_count": "4",
                "memory_size_mib": "8192",
                "guest_os": "windows2019srv_64Guest",
                names.GUEST_OS_VERSION_FIELD: "Windows Server 2019 Standard 10.0.17763",
                names.OS_SUPPORT_STATUS_FIELD: "Extended",
                names.OS_SUPPORT_END_FIELD: "2029-01-09",
                names.GUEST_FQDN_FIELD: "web-01.corp.example.com",
                names.IP_ADDRESSES_FIELD: "10.0.0.5, fe80::1",
                names.TOOLS_STATUS_FIELD: "OK",
                names.DISK_COUNT_FIELD: "2",
                names.DISK_CAPACITY_FIELD: "96.0",
                names.NIC_COUNT_FIELD: "1",
                names.SOFTWARE_COUNT_FIELD: "2",
                names.SERVER_SOFTWARE_FIELD: "IIS, SQL Server Standard 15.0",
                names.SQL_INSTANCE_COUNT_FIELD: "0",
                names.WEB_APP_COUNT_FIELD: "1",
                names.GUEST_DISCOVERY_TIME_FIELD: "2026-12-19T04:00:00Z",
                # Dependencies are read only with a flag of their own.
                names.DEPENDENCY_STATUS_FIELD: None,
                names.DEPENDENCY_LAST_READ_FIELD: None,
                names.DEPENDENCY_OUTBOUND_FIELD: None,
                names.DEPENDENCY_INBOUND_FIELD: None,
                names.DEPENDENCY_EXTERNAL_FIELD: None,
                names.DEPENDENCY_CROSS_DATACENTER_FIELD: None,
                "batch_id": run_id(0),
            },
        )
        self.assertEqual(row["cpu_count"], 4)
        self.assertEqual(rows["db-01"][names.SQL_INSTANCE_COUNT_FIELD], 1)

    def test_each_application_of_each_machine_is_a_row(self) -> None:
        rows = self.scenario.software()
        self.assertEqual(tuple(rows[0]), views.VIEW_INSTALLED_SOFTWARE_COLUMNS)
        self.assertEqual(
            sorted((r["machine_name"], r["software"]) for r in rows),
            [
                ("db-01", "7-Zip 23.01 (Igor Pavlov)"),
                ("db-01", "Contoso Agent 1.2 (Contoso)"),
                ("web-01", "7-Zip 23.01 (Igor Pavlov)"),
                ("web-01", "Contoso Agent 1.2 (Contoso)"),
            ],
        )
        by_machine = {r["machine_name"]: r for r in rows}
        self.assertEqual(by_machine["web-01"]["machine_source_record_id"], VM_101)
        self.assertEqual(by_machine["web-01"]["dog_tag_apm"], "APM12345")
        self.assertEqual(by_machine["db-01"]["instance_uuid"], UUID_202)
        self.assertEqual(by_machine["db-01"][names.DISCOVERY_SOURCE_FIELD], names.FROM_MIGRATE)
        self.assertEqual(self.scenario.dependencies(), [])

    def test_the_two_views_join_on_the_machine(self) -> None:
        machines = {r["machine_source_record_id"]: r for r in self.scenario.machines().values()}
        counted: Dict[str, int] = {}
        for row in self.scenario.software():
            counted[row["machine_source_record_id"]] = (
                counted.get(row["machine_source_record_id"], 0) + 1
            )
        for record, count in counted.items():
            self.assertEqual(machines[record][names.SOFTWARE_COUNT_FIELD], count)

    def test_only_the_newest_read_is_shown(self) -> None:
        routes = arm_routes()
        site = next(path for path in routes if path.endswith("/machines"))
        # db-01 went, and web-01 lost one of its two applications.
        routes[site] = listing(
            machine(
                MACHINE_101,
                UUID_101,
                "web-01",
                appsAndRoles={"applications": [{"name": "7-Zip", "version": "24.08"}]},
            )
        )
        self.assertNotIn(MACHINE_202, str(routes[site]))
        self.scenario.sync(1, {"VMware": cast(List[object], discovered(routes))})
        self.assertEqual(sorted(self.scenario.machines()), ["web-01"])
        self.assertEqual(
            [(r["software"], r["batch_id"]) for r in self.scenario.software()],
            [("7-Zip 24.08", run_id(1))],
        )

    def test_a_machine_whose_software_was_not_read_has_no_software_row(self) -> None:
        routes = arm_routes()
        site = next(path for path in routes if path.endswith("/machines"))
        routes[site] = listing(
            machine(MACHINE_101, UUID_101, "web-01", appsAndRoles=None, numberOfApplications=None)
        )
        scenario = GuestScenario()
        scenario.sync(0, {"VMware": cast(List[object], discovered(routes))})
        self.assertEqual(scenario.software(), [])
        row = scenario.machines()["web-01"]
        # Not read is nothing said, never a count of zero.
        self.assertIsNone(row[names.SOFTWARE_COUNT_FIELD])


def with_export(*exports: Any, rows: Sequence[str] = ROWS) -> List[ResourceNode]:
    """The tree when the dependencies between servers are read as well."""
    arm = ExportArm(exports or [accepted()], [succeeded()], three_machines())
    reading = with_dependencies(arm, FakeStorage(csv_file(*rows)))
    return VMwareConnector(
        MagicMock(), "", flags=FakeFlags(), migrate=reading
    ).fetch_resource_tree()


class TestTheDependenciesView(MigrateTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.scenario = GuestScenario()
        self.scenario.sync(0, {"VMware": cast(List[object], with_export())})

    def test_each_machine_or_address_a_machine_calls_is_a_row(self) -> None:
        rows = self.scenario.dependencies()
        self.assertEqual(tuple(rows[0]), views.VIEW_DEPENDENCIES_COLUMNS)
        found = sorted(
            (
                (
                    r["machine_name"],
                    r["destination_record_id"],
                    r["destination_name"],
                    r["destination_address"],
                    r["destination_ports"],
                    r["source_processes"],
                    r["destination_processes"],
                    r["observations"],
                )
                for r in rows
            ),
            key=lambda found: str(found[3]),
        )
        self.assertEqual(
            found,
            [
                (
                    "web-01",
                    VM_202,
                    "db-01",
                    "10.0.0.9",
                    "1433, 1434",
                    "backup.exe, w3wp.exe",
                    "sqlservr.exe",
                    3,
                ),
                ("web-01", None, None, "203.0.113.7", "443", "w3wp.exe", None, 1),
            ],
        )
        for row in rows:
            self.assertEqual(row["machine_source_record_id"], VM_101)
            self.assertEqual(row["instance_uuid"], UUID_101)
            self.assertEqual(row["batch_id"], run_id(0))

    def test_a_destination_joins_the_machines_view(self) -> None:
        machines = {r["machine_source_record_id"]: r for r in self.scenario.machines().values()}
        called = [r for r in self.scenario.dependencies() if r["destination_record_id"]]
        self.assertEqual(
            [machines[r["destination_record_id"]]["machine_name"] for r in called], ["db-01"]
        )
        web = machines[VM_101]
        self.assertEqual(web[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED)
        self.assertEqual(web[names.DEPENDENCY_OUTBOUND_FIELD], len(called))
        self.assertEqual(web[names.DEPENDENCY_EXTERNAL_FIELD], 2)
        self.assertEqual(web[names.DEPENDENCY_CROSS_DATACENTER_FIELD], 0)
        self.assertEqual(machines[VM_202][names.DEPENDENCY_INBOUND_FIELD], 1)

    def test_a_machine_that_was_not_reported_says_so_and_has_no_row(self) -> None:
        machines = {r["machine_source_record_id"]: r for r in self.scenario.machines().values()}
        application = machines[VM_303]
        self.assertEqual(application[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
        # Nothing said, never a count of none.
        self.assertIsNone(application[names.DEPENDENCY_OUTBOUND_FIELD])
        # db-01 was reported and calls nothing: a count of none, and no row.
        self.assertEqual(machines[VM_202][names.DEPENDENCY_OUTBOUND_FIELD], 0)
        self.assertEqual({r["machine_name"] for r in self.scenario.dependencies()}, {"web-01"})

    def test_a_refused_export_leaves_every_machine_not_reported(self) -> None:
        scenario = GuestScenario()
        with self.assertLogs("ardoq_sync.connectors.azure_migrate_dependencies", "WARNING"):
            nodes = with_export(answer(403))
        scenario.sync(0, {"VMware": cast(List[object], nodes)})
        self.assertEqual(scenario.dependencies(), [])
        self.assertEqual(
            {r[names.DEPENDENCY_STATUS_FIELD] for r in scenario.machines().values()},
            {names.NOT_REPORTED},
        )

    def test_an_export_not_read_shows_the_rows_last_read_and_their_day(self) -> None:
        facets = (
            dependency_facet(
                "VMwareVirtualMachine",
                "vmware-vm-",
                names.DEPENDENCY_REFERENCE_NAME,
                "VMwareDatacenter",
            ),
        )
        entry: Dict[str, Any] = {}
        memory = Memory()
        carry_facets(entry, "ws|VMware", with_export(), facets, "2026-12-01", memory)
        with self.assertLogs("ardoq_sync.connectors.azure_migrate_dependencies", "WARNING"):
            later = with_export(answer(403))
        carry_facets(entry, "ws|VMware", later, facets, "2026-12-02", memory)
        before = [{**r, "batch_id": None} for r in self.scenario.dependencies()]
        self.assertTrue(before)
        self.scenario.sync(1, {"VMware": cast(List[object], later)})
        self.assertEqual([{**r, "batch_id": None} for r in self.scenario.dependencies()], before)
        machines = {r["machine_source_record_id"]: r for r in self.scenario.machines().values()}
        web = machines[VM_101]
        self.assertEqual(web[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
        self.assertEqual(web[names.DEPENDENCY_LAST_READ_FIELD], "2026-12-01")
        self.assertEqual(web[names.DEPENDENCY_OUTBOUND_FIELD], 1)

    def test_only_the_newest_read_is_shown(self) -> None:
        later = with_export(rows=("t,db-01,10.0.0.9,,,app-01,10.0.1.7,,,8443",))
        self.scenario.sync(1, {"VMware": cast(List[object], later)})
        self.assertEqual(
            [
                (r["machine_name"], r["destination_record_id"], r["batch_id"])
                for r in self.scenario.dependencies()
            ],
            [("db-01", VM_303, run_id(1))],
        )


class TestTheViewsOverVCenterAlone(unittest.TestCase):
    def test_a_machine_vcenter_read_is_a_row_without_a_guest(self) -> None:
        nodes = VMwareConnector(
            http_session(), BASE_URL, token="configured-token"
        ).fetch_resource_tree()
        scenario = GuestScenario()
        scenario.sync(0, {"VMware": cast(List[object], nodes)})
        rows = scenario.machines()
        # Keyed by vCenter's own ID, as before Azure Migrate could be read.
        self.assertEqual(
            [r["machine_source_record_id"] for r in rows.values()], ["vmware-vm-vm-101"]
        )
        row = next(iter(rows.values()))
        self.assertEqual(row["power_state"], "POWERED_ON")
        for name in (
            names.DISCOVERY_SOURCE_FIELD,
            names.GUEST_OS_VERSION_FIELD,
            names.SOFTWARE_COUNT_FIELD,
        ):
            self.assertIsNone(row[name], name)
        self.assertEqual(scenario.software(), [])
        self.assertEqual(scenario.dependencies(), [])
        self.assertIsNone(row[names.DEPENDENCY_STATUS_FIELD])


# What a reader outside the unmasked group is served of each column of the
# three views: the kind it is masked as, written out here and not read from the
# classification, so that a column moved to another kind fails here. Who a
# machine is, what it is called and what it calls are hidden; how it is built
# and what it reports of itself are not.
_NAME, _ID, _IP, _TEXT, _PLAIN = "name", "id", "ip", "text", "plain"
_KEYS = {
    "machine_source_record_id": _NAME,
    "machine_name": _NAME,
    "instance_uuid": _ID,
    "dog_tag_apm": _PLAIN,
    "dog_tag_trmp": _PLAIN,
}
VIEW_COLUMN_KINDS: Mapping[str, Mapping[str, str]] = {
    views.VIEW_MACHINES_CURRENT: {
        **_KEYS,
        "vmware_discovery_source": _PLAIN,
        "vmware_vcenter": _NAME,
        "power_state": _PLAIN,
        "cpu_count": _PLAIN,
        "memory_size_mib": _PLAIN,
        "guest_os": _PLAIN,
        "vmware_guest_os_version": _PLAIN,
        "vmware_os_support_status": _PLAIN,
        "vmware_os_support_end_date": _PLAIN,
        "vmware_guest_fqdn": _NAME,
        "vmware_ip_addresses": _IP,
        "vmware_tools_status": _PLAIN,
        "vmware_disk_count": _PLAIN,
        "vmware_disk_capacity_gb": _PLAIN,
        "vmware_nic_count": _PLAIN,
        "vmware_installed_software_count": _PLAIN,
        "vmware_server_software": _TEXT,
        "vmware_sql_instance_count": _PLAIN,
        "vmware_web_app_count": _PLAIN,
        "vmware_guest_discovery_time": _PLAIN,
        "vmware_dependency_status": _PLAIN,
        "vmware_dependency_last_read": _PLAIN,
        "vmware_dependency_outbound_count": _PLAIN,
        "vmware_dependency_inbound_count": _PLAIN,
        "vmware_dependency_external_count": _PLAIN,
        "vmware_dependency_cross_datacenter_count": _PLAIN,
        "batch_id": _PLAIN,
    },
    views.VIEW_INSTALLED_SOFTWARE_CURRENT: {
        **_KEYS,
        "vmware_discovery_source": _PLAIN,
        "software": _TEXT,
        "batch_id": _PLAIN,
    },
    views.VIEW_DEPENDENCIES_CURRENT: {
        **_KEYS,
        "destination_record_id": _NAME,
        "destination_name": _NAME,
        "destination_address": _IP,
        "destination_ports": _PLAIN,
        "source_processes": _TEXT,
        "destination_processes": _TEXT,
        "observations": _PLAIN,
        "last_read": _PLAIN,
        "batch_id": _PLAIN,
    },
}


class TestWhatAMaskedReaderIsServed(unittest.TestCase):
    def test_every_column_is_masked_as_its_kind(self) -> None:
        known = load_classification()
        masking = ViewMasking("scope", "key", "nobody")
        for view, columns in (
            (views.VIEW_MACHINES_CURRENT, views.VIEW_MACHINES_COLUMNS),
            (views.VIEW_INSTALLED_SOFTWARE_CURRENT, views.VIEW_INSTALLED_SOFTWARE_COLUMNS),
            (views.VIEW_DEPENDENCIES_CURRENT, views.VIEW_DEPENDENCIES_COLUMNS),
        ):
            kinds = VIEW_COLUMN_KINDS[view]
            self.assertEqual(tuple(kinds), columns, view)
            select = masking.masked_select(
                "arch", "read", "SELECT 1", [(column, "string") for column in columns], known
            )
            self.assertIsNotNone(select)
            for column, kind in kinds.items():
                with self.subTest(view=view, column=column):
                    self.assertEqual(known.column_kind(column), kind)
                    masked = f"`{FUNCTION_PREFIX}{kind}`(`{column}`) AS `{column}`"
                    if kind == _PLAIN:
                        self.assertIn(f" `{column}`", str(select))
                        self.assertNotIn(f"(`{column}`)", str(select))
                    else:
                        self.assertIn(masked, str(select))


class TestTheStatements(unittest.TestCase):
    def test_the_views_are_the_three_named_and_own_no_table(self) -> None:
        derived = views.VMwareGuestViews("arch", SCHEMAS)
        self.assertEqual(derived.tables(), ())
        self.assertEqual(
            tuple(relation.name for relation, _, _ in derived.views()), views.VMWARE_GUEST_VIEWS
        )
        for relation, body, semantics in derived.views():
            self.assertEqual(relation.schema, SCHEMAS.gold)
            self.assertTrue(body.startswith("SELECT "))
            self.assertTrue(semantics.comment)
        derived.materialise()
        derived.evaluate(run_id(0))

    def test_every_column_is_described(self) -> None:
        for name, columns in (
            (views.VIEW_MACHINES_CURRENT, views.VIEW_MACHINES_COLUMNS),
            (views.VIEW_INSTALLED_SOFTWARE_CURRENT, views.VIEW_INSTALLED_SOFTWARE_COLUMNS),
            (views.VIEW_DEPENDENCIES_CURRENT, views.VIEW_DEPENDENCIES_COLUMNS),
        ):
            described = dict(views.VIEW_SEMANTICS[name].columns)
            self.assertEqual(tuple(described), columns)
            for column in columns:
                self.assertTrue(described[column], column)

    def test_a_name_that_is_not_one_is_refused(self) -> None:
        with self.assertRaises(ValidationError):
            views.VMwareGuestViews("arch; DROP", SCHEMAS)
        with self.assertRaises(ValidationError):
            views.view_bodies("arch", CanonicalSchemas(gold="gold x"))


if __name__ == "__main__":
    unittest.main()
