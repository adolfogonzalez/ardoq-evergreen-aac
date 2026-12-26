"""The dependencies between servers, exported from Azure Migrate (ADR 0064).

No Azure Migrate appliance was available, and no export was started on a
subscription. ``ExportArm`` answers with the shapes Microsoft documents: the
``exportDependencies`` action of ``Microsoft.OffAzure`` at version 2023-06-06,
a long-running operation that names its status in ``Location`` or in the ID of
its answer, and whose result is JSON text holding ``SASUri``; the file has the
columns of Microsoft's sample script and of "Analyze server dependencies
(agentless)". What stays unverified is listed in ``docs/testing.md``.
"""

import dataclasses
import io
import json
import logging
import sys
import types
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import MagicMock, patch

import requests
from _testsupport import FakeFlags, FakeResponse, every_gated_flag_on
from test_azure_migrate_vmware import (
    GROUP,
    MACHINE_101,
    MACHINE_202,
    PROVIDER,
    SITE,
    SUBSCRIPTION,
    UUID_101,
    UUID_202,
    FakeArm,
    FakeCredential,
    MigrateTestCase,
    arm_routes,
    listing,
    machine,
    tree,
)
from test_connector_vmware import BASE_URL, VM_101, VM_DETAIL, http_session, vcenter_routes

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint
from ardoq_sync.architecture.ardoq_use_cases import SERVICENOW_PRODUCTS
from ardoq_sync.config import Config
from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors import vmware
from ardoq_sync.connectors.azure_migrate_dependencies import (
    API_VERSION,
    ARM_BASE_URL,
    EXPORT_ACTION,
    DependencyExporter,
    Flow,
    SiteDependencies,
    parse_export,
    stamp_dependencies,
)
from ardoq_sync.connectors.azure_migrate_reader import AzureMigrateReader
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_TYPE_NAMES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import FLAG_NEEDS
from ardoq_sync.models import ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS, products_switched_on
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.tree_references import owned_types
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_VMWARE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.utils.microsoft_paging import PagedReader

LOGGER = "ardoq_sync.connectors.azure_migrate_dependencies.DependencyExporter"
VM_202 = f"vmware-vm-{UUID_202}"
EXPORT = f"{SITE}/exportDependencies"
OPERATION = f"{SITE}/operationsStatus/op-1"
STATUS_URL = f"{ARM_BASE_URL}{OPERATION}?api-version={API_VERSION}"
# The signature is a made-up one: what matters is that it is never logged.
SIGNATURE = "sig=NEVER-LOGGED"
FILE_URL = f"https://migratestore1.blob.core.windows.net/exports/dependencies.csv?sv=1&{SIGNATURE}"
HEADER = (
    "Timeslot,Source server name,Source IP,Source application,Source process,"
    "Destination server name,Destination IP,Destination application,Destination process,"
    "Destination port"
)
ROWS = (
    "2026-12-19 00:00,web-01,10.0.0.5,IIS,w3wp.exe,db-01,10.0.0.9,SQL Server,sqlservr.exe,1433",
    "2026-12-19 06:00,web-01,10.0.0.5,IIS,w3wp.exe,db-01,10.0.0.9,SQL Server,sqlservr.exe,1433",
    "2026-12-19 06:00,WEB-01,10.0.0.5,IIS,backup.exe,db-01,10.0.0.9,SQL Server,sqlservr.exe,1434",
    "2026-12-19 06:00,web-01,10.0.0.5,IIS,w3wp.exe,,203.0.113.7,,,443",
    "2026-12-19 06:00,,198.51.100.4,,,web-01,10.0.0.5,IIS,w3wp.exe,443",
)


def calls(node: Union[ResourceNode, Mapping[str, Any]]) -> List[str]:
    """The machines a machine's node calls: its references of the type the
    dependencies are sent with, as a node or as the dictionary of one."""
    pairs: Any = node["relationships"] if isinstance(node, Mapping) else node.relationships
    return [str(peer) for peer, kind in pairs if kind == names.DEPENDENCY_REFERENCE_NAME]


def csv_file(*rows: str, header: str = HEADER) -> bytes:
    return ("\ufeff" + "\r\n".join((header, *rows)) + "\r\n").encode("utf-8")


def zipped(**members: bytes) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in members.items():
            archive.writestr(name.replace("_csv", ".csv").replace("_txt", ".txt"), content)
    return held.getvalue()


def answer(
    status: int = 200, payload: Any = None, headers: Optional[Mapping[str, str]] = None
) -> FakeResponse:
    response = FakeResponse(status_code=status, payload=payload)
    response.headers.update(headers or {})
    return response


def succeeded(link: str = FILE_URL) -> Dict[str, Any]:
    """An operation's status as ``OperationStatus`` documents it, its result
    the JSON text Microsoft's sample script reads ``SASUri`` from."""
    return {
        "id": OPERATION,
        "name": "op-1",
        "status": "Succeeded",
        "properties": {"result": json.dumps({"SASUri": link})},
    }


def accepted(location: Optional[str] = STATUS_URL, retry_after: str = "3") -> FakeResponse:
    headers = {"Retry-After": retry_after}
    if location is not None:
        headers["Location"] = location
    return answer(202, None, headers)


DEPENDENCY_FIELD_NAMES = frozenset(
    {
        "VMware_Dependency_Cross_Datacenter_Count",
        "VMware_Dependency_Destination_Addresses",
        "VMware_Dependency_External_Count",
        "VMware_Dependency_Inbound_Count",
        "VMware_Dependency_Last_Read",
        "VMware_Dependency_Outbound_Count",
        "VMware_Dependency_Ports",
        "VMware_Dependency_Processes",
        "VMware_Dependency_Source_Addresses",
        "VMware_Dependency_Status",
        "VMware_Dependency_Targets",
    }
)


class ExportArm(FakeArm):
    """Resource Manager with the export action: each POST to a site's
    ``exportDependencies`` and each read of an operation's status takes the next
    scripted answer; every other request is a listing."""

    def __init__(
        self,
        exports: Sequence[Any] = (),
        statuses: Sequence[Any] = (),
        routes: Optional[Mapping[str, Any]] = None,
    ) -> None:
        super().__init__(routes)
        self.exports = list(exports)
        self.statuses = list(statuses)

    def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        path = url.removeprefix(ARM_BASE_URL).split("?", 1)[0]
        scripted: Optional[List[Any]] = None
        if method == "POST" and path.endswith("/exportDependencies"):
            scripted = self.exports
        elif "/operationsstatus/" in path.lower():
            scripted = self.statuses
        if scripted is None:
            return super().request(method, url, **kwargs)
        self.calls.append({"method": method, "url": url, **kwargs})
        found = scripted.pop(0) if scripted else answer(500)
        if isinstance(found, Exception):
            raise found
        return found if isinstance(found, FakeResponse) else answer(200, found)

    def sent(self, method: str) -> List[Dict[str, Any]]:
        return [call for call in self.calls if call["method"] == method]

    def exported(self) -> List[Dict[str, Any]]:
        return [c for c in self.sent("POST") if "/exportDependencies" in c["url"]]

    def polled(self) -> List[Dict[str, Any]]:
        return [c for c in self.sent("GET") if "/operationsstatus/" in c["url"].lower()]


class FakeStorage:
    """The host the file is fetched from: answers each GET with the next of
    ``answers`` and records how it was asked."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.calls: List[Dict[str, Any]] = []
        self.headers: Dict[str, str] = {}
        self.closed = False

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        self.calls.append({"url": url, **kwargs})
        found = self.answers.pop(0) if self.answers else b""
        if isinstance(found, Exception):
            raise found
        if isinstance(found, FakeResponse):
            return found
        response = FakeResponse()
        response._content = found  # pyright: ignore[reportPrivateUsage]
        return response

    def close(self) -> None:
        self.closed = True


class Clock:
    """Time that passes only while the exporter sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.slept: List[float] = []

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds

    def __call__(self) -> float:
        return self.now


def exporter(
    arm: ExportArm,
    storage: FakeStorage,
    clock: Optional[Clock] = None,
    token: Any = None,
    arm_base_url: str = ARM_BASE_URL,
) -> DependencyExporter:
    clock = clock or Clock()
    return DependencyExporter(
        arm,  # type: ignore[arg-type]
        storage,  # type: ignore[arg-type]
        token or (lambda: "arm-token"),
        SUBSCRIPTION,
        sleep=clock.sleep,
        clock=clock,
        now=lambda: datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc),
        arm_base_url=arm_base_url,
    )


class TestTheExportedFile(unittest.TestCase):
    """The file is untrusted text: read by the documented columns, and bounded."""

    def test_each_pair_of_servers_is_one_flow_with_its_ports_and_processes(self) -> None:
        found = parse_export(csv_file(*ROWS))
        self.assertEqual(len(found.flows), 3)
        flow = found.flows[("web-01", "10.0.0.5", "db-01", "10.0.0.9")]
        self.assertEqual(flow.ports, {"1433", "1434"})
        self.assertEqual(flow.source_processes, {"w3wp.exe", "backup.exe"})
        self.assertEqual(flow.destination_processes, {"sqlservr.exe"})
        self.assertEqual(flow.observations, 3)
        self.assertIn(("web-01", "10.0.0.5", "", "203.0.113.7"), found.flows)
        self.assertIn(("", "198.51.100.4", "web-01", "10.0.0.5"), found.flows)

    def test_a_process_too_long_to_keep_whole_is_left_out_and_counted(self) -> None:
        # One word longer than a process is kept: a part of it would be a part
        # of a path, which may name a host, so none of it is kept.
        path = "/var/lib/docker/overlay2/" + "a" * 64 + "/merged/usr/bin/python3"
        cut = "java -jar /opt/app/payments.jar " + "--flag " * 10
        found = parse_export(
            csv_file(
                f"2026-12-19 00:00,web-01,10.0.0.5,,{path},db-01,10.0.0.9,,sqlservr.exe,1433",
                f"2026-12-19 06:00,web-01,10.0.0.5,,{cut},db-01,10.0.0.9,,{path},1434",
            )
        )
        flow = found.flows[("web-01", "10.0.0.5", "db-01", "10.0.0.9")]
        self.assertEqual(len(path), 112)
        # A process of several words is cut between two of them.
        self.assertEqual(
            flow.source_processes,
            {"java -jar /opt/app/payments.jar" + " --flag" * 7},
        )
        self.assertEqual(flow.destination_processes, {"sqlservr.exe"})
        self.assertEqual(found.refused, 2)
        report_logs = self.stamped_logs(found)
        self.assertEqual(len(report_logs), 1)
        self.assertIn(
            "2 process name(s) of the dependency exports were left out whole: each begins with "
            "a word longer than a process name is kept, and no word is cut.",
            report_logs[0],
        )
        self.assertNotIn("overlay2", report_logs[0])

    def stamped_logs(self, found: SiteDependencies) -> List[str]:
        """What stamping ``found`` on web-01 logs, once for the run."""
        with self.assertLogs("ardoq_sync.connectors.azure_migrate_dependencies", "WARNING") as logs:
            stamp_dependencies(
                [{"id": MACHINE_101, "properties": {"displayName": "web-01"}}],
                {SITE.lower(): found, f"{SITE}-two".lower(): SiteDependencies()},
                {MACHINE_101.lower(): "k"},
                {"k": {"name": "web-01"}},
                "vm-",
            )
        return [line for line in logs.output if "left out whole" in line]

    def test_the_portals_zipped_file_is_read_too(self) -> None:
        found = parse_export(zipped(dependencies_csv=csv_file(*ROWS), readme_txt=b"notes"))
        self.assertEqual(len(found.flows), 3)

    def test_an_archive_without_exactly_one_csv_is_not_the_file(self) -> None:
        two = zipped(a_csv=csv_file(*ROWS), b_csv=csv_file(*ROWS))
        for content in (two, zipped(readme_txt=b"notes"), b"PK\x03\x04 not an archive"):
            with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
                parse_export(content)

    def test_an_archive_that_would_unpack_beyond_the_bound_is_refused(self) -> None:
        content = zipped(dependencies_csv=csv_file(*ROWS))
        with patch.object(dependencies, "MAX_CSV_BYTES", 64):
            with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
                parse_export(content)

    def test_a_file_without_the_documented_columns_is_not_read(self) -> None:
        for content in (b"", b"<html>Sign in</html>", csv_file("a,b", header="Source,Destination")):
            with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
                parse_export(content)

    def test_a_file_beyond_a_bound_is_not_read_in_part(self) -> None:
        for bound in ("MAX_ROWS", "MAX_FLOWS"):
            with patch.object(dependencies, bound, 2):
                with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
                    parse_export(csv_file(*ROWS))

    def test_what_is_not_an_address_a_port_or_a_line_of_text_is_dropped(self) -> None:
        long_name = "n" * 500
        found = parse_export(
            csv_file(
                # No destination at all, and no source at all: not a pair.
                "t,web-01,10.0.0.5,,,,not-an-address,,,80",
                "t,,999.1.1.1,,,db-01,10.0.0.9,,,80",
                # A port that is none, a process with control characters.
                "t,web-01,10.0.0.5,,=cmd|' /C calc'!A0\x07\x1b[31m,db-01,10.0.0.9,,,99999",
                # An octet a tool padded is the address it pads: one writing for
                # every source that holds it.
                f"t,{long_name},,,,db-01,010.0.0.9,,,0",
                # A short row has no destination.
                "t,web-01",
            )
        )
        self.assertEqual(
            sorted(found.flows),
            [("n" * 200, "", "db-01", "10.0.0.9"), ("web-01", "10.0.0.5", "db-01", "10.0.0.9")],
        )
        flow = found.flows[("web-01", "10.0.0.5", "db-01", "10.0.0.9")]
        self.assertEqual(flow.ports, set())
        # Kept as the text it is, on one line: nothing in the sync evaluates it.
        self.assertEqual(flow.source_processes, {"=cmd|' /C calc'!A0 [31m"})

    def test_a_pair_keeps_a_bounded_number_of_ports_and_processes(self) -> None:
        rows = [f"t,web-01,10.0.0.5,,p{n}.exe,db-01,10.0.0.9,,,{1000 + n}" for n in range(60)]
        flow = next(iter(parse_export(csv_file(*rows)).flows.values()))
        self.assertEqual(len(flow.ports), dependencies.MAX_PER_FLOW)
        self.assertEqual(len(flow.source_processes), dependencies.MAX_PER_FLOW)
        self.assertEqual(flow.observations, 60)


class TestTheExport(unittest.TestCase):
    """One export of a site: asked once, waited for a bounded time, fetched from
    Azure Blob Storage only and without the identity's token."""

    def test_an_accepted_export_is_waited_for_and_its_file_fetched(self) -> None:
        arm = ExportArm([accepted()], [answer(202, None, {"Retry-After": "1"}), succeeded()])
        storage, clock = FakeStorage(csv_file(*ROWS)), Clock()
        found = exporter(arm, storage, clock).export(SITE)
        assert found is not None
        self.assertEqual(len(found.flows), 3)
        (post,) = arm.exported()
        self.assertEqual(post["url"], f"{ARM_BASE_URL}{EXPORT}")
        self.assertEqual(post["params"], {"api-version": API_VERSION})
        # The last 30 days: all that Azure Migrate keeps for export.
        self.assertEqual(
            post["json"], {"startTime": "2026-11-20T12:00:00Z", "endTime": "2026-12-20T12:00:00Z"}
        )
        self.assertEqual(post["headers"], {"Authorization": "Bearer arm-token"})
        self.assertFalse(post["allow_redirects"])
        # The Location header carries its own API version.
        self.assertEqual([c["url"] for c in arm.polled()], [STATUS_URL, STATUS_URL])
        self.assertEqual([c["params"] for c in arm.polled()], [None, None])
        # Retry-After is followed between two bounds.
        self.assertEqual(clock.slept, [3, dependencies.MIN_POLL_SECONDS])

    def test_the_file_is_fetched_without_the_token_and_without_redirects(self) -> None:
        arm, storage = ExportArm([accepted()], [succeeded()]), FakeStorage(csv_file(*ROWS))
        self.assertIsNotNone(exporter(arm, storage).export(SITE))
        (get,) = storage.calls
        self.assertEqual(get["url"], FILE_URL)
        self.assertEqual(set(get), {"url", "timeout", "allow_redirects"})
        self.assertFalse(get["allow_redirects"])
        self.assertNotIn("Authorization", storage.headers)

    def test_an_export_that_answers_with_its_operation_is_read_by_its_id(self) -> None:
        # What Microsoft's sample script does: the answer holds the operation's ID.
        arm = ExportArm([answer(200, {"id": OPERATION, "status": "Running"})], [succeeded()])
        found = exporter(arm, FakeStorage(csv_file(*ROWS))).export(SITE)
        self.assertIsNotNone(found)
        (poll,) = arm.polled()
        self.assertEqual(poll["url"], f"{ARM_BASE_URL}{OPERATION}")
        self.assertEqual(poll["params"], {"api-version": API_VERSION})

    def test_an_export_that_answers_with_the_file_is_not_waited_for(self) -> None:
        clock = Clock()
        arm = ExportArm([answer(200, {"SASUri": FILE_URL})])
        self.assertIsNotNone(exporter(arm, FakeStorage(csv_file(*ROWS)), clock).export(SITE))
        self.assertEqual((arm.polled(), clock.slept), ([], []))

    def test_a_refused_identity_is_told_the_action_and_asks_no_other_site(self) -> None:
        for status in (401, 403):
            arm, storage = ExportArm([answer(status), accepted()]), FakeStorage()
            asking = exporter(arm, storage)
            with self.assertLogs(LOGGER, "WARNING") as logs:
                self.assertIsNone(asking.export(SITE))
            self.assertIn(EXPORT_ACTION, logs.output[0])
            self.assertIsNone(asking.export(SITE.replace("site1", "site2")))
            self.assertEqual(len(arm.exported()), 1)
            self.assertEqual(storage.calls, [])

    def test_an_export_that_fails_leaves_the_next_site_to_be_asked(self) -> None:
        arm = ExportArm([answer(409, {"error": {"code": "DependencyMapNotEnabled"}}), accepted()])
        asking = exporter(arm, FakeStorage(csv_file(*ROWS)))
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIsNone(asking.export(SITE))
        self.assertIn("status 409", logs.output[0])
        arm.statuses.append(succeeded())
        self.assertIsNotNone(asking.export(SITE.replace("site1", "site2")))

    def test_an_operation_that_fails_or_names_no_file_is_not_read(self) -> None:
        failed = {"status": "Failed", "error": {"code": "X", "message": "appliance offline"}}
        for status in (failed, {"status": "Canceled"}, {"status": "Succeeded"}, {}):
            arm, storage = ExportArm([accepted()], [status]), FakeStorage()
            with self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(exporter(arm, storage).export(SITE))
            self.assertEqual(storage.calls, [])

    def test_an_export_that_does_not_finish_is_given_up_after_a_bounded_wait(self) -> None:
        running = [answer(202, None, {"Retry-After": "9999"}) for _ in range(50)]
        arm, storage, clock = ExportArm([accepted()], running), FakeStorage(), Clock()
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIsNone(exporter(arm, storage, clock).export(SITE))
        self.assertIn("did not finish", logs.output[0])
        self.assertLessEqual(sum(clock.slept), dependencies.MAX_WAIT_SECONDS)
        self.assertLessEqual(max(clock.slept), dependencies.MAX_POLL_SECONDS)
        self.assertLess(len(arm.polled()), 50)
        self.assertEqual(len(arm.exported()), 1)

    def test_an_operation_named_anywhere_but_resource_manager_is_not_followed(self) -> None:
        other = SUBSCRIPTION.replace("0", "9")
        for location in (
            "https://attacker.example.com/subscriptions/x/operationsStatus/op-1",
            f"http://management.azure.com{OPERATION}",
            f"https://management.azure.com.attacker.example.com{OPERATION}",
            f"https://management.azure.com@attacker.example.com{OPERATION}",
            f"{ARM_BASE_URL}{OPERATION.replace(SUBSCRIPTION, other)}",
            f"{ARM_BASE_URL}{SITE}/../../../../providers/Microsoft.KeyVault/vaults",
        ):
            arm = ExportArm([accepted(location)], [succeeded()])
            with self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(exporter(arm, FakeStorage()).export(SITE), location)
            self.assertEqual(arm.polled(), [], location)
        elsewhere = OPERATION.replace(SUBSCRIPTION, other)
        arm = ExportArm([answer(200, {"id": elsewhere, "status": "Running"})], [succeeded()])
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(exporter(arm, FakeStorage()).export(SITE))
        self.assertEqual(arm.polled(), [])

    def test_a_file_named_anywhere_but_azure_blob_storage_is_not_fetched(self) -> None:
        for link in (
            "https://attacker.example.com/dependencies.csv?sig=x",
            "http://migratestore1.blob.core.windows.net/exports/d.csv?sig=x",
            "https://migratestore1.blob.core.windows.net.attacker.example.com/d.csv",
            "https://migratestore1.blob.core.windows.net@attacker.example.com/d.csv",
            "https://migratestore1.blob.core.windows.net:8443/d.csv",
            "https://169.254.169.254/metadata/identity/oauth2/token",
            "https://management.azure.com/subscriptions?api-version=2022-12-01",
            "file:///etc/passwd",
            "",
        ):
            arm, storage = ExportArm([accepted()], [succeeded(link)]), FakeStorage()
            with self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(exporter(arm, storage).export(SITE), link)
            self.assertEqual(storage.calls, [], link)

    def test_the_file_is_fetched_only_from_the_environment_the_export_was_asked_of(self) -> None:
        # Resource Manager and blob storage of global Azure, Azure Government
        # and Azure operated by 21Vianet, as Microsoft documents them.
        environments = {
            "https://management.azure.com": "blob.core.windows.net",
            "https://management.usgovcloudapi.net": "blob.core.usgovcloudapi.net",
            "https://management.chinacloudapi.cn": "blob.core.chinacloudapi.cn",
        }
        self.assertEqual(
            {f"https://{host}": suffix for host, suffix in dependencies.AZURE_ENVIRONMENTS.items()},
            environments,
        )
        for base, suffix in environments.items():
            for other in environments.values():
                link = f"https://migratestore1.{other}/exports/d.csv?{SIGNATURE}"
                status = f"{base}{OPERATION}?api-version={API_VERSION}"
                arm = ExportArm([accepted(status)], [succeeded(link)])
                storage = FakeStorage(csv_file(*ROWS))
                with self.subTest(base=base, other=other):
                    asking = exporter(arm, storage, arm_base_url=base)
                    if other == suffix:
                        self.assertIsNotNone(asking.export(SITE))
                        self.assertEqual([c["url"] for c in storage.calls], [link])
                        self.assertTrue(arm.exported()[0]["url"].startswith(f"{base}{SITE}/"))
                    else:
                        with self.assertLogs(LOGGER, "WARNING"):
                            self.assertIsNone(asking.export(SITE))
                        self.assertEqual(storage.calls, [])

    def test_an_address_of_no_known_environment_builds_no_exporter(self) -> None:
        for base in (
            "https://management.example.com",
            "http://management.azure.com",
            "https://management.azure.com.attacker.example.com",
            "management.azure.com",
            "",
        ):
            with self.subTest(base=base), self.assertRaises(ValueError):
                exporter(ExportArm(), FakeStorage(), arm_base_url=base)

    def test_a_file_that_redirects_is_refused_or_too_large_is_not_read(self) -> None:
        redirect = answer(302, None, {"Location": "https://attacker.example.com/"})
        for served in (redirect, answer(403), csv_file(*ROWS)):
            arm, storage = ExportArm([accepted()], [succeeded()]), FakeStorage(served)
            with patch.object(dependencies, "MAX_EXPORT_BYTES", 16):
                with self.assertLogs(LOGGER, "WARNING"):
                    self.assertIsNone(exporter(arm, storage).export(SITE))
            self.assertEqual(len(storage.calls), 1)

    def test_the_files_address_is_never_logged(self) -> None:
        failures: Tuple[Any, ...] = (
            requests.ConnectionError(f"Max retries exceeded with url: {FILE_URL}"),
            requests.exceptions.ContentDecodingError(FILE_URL),
            RuntimeError(FILE_URL),
            answer(404),
            b"not the file",
        )
        for served in failures:
            arm, storage = ExportArm([accepted()], [succeeded()]), FakeStorage(served)
            with self.assertLogs("ardoq_sync", "DEBUG") as logs:
                self.assertIsNone(exporter(arm, storage).export(SITE))
            text = "\n".join(logs.output)
            self.assertNotIn(SIGNATURE, text)
            self.assertNotIn("migratestore1", text)
        # Nor when all goes well.
        arm, storage = ExportArm([accepted()], [succeeded()]), FakeStorage(csv_file(*ROWS))
        logging.getLogger(LOGGER).debug("read")
        with self.assertLogs("ardoq_sync", "DEBUG") as logs:
            logging.getLogger(LOGGER).debug("asked")
            self.assertIsNotNone(exporter(arm, storage).export(SITE))
        self.assertNotIn(SIGNATURE, "\n".join(logs.output))

    def test_no_failure_of_the_identity_or_the_network_escapes(self) -> None:
        def no_token() -> str:
            raise RuntimeError("no managed identity")

        arm = ExportArm([accepted()])
        with self.assertLogs(LOGGER, "WARNING") as logs:
            self.assertIsNone(exporter(arm, FakeStorage(), token=no_token).export(SITE))
        self.assertIn("RuntimeError", logs.output[0])
        self.assertEqual(arm.exported(), [])
        arm = ExportArm([requests.Timeout("timed out")])
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(exporter(arm, FakeStorage()).export(SITE))

    def test_a_site_outside_the_subscription_is_not_asked(self) -> None:
        for site in (
            SITE.replace(SUBSCRIPTION, SUBSCRIPTION.replace("0", "9")),
            f"{SITE}/../../../Microsoft.KeyVault/vaults/kv",
            f"{SITE}?x=",
            "",
        ):
            arm = ExportArm([accepted()])
            with self.assertLogs(LOGGER, "WARNING"):
                self.assertIsNone(exporter(arm, FakeStorage()).export(site), site)
            self.assertEqual(arm.calls, [], site)

    def test_one_run_asks_a_bounded_number_of_sites(self) -> None:
        arm = ExportArm([answer(500) for _ in range(dependencies.MAX_SITES + 5)])
        asking = exporter(arm, FakeStorage())
        with self.assertLogs(LOGGER, "WARNING"):
            for number in range(dependencies.MAX_SITES + 5):
                self.assertIsNone(asking.export(SITE.replace("site1", f"site{number}")))
        self.assertEqual(len(arm.exported()), dependencies.MAX_SITES)

    def test_a_subscription_that_is_none_is_refused_and_closing_frees_the_session(self) -> None:
        with self.assertRaises(ValueError):
            DependencyExporter(MagicMock(), MagicMock(), lambda: "t", "../providers")
        storage = FakeStorage()
        exporter(ExportArm(), storage).close()
        self.assertTrue(storage.closed)


def with_dependencies(
    arm: ExportArm, storage: FakeStorage, alone: bool = True
) -> AzureMigrateReader:
    paged = PagedReader(
        arm,  # type: ignore[arg-type]
        ARM_BASE_URL,
        lambda: "arm-token",
        logging.getLogger("ardoq_sync.connectors.vmware.VMwareConnector"),
        "AzureMigrate",
        required=alone,
    )
    reading = AzureMigrateReader(paged, SUBSCRIPTION, GROUP)
    reading.export_dependencies_with(exporter(arm, storage))
    return reading


def routes_with(*machines: Dict[str, Any]) -> Dict[str, Any]:
    routes = arm_routes()
    routes[f"{SITE}/machines"] = listing(*machines)
    return routes


UUID_303 = "50063baa-0000-1111-2222-c0ae87309b4f"
MACHINE_303 = f"{SITE}/machines/vc1_{UUID_303}"
VM_303 = f"vmware-vm-{UUID_303}"


def three_machines() -> Dict[str, Any]:
    """web-01 and db-01 in DC1 and app-01 in DC2, each with an address of its own."""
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
            dataCenterScope="DC2",
            hostName="esx-20.example.com",
            networkAdapters=[{"ipAddressList": ["10.0.1.7"]}],
            dependencyMapping="Disabled",
        ),
    )


class TestMachinesAndTheirDependencies(MigrateTestCase):
    """What the export says, on the machines of the tree."""

    def nodes(self, *rows: str, routes: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self.arm = ExportArm([accepted()], [succeeded()], routes or three_machines())
        self.storage = FakeStorage(csv_file(*rows))
        self.source = VMwareConnector(
            MagicMock(), "", flags=FakeFlags(), migrate=with_dependencies(self.arm, self.storage)
        )
        return tree(self.source)

    def test_a_dependency_is_a_reference_between_the_two_machines(self) -> None:
        nodes = self.nodes(*ROWS)
        self.assertIn(VM_202, calls(nodes[VM_101]))
        self.assertNotIn(VM_101, calls(nodes[VM_202]))
        # Of its own type, and of no connection.
        self.assertNotIn(VM_202, nodes[VM_101].connections)
        # No component is made of an address: the tree is the one without them.
        plain = tree(VMwareConnector(MagicMock(), "", flags=FakeFlags(), migrate=self.plain()))
        self.assertEqual(sorted(nodes), sorted(plain))
        self.assertEqual(len(self.arm.exported()), 1)

    def plain(self) -> AzureMigrateReader:
        paged = PagedReader(
            FakeArm(three_machines()),  # type: ignore[arg-type]
            ARM_BASE_URL,
            lambda: "arm-token",
            logging.getLogger("ardoq_sync.connectors.vmware.VMwareConnector"),
            "AzureMigrate",
            required=True,
        )
        return AzureMigrateReader(paged, SUBSCRIPTION, GROUP)

    def test_a_machine_says_whom_it_calls_and_who_calls_it(self) -> None:
        nodes = self.nodes(*ROWS)
        web, database = nodes[VM_101].extra_fields, nodes[VM_202].extra_fields
        self.assertEqual(
            {name: web.get(name) for name in names.AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES},
            {
                names.DEPENDENCY_STATUS_FIELD: names.DEPENDENCIES_REPORTED,
                names.DEPENDENCY_OUTBOUND_FIELD: 1,
                names.DEPENDENCY_INBOUND_FIELD: 0,
                # One address it calls and one that calls it.
                names.DEPENDENCY_EXTERNAL_FIELD: 2,
                names.DEPENDENCY_CROSS_DATACENTER_FIELD: 0,
                names.DEPENDENCY_TARGETS_FIELD: "db-01: 1433, 1434",
                names.DEPENDENCY_PORTS_FIELD: "443, 1433, 1434",
                names.DEPENDENCY_PROCESSES_FIELD: "backup.exe, w3wp.exe",
                names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD: "203.0.113.7",
                names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.4",
                # Only a machine shown as last read says when that was.
                names.DEPENDENCY_LAST_READ_FIELD: None,
            },
        )
        self.assertEqual(database[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED)
        self.assertEqual(database[names.DEPENDENCY_INBOUND_FIELD], 1)
        self.assertEqual(database[names.DEPENDENCY_OUTBOUND_FIELD], 0)
        self.assertNotIn(names.DEPENDENCY_TARGETS_FIELD, database)
        self.assertEqual(
            web[names.DEPENDENCIES_FIELD],
            [
                {
                    "destination_record_id": VM_202,
                    "destination_name": "db-01",
                    "destination_address": "10.0.0.9",
                    "destination_ports": "1433, 1434",
                    "source_processes": "backup.exe, w3wp.exe",
                    "destination_processes": "sqlservr.exe",
                    "observations": 3,
                },
                {
                    "destination_record_id": None,
                    "destination_name": None,
                    "destination_address": "203.0.113.7",
                    "destination_ports": "443",
                    "source_processes": "w3wp.exe",
                    "destination_processes": None,
                    "observations": 1,
                },
            ],
        )
        # The keys of the references are for the tree, not for a field.
        self.assertNotIn("depends_on", web)

    def test_a_machine_is_reported_only_when_azure_migrate_watched_it(self) -> None:
        nodes = self.nodes(ROWS[0])
        # app-01 has dependency analysis disabled and is in no row: nothing was
        # asked of it, which is not the same as calling nothing.
        application = nodes[VM_303].extra_fields
        self.assertEqual(application[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
        self.assertNotIn(names.DEPENDENCY_OUTBOUND_FIELD, application)
        self.assertNotIn(names.DEPENDENCIES_FIELD, application)
        # db-01 is watched and calls nothing: a count of none is a fact.
        self.assertEqual(nodes[VM_202].extra_fields[names.DEPENDENCY_OUTBOUND_FIELD], 0)

    def test_calls_across_datacenters_are_counted(self) -> None:
        nodes = self.nodes(
            "t,web-01.corp.example.com,10.0.0.5,,,app-01,10.0.1.7,,,8443",
            "t,web-01,10.0.0.5,,,db-01,10.0.0.9,,,1433",
        )
        web = nodes[VM_101].extra_fields
        self.assertEqual(web[names.DEPENDENCY_OUTBOUND_FIELD], 2)
        self.assertEqual(web[names.DEPENDENCY_CROSS_DATACENTER_FIELD], 1)
        self.assertEqual(web[names.DEPENDENCY_TARGETS_FIELD], "app-01: 8443; db-01: 1433")
        self.assertEqual({VM_202, VM_303} - set(calls(nodes[VM_101])), set())
        # A machine with a row is reported, whatever its setting says.
        self.assertEqual(
            nodes[VM_303].extra_fields[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED
        )

    def test_a_machine_is_found_by_its_address_when_its_name_is_not_given(self) -> None:
        nodes = self.nodes("t,,10.0.0.5,,,,10.0.0.9,,,1433")
        self.assertIn(VM_202, calls(nodes[VM_101]))

    def test_a_name_or_an_address_two_machines_share_names_neither(self) -> None:
        # As the listing's fake has them, both machines hold 10.0.0.5.
        routes = routes_with(
            machine(MACHINE_101, UUID_101, "web-01"), machine(MACHINE_202, UUID_202, "WEB-01")
        )
        nodes = self.nodes(
            "t,web-01,10.0.0.5,,,,203.0.113.7,,,443",
            "t,,10.0.0.5,,,,203.0.113.7,,,443",
            routes=routes,
        )
        for key in (VM_101, VM_202):
            self.assertEqual(
                nodes[key].extra_fields[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED
            )
            self.assertNotIn(names.DEPENDENCY_EXTERNAL_FIELD, nodes[key].extra_fields)
        # Which machine a row meant cannot be told, so the read is not whole:
        # no call it names is taken to have ended.
        report = self.source.last_dependencies
        self.assertTrue(report.ambiguous)
        self.assertFalse(report.whole)
        self.assertEqual(self.source.read_report().owned_reference_types, ())

    def test_an_address_only_one_machine_holds_leaves_the_read_whole(self) -> None:
        self.nodes("t,,10.0.0.5,,,,10.0.0.9,,,1433", "t,,10.0.0.5,,,,203.0.113.7,,,443")
        report = self.source.last_dependencies
        self.assertFalse(report.ambiguous)
        self.assertTrue(report.whole)
        self.assertEqual(
            self.source.read_report().owned_reference_types, (names.DEPENDENCY_REFERENCE_NAME,)
        )

    def test_a_machine_calling_itself_is_no_dependency(self) -> None:
        nodes = self.nodes("t,web-01,10.0.0.5,,,web-01,10.0.0.5,,,80")
        self.assertEqual(nodes[VM_101].extra_fields[names.DEPENDENCY_OUTBOUND_FIELD], 0)
        self.assertNotIn(VM_101, calls(nodes[VM_101]))

    def test_what_a_machine_lists_is_bounded(self) -> None:
        rows = [
            f"t,web-01,10.0.0.5,,,,203.0.{n // 250}.{n % 250 + 1},,,{n + 1}" for n in range(300)
        ]
        web = self.nodes(*rows)[VM_101].extra_fields
        self.assertEqual(web[names.DEPENDENCY_EXTERNAL_FIELD], 300)
        self.assertEqual(len(web[names.DEPENDENCIES_FIELD]), dependencies.MAX_TARGETS)
        for name in (
            names.DEPENDENCY_PORTS_FIELD,
            names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD,
        ):
            self.assertLess(len(web[name]), dependencies.MAX_LIST_TEXT + 40)
            self.assertRegex(web[name], r" \.\.\. and \d+ more$")

    def test_an_export_that_was_not_read_says_not_reported_and_the_tree_stands(self) -> None:
        self.arm = ExportArm([answer(403)], [], three_machines())
        source = VMwareConnector(
            MagicMock(),
            "",
            flags=FakeFlags(),
            migrate=with_dependencies(self.arm, FakeStorage()),
        )
        with self.assertLogs(LOGGER, "WARNING"):
            nodes = tree(source)
        for key in (VM_101, VM_202, VM_303):
            extra = nodes[key].extra_fields
            self.assertEqual(extra[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
            self.assertNotIn(names.DEPENDENCY_OUTBOUND_FIELD, extra)
            self.assertEqual(extra[names.DISCOVERY_SOURCE_FIELD], names.FROM_MIGRATE)
            # Said for the run to show what it last read of the machine.
            self.assertIs(extra[names.DEPENDENCIES_UNREAD_FIELD], True)
        self.assertEqual(nodes[VM_101].extra_fields[names.SOFTWARE_COUNT_FIELD], 2)

    def test_without_the_exporter_nothing_is_asked_and_nothing_is_stamped(self) -> None:
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        paged = PagedReader(
            arm,  # type: ignore[arg-type]
            ARM_BASE_URL,
            lambda: "arm-token",
            logging.getLogger("ardoq_sync.connectors.vmware.VMwareConnector"),
            "AzureMigrate",
            required=True,
        )
        source = VMwareConnector(
            MagicMock(),
            "",
            flags=FakeFlags(),
            migrate=AzureMigrateReader(paged, SUBSCRIPTION, GROUP),
        )
        nodes = tree(source)
        self.assertEqual(arm.sent("POST"), [])
        for node in nodes.values():
            for name in (*names.AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES, names.DEPENDENCIES_FIELD):
                self.assertNotIn(name, node.extra_fields)

    def test_beside_vcenter_the_reference_joins_vcenters_machines(self) -> None:
        routes = vcenter_routes()
        routes["vm/vm-101"] = {**VM_DETAIL, "identity": {"instance_uuid": UUID_101}}
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        source = VMwareConnector(
            http_session(routes),
            BASE_URL,
            token="configured-token",
            flags=FakeFlags(),
            migrate=with_dependencies(arm, FakeStorage(csv_file(*ROWS)), alone=False),
        )
        nodes = tree(source)
        merged = nodes[VM_101]
        self.assertEqual(merged.extra_fields[names.DISCOVERY_SOURCE_FIELD], names.FROM_BOTH)
        self.assertEqual(merged.extra_fields["vmware_id"], "vm-101")
        # vCenter lists only vm-101: a machine it does not list is not in the
        # tree, so nothing is drawn to it and its address is counted as outside.
        self.assertEqual(merged.extra_fields[names.DEPENDENCY_OUTBOUND_FIELD], 0)
        self.assertEqual(merged.extra_fields[names.DEPENDENCY_EXTERNAL_FIELD], 3)
        self.assertEqual(
            merged.extra_fields[names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD],
            "10.0.0.9, 203.0.113.7",
        )
        for target in calls(merged):
            self.assertIn(target, nodes)

    def test_a_machine_azure_migrate_did_not_watch_is_shown_as_last_read(self) -> None:
        # app-01's analysis is off: the export records nothing of its own
        # calls, so they are shown as last read, and the read is still whole.
        nodes = self.nodes(ROWS[0])
        self.assertIs(nodes[VM_303].extra_fields[names.DEPENDENCIES_UNREAD_FIELD], True)
        for key in (VM_101, VM_202):
            self.assertNotIn(names.DEPENDENCIES_UNREAD_FIELD, nodes[key].extra_fields)
        report = self.source.last_dependencies
        self.assertEqual(report.partial, {UUID_303})
        self.assertEqual(report.unread, set())
        self.assertTrue(report.whole)

    def test_azure_migrate_unread_beside_vcenter_says_the_dependencies_are_unread(self) -> None:
        routes = three_machines()
        routes[f"{PROVIDER}/vmwareSites"] = 403
        arm = ExportArm([accepted()], [succeeded()], routes)
        source = VMwareConnector(
            http_session(vcenter_routes()),
            BASE_URL,
            token="configured-token",
            flags=FakeFlags(),
            migrate=with_dependencies(arm, FakeStorage(), alone=False),
        )
        with self.assertLogs("ardoq_sync.connectors.vmware", "WARNING") as logs:
            nodes = tree(source)
        self.assertIn("Continuing without Azure Migrate", "".join(logs.output))
        self.assertEqual(arm.exported(), [])
        machines = [n for n in nodes.values() if n.resource_type == "VMwareVirtualMachine"]
        self.assertTrue(machines)
        for node in nodes.values():
            marked = node.extra_fields.get(names.DEPENDENCIES_UNREAD_FIELD)
            self.assertEqual(marked, True if node in machines else None)
        for node in machines:
            self.assertEqual(node.extra_fields[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)

    def test_stamping_without_dependencies_touches_no_record(self) -> None:
        record: Dict[str, Any] = {"name": "web-01"}
        stamp_dependencies(
            [{"id": MACHINE_101}], None, {MACHINE_101.lower(): "k"}, {"k": record}, ""
        )
        self.assertEqual(record, {"name": "web-01"})
        site = SiteDependencies({("web-01", "", "", "203.0.113.7"): Flow(ports={"443"})})
        stamp_dependencies(
            [{"id": MACHINE_101, "properties": {"displayName": "web-01"}}, {"id": 7}, {}],
            {SITE.lower(): site},
            {MACHINE_101.lower(): "k"},
            {"k": record},
            "vm-",
        )
        self.assertEqual(record[names.DEPENDENCY_EXTERNAL_FIELD], 1)

    def test_a_machine_azure_migrate_did_not_discover_is_read_in_part(self) -> None:
        # vCenter lists "j" and no site discovered it: no export records its
        # own calls, so a whole read may not take them for ended.
        site = SiteDependencies({})
        report = stamp_dependencies(
            [{"id": MACHINE_101, "properties": {"dependencyMapping": "Enabled"}}],
            {SITE.lower(): site},
            {MACHINE_101.lower(): "k"},
            {"k": {"name": "web-01"}, "j": {"name": "batch-01"}},
            "vm-",
        )
        self.assertEqual(report.partial, {"j"})
        self.assertEqual(report.unnamed, {"j"})
        self.assertTrue(report.whole)


SITE_ONE = f"{PROVIDER}/VMwareSites/one".lower()
SITE_TWO = f"{PROVIDER}/VMwareSites/two".lower()
SITE_THREE = f"{PROVIDER}/VMwareSites/three".lower()
Row = Tuple[str, str, str, str]


def on_sites(
    one: Sequence[Row] = (),
    two: Sequence[Row] = (),
    three: Sequence[Row] = (),
    namesake: str = "fin-01",
    exported: Sequence[str] = (SITE_ONE, SITE_TWO, SITE_THREE),
) -> Tuple[Any, Dict[str, Dict[str, Any]]]:
    """web-01 (10.0.0.5) and db-01 (10.0.0.9) of site one; ``namesake`` of site
    two, at 10.0.0.9 too, as private ranges repeat; app-01 of site three. Each
    site's export holds the rows given, and ``exported`` names the sites the
    exports are given for."""

    def held(site: str, key: str, name: str, address: str) -> Dict[str, Any]:
        return {
            "id": f"{site}/machines/{key}",
            "properties": {
                "displayName": name,
                "networkAdapters": [{"ipAddressList": [address]}],
                "dependencyMapping": "Enabled",
            },
        }

    machines = [
        held(SITE_ONE, "web", "web-01", "10.0.0.5"),
        held(SITE_ONE, "db", "db-01", "10.0.0.9"),
        held(SITE_TWO, "fin", namesake, "10.0.0.9"),
        held(SITE_THREE, "app", "app-01", "10.0.2.2"),
    ]
    keys = {str(m["id"]): str(m["id"]).rsplit("/", 1)[1] for m in machines}
    records: Dict[str, Dict[str, Any]] = {key: {"name": key} for key in keys.values()}
    exports = {
        site: SiteDependencies({row: Flow(ports={"1433"}) for row in rows})
        for site, rows in ((SITE_ONE, one), (SITE_TWO, two), (SITE_THREE, three))
    }
    report = stamp_dependencies(
        machines, {site: exports[site] for site in exported}, keys, records, "vm-"
    )
    return report, records


class TestRowsOfSitesWhoseMachinesShareAliases(unittest.TestCase):
    """A row names the machine its own site discovered before one another
    site discovered by the same name or address."""

    def test_a_row_names_the_machine_its_own_site_holds(self) -> None:
        for namesake in ("fin-01", "db-01"):
            for named in ("db-01", "db01", ""):
                with self.subTest(namesake=namesake, named=named):
                    report, records = on_sites(
                        [("web-01", "10.0.0.5", named, "10.0.0.9")], namesake=namesake
                    )
                    self.assertFalse(report.ambiguous)
                    self.assertTrue(report.whole)
                    self.assertEqual(records["web"]["depends_on"], ["db"])
                    self.assertEqual(records["db"][names.DEPENDENCY_INBOUND_FIELD], 1)
                    self.assertEqual(records["fin"][names.DEPENDENCY_INBOUND_FIELD], 0)
        # And the other site's row names that site's own machine.
        report, records = on_sites(two=[("", "10.0.0.9", "", "203.0.113.7")])
        self.assertTrue(report.whole)
        self.assertEqual(records["fin"][names.DEPENDENCY_EXTERNAL_FIELD], 1)
        self.assertEqual(records["db"][names.DEPENDENCY_EXTERNAL_FIELD], 0)

    def test_a_name_one_machine_holds_names_it_before_an_address(self) -> None:
        report, records = on_sites([("web-01", "10.0.0.5", "fin-01", "10.0.0.9")])
        self.assertTrue(report.whole)
        self.assertEqual(records["web"]["depends_on"], ["fin"])
        # A machine another site discovered is found when its own has none.
        report, records = on_sites(three=[("app-01", "10.0.2.2", "web-01", "")])
        self.assertTrue(report.whole)
        self.assertEqual(records["app"]["depends_on"], ["web"])

    def test_an_alias_shared_where_the_row_s_site_holds_neither_is_ambiguous(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.azure_migrate_dependencies", "WARNING"):
            report, records = on_sites(three=[("app-01", "10.0.2.2", "", "10.0.0.9")])
        self.assertTrue(report.ambiguous)
        self.assertFalse(report.whole)
        self.assertEqual(records["app"]["depends_on"], [])

    def test_a_site_the_exports_do_not_name_is_not_read(self) -> None:
        report, records = on_sites(exported=(SITE_ONE, SITE_THREE))
        self.assertEqual(report.unread, {"fin"})
        self.assertFalse(report.whole)
        self.assertEqual(records["fin"][names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED)
        self.assertNotIn(names.DEPENDENCY_OUTBOUND_FIELD, records["fin"])
        self.assertEqual(records["db"][names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED)


class TestCreate(MigrateTestCase):
    """The flag of its own: off, the engine asks Azure for nothing but reads."""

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
        self.arm = ExportArm([accepted()], [succeeded()], three_machines())
        self.storage = FakeStorage(csv_file(*ROWS))
        self.made: List[Dict[str, Any]] = []

        def session(**kwargs: Any) -> Any:
            self.made.append(kwargs)
            return self.arm if len(self.made) == 1 else self.storage

        sessions = patch.object(vmware, "create_session_with_retries", side_effect=session)
        sessions.start()
        self.addCleanup(sessions.stop)

    def flags(self, **more: bool) -> FakeFlags:
        return FakeFlags(
            **{FF_CONNECTOR_VMWARE: True, FF_FEATURE_VMWARE_AZURE_MIGRATE: True, **more}
        )

    def test_off_by_default_no_export_is_asked_for(self) -> None:
        created = VMwareConnector.create(self.flags(), session=MagicMock())
        assert isinstance(created, VMwareConnector)
        nodes = tree(created)
        self.assertEqual(self.arm.sent("POST"), [])
        self.assertEqual(self.storage.calls, [])
        self.assertEqual(len(self.made), 1)
        self.assertNotIn(names.DEPENDENCY_STATUS_FIELD, nodes[VM_101].extra_fields)
        for call in self.arm.calls:
            self.assertEqual(call["method"], "GET")

    def test_on_the_export_is_asked_once_and_fetched_on_a_bounded_session(self) -> None:
        on = self.flags(**{FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES: True})
        with patch("time.sleep") as slept:
            created = VMwareConnector.create(on, session=MagicMock())
            assert isinstance(created, VMwareConnector)
            nodes = tree(created)
        slept.assert_called_once_with(3)
        self.assertIn(VM_202, calls(nodes[VM_101]))
        self.assertEqual(len(self.arm.exported()), 1)
        # The file's session is another, bounded to the size of the export.
        # Neither lets urllib3 repeat a request: it logs the address of each.
        self.assertEqual(
            self.made,
            [{"retries": 0}, {"retries": 0, "max_response_bytes": dependencies.MAX_EXPORT_BYTES}],
        )
        self.assertEqual(len(self.storage.calls), 1)
        self.assertNotIn("headers", self.storage.calls[0])
        created.close()
        self.assertTrue(self.storage.closed)
        self.assertTrue(self.arm.closed)
        self.assertTrue(self.credential.closed)

    def test_without_azure_migrate_the_flag_does_nothing(self) -> None:
        Config.VMWARE_VCENTER_URL = BASE_URL
        Config.VMWARE_API_TOKEN = "configured-token"
        alone = FakeFlags(
            **{FF_CONNECTOR_VMWARE: True, FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES: True}
        )
        created = VMwareConnector.create(alone, session=http_session())
        assert isinstance(created, VMwareConnector)
        tree(created)
        self.assertEqual((self.made, self.arm.calls, self.storage.calls), ([], [], []))


class TestArdoq(unittest.TestCase):
    """The fields, reports, viewpoint and chart, and their gate."""

    FIELDS = frozenset(names.AZURE_MIGRATE_DEPENDENCY_FIELDS.values())
    PRODUCT = names.PRODUCT_AZURE_MIGRATE_DEPENDENCIES
    FLAG = FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES
    # The dependencies are read only with Azure Migrate's own flag on too.
    BOTH: Dict[str, Any] = {FF_FEATURE_VMWARE_AZURE_MIGRATE: True, FLAG: True}

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)

    def owned(self, settings: EngineSettings) -> set[str]:
        return {settings.attribute_registry[name] for name in settings.attribute_registry_defaults}

    def test_every_attribute_has_a_field_and_the_product(self) -> None:
        self.assertEqual(self.FIELDS, DEPENDENCY_FIELD_NAMES)
        for attribute, field in names.AZURE_MIGRATE_DEPENDENCY_FIELDS.items():
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[attribute], field)
            self.assertEqual(PRODUCT_ATTRIBUTES[attribute], (self.PRODUCT,))
            self.assertTrue(field.startswith("VMware_Dependency_"))
        # The list of dependencies is the read model's: it has no field.
        self.assertNotIn(names.DEPENDENCIES_FIELD, DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertNotIn("depends_on", DEFAULT_ATTRIBUTE_REGISTRY)
        self.assertEqual(PRODUCT_TYPE_NAMES[self.PRODUCT], ())
        # A product of its own, beside Azure Migrate's, which it is read only with.
        self.assertIn(self.PRODUCT, SERVICENOW_PRODUCTS)
        self.assertIn(names.PRODUCT_AZURE_MIGRATE, SERVICENOW_PRODUCTS)

    def test_the_fields_that_hold_addresses_say_so_in_their_names(self) -> None:
        for attribute in (
            names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD,
            names.DEPENDENCY_SOURCE_ADDRESSES_FIELD,
        ):
            self.assertTrue(attribute.endswith("_addresses"))
            self.assertTrue(DEFAULT_ATTRIBUTE_REGISTRY[attribute].endswith("_Addresses"))

    def test_off_the_sync_neither_writes_nor_empties_the_fields(self) -> None:
        full = self.settings()
        self.assertLessEqual(self.FIELDS, self.owned(full))
        on = every_gated_flag_on()
        off = ardoq_settings(FakeFlags(**{**on, self.FLAG: False}), full)
        self.assertEqual(self.owned(off) & self.FIELDS, set())
        for attribute in names.AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES:
            self.assertNotIn(attribute, off.attribute_registry)
        # Nothing else changes: the fields of the discovery itself stay.
        self.assertEqual(self.owned(full) - self.owned(off), set(self.FIELDS))
        shipped = ardoq_settings(FakeFlags(), full)
        self.assertEqual(self.owned(shipped) & self.FIELDS, set())
        # Azure Migrate's own flag does not bring them, nor theirs without it:
        # nothing is read then that would fill them.
        for flag in (FF_FEATURE_VMWARE_AZURE_MIGRATE, self.FLAG):
            with self.subTest(alone=flag):
                alone = ardoq_settings(FakeFlags(**{flag: True}), full)
                self.assertEqual(self.owned(alone) & self.FIELDS, set())
        both = ardoq_settings(FakeFlags(**self.BOTH), full)
        self.assertLessEqual(self.FIELDS, self.owned(both))

    def test_the_reference_type_is_the_sync_s_only_with_the_flag(self) -> None:
        shared = dataclasses.replace(self.settings(), calm_reference_type_uses="Depends On")
        # Off, a configuration main loads stays as it was, and no type is the
        # VMware source's to own or to resolve.
        for flags in (
            FakeFlags(),
            FakeFlags(**{FF_FEATURE_VMWARE_AZURE_MIGRATE: True}),
            FakeFlags(**{self.FLAG: True}),
        ):
            off = ardoq_settings(flags, shared)
            self.assertIsNone(off.vmware_dependency_reference_type)
            self.assertEqual(off.calm_reference_type_uses, "Depends On")
            self.assertEqual(owned_types(off, "VMware"), frozenset())
        # On, the type is the source's own, and one another setting shares is refused.
        on = ardoq_settings(FakeFlags(**self.BOTH), self.settings())
        self.assertEqual(owned_types(on, "VMware"), frozenset({"Depends On"}))
        for setting in (
            "calm_reference_type_uses",
            "threat_intel_reference_type_affects",
            "ardoq_reference_type_conforms_to",
            "cloud_network_reference_type_peers_with",
        ):
            with self.subTest(setting=setting):
                changes: Dict[str, Any] = {setting: "Depends On"}
                clash = dataclasses.replace(self.settings(), **changes)
                with self.assertRaises(ConfigurationError) as refused:
                    ardoq_settings(FakeFlags(**self.BOTH), clash)
                self.assertIn("VMWARE_DEPENDENCY_REFERENCE_TYPE", str(refused.exception))
                self.assertIn(setting.upper(), str(refused.exception))
                self.assertIn(self.FLAG, str(refused.exception))

    def test_the_flag_switches_the_product_on_with_azure_migrate_s(self) -> None:
        self.assertIn((self.PRODUCT, self.FLAG), PRODUCT_FLAGS)
        self.assertEqual(FLAG_NEEDS[self.FLAG], FF_FEATURE_VMWARE_AZURE_MIGRATE)
        self.assertNotIn(self.PRODUCT, products_switched_on(FakeFlags()))
        base = products_switched_on(FakeFlags(**{FF_FEATURE_VMWARE_AZURE_MIGRATE: True}))
        self.assertEqual(base, (names.PRODUCT_AZURE_MIGRATE,))
        # Alone, the flag switches nothing on: readiness wants no field of it.
        self.assertEqual(products_switched_on(FakeFlags(**{self.FLAG: True})), ())
        self.assertEqual(
            products_switched_on(FakeFlags(**self.BOTH)),
            (names.PRODUCT_AZURE_MIGRATE, self.PRODUCT),
        )

    def test_the_blueprint_holds_the_feature_only_with_the_product(self) -> None:
        for products in ((), (names.PRODUCT_AZURE_MIGRATE,)):
            off = json.dumps(build_blueprint(products=products))
            for name in (*self.FIELDS, *(row[0] for row in names.AZURE_MIGRATE_DEPENDENCY_REPORTS)):
                self.assertNotIn(name, off)
            self.assertNotIn("VMware Application Dependency Map", off)
            self.assertNotIn(names.DEPENDENCY_REFERENCE_KEY, off)
        on = build_blueprint(products=(self.PRODUCT,))
        # The calls are references of a type of their own, in the VMware workspace.
        self.assertIn(
            {
                "key": names.DEPENDENCY_REFERENCE_KEY,
                "numeric": False,
                "expectedName": names.DEPENDENCY_REFERENCE_NAME,
            },
            on["workspaces"]["vmware"]["referenceTypes"],
        )
        fields = {field["name"]: field for field in on["workspaces"]["vmware"]["fields"]}
        self.assertLessEqual(self.FIELDS, set(fields))
        self.assertEqual(fields["VMware_Dependency_Status"]["type"], "List")
        self.assertEqual(fields["VMware_Dependency_Outbound_Count"]["type"], "Number")
        self.assertEqual(fields["VMware_Dependency_Targets"]["type"], "Text")
        reports = {report["name"]: report for report in on["reports"]}
        for name, workspace, columns in names.AZURE_MIGRATE_DEPENDENCY_REPORTS:
            self.assertEqual(reports[name]["workspace"], workspace)
            self.assertEqual(tuple(reports[name]["columns"]), columns)
            self.assertLessEqual(set(columns), set(fields))
        viewpoint = next(
            v for v in on["viewpoints"] if v["name"] == "VMware Application Dependency Map"
        )
        self.assertIn("Infrastructure CI", json.dumps(viewpoint))
        self.assertIn(names.DEPENDENCY_REFERENCE_KEY, json.dumps(viewpoint))


class TestTheRolesPublished(unittest.TestCase):
    """The two custom roles an operator may create: one reads, one exports."""

    FOLDER = Path(__file__).resolve().parent.parent / "examples" / "sample-estate" / "azure"

    def role(self, name: str) -> Dict[str, Any]:
        loaded: Dict[str, Any] = json.loads((self.FOLDER / name).read_text(encoding="utf-8"))
        return loaded

    def test_the_export_role_holds_the_one_action_the_code_calls(self) -> None:
        role = self.role("azure-migrate-dependency-export-role.json")
        self.assertEqual(role["Actions"], [EXPORT_ACTION])
        for name in ("NotActions", "DataActions", "NotDataActions"):
            self.assertEqual(role[name], [])
        self.assertTrue(role["IsCustom"])

    def test_the_reader_role_only_reads_and_holds_what_the_export_is_waited_with(self) -> None:
        role = self.role("azure-migrate-reader-role.json")
        self.assertEqual(len(role["Actions"]), 13)
        for action in role["Actions"]:
            self.assertTrue(action.startswith("Microsoft.OffAzure/"), action)
            self.assertTrue(action.endswith("/read"), action)
            # Each read is named: no wildcard brings one the sync does not make.
            self.assertNotIn("*", action)
            self.assertNotIn("runasaccounts", action.lower())
        # The status of the export is a read, so the export role stays one action.
        self.assertIn("Microsoft.OffAzure/vmwareSites/operationsstatus/read", role["Actions"])
        for name in ("NotActions", "DataActions", "NotDataActions"):
            self.assertEqual(role[name], [])

    def test_neither_role_names_a_real_scope(self) -> None:
        for name in (
            "azure-migrate-reader-role.json",
            "azure-migrate-dependency-export-role.json",
        ):
            self.assertEqual(
                self.role(name)["AssignableScopes"],
                ["/subscriptions/00000000-0000-0000-0000-000000000000"],
            )


if __name__ == "__main__":
    unittest.main()


def held_vm(key: str, parent: str, *calls: str) -> ResourceNode:
    return ResourceNode(
        id=f"vm-{key}",
        name=f"{key}-01",
        depth=3,
        source="VMware",
        parent_id=parent,
        resource_type="VMwareVirtualMachine",
        relationships=[(f"vm-{called}", names.DEPENDENCY_REFERENCE_NAME) for called in calls],
    )


def listed_call(
    key: Optional[str], address: str, ports: str = "1433", processes: str = "a.exe"
) -> Dict[str, Any]:
    return {
        "destination_record_id": f"vm-{key}" if key else None,
        "destination_name": f"{key}-01" if key else None,
        "destination_address": address,
        "destination_ports": ports,
        "source_processes": processes,
        "destination_processes": None,
        "observations": 1,
    }


class TestJoinedDependencies(unittest.TestCase):
    """What a machine whose own calls were not read whole shows: the calls kept
    of it and those read of it this run, each once, every field recounted."""

    def setUp(self) -> None:
        def place(node_id: str, parent: Optional[str], kind: str) -> ResourceNode:
            return ResourceNode(
                id=node_id,
                name=node_id,
                depth=1,
                source="VMware",
                parent_id=parent,
                resource_type=kind,
            )

        self.nodes = [
            place("dc-1", None, "VMwareDatacenter"),
            place("dc-2", None, "VMwareDatacenter"),
            place("cl-1", "dc-1", "VMwareCluster"),
            place("cl-2", "dc-2", "VMwareCluster"),
            # Not a machine: a reference of the type from it calls nothing.
            ResourceNode(
                id="app-1",
                name="app-1",
                depth=1,
                source="VMware",
                resource_type="VMwareWebApplication",
                relationships=[("vm-a", names.DEPENDENCY_REFERENCE_NAME)],
            ),
            held_vm("a", "cl-1", "b", "c"),
            held_vm("b", "cl-1", "a"),
            held_vm("c", "cl-2"),
            held_vm("d", "cl-2", "a"),
        ]
        joined = dependencies.JoinedDependencies(
            "VMwareVirtualMachine", names.DEPENDENCY_REFERENCE_NAME, "VMwareDatacenter"
        )
        self.joiner = joined(self.nodes)
        self.a = self.nodes[5]

    def test_each_destination_once_as_the_newer_read_says_it(self) -> None:
        kept = {
            names.DEPENDENCIES_FIELD: [
                listed_call("b", "10.0.0.2", "80"),
                listed_call("gone", "10.0.0.8"),
                listed_call(None, "203.0.113.7", "443"),
            ],
            names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.1, 198.51.100.2",
        }
        read = {
            names.DEPENDENCIES_FIELD: [
                listed_call("b", "10.0.0.2", "8080", "b.exe"),
                listed_call("c", "10.0.0.3"),
            ],
            names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.2, 198.51.100.3",
        }
        keep, show = self.joiner(self.a, kept, "2026-12-01", read)
        shown = [entry["destination_address"] for entry in show[names.DEPENDENCIES_FIELD]]
        self.assertEqual(shown, ["10.0.0.2", "10.0.0.3", "203.0.113.7"])
        self.assertEqual(show[names.DEPENDENCIES_FIELD][0]["destination_ports"], "8080")
        self.assertEqual(
            {name: value for name, value in show.items() if name != names.DEPENDENCIES_FIELD},
            {
                names.DEPENDENCY_OUTBOUND_FIELD: 2,
                # b-01 and d-01 are drawn calling it.
                names.DEPENDENCY_INBOUND_FIELD: 2,
                # One address it calls and three that call it.
                names.DEPENDENCY_EXTERNAL_FIELD: 4,
                # c-01 stands in the other datacenter.
                names.DEPENDENCY_CROSS_DATACENTER_FIELD: 1,
                names.DEPENDENCY_TARGETS_FIELD: "b-01: 8080; c-01: 1433",
                names.DEPENDENCY_PORTS_FIELD: "443, 1433, 8080",
                names.DEPENDENCY_PROCESSES_FIELD: "a.exe, b.exe",
                names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD: "203.0.113.7",
                names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: (
                    "198.51.100.1, 198.51.100.2, 198.51.100.3"
                ),
            },
        )
        # A machine the tree does not hold this run is kept, not shown.
        self.assertEqual(
            [entry["destination_address"] for entry in keep[names.DEPENDENCIES_FIELD]],
            [*shown, "10.0.0.8"],
        )
        # Nothing read this run: what was kept, recounted.
        _, alone = self.joiner(self.a, kept, "2026-12-01", {})
        self.assertEqual(alone[names.DEPENDENCY_TARGETS_FIELD], "b-01: 80")
        self.assertEqual(alone[names.DEPENDENCY_OUTBOUND_FIELD], 1)
        self.assertEqual(alone[names.DEPENDENCY_PROCESSES_FIELD], "a.exe")
        self.assertEqual(
            alone[names.DEPENDENCY_SOURCE_ADDRESSES_FIELD], "198.51.100.1, 198.51.100.2"
        )

    def test_a_machine_read_whole_counts_its_kept_calls_to_machines_no_export_names(
        self,
    ) -> None:
        # a-01 called c-01 at 10.0.0.3 when last read; no export names c-01
        # now, and a-01's own export took it for an address outside the estate.
        kept = {
            names.DEPENDENCIES_FIELD: [
                listed_call("b", "10.0.0.2", "80"),
                listed_call("c", "10.0.0.3", "1433"),
                listed_call(None, "203.0.113.7", "443"),
            ],
            names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.1",
        }
        read = {
            names.DEPENDENCY_OUTBOUND_FIELD: 0,
            names.DEPENDENCY_INBOUND_FIELD: 1,
            names.DEPENDENCIES_FIELD: [
                listed_call(None, "10.0.0.3", "1433, 1434"),
                listed_call(None, "198.51.100.8", "53"),
            ],
            names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.2",
        }
        keep, show = self.joiner(self.a, kept, "2026-12-01", read, frozenset({"vm-c"}))
        self.assertEqual(keep, show)
        self.assertEqual(
            [
                (
                    entry["destination_record_id"],
                    entry["destination_address"],
                    entry.get("last_read"),
                )
                for entry in show[names.DEPENDENCIES_FIELD]
            ],
            [("vm-c", "10.0.0.3", "2026-12-01"), (None, "198.51.100.8", None)],
        )
        # Only the call to c-01 joins what was read: not the one to b-01, which
        # an export can name and did not, nor the address it no longer called.
        self.assertEqual(
            {name: value for name, value in show.items() if name != names.DEPENDENCIES_FIELD},
            {
                names.DEPENDENCY_OUTBOUND_FIELD: 1,
                # As read: whom the export names calling it.
                names.DEPENDENCY_INBOUND_FIELD: 1,
                # 198.51.100.8 it calls and 198.51.100.2 that calls it.
                names.DEPENDENCY_EXTERNAL_FIELD: 2,
                names.DEPENDENCY_CROSS_DATACENTER_FIELD: 1,
                names.DEPENDENCY_TARGETS_FIELD: "c-01: 1433",
                names.DEPENDENCY_PORTS_FIELD: "53, 1433",
                names.DEPENDENCY_PROCESSES_FIELD: "a.exe",
                names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD: "198.51.100.8",
                names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.2",
            },
        )
        # Kept again, the call keeps the day it was last read.
        again = {**keep}
        _, later = self.joiner(self.a, again, "2026-12-02", {}, frozenset({"vm-c"}))
        self.assertEqual(
            [entry.get("last_read") for entry in later[names.DEPENDENCIES_FIELD]], ["2026-12-01"]
        )
        self.assertEqual(later[names.DEPENDENCY_OUTBOUND_FIELD], 1)
        self.assertEqual(later[names.DEPENDENCY_EXTERNAL_FIELD], 0)

    def test_a_text_that_left_addresses_out_still_counts_them(self) -> None:
        kept = {names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.1 ... and 25 more"}
        read = {names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "198.51.100.9"}
        _, show = self.joiner(self.a, kept, "2026-12-01", read)
        self.assertEqual(
            show[names.DEPENDENCY_SOURCE_ADDRESSES_FIELD],
            "198.51.100.1, 198.51.100.9 ... and 24 more",
        )
        self.assertEqual(show[names.DEPENDENCY_EXTERNAL_FIELD], 26)
        self.assertNotIn(names.DEPENDENCY_TARGETS_FIELD, show)

    def test_what_was_kept_of_another_shape_is_passed_over(self) -> None:
        for kept in (
            {names.DEPENDENCIES_FIELD: "b-01"},
            {names.DEPENDENCIES_FIELD: [7, None, {"destination_record_id": 3}]},
            {
                names.DEPENDENCIES_FIELD: [listed_call("b", "10.0.0.2", "http, \u00b2")],
                names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: "a ... and \u00b2 more",
            },
        ):
            with self.subTest(kept=kept):
                _, show = self.joiner(self.a, kept, "2026-12-01", {})
                self.assertLessEqual(show[names.DEPENDENCY_OUTBOUND_FIELD], 1)
                self.assertNotIn(names.DEPENDENCY_PORTS_FIELD, show)
