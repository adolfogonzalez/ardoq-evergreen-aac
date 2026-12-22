"""What Azure Migrate and the file it exports may say that is not what is
documented, and what the reading makes of it (ADR 0064).

``str.isdigit()`` accepts digits ``int()`` and ``float()`` cannot read, such as
a superscript two. A process name in the exported file and a ``Retry-After``
header are both text from outside: neither may fail the VMware source. A row
that cannot be read is left out and counted, and what a site's file says that
cannot be drawn leaves that site not read.
"""

import io
import logging
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import requests
from _testsupport import FakeFlags, FakeResponse
from test_azure_migrate_dependencies import (
    FILE_URL,
    ROWS,
    VM_202,
    Clock,
    ExportArm,
    FakeStorage,
    accepted,
    calls,
    csv_file,
    exporter,
    routes_with,
    succeeded,
    three_machines,
    with_dependencies,
)
from test_azure_migrate_vmware import (
    ARM_BASE_URL,
    GROUP,
    LOGGER,
    MACHINE_101,
    MACHINE_202,
    SITE,
    SUBSCRIPTION,
    UUID_101,
    UUID_202,
    FakeArm,
    MigrateTestCase,
    machine,
    tree,
)
from test_connector_vmware import BASE_URL, VM_101, http_session
from urllib3.response import HTTPResponse

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors.azure_migrate_dependencies import (
    MAX_LINE_CHARS,
    MAX_PER_FLOW,
    DependencyExporter,
    Flow,
    SiteDependencies,
    parse_export,
    stamp_dependencies,
)
from ardoq_sync.connectors.azure_migrate_reader import AzureMigrateReader, arm_key
from ardoq_sync.connectors.azure_migrate_vmware import instance_key
from ardoq_sync.connectors.entra_graph import PagedReader
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.utils import security
from ardoq_sync.utils.security import BoundedSession, ResponseTooLarge, send_repeated

# Each is a digit to ``str.isdigit()`` and no number to ``int()``.
NOT_NUMBERS = ("\u00b2", "\u2460", "\u00b3\u00b9")
EXPORT_LOGGER = "ardoq_sync.connectors.azure_migrate_dependencies"
PAIR = ("web-01", "10.0.0.5", "db-01", "10.0.0.9")


def row(source_ip: str, process: str, port: object = 1433) -> str:
    return f"t,web-01,{source_ip},IIS,{process},db-01,10.0.0.9,SQL,sqlservr.exe,{port}"


def two_addresses() -> Dict[str, Any]:
    """web-01 with two addresses, so the file names it as two sources of one
    machine, and db-01."""
    return routes_with(
        machine(
            MACHINE_101,
            UUID_101,
            "web-01",
            dependencyMapping="Enabled",
            networkAdapters=[{"ipAddressList": ["10.0.0.5", "10.0.0.6"]}],
        ),
        machine(
            MACHINE_202,
            UUID_202,
            "db-01",
            dependencyMapping="Enabled",
            networkAdapters=[{"ipAddressList": ["10.0.0.9"]}],
        ),
    )


def source(
    rows: List[str], alone: bool, routes: Optional[Dict[str, Any]] = None
) -> VMwareConnector:
    arm = ExportArm([accepted()], [succeeded()], routes or two_addresses())
    reading = with_dependencies(arm, FakeStorage(csv_file(*rows)), alone=alone)
    if alone:
        return VMwareConnector(MagicMock(), "", flags=FakeFlags(), migrate=reading)
    return VMwareConnector(http_session(), BASE_URL, token="t", flags=FakeFlags(), migrate=reading)


class TestAProcessNameThatLooksLikeANumber(MigrateTestCase):
    def test_more_names_than_are_kept_of_one_pair_are_read(self) -> None:
        for name in NOT_NUMBERS:
            with self.subTest(name=name):
                rows = [row("10.0.0.5", f"p{n}.exe") for n in range(MAX_PER_FLOW)]
                found = parse_export(csv_file(*rows, row("10.0.0.5", name)))
                self.assertEqual(found.skipped, 0)
                flow = found.flows[PAIR]
                self.assertEqual(flow.observations, MAX_PER_FLOW + 1)
                self.assertEqual(len(flow.source_processes), MAX_PER_FLOW)
                # Ordered as a name, after the names of plain letters.
                self.assertNotIn(name, flow.source_processes)

    def test_the_export_of_such_a_file_is_read(self) -> None:
        rows = [row("10.0.0.5", f"p{n}.exe") for n in range(MAX_PER_FLOW)]
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        storage = FakeStorage(csv_file(*rows, row("10.0.0.5", NOT_NUMBERS[0])))
        found = exporter(arm, storage).export(SITE)
        assert found is not None
        self.assertEqual(found.flows[PAIR].observations, MAX_PER_FLOW + 1)

    def test_names_of_two_pairs_that_meet_on_one_machine_do_not_fail_the_source(self) -> None:
        # Each pair holds few enough names to be kept whole; together, on the
        # machine both are of, they are more than are kept, and are ordered.
        rows = [row("10.0.0.5", f"a{n}.exe") for n in range(10)]
        rows += [row("10.0.0.5", NOT_NUMBERS[0])]
        rows += [row("10.0.0.6", f"b{n}.exe") for n in range(10)]
        self.assertEqual(len(parse_export(csv_file(*rows)).flows), 2)
        for alone in (True, False):
            with self.subTest(alone=alone):
                reading = source(rows, alone)
                nodes = tree(reading)
                web = nodes[VM_101].extra_fields
                self.assertEqual(web[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED)
                self.assertTrue(reading.last_dependencies.whole)
                if alone:
                    # Beside vCenter db-01, which it does not list, is not drawn.
                    self.assertEqual(web[names.DEPENDENCY_OUTBOUND_FIELD], 1)
                    self.assertIn(VM_202, calls(nodes[VM_101]))

    def test_a_number_written_in_other_digits_is_no_port(self) -> None:
        for port in ("\u0664\u0664\u0663", "\u00b2", "443x", "x443", "4 43", "-1", "65536", "0"):
            with self.subTest(port=port):
                found = parse_export(csv_file(row("10.0.0.5", "w3wp.exe", port)))
                self.assertEqual(found.flows[PAIR].ports, set())
        found = parse_export(csv_file(row("10.0.0.5", "w3wp.exe", " 0443 ")))
        self.assertEqual(found.flows[PAIR].ports, {"443"})


class TestNothingOfTheFileFailsTheSource(MigrateTestCase):
    """Whatever a row or a site's file holds: the module says that nothing in
    it raises."""

    def test_a_row_that_cannot_be_read_is_left_out_and_counted(self) -> None:
        real = dependencies._order  # pyright: ignore[reportPrivateUsage]

        def order(value: str) -> Any:
            if value == "poison.exe":
                raise ValueError("no order for this name")
            return real(value)

        rows = [row("10.0.0.5", f"p{n}.exe") for n in range(MAX_PER_FLOW)]
        with patch.object(dependencies, "_order", order):
            found = parse_export(csv_file(*rows, row("10.0.0.5", "poison.exe"), ROWS[3]))
        self.assertEqual(found.skipped, 1)
        flow = found.flows[PAIR]
        # Nothing of the row that was left out is counted.
        self.assertEqual(flow.observations, MAX_PER_FLOW)
        self.assertEqual(len(flow.source_processes), MAX_PER_FLOW)
        # The rows after it are read.
        self.assertIn(("web-01", "10.0.0.5", "", "203.0.113.7"), found.flows)

    def test_a_first_row_of_a_pair_that_cannot_be_read_leaves_no_pair(self) -> None:
        with patch.object(Flow, "add", side_effect=ValueError("no")):
            found = parse_export(csv_file(*ROWS))
        self.assertEqual(found.flows, {})
        self.assertEqual(found.skipped, len(ROWS))

    def test_a_file_with_a_row_left_out_is_logged_and_is_not_whole(self) -> None:
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        told = SiteDependencies(flows=parse_export(csv_file(*ROWS)).flows, skipped=2)
        with patch.object(dependencies, "parse_export", return_value=told):
            with self.assertLogs(f"{EXPORT_LOGGER}.DependencyExporter", "WARNING") as logs:
                reading = VMwareConnector(
                    MagicMock(),
                    "",
                    flags=FakeFlags(),
                    migrate=with_dependencies(arm, FakeStorage(csv_file(*ROWS))),
                )
                nodes = tree(reading)
        self.assertIn("2 rows", "\n".join(logs.output))
        self.assertEqual(
            nodes[VM_101].extra_fields[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED
        )
        # A row left out may have been a machine's only call to another: no
        # reference is taken for ended on the word of this read.
        self.assertFalse(reading.last_dependencies.whole)
        self.assertEqual(reading.last_dependencies.unread, set())

    def test_a_sites_file_that_cannot_be_drawn_leaves_the_site_not_read(self) -> None:
        for alone in (True, False):
            with self.subTest(alone=alone):
                reading = source(list(ROWS), alone)
                with patch.object(dependencies, "_summaries", side_effect=ValueError("no")):
                    with self.assertLogs(EXPORT_LOGGER, "WARNING") as logs:
                        nodes = tree(reading)
                self.assertIn("could not be drawn", "\n".join(logs.output))
                self.assertIn("ValueError", "\n".join(logs.output))
                web = nodes[VM_101]
                self.assertEqual(
                    web.extra_fields[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED
                )
                self.assertNotIn(VM_202, calls(web))
                # Not read is not gone: the run shows what it last read of it.
                self.assertIs(web.extra_fields[names.DEPENDENCIES_UNREAD_FIELD], True)
                self.assertIn(UUID_101, reading.last_dependencies.unread)
                self.assertFalse(reading.last_dependencies.whole)

    def test_a_machine_whose_fields_cannot_be_drawn_is_not_read_and_the_rest_are(self) -> None:
        real = dependencies._fields  # pyright: ignore[reportPrivateUsage]

        def fields(summary: Any, record: Any, *rest: Any) -> Any:
            if record.get("name") == "web-01":
                raise KeyError("no")
            return real(summary, record, *rest)

        reading = source(list(ROWS), alone=True)
        with patch.object(dependencies, "_fields", fields):
            with self.assertLogs(EXPORT_LOGGER, "WARNING"):
                nodes = tree(reading)
        self.assertEqual(
            nodes[VM_101].extra_fields[names.DEPENDENCY_STATUS_FIELD], names.NOT_REPORTED
        )
        self.assertEqual(
            nodes[VM_202].extra_fields[names.DEPENDENCY_STATUS_FIELD], names.DEPENDENCIES_REPORTED
        )
        self.assertEqual(reading.last_dependencies.unread, {UUID_101})

    def test_stamping_alone_never_raises(self) -> None:
        machines = [machine(MACHINE_101, UUID_101, "web-01", dependencyMapping="Enabled")]
        records: Dict[str, Dict[str, Any]] = {UUID_101: {"name": "web-01", "kind": "vm"}}
        export = SiteDependencies()
        export.flows[PAIR] = Flow({"1433"}, {NOT_NUMBERS[0]}, set(), 1)
        with patch.object(dependencies, "_merged", side_effect=RuntimeError("no")):
            with self.assertLogs(EXPORT_LOGGER, "WARNING"):
                report = stamp_dependencies(
                    machines,
                    {arm_key(SITE): export},
                    {arm_key(MACHINE_101): UUID_101},
                    records,
                    "vmware-vm-",
                )
        self.assertEqual(report.unread, {UUID_101})


class TestRetryAfterThatIsNoNumber(MigrateTestCase):
    def test_a_read_repeated_waits_as_if_none_had_been_asked(self) -> None:
        for header in NOT_NUMBERS:
            with self.subTest(header=header):
                again = FakeResponse(status_code=429)
                again.headers["Retry-After"] = header
                slept: List[float] = []
                found = send_repeated(iter([again, FakeResponse()]).__next__, sleep=slept.append)
                self.assertEqual(found.status_code, 200)
                self.assertEqual(slept, [security.DEFAULT_BACKOFF_FACTOR])

    def test_a_plain_number_is_still_waited_for_up_to_the_bound(self) -> None:
        for header, waited in (
            ("3", 3.0),
            ("0", 0.0),
            ("999999", security.RETRY_AFTER_MAX_SECONDS),
        ):
            with self.subTest(header=header):
                again = FakeResponse(status_code=503)
                again.headers["Retry-After"] = header
                slept: List[float] = []
                send_repeated(iter([again, FakeResponse()]).__next__, sleep=slept.append)
                self.assertEqual(slept, [waited])

    def test_beside_vcenter_such_a_header_does_not_fail_the_source(self) -> None:
        class Asking(FakeArm):
            def __init__(self, header: str) -> None:
                super().__init__()
                self.header, self.asked = header, 0

            def request(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
                self.asked += 1
                if self.asked == 1:
                    again = FakeResponse(status_code=429, payload={})
                    again.headers["Retry-After"] = self.header
                    return again
                return super().request(method, url, **kwargs)

        for header in NOT_NUMBERS:
            for alone in (True, False):
                with self.subTest(header=header, alone=alone):
                    paged = PagedReader(
                        Asking(header),  # type: ignore[arg-type]
                        ARM_BASE_URL,
                        lambda: "t",
                        logging.getLogger(LOGGER),
                        "AzureMigrate",
                        required=alone,
                        private_addresses=True,
                    )
                    reading = AzureMigrateReader(paged, SUBSCRIPTION, GROUP)
                    made = (
                        VMwareConnector(MagicMock(), "", flags=FakeFlags(), migrate=reading)
                        if alone
                        else VMwareConnector(
                            http_session(), BASE_URL, token="t", flags=FakeFlags(), migrate=reading
                        )
                    )
                    slept: List[float] = []
                    with patch("time.sleep", slept.append):
                        nodes = tree(made)
                    self.assertEqual(slept, [security.DEFAULT_BACKOFF_FACTOR])
                    self.assertIn(VM_101, nodes)
                    self.assertEqual(made.read_report().unread_resource_types, frozenset())

    def test_the_wait_for_an_export_takes_such_a_header_as_none(self) -> None:
        for header, waited in (
            *((header, dependencies.DEFAULT_POLL_SECONDS) for header in NOT_NUMBERS),
            ("7", 7),
            ("", dependencies.DEFAULT_POLL_SECONDS),
        ):
            with self.subTest(header=header):
                arm = ExportArm([accepted(retry_after=header)], [succeeded()], three_machines())
                clock = Clock()
                found = exporter(arm, FakeStorage(csv_file(*ROWS)), clock).export(SITE)
                self.assertIsNotNone(found)
                self.assertEqual(clock.slept, [waited])


class TestAContentLengthThatIsNoNumber(unittest.TestCase):
    """The bounded session every source reads through."""

    def answered(self, declared: Optional[str], body: bytes, bound: int) -> Any:
        session = BoundedSession(bound)
        response = requests.Response()
        response.status_code = 200
        response.raw = HTTPResponse(body=io.BytesIO(body), preload_content=False)
        if declared is not None:
            response.headers["Content-Length"] = declared
        with patch("requests.Session.send", return_value=response):
            return session.send(MagicMock(), allow_redirects=False)

    def test_it_is_read_under_the_bound_as_a_body_that_declares_none(self) -> None:
        for declared in NOT_NUMBERS:
            with self.subTest(declared=declared):
                self.assertEqual(self.answered(declared, b"12345", 8).content, b"12345")
                with self.assertRaises(ResponseTooLarge):
                    self.answered(declared, b"123456789", 8)

    def test_a_plain_length_is_judged_as_before(self) -> None:
        self.assertEqual(self.answered("5", b"12345", 8).content, b"12345")
        self.assertEqual(self.answered(None, b"12345", 8).content, b"12345")
        with self.assertRaises(ResponseTooLarge):
            self.answered("9", b"", 8)


class Counted(io.TextIOBase):
    """A text that records how much of it each read was asked for and given."""

    def __init__(self, text: str) -> None:
        self._text = io.StringIO(text)
        self.asked: List[int] = []
        self.given: List[int] = []

    def readline(self, size: int = -1) -> str:  # type: ignore[override]
        self.asked.append(size)
        line = self._text.readline(size)
        self.given.append(len(line))
        return line


class TestALineIsNeverHeldWhole(unittest.TestCase):
    def test_no_read_asks_for_more_than_one_line_may_hold(self) -> None:
        text = Counted("a,b\r\n" + "x" * (8 * MAX_LINE_CHARS) + "\r\nc,d\r\n")
        lines = dependencies._lines(text)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(next(lines), "a,b\r\n")
        with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
            next(lines)
        self.assertEqual(set(text.asked), {MAX_LINE_CHARS + 1})
        self.assertLessEqual(max(text.given), MAX_LINE_CHARS + 1)

    def test_a_line_of_the_most_characters_is_read_and_one_more_is_not(self) -> None:
        longest = "x" * (MAX_LINE_CHARS - 1) + "\n"
        read = dependencies._lines(Counted(longest))  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(list(read), [longest])
        with self.assertRaises(dependencies._NotRead):  # pyright: ignore[reportPrivateUsage]
            list(dependencies._lines(Counted("x" + longest)))  # pyright: ignore[reportPrivateUsage]


class TestTheFileIsFetchedFromBlobStorageOnly(unittest.TestCase):
    """At the place it is checked: an address that only begins as a blob
    endpoint does is fetched from nowhere."""

    def fetched(self, link: str, arm_base_url: str = ARM_BASE_URL) -> FakeStorage:
        arm = ExportArm([accepted()], [succeeded(link)], three_machines())
        storage = FakeStorage(csv_file(*ROWS))
        asking = DependencyExporter(
            arm,  # type: ignore[arg-type]
            storage,  # type: ignore[arg-type]
            lambda: "arm-token",
            SUBSCRIPTION,
            sleep=Clock().sleep,
            clock=Clock(),
            arm_base_url=arm_base_url,
        )
        site = SITE if arm_base_url == ARM_BASE_URL else SITE
        with self.assertLogs(level="WARNING") as logs:
            logging.getLogger("test").warning("fetch")
            self.found = asking.export(site)
        self.logged = "\n".join(logs.output)
        return storage

    def test_a_blob_endpoint_is_fetched(self) -> None:
        storage = self.fetched(FILE_URL)
        self.assertEqual([call["url"] for call in storage.calls], [FILE_URL])
        self.assertIsNotNone(self.found)

    def test_a_host_that_only_begins_or_ends_as_one_is_not(self) -> None:
        account = "migratestore1.blob.core.windows.net"
        for host in (
            f"{account}.evil.example",
            f"{account}.evil.example.blob.core.windows.net.attacker.example",
            f"evil.example.{account}",
            f"x-{account}",
            "blob.core.windows.net",
            f"{account}x",
            "migratestore1.blob.core.usgovcloudapi.net",
            "migratestore1.dfs.core.windows.net",
        ):
            with self.subTest(host=host):
                storage = self.fetched(f"https://{host}/exports/d.csv?sv=1&sig=NEVER-LOGGED")
                self.assertEqual(storage.calls, [])
                self.assertIsNone(self.found)
                self.assertIn("outside Azure Blob Storage", self.logged)
                self.assertNotIn("NEVER-LOGGED", self.logged)

    def test_another_port_or_scheme_is_not(self) -> None:
        for link in (
            "https://migratestore1.blob.core.windows.net:8443/d.csv",
            "http://migratestore1.blob.core.windows.net/d.csv",
        ):
            with self.subTest(link=link):
                self.assertEqual(self.fetched(link).calls, [])
                self.assertIsNone(self.found)


class TestAnInstanceUuidIsTheWholeText(unittest.TestCase):
    def test_text_that_only_begins_or_ends_as_one_is_none(self) -> None:
        self.assertEqual(instance_key(f" {UUID_101.upper()} "), UUID_101)
        for value in (
            f"{UUID_101}x",
            f"x{UUID_101}",
            f"{UUID_101}-0000",
            UUID_101[:-1],
            "",
            None,
            7,
        ):
            with self.subTest(value=value):
                self.assertIsNone(instance_key(value))


if __name__ == "__main__":
    unittest.main()
