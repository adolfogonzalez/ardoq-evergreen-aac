"""No address Azure Migrate is read at reaches a log line (ADR 0064).

Resource Manager's addresses hold the subscription ID, and the address of the
exported file holds its signature. urllib3 names the path and the query of a
request in the warning it logs before each retry of its own, and a ``requests``
exception names them in its text: so the two sessions are built without
urllib3's retries, a read is repeated where nothing is logged, and a failure is
logged and raised by its kind alone.

The connection failures here are real ones, to a closed port of this machine:
the name of each host is answered with it, and nothing leaves the machine.
"""

import contextlib
import logging
import socket
import sys
import traceback
import types
import unittest
from typing import Any, Dict, Generator, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import FakeFlags, FakeResponse
from requests.adapters import HTTPAdapter
from test_azure_migrate_dependencies import (
    FILE_URL,
    OPERATION,
    ROWS,
    SIGNATURE,
    STATUS_URL,
    Clock,
    ExportArm,
    FakeStorage,
    accepted,
    answer,
    csv_file,
    exporter,
    succeeded,
    three_machines,
)
from test_azure_migrate_vmware import (
    GROUP,
    PROVIDER,
    SITE,
    SUBSCRIPTION,
    FakeArm,
    FakeCredential,
    MigrateTestCase,
    arm_routes,
    listing,
    reader,
)

from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors import vmware
from ardoq_sync.connectors.azure_migrate_dependencies import (
    API_VERSION,
    ARM_BASE_URL,
    DependencyExporter,
)
from ardoq_sync.connectors.azure_migrate_reader import AzureMigrateReader
from ardoq_sync.connectors.entra_graph import PagedReader, SignInError
from ardoq_sync.connectors.vmware import VMwareConnector
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import (
    FF_CONNECTOR_VMWARE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.utils.security import (
    MAX_SEND_ATTEMPTS,
    RETRY_AFTER_MAX_SECONDS,
    create_session_with_retries,
    send_repeated,
)

CONNECTOR_LOGGER = "ardoq_sync.connectors.vmware.VMwareConnector"
OTHER_SUBSCRIPTION = "99999999-8888-7777-6666-555555555555"


def closed_port() -> int:
    """A port of this machine that nothing listens on."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind(("127.0.0.1", 0))
        port: int = held.getsockname()[1]
    return port


@contextlib.contextmanager
def unreachable() -> Generator[List[str], None, None]:
    """Answers every name with a closed port of this machine, so that each
    connection fails as one to a host that is down does. Yields the names that
    were asked for, one for each connection tried."""
    asked: List[str] = []
    port = closed_port()

    def resolve(host: Any, *_: Any, **__: Any) -> List[Tuple[Any, ...]]:
        asked.append(str(host))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    with patch("socket.getaddrinfo", side_effect=resolve), patch("time.sleep"):
        yield asked


def printed(records: List[logging.LogRecord]) -> str:
    """Every record as a handler prints it, with the traceback it carries."""
    return "\n".join(logging.Formatter("%(name)s %(message)s").format(r) for r in records)


def chain(error: BaseException) -> str:
    """An exception as ``exc_info=True`` prints it: with every cause and every
    context that was not suppressed."""
    return "".join(traceback.format_exception(type(error), error, error.__traceback__))


class TestSendRepeated(unittest.TestCase):
    def setUp(self) -> None:
        self.slept: List[float] = []

    def send(self, *answers: Any) -> Tuple[Any, List[int]]:
        left, sent = list(answers), [0]

        def one() -> Any:
            sent[0] += 1
            found = left.pop(0)
            if isinstance(found, Exception):
                raise found
            return found

        return one, sent

    def test_a_connection_that_fails_is_tried_a_bounded_number_of_times(self) -> None:
        self.assertEqual(MAX_SEND_ATTEMPTS, 4)
        for failure in (requests.ConnectionError("down"), requests.Timeout("slow")):
            with self.subTest(failure=type(failure).__name__):
                self.slept.clear()
                one, sent = self.send(*[failure] * 9)
                with self.assertRaises(type(failure)):
                    send_repeated(one, sleep=self.slept.append)
                self.assertEqual(sent[0], MAX_SEND_ATTEMPTS)
                # A growing wait between two sends, and none after the last.
                self.assertEqual(self.slept, [0.3, 0.6, 1.2])

    def test_an_answer_that_asks_to_be_asked_again_is(self) -> None:
        busy = FakeResponse(status_code=503)
        busy.headers["Retry-After"] = "7"
        throttled = FakeResponse(status_code=429)
        throttled.headers["Retry-After"] = "86400"
        done = FakeResponse(status_code=200)
        one, sent = self.send(busy, throttled, requests.ConnectionError("down"), done)
        self.assertIs(send_repeated(one, sleep=self.slept.append), done)
        self.assertEqual(sent[0], 4)
        # What the answer asks for, up to a bound; else the growing wait.
        self.assertEqual(self.slept, [7.0, RETRY_AFTER_MAX_SECONDS, 1.2])

    def test_the_last_answer_is_the_callers_whatever_it_says(self) -> None:
        answers = [FakeResponse(status_code=503) for _ in range(9)]
        one, sent = self.send(*answers)
        self.assertIs(send_repeated(one, sleep=self.slept.append), answers[3])
        self.assertEqual(sent[0], MAX_SEND_ATTEMPTS)
        for status in (200, 202, 400, 401, 403, 404):
            with self.subTest(status=status):
                refused = FakeResponse(status_code=status)
                one, sent = self.send(refused)
                self.assertIs(send_repeated(one, sleep=self.slept.append), refused)
                self.assertEqual(sent[0], 1)

    def test_a_failure_of_tls_and_any_other_failure_is_not_tried_again(self) -> None:
        for failure in (requests.exceptions.SSLError("bad certificate"), ValueError("no")):
            with self.subTest(failure=type(failure).__name__):
                one, sent = self.send(failure, FakeResponse())
                with self.assertRaises(type(failure)):
                    send_repeated(one, sleep=self.slept.append)
                self.assertEqual(sent[0], 1)

    def test_nothing_is_logged_and_at_least_one_send_is_made(self) -> None:
        one, sent = self.send(requests.ConnectionError(SIGNATURE), FakeResponse())
        with self.assertNoLogs(level="DEBUG"):
            with self.assertRaises(requests.ConnectionError):
                send_repeated(one, attempts=0, sleep=self.slept.append)
        self.assertEqual(sent[0], 1)

    def test_the_wait_is_the_clocks_when_no_other_is_given(self) -> None:
        one, _ = self.send(requests.ConnectionError("down"), FakeResponse())
        with patch("time.sleep") as slept:
            send_repeated(one)
        slept.assert_called_once_with(0.3)


class RealSessionsCase(MigrateTestCase):
    """The connector as ``create`` builds it, with the sessions it really makes."""

    def setUp(self) -> None:
        super().setUp()
        identity = types.ModuleType("azure.identity")
        identity.DefaultAzureCredential = FakeCredential  # type: ignore[attr-defined]
        package = types.ModuleType("azure")
        package.identity = identity  # type: ignore[attr-defined]
        modules = patch.dict(sys.modules, {"azure": package, "azure.identity": identity})
        modules.start()
        self.addCleanup(modules.stop)
        self.sessions: List[requests.Session] = []

        def session(**kwargs: Any) -> requests.Session:
            made = create_session_with_retries(**kwargs)
            self.sessions.append(made)
            self.addCleanup(made.close)
            return made

        made = patch.object(vmware, "create_session_with_retries", side_effect=session)
        made.start()
        self.addCleanup(made.stop)

    def created(self, dependencies_too: bool = True) -> VMwareConnector:
        flags = FakeFlags(
            **{
                FF_CONNECTOR_VMWARE: True,
                FF_FEATURE_VMWARE_AZURE_MIGRATE: True,
                FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES: dependencies_too,
            }
        )
        source = VMwareConnector.create(flags, session=MagicMock())
        assert isinstance(source, VMwareConnector)
        self.addCleanup(source.close)
        return source


class TestNoRetryOfUrllib3(RealSessionsCase):
    def test_neither_session_lets_urllib3_repeat_a_request(self) -> None:
        self.created()
        self.assertEqual(len(self.sessions), 2)
        for made in self.sessions:
            adapter = made.get_adapter("https://example.com/")
            assert isinstance(adapter, HTTPAdapter)
            retry = adapter.max_retries
            self.assertEqual((retry.total, retry.connect, retry.read), (0, 0, 0))
            self.assertNotIn("http://", made.adapters)
            self.assertEqual(made.max_redirects, 0)
        self.assertEqual(
            getattr(self.sessions[1], "max_response_bytes", None), dependencies.MAX_EXPORT_BYTES
        )

    def test_the_default_session_would_have_named_the_address(self) -> None:
        # Why: urllib3 warns with the path and the query before a retry of its own.
        usual = create_session_with_retries()
        self.addCleanup(usual.close)
        with unreachable(), self.assertLogs("urllib3", "WARNING") as logs:
            with self.assertRaises(requests.ConnectionError):
                usual.get(FILE_URL, timeout=5, allow_redirects=False)
        self.assertIn(SIGNATURE, printed(logs.records))


class TestTheFileAddressIsNeverLogged(RealSessionsCase):
    """A connection to the file's host that breaks."""

    def export(self, clock: Clock) -> Tuple[Any, List[str], str, List[logging.LogRecord]]:
        """What the export gave, the hosts asked for, what the root logger heard
        and, apart, every record of urllib3's own logger down to ``DEBUG``."""
        self.created()
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        asking = exporter(arm, self.sessions[1], clock)  # type: ignore[arg-type]
        with unreachable() as asked:
            with (
                self.assertLogs(level="DEBUG") as logs,
                self.assertLogs("urllib3", "DEBUG") as wire,
            ):
                found = asking.export(SITE)
        return found, asked, printed(logs.records), wire.records

    def test_a_broken_connection_logs_no_query_and_no_signature(self) -> None:
        clock = Clock()
        found, _, logged, wire = self.export(clock)
        self.assertIsNone(found)
        self.assertIn("Azure Migrate dependencies were not read: ConnectionError.", logged)
        # Neither the root logger nor urllib3's, at any level, holds the query.
        for heard in (logged, printed(wire)):
            for never in (SIGNATURE, "sig=", "sv=1", "?", "/exports/", "dependencies.csv"):
                self.assertNotIn(never, heard, never)
            self.assertNotIn("Retrying", heard)
        self.assertNotIn("migratestore1", logged)
        # urllib3 says that it connects, and warns of nothing.
        self.assertTrue(wire)
        self.assertEqual([r.levelname for r in wire if r.levelno >= logging.WARNING], [])

    def test_the_fetch_is_repeated_by_the_exporter_within_a_bound(self) -> None:
        clock = Clock()
        _, asked, _, _ = self.export(clock)
        self.assertEqual(asked, ["migratestore1.blob.core.windows.net"] * MAX_SEND_ATTEMPTS)
        # The wait before the status read, then the waits between the fetches.
        self.assertEqual(clock.slept, [3, 0.3, 0.6, 1.2])

    def test_a_fetch_that_answers_at_last_is_read(self) -> None:
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        storage = FakeStorage(
            requests.ConnectionError(FILE_URL), answer(503), csv_file(*ROWS), csv_file()
        )
        with self.assertNoLogs(level="WARNING"):
            found = exporter(arm, storage).export(SITE)
        assert found is not None
        self.assertEqual(len(found.flows), 3)
        self.assertEqual([call["url"] for call in storage.calls], [FILE_URL] * 3)

    def test_a_status_read_is_repeated_and_the_export_is_asked_once(self) -> None:
        down = requests.ConnectionError(STATUS_URL)
        arm = ExportArm([accepted()], [down, answer(503), succeeded()], three_machines())
        found = exporter(arm, FakeStorage(csv_file(*ROWS))).export(SITE)
        self.assertIsNotNone(found)
        self.assertEqual((len(arm.exported()), len(arm.polled())), (1, 3))
        # Sent again, the request that starts an export would start another.
        arm = ExportArm([requests.ConnectionError(SITE)], [], three_machines())
        with self.assertLogs(level="WARNING") as logs:
            self.assertIsNone(exporter(arm, FakeStorage()).export(SITE))
        self.assertEqual(len(arm.exported()), 1)
        self.assertNotIn(SUBSCRIPTION, printed(logs.records))
        arm = ExportArm([answer(503)], [], three_machines())
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(exporter(arm, FakeStorage()).export(SITE))
        self.assertEqual(len(arm.exported()), 1)


class TestTheSubscriptionIsNeverLogged(RealSessionsCase):
    """Resource Manager's addresses hold the subscription ID."""

    def assert_private(self, text: str) -> None:
        for never in (SUBSCRIPTION, OTHER_SUBSCRIPTION, GROUP, "/subscriptions/", "Retrying"):
            self.assertNotIn(never, text, never)

    def test_resource_manager_that_cannot_be_reached(self) -> None:
        source = self.created(dependencies_too=False)
        with unreachable() as asked:
            with (
                self.assertLogs(level="DEBUG") as logs,
                self.assertLogs("urllib3", "DEBUG") as wire,
            ):
                with self.assertRaises(APIError) as raised:
                    source.fetch_resource_tree()
        # Alone it is the inventory: its first listing is read, repeated here.
        self.assertEqual(asked, ["management.azure.com"] * MAX_SEND_ATTEMPTS)
        logged = printed(logs.records)
        self.assertIn("listing failed: ConnectionError", logged)
        self.assert_private(logged)
        # Nor does urllib3's own logger, at any level, and it warns of nothing.
        self.assertTrue(wire.records)
        self.assert_private(printed(wire.records))
        self.assertEqual([r.levelname for r in wire.records if r.levelno >= logging.WARNING], [])
        # Nor does the error, as the run prints it with its causes.
        self.assert_private(chain(raised.exception))
        self.assertIn("listing failed: ConnectionError", str(raised.exception))

    def test_the_failure_carries_no_cause_that_names_the_address(self) -> None:
        arm = MagicMock()
        arm.request.side_effect = requests.ConnectionError(
            f"Max retries exceeded with url: /subscriptions/{SUBSCRIPTION}/providers/x"
        )
        log = logging.getLogger(CONNECTOR_LOGGER)
        paged = PagedReader(
            arm, ARM_BASE_URL, lambda: "t", log, "AzureMigrate", private_addresses=True
        )
        with patch("time.sleep"), self.assertLogs(CONNECTOR_LOGGER, "ERROR") as logs:
            with self.assertRaises(APIError) as raised:
                AzureMigrateReader(paged, SUBSCRIPTION, None).read()
        self.assertEqual(arm.request.call_count, MAX_SEND_ATTEMPTS)
        error = raised.exception
        self.assertIsNone(error.__cause__)
        self.assertTrue(error.__suppress_context__)
        self.assert_private(chain(error))
        self.assert_private(printed(logs.records))
        try:
            raise APIError(f"VMware Fetch Failed: {error}") from error
        except APIError as outer:
            # As the tree runner logs what a source raised, with ``exc_info``.
            with self.assertLogs("test.runner", "ERROR") as run:
                logging.getLogger("test.runner").error("read failed: %s", outer, exc_info=True)
        self.assert_private(printed(run.records))
        self.assertIn("Traceback", printed(run.records))

    def test_a_sign_in_that_fails_is_named_by_its_kind(self) -> None:
        def token() -> str:
            raise RuntimeError(f"tenant {OTHER_SUBSCRIPTION} refused the identity")

        log = logging.getLogger(CONNECTOR_LOGGER)
        paged = PagedReader(
            MagicMock(), ARM_BASE_URL, token, log, "AzureMigrate", private_addresses=True
        )
        with self.assertLogs(CONNECTOR_LOGGER, "ERROR") as logs:
            with self.assertRaises(SignInError) as raised:
                AzureMigrateReader(paged, SUBSCRIPTION, None).read()
        self.assertIn("could not sign in", printed(logs.records))
        self.assertIn("RuntimeError", printed(logs.records))
        self.assert_private(printed(logs.records))
        self.assertIsNone(raised.exception.__cause__)
        self.assert_private(chain(raised.exception))

    def test_a_resource_of_another_subscription_is_not_named(self) -> None:
        other = SITE.replace(SUBSCRIPTION, OTHER_SUBSCRIPTION)
        for site in (other, f"{SITE} b", f"{SITE}\n"):
            with self.subTest(site=site):
                routes = arm_routes()
                routes[f"{PROVIDER}/vmwareSites"] = listing(
                    {"id": site, "name": "site1", "properties": {}}
                )
                arm = FakeArm(routes)
                with self.assertLogs(level="DEBUG") as logs:
                    with contextlib.suppress(APIError):
                        reader(arm).read()
                self.assertIn("not one of its own in the subscription read", printed(logs.records))
                self.assert_private(printed(logs.records))
                # And nothing is asked under it.
                self.assertFalse([path for path in arm.paths() if path.endswith("/machines")])

    def test_entra_which_has_no_such_address_says_what_failed_as_before(self) -> None:
        session = MagicMock()
        session.request.side_effect = requests.ConnectionError("graph is down")
        log = logging.getLogger("test.entra")
        paged = PagedReader(session, "https://graph.microsoft.com", lambda: "t", log)
        with self.assertLogs("test.entra", "ERROR") as logs:
            with self.assertRaises(APIError) as raised:
                paged.listing("/v1.0/users", "users")
        # Sent once on a session whose own retries stand, with the cause kept.
        self.assertEqual(session.request.call_count, 1)
        self.assertIn("graph is down", printed(logs.records))
        self.assertIsInstance(raised.exception.__cause__, requests.ConnectionError)


class TestWhereAnOperationIsRead(unittest.TestCase):
    """Resource Manager's rule ("Track asynchronous Azure
    operations"): ``Azure-AsyncOperation`` when the answer has it, ``Location``
    only when it has not."""

    RESULT = f"{ARM_BASE_URL}{SITE}/operationResults/op-1?api-version={API_VERSION}"

    def run_export(
        self, headers: Dict[str, str], statuses: List[Any], routes: Optional[Dict[str, Any]] = None
    ) -> Tuple[Any, ExportArm]:
        arm = ExportArm([answer(202, None, headers)], statuses, routes or three_machines())
        found = exporter(arm, FakeStorage(csv_file(*ROWS))).export(SITE)
        return found, arm

    def test_an_answer_with_the_operation_header_alone_is_polled_there(self) -> None:
        found, arm = self.run_export(
            {"Azure-AsyncOperation": STATUS_URL, "Retry-After": "1"},
            [{"status": "InProgress"}, succeeded()],
        )
        assert found is not None
        self.assertEqual(len(found.flows), 3)
        self.assertEqual([call["url"] for call in arm.polled()], [STATUS_URL] * 2)
        # The header carries its own API version.
        self.assertIsNone(arm.polled()[0]["params"])

    def test_with_both_the_operation_is_polled_and_the_result_read_at_location(self) -> None:
        routes = three_machines()
        routes[f"{SITE}/operationResults/op-1"] = succeeded()
        found, arm = self.run_export(
            {"Azure-AsyncOperation": STATUS_URL, "Location": self.RESULT},
            [{"status": "InProgress"}, {"status": "Succeeded"}],
            routes,
        )
        assert found is not None
        self.assertEqual(len(found.flows), 3)
        asked = [call["url"] for call in arm.sent("GET") if "/operation" in call["url"]]
        self.assertEqual(asked, [STATUS_URL, STATUS_URL, self.RESULT])

    def test_with_both_a_status_that_names_the_file_is_enough(self) -> None:
        found, arm = self.run_export(
            {"Azure-AsyncOperation": STATUS_URL, "Location": self.RESULT}, [succeeded()]
        )
        self.assertIsNotNone(found)
        self.assertEqual([call["url"] for call in arm.polled()], [STATUS_URL])

    def test_a_result_that_names_no_file_is_read_once_and_no_more(self) -> None:
        routes = three_machines()
        routes[f"{SITE}/operationResults/op-1"] = {"status": "Succeeded"}
        with self.assertLogs(level="WARNING") as logs:
            found, arm = self.run_export(
                {"Azure-AsyncOperation": STATUS_URL, "Location": self.RESULT},
                [{"status": "Succeeded"}],
                routes,
            )
        self.assertIsNone(found)
        self.assertIn("named no file", printed(logs.records))
        self.assertEqual(len([c for c in arm.sent("GET") if "/operation" in c["url"]]), 2)

    def test_either_header_must_be_resource_managers_in_the_subscription(self) -> None:
        elsewhere = (
            "https://evil.example.com/subscriptions/x",
            STATUS_URL.replace(SUBSCRIPTION, OTHER_SUBSCRIPTION),
            STATUS_URL.replace("https://", "http://"),
        )
        for header in ("Azure-AsyncOperation", "Location"):
            for address in elsewhere:
                with self.subTest(header=header, address=address):
                    headers = {"Azure-AsyncOperation": STATUS_URL, header: address}
                    with self.assertLogs(level="WARNING") as logs:
                        found, arm = self.run_export(headers, [succeeded()])
                    self.assertIsNone(found)
                    self.assertEqual(arm.polled(), [])
                    self.assertNotIn(OTHER_SUBSCRIPTION, printed(logs.records))
                    self.assertNotIn("evil.example.com", printed(logs.records))

    def test_location_alone_is_polled_as_before(self) -> None:
        found, arm = self.run_export({"Location": STATUS_URL}, [answer(202), succeeded()])
        self.assertIsNotNone(found)
        self.assertEqual([call["url"] for call in arm.polled()], [STATUS_URL] * 2)


class TestAnIdentifierIsTheWholeText(unittest.TestCase):
    """A pattern that ends in ``$`` admits a line break after it."""

    def test_a_subscription_or_a_group_with_a_line_break_is_refused(self) -> None:
        paged = MagicMock(spec=PagedReader)
        for subscription, group in ((f"{SUBSCRIPTION}\n", None), (SUBSCRIPTION, f"{GROUP}\n")):
            with self.subTest(subscription=subscription, group=group):
                with self.assertRaises(ValueError):
                    AzureMigrateReader(paged, subscription, group)
        with self.assertRaises(ValueError):
            DependencyExporter(MagicMock(), MagicMock(), lambda: "t", f"{SUBSCRIPTION}\n")

    def test_a_site_or_an_operation_with_a_line_break_is_not_asked(self) -> None:
        arm = ExportArm([accepted()], [succeeded()], three_machines())
        with self.assertLogs(level="WARNING") as logs:
            self.assertIsNone(exporter(arm, FakeStorage()).export(f"{SITE}\n"))
        self.assertEqual(arm.calls, [])
        self.assertIn("outside the subscription read", printed(logs.records))
        # The operation the answer names by its ID, when no header names it.
        arm = ExportArm([answer(202, {"id": f"{OPERATION}\n"})], [succeeded()], three_machines())
        with self.assertLogs(level="WARNING"):
            self.assertIsNone(exporter(arm, FakeStorage()).export(SITE))
        self.assertEqual(arm.polled(), [])

    def test_a_storage_host_with_a_line_break_is_no_storage_host(self) -> None:
        asking = exporter(ExportArm(), FakeStorage())
        pattern = asking._storage_host  # pyright: ignore[reportPrivateUsage]
        self.assertIsNotNone(pattern.fullmatch("migratestore1.blob.core.windows.net"))
        self.assertIsNone(pattern.fullmatch("migratestore1.blob.core.windows.net\n"))

    def test_an_instance_uuid_or_a_port_with_a_line_break_is_none(self) -> None:
        from ardoq_sync.connectors.azure_migrate_vmware import instance_key

        uuid = "5004a1b2-c3d4-e5f6-a7b8-c9d0e1f2a3b4"
        self.assertEqual(instance_key(f" {uuid.upper()} "), uuid)
        self.assertIsNone(instance_key(f"{uuid}\nx"))
        self.assertIsNone(instance_key(f"x{uuid}"))


if __name__ == "__main__":
    unittest.main()
