"""The Ardoq reports reader: three GET requests, whole reads or none (ADR 0031)."""

import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock

import requests
from _fake_ardoq import BASE_URL, FakeArdoq, fake_session

from ardoq_sync.sync import ardoq_reports
from ardoq_sync.sync.ardoq_reports import (
    MAX_REPORT_PAGES,
    ArdoqReportError,
    ArdoqReports,
    ReportRun,
)
from ardoq_sync.utils.exceptions import APIError

COLUMNS = [("name", "Name"), ("drift_status", "Drift Status")]


class Transport:
    """An environment's client as the reader sees it."""

    def __init__(self, session: requests.Session, base_url: str = BASE_URL) -> None:
        self.base_url = base_url
        self.headers: Dict[str, str] = {"Authorization": "Bearer test-token"}
        self.session = session


def response(status: int, payload: Any) -> MagicMock:
    answer = MagicMock()
    answer.status_code = status
    if isinstance(payload, Exception):
        answer.json.side_effect = payload
    else:
        answer.json.return_value = payload
    return answer


class Scripted:
    """A reader over a session that answers each GET from a script."""

    def __init__(self, *answers: Any) -> None:
        self.session = MagicMock()
        self.session.get.side_effect = list(answers)
        self.reports = ArdoqReports(Transport(self.session))

    def urls(self) -> List[str]:
        return [call.args[0] for call in self.session.get.call_args_list]


class ReportsAgainstTheFakeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeArdoq()
        self.server.read_only = True
        self.server.report_page_size = 2
        self.reports = ArdoqReports(Transport(fake_session(self.server)))

    def test_a_list_spread_over_pages_returns_each_report_once(self) -> None:
        ids = [self.server.add_report(f"Report {n}", COLUMNS) for n in range(5)]
        listed = self.reports.list_reports()
        self.assertEqual([report["_id"] for report in listed], ids)
        self.assertNotIn("rows", listed[0])
        self.assertEqual(listed[0]["columns"][1], {"key": "drift_status", "label": "Drift Status"})

    def test_a_list_by_name_returns_the_reports_of_that_name(self) -> None:
        self.server.add_report("Drifted nodes", COLUMNS)
        wanted = self.server.add_report("Untagged records", COLUMNS)
        self.assertEqual(
            [report["_id"] for report in self.reports.list_reports("Untagged records")], [wanted]
        )
        self.assertEqual(self.reports.list_reports("No such report"), [])

    def test_one_definition_is_read_by_its_id(self) -> None:
        report_id = self.server.add_report("Drifted nodes", COLUMNS)
        definition = self.reports.get_report(report_id)
        self.assertEqual(definition["name"], "Drifted nodes")
        self.assertEqual(
            [column["key"] for column in definition["columns"]], ["name", "drift_status"]
        )

    def test_a_run_returns_every_row_under_stable_column_keys(self) -> None:
        rows = [{"name": f"node-{n}", "drift_status": "Phantom"} for n in range(5)]
        rows.append({"name": "node-without-status"})
        report_id = self.server.add_report("Drifted nodes", COLUMNS, rows)
        run = self.reports.run_report(report_id)
        self.assertIsInstance(run, ReportRun)
        self.assertEqual(run.rows, rows)
        self.assertEqual([column["key"] for column in run.columns], ["name", "drift_status"])

    def test_later_pages_keep_column_keys_when_a_next_link_drops_them(self) -> None:
        self.server.report_link_drops = {"keyFormat"}
        rows = [{"name": f"node-{n}", "drift_status": "Phantom"} for n in range(5)]
        report_id = self.server.add_report("Drifted nodes", COLUMNS, rows)
        self.assertEqual(self.reports.run_report(report_id).rows, rows)

    def test_later_pages_keep_the_name_filter_when_a_next_link_drops_it(self) -> None:
        self.server.report_link_drops = {"name"}
        wanted = [self.server.add_report("Drifted nodes", COLUMNS) for _ in range(3)]
        self.server.add_report("Untagged records", COLUMNS)
        listed = self.reports.list_reports("Drifted nodes")
        self.assertEqual([report["_id"] for report in listed], wanted)

    def test_a_report_without_rows_runs_to_nothing(self) -> None:
        report_id = self.server.add_report("Empty", COLUMNS)
        self.assertEqual(self.reports.run_report(report_id).rows, [])

    def test_only_get_requests_are_sent(self) -> None:
        report_id = self.server.add_report("Drifted nodes", COLUMNS, [{"name": "a"}] * 5)
        self.reports.list_reports()
        self.reports.get_report(report_id)
        self.reports.run_report(report_id)
        self.assertTrue(self.server.request_log)
        self.assertEqual({method for method, _ in self.server.request_log}, {"GET"})

    def test_an_unknown_report_fails_the_read(self) -> None:
        for read in (self.reports.get_report, self.reports.run_report):
            with self.subTest(read=read.__name__), self.assertRaises(ArdoqReportError):
                read("no-such-report")


class WholeReadsOrNoneTest(unittest.TestCase):
    def page(self, values: Any, next_href: Optional[str] = None) -> MagicMock:
        links = {"next": {"href": next_href}} if next_href else {}
        return response(200, {"values": values, "_links": links})

    def cases(self, path: str) -> List[Tuple[str, List[Any]]]:
        first = self.page([{"_id": "r1", "name": "One"}], "/api/v2/reports?offset=1")
        return [
            ("a next link on another host", [self.page([], "https://evil.example/api/v2/reports")]),
            ("a next link on another scheme", [self.page([], "http://ardoq.test/api/v2/reports")]),
            ("a status other than 200", [first, response(500, {"message": "down"})]),
            ("a redirect", [response(302, {})]),
            ("a body without values", [first, response(200, {"items": []})]),
            ("values that are no list", [response(200, {"values": {"_id": "r1"}})]),
            ("a value that is no object", [response(200, {"values": ["r1"]})]),
            ("a body that is no object", [response(200, ["r1"])]),
            ("a body that is not JSON", [response(200, ValueError("no JSON"))]),
            ("a network error", [requests.ConnectionError("refused")]),
            ("a next link that does not advance", [self.page([], path)]),
            ("a next link that is not a URL", [self.page([], "https://[bad/next")]),
        ]

    def test_a_list_that_cannot_be_read_whole_raises_and_returns_nothing(self) -> None:
        for name, answers in self.cases("/api/v2/reports"):
            with self.subTest(name):
                scripted = Scripted(*answers)
                with self.assertRaises(ArdoqReportError):
                    scripted.reports.list_reports()

    def test_a_run_that_cannot_be_read_whole_raises_and_returns_nothing(self) -> None:
        for name, answers in self.cases("/api/v2/reports/r1/run/objects"):
            with self.subTest(name):
                scripted = Scripted(*answers)
                with self.assertRaises(ArdoqReportError):
                    scripted.reports.run_report("r1")

    def test_the_page_limit_fails_the_read(self) -> None:
        answers = [
            self.page([{"_id": f"r{n}"}], f"/api/v2/reports?offset={n + 1}")
            for n in range(MAX_REPORT_PAGES + 1)
        ]
        scripted = Scripted(*answers)
        with self.assertRaisesRegex(ArdoqReportError, "Pagination limit"):
            scripted.reports.list_reports()
        self.assertEqual(len(scripted.urls()), MAX_REPORT_PAGES)

    def test_exactly_the_page_limit_is_read_whole(self) -> None:
        answers = [
            self.page([{"_id": f"r{n}"}], f"/api/v2/reports?offset={n + 1}")
            for n in range(MAX_REPORT_PAGES - 1)
        ] + [self.page([{"_id": "last"}])]
        self.assertEqual(len(Scripted(*answers).reports.list_reports()), MAX_REPORT_PAGES)

    def test_no_page_is_requested_once_the_caller_gives_a_reason_to_stop(self) -> None:
        reasons = iter(["", "out of time"])
        session = MagicMock()
        session.get.side_effect = [
            self.page([{"_id": "r1"}], "/api/v2/reports?offset=1"),
            self.page([{"_id": "r2"}]),
        ]
        reports = ArdoqReports(Transport(session), lambda: next(reasons))
        with self.assertRaisesRegex(ArdoqReportError, "not read whole: out of time"):
            reports.list_reports()
        self.assertEqual(session.get.call_count, 1)

    def test_the_error_is_an_api_error_and_names_no_url(self) -> None:
        scripted = Scripted(requests.ConnectionError("https://ardoq.test/api?token=abc"))
        with self.assertRaises(APIError) as raised:
            scripted.reports.list_reports()
        self.assertNotIn("token", str(raised.exception))

    def test_a_definition_without_a_name_is_refused(self) -> None:
        with self.assertRaises(ArdoqReportError):
            Scripted(response(200, {"_id": "r1"})).reports.get_report("r1")

    def test_requests_carry_the_headers_a_timeout_and_no_redirects(self) -> None:
        scripted = Scripted(self.page([]), self.page([]))
        scripted.reports.list_reports("Drifted nodes")
        scripted.reports.run_report("r1")
        listing, run = scripted.session.get.call_args_list
        self.assertEqual(listing.args[0], f"{BASE_URL}/api/v2/reports")
        self.assertEqual(listing.kwargs["params"], {"name": "Drifted nodes"})
        self.assertEqual(run.args[0], f"{BASE_URL}/api/v2/reports/r1/run/objects")
        self.assertEqual(run.kwargs["params"], {"keyFormat": "key"})
        for call in (listing, run):
            self.assertEqual(call.kwargs["headers"], {"Authorization": "Bearer test-token"})
            self.assertEqual(call.kwargs["timeout"], ardoq_reports.REPORT_TIMEOUT_SECONDS)
            self.assertIs(call.kwargs["allow_redirects"], False)

    def test_a_next_link_carries_its_own_query(self) -> None:
        scripted = Scripted(
            self.page([{"_id": "a"}], "/api/v2/reports/r1/run/objects?offset=1&keyFormat=key"),
            self.page([{"_id": "b"}]),
        )
        self.assertEqual(len(scripted.reports.run_report("r1").rows), 2)
        second = scripted.session.get.call_args_list[1]
        self.assertIsNone(second.kwargs["params"])
        self.assertTrue(second.args[0].endswith("offset=1&keyFormat=key"))

    def test_a_next_link_without_the_key_format_is_sent_with_it(self) -> None:
        scripted = Scripted(
            self.page([{"_id": "a"}], "/api/v2/reports/r1/run/objects?offset=1"),
            self.page([{"_id": "b"}]),
        )
        scripted.reports.run_report("r1")
        second = scripted.session.get.call_args_list[1]
        self.assertEqual(second.kwargs["params"], {"keyFormat": "key"})
        self.assertTrue(second.args[0].endswith("offset=1"))


class UnsafeInputTest(unittest.TestCase):
    def test_an_unsafe_report_id_sends_no_request(self) -> None:
        unsafe: List[Any] = [
            "",
            " ",
            ".",
            "..",
            "a/b",
            "../workspaces",
            "r1?x=1",
            "r1#x",
            "r1%2F",
            "r 1",
            "a\\b",
            "x" * 257,
            None,
            7,
        ]
        for report_id in unsafe:
            for read in ("get_report", "run_report"):
                with self.subTest(report_id=report_id, read=read):
                    scripted = Scripted()
                    with self.assertRaises(ArdoqReportError):
                        getattr(scripted.reports, read)(report_id)
                    scripted.session.get.assert_not_called()

    def test_an_empty_or_oversized_name_sends_no_request(self) -> None:
        for name in ("", "  ", "n" * 256):
            with self.subTest(name=name[:4]):
                scripted = Scripted()
                with self.assertRaises(ArdoqReportError):
                    scripted.reports.list_reports(name)
                scripted.session.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
