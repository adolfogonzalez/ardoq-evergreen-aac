"""The Log Analytics client two readers share (ADR 0080): what counts as an
answer, a part of one and a failure. What Microsoft Sentinel reads through it
is held in ``test_intel_sentinel.py``."""

import logging
import unittest
from typing import Any, Dict, Optional, Sequence
from unittest.mock import patch

import requests
from _connection_logs import CALLS, TELEMETRY, Credential, Workspaces, refused, table
from _testsupport import FakeResponse
from requests.exceptions import JSONDecodeError

from ardoq_sync.connectors.azure_connections import CALLS_QUERY
from ardoq_sync.utils import log_analytics
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.log_analytics import (
    CONNECT_TIMEOUT,
    HTTP_TIMEOUT,
    MAX_WAIT_SECONDS,
    LogAnalyticsClient,
    LogAnalyticsError,
    is_workspace_id,
)

ROW = ("caller", "db.example.com", "1433", "SQL", 4, 23)


class TestTheClient(unittest.TestCase):
    def client(self, answer: Any) -> LogAnalyticsClient:
        self.session = Workspaces({(TELEMETRY, CALLS): answer})
        return LogAnalyticsClient(TELEMETRY, Credential(), self.session)

    def ask(self, answer: Any, wait: Optional[int] = None) -> log_analytics.QueryAnswer:
        return self.client(answer).query(CALLS_QUERY, "PT24H", wait)

    def failure(self, answer: Any) -> LogAnalyticsError:
        with (
            self.assertLogs(log_analytics.__name__, "ERROR") as logs,
            self.assertRaises(LogAnalyticsError) as raised,
        ):
            self.ask(answer)
        self.assertEqual(len(logs.output), 1)
        return raised.exception

    def test_a_whole_answer_is_its_rows(self) -> None:
        answer = self.ask(table(CALLS, [ROW]))
        self.assertFalse(answer.partial)
        self.assertEqual(answer.rows[0]["TargetHost"], "db.example.com")
        self.assertEqual(self.session.bodies, [{"query": CALLS_QUERY, "timespan": "PT24H"}])
        self.assertNotIn("Prefer", self.session.headers_sent[0])

    def test_a_partial_answer_keeps_its_rows_and_says_so(self) -> None:
        answer = self.ask(table(CALLS, [ROW], partial=True))
        self.assertTrue(answer.partial)
        self.assertEqual(len(answer.rows), 1)

    def test_an_error_beside_a_table_that_is_no_partial_result_is_a_failure(self) -> None:
        for code in ("InternalError", None):
            answer = table(CALLS, [ROW])
            answer["error"] = {"code": code}
            with self.subTest(code=code), self.assertRaises(LogAnalyticsError):
                self.ask(answer)

    def test_the_time_a_query_may_take_is_bounded(self) -> None:
        for asked, sent in ((120, 120), (0, 1), (MAX_WAIT_SECONDS + 1, MAX_WAIT_SECONDS)):
            with self.subTest(asked=asked):
                client = self.client(table(CALLS, []))
                with patch.object(self.session, "post", wraps=self.session.post) as post:
                    client.query(CALLS_QUERY, "PT24H", asked)
                self.assertEqual(self.session.headers_sent[0]["Prefer"], f"wait={sent}")
                # The answer that says the time ran out is waited for.
                self.assertEqual(
                    post.call_args.kwargs["timeout"], (CONNECT_TIMEOUT, sent + HTTP_TIMEOUT)
                )

    def test_a_refusal_gives_its_status_and_not_its_text(self) -> None:
        for status in (400, 403, 404, 504):
            with self.subTest(status=status):
                error = self.failure(refused(status))
                self.assertEqual(error.status, str(status))
                self.assertNotIn("SECRET", str(error))
        self.assertEqual(self.failure(requests.ConnectTimeout("x")).status, "N/A")

    def test_an_empty_answer_is_one_and_no_time_out(self) -> None:
        session = Workspaces()
        with (
            patch.object(session, "post", return_value=FakeResponse(204, ValueError("empty"))),
            self.assertRaises(LogAnalyticsError) as raised,
        ):
            LogAnalyticsClient(TELEMETRY, Credential(), session).query("q", "P1D")
        self.assertEqual(raised.exception.status, "204")

    def test_an_answer_of_no_shape_the_api_has_is_a_failure_without_a_status(self) -> None:
        answers: Sequence[object] = (
            [],
            {},
            {"tables": [1]},
            ValueError("x"),
            JSONDecodeError("x", "", 0),
        )
        for answer in answers:
            session = Workspaces()
            with (
                self.subTest(answer=answer),
                patch.object(session, "post", return_value=FakeResponse(payload=answer)),
                self.assertRaises(LogAnalyticsError) as raised,
            ):
                LogAnalyticsClient(TELEMETRY, Credential(), session).query("q", "P1D")
            self.assertEqual(raised.exception.status, "")

    def test_a_table_of_no_shape_the_api_has_is_a_failure_and_a_row_of_none_is_left_out(
        self,
    ) -> None:
        columns = [{"name": "Port", "type": "int"}]
        tables: Sequence[Dict[str, object]] = (
            {"columns": "Port", "rows": []},
            {"columns": ["Port"], "rows": []},
            {"columns": [{"name": 1}], "rows": []},
            {"columns": columns, "rows": "x"},
        )
        for wrong in tables:
            with self.subTest(wrong=wrong), self.assertRaises(LogAnalyticsError):
                self.ask({"tables": [wrong]})
        answer = self.ask({"tables": [{"columns": columns, "rows": [[443], 7, [1, 2], []]}]})
        self.assertEqual(answer.rows, ({"Port": 443},))
        for error in ({"error": "x", "tables": [{"columns": columns}]}, {"tables": "x"}):
            with self.subTest(error=error), self.assertRaises(LogAnalyticsError):
                self.ask(error)
        with self.assertRaisesRegex(LogAnalyticsError, "partial result"):
            self.ask({"error": {"code": "PartialError"}, "tables": []})

    def test_a_logger_it_is_given_is_the_one_it_uses(self) -> None:
        with self.assertLogs("of.its.owner", "ERROR"), self.assertRaises(LogAnalyticsError):
            session = Workspaces({(TELEMETRY, CALLS): refused(403)})
            LogAnalyticsClient(
                TELEMETRY, Credential(), session, logging.getLogger("of.its.owner")
            ).query(CALLS_QUERY, "PT24H")

    def test_only_a_guid_reaches_an_address(self) -> None:
        self.assertTrue(is_workspace_id(TELEMETRY))
        for text in ("", "x", TELEMETRY + "/../x", TELEMETRY + "\n", None, 7):
            with self.subTest(text=text):
                self.assertFalse(is_workspace_id(text))
        with self.assertRaises(ValidationError):
            LogAnalyticsClient("workspace' or 1==1", Credential())

    def test_it_closes_what_it_made_and_leaves_what_it_was_given(self) -> None:
        credential, session = Credential(), Workspaces()
        LogAnalyticsClient(TELEMETRY, credential, session).close(credential=False)
        self.assertEqual((credential.closed, session.closed), (0, 0))
        with patch.object(log_analytics, "create_session_with_retries", return_value=session):
            LogAnalyticsClient(TELEMETRY, credential).close()
        self.assertEqual((credential.closed, session.closed), (1, 1))


if __name__ == "__main__":
    unittest.main()
