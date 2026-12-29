"""The bounded query of BigQuery (ADR 0087): what is asked, what counts as an
answer, and that a refusal's text is repeated nowhere."""

import unittest
import uuid
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

import requests
from _flow_log_clouds import (
    PROJECT,
    BigQuery,
    GoogleCredential,
    bigquery_answer,
    bigquery_refusal,
)
from _testsupport import FakeResponse

from ardoq_sync.utils import bigquery
from ardoq_sync.utils.bigquery import (
    BIGQUERY_SCOPE,
    MAX_BYTES_BILLED,
    MAX_WAIT_SECONDS,
    BigQueryClient,
    BigQueryError,
    QueryRows,
    QueryTimedOut,
    SignInFailed,
)

QUERY = "SELECT a FROM t WHERE h < @hours"


class TestTheClient(unittest.TestCase):
    def ask(self, answer: Any, wait: int = 60, credential: Any = None) -> QueryRows:
        self.session = BigQuery({"logs": answer})
        self.credential = credential or GoogleCredential()
        client = BigQueryClient(PROJECT, self.credential, self.session)
        with patch.object(bigquery, "google_transport"):
            return client.query(QUERY, ("other-project", "logs"), {"hours": 24}, 11, wait)

    def failure(self, answer: Any, credential: Any = None) -> BigQueryError:
        with (
            self.assertLogs(bigquery.__name__, "WARNING") as logs,
            self.assertRaises(BigQueryError) as raised,
        ):
            self.ask(answer, credential=credential)
        self.assertNotIn("SECRET", "".join(logs.output) + str(raised.exception))
        return raised.exception

    def test_the_dataset_and_the_numbers_are_fields_and_the_text_is_fixed(self) -> None:
        self.ask(bigquery_answer([]))
        (url,), (body,), (sent,) = self.session.urls, self.session.bodies, self.session.sent
        sent_id = body["requestId"]
        self.assertEqual(
            url, f"https://bigquery.googleapis.com/bigquery/v2/projects/{PROJECT}/queries"
        )
        self.assertEqual(str(uuid.UUID(body.pop("requestId"))), sent_id)
        self.assertEqual(
            body,
            {
                "query": QUERY,
                "useLegacySql": False,
                "defaultDataset": {"projectId": "other-project", "datasetId": "logs"},
                "parameterMode": "NAMED",
                "queryParameters": [
                    {
                        "name": "hours",
                        "parameterType": {"type": "INT64"},
                        "parameterValue": {"value": "24"},
                    }
                ],
                "maxResults": 11,
                "timeoutMs": 60000,
                "jobTimeoutMs": "60000",
                "maximumBytesBilled": str(MAX_BYTES_BILLED),
            },
        )
        self.assertEqual(sent["headers"]["Authorization"], "Bearer tok")
        self.assertEqual(sent["timeout"], (10, 90))
        self.assertIs(sent["allow_redirects"], False)
        self.assertEqual(self.credential.scopes, [BIGQUERY_SCOPE])

    def test_the_time_a_query_may_take_is_bounded(self) -> None:
        for asked, sent in ((0, 1), (MAX_WAIT_SECONDS + 1, MAX_WAIT_SECONDS)):
            with self.subTest(asked=asked):
                self.ask(bigquery_answer([]), wait=asked)
                self.assertEqual(self.session.bodies[0]["timeoutMs"], sent * 1000)

    def test_an_answer_is_its_rows_and_says_whether_there_are_more(self) -> None:
        answer = self.ask(bigquery_answer([{"a": "1", "b": None}, {"a": "2", "b": "x"}]))
        self.assertEqual(answer, QueryRows(({"a": "1"}, {"a": "2", "b": "x"}), more=False))
        self.assertTrue(self.ask(bigquery_answer([{"a": "1"}], pageToken="next")).more)
        self.assertEqual(self.ask({"jobComplete": True}), QueryRows((), more=False))

    def test_a_row_that_does_not_fit_the_schema_is_no_answer(self) -> None:
        for rows in ([{"f": [{"v": "1"}, {"v": "2"}]}], [{"f": None}], ["x"]):
            answer: Dict[str, Any] = {**bigquery_answer([{"a": "1"}]), "rows": rows}
            with self.subTest(rows=rows), self.assertRaises(BigQueryError):
                self.ask(answer)

    def test_an_answer_that_is_none_is_a_failure(self) -> None:
        with self.assertRaises(BigQueryError):
            self.ask([])
        with (
            patch.object(FakeResponse, "json", side_effect=ValueError),
            self.assertRaises(BigQueryError),
        ):
            self.ask({})

    def test_a_refusal_gives_its_status_and_the_service_s_own_code(self) -> None:
        error = self.failure(bigquery_refusal(403, "accessDenied"))
        self.assertEqual((error.status, error.reason), ("403", "accessDenied"))
        bodies: Tuple[Any, ...] = (
            {},
            {"error": {"errors": []}},
            {"error": {"errors": [{"reason": 1}]}},
            [],
        )
        for body in bodies:
            refused = requests.HTTPError("x", response=FakeResponse(400, body))
            with self.subTest(body=body):
                error = self.failure(refused)
                self.assertEqual((error.status, error.reason), ("400", ""))
        with patch.object(FakeResponse, "json", side_effect=ValueError):
            self.assertEqual(self.failure(bigquery_refusal(500)).reason, "")

    def test_no_response_at_all_has_no_status(self) -> None:
        error = self.failure(requests.ConnectionError("SECRET"))
        self.assertEqual((error.status, error.reason), ("N/A", ""))

    def test_a_query_that_is_not_finished_is_cancelled_where_it_runs(self) -> None:
        cases: Tuple[Tuple[Optional[Dict[str, str]], List[Tuple[str, Dict[str, str]]]], ...] = (
            ({"jobId": "job_1-a", "location": "EU"}, [("job_1-a", {"location": "EU"})]),
            ({"jobId": "job_1"}, [("job_1", {})]),
            ({"jobId": "../datasets"}, []),
            ({}, []),
            (None, []),
        )
        for job, cancelled in cases:
            with self.subTest(job=job), self.assertRaises(QueryTimedOut):
                self.ask({"jobComplete": False, "jobReference": job})
            root = f"https://bigquery.googleapis.com/bigquery/v2/projects/{PROJECT}/jobs"
            self.assertEqual(
                self.session.cancelled,
                [(f"{root}/{name}/cancel", params) for name, params in cancelled],
            )

    def test_a_job_that_cannot_be_cancelled_changes_nothing(self) -> None:
        session = BigQuery({})
        client = BigQueryClient(PROJECT, GoogleCredential(), session)
        with (
            patch.object(session, "post", side_effect=requests.ConnectionError("SECRET")),
            self.assertLogs(bigquery.__name__, "WARNING") as logs,
        ):
            client._cancel({"jobId": "job"})
        self.assertNotIn("SECRET", "".join(logs.output))

    def test_without_a_token_nothing_is_asked(self) -> None:
        error = self.failure(bigquery_answer([]), GoogleCredential(ValueError("SECRET")))
        self.assertIsInstance(error, SignInFailed)
        self.assertEqual(self.session.bodies, [])
        for credential, transport in ((None, object()), (GoogleCredential(), None)):
            session: BigQuery = BigQuery({})
            client = BigQueryClient(PROJECT, credential, session)
            with (
                patch.object(bigquery, "google_transport", transport),
                self.assertNoLogs(bigquery.__name__, "ERROR"),
                self.assertRaisesRegex(SignInFailed, "No Google credential is available"),
            ):
                client.query(QUERY, (PROJECT, "logs"), {}, 1, 1)

    def test_one_sign_in_serves_every_query_and_is_bounded(self) -> None:
        session, credential = BigQuery({"logs": bigquery_answer([])}), GoogleCredential()
        client = BigQueryClient(PROJECT, credential, session)
        with (
            patch.object(bigquery, "google_transport") as transport,
            patch.object(credential, "refresh", wraps=credential.refresh) as refresh,
        ):
            for _ in range(2):
                client.query(QUERY, (PROJECT, "logs"), {}, 1, 1)
            (request,) = refresh.call_args.args
            request("https://token.example", method="POST")
        self.assertEqual(credential.signed_in, 1)
        transport.Request.return_value.assert_called_once_with(
            "https://token.example", method="POST", timeout=bigquery.SIGN_IN_SECONDS
        )
        ids = [body["requestId"] for body in session.bodies]
        self.assertEqual(len(set(ids)), 2)

    def test_the_session_is_closed_with_the_client(self) -> None:
        session = BigQuery({})
        logger: Optional[Any] = None
        BigQueryClient(PROJECT, None, session, logger).close()
        self.assertEqual(session.closed, 1)


if __name__ == "__main__":
    unittest.main()
