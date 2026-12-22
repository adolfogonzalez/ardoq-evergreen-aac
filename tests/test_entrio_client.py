"""The Entrio client against the answers Entrio's documentation shows."""

import datetime as dt
import unittest
from typing import Any, List
from unittest.mock import patch

import requests
from _fake_entrio import API_KEY, BASE_URL, CLEAN_NAMES, TOKEN, VERSIONS, FakeEntrio, envelope
from _testsupport import FakeFlags, FakeResponse

from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.entrio import client as client_module
from ardoq_sync.entrio.client import (
    MAX_FILTER_VALUES,
    MAX_RESPONSE_BYTES,
    AnswerTooLarge,
    EntrioApiClient,
    load_api,
)
from ardoq_sync.sync.entrio_enrichment import build_entrio_enrichment
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.feature_flags import FF_FEATURE_ENTRIO_NAME_NORMALISATION


class ClientTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.entrio = FakeEntrio()
        self.client = EntrioApiClient(self.entrio, BASE_URL, API_KEY)


class TestSignIn(ClientTestCase):
    def test_signs_in_once_and_sends_the_key_and_the_token(self) -> None:
        self.client.clean_names()
        self.client.clean_names()
        self.assertEqual(self.entrio.sign_ins, 1)
        self.assertEqual(
            self.entrio.paths(), ["auth/getToken", "web_api/cleanNames", "web_api/cleanNames"]
        )

    def test_a_refused_token_is_replaced_once(self) -> None:
        self.entrio.queued.append(FakeResponse(status_code=401, payload={}))
        self.assertEqual(len(self.client.clean_names()), len(CLEAN_NAMES))
        self.assertEqual(self.entrio.sign_ins, 2)

    def test_a_sign_in_without_a_token_fails(self) -> None:
        session: Any = FakeEntrio()

        def no_token(url: str, **kwargs: Any) -> FakeResponse:
            return FakeResponse(payload={})

        session.get = no_token
        with self.assertRaisesRegex(APIError, "holds no token"):
            EntrioApiClient(session, BASE_URL, API_KEY).clean_names()

    def test_a_failure_never_repeats_the_key_or_the_token(self) -> None:
        error = requests.HTTPError(f"403 for {API_KEY} {TOKEN}")
        self.entrio.queued.append(FakeResponse(status_code=403, raise_for_status=error))
        with self.assertLogs("ardoq_sync.entrio.client", "WARNING") as logs:
            with self.assertRaises(APIError) as raised:
                self.client.clean_names()
        said = str(raised.exception) + "".join(logs.output)
        self.assertNotIn(API_KEY, said)
        self.assertNotIn(TOKEN, said)
        self.assertIsNone(raised.exception.__cause__)

    def test_the_base_url_must_be_https(self) -> None:
        with self.assertRaises(ConfigurationError):
            EntrioApiClient(self.entrio, "http://api.entrio.io", API_KEY)


class TestCleanNames(ClientTestCase):
    def test_the_whole_answer_is_asked_for_with_no_parameter(self) -> None:
        rows = self.client.clean_names()
        self.assertEqual(rows, CLEAN_NAMES)
        self.assertEqual(self.entrio.calls[-1][2]["json"], {})

    def test_a_filter_of_names_is_sent_as_documented(self) -> None:
        rows = self.client.clean_names(original_names=["Atlassian"])
        self.assertEqual({row["originalName"] for row in rows}, {"Atlassian"})
        self.assertEqual(self.entrio.calls[-1][2]["json"], {"originalNames": ["Atlassian"]})

    def test_names_entrio_does_not_hold_are_no_rows(self) -> None:
        self.assertEqual(self.client.clean_names(original_names=["Nobody Ltd"]), [])

    def test_one_filter_at_a_time_and_at_most_fifty_values(self) -> None:
        with self.assertRaises(APIError):
            self.client.clean_names(original_ids=["a"], original_names=["b"])
        with self.assertRaises(APIError):
            self.client.clean_names(original_ids=["x"] * (MAX_FILTER_VALUES + 1))

    def test_an_answer_of_another_shape_fails(self) -> None:
        shapes: List[Any] = [{"rows": []}, [1], "text"]
        for data in shapes:
            with self.subTest(data=data):
                self.entrio.queued.append(envelope(data))
                with self.assertRaises(APIError):
                    self.client.clean_names()

    def test_an_answer_without_data_is_a_failure_and_not_an_empty_one(self) -> None:
        # Read as empty, it would turn every matched name into one Entrio does not know.
        self.entrio.queued.append(FakeResponse(payload={"message": "something else"}))
        with self.assertRaisesRegex(APIError, "malformed"):
            self.client.clean_names()
        self.entrio.queued.append(FakeResponse(payload={"data": []}))
        self.assertEqual(self.client.clean_names(), [])


class TestOtherCalls(ClientTestCase):
    def test_ids_are_mapped_and_none_matching_is_no_row(self) -> None:
        self.entrio.org_ids["abc"] = "E-100"
        self.assertEqual(self.client.map_ids(["abc", "zzz"])[0]["entrioId"], "E-100")
        self.assertEqual(self.client.map_ids(["zzz"]), [])
        self.assertEqual(self.client.map_ids([]), [])

    def test_a_company_is_read_by_its_entrio_id(self) -> None:
        company = self.client.company("E-100")
        assert company is not None
        self.assertEqual(company["hqLocation"], "Sydney-Australia")
        self.assertIsNone(self.client.company("E-404"))

    def test_a_restricted_company_is_none(self) -> None:
        message = "Restricted Company/Product- Please Contact Entrio Sales"
        self.entrio.queued.append(envelope([], message))
        self.assertIsNone(self.client.company("E-100"))

    def test_alerts_are_asked_for_in_documented_dates(self) -> None:
        alerts = self.client.alerts(dt.date(2026, 12, 6), dt.date(2026, 12, 10))
        self.assertEqual(alerts[0]["alertType"], "Acquisitions")
        params = self.entrio.calls[-1][2]["params"]
        self.assertEqual(params["start_date"], "06-12-2026")
        self.assertEqual(params["end_date"], "10-12-2026")
        self.assertEqual(params["alert_types"], "0,1,2,8,10,11")

    def test_every_documented_type_but_the_people_one_can_be_asked_for(self) -> None:
        self.client.alerts(dt.date(2026, 12, 6), dt.date(2026, 12, 10), every_type=True)
        params = self.entrio.calls[-1][2]["params"]
        self.assertEqual(params["alert_types"], "0,1,2,5,7,8,9,10,11,12")

    def test_a_window_wider_than_five_days_is_refused(self) -> None:
        # Five days with both ends: the first to the fifth, never to the sixth.
        self.client.alerts(dt.date(2026, 12, 1), dt.date(2026, 12, 5))
        calls = len(self.entrio.calls)
        for end in (dt.date(2026, 12, 6), dt.date(2026, 12, 7), dt.date(2026, 11, 30)):
            with self.assertRaises(APIError):
                self.client.alerts(dt.date(2026, 12, 1), end)
        self.assertEqual(len(self.entrio.calls), calls)

    def test_no_alerts_is_an_empty_list_and_another_shape_fails(self) -> None:
        self.entrio.queued.append(FakeResponse(status_code=204))
        self.assertEqual(self.client.alerts(dt.date(2026, 12, 6), dt.date(2026, 12, 6)), [])
        self.entrio.queued.append(envelope({"total": 0}))
        with self.assertRaises(APIError):
            self.client.alerts(dt.date(2026, 12, 6), dt.date(2026, 12, 6))

    def test_a_catalogue_page_is_its_vendors(self) -> None:
        self.assertEqual(self.client.catalogue_page(1)[0]["entrioId"], "E-100")
        self.assertEqual(self.client.catalogue_page(2), [])
        self.entrio.queued.append(envelope({"total": 0}))
        with self.assertRaises(APIError):
            self.client.catalogue_page(1)


class TestVersions(ClientTestCase):
    def test_the_versions_are_the_rows_of_the_documented_answer(self) -> None:
        rows = self.client.versions()
        self.assertEqual(rows, VERSIONS)
        method, path, sent = self.entrio.calls[-1]
        self.assertEqual((method, path), ("GET", "web_api/getVersions"))
        self.assertFalse(sent.get("params"))

    def test_no_versions_is_an_empty_list_and_another_shape_fails(self) -> None:
        self.entrio.queued.append(envelope(None, "No data found.", 404))
        self.assertEqual(self.client.versions(), [])
        self.entrio.queued.append(envelope({"versions": []}))
        with self.assertRaises(APIError):
            self.client.versions()

    def test_only_the_notes_both_lists_of_the_page_agree_on_are_named(self) -> None:
        self.assertEqual(sorted(self.client.version_notes), ["1", "2", "3"])

    def test_a_note_is_kept_under_a_code_of_ascii_digits_only(self) -> None:
        # A superscript two and an Arabic-Indic three are digits to ``str.isdigit``.
        api = dict(load_api())
        api["versionNotes"] = {"12": "kept", "\u00b2": "no", "\u0663": "no", "1a": "no", "": "no"}
        with patch.object(client_module, "load_api", return_value=api):
            client = EntrioApiClient(FakeEntrio(), BASE_URL, API_KEY)
        self.assertEqual(client.version_notes, {"12": "kept"})


class TestBounds(ClientTestCase):
    def test_an_answer_of_more_rows_than_the_bound_is_too_large(self) -> None:
        with patch.object(client_module, "MAX_ANSWER_ROWS", len(CLEAN_NAMES) - 1):
            with self.assertRaises(AnswerTooLarge):
                self.client.clean_names()
        with patch.object(client_module, "MAX_ANSWER_ROWS", len(VERSIONS) - 1):
            with self.assertRaises(AnswerTooLarge):
                self.client.versions()

    def test_a_body_past_what_the_session_reads_is_too_large(self) -> None:
        self.entrio.whole_answer_too_large = True
        with self.assertRaisesRegex(AnswerTooLarge, str(MAX_RESPONSE_BYTES)):
            self.client.clean_names()
        self.assertEqual(len(self.client.clean_names(original_names=["Atlassian"])), 2)

    def test_the_session_the_engine_builds_reads_no_more_than_the_bound(self) -> None:
        with patch("ardoq_sync.sync.entrio_enrichment.create_session_with_retries") as build:
            settings = EngineSettings(
                entrio_base_url=BASE_URL, entrio_api_key=API_KEY, unity_catalog_catalog="arch"
            )
            built = build_entrio_enrichment(
                FakeFlags(**{FF_FEATURE_ENTRIO_NAME_NORMALISATION: True}),
                None,
                lambda: None,  # type: ignore[arg-type, return-value]
                settings,
            )
            assert built is not None
            built._client()
        self.assertEqual(build.call_args.kwargs["max_response_bytes"], 64 * 1024 * 1024)


class TestTheStandInHoldsTheDocumentedLimits(ClientTestCase):
    """A caller that passes these tests has kept to what Entrio's pages state."""

    def ask(self, method: str, path: str, **sent: Any) -> requests.Response:
        self.client.clean_names()  # signed in
        headers = {"x-api-key": API_KEY, "Authorization": f"Bearer {TOKEN}"}
        send = self.entrio.post if method == "POST" else self.entrio.get
        return send(f"{BASE_URL}/{path}", headers=headers, timeout=5, allow_redirects=False, **sent)

    def test_more_than_fifty_values_in_a_filter_are_refused(self) -> None:
        many = [f"id-{n}" for n in range(MAX_FILTER_VALUES + 1)]
        for path, body in (
            ("web_api/cleanNames", {"originalIDs": many}),
            ("web_api/cleanNames", {"originalNames": many}),
            ("web_api/MapIds", {"orgIds": many}),
        ):
            with self.subTest(path=path, filter=next(iter(body))):
                self.assertEqual(self.ask("POST", path, json=body).status_code, 400)
        self.assertNotEqual(
            self.ask("POST", "web_api/MapIds", json={"orgIds": many[:-1]}).status_code, 400
        )

    def test_two_filters_at_once_are_refused(self) -> None:
        body = {"originalIDs": ["a"], "originalNames": ["Atlassian"]}
        self.assertEqual(self.ask("POST", "web_api/cleanNames", json=body).status_code, 400)

    def test_a_window_of_six_days_with_both_ends_is_refused(self) -> None:
        def window(end: str) -> int:
            params = {"start_date": "01-12-2026", "end_date": end, "alert_types": "0"}
            return self.ask("GET", "web_api/alerts/GetAlerts", params=params).status_code

        self.assertEqual(window("05-12-2026"), 200)
        self.assertEqual(window("06-12-2026"), 400)
        self.assertEqual(window("30-11-2026"), 400)

    def test_a_page_of_more_than_a_hundred_is_refused(self) -> None:
        def page(limit: int) -> int:
            params = {"page": 1, "limit": limit}
            return self.ask("GET", "web_api/getAllMyOrgCatalog", params=params).status_code

        self.assertEqual((page(100), page(101)), (200, 400))

    def test_the_client_keeps_to_them(self) -> None:
        many = [f"id-{n}" for n in range(MAX_FILTER_VALUES + 1)]
        calls = len(self.entrio.calls)
        for refused in (
            lambda: self.client.map_ids(many),
            lambda: self.client.clean_names(original_ids=many),
            lambda: self.client.clean_names(original_ids=["a"], original_names=["b"]),
        ):
            with self.assertRaises((APIError, ValueError)):
                refused()
        self.assertEqual(len(self.entrio.calls), calls)
        self.client.catalogue_page(1, limit=5_000)
        self.assertEqual(self.entrio.calls[-1][2]["params"]["limit"], 100)


class TestDescription(unittest.TestCase):
    def test_people_alerts_and_data_requests_are_never_asked_for(self) -> None:
        api = load_api()
        self.assertNotIn(3, api["alertTypesRead"])
        self.assertEqual(api["alertTypesOfPeople"], [3])
        self.assertFalse(any("DataRequest" in call["path"] for call in api["calls"].values()))


if __name__ == "__main__":
    unittest.main()
