"""The Entrio connector over the calls Entrio publishes (ADR 0059), against the
answers its documentation shows."""

from unittest.mock import MagicMock

import requests
from _fake_entrio import API_KEY, BASE_URL, CATALOGUE, FakeEntrio, envelope
from _testsupport import ConfigSandbox, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors.entrio import (
    ENTRIO_PAGE_SIZE,
    EntrioConnector,
)
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError


class EntrioTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.entrio = FakeEntrio()
        self.connector = EntrioConnector(self.entrio, BASE_URL + "/", api_key=API_KEY)


class TestConstruction(EntrioTestCase):
    def test_trailing_slash_is_stripped(self):
        self.assertEqual(self.connector.base_url, BASE_URL)

    def test_declares_native_delta_support(self):
        self.assertTrue(self.connector.supports_native_delta)

    def test_source_name_is_set_via_the_base_class(self):
        self.assertEqual(self.connector.source_name, "Entrio")

    def test_flat_fetch_is_not_used(self):
        self.assertEqual(self.connector.fetch_data(), [])

    def test_workspace_is_the_default_one(self):
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "ws-default")

    def test_the_key_is_no_header_of_the_session(self):
        self.assertNotIn(API_KEY, self.entrio.headers.values())


class TestFullCatalog(EntrioTestCase):
    def test_pages_until_a_short_page(self):
        self.entrio.catalogue = [
            {"entrioId": str(i), "productName": f"p{i}"} for i in range(ENTRIO_PAGE_SIZE + 1)
        ]
        catalog = self.connector.fetch_full_catalog()
        self.assertEqual(len(catalog), ENTRIO_PAGE_SIZE + 1)
        self.assertEqual(self.entrio.paths().count("web_api/getAllMyOrgCatalog"), 2)

    def test_stops_on_an_empty_page(self):
        self.entrio.catalogue = []
        self.assertEqual(self.connector.fetch_full_catalog(), [])
        self.assertEqual(self.entrio.paths().count("web_api/getAllMyOrgCatalog"), 1)

    def test_a_record_is_keyed_and_named_as_the_engine_knows_it(self):
        (record,) = self.connector.fetch_full_catalog()
        self.assertEqual(record["entrioID"], "E-100")
        self.assertEqual(record["name"], "Jira")

    def test_the_people_who_manage_a_product_are_never_kept(self):
        self.assertIn("managers", CATALOGUE[0]["statuses"][0])
        (record,) = self.connector.fetch_full_catalog()
        self.assertEqual(
            record["statuses"],
            [
                {
                    "status": "Production",
                    "country": "United States",
                    "installTypes": ["SaaS"],
                    "versions": ["9.4"],
                }
            ],
        )

    def test_more_pages_than_the_limit_fail_instead_of_truncating(self):
        from unittest.mock import patch

        self.entrio.catalogue = [{"entrioId": str(i)} for i in range(ENTRIO_PAGE_SIZE * 3)]
        with patch("ardoq_sync.connectors.entrio.MAX_CATALOG_PAGES", 2):
            with self.assertRaisesRegex(APIError, "more than 2 pages"):
                self.connector.fetch_full_catalog()

    def test_network_failure_raises_api_error(self):
        self.entrio.queued.append(
            FakeResponse(status_code=500, raise_for_status=requests.HTTPError("boom"))
        )
        with self.assertRaises(APIError) as raised:
            self.connector.fetch_full_catalog()
        self.assertIsInstance(raised.exception, IntegrationError)

    def test_a_page_of_another_shape_fails_instead_of_ending_the_read(self):
        for data in ({"total": 0}, {"vendors": [1]}, [1]):
            with self.subTest(data=data):
                self.entrio.queued.append(envelope(data))
                with self.assertRaises(APIError):
                    self.connector.fetch_full_catalog()


class TestAlerts(EntrioTestCase):
    def test_dates_must_be_dd_mm_yyyy(self):
        with self.assertRaises(ValidationError):
            self.connector.fetch_alerts("2026-12-01", "02-12-2026")
        self.assertEqual(self.entrio.calls, [])

    def test_an_alert_names_its_company_as_the_delta_reads_it(self):
        (alert,) = self.connector.fetch_alerts("06-12-2026", "10-12-2026")
        self.assertEqual(alert["companyId"], "E-100")

    def test_the_delta_asks_for_every_kind_of_alert_but_the_one_that_names_people(self):
        # Any kind may mean a record changed; asked for fewer, the delta would miss it.
        self.connector.fetch_alerts("06-12-2026", "10-12-2026")
        asked = self.entrio.calls[-1][2]["params"]["alert_types"].split(",")
        self.assertIn("5", asked)
        self.assertNotIn("3", asked)

    def test_a_long_span_is_read_in_windows_of_five_days(self):
        self.connector.fetch_alerts("01-12-2026", "14-12-2026")
        windows = [
            (sent["params"]["start_date"], sent["params"]["end_date"])
            for _, path, sent in self.entrio.calls
            if path == "web_api/alerts/GetAlerts"
        ]
        self.assertEqual(
            windows,
            [
                ("01-12-2026", "05-12-2026"),
                ("06-12-2026", "10-12-2026"),
                ("11-12-2026", "14-12-2026"),
            ],
        )
        # Five days with both ends, and no day asked for twice.
        self.assertEqual(len(self.entrio.alert_days), 14)
        self.assertEqual(len(set(self.entrio.alert_days)), 14)

    def test_a_span_of_too_many_windows_fails_instead_of_being_cut(self):
        with self.assertRaisesRegex(APIError, "too long"):
            self.connector.fetch_alerts("01-01-2020", "01-12-2026")

    def test_network_failure_raises_api_error(self):
        self.entrio.queued.append(
            FakeResponse(status_code=502, raise_for_status=requests.HTTPError("boom"))
        )
        with self.assertRaises(APIError):
            self.connector.fetch_alerts("06-12-2026", "10-12-2026")

    def test_alerts_of_another_shape_fail(self):
        self.entrio.queued.append(envelope({"total": 1}))
        with self.assertRaises(APIError):
            self.connector.fetch_alerts("06-12-2026", "10-12-2026")


class TestCompanyLookup(EntrioTestCase):
    def test_identifier_is_validated_before_the_request(self):
        with self.assertRaises(IntegrationError):
            self.connector.fetch_company_by_id("../etc/passwd")
        self.assertEqual(self.entrio.calls, [])

    def test_returns_the_first_company_keyed_as_the_engine_knows_it(self):
        company = self.connector.fetch_company_by_id("E-100")
        assert company is not None
        self.assertEqual((company["name"], company["entrioID"]), ("Atlassian", "E-100"))

    def test_a_company_entrio_has_no_data_for_is_none(self):
        self.assertIsNone(self.connector.fetch_company_by_id("E-404"))

    def test_a_company_of_another_shape_is_an_error(self):
        self.entrio.queued.append(envelope({"company": "text"}))
        with self.assertRaises(APIError):
            self.connector.fetch_company_by_id("E-100")

    def test_a_company_that_could_not_be_read_is_an_error_not_an_absent_company(self):
        self.entrio.queued.append(
            FakeResponse(status_code=500, raise_for_status=requests.HTTPError("boom"))
        )
        with self.assertRaises(APIError):
            self.connector.fetch_company_by_id("E-100")


class TestCreation(EntrioTestCase):
    def test_create_enables_idempotent_post_retries_and_stages_catalog_until_commit(self):
        import os
        import shutil
        import tempfile
        import threading
        from datetime import datetime, timezone
        from unittest.mock import patch

        from _testsupport import FakeFlags

        from ardoq_sync.store.databricks import DatabricksStore
        from ardoq_sync.sync.lifecycle import LifecycleOrchestrator
        from ardoq_sync.sync.native_delta import ENTRIO_CATALOG, EntrioAlertReader
        from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ENTRIO
        from ardoq_sync.utils.security import PostRetry

        Config.ENTRIO_BASE_URL = "https://api.entrio.io"
        Config.ENTRIO_API_KEY = "k"
        Config.ENTRIO_ENRICHMENT = EntrioEnrichmentSettings(answers="api")
        with patch("ardoq_sync.connectors.entrio.create_session_with_retries") as create_sess:
            EntrioConnector.create(FakeFlags(**{FF_CONNECTOR_ENTRIO: True}))
        create_sess.assert_called_once_with(
            post_retry=PostRetry.IDEMPOTENT, max_response_bytes=64 * 1024 * 1024
        )

        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        store = DatabricksStore(base, os.path.join(base, "state.json"))
        lifecycle = LifecycleOrchestrator(store)
        source = MagicMock()
        source.fetch_full_catalog.return_value = [{"entrioID": "e1", "name": "Acme"}]
        reader = EntrioAlertReader(store, threading.Lock(), MagicMock(), lifecycle=lifecycle)
        reader.read("Entrio", source, datetime(2026, 12, 3, tzinfo=timezone.utc), None, set(), {})
        # Staged, not yet committed: crash before _save_state leaves entrio_catalog.jsonl untouched.
        self.assertEqual(list(store.stream_catalog(ENTRIO_CATALOG)), [])
        self.assertEqual(lifecycle.commit_native_catalogs(), [])
        self.assertEqual([i["entrioID"] for i in store.stream_catalog(ENTRIO_CATALOG)], ["e1"])

    def test_until_an_operator_says_entrio_answers_there_is_no_connector(self):
        from unittest.mock import patch

        from _testsupport import FakeFlags

        from ardoq_sync.utils.feature_flags import FF_CONNECTOR_ENTRIO

        Config.ENTRIO_BASE_URL = "https://api.entrio.io"
        Config.ENTRIO_API_KEY = "k"
        flags = FakeFlags(**{FF_CONNECTOR_ENTRIO: True})
        self.assertEqual(Config.current().entrio_enrichment.answers, "none")
        with (
            patch("ardoq_sync.connectors.entrio.create_session_with_retries") as create_sess,
            self.assertLogs("ardoq_sync.connectors.entrio", "INFO") as logs,
        ):
            self.assertIsNone(EntrioConnector.create(flags))
            # A session handed in is not used either.
            self.assertIsNone(EntrioConnector.create(flags, session=self.entrio))
        create_sess.assert_not_called()
        self.assertEqual(self.entrio.calls, [])
        self.assertIn("ENTRIO_ANSWERS", logs.output[0])
        Config.ENTRIO_ENRICHMENT = EntrioEnrichmentSettings(answers="api")
        self.assertIsNotNone(EntrioConnector.create(flags, session=self.entrio))

    def test_the_connector_has_no_call_that_sends_a_name(self):
        # A name is cleansed from what the name exchange already holds (ADR 0059):
        # nothing here posts one, so no root of a source tree can leave by it.
        calls = [name for name in dir(EntrioConnector) if "cleanse" in name or "clean_" in name]
        self.assertEqual(calls, [])
