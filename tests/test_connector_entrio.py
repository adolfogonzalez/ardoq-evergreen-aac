import unittest
from typing import Any, List
from unittest.mock import MagicMock

import requests
from _testsupport import ConfigSandbox, FakeResponse, make_node

from ardoq_sync.config import Config
from ardoq_sync.connectors.entrio import ENTRIO_PAGE_SIZE, EntrioConnector
from ardoq_sync.utils.exceptions import APIError, IntegrationError, ValidationError

# Responses that are not an object holding a list of objects under "data".
MALFORMED_PAYLOADS: List[Any] = [
    ["not", "an", "object"],
    {"data": None},
    {"data": {}},
    {"data": [1]},
    {"items": []},
]


class EntrioTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = EntrioConnector(self.session, "https://entrio.example.com/")


class TestConstruction(EntrioTestCase):
    def test_trailing_slash_is_stripped(self):
        self.assertEqual(self.connector.base_url, "https://entrio.example.com")

    def test_declares_native_delta_support(self):
        self.assertTrue(self.connector.supports_native_delta)

    def test_source_name_is_set_via_the_base_class(self):
        self.assertEqual(self.connector.source_name, "Entrio")

    def test_flat_fetch_is_not_used(self):
        self.assertEqual(self.connector.fetch_data(), [])

    def test_workspace_is_the_default_one(self):
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "ws-default")


class TestFullCatalog(EntrioTestCase):
    def test_pages_until_a_short_page(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"data": [{"entrioID": str(i)} for i in range(ENTRIO_PAGE_SIZE)]}),
            FakeResponse(payload={"data": [{"entrioID": "last"}]}),
        ]
        self.assertEqual(len(self.connector.fetch_full_catalog()), ENTRIO_PAGE_SIZE + 1)

    def test_stops_on_an_empty_page(self):
        self.session.get.return_value = FakeResponse(payload={"data": []})
        self.assertEqual(self.connector.fetch_full_catalog(), [])
        self.assertEqual(self.session.get.call_count, 1)

    def test_more_pages_than_the_limit_fail_instead_of_truncating(self):
        # A server that always returns a full page must not loop forever, and the
        # pages read are not the whole catalog.
        self.session.get.return_value = FakeResponse(
            payload={"data": [{"entrioID": "x"}] * ENTRIO_PAGE_SIZE}
        )
        with self.assertRaisesRegex(APIError, "more than 10000 pages"):
            self.connector.fetch_full_catalog()
        self.assertEqual(self.session.get.call_count, 10_000)

    def test_network_failure_raises_api_error(self):
        self.session.get.side_effect = requests.RequestException("timeout")
        with self.assertRaises(APIError):
            self.connector.fetch_full_catalog()

    def test_malformed_json_raises_api_error(self):
        self.session.get.return_value = FakeResponse(payload=ValueError("bad json"))
        with self.assertRaises(APIError):
            self.connector.fetch_full_catalog()

    def test_a_page_of_another_shape_fails_instead_of_ending_the_read(self):
        # A missing or null "data" used to read as an empty last page.
        for payload in MALFORMED_PAYLOADS:
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertRaisesRegex(APIError, "malformed catalog response"):
                    self.connector.fetch_full_catalog()


class TestAlerts(EntrioTestCase):
    def test_dates_must_be_dd_mm_yyyy(self):
        for start, end in (("2024-01-01", "01-01-2024"), ("01-01-2024", "bad"), ("", "01-01-2024")):
            with self.assertRaises(ValidationError):
                self.connector.fetch_alerts(start, end)
        self.session.get.assert_not_called()

    def test_valid_dates_are_forwarded(self):
        self.session.get.return_value = FakeResponse(payload={"data": [{"id": "a1"}]})
        self.assertEqual(self.connector.fetch_alerts("01-01-2024", "02-01-2024"), [{"id": "a1"}])
        self.assertEqual(
            self.session.get.call_args.kwargs["params"],
            {"start_date": "01-01-2024", "end_date": "02-01-2024"},
        )

    def test_network_failure_raises_api_error(self):
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.connector.fetch_alerts("01-01-2024", "02-01-2024")

    def test_alerts_of_another_shape_fail(self):
        for payload in MALFORMED_PAYLOADS:
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertRaisesRegex(APIError, "malformed alerts response"):
                    self.connector.fetch_alerts("01-01-2024", "02-01-2024")


class TestCompanyLookup(EntrioTestCase):
    def test_identifier_is_validated_before_the_request(self):
        with self.assertRaises(IntegrationError):
            self.connector.fetch_company_by_id("../../admin")
        self.session.get.assert_not_called()

    def test_returns_the_payload_data(self):
        self.session.get.return_value = FakeResponse(payload={"data": {"entrioID": "c1"}})
        self.assertEqual(self.connector.fetch_company_by_id("c1"), {"entrioID": "c1"})

    def test_a_company_entrio_has_no_data_for_is_none(self):
        for payload in ({"data": None}, {}):
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                self.assertIsNone(self.connector.fetch_company_by_id("c1"))

    def test_a_company_of_another_shape_is_an_error(self):
        for payload in ([{"entrioID": "c1"}], {"data": "c1"}, {"data": [{"entrioID": "c1"}]}):
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertRaisesRegex(APIError, "malformed company response"):
                    self.connector.fetch_company_by_id("c1")

    def test_a_company_that_could_not_be_read_is_an_error_not_an_absent_company(self):
        # None here would let the sync record the alert as processed and lose the change.
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.connector.fetch_company_by_id("c1")
        self.session.get.side_effect = None
        self.session.get.return_value = FakeResponse(payload=ValueError("not json"))
        with self.assertRaises(APIError):
            self.connector.fetch_company_by_id("c1")


class TestNameCleansing(EntrioTestCase):
    def test_empty_input_short_circuits(self):
        self.assertEqual(self.connector.cleanse_names([]), {})
        self.session.post.assert_not_called()

    def test_a_response_of_another_shape_leaves_names_as_they_are(self):
        self.session.post.return_value = FakeResponse(payload=["Acme"])
        self.assertEqual(self.connector.cleanse_names(["Acme Inc"]), {"Acme Inc": "Acme Inc"})

    def test_mapping_response_is_used(self):
        self.session.post.return_value = FakeResponse(payload={"data": {"Acme Inc": "Acme"}})
        self.assertEqual(self.connector.cleanse_names(["Acme Inc"]), {"Acme Inc": "Acme"})

    def test_list_response_is_normalised(self):
        self.session.post.return_value = FakeResponse(
            payload={"data": [{"name": "Acme Inc", "cleanName": "Acme"}]}
        )
        self.assertEqual(self.connector.cleanse_names(["Acme Inc"])["Acme Inc"], "Acme")

    def test_unresolved_names_map_to_themselves(self):
        # Callers rely on a total mapping, so a partial API response must not
        # silently drop names.
        self.session.post.return_value = FakeResponse(payload={"data": {}})
        self.assertEqual(self.connector.cleanse_names(["Untouched"]), {"Untouched": "Untouched"})

    def test_api_failure_raises_instead_of_returning_raw_names(self):
        self.session.post.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.connector.cleanse_names(["A", "B"])
        self.session.post.side_effect = None
        self.session.post.return_value = FakeResponse(payload=ValueError("bad json"))
        with self.assertRaises(APIError):
            self.connector.cleanse_names(["A"])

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

        Config.ENTRIO_BASE_URL = "https://entrio.example.com"
        Config.ENTRIO_API_KEY = "k"
        with patch("ardoq_sync.connectors.entrio.create_session_with_retries") as create_sess:
            EntrioConnector.create(FakeFlags(**{FF_CONNECTOR_ENTRIO: True}))
        create_sess.assert_called_once_with(post_retry=PostRetry.IDEMPOTENT)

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

    def test_requests_are_batched(self):
        self.session.post.return_value = FakeResponse(payload={"data": {}})
        self.connector.cleanse_names([f"n{i}" for i in range(120)])
        self.assertEqual(self.session.post.call_count, 3)

    def test_malformed_list_entries_are_skipped(self):
        self.session.post.return_value = FakeResponse(payload={"data": ["oops", {"name": "A"}]})
        self.assertEqual(self.connector.cleanse_names(["A"]), {"A": "A"})


class TestResourceNodeCleansing(EntrioTestCase):
    def test_only_root_nodes_are_renamed(self):
        self.session.post.return_value = FakeResponse(
            payload={"data": {"Acme Inc": "Acme", "Child": "ChildClean"}}
        )
        nodes = [make_node("n1", "Acme Inc", depth=0), make_node("n2", "Child", depth=2)]
        cleansed = self.connector.cleanse_resource_nodes(nodes)
        self.assertEqual([n.name for n in cleansed], ["Acme", "Child"])
        # New nodes: the tree the caller copied for the canonical model keeps its names.
        self.assertEqual(nodes[0].name, "Acme Inc")
        self.assertIs(cleansed[1], nodes[1])

    def test_no_root_nodes_skips_the_api_entirely(self):
        self.connector.cleanse_resource_nodes([make_node("n1", "Child", depth=1)])
        self.session.post.assert_not_called()

    def test_names_absent_from_the_mapping_are_preserved(self):
        self.session.post.return_value = FakeResponse(payload={"data": {}})
        nodes = [make_node("n1", "Keep me", depth=0)]
        self.connector.cleanse_resource_nodes(nodes)
        self.assertEqual(nodes[0].name, "Keep me")


if __name__ == "__main__":
    unittest.main()
