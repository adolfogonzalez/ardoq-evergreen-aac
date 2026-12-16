"""The Databricks connector (ADR 0035): the settings that build it and the
credential it signs in with, whole-or-fail listings read to their last page, what
Databricks itself provides left out, and the workspace, catalog, schema and
resource tree with its owners, tags and dog-tags."""

import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors import databricks
from ardoq_sync.connectors.databricks import DatabricksConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.databricks_auth import DatabricksOAuthCredential
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_DATABRICKS

BASE = "https://dbc-a1b2345c-d6e7.cloud.databricks.com"
AZURE = "https://adb-1234567890123456.7.azuredatabricks.net"
ROOT = "databricks-dbc-a1b2345c-d6e7.cloud.databricks.com"
LOGGER = "ardoq_sync.connectors.databricks.DatabricksConnector"

CATALOGS = "/api/2.1/unity-catalog/catalogs"
SCHEMAS = "/api/2.1/unity-catalog/schemas"
SUMMARIES = "/api/2.1/unity-catalog/table-summaries"
WAREHOUSES = "/api/2.0/sql/warehouses"
CLUSTERS = "/api/2.1/clusters/list"
JOBS = "/api/2.2/jobs/list"
PIPELINES = "/api/2.0/pipelines"
ENDPOINTS = "/api/2.0/serving-endpoints"


class Token:
    token = "bearer-value"
    expires_on = 4_102_444_800.0


class FakeDatabricks:
    """A session that answers each path from a queue of pages, an empty object
    where none is queued, and records every call."""

    def __init__(self) -> None:
        self.pages: Dict[str, List[Any]] = {}
        self.calls: List[Tuple[str, Dict[str, Any]]] = []
        self.session = MagicMock(spec=requests.Session)
        self.session.get.side_effect = self._get
        self.credential = MagicMock()
        self.credential.get_token.return_value = Token()

    def serve(self, path: str, *pages: Any) -> None:
        self.pages[path] = list(pages)

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        path = url.removeprefix(BASE)
        self.calls.append((path, kwargs))
        queue = self.pages.get(path, [])
        answer = (queue.pop(0) if len(queue) > 1 else queue[0]) if queue else FakeResponse(200, {})
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, FakeResponse):
            return answer
        return FakeResponse(200, answer)

    def params(self, path: str) -> List[Dict[str, Any]]:
        return [kwargs["params"] for called, kwargs in self.calls if called == path]


def connector(fake: FakeDatabricks) -> DatabricksConnector:
    return DatabricksConnector(fake.session, BASE, fake.credential)


def by_id(nodes: List[ResourceNode]) -> Dict[str, ResourceNode]:
    return {node.id: node for node in nodes}


class TestCreate(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.DATABRICKS_SOURCE_HOST = BASE
        Config.DATABRICKS_SOURCE_CLIENT_ID = "client-id"
        Config.DATABRICKS_SOURCE_CLIENT_SECRET = "client-secret"
        Config.DATABRICKS_ARDOQ_WORKSPACE_ID = "ws-databricks"
        self.enabled = FakeFlags(**{FF_CONNECTOR_DATABRICKS: True})

    def test_off_unless_the_flag_is_on(self) -> None:
        self.assertIsNone(DatabricksConnector.create(FakeFlags(), session=MagicMock()))

    def test_off_without_its_own_workspace(self) -> None:
        Config.DATABRICKS_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertIsNone(DatabricksConnector.create(self.enabled, session=MagicMock()))

    def test_off_with_a_warning_without_a_host(self) -> None:
        Config.DATABRICKS_SOURCE_HOST = None
        with self.assertLogs(LOGGER, "WARNING"):
            self.assertIsNone(DatabricksConnector.create(self.enabled, session=MagicMock()))

    def test_created_with_the_service_principal_and_its_workspace(self) -> None:
        created = DatabricksConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, DatabricksConnector)
        self.addCleanup(created.close)
        self.assertEqual(created.source_name, "Databricks")
        self.assertEqual(created.get_ardoq_workspace_id(), "ws-databricks")
        self.assertEqual(created.base_url, BASE)
        self.assertIsInstance(created._tokens._credential, DatabricksOAuthCredential)

    def test_an_azure_workspace_without_a_client_is_read_as_the_process_identity(self) -> None:
        Config.DATABRICKS_SOURCE_HOST = AZURE
        Config.DATABRICKS_SOURCE_CLIENT_ID = None
        Config.DATABRICKS_SOURCE_CLIENT_SECRET = None
        with patch("azure.identity.DefaultAzureCredential") as identity:
            created = DatabricksConnector.create(self.enabled, session=MagicMock())
        assert isinstance(created, DatabricksConnector)
        self.assertIs(created._tokens._credential, identity.return_value)

    def test_a_workspace_outside_azure_without_a_client_stops_the_run(self) -> None:
        Config.DATABRICKS_SOURCE_CLIENT_ID = None
        Config.DATABRICKS_SOURCE_CLIENT_SECRET = None
        with self.assertRaisesRegex(ConfigurationError, "outside Azure"):
            DatabricksConnector.create(self.enabled, session=MagicMock())

    def test_a_host_that_is_not_a_workspace_stops_the_run(self) -> None:
        for url in ("https://example.com", f"{BASE}/path", "http://dbc-a.cloud.databricks.com"):
            Config.DATABRICKS_SOURCE_HOST = url
            with self.subTest(url=url), self.assertRaises(ConfigurationError):
                DatabricksConnector.create(self.enabled, session=MagicMock())

    def test_a_session_of_its_own_is_built_when_none_is_given(self) -> None:
        own = MagicMock(spec=requests.Session)
        with patch.object(databricks, "create_session_with_retries", return_value=own):
            created = DatabricksConnector.create(self.enabled)
        assert isinstance(created, DatabricksConnector)
        created.close()
        own.close.assert_called()


class TestReads(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeDatabricks()
        self.reader = connector(self.fake)

    def test_every_request_carries_the_token_and_follows_no_redirect(self) -> None:
        self.reader.fetch_resource_tree()
        self.assertEqual(
            [path for path, _ in self.fake.calls],
            [CATALOGS, WAREHOUSES, CLUSTERS, JOBS, PIPELINES, ENDPOINTS],
        )
        for _, kwargs in self.fake.calls:
            self.assertEqual(kwargs["headers"]["Authorization"], "Bearer bearer-value")
            self.assertEqual(kwargs["timeout"], databricks.HTTP_TIMEOUT)
            self.assertIs(kwargs["allow_redirects"], False)

    def test_a_listing_is_followed_to_its_last_page(self) -> None:
        self.fake.serve(
            JOBS,
            {"jobs": [{"job_id": 1}], "has_more": True, "next_page_token": "two"},
            # A page may hold nothing and still name a next page.
            {"next_page_token": "three"},
            {"jobs": [{"job_id": 2}], "next_page_token": ""},
        )
        self.assertEqual([job["job_id"] for job in self.reader.read_jobs()], [1, 2])
        asked = self.fake.params(JOBS)
        self.assertEqual([p.get("page_token") for p in asked], [None, "two", "three"])
        self.assertTrue(all(p["limit"] == 100 for p in asked))

    def test_a_listing_that_never_ends_fails(self) -> None:
        self.fake.serve(WAREHOUSES, {"warehouses": [], "next_page_token": "again"})
        with self.assertRaisesRegex(APIError, "more than 1000 pages"):
            self.reader.read_warehouses()
        self.assertEqual(len(self.fake.calls), databricks.MAX_PAGES)

    def test_a_listing_without_its_key_is_empty(self) -> None:
        self.assertEqual(self.reader.read_pipelines(), [])
        self.assertEqual(self.reader.read_clusters(), [])

    def test_any_status_but_200_fails_the_source(self) -> None:
        for status in (204, 302, 401, 403, 404, 429, 500):
            self.fake.serve(CATALOGS, FakeResponse(status, {"catalogs": []}))
            with (
                self.subTest(status=status),
                self.assertLogs(LOGGER, "ERROR"),
                self.assertRaisesRegex(APIError, f"status {status}"),
            ):
                self.reader.fetch_resource_tree()

    def test_a_network_error_fails_the_source(self) -> None:
        self.fake.serve(JOBS, requests.ConnectionError("refused"))
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaisesRegex(APIError, "job listing"):
            self.reader.fetch_resource_tree()

    def test_a_body_that_is_not_json_or_of_another_shape_fails_the_source(self) -> None:
        with self.assertLogs(LOGGER, "ERROR"), self.assertRaisesRegex(APIError, "malformed"):
            self.fake.serve(WAREHOUSES, FakeResponse(200, ValueError("no JSON")))
            self.reader.read_warehouses()
        shapes: List[Any] = [[], {"warehouses": "none"}, {"warehouses": [1]}, {"warehouses": {}}]
        for payload in shapes:
            self.fake.serve(WAREHOUSES, FakeResponse(200, payload))
            with self.subTest(payload=payload), self.assertRaisesRegex(APIError, "malformed"):
                self.reader.read_warehouses()

    def test_a_token_that_cannot_be_had_fails_the_source(self) -> None:
        self.fake.credential.get_token.side_effect = RuntimeError("no identity")
        with self.assertLogs("ardoq_sync.utils.azure_auth", "ERROR"), self.assertRaises(APIError):
            self.reader.fetch_resource_tree()
        self.assertEqual(self.fake.calls, [])

    def test_what_databricks_provides_is_left_out(self) -> None:
        self.fake.serve(
            CATALOGS,
            {
                "catalogs": [
                    {"name": "main", "catalog_type": "MANAGED_CATALOG"},
                    {"name": "system", "catalog_type": "SYSTEM_CATALOG"},
                ]
            },
        )
        self.fake.serve(SCHEMAS, {"schemas": [{"name": "sales"}, {"name": "information_schema"}]})
        self.fake.serve(
            CLUSTERS,
            {
                "clusters": [
                    {"cluster_id": "c-ui", "cluster_source": "UI"},
                    {"cluster_id": "c-api", "cluster_source": "API"},
                    {"cluster_id": "c-job", "cluster_source": "JOB"},
                    {"cluster_id": "c-pipe", "cluster_source": "PIPELINE"},
                ]
            },
        )
        self.fake.serve(
            ENDPOINTS,
            {
                "endpoints": [
                    {"name": "llm", "endpoint_type": "FOUNDATION_MODEL_API"},
                    {"name": "churn"},
                ]
            },
        )
        self.assertEqual([c["name"] for c in self.reader.read_catalogs()], ["main"])
        self.assertEqual([s["name"] for s in self.reader.read_schemas("main")], ["sales"])
        self.assertEqual([c["cluster_id"] for c in self.reader.read_clusters()], ["c-ui", "c-api"])
        self.assertEqual([e["name"] for e in self.reader.read_serving_endpoints()], ["churn"])
        self.assertEqual(self.fake.params(SCHEMAS)[0], {"catalog_name": "main", "max_results": 0})

    def test_tables_and_views_are_counted_by_schema(self) -> None:
        self.fake.serve(
            SUMMARIES,
            {
                "tables": [
                    {"full_name": "main.sales.orders", "table_type": "MANAGED"},
                    {"full_name": "main.sales.returns", "table_type": "EXTERNAL"},
                    {"full_name": "main.sales.daily", "table_type": "VIEW"},
                    {"full_name": "main.sales.kpi", "table_type": "METRIC_VIEW"},
                    {"full_name": "main.hr.people", "table_type": "MANAGED"},
                ]
            },
        )
        self.assertEqual(self.reader.read_table_counts("main"), {"sales": (2, 2), "hr": (1, 0)})
        self.fake.serve(SUMMARIES, {"tables": [{"full_name": "orders"}]})
        with self.assertRaisesRegex(APIError, "without a full name"):
            self.reader.read_table_counts("main")

    def test_the_flat_catalogue_is_empty(self) -> None:
        self.assertEqual(self.reader.fetch_data(), [])
        self.assertEqual(self.fake.calls, [])

    def test_closing_releases_the_credential_and_the_session(self) -> None:
        self.reader.close()
        self.fake.credential.close.assert_called_once_with()
        self.fake.session.close.assert_called_once_with()


class TestTree(unittest.TestCase):
    def setUp(self) -> None:
        self.fake = FakeDatabricks()
        self.reader = connector(self.fake)

    def tree(self) -> Dict[str, ResourceNode]:
        return by_id(self.reader.fetch_resource_tree())

    def test_an_empty_workspace_is_the_workspace_alone(self) -> None:
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(len(nodes), 1)
        root = nodes[0]
        self.assertEqual(root.id, ROOT)
        self.assertEqual((root.depth, root.resource_type), (0, "DatabricksWorkspace"))
        self.assertIsNone(root.parent_id)
        self.assertEqual(root.extra_fields, {"url": BASE, "cloud": "AWS"})

    def test_catalogs_and_their_schemas_carry_their_counts_owners_and_tags(self) -> None:
        self.fake.serve(
            CATALOGS,
            {
                "catalogs": [
                    {
                        "name": "main",
                        "catalog_type": "MANAGED_CATALOG",
                        "isolation_mode": "OPEN",
                        "owner": "data-platform",
                        "comment": " Governed data ",
                        "properties": {"dog-tag": "APM10001", "tier": "gold", "n": 7},
                    },
                    {"name": "main", "comment": "repeated"},
                ]
            },
        )
        self.fake.serve(
            SCHEMAS,
            {
                "schemas": [
                    {"name": "sales", "owner": "ada@example.com", "comment": "Orders"},
                    {"name": "hr"},
                    {"name": "sales", "comment": "repeated"},
                ]
            },
        )
        self.fake.serve(
            SUMMARIES,
            {
                "tables": [
                    {"full_name": "main.sales.orders", "table_type": "MANAGED"},
                    {"full_name": "main.sales.daily", "table_type": "VIEW"},
                    {"full_name": "main.information_schema.tables", "table_type": "VIEW"},
                ]
            },
        )
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(
            [node.id for node in nodes],
            [ROOT, f"{ROOT}-catalog-main", f"{ROOT}-schema-main.hr", f"{ROOT}-schema-main.sales"],
        )
        found = by_id(nodes)
        catalog = found[f"{ROOT}-catalog-main"]
        self.assertEqual((catalog.depth, catalog.resource_type), (1, "DatabricksCatalog"))
        self.assertEqual(catalog.parent_id, ROOT)
        self.assertEqual(catalog.description, "Governed data")
        self.assertEqual(
            catalog.extra_fields,
            {
                "catalog_type": "MANAGED_CATALOG",
                "isolation_mode": "OPEN",
                "schema_count": 2,
                # The system schema's view is not among the catalog's own.
                "table_count": 1,
                "view_count": 1,
                "owner_name": "data-platform",
                "tags": {"dog-tag": "APM10001", "tier": "gold"},
                "dog_tag_raw": "APM10001",
                "dog_tag_apm": "APM10001",
                "dog_tag_apm_all": ["APM10001"],
            },
        )
        sales = found[f"{ROOT}-schema-main.sales"]
        self.assertEqual((sales.depth, sales.resource_type), (2, "DatabricksSchema"))
        self.assertEqual(sales.parent_id, catalog.id)
        self.assertEqual(sales.name, "main.sales")
        self.assertEqual(sales.description, "Orders")
        self.assertEqual(
            sales.extra_fields,
            {
                "catalog_name": "main",
                "table_count": 1,
                "view_count": 1,
                "owner_email": "ada@example.com",
            },
        )
        self.assertEqual(
            found[f"{ROOT}-schema-main.hr"].extra_fields,
            {"catalog_name": "main", "table_count": 0, "view_count": 0},
        )

    def test_each_kind_of_resource_hangs_under_a_group_of_its_own(self) -> None:
        self.fake.serve(
            WAREHOUSES,
            {
                "warehouses": [
                    {
                        "id": "w2",
                        "name": "Reporting",
                        "cluster_size": "Small",
                        "warehouse_type": "PRO",
                        "enable_serverless_compute": True,
                        "min_num_clusters": 1,
                        "max_num_clusters": 2,
                        "auto_stop_mins": 10,
                        "creator_name": "ada@example.com",
                        "state": "RUNNING",
                        "tags": {"custom_tags": [{"key": "dog-tag", "value": "APM10002"}]},
                    },
                    {"id": "w1"},
                    {"id": "w2", "name": "Repeated"},
                ]
            },
        )
        self.fake.serve(
            CLUSTERS,
            {
                "clusters": [
                    {
                        "cluster_id": "c1",
                        "cluster_name": "Shared",
                        "cluster_source": "UI",
                        "spark_version": "15.4.x-scala2.12",
                        "node_type_id": "m5.large",
                        "autoscale": {"min_workers": 1, "max_workers": 4},
                        "data_security_mode": "USER_ISOLATION",
                        "autotermination_minutes": 30,
                        "creator_user_name": "ada@example.com",
                        "custom_tags": {"Owner": "team@example.com"},
                    }
                ]
            },
        )
        self.fake.serve(
            JOBS,
            {
                "jobs": [
                    {
                        "job_id": 42,
                        "creator_user_name": "0a1b2c3d-application-id",
                        "settings": {
                            "name": "Nightly load",
                            "tags": {"dog-tag": "TRMP20001"},
                            "schedule": {
                                "quartz_cron_expression": "0 0 2 * * ?",
                                "timezone_id": "UTC",
                                "pause_status": "PAUSED",
                            },
                        },
                    },
                    {"job_id": 7, "settings": {"name": "Ad hoc"}},
                ]
            },
        )
        self.fake.serve(PIPELINES, {"statuses": [{"pipeline_id": "p1", "name": "Bronze"}]})
        self.fake.serve(
            ENDPOINTS,
            {
                "endpoints": [
                    {
                        "name": "churn",
                        "creator": "ada@example.com",
                        "task": "llm/v1/chat",
                        "config": {
                            "served_entities": [
                                {"entity_name": "main.ml.churn"},
                                {"entity_name": "main.ml.base"},
                                {"entity_name": "main.ml.churn"},
                                "not an entity",
                            ]
                        },
                        "tags": [{"key": "dog-tag", "value": "APM10003"}],
                    }
                ]
            },
        )
        nodes = self.reader.fetch_resource_tree()
        self.assertEqual(
            [node.id for node in nodes],
            [
                ROOT,
                f"{ROOT}-group-warehouse",
                f"{ROOT}-warehouse-w1",
                f"{ROOT}-warehouse-w2",
                f"{ROOT}-group-cluster",
                f"{ROOT}-cluster-c1",
                f"{ROOT}-group-job",
                f"{ROOT}-job-42",
                f"{ROOT}-job-7",
                f"{ROOT}-group-pipeline",
                f"{ROOT}-pipeline-p1",
                f"{ROOT}-group-endpoint",
                f"{ROOT}-endpoint-churn",
            ],
        )
        found = by_id(nodes)
        group = found[f"{ROOT}-group-warehouse"]
        self.assertEqual((group.depth, group.resource_type), (1, "DatabricksResourceGroup"))
        self.assertEqual((group.name, group.parent_id), ("SQL warehouses", ROOT))
        self.assertEqual(group.extra_fields, {"resource_count": 2})
        warehouse = found[f"{ROOT}-warehouse-w2"]
        self.assertEqual((warehouse.depth, warehouse.resource_type), (2, "DatabricksSqlWarehouse"))
        self.assertEqual((warehouse.name, warehouse.parent_id), ("Reporting", group.id))
        self.assertEqual(
            warehouse.extra_fields,
            {
                "warehouse_id": "w2",
                "cluster_size": "Small",
                "warehouse_type": "PRO",
                "serverless": True,
                "min_num_clusters": 1,
                "max_num_clusters": 2,
                "auto_stop_minutes": 10,
                "owner_email": "ada@example.com",
                "tags": {"dog-tag": "APM10002"},
                "dog_tag_raw": "APM10002",
                "dog_tag_apm": "APM10002",
                "dog_tag_apm_all": ["APM10002"],
            },
        )
        bare = found[f"{ROOT}-warehouse-w1"]
        self.assertEqual(bare.name, "w1")
        self.assertEqual(bare.extra_fields, {"warehouse_id": "w1", "serverless": False})
        self.assertEqual(
            found[f"{ROOT}-cluster-c1"].extra_fields,
            {
                "cluster_id": "c1",
                "spark_version": "15.4.x-scala2.12",
                "node_type": "m5.large",
                "min_workers": 1,
                "max_workers": 4,
                "data_security_mode": "USER_ISOLATION",
                "auto_termination_minutes": 30,
                "owner_email": "ada@example.com",
                "tags": {"Owner": "team@example.com"},
            },
        )
        self.assertEqual(
            found[f"{ROOT}-job-42"].extra_fields,
            {
                "job_id": 42,
                "schedule": "0 0 2 * * ?",
                "schedule_timezone": "UTC",
                "paused": True,
                "owner_name": "0a1b2c3d-application-id",
                "tags": {"dog-tag": "TRMP20001"},
                "dog_tag_raw": "TRMP20001",
                "dog_tag_trmp": "TRMP20001",
                "dog_tag_trmp_all": ["TRMP20001"],
            },
        )
        self.assertEqual(found[f"{ROOT}-job-7"].extra_fields, {"job_id": 7})
        self.assertEqual(found[f"{ROOT}-pipeline-p1"].extra_fields, {"pipeline_id": "p1"})
        endpoint = found[f"{ROOT}-endpoint-churn"]
        self.assertEqual(endpoint.resource_type, "DatabricksServingEndpoint")
        self.assertEqual(
            endpoint.extra_fields["served_entities"], ["main.ml.base", "main.ml.churn"]
        )
        self.assertEqual(endpoint.extra_fields["dog_tag_apm"], "APM10003")
        self.assertTrue(all(node.source == "Databricks" for node in nodes))

    def test_a_record_without_its_name_or_id_fails_the_source(self) -> None:
        cases: Tuple[Tuple[str, Dict[str, Any], str], ...] = (
            (CATALOGS, {"catalogs": [{"comment": "nameless"}]}, "catalog without a name"),
            (WAREHOUSES, {"warehouses": [{"name": "No ID"}]}, "sql warehouses without an ID"),
            (JOBS, {"jobs": [{"job_id": "seven"}]}, "jobs without an ID"),
            (PIPELINES, {"statuses": [{}]}, "pipelines without an ID"),
        )
        for path, payload, message in cases:
            fake = FakeDatabricks()
            fake.serve(path, payload)
            with self.subTest(path=path), self.assertRaisesRegex(APIError, message):
                connector(fake).fetch_resource_tree()

    def test_a_schema_without_a_name_fails_the_source(self) -> None:
        self.fake.serve(CATALOGS, {"catalogs": [{"name": "main"}]})
        self.fake.serve(SCHEMAS, {"schemas": [{"owner": "nobody"}]})
        with self.assertRaisesRegex(APIError, "schema without a name"):
            self.reader.fetch_resource_tree()

    def test_tags_are_read_from_a_map_or_from_pairs_and_bounded(self) -> None:
        self.assertEqual(
            databricks._tag_map({" b ": " 2 ", "a": "1", "": "x", "n": 3}), {"a": "1", "b": "2"}
        )
        pairs: Optional[List[Any]] = [{"key": "a", "value": "1"}, {"key": "b"}, "c", {"value": "v"}]
        self.assertEqual(databricks._tag_map(pairs), {"a": "1"})
        self.assertEqual(databricks._tag_map("a=1"), {})
        many = {f"k{n:03d}": "v" for n in range(databricks.MAX_TAGS + 5)}
        self.assertEqual(len(databricks._tag_map(many)), databricks.MAX_TAGS)


if __name__ == "__main__":
    unittest.main()
