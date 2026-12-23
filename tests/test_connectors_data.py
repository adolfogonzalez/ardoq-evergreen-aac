import importlib.util
import threading
import unittest
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors.b2bi import (
    MAX_B2BI_ROWS_PER_TABLE,
    B2BiConnector,
    validated_connection_url,
)
from ardoq_sync.connectors.iriusrisk import (
    _COMPONENTS_QUERY,
    LIBRARY_RESOURCE_TYPES,
    MAX_NAME_LENGTH,
    IriusRiskConnector,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.exceptions import APIError, ConfigurationError

# SQLAlchemy is an optional extra; its tests skip rather than fail without it.
HAS_SQLALCHEMY = importlib.util.find_spec("sqlalchemy") is not None
requires_sqlalchemy = unittest.skipUnless(HAS_SQLALCHEMY, "SQLAlchemy is not installed")


class TestB2Bi(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.engine = MagicMock()
        self.connector = B2BiConnector(self.engine)

    def test_flat_fetch_is_not_used(self):
        self.assertEqual(self.connector.fetch_data(), [])

    def test_the_default_workspace_is_not_used(self):
        Config.B2BI_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "")

    def test_missing_connection_string_prevents_creation(self):
        Config.B2BI_ARDOQ_WORKSPACE_ID = "ws"
        Config.B2BI_DB_CONNECTION_STRING = None
        flags = MagicMock()
        flags.is_enabled.return_value = True
        self.assertIsNone(B2BiConnector.create(flags))

    def test_close_disposes_the_connection_pool(self):
        self.connector.close()
        self.engine.dispose.assert_called_once()

    def test_close_survives_a_failing_dispose_and_reports_it(self):
        self.engine.dispose.side_effect = RuntimeError("already closed")
        with self.assertLogs("ardoq_sync.connectors.b2bi.B2BiConnector", "WARNING"):
            self.connector.close()

    @requires_sqlalchemy
    def test_database_failure_fails_the_source(self):
        with (
            patch("sqlalchemy.orm.sessionmaker", side_effect=RuntimeError("no driver")),
            self.assertLogs("ardoq_sync.connectors.b2bi.B2BiConnector", "ERROR"),
            self.assertRaises(APIError),
        ):
            self.connector.fetch_resource_tree()

    def test_queries_are_static_with_no_interpolation(self):
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS

        for extraction in _EXTRACTIONS:
            self.assertNotIn("%", extraction.sql)
            self.assertNotIn("{", extraction.sql)
            self.assertNotIn(";", extraction.sql)
            self.assertTrue(extraction.sql.upper().startswith("SELECT "))

    @requires_sqlalchemy
    def test_rows_are_mapped_onto_nodes(self) -> None:
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS

        extraction = _EXTRACTIONS[0]
        row = MagicMock()
        row.SERVICE_NAME = "FTPAdapter"
        row.SERVICE_TYPE = "FTP"
        session = MagicMock()
        session.execute.return_value.fetchmany.return_value = [row]

        nodes: List[ResourceNode] = []
        self.connector._extract(session, extraction, nodes)
        self.assertEqual(nodes[0].id, "b2bi-adapter-FTPAdapter")
        session.execute.return_value.fetchmany.assert_called_once_with(MAX_B2BI_ROWS_PER_TABLE + 1)
        self.assertEqual(nodes[0].extra_fields["protocol_type"], "FTP")
        # B2Bi's fixed queries select no dog-tag column.
        self.assertEqual(nodes[0].extra_fields, {"protocol_type": "FTP"})

    def test_b2bi_is_no_dog_tag_source(self) -> None:
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS
        from ardoq_sync.registries import RegistryManager

        registry = RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
        for attribute in ("dog_tag_apm", "dog_tag_trmp"):
            self.assertNotIn(self.connector.source_name, registry[attribute])
        for extraction in _EXTRACTIONS:
            self.assertNotIn("TAG", extraction.sql.upper())

    @requires_sqlalchemy
    def test_a_failing_query_fails_the_source(self) -> None:
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS

        session = MagicMock()
        session.execute.side_effect = RuntimeError("no such table")
        nodes: List[ResourceNode] = []
        with (
            self.assertLogs("ardoq_sync.connectors.b2bi.B2BiConnector", "ERROR"),
            self.assertRaises(APIError) as raised,
        ):
            self.connector._extract(session, _EXTRACTIONS[0], nodes)
        self.assertIn(_EXTRACTIONS[0].description, str(raised.exception))
        self.assertEqual(nodes, [])

    @requires_sqlalchemy
    def test_a_table_over_the_row_cap_fails_the_source(self) -> None:
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS

        session = MagicMock()
        session.execute.return_value.fetchmany.return_value = [MagicMock()] * (
            MAX_B2BI_ROWS_PER_TABLE + 1
        )
        with self.assertRaises(APIError):
            self.connector._extract(session, _EXTRACTIONS[0], [])

    @requires_sqlalchemy
    def test_the_connection_string_names_a_database_server(self) -> None:
        for refused in (
            "sqlite:////var/lib/b2bi.db",
            "postgresql://u:secret@localhost/b2bi",
            "mssql+pyodbc://u:secret@127.0.0.1:1433/b2bi",
            "oracle+oracledb://u:secret@[::1]:1521/b2bi",
            "db2+ibm_db://u:secret@169.254.169.254:50000/B2BI",
            "postgresql://u:secret@0.0.0.0/b2bi",
            "not a url",
        ):
            with self.subTest(refused=refused), self.assertRaises(ConfigurationError) as raised:
                validated_connection_url(refused)
            self.assertNotIn("secret", str(raised.exception))
        # The database normally sits on the corporate network.
        for allowed in (
            "mssql+pyodbc://u:p@b2bi-db.corp.internal:1433/b2bi",
            "oracle+oracledb://u:p@10.20.30.40:1521/?service_name=B2BI",
        ):
            with self.subTest(allowed=allowed):
                self.assertIsNotNone(validated_connection_url(allowed).host)

    @requires_sqlalchemy
    def test_the_forms_that_slipped_past_the_host_check_are_refused(self) -> None:
        # An empty host, an IPv4 address the resolver reads in a
        # non-dotted form, a metadata name, unknown backends and redirecting driver
        # options all passed.
        for refused in (
            "postgresql://u:secret@/b2bi?host=127.0.0.1",
            "postgresql://u:secret@2852039166/b2bi",
            "postgresql://u:secret@0xa9fea9fe/b2bi",
            "postgresql://u:secret@0251.0376.0251.0376/b2bi",
            "postgresql://u:secret@169.254.169.254/b2bi",
            "mssql+pyodbc://u:secret@metadata.google.internal/b2bi",
            "postgresql://u:secret@224.0.0.1/b2bi",
            "mssql+pyodbc://u:secret@db.corp/b2bi?odbc_connect=DRIVER%3Dx",
            "postgresql://u:secret@db.corp/b2bi?hostaddr=127.0.0.1",
            "mysql://u:secret@db.corp/b2bi?local_infile=1",
            "postgresql://u:secret@db.corp/b2bi?sslrootcert=../../etc/ssl/ca.pem",
            "firebird://u:secret@db.corp/b2bi",
        ):
            with self.subTest(refused=refused), self.assertRaises(ConfigurationError) as raised:
                validated_connection_url(refused)
            self.assertNotIn("secret", str(raised.exception))
        allowed = validated_connection_url(
            "postgresql://u:p@db.corp.internal/b2bi?sslmode=require&sslrootcert=ca.pem"
        )
        self.assertEqual(allowed.host, "db.corp.internal")

    @requires_sqlalchemy
    def test_platform_and_metadata_endpoints_are_refused(self) -> None:
        for refused in (
            "postgresql://u:secret@168.63.129.16/b2bi",
            "postgresql://u:secret@[::ffff:168.63.129.16]/b2bi",
            "postgresql://u:secret@instance-data.ec2.internal/b2bi",
        ):
            with self.subTest(refused=refused), self.assertRaises(ConfigurationError) as raised:
                validated_connection_url(refused)
            self.assertNotIn("secret", str(raised.exception))

    @requires_sqlalchemy
    def test_a_postgresql_url_without_sslmode_requires_tls(self) -> None:
        # Unset, libpq prefers TLS and falls back to clear text.
        url = validated_connection_url("postgresql://u:secret@db.corp.internal/b2bi")
        self.assertEqual(url.query["sslmode"], "require")
        kept = validated_connection_url(
            "postgresql+psycopg2://u:secret@db.corp.internal/b2bi?sslmode=verify-full"
        )
        self.assertEqual(kept.query["sslmode"], "verify-full")
        for other in ("postgresql+pg8000", "mysql+pymysql", "mssql+pyodbc", "oracle+oracledb"):
            with self.subTest(driver=other):
                untouched = validated_connection_url(f"{other}://u:secret@db.corp.internal/b2bi")
                self.assertNotIn("sslmode", untouched.query)

    @requires_sqlalchemy
    def test_an_option_that_turns_tls_off_is_refused(self) -> None:
        for option in (
            "sslmode=disable",
            "sslmode=allow",
            "sslmode=Prefer",
            "encrypt=no",
            "Encrypt=Optional",
            "encrypt=false",
            "TrustServerCertificate=yes",
            "trustservercertificate=True",
            "ssl=false",
            "ssl=0",
            "sslmode=require&sslmode=disable",
        ):
            url = f"postgresql://u:secret@db.corp.internal/b2bi?{option}"
            with self.subTest(option=option), self.assertRaises(ConfigurationError) as raised:
                validated_connection_url(url)
            self.assertIn("TLS", str(raised.exception))
            self.assertNotIn("secret", str(raised.exception))
        for option in (
            "sslmode=require",
            "sslmode=verify-full",
            "encrypt=yes",
            "Encrypt=strict",
            "TrustServerCertificate=no",
            "ssl=true",
        ):
            url = f"postgresql://u:p@db.corp.internal/b2bi?{option}"
            with self.subTest(option=option):
                self.assertEqual(validated_connection_url(url).host, "db.corp.internal")

    @requires_sqlalchemy
    def test_the_engine_gives_up_connecting_after_a_timeout(self) -> None:
        Config.B2BI_ARDOQ_WORKSPACE_ID = "ws"
        Config.B2BI_DB_CONNECTION_STRING = "postgresql://u:p@b2bi-db.corp.internal/b2bi"
        flags = MagicMock()
        flags.is_enabled.return_value = True
        with patch("sqlalchemy.create_engine") as create_engine, patch("sqlalchemy.event.listen"):
            B2BiConnector.create(flags)
        self.assertEqual(create_engine.call_args.kwargs["connect_args"], {"connect_timeout": 30})

    @requires_sqlalchemy
    def test_an_unsafe_connection_string_stops_the_run(self) -> None:
        Config.B2BI_ARDOQ_WORKSPACE_ID = "ws"
        Config.B2BI_DB_CONNECTION_STRING = "sqlite:///b2bi.db"
        flags = MagicMock()
        flags.is_enabled.return_value = True
        with self.assertRaises(ConfigurationError):
            B2BiConnector.create(flags)

    @requires_sqlalchemy
    def test_the_pool_checks_a_connection_before_using_it(self) -> None:
        Config.B2BI_ARDOQ_WORKSPACE_ID = "ws"
        Config.B2BI_DB_CONNECTION_STRING = "postgresql://u:p@b2bi-db.corp.internal/b2bi"
        flags = MagicMock()
        flags.is_enabled.return_value = True
        with patch("sqlalchemy.create_engine") as create_engine, patch("sqlalchemy.event.listen"):
            self.assertIsNotNone(B2BiConnector.create(flags))
        self.assertTrue(create_engine.call_args.kwargs["pool_pre_ping"])

    @requires_sqlalchemy
    def test_null_columns_fall_back_to_defaults(self) -> None:
        from ardoq_sync.connectors.b2bi import _EXTRACTIONS

        row = MagicMock()
        row.SERVICE_NAME = None
        row.SERVICE_TYPE = None
        session = MagicMock()
        session.execute.return_value.fetchmany.return_value = [row]
        nodes: List[ResourceNode] = []
        self.connector._extract(session, _EXTRACTIONS[0], nodes)
        self.assertEqual(nodes[0].name, "UnknownAdapter")
        self.assertEqual(nodes[0].extra_fields["protocol_type"], "UnknownProtocol")


class IriusTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.IRIUSRISK_BASE_URL = "https://irius.example.com"
        Config.IRIUSRISK_API_TOKEN = "tok"  # noqa: S105 - dummy value
        Config.IRIUSRISK_ARDOQ_WORKSPACE_ID = "ws-irius"
        self.session = MagicMock()
        self.session.headers = {}
        self.connector = IriusRiskConnector(
            "https://irius.example.com/", "tok", session=self.session
        )


class TestIriusRiskConnector(IriusTestCase):
    def test_is_instantiable(self):
        # Regression: the class was abstract because get_ardoq_workspace_id
        # was never implemented, so create() raised TypeError.
        self.assertIsNotNone(self.connector)
        self.assertEqual(self.connector.source_name, "IriusRisk")

    def test_has_a_logger(self):
        # Regression: self._log was referenced but never assigned.
        log = self.connector._log
        self.assertEqual(log.name, "ardoq_sync.connectors.iriusrisk.IriusRiskConnector")
        with self.assertLogs(log, "DEBUG") as logs:
            log.debug("logger exists")
        self.assertEqual(len(logs.records), 1)

    def test_token_is_sent_as_a_header_not_a_query_parameter(self):
        self.assertEqual(self.session.headers["api-token"], "tok")

    def test_trailing_slash_is_stripped(self):
        self.assertEqual(self.connector.base_url, "https://irius.example.com")

    def test_workspace_override_is_used(self):
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "ws-irius")

    def test_workspace_falls_back_to_the_default(self):
        Config.IRIUSRISK_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "ws-default")

    def test_factory_requires_configuration(self):
        Config.IRIUSRISK_BASE_URL = None
        self.assertIsNone(IriusRiskConnector.create())

    def test_factory_respects_its_feature_flag(self):
        flags = MagicMock()
        flags.is_enabled.return_value = False
        self.assertIsNone(IriusRiskConnector.create(flags))


def hal_page(rows: List[Dict[str, Any]], number: int = 0, total_pages: int = 1) -> Dict[str, Any]:
    """An IriusRisk API v2 collection page, as recorded by IriusRisk's own client."""
    return {
        "_embedded": {"items": rows},
        "page": {"size": 500, "number": number, "totalPages": total_pages},
    }


class TestIriusRiskFetching(IriusTestCase):
    def test_projects_keep_their_name_keyed_catalogue_shape(self):
        self.session.get.return_value = FakeResponse(
            payload=hal_page(
                [
                    {
                        "id": "uuid-1",
                        "name": "Badger App",
                        "referenceId": "badger-app",
                        "state": "draft",
                        "isArchived": False,
                    },
                    {"id": "uuid-2", "name": "Old", "referenceId": "old", "isArchived": True},
                ]
            )
        )
        items = self.connector.fetch_data()
        self.assertEqual([i["name"] for i in items], ["Badger App"])
        self.assertEqual(items[0]["ref"], "badger-app")
        # The catalogue identity stays the name; a UUID "id" would change it.
        self.assertNotIn("id", items[0])
        url = self.session.get.call_args.args[0]
        self.assertEqual(url, "https://irius.example.com/api/v2/projects")

    def test_every_page_is_read(self):
        self.session.get.side_effect = [
            FakeResponse(payload=hal_page([{"name": "A"}], 0, 2)),
            FakeResponse(payload=hal_page([{"name": "B"}], 1, 2)),
        ]
        self.assertEqual([i["name"] for i in self.connector.fetch_data()], ["A", "B"])
        self.assertEqual(self.session.get.call_args.kwargs["params"]["page"], 1)

    def test_an_empty_collection_without_embedded_rows_is_empty(self):
        # HAL omits _embedded when a page has no rows.
        self.session.get.return_value = FakeResponse(payload={"page": {"totalPages": 0}})
        self.assertEqual(self.connector.fetch_data(), [])

    def test_a_non_object_page_is_an_error(self):
        self.session.get.return_value = FakeResponse(payload=[{"ref": "p1"}])
        with self.assertRaises(APIError):
            self.connector.fetch_data()

    def test_more_pages_than_the_limit_is_an_error_not_a_partial_catalogue(self):
        self.session.get.return_value = FakeResponse(payload=hal_page([{"name": "A"}], 0, 99))
        with patch("ardoq_sync.connectors.iriusrisk.MAX_V2_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                self.connector.fetch_data()
        self.assertEqual(self.session.get.call_count, 3)

    def test_network_failure_is_an_error_not_an_empty_catalogue(self):
        # An empty catalogue would read as every project deleted.
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.connector.fetch_data()

    def test_the_libraries_are_read_once_a_run(self):
        def get(url: str, timeout: Optional[int] = None) -> FakeResponse:
            if url.endswith("/libraries"):
                return FakeResponse(payload=[{"ref": "a"}, {"ref": "b"}, {"ref": "c"}])
            return FakeResponse(payload={"ref": url.rsplit("/", 1)[-1], "riskPatterns": []})

        self.session.get.side_effect = get
        first = self.connector.fetch_threat_libraries()
        # In the order the list gave them, whichever detail answered first.
        self.assertEqual([library["ref"] for library in first], ["a", "b", "c"])
        self.assertEqual(self.session.get.call_count, 4)
        self.assertIs(self.connector.fetch_threat_libraries(), first)
        self.assertEqual(self.session.get.call_count, 4)
        self.connector.release_run_data()
        self.connector.fetch_threat_libraries()
        self.assertEqual(self.session.get.call_count, 8)

    def test_library_refs_are_url_encoded(self):
        self.session.get.side_effect = [
            FakeResponse(payload=[{"ref": "lib/../admin ref"}]),
            FakeResponse(payload={"ref": "lib", "riskPatterns": []}),
        ]
        self.connector.fetch_threat_libraries()
        detail_url = self.session.get.call_args_list[1].args[0]
        self.assertNotIn("/../", detail_url)
        self.assertIn("lib%2F..%2Fadmin%20ref", detail_url)

    def test_a_library_list_or_detail_that_cannot_be_read_fails_the_migration(self):
        # Part of the knowledge base would read the rest as removed.
        cases: Dict[str, List[Any]] = {
            "list refused": [
                FakeResponse(status_code=403, raise_for_status=requests.HTTPError("403"))
            ],
            "list not json": [FakeResponse(payload=ValueError("bad"))],
            "list not a list": [FakeResponse(payload={"libraries": []})],
            "entry without a ref": [FakeResponse(payload=[{"name": "no ref"}])],
            "detail down": [
                FakeResponse(payload=[{"ref": "lib"}]),
                requests.ConnectionError("reset"),
            ],
            "detail not an object": [
                FakeResponse(payload=[{"ref": "lib"}]),
                FakeResponse(payload=["x"]),
            ],
        }
        for label, responses in cases.items():
            with self.subTest(label):
                self.session.get.reset_mock()
                self.session.get.side_effect = responses
                with self.assertRaises(APIError):
                    self.connector.fetch_threat_libraries()

    def test_an_empty_library_list_is_no_libraries(self):
        self.session.get.return_value = FakeResponse(payload=[])
        self.assertEqual(self.connector.fetch_threat_libraries(), [])


class TestIriusRiskThreatModelTree(IriusTestCase):
    PROJECTS: List[Dict[str, Any]] = [
        {"id": "p-uuid", "name": "Badger App", "referenceId": "badger-app"},
        {"id": "q-uuid", "name": "Other", "referenceId": "other"},
    ]
    COMPONENTS: List[Dict[str, Any]] = [
        {"id": "c1", "referenceId": "user-db", "name": "User Database", "tags": ["pii"]},
        {"id": "c2", "referenceId": "api", "name": "API Endpoint"},
    ]
    THREATS: List[Dict[str, Any]] = [
        {
            "id": "t1",
            "name": "SQL injection",
            "state": "expose",
            "risk": 78,
            "referenceId": "T-SQLI",
            "component": {"id": "c1", "name": "User Database"},
        },
        {"id": "t2", "name": "Orphan", "component": {"id": "unknown"}},
    ]
    COUNTERMEASURES: List[Dict[str, Any]] = [
        {
            "id": "m1",
            "name": "Use parameterized queries",
            "state": "recommended",
            "priority": {"calculated": "very-high"},
            "component": {"id": "c1"},
        },
    ]

    def setUp(self):
        super().setUp()
        self.threats = list(self.THREATS)
        Config.IRIUSRISK_PROJECTS = ["badger-app", "gone"]
        self.session.get.return_value = FakeResponse(payload=hal_page(self.PROJECTS))

        def post(
            url: str,
            params: Optional[Dict[str, int]] = None,
            json: Optional[Dict[str, Any]] = None,
            timeout: Optional[int] = None,
        ):
            pages: Dict[str, List[Dict[str, Any]]] = {
                "components": self.COMPONENTS,
                "threats": self.threats,
                "countermeasures": self.COUNTERMEASURES,
            }
            rows = pages[url.rsplit("/", 2)[-2]]
            return FakeResponse(payload=hal_page(rows))

        self.session.post.side_effect = post

    def tree(self):
        return {node.id: node for node in self.connector.fetch_resource_tree()}

    def test_only_configured_projects_are_read(self):
        with self.assertLogs("ardoq_sync.connectors.iriusrisk", "WARNING") as logs:
            nodes = self.tree()
        self.assertIn("iriusrisk-project-p-uuid", nodes)
        self.assertNotIn("iriusrisk-project-q-uuid", nodes)
        self.assertTrue(any("gone" in line for line in logs.output))
        urls = {c.args[0] for c in self.session.post.call_args_list}
        self.assertEqual(
            urls,
            {
                f"https://irius.example.com/api/v2/projects/p-uuid/{kind}/query"
                for kind in ("components", "threats", "countermeasures")
            },
        )

    def test_projects_are_read_at_once_and_built_in_their_order(self):
        Config.IRIUSRISK_PROJECTS = ["other", "badger-app"]
        barrier = threading.Barrier(2, timeout=5)
        threads: set[int] = set()
        seen = threading.Lock()
        route = self.session.post.side_effect

        def post(url: str, **kwargs: Any) -> FakeResponse:
            if url.endswith("/components/query"):
                with seen:
                    threads.add(threading.get_ident())
                # Passes only while both projects are being read.
                barrier.wait()
            return route(url, **kwargs)

        self.session.post.side_effect = post
        nodes = self.connector.fetch_resource_tree()
        self.assertEqual(len(threads), 2)
        projects = [n.id for n in nodes if n.resource_type == "IriusRiskProject"]
        self.assertEqual(projects, ["iriusrisk-project-p-uuid", "iriusrisk-project-q-uuid"])
        self.assertEqual(
            sorted(project for project, _ in self.connector.last_component_index),
            ["badger-app", "badger-app", "other", "other"],
        )

    def test_one_project_that_cannot_be_read_fails_the_tree(self):
        Config.IRIUSRISK_PROJECTS = ["other", "badger-app"]
        route = self.session.post.side_effect

        def post(url: str, **kwargs: Any) -> FakeResponse:
            if "/q-uuid/" in url:
                raise requests.ConnectionError("down")
            return route(url, **kwargs)

        self.session.post.side_effect = post
        with self.assertRaisesRegex(APIError, "IriusRisk components request failed"):
            self.connector.fetch_resource_tree()

    def test_what_the_run_read_is_released(self):
        self.tree()
        self.assertTrue(self.connector.last_component_index)
        self.connector.release_run_data()
        self.assertEqual(self.connector.last_component_index, {})
        self.assertIsNone(self.connector._last_projects)

    def test_the_tree_reuses_the_projects_fetch_data_read(self):
        records = self.connector.fetch_data()
        self.session.get.reset_mock()
        nodes = {n.id for n in self.connector.resource_tree_from(records)}
        self.assertIn("iriusrisk-project-p-uuid", nodes)
        self.session.get.assert_not_called()

    def test_queries_send_the_documented_filter_bodies(self):
        self.tree()
        bodies = {
            c.args[0].rsplit("/", 2)[-2]: c.kwargs["json"] for c in self.session.post.call_args_list
        }
        self.assertEqual(bodies["components"], _COMPONENTS_QUERY)
        self.assertIn("hidden", bodies["threats"]["filters"]["all"]["states"])

    def test_findings_hang_off_their_component_with_unique_names(self):
        nodes = self.tree()
        component = nodes["iriusrisk-component-c1"]
        self.assertEqual(component.name, "User Database (Badger App)")
        self.assertEqual(component.parent_id, "iriusrisk-project-p-uuid")
        threat = nodes["iriusrisk-threats-t1"]
        self.assertEqual(threat.name, "SQL injection (User Database, Badger App)")
        self.assertEqual(threat.parent_id, "iriusrisk-component-c1")
        self.assertEqual(
            (threat.extra_fields["state"], threat.extra_fields["risk"]), ("expose", 78)
        )
        measure = nodes["iriusrisk-countermeasures-m1"]
        self.assertEqual(measure.extra_fields["priority"], "very-high")

    def test_findings_without_a_known_component_are_skipped_and_counted(self):
        with self.assertLogs("ardoq_sync.connectors.iriusrisk", "WARNING") as logs:
            nodes = self.tree()
        self.assertNotIn("iriusrisk-threats-t2", nodes)
        self.assertTrue(any("Skipped 1 IriusRisk threats" in line for line in logs.output))

    def test_components_are_indexed_by_project_and_component_reference(self):
        self.tree()
        index = self.connector.last_component_index
        self.assertEqual(index[("badger-app", "user-db")].id, "iriusrisk-component-c1")

    def test_long_names_are_bounded(self):
        self.threats = [dict(self.THREATS[0], name="x" * 400)]
        nodes = self.tree()
        # One word too long is no name: the threat is named by its ID (ADR 0068).
        self.assertEqual(nodes["iriusrisk-threats-t1"].name, "t1 (User Database, Badger App)")
        self.threats = [dict(self.THREATS[0], name="x " * 200)]
        self.assertEqual(len(self.tree()["iriusrisk-threats-t1"].name), MAX_NAME_LENGTH)

    def test_no_configured_projects_means_no_tree_and_no_calls(self):
        Config.IRIUSRISK_PROJECTS = []
        self.assertEqual(self.connector.fetch_resource_tree(), [])
        self.session.get.assert_not_called()


class TestIriusRiskLibraries(IriusTestCase):
    def test_libraries_flatten_into_threats_weaknesses_and_countermeasures(self) -> None:
        libraries = [
            {
                "ref": "lib1",
                "riskPatterns": [
                    {
                        "name": "rp1",
                        "threats": [
                            {
                                "ref": "t1",
                                "name": "SQLi",
                                "desc": "d",
                                "weaknesses": [{"ref": "w1", "name": "Weak"}],
                                "countermeasures": [{"ref": "c1", "name": "Param queries"}],
                            }
                        ],
                    }
                ],
            }
        ]
        by_type: Dict[str, List[ResourceNode]] = {}
        for node in self.connector.parse_libraries(libraries):
            by_type.setdefault(node.resource_type, []).append(node)
        self.assertEqual(by_type["Threat"][0].id, "iriusrisk_threat_t1")
        self.assertEqual(by_type["Weakness"][0].id, "iriusrisk_weakness_w1")
        self.assertEqual(by_type["Countermeasure"][0].id, "iriusrisk_cm_c1")
        self.assertEqual(by_type["Weakness"][0].extra_fields["threatRef"], "t1")

    def test_the_knowledge_base_has_a_source_of_its_own(self):
        # Under the threat-model source its components were that tree's orphans.
        libraries = [
            {
                "ref": "lib1",
                "riskPatterns": [
                    {
                        "threats": [
                            {
                                "ref": "t1",
                                "name": "SQLi",
                                "weaknesses": [{"ref": "w1", "name": "Weak"}],
                                "countermeasures": [{"ref": "c1", "name": "Param queries"}],
                            }
                        ]
                    }
                ],
            }
        ]
        nodes = self.connector.parse_libraries(libraries)
        self.assertEqual({node.source for node in nodes}, {"IriusRiskLibrary"})
        self.assertNotEqual(self.connector.source_name, "IriusRiskLibrary")
        self.assertEqual({node.resource_type for node in nodes}, set(LIBRARY_RESOURCE_TYPES))

    def test_threats_of_different_refs_that_share_a_name_are_told_apart(self):
        libraries = [
            {
                "ref": "lib1",
                "riskPatterns": [
                    {
                        "threats": [
                            {"ref": "t1", "name": "Injection"},
                            {"ref": "t2", "name": "Injection"},
                            {"ref": "t1", "name": "Injection"},
                        ]
                    }
                ],
            }
        ]
        nodes = self.connector.parse_libraries(libraries)
        names = {node.id: node.name for node in nodes}
        self.assertEqual(len(set(names.values())), 2)
        self.assertNotEqual(names["iriusrisk_threat_t1"], names["iriusrisk_threat_t2"])

    def test_records_without_a_ref_are_skipped(self):
        libraries = [
            {
                "ref": "lib1",
                "riskPatterns": [
                    {
                        "threats": [
                            {"name": "no ref"},
                            {"ref": "t1", "name": "ok", "weaknesses": [{"name": "no ref"}]},
                        ],
                    }
                ],
            }
        ]
        nodes = self.connector.parse_libraries(libraries)
        self.assertEqual([n.id for n in nodes], ["iriusrisk_threat_t1"])

    def test_missing_collections_are_tolerated(self):
        self.assertEqual(self.connector.parse_libraries([{"ref": "lib1"}]), [])
        self.assertEqual(self.connector.parse_libraries([{"ref": "l", "riskPatterns": [{}]}]), [])


if __name__ == "__main__":
    unittest.main()


class TestConnectTimeouts(unittest.TestCase):
    def test_a_db2_url_gets_its_connect_timeout_under_either_backend_name(self) -> None:
        from ardoq_sync.connectors.b2bi import CONNECT_TIMEOUT_SECONDS, connect_arguments

        for backend in ("db2", "ibm_db_sa"):
            url = MagicMock()
            url.get_backend_name.return_value = backend
            with self.subTest(backend=backend):
                self.assertEqual(
                    connect_arguments(url), {"ConnectTimeout": CONNECT_TIMEOUT_SECONDS}
                )
        unknown = MagicMock()
        unknown.get_backend_name.return_value = "sqlite"
        self.assertEqual(connect_arguments(unknown), {})


class TestStatementDeadline(unittest.TestCase):
    def test_a_query_that_does_not_answer_is_given_up_on(self) -> None:
        import threading

        from ardoq_sync.connectors import b2bi

        release = threading.Event()
        self.addCleanup(release.set)
        session = MagicMock()
        with patch.object(b2bi, "STATEMENT_TIMEOUT_SECONDS", 0.05):
            with self.assertRaisesRegex(TimeoutError, "no answer within"):
                B2BiConnector._within_deadline(session, lambda: release.wait(5))
        session.invalidate.assert_called_once_with()
        self.assertEqual(B2BiConnector._within_deadline(MagicMock(), lambda: [1]), [1])

    def test_each_database_is_asked_to_stop_a_long_statement_its_own_way(self) -> None:
        from ardoq_sync.connectors.b2bi import STATEMENT_TIMEOUT_SECONDS, apply_statement_timeout

        milliseconds = STATEMENT_TIMEOUT_SECONDS * 1000
        for backend, statement in (
            ("postgresql", f"SET statement_timeout = {milliseconds}"),
            ("mysql", f"SET SESSION MAX_EXECUTION_TIME = {milliseconds}"),
        ):
            connection = MagicMock()
            apply_statement_timeout(backend, connection)
            cursor = connection.cursor.return_value
            cursor.execute.assert_called_once_with(statement)
            cursor.close.assert_called_once_with()
        mssql, oracle, other = MagicMock(), MagicMock(), MagicMock()
        apply_statement_timeout("mssql", mssql)
        self.assertEqual(mssql.timeout, STATEMENT_TIMEOUT_SECONDS)
        apply_statement_timeout("oracle", oracle)
        self.assertEqual(oracle.call_timeout, milliseconds)
        apply_statement_timeout("db2", other)
        other.cursor.assert_not_called()

    @requires_sqlalchemy
    def test_the_timeout_is_applied_to_every_new_connection(self) -> None:
        with ConfigPatch():
            flags = MagicMock()
            flags.is_enabled.return_value = True
            with (
                patch("sqlalchemy.create_engine") as create_engine,
                patch("sqlalchemy.event.listen") as listen,
            ):
                B2BiConnector.create(flags)
            engine, event_name, handler = listen.call_args.args
            self.assertIs(engine, create_engine.return_value)
            self.assertEqual(event_name, "connect")
            connection = MagicMock()
            handler(connection, None)
            connection.cursor.return_value.execute.assert_called_once()
            # A database that refuses the setting does not stop the connector.
            broken = MagicMock()
            broken.cursor.side_effect = RuntimeError("no such setting")
            with self.assertLogs("ardoq_sync.connectors.b2bi.B2BiConnector", "WARNING"):
                handler(broken, None)


class ConfigPatch:
    """The settings a B2Bi connector is created with, for one ``with`` block."""

    def __enter__(self) -> None:
        self._before = Config.current()
        Config.B2BI_ARDOQ_WORKSPACE_ID = "ws"
        Config.B2BI_DB_CONNECTION_STRING = "postgresql://u:p@b2bi-db.corp.internal/b2bi"

    def __exit__(self, *exc: object) -> None:
        Config.bind(self._before)
