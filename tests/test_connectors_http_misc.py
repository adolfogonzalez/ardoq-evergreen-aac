import unittest
from typing import Any, Dict, Iterator, List, Sequence, Tuple
from unittest.mock import MagicMock, patch

import requests
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse

from ardoq_sync.config import Config
from ardoq_sync.connectors import collibra
from ardoq_sync.connectors.ace import ACEConnector
from ardoq_sync.connectors.ansible import AnsibleConnector
from ardoq_sync.connectors.collibra import CollibraConnector
from ardoq_sync.data_architecture.sensitivity import sensitivity_rank
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_COLLIBRA, FF_CONNECTOR_IBM_ACE


class TestAnsiblePagination(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = AnsibleConnector(self.session, "https://awx.example.com/")

    def test_relative_next_links_are_resolved(self):
        self.assertEqual(
            self.connector._resolve_next_url("/api/v2/hosts/?page=2"),
            "https://awx.example.com/api/v2/hosts/?page=2",
        )

    def test_absolute_same_host_links_are_allowed(self):
        self.assertEqual(
            self.connector._resolve_next_url("https://awx.example.com/api/v2/hosts/?page=2"),
            "https://awx.example.com/api/v2/hosts/?page=2",
        )

    def test_cross_host_links_are_refused(self):
        # The `next` link is server-controlled; following it off-host would let a
        # compromised AWX redirect the sync's credentialed requests (SSRF).
        for hostile in (
            "https://evil.example.com/steal",
            "http://169.254.169.254/latest/meta-data/",
            "//evil.example.com/steal",
            # The same host over plain http would carry the token unencrypted.
            "http://awx.example.com/api/v2/hosts/?page=2",
        ):
            self.assertIsNone(self.connector._resolve_next_url(hostile), hostile)

    def test_empty_links_terminate_paging(self) -> None:
        empty: Tuple[Any, ...] = (None, "", 42, {})
        for value in empty:
            self.assertIsNone(self.connector._resolve_next_url(value))

    def test_hosts_are_collected_across_pages(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"results": [{"id": 1}], "next": "/api/v2/hosts/?page=2"}),
            FakeResponse(payload={"results": [{"id": 2}], "next": None}),
        ]
        self.assertEqual(len(self.connector.fetch_data()), 2)

    def test_a_hostile_link_fails_the_source_instead_of_truncating_it(self):
        self.session.get.return_value = FakeResponse(
            payload={"results": [{"id": 1}], "next": "https://evil.example.com/p2"}
        )
        with self.assertLogs("ardoq_sync.connectors.ansible", "ERROR"):
            with self.assertRaisesRegex(APIError, "links to another host"):
                self.connector.fetch_data()
        self.assertEqual(self.session.get.call_count, 1)

    def test_more_pages_than_the_limit_fail_the_source(self):
        self.session.get.return_value = FakeResponse(
            payload={"results": [{"id": 1}], "next": "/api/v2/hosts/?page=2"}
        )
        with patch("ardoq_sync.connectors.ansible.MAX_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages of hosts"):
                self.connector.fetch_data()

    def test_a_malformed_page_fails_the_source(self):
        for payload in ([{"id": 1}], {"results": {"id": 1}}, {"next": None}):
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertRaisesRegex(APIError, "malformed hosts page"):
                    self.connector.fetch_data()

    def test_network_failure_raises_api_error(self):
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.connector.fetch_data()


class TestAnsibleTree(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = AnsibleConnector(MagicMock(), "https://awx.example.com")

    def _tree(self, hosts: List[Any], templates: Sequence[Dict[str, Any]] = ()):
        self.connector.fetch_data = lambda: hosts
        self.connector.fetch_job_templates = lambda: list(templates)
        return self.connector.fetch_resource_tree()

    def test_empty_inventory_yields_no_tree(self):
        self.assertEqual(self._tree([]), [])

    def test_hosts_without_an_id_are_skipped(self):
        with self.assertLogs("ardoq_sync.connectors.ansible", "WARNING") as logs:
            nodes = self._tree(
                [
                    {"name": "no-id", "inventory": 5},
                    {"id": "", "name": "blank", "inventory": 5},
                    {"id": 7, "name": "web-7", "inventory": 5},
                ]
            )
        self.assertEqual([n.name for n in nodes if n.resource_type == "AWXHost"], ["web-7"])
        self.assertIn("Skipped 2 AWX hosts", "\n".join(logs.output))

    def test_a_host_keeps_the_serial_number_of_its_hardware(self):
        nodes = self._tree(
            [
                {
                    "id": 7,
                    "name": "web-7",
                    "inventory": 5,
                    "variables": '{"ansible_product_serial": " CZ1234ABCD "}',
                },
                {"id": 8, "name": "web-8", "inventory": 5, "variables": "{}"},
                {
                    "id": 9,
                    "name": "web-9",
                    "inventory": 5,
                    "variables": '{"ansible_product_serial": ["not", "text"]}',
                },
            ]
        )
        hosts = {n.name: n.extra_fields for n in nodes if n.resource_type == "AWXHost"}
        self.assertEqual(hosts["web-7"]["serial_number"], "CZ1234ABCD")
        self.assertNotIn("serial_number", hosts["web-8"])
        self.assertNotIn("serial_number", hosts["web-9"])

    def test_the_tree_is_built_from_hosts_already_read(self):
        self.connector.fetch_data = MagicMock(side_effect=AssertionError("read twice"))
        self.connector.fetch_job_templates = lambda: []
        nodes = self.connector.resource_tree_from([{"id": 1, "name": "web-1", "inventory": 5}])
        self.assertIn("web-1", {n.name for n in nodes})

    def test_hosts_are_grouped_by_inventory(self):
        nodes = self._tree(
            [
                {"id": 1, "name": "web-1", "inventory": 5},
                {"id": 2, "name": "web-2", "inventory": 5},
                {"id": 3, "name": "db-1", "inventory": 6},
            ]
        )
        self.assertEqual(len([n for n in nodes if n.depth == 1]), 2)
        self.assertEqual(len([n for n in nodes if n.depth == 2]), 3)

    def test_hosts_without_an_inventory_are_ungrouped(self):
        nodes = self._tree([{"id": 1, "name": "orphan"}])
        self.assertEqual([n for n in nodes if n.depth == 1][0].name, "Inventory Group ungrouped")

    def test_a_group_takes_its_inventorys_name_and_keeps_its_number_as_its_id(self):
        # As AWX 24.6 returns a host: the inventory's number, and its name in the summary.
        named = {"inventory": {"id": 5, "name": "customer\n platform"}}
        nodes = self._tree(
            [
                {"id": 1, "name": "web-1", "inventory": 5, "summary_fields": named},
                {"id": 2, "name": "db-1", "inventory": 6, "summary_fields": {"inventory": 7}},
                {
                    "id": 3,
                    "name": "x",
                    "inventory": 8,
                    "summary_fields": {"inventory": {"name": 9}},
                },
            ]
        )
        groups = {n.id: n.name for n in nodes if n.depth == 1}
        self.assertEqual(
            groups,
            {
                "ansible-awx-inventory#5": "customer platform",
                "ansible-awx-inventory#6": "Inventory Group 6",
                "ansible-awx-inventory#8": "Inventory Group 8",
            },
        )

    def test_an_inventorys_name_is_bounded(self):
        long = {"inventory": {"name": "n" * 1000}}
        nodes = self._tree([{"id": 1, "name": "web-1", "inventory": 5, "summary_fields": long}])
        # One word too long is no name: the group is named by its number (ADR 0068).
        self.assertEqual([n for n in nodes if n.depth == 1][0].name, "Inventory Group 5")
        long = {"inventory": {"name": "n " * 500}}
        nodes = self._tree([{"id": 1, "name": "web-1", "inventory": 5, "summary_fields": long}])
        self.assertEqual(len([n for n in nodes if n.depth == 1][0].name), 255)

    def test_missing_name_falls_back_to_the_id(self):
        nodes = self._tree([{"id": 42}])
        self.assertEqual([n for n in nodes if n.depth == 2][0].name, "Host-42")

    def test_job_templates_sit_beside_hosts_in_their_inventory(self):
        nodes = {
            n.id: n
            for n in self._tree(
                [{"id": 1, "name": "web-1", "inventory": 5}],
                [{"id": 1, "name": "Deploy web", "inventory": 5, "playbook": "site.yml"}],
            )
        }
        template = nodes["ansible-awx-inventory#5#template-1"]
        self.assertEqual(template.parent_id, "ansible-awx-inventory#5")
        self.assertEqual(template.resource_type, "AWXJobTemplate")
        self.assertEqual(template.extra_fields["playbook"], "site.yml")
        self.assertIn("ansible-awx-inventory#5#1", nodes)

    def test_templates_alone_still_build_a_tree(self):
        nodes = self._tree([], [{"id": 3, "name": "Patch"}])
        self.assertEqual([n.name for n in nodes if n.depth == 1], ["Inventory Group ungrouped"])


class TestAnsibleJobTemplates(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = AnsibleConnector(self.session, "https://awx.example.com")

    def test_templates_are_read_from_their_endpoint(self):
        self.session.get.return_value = FakeResponse(payload={"results": [{"id": 1}], "next": None})
        self.assertEqual(self.connector.fetch_job_templates(), [{"id": 1}])
        # AWX's default of 25 records a page made a page per 25 hosts.
        self.assertEqual(
            self.session.get.call_args.args[0],
            "https://awx.example.com/api/v2/job_templates/?page_size=200",
        )

    def test_templates_the_token_may_not_read_do_not_stop_the_host_sync(self):
        for status in (401, 403):
            with self.subTest(status=status):
                self.session.get.side_effect = None
                self.session.get.return_value = FakeResponse(status_code=status)
                with self.assertLogs("ardoq_sync.connectors.ansible", level="WARNING"):
                    self.assertEqual(self.connector.fetch_job_templates(), [])

    def test_any_other_template_failure_fails_the_source(self):
        self.session.get.side_effect = requests.ConnectionError("reset")
        with self.assertLogs("ardoq_sync.connectors.ansible", level="ERROR"):
            with self.assertRaisesRegex(APIError, "Ansible Fetch Failed"):
                self.connector.fetch_job_templates()


class TestACEPathHandling(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = ACEConnector(self.session, "https://ace.example.com/")

    def test_trailing_slash_is_stripped(self):
        self.assertEqual(self.connector.base_url, "https://ace.example.com")

    def test_server_supplied_names_are_percent_encoded(self):
        # Names come from the ACE broker; unencoded they could escape the path.
        url = ACEConnector._child_url(
            "https://ace/apiv2/servers", "my server/../admin", "applications"
        )
        self.assertNotIn(" ", url)
        self.assertNotIn("/../", url)
        self.assertIn("my%20server%2F..%2Fadmin", url)

    def test_a_dot_segment_name_is_refused(self):
        # Quoting leaves ".." as it is, which climbs the path.
        for name in (".", ".."):
            with self.subTest(name=name), self.assertRaises(APIError):
                ACEConnector._child_url("https://ace/apiv2/servers", name, "applications")

    def test_the_source_needs_credentials(self):
        Config.ACE_ARDOQ_WORKSPACE_ID, Config.ACE_BASE_URL = "ws-ace", "https://ace.example.com"
        Config.ACE_API_USER, Config.ACE_API_PASSWORD = "", ""
        with self.assertLogs("ardoq_sync.connectors.ace.ACEConnector", "ERROR"):
            self.assertIsNone(ACEConnector.create(FakeFlags(**{FF_CONNECTOR_IBM_ACE: True})))
        Config.ACE_API_USER, Config.ACE_API_PASSWORD = "svc", "pw"
        created = ACEConnector.create(
            FakeFlags(**{FF_CONNECTOR_IBM_ACE: True}), session=MagicMock()
        )
        self.assertIsInstance(created, ACEConnector)

    def test_protocol_is_derived_from_the_node_type(self):
        cases = {
            "HTTPInput": "HTTP/HTTPS",
            "RESTAsyncRequest": "HTTP/HTTPS",
            "SOAPRequest": "SOAP",
            "MQOutput": "MQSuite",
            "FileRead": "TCP/IP",
            # The classes a live node gave; its HTTP nodes are the WS classes.
            "ComIbmWSInput": "HTTP/HTTPS",
            "ComIbmWSReply": "HTTP/HTTPS",
            "ComIbmSOAPInput": "SOAP",
            "ComIbmMQInput": "MQSuite",
            "ComIbmCompute": "TCP/IP",
        }
        for node_type, expected in cases.items():
            self.assertEqual(ACEConnector._protocol_for(node_type), expected, node_type)

    def test_an_unreadable_level_fails_the_source(self):
        # Without it the tree is not the whole landscape.
        failures: Dict[str, Dict[str, Any]] = {
            "503": {"return_value": FakeResponse(status_code=503)},
            "network": {"side_effect": requests.RequestException("down")},
            "shape": {"return_value": FakeResponse(payload={"children": "not-a-list"})},
        }
        for name, behaviour in failures.items():
            self.session.get.reset_mock(return_value=True, side_effect=True)
            self.session.get.configure_mock(**behaviour)
            with self.subTest(name), self.assertRaises(APIError):
                self.connector._fetch_children("https://ace/x")

    def test_the_server_list_must_be_readable(self):
        self.session.get.return_value = FakeResponse(status_code=404)
        with (
            self.assertRaises(APIError),
            self.assertLogs("ardoq_sync.connectors.ace.ACEConnector", "ERROR"),
        ):
            self.connector.fetch_resource_tree()

    def test_a_child_that_went_away_has_no_children(self):
        self.session.get.return_value = FakeResponse(status_code=404)
        self.assertEqual(self.connector._fetch_children("https://ace/x"), [])

    def test_full_hierarchy_is_built(self):
        def children_for(url: str, root: bool = False) -> List[Dict[str, Any]]:
            if url.endswith("/servers"):
                return [{"name": "IS1"}]
            if url.endswith("/applications"):
                return [{"name": "App1"}]
            if url.endswith("/messageflows"):
                return [{"name": "Flow1", "active": {"state": "running"}}]
            if url.endswith("/nodes"):
                return [{"name": "In", "type": "HTTPInput"}]
            return []

        self.connector._fetch_children = children_for
        nodes = {n.id: n for n in self.connector.fetch_resource_tree()}
        self.assertEqual(sorted(n.depth for n in nodes.values()), [0, 1, 2, 3])
        flow = next(n for n in nodes.values() if n.depth == 2)
        self.assertEqual(flow.extra_fields["deployment_status"], "running")
        node = next(n for n in nodes.values() if n.depth == 3)
        self.assertEqual(node.extra_fields["protocol_type"], "HTTP/HTTPS")

    def test_a_listing_is_read_two_levels_deep(self):
        # Asked one level deep, a node gives a child's name and nothing of its state.
        self.session.get.return_value = FakeResponse(payload={"children": []})
        self.assertEqual(self.connector._fetch_children("https://ace/x"), [])
        self.assertEqual(self.session.get.call_args.kwargs["params"], {"depth": "2"})

    def live_tree(self) -> Tuple[List[str], Dict[str, Any]]:
        """The tree of a node that answers as an ACE 12 integration node did."""
        asked: List[str] = []
        started = {"isRunning": True, "state": "started"}
        stopped = {"isRunning": False, "state": "stopped"}
        listings: Dict[str, List[Dict[str, Any]]] = {
            "/apiv2/servers": [
                {"name": "orders", "type": "integrationServer", "active": started},
                {"name": "spare", "type": "integrationServer", "active": stopped},
            ],
            "/apiv2/servers/orders/applications": [
                {"name": "HelloApp", "type": "application", "active": started}
            ],
            "/apiv2/servers/orders/rest-apis": [
                {"name": "CustomerDatabaseV1", "type": "restApi", "active": started}
            ],
            "/apiv2/servers/orders/services": [
                {"name": "TemperatureConverter", "type": "service", "active": stopped}
            ],
            "/apiv2/servers/orders/applications/HelloApp/messageflows": [
                {"name": "HelloFlow", "type": "messageFlow", "active": stopped}
            ],
            "/apiv2/servers/orders/rest-apis/CustomerDatabaseV1/messageflows": [
                {"name": "gen.CustomerDatabaseV1", "type": "messageFlow", "active": started}
            ],
            "/apiv2/servers/orders/applications/HelloApp/messageflows/HelloFlow/nodes": [
                {
                    "name": "HTTP Input",
                    "type": "node",
                    "properties": {"type": "Node"},
                    "descriptiveProperties": {"className": "ComIbmWSInput"},
                },
                {"name": "Compute", "type": "node"},
            ],
        }

        def children_for(url: str, root: bool = False) -> List[Dict[str, Any]]:
            path = url.removeprefix("https://ace.example.com")
            asked.append(path)
            return listings.get(path, [])

        self.connector._fetch_children = children_for
        return asked, {n.id: n for n in self.connector.fetch_resource_tree()}

    def test_rest_apis_and_services_are_read_beside_applications(self):
        _, nodes = self.live_tree()
        applications = sorted(n.name for n in nodes.values() if n.resource_type == "ACEApplication")
        self.assertEqual(applications, ["CustomerDatabaseV1", "HelloApp", "TemperatureConverter"])
        flow = nodes["ace-server-orders-app-CustomerDatabaseV1-flow-gen.CustomerDatabaseV1"]
        self.assertEqual(flow.parent_id, "ace-server-orders-app-CustomerDatabaseV1")
        self.assertEqual(flow.extra_fields["deployment_status"], "started")
        stopped = nodes["ace-server-orders-app-HelloApp-flow-HelloFlow"]
        self.assertEqual(stopped.extra_fields["deployment_status"], "stopped")

    def test_a_stopped_server_is_not_asked_for_its_children(self):
        # It answers 503 for them, which would fail the whole source.
        asked, nodes = self.live_tree()
        self.assertIn("ace-server-spare", nodes)
        self.assertEqual([path for path in asked if "/spare" in path], [])

    def test_a_node_takes_its_class_where_the_listing_gives_it(self):
        _, nodes = self.live_tree()
        flow_id = "ace-server-orders-app-HelloApp-flow-HelloFlow"
        http = nodes[f"{flow_id}-node-HTTP Input"].extra_fields
        self.assertEqual(
            (http["original_node_type"], http["protocol_type"]), ("ComIbmWSInput", "HTTP/HTTPS")
        )
        bare = nodes[f"{flow_id}-node-Compute"].extra_fields
        self.assertEqual((bare["original_node_type"], bare["protocol_type"]), ("node", "TCP/IP"))


class TestCollibraLineage(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.session = MagicMock()
        self.connector = CollibraConnector(self.session, "https://collibra.example.com/")

    def _asset(self, asset_id: str, name: str, type_name: str):
        return {"id": asset_id, "name": name, "type": {"name": type_name}}

    def _relation(self, source: str, target: str, type_name: str):
        return {"source": {"id": source}, "target": {"id": target}, "type": {"name": type_name}}

    def _build(
        self, assets: List[Any], relations: List[Any], domains: Sequence[Dict[str, Any]] = ()
    ):
        def paged(endpoint: str, page_size: int, params: Any = None):
            return {"assets": assets, "domains": list(domains)}.get(endpoint, relations)

        self.connector._fetch_paged = paged
        return {n.id: n for n in self.connector.fetch_resource_tree()}

    def test_trailing_slash_is_stripped(self):
        self.assertEqual(self.connector.base_url, "https://collibra.example.com")

    def test_systems_and_tables_become_nodes(self):
        nodes = self._build(
            [self._asset("s1", "CRM", "System"), self._asset("t1", "customers", "Table")], []
        )
        self.assertEqual(nodes["collibra-system-s1"].depth, 0)
        self.assertEqual(nodes["collibra-table-t1"].depth, 1)

    def test_applications_and_datasets_are_recognised(self):
        nodes = self._build(
            [self._asset("s1", "Portal", "Application"), self._asset("t1", "orders", "Data Set")],
            [],
        )
        self.assertIn("collibra-system-s1", nodes)
        self.assertIn("collibra-table-t1", nodes)

    def test_assets_without_an_id_are_skipped(self):
        nodes = self._build([{"name": "x", "type": {"name": "System"}}], [])
        self.assertEqual(nodes, {})

    def test_containment_parents_tables_under_systems(self):
        nodes = self._build(
            [self._asset("s1", "CRM", "System"), self._asset("t1", "customers", "Table")],
            [self._relation("s1", "t1", "Contains")],
        )
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")

    def test_containment_is_direction_agnostic(self):
        nodes = self._build(
            [self._asset("s1", "CRM", "System"), self._asset("t1", "customers", "Table")],
            [self._relation("t1", "s1", "Contains")],
        )
        self.assertEqual(nodes["collibra-table-t1"].parent_id, "collibra-system-s1")

    def test_table_flows_are_recorded(self):
        nodes = self._build(
            [self._asset("t1", "a", "Table"), self._asset("t2", "b", "Table")],
            [self._relation("t1", "t2", "Flows To")],
        )
        self.assertIn("collibra-table-t2", nodes["collibra-table-t1"].connections)

    def test_table_flows_aggregate_into_system_lineage(self):
        nodes = self._build(
            [
                self._asset("s1", "CRM", "System"),
                self._asset("s2", "DWH", "System"),
                self._asset("t1", "a", "Table"),
                self._asset("t2", "b", "Table"),
            ],
            [
                self._relation("s1", "t1", "Contains"),
                self._relation("s2", "t2", "Contains"),
                self._relation("t1", "t2", "Flows To"),
            ],
        )
        self.assertIn("collibra-system-s2", nodes["collibra-system-s1"].connections)

    def test_flows_within_one_system_are_not_self_linked(self):
        nodes = self._build(
            [
                self._asset("s1", "CRM", "System"),
                self._asset("t1", "a", "Table"),
                self._asset("t2", "b", "Table"),
            ],
            [
                self._relation("s1", "t1", "Contains"),
                self._relation("s1", "t2", "Contains"),
                self._relation("t1", "t2", "Flows To"),
            ],
        )
        self.assertEqual(nodes["collibra-system-s1"].connections, [])

    def test_relations_with_missing_endpoints_are_ignored(self):
        nodes = self._build(
            [self._asset("t1", "a", "Table")],
            [{"source": {}, "target": {"id": "t1"}, "type": {"name": "Flows To"}}],
        )
        self.assertEqual(nodes["collibra-table-t1"].connections, [])

    def test_communities_and_domains_form_a_separate_branch(self):
        domains: List[Dict[str, Any]] = [
            {"id": "d1", "name": "Customer Data", "community": {"id": "c1", "name": "Sales"}},
            {"id": "d2", "name": "Orphan Domain"},
        ]
        nodes = self._build([], [], domains)
        self.assertEqual(nodes["collibra-community-c1"].depth, 0)
        self.assertEqual(nodes["collibra-domain-d1"].parent_id, "collibra-community-c1")
        self.assertEqual(nodes["collibra-domain-d1"].depth, 1)
        self.assertIsNone(nodes["collibra-domain-d2"].parent_id)
        self.assertEqual(nodes["collibra-domain-d2"].depth, 0)

    def test_assets_keep_their_ids_and_reference_their_domain(self):
        asset = {**self._asset("s1", "CRM", "System"), "domain": {"id": "d1"}}
        nodes = self._build(
            [asset],
            [],
            [{"id": "d1", "name": "Customer Data", "community": {"id": "c1", "name": "Sales"}}],
        )
        system = nodes["collibra-system-s1"]
        self.assertEqual((system.depth, system.parent_id), (0, None))
        self.assertEqual(system.extra_fields, {"domain": "Customer Data", "community": "Sales"})
        self.assertEqual(system.connections, ["collibra-domain-d1"])

    def test_assets_in_unknown_domains_have_no_domain_link(self):
        asset = {**self._asset("s1", "CRM", "System"), "domain": {"id": "missing"}}
        system = self._build([asset], [])["collibra-system-s1"]
        self.assertEqual(system.connections, [])
        self.assertEqual(system.extra_fields["domain"], "")

    def test_paged_reader_stops_on_a_short_page(self):
        self.session.get.return_value = FakeResponse(payload={"results": [{"id": "a"}]})
        self.assertEqual(len(self.connector._fetch_paged("assets", 500)), 1)

    def test_a_failed_page_fails_the_read(self):
        with self.assertLogs("ardoq_sync.connectors.collibra.CollibraConnector", "ERROR"):
            self.session.get.side_effect = requests.RequestException("down")
            with self.assertRaises(APIError):
                self.connector._fetch_paged("assets", 500)
            self.session.get.side_effect = None
            self.session.get.return_value = FakeResponse(status_code=401)
            with self.assertRaises(APIError):
                self.connector._fetch_paged("assets", 500)

    def test_a_malformed_page_or_more_pages_than_the_limit_fail_the_read(self):
        for payload in ([{"id": "a"}], {"results": {"id": "a"}}):
            with self.subTest(payload=payload):
                self.session.get.return_value = FakeResponse(payload=payload)
                with self.assertRaisesRegex(APIError, "malformed response"):
                    self.connector._fetch_paged("assets", 500)
        self.session.get.return_value = FakeResponse(payload={"results": [{"id": "a"}]})
        with patch("ardoq_sync.connectors.collibra.MAX_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                self.connector._fetch_paged("assets", 1)

    def test_the_endpoint_is_logged_without_control_characters(self):
        self.session.get.return_value = FakeResponse(status_code=502)
        with (
            self.assertLogs("ardoq_sync.connectors.collibra.CollibraConnector", "ERROR") as logs,
            self.assertRaises(APIError),
        ):
            self.connector._fetch_paged("assets\nFORGED", 500)
        self.assertNotIn("\n", logs.output[0])

    def test_a_failure_after_full_pages_is_not_a_short_collection(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"results": [{"id": str(i)} for i in range(500)]}),
            FakeResponse(status_code=502),
        ]
        with (
            self.assertLogs("ardoq_sync.connectors.collibra.CollibraConnector", "ERROR"),
            self.assertRaises(APIError) as raised,
        ):
            self.connector._fetch_paged("assets", 500)
        self.assertIn("page 1", str(raised.exception))


class TestOwnWorkspaces(ConfigSandbox):
    def test_a_connector_names_its_own_workspace_never_the_default(self):
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        Config.ANSIBLE_ARDOQ_WORKSPACE_ID = "ws-ansible"
        Config.ACE_ARDOQ_WORKSPACE_ID = "ws-ace"
        Config.COLLIBRA_ARDOQ_WORKSPACE_ID = None
        ansible = AnsibleConnector(MagicMock(), "https://a.example.com")
        ace = ACEConnector(MagicMock(), "https://b.example.com")
        collibra = CollibraConnector(MagicMock(), "https://c.example.com")
        self.assertEqual(ansible.get_ardoq_workspace_id(), "ws-ansible")
        self.assertEqual(ace.get_ardoq_workspace_id(), "ws-ace")
        self.assertEqual(collibra.get_ardoq_workspace_id(), "")
        # And without its own workspace no connector is built at all.
        Config.COLLIBRA_BASE_URL = "https://c.example.com"
        enabled = FakeFlags(**{FF_CONNECTOR_COLLIBRA: True})
        self.assertIsNone(CollibraConnector.create(enabled, session=MagicMock()))


class TestCollibraAssetTypes(ConfigSandbox):
    def test_assets_are_read_by_their_types_in_id_order(self):
        # Every asset, columns and terms too, was read, and a
        # large catalogue hit the page limit.
        connector = CollibraConnector(MagicMock(), "https://collibra.example.com/")
        queries: List[Tuple[str, Any]] = []

        def paged(endpoint: str, page_size: int, params: Any = None) -> List[Any]:
            queries.append((endpoint, params))
            if endpoint == "assetTypes":
                return [
                    {"id": "type-system", "name": "System"},
                    {"id": "type-table", "name": "Table"},
                    {"id": "type-column", "name": "Column"},
                ]
            return []

        connector._fetch_paged = paged  # type: ignore[method-assign]
        connector.fetch_resource_tree()
        params = dict(queries)
        self.assertEqual(
            params["assets"],
            {"sortField": "ID", "sortOrder": "ASC", "typeIds": ["type-system", "type-table"]},
        )
        self.assertEqual(params["relations"], {"sortField": "ID", "sortOrder": "ASC"})

    def test_without_known_types_every_asset_is_read(self):
        connector = CollibraConnector(MagicMock(), "https://collibra.example.com/")
        seen: Dict[str, Any] = {}

        def paged(endpoint: str, page_size: int, params: Any = None) -> List[Any]:
            seen[endpoint] = params
            return []

        connector._fetch_paged = paged  # type: ignore[method-assign]
        connector.fetch_resource_tree()
        self.assertNotIn("typeIds", seen["assets"])


class TestCollibraSensitivity(ConfigSandbox):
    """Data sensitivity from the configured attribute types, rolled up to systems."""

    TYPE_ID = "12345678-aaaa-bbbb-cccc-1234567890ab"

    def setUp(self) -> None:
        super().setUp()
        self.connector = CollibraConnector(
            MagicMock(), "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
        )
        self.queries: List[Any] = []

    def _build(self, attributes: List[Any], relations: Sequence[Any] = ()):
        assets = [
            {"id": "s1", "name": "CRM", "type": {"name": "System"}},
            {"id": "t1", "name": "customers", "type": {"name": "Table"}},
            {"id": "t2", "name": "orders", "type": {"name": "Table"}},
        ]

        def paged(endpoint: str, page_size: int, params: Any = None):
            self.queries.append((endpoint, page_size, params))
            return {"assets": assets, "domains": [], "attributes": attributes}.get(
                endpoint, list(relations)
            )

        def batches(type_ids: Sequence[str]) -> Iterator[List[Any]]:
            self.queries.append(("attributes", list(type_ids)))
            yield attributes

        self.connector._fetch_paged = paged  # type: ignore[method-assign]
        self.connector._attribute_batches = batches  # type: ignore[method-assign]
        return {n.id: n for n in self.connector.fetch_resource_tree()}

    @staticmethod
    def _attribute(asset_id: str, value: Any) -> Dict[str, Any]:
        return {"asset": {"id": asset_id}, "type": {"id": "x"}, "value": value}

    def contains(self) -> List[Dict[str, Any]]:
        return [
            {"source": {"id": "s1"}, "target": {"id": table}, "type": {"name": "Contains"}}
            for table in ("t1", "t2")
        ]

    def test_attributes_are_read_by_type(self) -> None:
        self._build([])
        self.assertIn(("attributes", [self.TYPE_ID]), self.queries)

    def test_an_attribute_of_an_asset_outside_the_tree_is_not_kept(self) -> None:
        with patch.object(
            self.connector, "_apply_sensitivity", wraps=self.connector._apply_sensitivity
        ) as apply:
            self._build(
                [self._attribute("t1", "Internal"), self._attribute("column-9", "Restricted")]
            )
        self.assertEqual(apply.call_args.args[1], {"t1": "Internal"})

    def paged_connector(self, pages: List[Dict[str, Any]]) -> Tuple[CollibraConnector, MagicMock]:
        session = MagicMock()
        session.get.side_effect = [FakeResponse(payload=page) for page in pages]
        return (
            CollibraConnector(
                session, "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
            ),
            session,
        )

    def test_attributes_are_paged_by_cursor_sorted_by_id(self) -> None:
        connector, session = self.paged_connector(
            [
                {"results": [self._attribute("t1", "Internal")], "offset": -1, "nextCursor": "c1"},
                {"results": [self._attribute("t2", "Public")], "offset": -1, "nextCursor": "c2"},
                {"results": [self._attribute("t1", "Restricted")], "offset": -1},
            ]
        )
        self.assertEqual(connector._fetch_sensitivity(), {"t1": "Restricted", "t2": "Public"})
        queries = [call.kwargs["params"] for call in session.get.call_args_list]
        self.assertEqual([query["cursor"] for query in queries], ["", "c1", "c2"])
        for query in queries:
            self.assertNotIn("offset", query)
            self.assertEqual(
                (query["typeIds"], query["sortField"], query["sortOrder"], query["limit"]),
                ([self.TYPE_ID], "ID", "ASC", 1000),
            )

    def test_a_server_without_cursors_is_read_by_offset(self) -> None:
        full = [self._attribute("t1", "Internal")] * collibra.ATTRIBUTES_PAGE_SIZE
        connector, session = self.paged_connector(
            [
                {"results": full, "offset": 0, "total": 1001},
                {"results": [self._attribute("t2", "Restricted")], "offset": 1000},
            ]
        )
        self.assertEqual(connector._fetch_sensitivity(), {"t1": "Internal", "t2": "Restricted"})
        second = session.get.call_args_list[1].kwargs["params"]
        self.assertEqual(second["offset"], 1000)
        self.assertNotIn("cursor", second)

    def test_a_server_that_refuses_the_cursor_is_read_by_offset(self) -> None:
        session = MagicMock()
        session.get.side_effect = [
            FakeResponse(status_code=400),
            FakeResponse(payload={"results": [self._attribute("t1", "Internal")], "offset": 0}),
        ]
        connector = CollibraConnector(
            session, "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
        )
        with self.assertLogs("ardoq_sync.connectors.collibra", "WARNING"):
            self.assertEqual(connector._fetch_sensitivity(), {"t1": "Internal"})
        retried = session.get.call_args_list[1].kwargs["params"]
        self.assertEqual(retried["offset"], 0)
        self.assertNotIn("cursor", retried)

    def test_a_refusal_that_is_not_about_the_cursor_still_fails_the_source(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(status_code=403)
        connector = CollibraConnector(
            session, "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
        )
        with self.assertLogs("ardoq_sync.connectors.collibra", "WARNING"):
            with self.assertRaises(APIError):
                connector._fetch_sensitivity()
        self.assertEqual(session.get.call_count, 2)

    def test_a_cursor_that_is_not_text_fails_the_source(self) -> None:
        connector, _ = self.paged_connector([{"results": [], "offset": -1, "nextCursor": 7}])
        with self.assertRaisesRegex(APIError, "malformed cursor"):
            connector._fetch_sensitivity()

    def test_cursor_pages_without_end_fail_the_source(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(
            payload={"results": [], "offset": -1, "nextCursor": "again"}
        )
        connector = CollibraConnector(
            session, "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
        )
        with patch.object(collibra, "MAX_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                connector._fetch_sensitivity()
        self.assertEqual(session.get.call_count, 3)

    def test_a_table_carries_its_sensitivity_under_both_spellings(self) -> None:
        nodes = self._build([self._attribute("t1", "<p>Confidential</p>")], self.contains())
        fields = nodes["collibra-table-t1"].extra_fields
        self.assertEqual(
            (fields["Data_Sensitivity"], fields["data_sensitivity"]), ("Confidential",) * 2
        )
        self.assertNotIn("Data_Sensitivity", nodes["collibra-table-t2"].extra_fields)

    def test_a_system_takes_the_most_sensitive_of_its_own_and_its_tables(self) -> None:
        nodes = self._build(
            [
                self._attribute("s1", "Internal"),
                self._attribute("t1", "Confidential"),
                self._attribute("t2", ["Public", "Restricted"]),
            ],
            self.contains(),
        )
        self.assertEqual(nodes["collibra-system-s1"].extra_fields["Data_Sensitivity"], "Restricted")
        self.assertEqual(nodes["collibra-table-t2"].extra_fields["Data_Sensitivity"], "Restricted")

    def test_a_negated_word_does_not_raise_the_rank(self) -> None:
        nodes = self._build(
            [self._attribute("t1", "Unrestricted"), self._attribute("t2", "Internal")],
            self.contains(),
        )
        self.assertEqual(nodes["collibra-system-s1"].extra_fields["Data_Sensitivity"], "Internal")

    def test_values_that_are_not_text_are_ignored(self) -> None:
        nodes = self._build([self._attribute("t1", True), {"value": "Restricted"}])
        self.assertNotIn("Data_Sensitivity", nodes["collibra-table-t1"].extra_fields)

    def test_without_attribute_types_nothing_is_read(self) -> None:
        self.connector.sensitivity_type_ids = []
        self._build([])
        self.assertNotIn("attributes", [endpoint for endpoint, _, _ in self.queries])

    def test_a_failed_attribute_page_fails_the_source(self) -> None:
        session = MagicMock()
        session.get.return_value = FakeResponse(status_code=500)
        connector = CollibraConnector(
            session, "https://collibra.example.com", sensitivity_type_ids=[self.TYPE_ID]
        )
        with self.assertRaises(APIError):
            connector._fetch_sensitivity()

    def test_a_level_that_is_negated_or_inside_a_longer_word_is_not_named(self) -> None:
        for value in (
            "Not Public",
            "not public",
            "non public",
            "non-public",
            "not_public",
            "Not confidential",
            "no restricted data",
            "public-facing",
            "internal-tools",
            "semi-public",
            "Unrestricted",
            "Not classified",
        ):
            with self.subTest(value=value):
                self.assertEqual(sensitivity_rank(value), -1)
        cases = {
            "Highly Confidential": 2,
            "Internal Use Only": 1,
            "Not public, confidential": 2,
            "Public (not restricted)": 0,
            " Restricted \n": 3,
        }
        for value, rank in cases.items():
            with self.subTest(value=value):
                self.assertEqual(sensitivity_rank(value), rank)

    def test_a_table_said_to_be_not_public_does_not_make_its_system_public(self) -> None:
        nodes = self._build(
            [self._attribute("t1", "Not Public"), self._attribute("t2", "Internal")],
            self.contains(),
        )
        self.assertEqual(nodes["collibra-system-s1"].extra_fields["Data_Sensitivity"], "Internal")
        # With nothing else said the text is kept as written, and ranks as no level.
        nodes = self._build([self._attribute("t1", "Not Public")], self.contains())
        kept = nodes["collibra-table-t1"].extra_fields["Data_Sensitivity"]
        self.assertEqual(kept, "Not Public")
        self.assertEqual(sensitivity_rank(kept), -1)

    def test_ranks_follow_the_sensitivity_words(self) -> None:
        cases = {"Secret": 3, "High": 3, "Medium": 2, "internal use": 1, "Public": 0, "Blue": -1}
        for value, rank in cases.items():
            with self.subTest(value=value):
                self.assertEqual(sensitivity_rank(value), rank)


if __name__ == "__main__":
    unittest.main()
