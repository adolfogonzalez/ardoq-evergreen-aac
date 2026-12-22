import json
import logging
import threading
import unittest
from typing import Any, Callable, Dict, List, Optional
from unittest.mock import MagicMock, patch

import requests
from _fake_ardoq import FakeArdoq
from _testsupport import ConfigSandbox, FakeFlags, FakeResponse, make_node

from ardoq_sync.config import Config
from ardoq_sync.sync import client as client_module
from ardoq_sync.sync import multi_client
from ardoq_sync.sync.batch_ops import (
    QUICK_BATCH_SIZE,
    ReadRecord,
    component_depths,
    to_batch_request,
)
from ardoq_sync.sync.client import DEFAULT_BATCH_SIZE, PAGE_SIZE, ArdoqClient, owner_of
from ardoq_sync.sync.link_sets import LinkReconciliation
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.identity_names import keyed_description

DELETE_OP = {"op": "delete", "type": "component", "match": {"where": {"_id": "c1"}}}


def batch_size(request: Dict[str, Any]):
    return sum(len(entries) for section in request.values() for entries in section.values())


class ClientTestCase(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t-prod", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t-uat", "org_label": "uat"},
        }
        Config.ARDOQ_API_TOKEN = "t-default"
        self.session = MagicMock()
        # Batch pacing would otherwise add a real second per chunk.
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self, **kwargs: Any):
        return ArdoqClient(session=self.session, **kwargs)


class TestConstruction(ClientTestCase):
    def test_defaults_to_the_highest_priority_environment(self):
        self.assertEqual(self.client().base_url, "https://prod.example.com")

    def test_bearer_token_and_org_header_are_set(self):
        headers = self.client().headers
        self.assertEqual(headers["Authorization"], "Bearer t-prod")
        self.assertEqual(headers["X-org"], "prod")

    def test_org_header_is_omitted_when_unset(self):
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t", "org_label": None}
        }
        self.assertNotIn("X-org", self.client().headers)

    def test_override_trims_a_trailing_slash(self):
        self.assertEqual(
            self.client(base_url_override="https://x.example.com/").base_url,
            "https://x.example.com",
        )

    def test_missing_environments_is_a_configuration_error(self):
        Config.ARDOQ_ENVIRONMENTS = {}
        with self.assertRaises(ConfigurationError):
            self.client()

    def test_missing_token_is_a_configuration_error(self):
        Config.ARDOQ_API_TOKEN = ""
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "", "org_label": None}
        }
        with self.assertRaises(ConfigurationError):
            self.client()


class TestBatchPush(ClientTestCase):
    def test_empty_operations_make_no_request(self):
        self.client().push_batch([])
        self.session.post.assert_not_called()

    def test_operations_are_chunked(self):
        self.session.post.return_value = FakeResponse()
        self.client().push_batch([DELETE_OP] * (DEFAULT_BATCH_SIZE * 2 + 1))
        self.assertEqual(self.session.post.call_count, 3)

    def test_each_chunk_is_within_the_size_limit(self):
        self.session.post.return_value = FakeResponse()
        self.client().push_batch([DELETE_OP] * (DEFAULT_BATCH_SIZE + 5))
        for call in self.session.post.call_args_list:
            self.assertLessEqual(batch_size(call.kwargs["json"]), DEFAULT_BATCH_SIZE)

    def test_requests_carry_authentication(self):
        self.session.post.return_value = FakeResponse()
        self.client().push_batch([DELETE_OP])
        self.assertIn("Authorization", self.session.post.call_args.kwargs["headers"])

    def test_requests_have_a_timeout(self):
        self.session.post.return_value = FakeResponse()
        self.client().push_batch([DELETE_OP])
        self.assertIsNotNone(self.session.post.call_args.kwargs.get("timeout"))

    def test_a_request_larger_than_the_quick_size_is_given_the_long_timeout(self):
        # Thirty seconds were sized for a hundred operations; five thousand in one
        # request would be cut off and sent again. It is the request sent that
        # counts: a few operations under a large batch size are still quick.
        self.session.post.return_value = FakeResponse()
        Config.ARDOQ_BATCH_SIZE = DEFAULT_BATCH_SIZE
        for sent, expected in (
            (1, client_module.HTTP_TIMEOUT_LONG),
            (QUICK_BATCH_SIZE, client_module.HTTP_TIMEOUT_LONG),
            (QUICK_BATCH_SIZE + 1, client_module.HTTP_TIMEOUT_ATOMIC),
        ):
            with self.subTest(sent=sent):
                operations = [
                    {"op": "delete", "type": "component", "match": {"where": {"_id": f"c{i}"}}}
                    for i in range(sent)
                ]
                self.client().push_batch(operations)
                self.assertEqual(self.session.post.call_args.kwargs["timeout"], expected)
        self.client().push_batch([DELETE_OP], atomic=True)
        self.assertEqual(
            self.session.post.call_args.kwargs["timeout"], client_module.HTTP_TIMEOUT_ATOMIC
        )

    def test_network_failure_raises_api_error(self):
        self.session.post.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.client().push_batch([DELETE_OP])

    def test_http_error_raises_api_error(self):
        self.session.post.return_value = FakeResponse(
            status_code=500, raise_for_status=requests.HTTPError("500")
        )
        with self.assertRaises(APIError):
            self.client().push_batch([DELETE_OP])


class TestBatchRequestFormat(unittest.TestCase):
    """The documented /api/v2/batch body: https://developer.ardoq.com/api-guides/batch/about/"""

    def test_component_upsert_uses_unique_by_and_body(self):
        request = to_batch_request(
            [
                {
                    "op": "upsert",
                    "type": "component",
                    "batchId": "b1",
                    "match": {"type": "component", "where": {"rootWorkspace": "ws", "name": "A"}},
                    "data": {"rootWorkspace": "ws", "name": "A", "typeId": "t", "parent": "b0"},
                }
            ]
        )
        self.assertEqual(
            request,
            {
                "components": {
                    "upsert": [
                        {
                            "batchId": "b1",
                            "uniqueBy": ["name", "rootWorkspace"],
                            "body": {
                                "rootWorkspace": "ws",
                                "name": "A",
                                "typeId": "t",
                                "parent": "b0",
                            },
                        }
                    ]
                }
            },
        )

    def test_reference_upsert_drops_root_workspace(self):
        request = to_batch_request(
            [
                {
                    "op": "upsert",
                    "type": "reference",
                    "match": {
                        "uniqueBy": ["source", "target", "type"],
                        "where": {"source": "a", "target": "b", "type": 2},
                    },
                    "data": {
                        "rootWorkspace": "ws",
                        "source": "a",
                        "target": "b",
                        "type": 2,
                        "description": "Connects",
                    },
                }
            ]
        )
        self.assertEqual(
            request,
            {
                "references": {
                    "upsert": [
                        {
                            "uniqueBy": ["source", "target", "type"],
                            "body": {
                                "source": "a",
                                "target": "b",
                                "type": 2,
                                "description": "Connects",
                            },
                        }
                    ]
                }
            },
        )

    def test_deletes_by_id_and_by_match(self):
        request = to_batch_request(
            [
                {"op": "delete", "type": "reference", "match": {"where": {"_id": "r1"}}},
                DELETE_OP,
                {
                    "op": "delete",
                    "type": "component",
                    "match": {"where": {"rootWorkspace": "ws", "name": "Gone"}},
                },
            ]
        )
        self.assertEqual(
            request,
            {
                "references": {"delete": [{"id": "r1"}]},
                "components": {
                    "delete": [
                        {"id": "c1"},
                        {"match": {"rootWorkspace": "ws", "name": "Gone"}},
                    ]
                },
            },
        )

    def test_mapper_output_round_trips_into_the_documented_shape(self):
        from ardoq_sync.models import ResourceNode
        from ardoq_sync.sync.mapper import ArdoqModelMapper

        nodes = [
            ResourceNode(id="root", name="Root", depth=0, source="S"),
            ResourceNode(id="child", name="Child", depth=1, source="S", parent_id="root"),
        ]
        request = to_batch_request(ArdoqModelMapper().build_ops(nodes, "ws"))
        self.assertEqual(set(request), {"components", "references"})
        self.assertEqual(len(request["components"]["upsert"]), 2)
        self.assertEqual(request["references"]["upsert"][0]["body"]["source"], "root")

    def test_unknown_operations_are_refused(self):
        for op in (
            {"op": "upsert"},
            {"op": "replace", "type": "component"},
            {"op": "upsert", "type": "workspace"},
        ):
            with self.subTest(op=op), self.assertRaises(ValueError):
                to_batch_request([op])

    def test_creates_carry_a_body_and_updates_name_their_record(self):
        request = to_batch_request(
            [
                {
                    "op": "create",
                    "type": "component",
                    "batchId": "old-id",
                    "data": {
                        "rootWorkspace": "ws",
                        "name": "A",
                        "typeId": "t",
                        "customFields": {"owner": "x"},
                    },
                },
                {
                    "op": "update",
                    "type": "component",
                    "match": {"where": {"_id": "c9"}},
                    "data": {"name": "B", "parent": "old-id"},
                },
                {
                    "op": "create",
                    "type": "reference",
                    "data": {"rootWorkspace": "ws", "source": "old-id", "target": "c9", "type": 2},
                },
                {
                    "op": "update",
                    "type": "reference",
                    "match": {"where": {"_id": "r9"}},
                    "data": {"description": "calls"},
                },
            ]
        )
        self.assertEqual(
            request,
            {
                "components": {
                    "create": [
                        {
                            "batchId": "old-id",
                            "body": {
                                "rootWorkspace": "ws",
                                "name": "A",
                                "typeId": "t",
                                "customFields": {"owner": "x"},
                            },
                        }
                    ],
                    "update": [
                        {
                            "id": "c9",
                            "ifVersionMatch": "latest",
                            "body": {"name": "B", "parent": "old-id"},
                        }
                    ],
                },
                "references": {
                    "create": [{"body": {"source": "old-id", "target": "c9", "type": 2}}],
                    "update": [
                        {"id": "r9", "ifVersionMatch": "latest", "body": {"description": "calls"}}
                    ],
                },
            },
        )

    def test_an_update_without_an_id_is_refused(self):
        with self.assertRaises(ValueError):
            to_batch_request(
                [
                    {
                        "op": "update",
                        "type": "component",
                        "match": {"where": {"name": "A"}},
                        "data": {},
                    }
                ]
            )

    def test_upserts_are_never_mixed_with_creates_or_updates_of_the_same_kind(self):
        # Ardoq rejects such a request; refusing it here names the cause.
        upsert = {
            "op": "upsert",
            "type": "component",
            "match": {"where": {"rootWorkspace": "ws", "name": "A"}},
            "data": {"rootWorkspace": "ws", "name": "A"},
        }
        create = {"op": "create", "type": "component", "data": {"name": "B"}}
        with self.assertRaisesRegex(ValueError, "cannot upsert and create or update"):
            to_batch_request([upsert, create])
        reference = {
            "op": "create",
            "type": "reference",
            "data": {"source": "a", "target": "b", "type": 1},
        }
        self.assertEqual(set(to_batch_request([upsert, reference])), {"components", "references"})


class TestPagination(ClientTestCase):
    def test_single_short_page_stops_immediately(self):
        self.session.get.return_value = FakeResponse(payload={"values": [{"_id": "c1"}]})
        self.assertEqual(len(self.client().fetch_components("ws1")), 1)
        self.assertEqual(self.session.get.call_count, 1)

    def test_full_pages_are_followed(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"values": [{"_id": str(i)} for i in range(PAGE_SIZE)]}),
            FakeResponse(payload={"values": [{"_id": "last"}]}),
        ]
        self.assertEqual(len(self.client().fetch_components("ws1")), PAGE_SIZE + 1)

    def test_offset_advances_between_pages(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"values": [{"_id": str(i)} for i in range(PAGE_SIZE)]}),
            FakeResponse(payload={"values": []}),
        ]
        self.client().fetch_components("ws1")
        offsets = [c.kwargs["params"]["offset"] for c in self.session.get.call_args_list]
        self.assertEqual(offsets, [0, PAGE_SIZE])

    def test_reaching_the_page_limit_fails_instead_of_truncating(self):
        # A server that ignores `offset` must not spin forever, and the pages read are
        # not the workspace.
        self.session.get.return_value = FakeResponse(payload={"values": [{"_id": "x"}] * PAGE_SIZE})
        with patch("ardoq_sync.sync.client.MAX_PAGES", 3):
            with self.assertLogs("ardoq_sync.sync.client", "ERROR"):
                with self.assertRaisesRegex(APIError, r"Pagination limit \(3 pages\).*'ws1'"):
                    self.client().fetch_components("ws1")
        self.assertEqual(self.session.get.call_count, 3)

    def test_embedded_response_shape_is_understood(self):
        self.session.get.return_value = FakeResponse(
            payload={"_embedded": {"components": [{"_id": "c1"}]}}
        )
        self.assertEqual(len(self.client().fetch_components("ws1")), 1)

    def test_bare_list_response_is_understood(self):
        self.session.get.return_value = FakeResponse(payload=[{"_id": "c1"}])
        self.assertEqual(len(self.client().fetch_components("ws1")), 1)

    def test_unexpected_shape_raises_api_error(self):
        self.session.get.return_value = FakeResponse(payload="unexpected")
        with self.assertRaises(APIError):
            self.client().fetch_components("ws1")

    def test_malformed_json_raises_api_error(self):
        self.session.get.return_value = FakeResponse(payload=ValueError("bad"))
        with self.assertRaises(APIError):
            self.client().fetch_components("ws1")

    def test_references_use_their_own_endpoint(self):
        self.session.get.return_value = FakeResponse(payload={"values": []})
        self.client().fetch_references("ws1")
        self.assertIn("/references", self.session.get.call_args.args[0])


class TestModelTreePush(ClientTestCase):
    def tree(self):
        return [
            make_node("p", "P"),
            make_node("q", "Q"),
            make_node("a", "X", 1, parent_id="p"),
            make_node("b", "X", 1, parent_id="q"),
        ]

    def test_a_direct_push_qualifies_the_caller_s_nodes_first(self):
        client, nodes = self.client(), self.tree()
        with patch.object(client, "push_qualified_tree") as push:
            client.push_model_tree(nodes, "ws1")
        push.assert_called_once_with(nodes, "ws1")
        self.assertEqual([n.name for n in nodes], ["P", "Q", "X (P)", "X (Q)"])

    def test_a_qualified_push_reads_the_nodes_and_never_renames_one(self):
        client, nodes = self.client(), self.tree()
        with (
            patch.object(client, "fetch_metamodel", return_value={}),
            patch.object(client, "push_batch") as push,
        ):
            client.push_qualified_tree(nodes, "ws1")
        self.assertEqual([n.name for n in nodes], ["P", "Q", "X", "X"])
        push.assert_called_once()


class TestWorkspaceOperations(ClientTestCase):
    def test_workspace_listing_survives_an_unset_response(self):
        self.session.get.side_effect = requests.RequestException("down")
        with self.assertRaises(APIError):
            self.client().fetch_workspaces()

    def test_single_page_workspace_listings_are_read(self):
        for payload in ([{"_id": "w1"}], {"values": [{"_id": "w1"}]}):
            with self.subTest(payload=payload):
                self.session.get.reset_mock()
                self.session.get.return_value = FakeResponse(payload=payload)
                self.assertEqual(self.client().fetch_workspaces(), [{"_id": "w1"}])
                self.assertEqual(self.session.get.call_count, 1)

    def test_workspace_pages_are_followed_on_the_same_host(self):
        self.session.get.side_effect = [
            FakeResponse(
                payload={
                    "values": [{"_id": "w1"}],
                    "_links": {"next": {"href": "/api/v2/workspaces?page=2"}},
                }
            ),
            FakeResponse(
                payload={
                    "values": [{"_id": "w2"}],
                    "_links": {
                        "next": {"href": "https://prod.example.com/api/v2/workspaces?page=3"}
                    },
                }
            ),
            FakeResponse(payload={"values": [{"_id": "w3"}], "_links": {}}),
        ]
        workspaces = self.client().fetch_workspaces()
        self.assertEqual([w["_id"] for w in workspaces], ["w1", "w2", "w3"])
        self.assertEqual(
            [c.args[0] for c in self.session.get.call_args_list],
            [
                "https://prod.example.com/api/v2/workspaces",
                "https://prod.example.com/api/v2/workspaces?page=2",
                "https://prod.example.com/api/v2/workspaces?page=3",
            ],
        )

    def test_a_workspace_page_on_another_host_is_refused(self):
        for href in (
            "https://evil.example.com/api/v2/workspaces?page=2",
            "http://prod.example.com/api/v2/workspaces?page=2",
            "//evil.example.com/steal",
        ):
            with self.subTest(href=href):
                self.session.get.reset_mock()
                self.session.get.side_effect = None
                self.session.get.return_value = FakeResponse(
                    payload={"values": [{"_id": "w1"}], "_links": {"next": {"href": href}}}
                )
                with self.assertLogs("ardoq_sync.sync.client", "ERROR"):
                    with self.assertRaisesRegex(APIError, "another host"):
                        self.client().fetch_workspaces()
                self.assertEqual(self.session.get.call_count, 1)

    def test_workspace_listing_stops_at_the_page_limit(self):
        self.session.get.return_value = FakeResponse(
            payload={"values": [], "_links": {"next": {"href": "/api/v2/workspaces?page=n"}}}
        )
        with patch("ardoq_sync.sync.client.MAX_PAGES", 3):
            with self.assertLogs("ardoq_sync.sync.client", "ERROR"):
                with self.assertRaisesRegex(APIError, "Pagination limit"):
                    self.client().fetch_workspaces()
        self.assertEqual(self.session.get.call_count, 3)

    def test_delete_sends_authentication(self):
        # Regression: the DELETE was issued without headers, so it was anonymous.
        self.session.delete.return_value = FakeResponse(status_code=204)
        self.client().delete_workspace("ws1")
        self.assertIn("Authorization", self.session.delete.call_args.kwargs["headers"])

    def test_delete_accepts_the_documented_success_codes(self):
        for status in (200, 202, 204):
            with self.subTest(status=status):
                self.session.delete.reset_mock()
                self.session.delete.return_value = FakeResponse(status_code=status)
                self.assertIsNone(self.client().delete_workspace("ws1"))
                self.session.delete.assert_called_once()
                url = self.session.delete.call_args.args[0]
                self.assertTrue(url.endswith("/api/v2/workspaces/ws1"), url)

    def test_delete_failure_raises_api_error(self):
        self.session.delete.return_value = FakeResponse(status_code=403)
        with self.assertRaises(APIError):
            self.client().delete_workspace("ws1")

    def test_purge_builds_one_delete_per_component(self):
        self.session.get.return_value = FakeResponse(
            payload={"values": [{"_id": "c1"}, {"_id": "c2"}]}
        )
        self.session.post.return_value = FakeResponse()
        self.client().purge_workspace("ws1")
        request = self.session.post.call_args.kwargs["json"]
        self.assertEqual(request, {"components": {"delete": [{"id": "c1"}, {"id": "c2"}]}})

    def test_purge_of_an_empty_workspace_makes_no_request(self):
        self.session.get.return_value = FakeResponse(payload={"values": []})
        self.client().purge_workspace("ws1")
        self.session.post.assert_not_called()

    def test_components_without_an_id_are_not_deleted(self):
        self.session.get.return_value = FakeResponse(payload={"values": [{"name": "no id"}]})
        self.client().purge_workspace("ws1")
        self.session.post.assert_not_called()


class TestMetamodelCache(ClientTestCase):
    def test_metamodel_is_cached_per_workspace(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"componentModel": "m1"}),
            FakeResponse(payload={"componentTypes": []}),
        ]
        client = self.client()
        first = client.fetch_metamodel("ws1")
        second = client.fetch_metamodel("ws1")
        self.assertIs(first, second)
        self.assertEqual(self.session.get.call_count, 2)

    def test_a_workspace_id_is_logged_without_control_characters(self):
        self.session.get.side_effect = requests.ConnectionError("down")
        with (
            self.assertLogs("ardoq_sync.sync.client", "ERROR") as logs,
            self.assertRaises(APIError),
        ):
            self.client().fetch_metamodel("ws1\nFORGED log line")
        self.assertNotIn("\n", logs.output[0])
        self.assertIn("ws1", logs.output[0])

    def test_missing_component_model_raises(self):
        self.session.get.return_value = FakeResponse(payload={})
        with self.assertRaises(APIError):
            self.client().fetch_metamodel("ws1")

    def test_legacy_model_endpoint_is_tried_on_404(self):
        self.session.get.side_effect = [
            FakeResponse(payload={"componentModel": "m1"}),
            FakeResponse(status_code=404),
            FakeResponse(payload={"componentTypes": []}),
        ]
        self.client().fetch_metamodel("ws1")
        self.assertIn("/api/model/m1", self.session.get.call_args_list[2].args[0])


class TestDeletionRecords(ClientTestCase):
    """Every deletion the platform makes is audited per item and environment."""

    def events(self, records: List[logging.LogRecord]) -> List[Dict[str, Any]]:
        return [json.loads(record.getMessage()) for record in records]

    def test_each_deleted_item_is_audited_with_its_reason_and_trigger(self):
        self.session.post.return_value = FakeResponse(payload={})
        operations = [
            DELETE_OP,
            {"op": "delete", "type": "reference", "match": {"where": {"_id": "r1"}}},
            {
                "op": "delete",
                "type": "component",
                "match": {"where": {"rootWorkspace": "ws1", "name": "Legacy App"}},
            },
            {
                "op": "upsert",
                "type": "component",
                "match": {"where": {"name": "Kept"}},
                "data": {"name": "Kept"},
            },
        ]
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.client().push_batch(operations, "ws1", deletion_reason="purge", trigger="operator")
        events = self.events(logs.records)
        self.assertEqual(
            [(e["event"], e["item"]) for e in events],
            [
                ("ardoq.component.deleted", "c1"),
                ("ardoq.reference.deleted", "r1"),
                ("ardoq.component.deleted", "Legacy App"),
            ],
        )
        self.assertTrue(
            all(
                (e["environment"], e["workspace_id"], e["reason"], e["trigger"])
                == ("prod.example.com", "ws1", "purge", "operator")
                for e in events
            )
        )

    def test_a_failed_chunk_records_no_deletion(self):
        self.session.post.return_value = FakeResponse(
            status_code=500, raise_for_status=requests.HTTPError("500")
        )
        with self.assertNoLogs("ardoq_sync.audit", "INFO"), self.assertRaises(APIError):
            self.client().push_batch([DELETE_OP], "ws1", deletion_reason="catalog_gc")

    def test_unknown_reasons_and_triggers_are_refused(self):
        with self.assertRaises(ValueError):
            self.client().push_batch([DELETE_OP], "ws1", deletion_reason="because")
        with self.assertRaises(ValueError):
            self.client().push_batch([DELETE_OP], "ws1", trigger="someone")

    def test_purges_and_workspace_deletions_are_operator_deletions(self):
        self.session.get.return_value = FakeResponse(payload={"values": [{"_id": "c1"}]})
        self.session.post.return_value = FakeResponse(payload={})
        self.session.delete.return_value = FakeResponse(status_code=204)
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.client().purge_workspace("ws1")
            self.client().delete_workspace("ws1")
        events = [(e["event"], e["reason"], e["trigger"]) for e in self.events(logs.records)]
        self.assertEqual(
            events,
            [
                ("ardoq.component.deleted", "purge", "operator"),
                ("ardoq.workspace.deleted", "workspace_delete", "operator"),
            ],
        )


class TestOwnedComponentDeletion(ClientTestCase):
    def test_owner_is_the_last_provenance_line(self):
        self.assertEqual(owner_of("x\n\nSource: AWS | Type: AWS-S3-Bucket"), "AWS")
        self.assertEqual(owner_of("Source: GitHub | Type: GitHubRepository"), "GitHub")
        self.assertEqual(owner_of("Source: A | Type: t\nSource: B | Type: t"), "B")
        for description in (None, "", "Synced from Azure. Type: VM", "Added by hand"):
            self.assertIsNone(owner_of(description))

    def test_the_knowledge_base_is_owned_by_the_library_whichever_source_it_was_pushed_as(self):
        for description in (
            "Source: IriusRiskLibrary | Type: Threat",
            "d\n\nSource: IriusRisk | Type: Threat",
            "Source: IriusRisk | Type: Weakness",
            "Source: IriusRisk | Type: Countermeasure",
        ):
            with self.subTest(description=description):
                self.assertEqual(owner_of(description), "IriusRiskLibrary")
        for description in (
            "Source: IriusRisk | Type: IriusRiskThreat",
            "Source: IriusRisk | Type: IriusRiskComponent",
            "Source: IriusRisk | Type:",
        ):
            with self.subTest(description=description):
                self.assertEqual(owner_of(description), "IriusRisk")

    def test_only_owned_components_with_an_orphan_name_are_deleted_by_id(self):
        components = [
            {"_id": "own", "name": "Gone", "description": "Source: AWS | Type: t"},
            {"_id": "foreign", "name": "Gone", "description": "Source: Azure | Type: t"},
            {"_id": "manual", "name": "Gone", "description": "Hand-made"},
            {"_id": "kept", "name": "Kept", "description": "Source: AWS | Type: t"},
        ]
        self.session.get.return_value = FakeResponse(payload={"values": components})
        self.session.post.return_value = FakeResponse(payload={})
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            left = self.client().delete_owned_components("ws1", ["Gone"], ["AWS", "ThreatEngine"])
        body = self.session.post.call_args.kwargs["json"]
        self.assertEqual(body, {"components": {"delete": [{"id": "own"}]}})
        # Another source's and a person's namesakes were never asked about.
        self.assertEqual(left, {})
        event = json.loads(logs.records[-1].getMessage())
        self.assertEqual(
            (event["item"], event["reason"], event["trigger"]), ("own", "orphan", "automatic")
        )

    def test_an_orphan_that_holds_a_component_being_kept_is_kept_all_the_way_up(self):
        owned = "Source: AWS | Type: t"
        components = [
            {"_id": "root", "name": "Gone root", "description": owned},
            {"_id": "mid", "name": "Gone mid", "description": owned, "parent": "root"},
            {"_id": "leaf", "name": "Kept", "description": owned, "parent": "mid"},
            {"_id": "side", "name": "Gone side", "description": owned, "parent": "root"},
            {"_id": "lone", "name": "Gone lone", "description": owned},
            {"_id": "child", "name": "Gone child", "description": owned, "parent": "lone"},
        ]
        self.session.get.return_value = FakeResponse(payload={"values": components})
        self.session.post.return_value = FakeResponse(payload={})
        names = ["Gone root", "Gone mid", "Gone side", "Gone lone", "Gone child"]
        left = self.client().delete_owned_components("ws1", names, ["AWS"])
        deleted = self.session.post.call_args.kwargs["json"]["components"]["delete"]
        # "mid" holds a component that stays, and "root" holds "mid"; children first.
        self.assertEqual(deleted, [{"id": "child"}, {"id": "side"}, {"id": "lone"}])
        # Each name left is given with the environment that left it.
        self.assertEqual(
            left, {"Gone mid": ["prod.example.com"], "Gone root": ["prod.example.com"]}
        )

    def test_of_two_components_that_share_a_name_the_one_that_holds_nothing_goes(self):
        owned = "Source: AWS | Type: t"
        components = [
            {"_id": "up", "name": "Up", "description": owned},
            {"_id": "free", "name": "Twin", "description": owned, "parent": "up"},
            {"_id": "held", "name": "Twin", "description": owned},
            {"_id": "note", "name": "Note", "description": "A person's note", "parent": "held"},
        ]
        self.session.get.return_value = FakeResponse(payload={"values": components})
        self.session.post.return_value = FakeResponse(payload={})
        left = self.client().delete_owned_components("ws1", ["Twin", "Up"], ["AWS"])
        deleted = self.session.post.call_args.kwargs["json"]["components"]["delete"]
        # The twin that holds the note stays, and its name is said to be left.
        self.assertEqual(deleted, [{"id": "free"}, {"id": "up"}])
        self.assertEqual(left, {"Twin": ["prod.example.com"]})

    def test_a_deep_chain_of_orphans_is_settled_in_one_pass(self):
        owned = "Source: AWS | Type: t"
        depth = 60
        components: List[Dict[str, Any]] = [
            {"_id": f"c{i}", "name": f"Gone {i}", "description": owned, "parent": f"c{i - 1}"}
            for i in range(1, depth)
        ]
        components.append({"_id": "c0", "name": "Gone 0", "description": owned})
        components.append(
            {"_id": "kept", "name": "Kept", "description": owned, "parent": f"c{depth - 1}"}
        )
        self.session.get.return_value = FakeResponse(payload={"values": components})
        with patch("ardoq_sync.sync.client.component_depths", wraps=component_depths) as walked:
            left = self.client().delete_owned_components(
                "ws1", [f"Gone {i}" for i in range(depth)], ["AWS"]
            )
        # The component kept at the bottom keeps every orphan above it.
        self.session.post.assert_not_called()
        self.assertEqual(sorted(left), sorted(f"Gone {i}" for i in range(depth)))
        self.assertEqual(walked.call_count, 1)

    def test_nothing_owned_means_no_request(self):
        self.session.get.return_value = FakeResponse(payload={"values": []})
        self.assertEqual(self.client().delete_owned_components("ws1", ["Gone"], ["AWS"]), {})
        self.session.post.assert_not_called()


class TestMultiClientFanOut(ConfigSandbox):
    def setUp(self):
        super().setUp()
        Config.ARDOQ_ENVIRONMENTS = {
            4: {"url": "https://prod.example.com", "token": "t1", "org_label": "prod"},
            3: {"url": "https://uat.example.com", "token": "t2", "org_label": "uat"},
        }
        self.flags = FakeFlags()
        patcher = patch("ardoq_sync.sync.client.time.sleep")
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def _multi(self, prod: MagicMock, uat: MagicMock):
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[prod, uat]):
            return ArdoqMultiClient(self.flags)

    def flat(self, name: str, source: str = "Entrio") -> Dict[str, Any]:
        return {"_id": name, "name": name, "description": f"Synced from {source}. Type: N/A"}

    def test_a_drifted_environment_loses_the_flat_items_its_source_dropped(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        uat.fetch_components.return_value = [
            *(self.flat(f"Kept {n}") for n in range(9)),
            self.flat("Dropped"),
            self.flat("Other source", "Collibra"),
            {"_id": "h", "name": "By hand", "description": "made by a person"},
        ]
        keep = {f"Kept {n}" for n in range(9)}
        multi.reconcile_carried_flat_items("ws-1", keep, "Entrio")
        operations, workspace = uat.push_batch.call_args.args
        self.assertEqual(workspace, "ws-1")
        self.assertEqual(
            [(op["op"], op["match"]["where"]["name"]) for op in operations],
            [("delete", "Dropped")],
        )
        self.assertEqual(uat.push_batch.call_args.kwargs["deletion_reason"], "catalog_gc")
        # The primary was never behind, so nothing is read from or sent to it.
        prod.fetch_components.assert_not_called()
        prod.push_batch.assert_not_called()

    def test_too_many_missing_flat_items_are_not_deleted_unseen(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        uat.fetch_components.return_value = [self.flat(f"Item {n}") for n in range(10)]
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "ERROR"):
            multi.reconcile_carried_flat_items("ws-1", {"Item 0"}, "Entrio")
        uat.push_batch.assert_not_called()
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def test_an_environment_that_never_drifted_is_left_alone(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        multi.reconcile_carried_flat_items("ws-1", set(), "Entrio")
        uat.fetch_components.assert_not_called()

    def owned(self, name: str, source: str = "AWS") -> Dict[str, Any]:
        return {"_id": name, "name": name, "description": f"Source: {source} | Type: Server"}

    def test_the_names_any_environment_left_are_said_left_with_where(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        prod.delete_owned_components.return_value = {"Kept in prod": ["prod.example.com"]}
        uat.delete_owned_components.return_value = {
            "Kept in uat": ["uat.example.com"],
            "Kept in prod": ["uat.example.com"],
        }
        left = multi.delete_owned_components("ws-1", ["Kept in prod", "Kept in uat"], ["AWS"])
        # Each environment is named by its label, not by its client's host.
        self.assertEqual(left, {"Kept in prod": ["PROD", "UAT"], "Kept in uat": ["UAT"]})
        for environment in (prod, uat):
            environment.delete_owned_components.assert_called_once_with(
                "ws-1", ["Kept in prod", "Kept in uat"], ["AWS"]
            )
        # An answer that is no mapping of names says nothing.
        prod.delete_owned_components.return_value = None
        uat.delete_owned_components.return_value = ["Kept in uat"]
        self.assertEqual(multi.delete_owned_components("ws-1", ["Kept in uat"], ["AWS"]), {})
        # Nor does a secondary that cannot be reached; the catch-up of drift
        # deletes what it missed.
        prod.delete_owned_components.return_value = {"Kept in prod": ["prod.example.com"]}
        uat.delete_owned_components.side_effect = APIError("down")
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            left = multi.delete_owned_components("ws-1", ["Kept in prod"], ["AWS"])
        self.assertEqual(left, {"Kept in prod": ["PROD"]})
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def test_what_a_catch_up_must_leave_keeps_the_environment_drifted(self):
        held = {"_id": "held", "name": "Held\nthere", "description": "Source: AWS | Type: Server"}
        finding = {
            "_id": "f",
            "name": "Finding",
            "parent": "held",
            "description": "Source: AWS security findings | Type: Finding",
        }
        for dependants in ((), ("AWS security findings",)):
            with self.subTest(dependants=dependants):
                prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
                multi = self._multi(prod, uat)
                multi.carry_drift([3])
                uat.fetch_components.return_value = [self.owned("Kept"), held, finding]
                uat.delete_owned_components.return_value = {"Held\nthere": ["uat.example.com"]}
                logger = "ardoq_sync.sync.multi_client.ArdoqMultiClient"
                with self.assertLogs(logger, "WARNING") as logs:
                    for _ in range(2):
                        multi.reconcile_carried_orphans("ws-1", {"Kept"}, ["AWS"], dependants)
                # Said once a run, with the name made safe for a log line.
                (line,) = logs.output
                self.assertIn("UAT keeps 1 orphan(s) in workspace 'ws-1'", line)
                self.assertNotIn("Held\nthere", line)
                # A full run that reached it does not level it: the next run asks again.
                self.assertEqual(multi.drifted_environments(full_run=True), [3])
                multi = self._multi(prod, uat)
                multi.carry_drift([3])
                uat.delete_owned_components.return_value = {}
                multi.reconcile_carried_orphans("ws-1", {"Kept"}, ["AWS"], dependants)
                self.assertEqual(multi.drifted_environments(full_run=True), [])

    def test_a_catch_up_says_what_each_workspace_leaves_of_one_name(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        uat.fetch_components.return_value = [self.owned("Region"), self.owned("Zone")]
        uat.delete_owned_components.return_value = {"Region": ["uat.example.com"]}
        logger = "ardoq_sync.sync.multi_client.ArdoqMultiClient"
        with self.assertLogs(logger, "WARNING") as logs:
            for workspace in ("ws-a", "ws-b", "ws-a", "ws-b"):
                multi.reconcile_carried_orphans(workspace, set(), ["AWS"])
        # Each workspace's region is said once in the run, the second as well.
        first, second = logs.output
        self.assertIn("UAT keeps 1 orphan(s) in workspace 'ws-a'", first)
        self.assertIn("UAT keeps 1 orphan(s) in workspace 'ws-b'", second)
        for line in (first, second):
            self.assertTrue(line.endswith("is caught up again next run: Region"), line)

    def test_a_catch_up_counts_a_person_it_leaves_and_never_names_them(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        person = self.owned("jane.doe", "AWS")
        person["description"] = keyed_description(str(person["description"]), "id-jane")
        odd = {"_id": "odd", "name": ["not", "a", "name"], "description": person["description"]}
        uat.fetch_components.return_value = [person, odd, self.owned("Region")]
        uat.delete_owned_components.return_value = {
            "jane.doe": ["uat.example.com"],
            "Region": ["uat.example.com"],
        }
        logger = "ardoq_sync.sync.multi_client.ArdoqMultiClient"
        with self.assertLogs(logger, "WARNING") as logs:
            multi.reconcile_carried_orphans("ws-1", set(), ["AWS"])
        (line,) = logs.output
        self.assertIn("UAT keeps 2 orphan(s) in workspace 'ws-1'", line)
        self.assertTrue(line.endswith("is caught up again next run."), line)
        self.assertNotIn("jane", line)
        self.assertNotIn("Region", line)
        self.assertEqual(multi.drifted_environments(full_run=True), [3])
        # Where the person is not among what is left, what is left is named.
        uat.delete_owned_components.return_value = {"Region": ["uat.example.com"]}
        with self.assertLogs(logger, "WARNING") as logs:
            multi.reconcile_carried_orphans("ws-2", set(), ["AWS"])
        (line,) = logs.output
        self.assertTrue(line.endswith("is caught up again next run: Region"), line)

    def test_a_catch_up_that_leaves_many_names_gives_ten(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        names = [f"Held {i:02d}" for i in range(12)]
        uat.fetch_components.return_value = [self.owned(name) for name in names]
        uat.delete_owned_components.return_value = {name: ["uat.example.com"] for name in names}
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING") as logs:
            multi.reconcile_carried_orphans("ws-1", set(), ["AWS"])
        (line,) = logs.output
        self.assertIn("UAT keeps 12 orphan(s)", line)
        self.assertIn("Held 09 and 2 more", line)
        self.assertNotIn("Held 10", line)

    def test_a_drifted_environment_loses_the_orphans_it_missed(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        uat.fetch_components.return_value = [
            self.owned("Kept"),
            self.owned("Missed b"),
            self.owned("Missed a"),
            self.owned("Another source", "Azure"),
            {"name": "No id", "description": "Source: AWS | Type: Server"},
            {"_id": "n", "name": 7, "description": "Source: AWS | Type: Server"},
            {"_id": "h", "name": "By hand", "description": "made by a person"},
        ]
        multi.reconcile_carried_orphans("ws-1", {"Kept"}, ["AWS"])
        uat.delete_owned_components.assert_called_once_with(
            "ws-1", ["Missed a", "Missed b"], ["AWS"]
        )
        prod.fetch_components.assert_not_called()
        prod.delete_owned_components.assert_not_called()
        # Caught up: a full run now records the environment as level again.
        self.assertEqual(multi.drifted_environments(full_run=True), [])

    def test_orphan_catch_up_that_cannot_read_leaves_the_environment_drifted(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        # A full run that had pushed to it without a failure would clear its drift.
        multi._record_push(3, succeeded=True)
        self.assertEqual(multi.drifted_environments(full_run=True), [])
        uat.fetch_components.side_effect = APIError("unreachable")
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            multi.reconcile_carried_orphans("ws-1", set(), ["AWS"])
        uat.delete_owned_components.assert_not_called()
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def test_orphan_catch_up_sends_nothing_when_nothing_was_missed(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.reconcile_carried_orphans("ws-1", set(), ["AWS"])
        uat.fetch_components.assert_not_called()
        multi.carry_drift([3])
        uat.fetch_components.return_value = [self.owned("Kept")]
        multi.reconcile_carried_orphans("ws-1", {"Kept"}, ["AWS"])
        uat.delete_owned_components.assert_not_called()

    def test_flat_catch_up_that_cannot_read_leaves_the_environment_drifted(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        multi.carry_drift([3])
        multi._record_push(3, succeeded=True)
        self.assertEqual(multi.drifted_environments(full_run=True), [])
        uat.fetch_components.side_effect = APIError("unreachable")
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            multi.reconcile_carried_flat_items("ws-1", set(), "Entrio")
        uat.push_batch.assert_not_called()
        self.assertEqual(multi.drifted_environments(full_run=True), [3])

    def test_a_client_that_cannot_be_closed_does_not_keep_the_others_open(self):
        prod, uat = MagicMock(spec=ArdoqClient), MagicMock(spec=ArdoqClient)
        multi = self._multi(prod, uat)
        prod.close.side_effect = OSError("socket already gone")
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING"):
            multi.close()
        uat.close.assert_called_once_with()

    def test_environments_are_registered_in_priority_order(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        self.assertEqual([env_id for env_id, _ in multi._clients], [4, 3])
        self.assertIs(multi.primary, prod)

    def test_each_environment_s_client_is_given_its_own_workspace_routes(self):
        Config.ARDOQ_WORKSPACE_ROUTES = {3: {"ws1": "uat-ws1"}}
        with patch(
            "ardoq_sync.sync.multi_client.ArdoqClient", side_effect=[MagicMock(), MagicMock()]
        ) as cls:
            ArdoqMultiClient(self.flags)
        routes = [call.kwargs["workspace_routes"] for call in cls.call_args_list]
        self.assertEqual(routes, [{}, {"ws1": "uat-ws1"}])

    def test_environments_list_every_client_highest_priority_first(self):
        prod, uat = MagicMock(), MagicMock()
        environments = self._multi(prod, uat).environments()
        self.assertEqual(
            [(e.priority, e.label, e.host) for e in environments],
            [(4, "PROD", "prod.example.com"), (3, "UAT", "uat.example.com")],
        )
        self.assertEqual([e.client for e in environments], [prod, uat])

    def test_each_environment_maps_with_its_own_metamodel_when_pushed_concurrently(self) -> None:
        """Both secondaries load their metamodel before either builds operations,
        the interleaving that mixed type IDs when SyncManager shared one mapper. The
        fix is structural (push_model_tree takes no mapper); this guards the result."""
        Config.ARDOQ_ENVIRONMENTS = {
            **Config.ARDOQ_ENVIRONMENTS,
            2: {"url": "https://qa.example.com", "token": "t3", "org_label": "qa"},
        }
        Config.TYPE_REGISTRY = {"S_0": "Application"}
        barrier = threading.Barrier(2, timeout=5)
        sent: Dict[str, List[Dict[str, Any]]] = {}

        class Environment(ArdoqClient):
            """Serves its own metamodel and records the operations it is sent."""

            def __init__(self, label: str, type_id: str, wait: bool) -> None:
                super().__init__(
                    base_url_override=f"https://{label}.example.com",
                    token_override="t",
                    session=MagicMock(),
                )
                self.label, self.wait = label, wait
                self.metamodel = {"componentTypes": [{"_id": type_id, "name": "Application"}]}

            def fetch_metamodel(self, workspace_id: str) -> Dict[str, Any]:
                if self.wait:
                    barrier.wait()
                return self.metamodel

            def push_batch(
                self,
                operations: List[Dict[str, Any]],
                workspace_id: Optional[str] = None,
                deletion_reason: str = "sync",
                trigger: str = "automatic",
                atomic: bool = False,
            ) -> None:
                sent.setdefault(self.label, operations)

        clients = [
            Environment("prod", "ct-prod", False),
            Environment("uat", "ct-uat", True),
            Environment("qa", "ct-qa", True),
        ]
        with patch("ardoq_sync.sync.multi_client.ArdoqClient", side_effect=clients):
            multi = ArdoqMultiClient(self.flags)
        multi.push_model_tree([make_node("a", "A", depth=0, source="S")], "ws1")
        for label in ("prod", "uat", "qa"):
            with self.subTest(environment=label):
                type_ids = {op["data"]["typeId"] for op in sent[label] if op["type"] == "component"}
                self.assertEqual(type_ids, {f"ct-{label}"})

    def test_primary_failure_aborts_before_any_secondary_runs(self):
        prod, uat = MagicMock(), MagicMock()
        prod.push_batch.side_effect = RuntimeError("prod down")
        multi = self._multi(prod, uat)
        with self.assertRaises(RuntimeError):
            multi.push_batch([DELETE_OP], "ws1")
        uat.push_batch.assert_not_called()

    def test_secondaries_receive_the_same_payload(self):
        prod, uat = MagicMock(), MagicMock()
        self._multi(prod, uat).push_batch([DELETE_OP], "ws1")
        prod.push_batch.assert_called_once()
        uat.push_batch.assert_called_once()

    def test_link_reconciliation_returns_the_primary_environment_s_result(self):
        prod, uat = MagicMock(), MagicMock()
        prod.reconcile_cross_workspace_links.return_value = LinkReconciliation(
            unresolved=["Orders -> acme/missing"]
        )
        uat.reconcile_cross_workspace_links.return_value = LinkReconciliation()
        result = self._multi(prod, uat).reconcile_cross_workspace_links(
            [], "ws-arch", "ws-gh", 7, None
        )
        self.assertEqual(result.unresolved, ["Orders -> acme/missing"])
        uat.reconcile_cross_workspace_links.assert_called_once()

    def test_a_tree_is_qualified_once_and_no_environment_renames_it(self):
        prod, uat = MagicMock(), MagicMock()
        nodes = [
            make_node("p", "P"),
            make_node("q", "Q"),
            make_node("a", "X", 1, parent_id="p"),
            make_node("b", "X", 1, parent_id="q"),
        ]
        self._multi(prod, uat).push_model_tree(nodes, "ws1")
        self.assertEqual([n.name for n in nodes], ["P", "Q", "X (P)", "X (Q)"])
        for environment in (prod, uat):
            with self.subTest(environment=environment):
                environment.push_qualified_tree.assert_called_once_with(nodes, "ws1")
                environment.push_model_tree.assert_not_called()

    def test_a_failing_secondary_does_not_fail_the_run(self):
        prod, uat = MagicMock(), MagicMock()
        uat.push_batch.side_effect = RuntimeError("uat down")
        self._multi(prod, uat).push_batch([DELETE_OP], "ws1")
        self.assertEqual(uat.push_batch.call_count, 3)  # retried before drift alert

    def test_environment_statuses_record_pushes_and_drift(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        before = multi.environment_statuses()
        self.assertEqual(
            [(s.label, s.role, s.host, s.drift_status) for s in before],
            [
                ("PROD", "primary", "prod.example.com", "unknown"),
                ("UAT", "secondary", "uat.example.com", "unknown"),
            ],
        )
        multi.push_batch([DELETE_OP], "ws1")
        pushed = {s.label: s for s in multi.environment_statuses()}
        self.assertEqual(pushed["UAT"].drift_status, "in_sync")
        self.assertIsNotNone(pushed["PROD"].last_push_at)
        uat.push_batch.side_effect = RuntimeError("uat down")
        multi.push_batch([DELETE_OP], "ws1")
        drifted = {s.label: s for s in multi.environment_statuses()}
        self.assertEqual(drifted["UAT"].drift_status, "drifted")
        self.assertEqual(drifted["UAT"].last_push_at, pushed["UAT"].last_push_at)

    def test_reads_are_served_by_the_primary_only(self):
        prod, uat = MagicMock(), MagicMock()
        multi = self._multi(prod, uat)
        multi.fetch_components("ws1")
        multi.fetch_references("ws1")
        multi.fetch_workspaces()
        self.assertEqual(uat.method_calls, [])

    def test_missing_environments_is_a_configuration_error(self):
        Config.ARDOQ_ENVIRONMENTS = {}
        with self.assertRaises(ConfigurationError):
            ArdoqMultiClient(self.flags)

    def test_secondary_retries_back_off(self):
        prod, uat = MagicMock(), MagicMock()
        uat.push_batch.side_effect = RuntimeError("uat down")
        self._multi(prod, uat).push_batch([DELETE_OP], "ws1")
        self.assertEqual([c.args for c in self.sleep.call_args_list], [(1,), (2,)])

    def test_drift_alerts_are_logged_by_the_multi_client_module(self):
        # The logger was named after ardoq_sync.sync.client.
        prod, uat = MagicMock(), MagicMock()
        uat.push_batch.side_effect = RuntimeError("uat down")
        with self.assertLogs("ardoq_sync.sync.multi_client.ArdoqMultiClient", "WARNING") as logs:
            self._multi(prod, uat).push_batch([DELETE_OP], "ws1")
        self.assertEqual(
            [r.levelname for r in logs.records], ["WARNING", "WARNING", "WARNING", "ERROR"]
        )
        self.assertIn("definitively out of sync", logs.records[-1].getMessage())


class TestMultiClientModule(unittest.TestCase):
    def test_the_client_module_no_longer_re_exports_the_multi_client(self):
        # client.py imported multi_client at its end to re-export it.
        # The labels live in the blueprint's environment table now (ADR 0031).
        self.assertFalse(hasattr(client_module, "ENVIRONMENT_LABELS"))
        for name in (
            "SECONDARY_SYNC_ATTEMPTS",
            "ArdoqEnvironment",
            "ArdoqMultiClient",
            "EnvironmentStatus",
            "label_for",
        ):
            with self.subTest(name=name):
                self.assertFalse(hasattr(client_module, name))
                self.assertTrue(hasattr(multi_client, name))

    def test_the_package_exports_both_clients(self):
        from ardoq_sync import sync

        self.assertIs(sync.ArdoqClient, ArdoqClient)
        self.assertIs(sync.ArdoqMultiClient, multi_client.ArdoqMultiClient)
        self.assertEqual({"ArdoqClient", "ArdoqMultiClient"} - set(sync.__all__), set())

    def test_unknown_priorities_get_a_generic_label(self):
        self.assertEqual(multi_client.label_for(4), "PROD")
        self.assertEqual(multi_client.label_for(7), "ENV-7")

    def test_the_multi_client_module_imports_cleanly_on_its_own(self):
        import subprocess
        import sys

        code = "import ardoq_sync.sync.multi_client as m; print(m.ArdoqMultiClient.__name__)"
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code], capture_output=True, text=True, check=False
        )
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "ArdoqMultiClient"))


if __name__ == "__main__":
    unittest.main()


class TestIdsInPaths(unittest.TestCase):
    def test_an_id_is_one_path_segment(self) -> None:
        from ardoq_sync.sync.client import _segment

        self.assertEqual(_segment("abc123", "model ID"), "abc123")
        self.assertEqual(_segment("a/b?x=1#f", "model ID"), "a%2Fb%3Fx%3D1%23f")
        for climbing in ("..", ".", ""):
            with self.subTest(value=climbing), self.assertRaises(APIError):
                _segment(climbing, "workspace ID")


class TestReadsKeptAcrossWrites(unittest.TestCase):
    def test_a_write_of_references_keeps_the_components_read(self) -> None:
        from ardoq_sync.sync.batch_ops import WorkspaceReads

        reads = WorkspaceReads()
        fetched: List[str] = []

        def components() -> List[Dict[str, Any]]:
            fetched.append("components")
            return [{"_id": "c"}]

        def references() -> List[Dict[str, Any]]:
            fetched.append("references")
            return [{"_id": "r"}]

        reads.read("components", "ws-1", components)
        reads.read("references", "ws-1", references)
        reads.forget(["ws-1"], ("references",))
        reads.read("components", "ws-1", components)
        reads.read("references", "ws-1", references)
        self.assertEqual(fetched, ["components", "references", "references"])
        reads.forget([None])
        reads.read("components", "ws-1", components)
        self.assertEqual(fetched[-1], "components")

    def test_a_copy_of_a_kept_record_is_the_readers_own(self) -> None:
        import copy
        import pickle

        record = ReadRecord({"_id": "c1", "fields": {"a": [1]}})
        copies: List[Dict[str, Any]] = [
            copy.copy(record),
            copy.deepcopy(record),
            pickle.loads(pickle.dumps(record)),  # noqa: S301
        ]
        for made in copies:
            self.assertNotIsInstance(made, ReadRecord)
            self.assertEqual(made, record)
            made["_id"] = "changed"
        deep = copy.deepcopy(record)
        deep["fields"]["a"].append(2)
        self.assertEqual(record, {"_id": "c1", "fields": {"a": [1]}})

    def test_readers_share_the_kept_records_and_cannot_change_them(self) -> None:
        import json

        from ardoq_sync.sync.batch_ops import WorkspaceReads

        reads = WorkspaceReads()
        first = reads.read("components", "ws-1", lambda: [{"_id": "c", "name": "App"}])
        second = reads.read("components", "ws-1", lambda: [])
        # One record, however many readers; each reader's list is its own.
        self.assertIs(first[0], second[0])
        self.assertIsNot(first, second)
        first.clear()
        self.assertEqual(len(reads.read("components", "ws-1", lambda: [])), 1)
        record = second[0]
        changes: List[Callable[[], object]] = [
            lambda: record.__setitem__("name", "Other"),
            lambda: record.__delitem__("name"),
            lambda: record.pop("name"),
            lambda: record.popitem(),
            lambda: record.setdefault("x", 1),
            lambda: record.update(name="Other"),
            record.clear,
            lambda: record.__ior__({"name": "Other"}),
        ]
        for change in changes:
            with self.assertRaisesRegex(TypeError, "copy it before changing it"):
                change()
        self.assertEqual(record, {"_id": "c", "name": "App"})
        # It reads as the dict it is, and a copy is the reader's to change.
        self.assertEqual(json.loads(json.dumps(record)), {"_id": "c", "name": "App"})
        own = dict(record)
        own["name"] = "Mine"
        self.assertEqual(record["name"], "App")

    def test_a_components_read_a_references_write_overlapped_is_still_kept(self) -> None:
        from ardoq_sync.sync.batch_ops import WorkspaceReads

        reads = WorkspaceReads()
        calls: List[int] = []

        def slow() -> List[Dict[str, Any]]:
            calls.append(1)
            reads.forget(["ws-1"], ("references",))
            return [{"_id": "c"}]

        reads.read("components", "ws-1", slow)
        reads.read("components", "ws-1", slow)
        self.assertEqual(len(calls), 1)

        def overlapped() -> List[Dict[str, Any]]:
            calls.append(1)
            reads.forget(["ws-2"])
            return [{"_id": "c"}]

        reads.read("components", "ws-2", overlapped)
        reads.read("components", "ws-2", overlapped)
        self.assertEqual(len(calls), 3)


class TestTheFakeRefusesWhatArdoqRefuses(unittest.TestCase):
    """The double the client's tests run against is as strict as its assumptions."""

    def setUp(self) -> None:
        self.server = FakeArdoq()
        self.ws = self.server.create_workspace("Estate")

    def upsert(self, *entries: Dict[str, Any]) -> None:
        self.server._apply_batch({"components": {"upsert": list(entries)}})

    def entry(self, name: str, batch_id: Optional[str] = None, **body: Any) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "uniqueBy": ["name", "rootWorkspace"],
            "body": {"rootWorkspace": self.ws, "name": name, **body},
        }
        if batch_id is not None:
            entry["batchId"] = batch_id
        return entry

    def test_an_upsert_that_creates_needs_a_type(self) -> None:
        with self.assertRaisesRegex(ValueError, "typeId"):
            self.upsert(self.entry("New"))
        self.upsert(self.entry("New", typeId="ct-1"))
        # Updating it by upsert needs none.
        self.upsert(self.entry("New", description="again"))
        self.assertEqual(self.server.component_named(self.ws, "New")["description"], "again")  # type: ignore[index]

    def test_an_upsert_may_not_set_a_calculated_field(self) -> None:
        self.server.contexts[self.ws] = {
            "customFields": [{"apiKey": "risk_score", "calculated": True}]
        }
        with self.assertRaisesRegex(ValueError, "risk_score"):
            self.upsert(self.entry("New", typeId="ct-1", customFields={"risk_score": 3}))

    def test_a_batch_id_names_one_record_and_holds_no_space(self) -> None:
        with self.assertRaisesRegex(ValueError, "defined twice"):
            self.upsert(
                self.entry("A", "same", typeId="ct-1"), self.entry("B", "same", typeId="ct-1")
            )
        with self.assertRaisesRegex(ValueError, "Invalid batchId"):
            self.upsert(self.entry("C", "has space", typeId="ct-1"))
        # The same record named twice by one batchId, as a repeated upsert does, stands.
        self.upsert(self.entry("D", "d", typeId="ct-1"), self.entry("D", "d", typeId="ct-1"))
