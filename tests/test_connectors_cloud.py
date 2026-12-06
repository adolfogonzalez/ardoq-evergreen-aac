import hashlib
import json
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple, Union
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags

from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import (
    AI_RESOURCE_TYPES,
    TARGET_RESOURCE_TYPES,
    AWSConnector,
    comparable_properties,
    with_arn,
)
from ardoq_sync.connectors.azure import RESOURCE_GRAPH_QUERY, AzureConnector
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.runtime_resources import resource_keys
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_FEATURE_AWS_AI_DISCOVERY

STACK_TAG = "aws:cloudformation:stack-name"


def by_depth(nodes: List[ResourceNode], depth: int):
    return [n for n in nodes if n.depth == depth]


class TestAWSConnector(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = AWSConnector(MagicMock(), "eu-west-1")

    def _tree(self, resources: List[Any]):
        self.connector.fetch_data = lambda: resources
        return self.connector.fetch_resource_tree()

    def test_the_default_workspace_is_never_another_source_s(self):
        # create() builds no connector without its own workspace, so there is no
        # case in which its records would belong in the default one.
        Config.AWS_ARDOQ_WORKSPACE_ID = None
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "")

    def test_workspace_override_is_preferred(self):
        Config.AWS_ARDOQ_WORKSPACE_ID = "ws-aws"
        Config.ARDOQ_WORKSPACE_ID = "ws-default"
        self.assertEqual(self.connector.get_ardoq_workspace_id(), "ws-aws")

    def test_no_client_yields_no_data(self):
        self.assertEqual(AWSConnector(None, "eu-west-1").fetch_data(), [])

    def test_empty_inventory_yields_no_tree(self):
        self.assertEqual(self._tree([]), [])

    def test_tree_is_account_type_resource(self):
        nodes = self._tree(
            [
                {"TypeName": "AWS::EC2::Instance", "Identifier": "i-1", "Properties": {}},
            ]
        )
        self.assertEqual(len(by_depth(nodes, 0)), 1)
        self.assertEqual(len(by_depth(nodes, 1)), 1)
        self.assertEqual(len(by_depth(nodes, 2)), 1)
        self.assertEqual(by_depth(nodes, 2)[0].parent_id, by_depth(nodes, 1)[0].id)
        self.assertEqual(by_depth(nodes, 1)[0].parent_id, by_depth(nodes, 0)[0].id)

    def test_a_node_keeps_only_the_properties_anything_compares(self):
        # Every node kept Cloud Control's whole Properties document.
        arn = "arn:aws:rds:eu-west-1:123456789012:db:orders-" + "x" * 300
        nodes = self._tree(
            [
                {
                    "TypeName": "AWS::RDS::DBInstance",
                    "Identifier": "orders",
                    "Properties": {
                        "Arn": arn,
                        "MultiAZ": True,
                        "BackupRetentionPeriod": 7,
                        "StorageEncrypted": False,
                        "Engine": "postgres",
                        "Endpoint": None,
                        "Policy": "p" * 300,
                        "AssociatedRoles": [{"RoleArn": "arn:aws:iam::1:role/r"}],
                        "Tags": [{"Key": "owner", "Value": "team"}],
                        "MasterUserSecret": {"SecretArn": "arn:aws:secretsmanager:1:secret"},
                    },
                }
            ]
        )
        kept = by_depth(nodes, 2)[0].extra_fields
        self.assertEqual(
            kept["properties"],
            {
                "Arn": arn,
                "MultiAZ": True,
                "BackupRetentionPeriod": 7,
                "StorageEncrypted": False,
                "Engine": "postgres",
                "Endpoint": None,
            },
        )
        self.assertEqual(kept["tags"], {"owner": "team"})

    def test_stack_tags_link_to_a_stack_node_that_exists(self):
        nodes = self._tree(
            [
                {
                    "TypeName": "AWS::EC2::Instance",
                    "Identifier": "i-1",
                    "Properties": {
                        "Tags": [{"Key": "aws:cloudformation:stack-name", "Value": "web"}]
                    },
                },
                {
                    "TypeName": "AWS::S3::Bucket",
                    "Identifier": "b-1",
                    "Properties": {"Tags": {"aws:cloudformation:stack-name": "web"}},
                },
            ]
        )
        stacks = [n for n in nodes if n.resource_type == "AWS-CloudFormation-Stack"]
        self.assertEqual(
            [(s.name, s.depth, s.parent_id) for s in stacks], [("web", 1, "aws-eu-west-1")]
        )
        ids = {n.id for n in nodes}
        for resource in by_depth(nodes, 2):
            self.assertTrue(set(resource.connections) <= ids, resource.connections)

    def test_rds_and_lambda_are_target_types(self):
        self.assertIn("AWS::RDS::DBInstance", TARGET_RESOURCE_TYPES)
        self.assertIn("AWS::Lambda::Function", TARGET_RESOURCE_TYPES)

    def listed(self, flags: Any) -> List[str]:
        client = MagicMock()
        client.get_paginator.return_value.paginate.return_value = []
        AWSConnector(client, "eu-west-1", flags=flags).fetch_data()
        return [
            call.kwargs["TypeName"]
            for call in client.get_paginator.return_value.paginate.call_args_list
        ]

    def test_the_bedrock_types_are_listed_only_with_their_flag_on(self):
        # ADR 0030: a type Cloud Control lacks in a region fails the source.
        for flags in (None, FakeFlags(), FakeFlags(**{FF_FEATURE_AWS_AI_DISCOVERY: False})):
            with self.subTest(flags=flags):
                self.assertEqual(self.listed(flags), list(TARGET_RESOURCE_TYPES))
        self.assertEqual(len(TARGET_RESOURCE_TYPES), 4)
        on = self.listed(FakeFlags(**{FF_FEATURE_AWS_AI_DISCOVERY: True}))
        self.assertEqual(on, [*TARGET_RESOURCE_TYPES, *AI_RESOURCE_TYPES])
        self.assertEqual(
            AI_RESOURCE_TYPES,
            ("AWS::Bedrock::Agent", "AWS::Bedrock::Guardrail", "AWS::Bedrock::KnowledgeBase"),
        )
        self.assertNotIn("AWS::SageMaker::Endpoint", on)

    def test_a_failing_bedrock_type_fails_the_source(self):
        client = MagicMock()
        good = MagicMock()
        good.paginate.return_value = []
        client.get_paginator.side_effect = [good] * 4 + [RuntimeError("UnsupportedActionException")]
        connector = AWSConnector(
            client, "eu-west-1", flags=FakeFlags(**{FF_FEATURE_AWS_AI_DISCOVERY: True})
        )
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"):
            with self.assertRaises(APIError) as raised:
                connector.fetch_data()
        self.assertIn("AWS::Bedrock::Agent", str(raised.exception))

    def test_a_bedrock_arn_is_kept_under_arn_whichever_property_holds_it(self):
        arn = "arn:aws:bedrock:eu-west-1:123456789012:agent/AB12CD34EF"
        for name in ("AgentArn", "GuardrailArn", "KnowledgeBaseArn"):
            with self.subTest(name=name):
                properties = {name: arn, "Instruction": {"nested": "x" * 10}}
                self.assertEqual(with_arn(properties)["Arn"], arn)
                kept = comparable_properties(with_arn(properties))
                self.assertEqual((kept["Arn"], kept[name]), (arn, arn))
                self.assertNotIn("Instruction", kept)
        own = {"Arn": "arn:aws:s3:::b", "AgentArn": arn}
        self.assertIs(with_arn(own), own)
        self.assertNotIn("Arn", with_arn({"AgentArn": "urn:other"}))
        self.assertNotIn("Arn", with_arn({"AgentArn": 7}))

    def test_a_listed_bedrock_agent_is_indexed_by_its_arn(self):
        arn = "arn:aws:bedrock:eu-west-1:123456789012:agent/AB12CD34EF"
        client = MagicMock()
        page = {
            "TypeName": "AWS::Bedrock::Agent",
            "ResourceDescriptions": [
                {
                    "Identifier": "AB12CD34EF",
                    "Properties": json.dumps({"AgentArn": arn, "AgentName": "claims"}),
                }
            ],
        }
        client.get_paginator.return_value.paginate.side_effect = [[], [], [], [], [page], [], []]
        connector = AWSConnector(
            client, "eu-west-1", flags=FakeFlags(**{FF_FEATURE_AWS_AI_DISCOVERY: True})
        )
        agent = by_depth(connector.resource_tree_from(connector.fetch_data()), 2)[0]
        self.assertEqual(resource_keys("aws", agent)[1], arn.lower())

    def test_vpc_is_a_field_and_ids_are_unchanged(self):
        nodes = self._tree(
            [
                {
                    "TypeName": "AWS::EC2::Instance",
                    "Identifier": "i-1",
                    "Properties": {"VpcId": "vpc-1"},
                },
                {
                    "TypeName": "AWS::Lambda::Function",
                    "Identifier": "fn",
                    "Properties": {"VpcConfig": {"VpcId": "vpc-2"}},
                },
                {"TypeName": "AWS::S3::Bucket", "Identifier": "b", "Properties": {}},
            ]
        )
        resources = {n.extra_fields["identifier"]: n for n in by_depth(nodes, 2)}
        self.assertEqual(resources["i-1"].extra_fields["vpc_id"], "vpc-1")
        self.assertEqual(resources["fn"].extra_fields["vpc_id"], "vpc-2")
        self.assertEqual(resources["b"].extra_fields["vpc_id"], "")
        self.assertEqual(resources["i-1"].extra_fields["region"], "eu-west-1")
        self.assertEqual(resources["i-1"].id, "aws-eu-west-1#AWS-EC2-Instance#i-1")

    def test_resource_types_are_grouped(self):
        nodes = self._tree(
            [
                {"TypeName": "AWS::EC2::Instance", "Identifier": "i-1", "Properties": {}},
                {"TypeName": "AWS::EC2::Instance", "Identifier": "i-2", "Properties": {}},
                {"TypeName": "AWS::S3::Bucket", "Identifier": "b-1", "Properties": {}},
            ]
        )
        self.assertEqual(len(by_depth(nodes, 1)), 2)
        self.assertEqual(len(by_depth(nodes, 2)), 3)

    def test_stack_tag_as_a_mapping_creates_a_connection(self):
        nodes = self._tree(
            [
                {
                    "TypeName": "AWS::EC2::Instance",
                    "Identifier": "i-1",
                    "Properties": {"Tags": {STACK_TAG: "my-stack"}},
                }
            ]
        )
        self.assertEqual(by_depth(nodes, 2)[0].connections, ["aws-eu-west-1#stack#my-stack"])

    def test_stack_tag_as_a_key_value_list_creates_a_connection(self):
        # Regression: Cloud Control returns this shape; a mapping was assumed.
        nodes = self._tree(
            [
                {
                    "TypeName": "AWS::EC2::Instance",
                    "Identifier": "i-1",
                    "Properties": {"Tags": [{"Key": STACK_TAG, "Value": "my-stack"}]},
                }
            ]
        )
        self.assertEqual(by_depth(nodes, 2)[0].connections, ["aws-eu-west-1#stack#my-stack"])

    def test_unusable_tag_shapes_are_ignored(self) -> None:
        unusable: Tuple[Any, ...] = (
            None,
            "not-tags",
            [],
            {},
            ["str"],
            [{"Key": "other", "Value": "v"}],
            [{"Key": STACK_TAG}],
        )
        for tags in unusable:
            nodes = self._tree(
                [
                    {
                        "TypeName": "AWS::EC2::Instance",
                        "Identifier": "i-1",
                        "Properties": {"Tags": tags},
                    }
                ]
            )
            self.assertEqual(by_depth(nodes, 2)[0].connections, [], tags)

    def test_name_falls_back_through_properties_to_identifier(self):
        nodes = self._tree(
            [
                {"TypeName": "T", "Identifier": "id-1", "Properties": {"Name": "Named"}},
                {"TypeName": "T", "Identifier": "id-2", "Properties": {"InstanceId": "i-abc"}},
                {"TypeName": "T", "Identifier": "id-3", "Properties": {}},
            ]
        )
        self.assertEqual([n.name for n in by_depth(nodes, 2)], ["Named", "i-abc", "id-3"])

    def test_each_resource_takes_the_type_its_page_was_listed_for(self):
        # Cloud Control names the type once per page, so every
        # real resource became "AWS-Unknown".
        client = MagicMock()
        paginator = MagicMock()

        def pages(TypeName: str, PaginationConfig: Dict[str, int]) -> List[Dict[str, Any]]:
            # Cloud Control's default page is smaller than its largest.
            assert PaginationConfig == {"PageSize": 100}
            return [
                {
                    "TypeName": TypeName,
                    "ResourceDescriptions": [{"Identifier": f"id-{TypeName}", "Properties": "{}"}],
                }
            ]

        paginator.paginate.side_effect = pages
        client.get_paginator.return_value = paginator
        connector = AWSConnector(client, "eu-west-1")
        results = connector.fetch_data()
        self.assertEqual([r["TypeName"] for r in results], list(TARGET_RESOURCE_TYPES))
        tree = connector.resource_tree_from(results)
        resources = [n for n in tree if n.depth == 2]
        self.assertEqual(
            sorted(n.resource_type for n in resources),
            sorted(t.replace("::", "-") for t in TARGET_RESOURCE_TYPES),
        )
        self.assertNotIn("AWS-Unknown", {n.resource_type for n in tree})

    def test_a_resource_with_unparseable_properties_is_kept_without_them(self):
        # Dropped, it would read as deleted.
        client = MagicMock()
        paginator = MagicMock()
        paginator.paginate.return_value = [
            {
                "ResourceDescriptions": [
                    {"Identifier": "good", "Properties": '{"a": 1}'},
                    {"Identifier": "bad", "Properties": "{not json"},
                    {"Identifier": "list", "Properties": "[1, 2]"},
                ]
            }
        ]
        client.get_paginator.return_value = paginator
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            results = AWSConnector(client, "eu-west-1").fetch_data()
        # The mocked paginator returns the same page for every target type.
        self.assertEqual(
            [(r["Identifier"], r["Properties"]) for r in results],
            [("good", {"a": 1}), ("bad", {}), ("list", {})] * len(TARGET_RESOURCE_TYPES),
        )

    def test_more_pages_of_a_type_than_the_bound_fail_the_source(self):
        client = MagicMock()
        paginator = MagicMock()

        def endless(**kwargs: Any) -> Any:
            return iter([{"ResourceDescriptions": [{"Identifier": "x", "Properties": "{}"}]}] * 5)

        paginator.paginate.side_effect = endless
        client.get_paginator.return_value = paginator
        with patch.object(AWSConnector, "MAX_PAGES_PER_TYPE", 4):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR") as logs:
                with self.assertRaisesRegex(APIError, "more than 4 pages of AWS::EC2::Instance"):
                    AWSConnector(client, "eu-west-1").fetch_data()
        # Logged once: the bound is not wrapped as a second, generic failure.
        self.assertEqual(len(logs.output), 1)

    def test_a_failing_resource_type_fails_the_source(self):
        # The other types alone would read as the failed type's resources deleted.
        client = MagicMock()
        good = MagicMock()
        good.paginate.return_value = [
            {"ResourceDescriptions": [{"Identifier": "ok", "Properties": "{}"}]}
        ]
        client.get_paginator.side_effect = [good, RuntimeError("denied\nforged")]
        with (
            self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"),
            self.assertRaises(APIError) as raised,
        ):
            AWSConnector(client, "eu-west-1").fetch_data()
        self.assertIn(TARGET_RESOURCE_TYPES[1], str(raised.exception))
        self.assertNotIn("\n", str(raised.exception))


class TestAzureConnector(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = AzureConnector(MagicMock(), "sub-1234567890")

    def _tree(self, resources: List[Dict[str, Any]]):
        self.connector.fetch_data = lambda: resources
        return self.connector.fetch_resource_tree()

    def test_no_client_yields_no_data(self):
        self.assertEqual(AzureConnector(None, "sub").fetch_data(), [])

    def test_regions_are_grouped_and_normalised(self):
        nodes = self._tree(
            [
                {
                    "id": "/r/1",
                    "name": "vm1",
                    "type": "Microsoft.Compute",
                    "location": "West Europe",
                },
                {
                    "id": "/r/2",
                    "name": "vm2",
                    "type": "Microsoft.Compute",
                    "location": "west europe",
                },
            ]
        )
        regions = by_depth(nodes, 1)
        self.assertEqual([r.name for r in regions], ["west-europe"])
        self.assertEqual(len(by_depth(nodes, 2)), 2)

    def test_missing_location_becomes_global(self):
        nodes = self._tree([{"id": "/r/1", "name": "vm1"}])
        self.assertEqual(by_depth(nodes, 1)[0].name, "global")

    def test_the_location_is_a_field_of_each_resource(self):
        # The location was only a tree level, so the Region of
        # every Azure resource scored as missing.
        nodes = self._tree([{"id": "/r/1", "name": "vm1", "location": "westeurope"}])
        self.assertEqual(by_depth(nodes, 2)[0].extra_fields["location"], "westeurope")
        self.assertNotIn("location", by_depth(self._tree([{"id": "/r/2"}]), 2)[0].extra_fields)

    def test_tags_are_carried_into_extra_fields(self):
        nodes = self._tree([{"id": "/r/1", "name": "vm1", "tags": {"Owner": "a@b.com"}}])
        self.assertEqual(by_depth(nodes, 2)[0].extra_fields["tags"], {"Owner": "a@b.com"})

    def test_resource_group_is_queried_and_kept_as_a_field(self):
        self.assertIn("resourceGroup", RESOURCE_GRAPH_QUERY)
        nodes = self._tree([{"id": "/r/1", "name": "vm1", "resourceGroup": "rg-app"}])
        resource = by_depth(nodes, 2)[0]
        self.assertEqual(resource.extra_fields["resource_group"], "rg-app")
        self.assertEqual(resource.parent_id, "sub-1234567890#global")

    def test_root_label_uses_the_subscription_suffix(self):
        self.assertIn("1234567890"[-8:], self._tree([{"id": "1", "name": "n"}])[0].name)

    def test_node_ids_fit_the_batch_id_limit_and_stay_distinct(self):
        prefix = "/subscriptions/" + "0" * 36 + "/resourceGroups/" + "rg-" * 30
        nodes = self._tree(
            [
                {"id": prefix + "/providers/Microsoft.Compute/virtualMachines/vm-a", "name": "a"},
                {"id": prefix + "/providers/Microsoft.Compute/virtualMachines/vm-b", "name": "b"},
            ]
        )
        resources = by_depth(nodes, 2)
        self.assertTrue(all(len(node.id) <= 128 for node in resources))
        self.assertNotEqual(resources[0].id, resources[1].id)
        self.assertEqual(resources[0].extra_fields["azure_id"].split("/")[-1], "vm-a")


class _Request:
    def __init__(self, **kwargs: Any):
        self.__dict__.update(kwargs)


class TestAzureResourceGraphPaging(ConfigSandbox):
    def setUp(self):
        super().setUp()
        for name in ("QueryRequest", "QueryRequestOptions"):
            patcher = patch(f"ardoq_sync.connectors.azure.{name}", _Request)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = MagicMock()

    def _pages(self, *pages: Tuple[Any, ...]):
        self.client.resources.side_effect = [
            MagicMock(data=data, skip_token=token) for data, token in pages
        ]

    def test_follows_skip_tokens_until_the_last_page(self):
        self._pages(([{"id": "1"}], "t1"), ([{"id": "2"}], "t2"), ([{"id": "3"}], None))
        results = AzureConnector(self.client, "sub").fetch_data()

        self.assertEqual([r["id"] for r in results], ["1", "2", "3"])
        requests = [call.args[0] for call in self.client.resources.call_args_list]
        self.assertEqual([r.options.skip_token for r in requests], [None, "t1", "t2"])
        self.assertEqual(requests[0].options.top, 1000)
        self.assertEqual(requests[0].options.result_format, "objectArray")
        self.assertEqual(requests[0].subscriptions, ["sub"])

    def test_without_a_subscription_the_scope_is_left_to_the_identity(self):
        self._pages(([], None))
        AzureConnector(self.client, None).fetch_data()
        self.assertIsNone(self.client.resources.call_args.args[0].subscriptions)

    def test_only_the_properties_anything_reads_are_kept(self):
        # Whole ARM property documents were held for every resource.
        resource = {
            "id": "/r/1",
            "properties": {
                "encryption": {"services": {"blob": {"enabled": True}}},
                "backupPolicy": {"type": "Periodic"},
                "largeDocument": "x" * 10_000,
            },
        }
        self._pages(([resource], None))
        (found,) = AzureConnector(self.client, "sub").fetch_data()
        self.assertEqual(set(found["properties"]), {"encryption", "backupPolicy"})

    def test_more_pages_than_the_limit_fail_the_source(self):
        self.client.resources.return_value = MagicMock(data=[{"id": "x"}], skip_token="again")
        with patch("ardoq_sync.connectors.azure.MAX_RESOURCE_GRAPH_PAGES", 3):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                AzureConnector(self.client, "sub").fetch_data()
        self.assertEqual(self.client.resources.call_count, 3)

    def test_errors_and_unexpected_formats_raise_api_error(self):
        self.client.resources.side_effect = RuntimeError("403")
        with self.assertRaises(APIError):
            AzureConnector(self.client, "sub").fetch_data()

        self.client.resources.side_effect = None
        self.client.resources.return_value = MagicMock(data={"columns": []}, skip_token=None)
        with self.assertRaisesRegex(APIError, "unexpected result format"):
            AzureConnector(self.client, "sub").fetch_data()


class TestGCPConnector(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = GCPConnector(MagicMock(), "my-project")

    def _tree(self, assets: List[Dict[str, Any]]):
        self.connector.fetch_data = lambda: assets
        return self.connector.fetch_resource_tree()

    def test_no_client_or_project_yields_no_data(self):
        self.assertEqual(GCPConnector(None, "p").fetch_data(), [])
        self.assertEqual(GCPConnector(MagicMock(), None).fetch_data(), [])

    def test_the_location_is_a_field_of_each_asset(self):
        nodes = self._tree([{"name": "//x/a", "location": "us-central1", "assetType": "t"}])
        self.assertEqual(by_depth(nodes, 2)[0].extra_fields["location"], "us-central1")

    def test_a_service_account_without_a_project_turns_the_source_off(self):
        # The source was created and every fetch read nothing.
        Config.GCP_ARDOQ_WORKSPACE_ID = "ws-gcp"
        modules = {"asset_v1": MagicMock(), "gcp_service_account": MagicMock()}
        for document in ('{"client_email": "sa@x"}', '{"project_id": ""}', "[]"):
            with (
                self.subTest(document=document),
                patch.multiple("ardoq_sync.connectors.gcp", **modules),
                patch.object(EngineSettings, "get", return_value=document),
                self.assertLogs("ardoq_sync.connectors.gcp.GCPConnector", "ERROR"),
            ):
                self.assertIsNone(GCPConnector.create(FakeFlags(**{"connector.gcp.enabled": True})))
        with (
            patch.multiple("ardoq_sync.connectors.gcp", **modules),
            patch.object(EngineSettings, "get", return_value='{"project_id": "p-1"}'),
        ):
            created = GCPConnector.create(FakeFlags(**{"connector.gcp.enabled": True}))
        self.assertIsInstance(created, GCPConnector)
        self.assertEqual(getattr(created, "project_id", None), "p-1")

    def test_locations_are_grouped(self):
        nodes = self._tree(
            [
                {"name": "//x/a", "location": "us-central1", "assetType": "t"},
                {"name": "//x/b", "location": "us-central1", "assetType": "t"},
            ]
        )
        self.assertEqual(len(by_depth(nodes, 1)), 1)
        self.assertEqual(len(by_depth(nodes, 2)), 2)

    def test_long_asset_names_are_hashed_into_stable_ids(self):
        asset = {
            "name": "//compute.googleapis.com/projects/p/zones/z/instances/vm",
            "location": "z",
        }
        first = self._tree([asset])
        second = self._tree([asset])
        self.assertEqual(by_depth(first, 2)[0].id, by_depth(second, 2)[0].id)
        self.assertNotIn("/", by_depth(first, 2)[0].id)

    def test_display_name_falls_back_to_the_last_path_segment(self):
        nodes = self._tree([{"name": "//x/y/vm-1", "location": "z"}])
        self.assertEqual(by_depth(nodes, 2)[0].name, "vm-1")

    def test_more_resources_than_the_bound_fail_the_source(self):
        asset = SimpleNamespace(
            name="//x/a",
            asset_type="t",
            display_name="a",
            location="eu",
            labels={},
            versioned_resources=[],
        )
        client = MagicMock()
        client.search_all_resources.return_value = iter([asset] * 4)
        connector = GCPConnector(client, "my-project")
        with patch.object(GCPConnector, "MAX_RESOURCES", 3):
            with self.assertLogs("ardoq_sync.connectors.gcp.GCPConnector", "ERROR"):
                with self.assertRaisesRegex(APIError, "more than 3 resources"):
                    connector.fetch_data()
        client.search_all_resources.return_value = iter([asset] * 3)
        with patch.object(GCPConnector, "MAX_RESOURCES", 3):
            self.assertEqual(len(connector.fetch_data()), 3)
        # Each page request is bounded, so a stalled call cannot hold the run.
        self.assertEqual(client.search_all_resources.call_args.kwargs["timeout"], 60.0)


class TestRecordsWithoutAnIdentifier(ConfigSandbox):
    """A record without its identifier is skipped, not filed under a made-up one."""

    def test_each_cloud_skips_and_counts_records_without_their_identifier(self) -> None:
        cases: List[Tuple[CloudConnector, List[Dict[str, Any]], str]] = [
            (
                AzureConnector(MagicMock(), "sub"),
                [
                    {"name": "no-id", "location": "eu"},
                    {"id": "/subscriptions/sub/vm-1", "name": "vm-1", "location": "eu"},
                ],
                "ardoq_sync.connectors.azure",
            ),
            (
                AWSConnector(MagicMock(), "eu-west-1"),
                [
                    {"TypeName": "AWS::S3::Bucket", "Properties": {}},
                    {"TypeName": "AWS::S3::Bucket", "Identifier": "b-1", "Properties": {}},
                ],
                "ardoq_sync.connectors.aws",
            ),
            (
                GCPConnector(MagicMock(), "proj"),
                [
                    {"assetType": "t", "location": "eu"},
                    {"name": "//x/vm-1", "assetType": "t", "location": "eu"},
                ],
                "ardoq_sync.connectors.gcp",
            ),
            (
                OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t"),
                [
                    {"availability_domain": "AD-1"},
                    {"identifier": "ocid1.instance.1", "availability_domain": "AD-1"},
                ],
                "ardoq_sync.connectors.oci",
            ),
        ]
        for connector, records, logger_name in cases:
            with self.subTest(connector=connector.source_name):
                with self.assertLogs(logger_name, "WARNING") as logs:
                    nodes = connector.resource_tree_from(records)
                self.assertEqual(len(by_depth(nodes, 2)), 1)
                self.assertNotIn("unknown", " ".join(n.id for n in nodes))
                self.assertIn("Skipped 1", "\n".join(logs.output))


class TestTreesFromRecordsAlreadyRead(ConfigSandbox):
    """The sync builds each cloud tree from the records it extracted."""

    def test_each_cloud_builds_its_tree_without_reading_again(self) -> None:
        cases: List[Tuple[CloudConnector, List[Dict[str, Any]]]] = [
            (
                AzureConnector(MagicMock(), "sub"),
                [{"id": "/subscriptions/sub/vm-1", "name": "vm-1", "location": "westeurope"}],
            ),
            (
                AWSConnector(MagicMock(), "eu-west-1"),
                [{"TypeName": "AWS::S3::Bucket", "Identifier": "b-1", "Properties": {}}],
            ),
            (
                GCPConnector(MagicMock(), "proj"),
                [{"name": "//x/vm-1", "assetType": "compute.Instance", "location": "eu"}],
            ),
            (
                OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t"),
                [{"identifier": "ocid1.instance.1", "availability_domain": "AD-1"}],
            ),
        ]
        for connector, records in cases:
            with (
                self.subTest(connector=connector.source_name),
                patch.object(connector, "fetch_data", side_effect=AssertionError("read twice")),
            ):
                nodes = connector.resource_tree_from(records)
                self.assertEqual(len(by_depth(nodes, 2)), 1)
                self.assertEqual(connector.resource_tree_from([]), [])


CloudConnector = Union[AzureConnector, AWSConnector, GCPConnector, OCIConnector]


def _search_details(**fields: Any) -> Dict[str, Any]:
    """Stands in for the OCI SDK's StructuredSearchDetails, which the tests do not install."""
    return fields


class TestOCIConnector(ConfigSandbox):
    def setUp(self):
        super().setUp()
        self.connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..aaaa1234")

    def _tree(self, resources: List[Dict[str, Any]]):
        self.connector.fetch_data = lambda: resources
        return self.connector.fetch_resource_tree()

    def test_each_resource_names_the_region_it_was_searched_in(self):
        resource = {"identifier": "ocid1.instance.oc1.eu.a1", "resource_type": "Instance"}
        regional = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..t", region="eu-frankfurt-1")
        regional.fetch_data = lambda: [resource]
        found = by_depth(regional.fetch_resource_tree(), 2)[0].extra_fields
        self.assertEqual(found["region"], "eu-frankfurt-1")
        self.assertNotIn("region", by_depth(self._tree([resource]), 2)[0].extra_fields)

    def test_no_client_or_tenancy_yields_no_data(self):
        self.assertEqual(OCIConnector(None, "t").fetch_data(), [])
        self.assertEqual(OCIConnector(MagicMock(), None).fetch_data(), [])

    def test_resource_ids_are_a_digest_of_the_whole_ocid(self):
        # Two OCIDs that end alike no longer share a node ID.
        nodes = self._tree(
            [
                {
                    "identifier": "ocid1.instance.oc1.eu.aaaaaaaa1111zzzzzzzzzzzz",
                    "resource_type": "Instance",
                },
                {
                    "identifier": "ocid1.volume.oc1.eu.bbbbbbbb2222zzzzzzzzzzzz",
                    "resource_type": "Volume",
                },
            ]
        )
        resources = by_depth(nodes, 2)
        self.assertEqual(len({n.id for n in resources}), 2)
        digest = hashlib.sha256(b"ocid1.instance.oc1.eu.aaaaaaaa1111zzzzzzzzzzzz").hexdigest()
        self.assertIn(f"#{digest[:12]}", resources[0].id)

    @staticmethod
    def _page(identifiers: List[str], next_page: Optional[str] = None):
        items = [
            SimpleNamespace(
                identifier=i,
                resource_type="Instance",
                display_name=i,
                availability_domain="AD-1",
                compartment_id="c",
                freeform_tags={},
            )
            for i in identifiers
        ]
        return SimpleNamespace(
            data=SimpleNamespace(items=items),
            has_next_page=next_page is not None,
            next_page=next_page,
        )

    def test_every_search_page_is_read(self):
        client = MagicMock()
        client.search_resources.side_effect = [
            self._page(["o.1", "o.2"], "p2"),
            self._page(["o.3"], "p3"),
            self._page(["o.4"]),
        ]
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", _search_details):
            records = OCIConnector(client, "t").fetch_data()
        self.assertEqual([r["identifier"] for r in records], ["o.1", "o.2", "o.3", "o.4"])
        pages = [c.kwargs.get("page") for c in client.search_resources.call_args_list]
        self.assertEqual(pages, [None, "p2", "p3"])

    def test_more_pages_than_the_limit_fail_the_source(self):
        client = MagicMock()

        def endless(*args: Any, **kwargs: Any) -> SimpleNamespace:
            return self._page(["o"], "again")

        client.search_resources.side_effect = endless
        with (
            patch("ardoq_sync.connectors.oci.StructuredSearchDetails", _search_details),
            patch("ardoq_sync.connectors.oci.MAX_PAGES", 3),
        ):
            with self.assertRaisesRegex(APIError, "more than 3 pages"):
                OCIConnector(client, "t").fetch_data()
        self.assertEqual(client.search_resources.call_count, 3)

    def test_availability_domains_are_grouped(self):
        nodes = self._tree(
            [
                {"identifier": "ocid1.instance.1", "availability_domain": "AD-1"},
                {"identifier": "ocid1.instance.2", "availability_domain": "AD-1"},
                {"identifier": "ocid1.instance.3", "availability_domain": "AD-2"},
            ]
        )
        self.assertEqual(len(by_depth(nodes, 1)), 2)
        self.assertEqual(len(by_depth(nodes, 2)), 3)

    def test_missing_domain_becomes_global(self):
        nodes = self._tree([{"identifier": "ocid1.x.1"}])
        self.assertEqual(by_depth(nodes, 1)[0].name, "global")

    def test_display_name_falls_back_to_the_ocid_suffix(self):
        nodes = self._tree([{"identifier": "ocid1.instance.oc1.phx.abcdef"}])
        self.assertEqual(by_depth(nodes, 2)[0].name, "abcdef")

    def test_compartment_is_a_field_named_from_search_results(self):
        nodes = self._tree(
            [
                {
                    "identifier": "ocid1.compartment.1",
                    "resource_type": "Compartment",
                    "display_name": "payments",
                },
                {"identifier": "ocid1.instance.1", "compartment_id": "ocid1.compartment.1"},
                {"identifier": "ocid1.instance.2", "compartment_id": "ocid1.compartment.9"},
            ]
        )
        fields = {n.extra_fields["oci_id"]: n.extra_fields for n in by_depth(nodes, 2)}
        self.assertEqual(fields["ocid1.instance.1"]["compartment"], "payments")
        self.assertEqual(fields["ocid1.instance.2"]["compartment"], "")
        self.assertEqual(fields["ocid1.instance.2"]["compartment_id"], "ocid1.compartment.9")

    def test_freeform_tags_are_carried(self):
        nodes = self._tree([{"identifier": "o.1", "freeform_tags": {"env": "prod"}}])
        self.assertEqual(by_depth(nodes, 2)[0].extra_fields["tags"], {"env": "prod"})


if __name__ == "__main__":
    unittest.main()
