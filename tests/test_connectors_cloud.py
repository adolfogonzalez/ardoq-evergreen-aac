import copy
import hashlib
import json
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox, FakeFlags
from test_cloud_network_runs import DAY, NOT_READ, RunsTest

from ardoq_sync.architecture.drift import resource_keys
from ardoq_sync.architecture.technology_products import NAMED_PRODUCTS
from ardoq_sync.config import Config
from ardoq_sync.connectors.aws import (
    AI_RESOURCE_TYPES,
    DETAIL_READ_TYPES,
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
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_AWS_AI_DISCOVERY

STACK_TAG = "aws:cloudformation:stack-name"


def by_depth(nodes: List[ResourceNode], depth: int):
    return [n for n in nodes if n.depth == depth]


TARGET_TYPE_NAMES = frozenset(
    {
        "AWS::DynamoDB::Table",
        "AWS::EC2::Instance",
        "AWS::ECR::Repository",
        "AWS::ECS::Cluster",
        "AWS::ECS::Service",
        "AWS::ElasticLoadBalancingV2::LoadBalancer",
        "AWS::Lambda::Function",
        "AWS::RDS::DBInstance",
        "AWS::S3::Bucket",
        "AWS::SQS::Queue",
    }
)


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
        self.assertEqual(sorted(TARGET_RESOURCE_TYPES), sorted(TARGET_TYPE_NAMES))
        self.assertFalse(set(TARGET_RESOURCE_TYPES) & set(AI_RESOURCE_TYPES))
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
        client.get_paginator.side_effect = [good] * len(TARGET_RESOURCE_TYPES) + [
            RuntimeError("UnsupportedActionException")
        ]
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
        client.get_paginator.return_value.paginate.side_effect = [
            *([[]] * len(TARGET_RESOURCE_TYPES)),
            [page],
            [],
            [],
        ]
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


class _ClientError(Exception):
    """An SDK client error: its code is under ``response``."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class TestAWSApplicationKinds(ConfigSandbox):
    """A container service, its load balancer, a table, a queue and an image
    repository, each listed and read as Cloud Control answered for them in a live
    account on 2026-12-17: the cluster and the service whole, the others by the
    one property that identifies them."""

    ACCOUNT = "arn:aws:%s:eu-west-1:123456789012:%s"
    SERVICE_ARN = ACCOUNT % ("ecs", "service/shop/web")
    BALANCER_ARN = ACCOUNT % ("elasticloadbalancing", "loadbalancer/app/web/49722efdd5448b1d")
    QUEUE_URL = "https://sqs.eu-west-1.amazonaws.com/123456789012/events"
    TAGS = [{"Key": "dog-tag", "Value": "APM10001"}, {"Key": "Owner", "Value": "a@example.com"}]

    def nodes(self) -> Dict[str, ResourceNode]:
        listed: Dict[str, Tuple[str, Dict[str, Any]]] = {
            "AWS::ECS::Cluster": (
                "shop",
                {
                    "ClusterName": "shop",
                    "Arn": self.ACCOUNT % ("ecs", "cluster/shop"),
                    "Tags": self.TAGS,
                },
            ),
            "AWS::ECS::Service": (
                f"{self.SERVICE_ARN}|shop",
                {
                    "ServiceArn": self.SERVICE_ARN,
                    "ServiceName": "web",
                    "Name": "web",
                    "Cluster": "shop",
                    "LaunchType": "FARGATE",
                    "DesiredCount": 1,
                    "Tags": self.TAGS,
                },
            ),
            "AWS::ElasticLoadBalancingV2::LoadBalancer": (
                self.BALANCER_ARN,
                {"LoadBalancerArn": self.BALANCER_ARN},
            ),
            "AWS::DynamoDB::Table": ("orders", {"TableName": "orders"}),
            "AWS::SQS::Queue": (self.QUEUE_URL, {"QueueUrl": self.QUEUE_URL}),
            "AWS::ECR::Repository": ("web", {"RepositoryName": "web"}),
        }
        details: Dict[str, Dict[str, Any]] = {
            self.BALANCER_ARN: {
                "LoadBalancerArn": self.BALANCER_ARN,
                "Name": "web",
                "Scheme": "internet-facing",
                "Type": "application",
                "Tags": self.TAGS,
            },
            "orders": {
                "TableName": "orders",
                "Arn": self.ACCOUNT % ("dynamodb", "table/orders"),
                "BillingMode": "PAY_PER_REQUEST",
                "Tags": self.TAGS,
            },
            self.QUEUE_URL: {
                "QueueUrl": self.QUEUE_URL,
                "QueueName": "events",
                "Arn": self.ACCOUNT % ("sqs", "events"),
                "Tags": self.TAGS,
            },
            "web": {
                "RepositoryName": "web",
                "Arn": self.ACCOUNT % ("ecr", "repository/web"),
                "Tags": self.TAGS,
            },
        }

        def paginate(TypeName: str, **_: Any) -> List[Dict[str, Any]]:
            if TypeName not in listed:
                return []
            identifier, properties = listed[TypeName]
            description = {"Identifier": identifier, "Properties": json.dumps(properties)}
            return [{"TypeName": TypeName, "ResourceDescriptions": [description]}]

        def get_resource(TypeName: str, Identifier: str) -> Any:
            return {
                "TypeName": TypeName,
                "ResourceDescription": {
                    "Identifier": Identifier,
                    "Properties": json.dumps(details[Identifier]),
                },
            }

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = paginate
        client.get_resource.side_effect = get_resource
        tree = AWSConnector(client, "eu-west-1").fetch_resource_tree()
        return {node.resource_type: node for node in by_depth(tree, 2)}

    def test_each_kind_is_a_resource_named_by_its_own_name(self):
        names = {kind: node.name for kind, node in self.nodes().items()}
        self.assertEqual(
            names,
            {
                "AWS-ECS-Cluster": "shop",
                "AWS-ECS-Service": "web",
                "AWS-ElasticLoadBalancingV2-LoadBalancer": "web",
                "AWS-DynamoDB-Table": "orders",
                "AWS-SQS-Queue": "events",
                "AWS-ECR-Repository": "web",
            },
        )

    def test_each_kind_carries_its_dog_tag_its_owner_and_its_arn(self):
        for kind, node in self.nodes().items():
            with self.subTest(kind=kind):
                extra = node.extra_fields
                self.assertEqual(extra["dog_tag_apm"], "APM10001")
                self.assertEqual(extra["tags"]["Owner"], "a@example.com")
                self.assertTrue(extra["properties"]["Arn"].startswith("arn:aws:"), extra)

    def test_a_service_and_a_load_balancer_are_indexed_by_the_arn_named_after_them(self):
        nodes = self.nodes()
        self.assertEqual(
            nodes["AWS-ECS-Service"].extra_fields["properties"]["Arn"], self.SERVICE_ARN
        )
        balancer = nodes["AWS-ElasticLoadBalancingV2-LoadBalancer"]
        self.assertEqual(balancer.extra_fields["properties"]["Arn"], self.BALANCER_ARN)
        self.assertIn(self.BALANCER_ARN.lower(), resource_keys("aws", balancer))
        service_keys = resource_keys("aws", nodes["AWS-ECS-Service"])
        self.assertIn(self.SERVICE_ARN.lower(), service_keys)

    def test_every_kind_has_a_named_technology_product(self):
        for kind in self.nodes():
            with self.subTest(kind=kind):
                self.assertIn(("AWS", kind.lower()), NAMED_PRODUCTS)


class TestAWSDetailReads(ConfigSandbox):
    """Cloud Control lists a bucket by its name alone and a function without its
    tags, so each is read again by identifier."""

    BUCKET_ARN = "arn:aws:s3:::assets"
    FUNCTION_ARN = "arn:aws:lambda:eu-west-1:123456789012:function:resize"
    DATABASE_ARN = "arn:aws:rds:eu-west-1:123456789012:db:orders"

    def client(self, details: Dict[str, Any]) -> MagicMock:
        listed: Dict[str, List[Dict[str, Any]]] = {
            "AWS::EC2::Instance": [
                {"Identifier": "i-1", "Properties": json.dumps({"InstanceId": "i-1"})}
            ],
            "AWS::S3::Bucket": [
                {"Identifier": "assets", "Properties": json.dumps({"BucketName": "assets"})},
                {"Identifier": "logs", "Properties": json.dumps({"BucketName": "logs"})},
            ],
            "AWS::RDS::DBInstance": [
                {
                    "Identifier": "orders",
                    "Properties": json.dumps({"DBInstanceArn": self.DATABASE_ARN}),
                }
            ],
            "AWS::Lambda::Function": [
                {"Identifier": "resize", "Properties": json.dumps({"Arn": self.FUNCTION_ARN})}
            ],
        }

        def paginate(TypeName: str, **_: Any) -> List[Dict[str, Any]]:
            return [{"TypeName": TypeName, "ResourceDescriptions": listed.get(TypeName, [])}]

        def get_resource(TypeName: str, Identifier: str) -> Any:
            answer = details.get(Identifier, {})
            if isinstance(answer, Exception):
                raise answer
            if isinstance(answer, dict):
                return {
                    "TypeName": TypeName,
                    "ResourceDescription": {
                        "Identifier": Identifier,
                        "Properties": json.dumps(answer),
                    },
                }
            return answer

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = paginate
        client.get_resource.side_effect = get_resource
        return client

    def read(self, details: Dict[str, Any]) -> Tuple[MagicMock, Dict[str, Dict[str, Any]]]:
        client = self.client(details)
        data = AWSConnector(client, "eu-west-1").fetch_data()
        return client, {item["Identifier"]: item for item in data}

    def test_a_bucket_and_a_function_are_read_by_identifier(self):
        client, items = self.read(
            {
                "assets": {
                    "BucketName": "assets",
                    "Arn": self.BUCKET_ARN,
                    "Tags": [{"Key": "dog-tag", "Value": "APM10001 TRMP20001"}],
                },
                "resize": {"Tags": [{"Key": STACK_TAG, "Value": "web"}]},
            }
        )
        self.assertEqual(
            sorted(
                (call.kwargs["TypeName"], call.kwargs["Identifier"])
                for call in client.get_resource.call_args_list
            ),
            [
                ("AWS::Lambda::Function", "resize"),
                ("AWS::S3::Bucket", "assets"),
                ("AWS::S3::Bucket", "logs"),
            ],
        )
        self.assertEqual(items["assets"]["Properties"]["Arn"], self.BUCKET_ARN)
        self.assertEqual(
            items["assets"]["Properties"]["Tags"],
            [{"Key": "dog-tag", "Value": "APM10001 TRMP20001"}],
        )
        # What the list returned stays where the read names no value for it.
        self.assertEqual(items["resize"]["Properties"]["Arn"], self.FUNCTION_ARN)
        self.assertEqual(items["resize"]["TypeName"], "AWS::Lambda::Function")

    def test_only_the_types_the_list_leaves_bare_are_read_again(self):
        bare = {
            "AWS::S3::Bucket",
            "AWS::Lambda::Function",
            "AWS::ElasticLoadBalancingV2::LoadBalancer",
            "AWS::DynamoDB::Table",
            "AWS::SQS::Queue",
            "AWS::ECR::Repository",
            # A cluster's endpoint; the type is listed only with its flag on (ADR 0052).
            "AWS::EKS::Cluster",
        }
        self.assertEqual(DETAIL_READ_TYPES, bare | set(AI_RESOURCE_TYPES))
        client, items = self.read({})
        read = {call.kwargs["TypeName"] for call in client.get_resource.call_args_list}
        self.assertEqual(read, {"AWS::S3::Bucket", "AWS::Lambda::Function"})
        self.assertEqual(list(items), ["i-1", "assets", "logs", "orders", "resize"])

    def test_the_read_tags_reach_the_tree_as_a_dog_tag_and_a_stack_link(self):
        client = self.client(
            {
                "assets": {
                    "Arn": self.BUCKET_ARN,
                    "Tags": [
                        {"Key": "dog-tag", "Value": "APM10001 TRMP20001"},
                        {"Key": STACK_TAG, "Value": "web"},
                    ],
                }
            }
        )
        nodes = AWSConnector(client, "eu-west-1").fetch_resource_tree()
        bucket = next(n for n in nodes if n.name == "assets")
        self.assertEqual(bucket.extra_fields["dog_tag_apm"], "APM10001")
        self.assertEqual(bucket.extra_fields["dog_tag_trmp"], "TRMP20001")
        self.assertEqual(bucket.connections, ["aws-eu-west-1#stack#web"])
        self.assertEqual(resource_keys("aws", bucket), ("assets", self.BUCKET_ARN))

    def test_a_database_is_indexed_by_the_arn_rds_names_after_it(self):
        nodes = AWSConnector(self.client({}), "eu-west-1").fetch_resource_tree()
        database = next(n for n in nodes if n.name == "orders")
        self.assertEqual(database.extra_fields["properties"]["Arn"], self.DATABASE_ARN)
        self.assertEqual(resource_keys("aws", database), ("orders", self.DATABASE_ARN))

    def test_a_guardrail_is_read_for_the_tags_its_listing_leaves_out(self):
        arn = "arn:aws:bedrock:eu-west-1:123456789012:guardrail/kg1"
        listed = {"GuardrailId": "kg1", "GuardrailArn": arn, "Name": "claims"}

        def paginate(TypeName: str, **_: Any) -> List[Dict[str, Any]]:
            found = (
                [{"Identifier": arn, "Properties": json.dumps(listed)}]
                if TypeName == "AWS::Bedrock::Guardrail"
                else []
            )
            return [{"TypeName": TypeName, "ResourceDescriptions": found}]

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = paginate
        client.get_resource.return_value = {
            "ResourceDescription": {
                "Properties": json.dumps(
                    {**listed, "Tags": [{"Key": "dog-tag", "Value": "APM10001"}]}
                )
            }
        }
        flags = FakeFlags(**{FF_FEATURE_AWS_AI_DISCOVERY: True})
        nodes = AWSConnector(client, "eu-west-1", flags=flags).fetch_resource_tree()
        client.get_resource.assert_called_once_with(
            TypeName="AWS::Bedrock::Guardrail", Identifier=arn
        )
        guardrail = by_depth(nodes, 2)[0]
        self.assertEqual(guardrail.extra_fields["dog_tag_apm"], "APM10001")
        self.assertEqual(guardrail.extra_fields["properties"]["Arn"], arn)

    def test_a_resource_deleted_since_the_list_is_kept_as_listed(self):
        _, items = self.read({"assets": _ClientError("ResourceNotFoundException")})
        self.assertEqual(items["assets"]["Properties"], {"BucketName": "assets"})
        self.assertEqual(len(items), 5)

    def test_a_read_that_fails_fails_the_source(self):
        for error in (_ClientError("ThrottlingException"), RuntimeError("timed out")):
            with self.subTest(error=error):
                connector = AWSConnector(self.client({"logs": error}), "eu-west-1")
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "ERROR"):
                    with self.assertRaises(APIError) as raised:
                        connector.fetch_data()
                self.assertIn("AWS::S3::Bucket", str(raised.exception))

    def test_an_answer_without_properties_keeps_the_listed_ones(self):
        answers: List[Any] = [
            None,
            {},
            {"ResourceDescription": None},
            {"ResourceDescription": {"Properties": "[]"}},
        ]
        for answer in answers:
            with self.subTest(answer=answer):
                client = self.client({})
                client.get_resource.side_effect = None
                client.get_resource.return_value = answer
                data = AWSConnector(client, "eu-west-1").fetch_data()
                bucket = next(item for item in data if item["Identifier"] == "assets")
                self.assertEqual(bucket["Properties"], {"BucketName": "assets"})

    def test_properties_that_cannot_be_parsed_keep_the_listed_ones(self):
        client = self.client({})
        client.get_resource.side_effect = None
        client.get_resource.return_value = {"ResourceDescription": {"Properties": "{not json"}}
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            data = AWSConnector(client, "eu-west-1").fetch_data()
        bucket = next(item for item in data if item["Identifier"] == "assets")
        self.assertEqual(bucket["Properties"], {"BucketName": "assets"})

    def test_a_resource_without_an_identifier_is_not_read(self):
        bare = [{"Identifier": " ", "Properties": "{}"}]

        def paginate(TypeName: str, **_: Any) -> List[Dict[str, Any]]:
            found = bare if TypeName == "AWS::S3::Bucket" else []
            return [{"TypeName": TypeName, "ResourceDescriptions": found}]

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = paginate
        data = AWSConnector(client, "eu-west-1").fetch_data()
        self.assertEqual(len(data), 1)
        client.get_resource.assert_not_called()


class TestAWSReaderPolicy(unittest.TestCase):
    """The narrower policy beside the sample estate: Cloud Control's two reads and
    read actions only, so a reader holding it can change nothing."""

    def test_it_allows_cloud_control_and_reads_and_nothing_else(self) -> None:
        path = Path(__file__).resolve().parent.parent / "examples/sample-estate/aws"
        policy: Dict[str, Any] = json.loads((path / "reader-policy.json").read_text("utf-8"))
        statements: List[Dict[str, Any]] = policy["Statement"]
        self.assertEqual({statement["Effect"] for statement in statements}, {"Allow"})
        actions: List[str] = [action for statement in statements for action in statement["Action"]]
        self.assertEqual(len(actions), len(set(actions)))
        self.assertLessEqual(
            {"cloudformation:GetResource", "cloudformation:ListResources"}, set(actions)
        )
        # IAM prepares the credential report on request: a read by IAM's own
        # access levels, which changes nothing the account holds (ADR 0054).
        # And Cloud Control lists a Kafka cluster's topics through the cluster's
        # own API, which answers no identity that may not connect to it: the
        # action lets the reader ask for topic metadata and, without a read or a
        # write action on a topic, reads and writes no message (ADR 0062).
        # CloudWatch Logs starts and ends a query of a log group: it reads what
        # the group holds and changes none of it (ADR 0080).
        queried = {"logs:StartQuery", "logs:StopQuery"}
        prepared = {"iam:GenerateCredentialReport", "kafka-cluster:Connect", *queried}
        reads = ("Get", "List", "Describe")
        self.assertEqual(
            [
                a
                for a in actions
                if a not in prepared and (not a.split(":")[1].startswith(reads) or "*" in a)
            ],
            [],
        )
        self.assertEqual([a for a in actions if a.startswith("kms:")], [])
        # Of IAM, only what the identity source reads; of EKS, the cluster reads.
        self.assertEqual(
            sorted(a for a in actions if a.startswith("iam:")),
            [
                "iam:GenerateCredentialReport",
                "iam:GetAccountAuthorizationDetails",
                "iam:GetCredentialReport",
            ],
        )
        self.assertLessEqual({"eks:ListClusters", "eks:DescribeCluster"}, set(actions))
        # Of a Kafka cluster's own API, the connection and two describes: nothing
        # that reads, writes or alters a topic, a group or the cluster.
        self.assertEqual(
            sorted(a for a in actions if a.startswith("kafka-cluster:")),
            [
                "kafka-cluster:Connect",
                "kafka-cluster:DescribeTopic",
                "kafka-cluster:DescribeTopicDynamicConfiguration",
            ],
        )
        # Of the logs, a query and its totals: nothing that lists the groups or
        # reads an event of one.
        self.assertEqual(
            sorted(a for a in actions if a.startswith("logs:")),
            ["logs:GetQueryResults", *sorted(queried)],
        )
        # And nothing that takes a message from a stream, a queue or a topic.
        taking = ("kinesis:GetRecords", "kinesis:GetShardIterator", "sqs:ReceiveMessage")
        self.assertEqual([a for a in actions if a in taking], [])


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

    def test_a_resource_listed_without_an_id_leaves_its_type_unread(self):
        listed = [
            {"id": "/r/1", "name": "vm1", "type": "microsoft.compute/virtualmachines"},
            {"id": "/r/2", "name": "disk1", "type": "microsoft.compute/disks"},
            {"name": "disk", "type": "Microsoft.Compute/Disks"},
            {"name": "disk-b", "type": "Microsoft.Compute/Disks"},
            {"id": "", "name": "ip", "type": "microsoft.network/publicipaddresses"},
        ]
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING") as logged:
            nodes = self._tree(listed)
        self.assertEqual([node.name for node in by_depth(nodes, 2)], ["vm1", "disk1"])
        # What Resource Graph listed and the tree cannot hold is not gone, in
        # the case it was listed in and in the case the read's nodes give it.
        self.assertEqual(
            self.connector.read_report().unread_resource_types,
            {
                "Microsoft.Compute/Disks",
                "microsoft.compute/disks",
                "microsoft.network/publicipaddresses",
            },
        )
        self.assertEqual(
            logged.output,
            [
                "WARNING:ardoq_sync.connectors.azure.AzureConnector:Skipped 3 Azure "
                "resources without an ID; 2 resource types are not reported as read "
                "whole: Microsoft.Compute/Disks, microsoft.network/publicipaddresses."
            ],
        )
        # A type is named for each: no read needs to hold every type.
        self.assertEqual(self.connector.read_report().untyped_resources, 0)
        # The next read with every ID names nothing.
        self._tree(listed[:2])
        self.assertEqual(self.connector.read_report().unread_resource_types, frozenset())

    def test_what_was_not_named_is_said_before_the_tree_is_built(self):
        """The stored catalogue is compared with the records first (ADR 0085)."""
        named = {"id": "/r/1", "name": "vm1", "type": "microsoft.compute/virtualmachines"}
        for listed, lacked in (
            ([named, {"name": "disk", "type": "Microsoft.Compute/Disks"}], ["disks"]),
            ([named, {"name": "x"}], ["disks", "virtualmachines"]),
            ([named], []),
        ):
            with self.subTest(listed=listed):
                self.connector._state_unnamed(listed)
                report = self.connector.read_report()
                self.assertEqual(
                    [
                        kind
                        for kind in ("disks", "virtualmachines")
                        if report.may_lack(f"microsoft.compute/{kind}")
                    ],
                    lacked,
                )

    def test_a_resource_listed_with_neither_an_id_nor_a_type_is_counted_apart(self):
        listed = [
            {"id": "/r/1", "name": "vm1", "type": "microsoft.compute/virtualmachines"},
            {"id": "/r/2", "name": "disk1", "type": "microsoft.compute/disks"},
        ]
        for typeless in ({"name": "x"}, {"name": "x", "type": " "}, {"name": "x", "type": 7}):
            with self.subTest(row=typeless):
                with self.assertLogs(
                    "ardoq_sync.connectors.azure.AzureConnector", "WARNING"
                ) as logged:
                    self._tree([*listed, typeless, dict(typeless)])
                # Which type it is cannot be told, nor whether the source holds
                # it as a type this read lacks: the tree stage holds every type.
                self.assertEqual(self.connector.read_report().unread_resource_types, frozenset())
                self.assertEqual(self.connector.read_report().untyped_resources, 2)
                self.assertEqual(
                    logged.output,
                    [
                        "WARNING:ardoq_sync.connectors.azure.AzureConnector:Skipped 2 Azure "
                        "resources with neither an ID nor a type: what they are cannot be "
                        "told, so every type the source holds is taken for unread, and none "
                        "of its deletions is made, until a read names a type for every "
                        "resource."
                    ],
                )
                self._tree(listed)
                self.assertEqual(self.connector.read_report().untyped_resources, 0)
        # Beside one listed with its type, each is said apart.
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING") as logged:
            self._tree([*listed, {"name": "x"}, {"name": "d", "type": "microsoft.compute/disks"}])
        self.assertEqual(
            self.connector.read_report().unread_resource_types, {"microsoft.compute/disks"}
        )
        self.assertEqual(self.connector.read_report().untyped_resources, 1)
        self.assertIn("Skipped 1 Azure resources without an ID; 1 resource types", logged.output[0])
        self.assertIn("Skipped 1 Azure resources with neither", logged.output[1])
        # A read of nothing holds nothing.
        self._tree([{"name": "x"}])
        self._tree([])
        self.assertEqual(self.connector.read_report().untyped_resources, 0)

    def test_the_warning_names_the_first_twenty_types_and_counts_the_rest(self):
        kinds = [f"microsoft.test/kind{n:02d}" for n in range(23)]
        listed = [{"id": "/r/1", "name": "vm1", "type": "microsoft.compute/virtualmachines"}]
        listed += [{"name": kind, "type": kind} for kind in reversed(kinds)]
        # A type is text from outside: it is logged without its line breaks.
        listed.append({"name": "odd", "type": "microsoft.aaa/x\nforged line"})
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING") as logged:
            self._tree(listed)
        (line,) = logged.output
        self.assertIn(
            "Skipped 24 Azure resources without an ID; 24 resource types are not reported "
            "as read whole: microsoft.aaa/xforged line, " + ", ".join(kinds[:19]) + " and 4 more.",
            line,
        )
        self.assertNotIn("\n", line)
        self.assertNotIn("kind19", line)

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


GRAPH_GROUP = "/subscriptions/s1/resourceGroups/rg/providers"
VM_TYPE, DISK_TYPE = "microsoft.compute/virtualmachines", "microsoft.compute/disks"


def graph_row(name: str, kind: str, listed_id: bool = True) -> Dict[str, Any]:
    """A Resource Graph row of ``kind``, without its ID unless ``listed_id``."""
    row: Dict[str, Any] = {"name": name, "type": kind, "location": "eastus2", "tags": {}}
    if listed_id:
        row["id"] = f"{GRAPH_GROUP}/{kind}/{name}"
    return row


class TestAzureRowsWithoutAnIdAcrossRuns(RunsTest):
    """Resource Graph rows without an ID, with every flag off, through the real
    tree stage, the aligner and the fake Ardoq."""

    def run_azure(self, day: int, rows: List[Dict[str, Any]]) -> AzureConnector:
        client = MagicMock()

        def page(*_: object) -> MagicMock:
            return MagicMock(data=copy.deepcopy(rows), skip_token=None)

        client.resources.side_effect = page
        connector = AzureConnector(client, "s1", flags=FakeFlags())
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", MagicMock()),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", MagicMock()),
        ):
            return self.push(connector, day, FakeFlags())

    def estate(self, *gone: str) -> List[Dict[str, Any]]:
        rows = [graph_row(f"vm{n}", VM_TYPE) for n in range(30)]
        rows += [graph_row(f"disk{n}", DISK_TYPE) for n in range(1, 4)]
        return [row for row in rows if row["name"] not in gone]

    def test_a_row_with_neither_an_id_nor_a_type_holds_every_deletion_for_one_run(self) -> None:
        self.run_azure(0, self.estate())
        # vm1 is deleted in Azure, and disk1 is listed with neither an ID nor a type.
        rows = self.estate("vm1", "disk1") + [{"name": "disk1", "location": "eastus2"}]
        connector = self.run_azure(1, rows)
        self.assertEqual(connector.read_report().untyped_resources, 1)
        self.assertFalse(self.marked())
        self.assertLessEqual({"vm1", "disk1"}, set(self.held()))
        # The next read with every ID clears it: vm1 is gone, and goes.
        connector = self.run_azure(2, self.estate("vm1"))
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        self.assertEqual(self.marked(), {"vm1"})
        self.run_azure(10, self.estate("vm1"))
        self.assertNotIn("vm1", self.held())
        self.assertIn("disk1", self.held())

    def test_a_component_back_in_a_held_read_loses_its_mark(self) -> None:
        typeless = {"name": "mystery", "location": "eastus2"}
        self.run_azure(0, self.estate())
        self.run_azure(1, self.estate("vm1"))
        first = dict(next(iter(self.marks.values())))
        self.assertEqual(set(first), {"vm1"})
        # vm1 is back, in reads that each hold a row of neither an ID nor a type.
        for day in range(2, 10):
            self.run_azure(day, [*self.estate(), typeless])
            self.assertEqual(self.marked(), set(), day)
        # Gone again at the first clean read, it starts a grace period of its own.
        self.run_azure(10, self.estate("vm1"))
        self.assertIn("vm1", self.held())
        again = dict(next(iter(self.marks.values())))
        self.assertEqual(set(again), {"vm1"})
        self.assertGreater(again["vm1"], first["vm1"])

    def test_a_component_still_missing_in_a_held_read_keeps_its_mark(self) -> None:
        typeless = {"name": "mystery", "location": "eastus2"}
        self.run_azure(0, self.estate())
        self.run_azure(1, self.estate("vm1"))
        first = dict(next(iter(self.marks.values())))
        for day in (2, 5):
            self.run_azure(day, [*self.estate("vm1"), typeless])
            self.assertEqual(dict(next(iter(self.marks.values()))), first, day)
            self.assertIn("vm1", self.held())
        # The first clean read past its grace period deletes it.
        self.run_azure(8, self.estate("vm1"))
        self.assertNotIn("vm1", self.held())

    def test_a_hold_is_said_once_for_the_source_and_since_when(self) -> None:
        typeless = {"name": "mystery", "location": "eastus2"}
        self.run_azure(0, self.estate())
        for day in (1, 2):
            self.run_azure(day, [*self.estate("vm1"), typeless])
            # One warning and one event for the source; no kind the read holds
            # is said to be unread, absent or anything else.
            self.assertEqual(
                self.events("sync.read.held"),
                [
                    {
                        "workspace_id": self.workspace,
                        "source": "Azure",
                        "untyped": 1,
                        "since": (DAY + timedelta(days=1)).isoformat(),
                        "count": 1,
                    }
                ],
            )
            self.assertEqual(self.events("sync.kind.unread"), [], day)
            self.assertEqual(self.logged.count("were read with neither an ID nor a type"), 1)
            self.assertIn("since 2026-12-02T08:00:00+00:00", self.logged)
            self.assertIn("1 component(s) the read lacks are kept", self.logged)
            self.assertNotIn("nothing is held of this kind", self.logged)
        # A type listed without an ID beside it keeps its own line, and what it
        # keeps is not counted again for the hold.
        disk = graph_row("disk1", DISK_TYPE, listed_id=False)
        self.run_azure(3, [*self.estate("vm1", "disk1"), typeless, disk])
        (held,) = self.events("sync.read.held")
        self.assertEqual(held["count"], 1)
        (row,) = self.events("sync.kind.unread")
        self.assertEqual((row["kind"], row["state"], row["count"]), (DISK_TYPE, "spared", 1))
        # The first clean read says nothing of it again.
        self.run_azure(4, self.estate("vm1"))
        self.assertEqual(self.events("sync.read.held"), [])
        self.assertEqual(self.events("sync.kind.unread"), [])
        self.assertEqual(self.unread, {})

    def test_a_held_read_whose_bronze_copy_cannot_be_read_names_no_listing(self) -> None:
        self.run_azure(0, self.estate())
        before = copy.deepcopy(self.memory.bronze["Azure_tree"])
        down = IntegrationError("down")
        with patch.object(type(self.memory), "read_source_raw", side_effect=down):
            self.run_azure(1, [*self.estate("vm1"), {"name": "mystery", "location": "eastus2"}])
        self.assertIn(
            "[Azure] The read held something of no type, and the last Bronze copy cannot "
            "be used for what it lacks",
            self.logged,
        )
        self.assertNotIn("could not be listed and nothing kept", self.logged)
        self.assertEqual(self.memory.bronze["Azure_tree"], before)
        self.assertIn("vm1", self.held())
        self.assertFalse(self.marked())

    def bronze_names(self) -> Set[str]:
        records: List[Dict[str, Any]] = self.memory.bronze.get("Azure_tree") or []
        return {str(record["name"]) for record in records}

    def only_disk(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """An estate whose only disk is disk1, and the same read with that
        disk listed with neither its ID nor its type."""
        rows = [graph_row(f"vm{n}", VM_TYPE) for n in range(30)] + [graph_row("disk1", DISK_TYPE)]
        return rows, [*rows[:-1], {"name": "disk1", "location": "eastus2"}]

    def test_the_only_resource_of_a_type_listed_with_neither_an_id_nor_a_type_is_kept(
        self,
    ) -> None:
        rows, typeless = self.only_disk()
        self.run_azure(0, rows)
        # Nothing in the read names the type Ardoq and Bronze hold the disk as.
        for day in (1, 9):
            connector = self.run_azure(day, typeless)
            self.assertTrue(connector.read_report().untyped_resources)
            self.assertNotIn(DISK_TYPE, connector.read_report().unread_resource_types)
            self.assertFalse(self.marked(), day)
            self.assertIn(NOT_READ, str(self.held()["disk1"].get("description")), day)
            self.assertIn("disk1", self.bronze_names(), day)
            self.assertIn("disk1", self.canonical(), day)
        # A clean read lets marking resume: the disk is gone now, from day 10.
        connector = self.run_azure(10, rows[:-1])
        self.assertFalse(connector.read_report().untyped_resources)
        self.assertEqual(self.marked(), {"disk1"})
        self.assertFalse(self.unread)
        self.assertNotIn("disk1", self.bronze_names())
        self.run_azure(16, rows[:-1])
        self.assertIn("disk1", self.held())
        self.run_azure(17, rows[:-1])
        self.assertNotIn("disk1", self.held())

    def test_a_typeless_row_spares_a_type_only_ardoq_holds(self) -> None:
        rows, typeless = self.only_disk()
        self.run_azure(0, rows)
        self.memory.bronze.clear()
        self.run_azure(1, [row for row in typeless if row["name"] != "vm1"])
        self.assertFalse(self.marked())
        self.assertIn(NOT_READ, str(self.held()["disk1"].get("description")))
        self.assertIn(NOT_READ, str(self.held()["vm1"].get("description")))
        self.assertNotIn("disk1", self.bronze_names())

    def test_a_type_listed_in_another_case_spares_its_components(self) -> None:
        rows = [graph_row(f"vm{n}", VM_TYPE) for n in range(30)] + [graph_row("disk1", DISK_TYPE)]
        self.run_azure(0, rows)
        # The only disk, listed without its ID and with its type in another
        # case: no node of the read gives the case Ardoq holds it in.
        rows[-1] = graph_row("disk1", "Microsoft.Compute/Disks", listed_id=False)
        for day in (1, 9, 17):
            connector = self.run_azure(day, rows)
            self.assertEqual(
                connector.read_report().unread_resource_types, {"Microsoft.Compute/Disks"}
            )
            self.assertNotIn("disk1", self.marked(), day)
            self.assertIn("disk1", self.held(), day)
            # Bronze and the canonical model keep what Ardoq keeps, saying so.
            self.assertIn("disk1", self.bronze_names(), day)
            self.assertIn("disk1", self.canonical(), day)
        self.assertIn(NOT_READ, str(self.held()["disk1"].get("description")))
        (record,) = [r for r in self.memory.bronze["Azure_tree"] if r["name"] == "disk1"]
        self.assertEqual(record["resource_type"], DISK_TYPE)
        self.assertEqual(record["extra_fields"]["not_read_since"], "unknown")
        (row,) = self.events("sync.kind.unread")
        self.assertEqual(
            (row["kind"], row["state"], row["count"]), ("Microsoft.Compute/Disks", "spared", 1)
        )
        # Deleted from Ardoq by hand: Bronze alone keeps it, and says so.
        del self.server.components[str(self.held()["disk1"]["_id"])]
        self.run_azure(18, rows)
        self.assertIn("disk1", self.bronze_names())
        (row,) = self.events("sync.kind.unread")
        self.assertEqual((row["state"], row["count"]), ("spared", 1))

    def test_a_held_read_is_kept_whatever_bronze_replaced_in_a_component_read_again(
        self,
    ) -> None:
        rows = self.estate()
        rows[7]["tags"] = {"api-token": "a value Bronze replaces"}
        self.run_azure(0, rows)
        writes = self.memory.bronze_writes
        # vm1 is gone and the read holds a row of neither an ID nor a type: the
        # replaced value is in vm7's last record, and vm7 was read again.
        held = [row for row in rows if row["name"] != "vm1"]
        self.run_azure(1, [*held, {"name": "mystery", "location": "eastus2"}])
        self.assertEqual(self.memory.bronze_writes, writes + 1)
        self.assertLessEqual({"vm1", "vm7"}, self.bronze_names())
        self.assertLessEqual({"vm1", "vm7"}, self.canonical())
        self.assertNotIn("nothing kept of them can be used", self.logged)
        (vm7,) = [r for r in self.memory.bronze["Azure_tree"] if r["name"] == "vm7"]
        self.assertNotIn("not_read_since", vm7["extra_fields"])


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

    def test_the_read_itself_says_what_it_did_not_name(self):
        """Not the tree alone: the stored catalogue is compared before it is built."""
        named = {"id": "/r/1", "name": "vm1", "type": "microsoft.compute/virtualmachines"}
        self._pages(([named, {"name": "disk", "type": "Microsoft.Compute/Disks"}], None))
        connector = AzureConnector(self.client, "sub")
        connector.fetch_data()
        self.assertTrue(connector.read_report().may_lack("microsoft.compute/disks"))
        self.assertFalse(connector.read_report().may_lack("microsoft.compute/virtualmachines"))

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

    def test_where_an_account_keeps_its_copy_is_kept_only_with_the_data_stamps_on(self):
        resource = {
            "id": "/r/1",
            "name": "geo",
            "type": "microsoft.storage/storageaccounts",
            "location": "eastus",
            "properties": {"secondaryLocation": " westus ", "primaryLocation": "eastus"},
        }
        self._pages(([resource], None), ([resource], None))
        off = AzureConnector(self.client, "sub")
        (dropped,) = off.fetch_data()
        self.assertEqual(dropped["properties"], {})
        self.assertNotIn("secondary_location", off.resource_tree_from([dropped])[-1].extra_fields)
        on = AzureConnector(
            self.client, "sub", flags=FakeFlags(**{"feature.data_architecture.enabled": True})
        )
        (kept,) = on.fetch_data()
        self.assertEqual(kept["properties"], {"secondaryLocation": " westus "})
        self.assertEqual(
            on.resource_tree_from([kept])[-1].extra_fields["secondary_location"], "westus"
        )
        # The request is the one made before: nothing more is asked for.
        for call in self.client.resources.call_args_list:
            self.assertEqual(call.args[0].query, RESOURCE_GRAPH_QUERY)
        self.assertNotIn("sku", RESOURCE_GRAPH_QUERY)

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

    def test_an_asset_named_by_its_own_path_is_named_by_its_last_segment(self):
        # As Cloud Asset answered in a live project on 2026-12-17: a topic and an
        # image repository carry their resource path as the display name.
        topic = "projects/my-project/topics/events"
        nodes = self._tree(
            [
                {"name": f"//pubsub.googleapis.com/{topic}", "displayName": topic},
                {"name": "//run.googleapis.com/projects/p/services/web", "displayName": "web"},
                {"name": "//compute.googleapis.com/projects/p/disks/d1", "displayName": ""},
                {"name": "//x/projects/p/things/t1", "displayName": "teams/blue"},
            ]
        )
        self.assertEqual(
            [node.name for node in by_depth(nodes, 2)], ["events", "web", "d1", "teams/blue"]
        )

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


class _StrictSigner:
    """A signer with the parameters the OCI SDK's own requires."""

    def __init__(
        self,
        tenancy: str,
        user: str,
        fingerprint: str,
        private_key_file_location: Optional[str],
        pass_phrase: Optional[str] = None,
        private_key_content: Optional[str] = None,
    ) -> None:
        self.tenancy = tenancy
        self.user = user
        self.fingerprint = fingerprint
        self.private_key_file_location = private_key_file_location
        self.pass_phrase = pass_phrase
        self.private_key_content = private_key_content


class _ValidatingSearchClient:
    """A search client that refuses a configuration as the OCI SDK's does."""

    def __init__(self, config: Dict[str, Any], signer: Any) -> None:
        missing = [k for k in ("user", "tenancy", "fingerprint", "region") if not config.get(k)]
        if not config.get("key_file") and not config.get("key_content"):
            missing.append("key_file")
        if missing:
            raise ValueError(f"InvalidConfig: {missing}")
        self.config = config
        self.signer = signer


class TestOCIClientConstruction(ConfigSandbox):
    """The SDK's own signature and validation, which a bare mock accepts anything for."""

    SETTINGS = {
        "OCI_CONFIG_TENANCY": "ocid1.tenancy.oc1..aaaa1234",
        "OCI_CONFIG_USER": "ocid1.user.oc1..bbbb5678",
        "OCI_CONFIG_FINGERPRINT": "aa:bb:cc:dd",
        "OCI_CONFIG_REGION": "us-ashburn-1",
        "OCI_CONFIG_KEY_CONTENT": "key-content",
    }

    def _create(self, settings: Dict[str, str]) -> Any:
        Config.OCI_ARDOQ_WORKSPACE_ID = "ws-oci"
        sdk = SimpleNamespace(
            resource_search=SimpleNamespace(ResourceSearchClient=_ValidatingSearchClient)
        )

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return settings.get(name, default)

        with (
            patch.multiple("ardoq_sync.connectors.oci", oci=sdk, OciSigner=_StrictSigner),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            return OCIConnector.create(FakeFlags(**{"connector.oci.enabled": True}))

    def test_the_signer_is_built_from_the_key_and_no_key_file(self):
        created = self._create(self.SETTINGS)
        self.assertIsInstance(created, OCIConnector)
        signer = created.client.signer
        self.assertIsNone(signer.private_key_file_location)
        self.assertEqual(signer.private_key_content, "key-content")
        self.assertIsNone(signer.pass_phrase)
        self.assertEqual(signer.tenancy, "ocid1.tenancy.oc1..aaaa1234")
        self.assertEqual(signer.user, "ocid1.user.oc1..bbbb5678")
        self.assertEqual(signer.fingerprint, "aa:bb:cc:dd")

    def test_the_configuration_names_the_key_the_sdk_validates(self):
        created = self._create(self.SETTINGS)
        config = created.client.config
        self.assertEqual(config["key_content"], "key-content")
        self.assertNotIn("key_file", config)
        self.assertEqual(config["region"], "us-ashburn-1")
        self.assertEqual(created.region, "us-ashburn-1")

    def test_no_tenancy_or_key_builds_no_source(self):
        for absent in ("OCI_CONFIG_TENANCY", "OCI_CONFIG_KEY_CONTENT"):
            with self.subTest(absent=absent):
                settings = {k: v for k, v in self.SETTINGS.items() if k != absent}
                self.assertIsNone(self._create(settings))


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

    def _owner(self, **tags: Any) -> Any:
        resource = {"identifier": "ocid1.bucket.oc1.eu.b1", "resource_type": "Bucket", **tags}
        return by_depth(self._tree([resource]), 2)[0].extra_fields.get("owner_email")

    def test_a_required_defined_tag_names_the_owner(self):
        defined = {
            "Oracle-Tags": {"CreatedBy": "a@example.com"},
            "Governance": {"Owner": " team@example.com "},
        }
        self.assertEqual(self._owner(defined_tags=defined), "team@example.com")
        self.assertEqual(
            self._owner(defined_tags={"Governance": {"owner_email": "o@example.com"}}),
            "o@example.com",
        )

    def test_a_defined_owner_wins_over_a_free_form_one(self):
        # Anyone who may update the resource can set a free-form tag; only who
        # may use the namespace can set a defined one.
        defined = {"Governance": {"Owner": "defined@example.com"}}
        self.assertEqual(
            self._owner(defined_tags=defined, freeform_tags={"Owner": "free@example.com"}),
            "defined@example.com",
        )

    def test_an_overruled_free_form_owner_is_not_kept(self):
        # An owner is read from the first field that holds an address: a defined
        # value that is none must not let the free-form tag answer after all.
        resource = {
            "identifier": "ocid1.bucket.oc1.eu.b1",
            "resource_type": "Bucket",
            "defined_tags": {"Governance": {"Owner": "Payments team"}},
            "freeform_tags": {
                "Owner": "free@example.com",
                "OwnerEmail": "f@example.com",
                "env": "p",
            },
        }
        fields = by_depth(self._tree([resource]), 2)[0].extra_fields
        self.assertEqual(fields["owner_email"], "Payments team")
        self.assertEqual(fields["tags"], {"env": "p"})
        flat = ArdoqModelMapper._flatten_extra_fields(fields)
        self.assertIsNone(ArdoqModelMapper._resolve_owner_email(flat))

    def test_a_free_form_owner_alone_is_left_to_the_free_form_tags(self):
        for defined in (None, {}, {"Governance": {"Owner": ""}}, {"Governance": {"Team": "x"}}):
            with self.subTest(defined=defined):
                resource = {
                    "identifier": "ocid1.bucket.oc1.eu.b1",
                    "resource_type": "Bucket",
                    "freeform_tags": {"Owner": "free@example.com"},
                    "defined_tags": defined,
                }
                fields = by_depth(self._tree([resource]), 2)[0].extra_fields
                self.assertNotIn("owner_email", fields)
                self.assertEqual(fields["tags"], {"Owner": "free@example.com"})

    def _dog_tag(self, **tags: Any) -> Any:
        resource = {"identifier": "ocid1.bucket.oc1.eu.b1", "resource_type": "Bucket", **tags}
        return by_depth(self._tree([resource]), 2)[0].extra_fields.get("dog_tag_apm")

    def test_a_defined_dog_tag_wins_over_a_free_form_one(self):
        found = self._dog_tag(
            defined_tags={"Governance": {"dog-tag": "APM10001"}},
            freeform_tags={"dog-tag": "APM99999"},
        )
        self.assertEqual(found, self._dog_tag(defined_tags={"Governance": {"dog-tag": "APM10001"}}))
        self.assertNotEqual(found, self._dog_tag(freeform_tags={"dog-tag": "APM99999"}))

    def test_a_free_form_dog_tag_fills_in_where_no_defined_tag_carries_one(self):
        alone = self._dog_tag(freeform_tags={"dog-tag": "APM99999"})
        self.assertIsNotNone(alone)
        for defined in (None, {}, {"Governance": {"Owner": "o@example.com"}}):
            with self.subTest(defined=defined):
                self.assertEqual(
                    self._dog_tag(defined_tags=defined, freeform_tags={"dog-tag": "APM99999"}),
                    alone,
                )

    def test_an_empty_defined_dog_tag_does_not_silence_a_free_form_one(self):
        alone = self._dog_tag(freeform_tags={"dog-tag": "APM99999"})
        self.assertEqual(alone, "APM99999")
        empties: List[object] = ["", "   ", None, [], {}]
        for empty in empties:
            with self.subTest(empty=empty):
                found = self._dog_tag(
                    defined_tags={"Governance": {"dog-tag": empty, "Owner": "o@example.com"}},
                    freeform_tags={"dog-tag": "APM99999"},
                )
                self.assertEqual(found, alone)

    def test_a_defined_dog_tag_of_delimiters_alone_does_not_silence_a_free_form_one(self):
        alone = self._dog_tag(freeform_tags={"dog-tag": "APM99999"})
        for nothing in (",", " ; ", "__", "|", [",", ";"]):
            with self.subTest(nothing=nothing):
                resource = {
                    "identifier": "ocid1.bucket.oc1.eu.b1",
                    "resource_type": "Bucket",
                    "defined_tags": {"Governance": {"dog-tag": nothing}},
                    "freeform_tags": {"dog-tag": "APM99999"},
                }
                fields = by_depth(self._tree([resource]), 2)[0].extra_fields
                self.assertEqual(fields["dog_tag_apm"], alone)
                self.assertEqual(fields["dog_tag_raw"], "APM99999")
                self.assertNotIn("dog_tag_invalid", fields)
        # A token that is no key is a token: the defined tag is still read alone.
        self.assertIsNone(
            self._dog_tag(
                defined_tags={"Governance": {"dog-tag": "tbd"}},
                freeform_tags={"dog-tag": "APM99999"},
            )
        )
        # With no free-form dog-tag, the defined one is shown as it stands.
        resource = {
            "identifier": "ocid1.bucket.oc1.eu.b1",
            "resource_type": "Bucket",
            "defined_tags": {"Governance": {"dog-tag": ","}},
            "freeform_tags": {"env": "p"},
        }
        fields = by_depth(self._tree([resource]), 2)[0].extra_fields
        self.assertEqual((fields["dog_tag_raw"], fields["dog_tag_invalid"]), (",", [","]))

    def test_defined_namespaces_are_read_in_the_order_the_service_gave_them(self):
        resource = {
            "identifier": "ocid1.bucket.oc1.eu.b1",
            "resource_type": "Bucket",
            "defined_tags": {"Zeta": {"dog-tag": "tbd-z"}, "Alpha": {"dog-tag": "tbd-a"}},
            "freeform_tags": {"env": "p"},
        }
        fields = by_depth(self._tree([resource]), 2)[0].extra_fields
        self.assertEqual(fields["dog_tag_raw"], "tbd-z, tbd-a")

    def test_the_first_namespace_by_name_names_the_owner(self):
        defined = {"Zeta": {"Owner": "z@example.com"}, "Alpha": {"Owner": "a@example.com"}}
        self.assertEqual(self._owner(defined_tags=defined), "a@example.com")

    def test_defined_tags_that_name_no_owner_give_none(self):
        for defined in (
            None,
            "text",
            {},
            {"Governance": "text"},
            {"Governance": {"Owner": ""}},
            {"Governance": {"Owner": 7}},
        ):
            with self.subTest(defined=defined):
                self.assertIsNone(self._owner(defined_tags=defined))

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

    def test_a_resource_that_is_gone_is_not_listed(self):
        # The search goes on answering a terminated instance for a while. One
        # being deleted, or whose deletion is only scheduled, is still there.
        states = {
            "running": "RUNNING",
            "ended": "TERMINATED",
            "worded": "Terminated",
            "deleted": "DELETED",
            "deleting": "DELETING",
            "scheduled": "PENDING_DELETION",
            "stateless": None,
        }
        listed = self._page(list(states))
        for item, state in zip(listed.data.items, states.values(), strict=True):
            item.lifecycle_state = state
            item.additional_details = {"kmsKeyId": item.identifier}
        client = MagicMock()
        client.search_resources.return_value = listed
        there = ["running", "deleting", "scheduled", "stateless"]
        with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", _search_details):
            connector = OCIConnector(client, "t")
            self.assertEqual([r["identifier"] for r in connector.fetch_data()], there)
            self.assertEqual(list(connector._additional_fields("bucket")), there)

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
