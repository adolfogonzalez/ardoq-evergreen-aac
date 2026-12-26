"""The internals of the clouds' messaging and streaming services (ADR 0062).

The documents are the shapes the clouds answered with on 2026-12-20, cut down:
Resource Manager's listings under an Event Hubs and a Service Bus namespace,
Cloud Control's properties of an SQS queue and an SNS subscription, and Cloud
Asset Inventory's documents of a Pub/Sub topic, subscription and schema. The
Kinesis, Firehose and MSK shapes are those of the CloudFormation registry.
"""

import copy
import json
import logging
import unittest
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)
from unittest.mock import MagicMock, patch

import test_connector_cloud_network as network_fixtures
from _testsupport import ConfigSandbox, FakeFlags, make_node
from test_cloud_network_runs import RunsTest
from test_manager import TreeStub

from ardoq_sync.architecture.ardoq_blueprint import (
    build_blueprint,
    requirement_for,
    workspace_requirements,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    EXPECTED_REPORT_NAMES,
    SERVICENOW_PRODUCTS,
    expected_report_names,
    use_cases_for,
)
from ardoq_sync.connectors.aws import TARGET_RESOURCE_TYPES, AWSConnector
from ardoq_sync.connectors.azure import ARM_BASE_URL, AzureConnector
from ardoq_sync.connectors.contract import ReadReport
from ardoq_sync.connectors.gcp import GCPConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_ATTRIBUTES,
    PRODUCT_TYPE_NAMES,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging import aws_types, azure_reader, model, rules, stamps
from ardoq_sync.messaging.aws_types import (
    AwsMessagingTypes,
    ParentModels,
    cloud_control_type,
    node_type,
)
from ardoq_sync.messaging.azure_reader import AzureMessagingReader
from ardoq_sync.messaging.rules import default_rules, parse_rules
from ardoq_sync.messaging.stamps import MessagingStamp, cover_messaging_fields, stamp_messaging
from ardoq_sync.models import MAX_QUALIFIED_NAME_LENGTH, ResourceNode, qualify_duplicate_names
from ardoq_sync.registries import RegistryManager
from ardoq_sync.sync.ardoq_readiness import PRODUCT_FLAGS
from ardoq_sync.sync.gated_defaults import (
    GATED_DEFAULTS,
    GATED_TYPE_DEFAULTS,
    ardoq_settings,
    withheld_types,
)
from ardoq_sync.sync.manager_tree_gaps import TreeGaps
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.tree_step import Phase, TreeRun, run_steps
from ardoq_sync.sync.tree_steps import TREE_STEPS_BY_NAME
from ardoq_sync.sync.unread_kinds import stated_unread
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.flag_keys import (
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_MESSAGING_INTERNALS,
)
from ardoq_sync.utils.microsoft_paging import PagedReader, SignInError

ON = FakeFlags(**{FF_FEATURE_MESSAGING_INTERNALS: True})
LOG = logging.getLogger("tests.messaging")
RULES = default_rules()

SUBSCRIPTION = "00000000-0000-0000-0000-00000000000a"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg"
HUBS = f"{GROUP}/providers/Microsoft.EventHub/namespaces/ns-hubs"
BUS = f"{GROUP}/providers/Microsoft.ServiceBus/namespaces/ns-bus"
STORAGE = f"{GROUP}/providers/Microsoft.Storage/storageAccounts/capture"
HUBS_LISTING = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.EventHub/namespaces"
BUS_LISTING = f"/subscriptions/{SUBSCRIPTION}/providers/Microsoft.ServiceBus/namespaces"
SECRET = "Endpoint=sb://ns-hubs.servicebus.windows.net/;SharedAccessKey=never"


def fields(document: Mapping[str, Any], source: str, resource_type: str) -> Dict[str, Any]:
    rule = RULES.kind(source, resource_type)
    assert rule is not None
    return RULES.facts(rule, document)


def shown(facts: Mapping[str, Any]) -> Dict[str, Any]:
    """The fields a node keeps: without those removed once the tree is linked."""
    return {name: value for name, value in facts.items() if name not in model.WORKING_FIELDS}


def minimal(**kind: Any) -> Dict[str, Any]:
    """A rules document of one kind, to change one thing of."""
    described = {"type": "Stream", "kind": "Stream", "service": "S", "role": "channel", **kind}
    return {"version": 1, "sources": {"OCI": {"readStatus": "Read", "kinds": [described]}}}


MESSAGING_ATTRIBUTE_NAMES = frozenset(
    {
        "messaging_access_rules",
        "messaging_application_groups",
        "messaging_attention",
        "messaging_authentication",
        "messaging_capacity",
        "messaging_consumer_count",
        "messaging_dead_letter",
        "messaging_dead_letter_target",
        "messaging_delivery_kind",
        "messaging_delivery_target",
        "messaging_encryption",
        "messaging_engine_version",
        "messaging_geo_pairing",
        "messaging_geo_replication",
        "messaging_kafka_surface",
        "messaging_kind",
        "messaging_network_access",
        "messaging_network_rules",
        "messaging_parent",
        "messaging_partitions",
        "messaging_read_status",
        "messaging_retention_hours",
        "messaging_schema",
        "messaging_service",
        "messaging_source",
        "messaging_tier",
        "messaging_zone_redundant",
    }
)


class TestTheRulesFile(unittest.TestCase):
    def test_every_type_the_model_names_is_a_kind_of_the_rules_and_no_other(self) -> None:
        named = {(kind.source, kind.resource_type, kind.role) for kind in RULES.kinds()}
        self.assertEqual(named, set(model.MESSAGING_TYPE_ROWS))
        self.assertTrue(named)
        self.assertEqual(len(model.MESSAGING_TYPE_ROWS), len(named))
        self.assertEqual({kind.source for kind in RULES.kinds()}, set(model.MESSAGING_SOURCES))
        for kind in RULES.kinds():
            self.assertIn(kind.role, model.ROLES)
            self.assertLessEqual(set(kind.fields), set(model.DOCUMENT_FIELDS))
            self.assertLessEqual(set(kind.summaries), set(model.SUMMARY_FIELDS))

    def test_a_type_is_found_whatever_its_case_and_only_in_its_source(self) -> None:
        found = RULES.kind("Azure", "Microsoft.EventHub/Namespaces")
        assert found is not None
        self.assertEqual(found.kind, "Namespace")
        self.assertIsNone(RULES.kind("AWS", "microsoft.eventhub/namespaces"))
        self.assertIsNone(RULES.kind("Azure", None))
        self.assertEqual(len(RULES.kinds("OCI")), 6)

    def test_one_vocabulary_names_the_same_thing_in_every_cloud(self) -> None:
        kinds = {kind.kind for kind in RULES.kinds()}
        for source in ("Azure", "AWS", "GCP", "OCI"):
            with self.subTest(source=source):
                own = {kind.kind for kind in RULES.kinds(source)}
                self.assertIn("Topic", own)
                self.assertIn("Subscription", own)
        self.assertLessEqual({"Namespace", "Stream", "Queue", "Kafka cluster", "Schema"}, kinds)

    def test_only_azure_is_read_by_request_and_every_listing_is_one_word(self) -> None:
        for kind in RULES.kinds():
            asks = bool(kind.children or kind.summaries or kind.api_version)
            self.assertEqual(asks and kind.source != "Azure", False, kind.resource_type)
            for child in kind.children:
                self.assertTrue(child.path.isalnum())
            for summary in kind.summaries.values():
                self.assertTrue(summary.path.isalnum())
                # Names and rights, a role and a partner, counts: never a key.
                self.assertFalse([p for p in summary.parts if "key" in p.path.lower()])
                self.assertFalse([p for p in summary.parts if "identifier" in p.path.lower()])

    def test_what_the_file_should_not_hold_is_refused(self) -> None:
        refused: Sequence[object] = (
            [],
            {"version": 2, "sources": {}},
            {"version": 1, "sources": {"ServiceNow": {"readStatus": "Read", "kinds": []}}},
            {"version": 1, "sources": {"OCI": {"readStatus": "Read"}}},
            {"version": 1, "sources": {"OCI": {"readStatus": "Sometimes", "kinds": []}}},
            {"version": 1, "sources": {"OCI": {"readStatus": "Read", "keyCase": "x", "kinds": []}}},
            {"version": 1, "sources": {"OCI": {"readStatus": "Read", "kinds": ["Stream"]}}},
            minimal(role="pipe"),
            minimal(consumers="most"),
            minimal(unknown=True),
            minimal(kind=""),
            minimal(service="s" * 300),
            minimal(fields={"messaging_attention": {"value": "None"}}),
            minimal(fields={"messaging_tier": {}}),
            minimal(fields={"messaging_tier": {"path": "a", "regex": ".*"}}),
            minimal(fields={"messaging_tier": {"path": "a..b"}}),
            minimal(fields={"messaging_tier": {"path": "a", "map": {"x": 1}}}),
            minimal(fields={"messaging_tier": {"path": "a", "unit": "weeks"}}),
            minimal(fields={"messaging_tier": {"flags": {}}}),
            minimal(fields={"messaging_tier": {"join": "a"}}),
            minimal(
                fields={
                    "messaging_tier": {
                        "path": "a",
                        "or": {
                            "path": "b",
                            "or": {
                                "path": "c",
                                "or": {"path": "d", "or": {"path": "e", "or": {"path": "f"}}},
                            },
                        },
                    }
                }
            ),
            minimal(links="held_by"),
            minimal(links=[{"role": "owns", "path": "a"}]),
            minimal(links=[{"role": "delivers", "path": "a", "format": "url"}]),
            minimal(links=[{"role": "delivers", "path": "a", "follow": True}]),
            minimal(keys=["id"]),
            minimal(children=["../keys"]),
            minimal(children=[{"path": "topics", "tiers": []}]),
            minimal(children="topics"),
            minimal(summaries=[]),
            minimal(summaries={"messaging_tier": {"path": "rules", "parts": ["name"]}}),
            minimal(summaries={"messaging_access_rules": {"path": "rules", "parts": []}}),
            minimal(
                summaries={"messaging_access_rules": {"path": "rules/listKeys", "parts": ["n"]}}
            ),
            minimal(listBy={"parents": []}),
            minimal(listBy={"parents": [], "model": {}}),
        )
        for document in refused:
            with self.subTest(document=json.dumps(document)[:120]):
                with self.assertRaises(ConfigurationError):
                    parse_rules(document)
        twice = minimal()
        twice["sources"]["OCI"]["kinds"] *= 2
        with self.assertRaisesRegex(ConfigurationError, "twice"):
            parse_rules(twice)
        self.assertEqual(len(parse_rules(minimal()).kinds()), 1)

    def test_a_link_says_its_target_may_be_in_another_region_only_where_it_is_read(
        self,
    ) -> None:
        malformed: Sequence[object] = ("yes", 1, None, [])
        for value in malformed:
            with self.subTest(value=value):
                link: Dict[str, object] = {"role": "dead_letter", "path": "a", "anyRegion": value}
                with self.assertRaisesRegex(
                    ConfigurationError, "has an anyRegion that is not true or false"
                ):
                    parse_rules(minimal(links=[link]))
        for role in ("held_by", "delivers", "schema"):
            with self.subTest(role=role):
                with self.assertRaisesRegex(ConfigurationError, "which no judgement reads"):
                    parse_rules(minimal(links=[{"role": role, "path": "a", "anyRegion": True}]))
        for role in ("consumes", "source", "dead_letter"):
            with self.subTest(role=role):
                kind = parse_rules(
                    minimal(links=[{"role": role, "path": "a", "anyRegion": True}])
                ).kinds()[0]
                self.assertTrue(kind.links[0].any_region)
        # The packaged rules say so of a mapping's on-failure destination alone.
        anywhere = [
            (kind.resource_type, link.role, link.path)
            for kind in RULES.kinds()
            for link in kind.links
            if link.any_region
        ]
        self.assertEqual(
            anywhere,
            [
                (
                    "AWS-Lambda-EventSourceMapping",
                    "dead_letter",
                    "DestinationConfig.OnFailure.Destination",
                )
            ],
        )

    def test_the_parser_and_not_the_file_holds_what_is_never_read(self) -> None:
        rules_of = "messaging_access_rules"
        refused: Sequence[object] = (
            {"version": 1, "sources": {}, "baseUrl": "https://elsewhere.example"},
            {"version": 1, "sources": {"OCI": {"readStatus": "Read", "kinds": [], "host": "x"}}},
            minimal(type="Stream/../other"),
            minimal(type="Banana"),
            minimal(kind="Banana"),
            minimal(apiVersion="2026-01-01&x=y"),
            minimal(keys=[{"path": "id", "follow": True}]),
            minimal(listBy={"parents": ["Stream"], "model": {"a": "b"}, "follow": True}),
            minimal(namedInRoot="yes"),
            minimal(links=[{"role": "delivers", "path": "a", "inRoot": "yes"}]),
            minimal(fields={"messaging_schema": {"path": "a", "last": "yes"}}),
            minimal(fields={"messaging_tier": {"value": "x", "path": "a"}}),
            minimal(fields={"messaging_tier": {"flags": {"a": "b"}, "map": {}}}),
            minimal(fields={"messaging_tier": {"join": ["a"], "last": True}}),
            minimal(fields={"messaging_tier": {"path": "properties.primaryConnectionString"}}),
            minimal(fields={"messaging_tier": {"path": "a", "or": {"path": "HECToken"}}}),
            minimal(links=[{"role": "delivers", "path": "EndpointConfiguration.AccessKey"}]),
            minimal(keys=[{"path": "properties.secondaryKey"}]),
            minimal(children=["listKeys"]),
            minimal(children=[{"path": "regenerateKeys"}]),
            minimal(summaries={rules_of: {"path": "listKeys", "parts": ["name"]}}),
            minimal(summaries={rules_of: {"path": "rules", "parts": ["properties.primaryKey"]}}),
            minimal(summaries={rules_of: {"path": "rules", "parts": [{"path": "Password"}]}}),
            minimal(
                summaries={rules_of: {"path": "rules", "parts": [{"path": "a", "count": "yes"}]}}
            ),
            minimal(keptOnlyPrefixed=["Endpoint"]),
            minimal(keptOnlyPrefixed={"Endpoint": 1}),
            # A prefix that would let a URL through is no guard.
            minimal(keptOnlyPrefixed={"Endpoint": "h"}),
            minimal(apiVersion="2026-01-01\n"),
            minimal(apiVersion="\u0662\u0660\u0662\u0666-01-01"),
            # A property that may hold an address, read where nothing guards it.
            minimal(fields={"messaging_tier": {"path": "Endpoint"}}),
            minimal(fields={"messaging_tier": {"path": "pushConfig.pushEndpoint"}}),
            minimal(fields={"messaging_tier": {"path": "HttpConfig.Url", "last": True}}),
            minimal(fields={"messaging_tier": {"join": ["name", "Username"]}}),
            minimal(fields={"messaging_tier": {"path": "a", "or": {"path": "KeyPassphrase"}}}),
            minimal(name="Endpoint"),
            minimal(keys=[{"path": "QueueUrl"}]),
            minimal(summaries={rules_of: {"path": "rules", "parts": ["properties.endpoint"]}}),
            minimal(links=[{"role": "delivers", "path": "Endpoint"}]),
            minimal(links=[{"role": "delivers", "path": "Endpoint", "onlyPrefix": "h"}]),
            minimal(links=[{"role": "delivers", "path": "pushConfig.pushEndpoint"}]),
            # Guarded as a link, and still kept on the node whatever it holds.
            minimal(links=[{"role": "delivers", "path": "Endpoint", "onlyPrefix": "arn:"}]),
            # Written another way, a secret is a secret.
            minimal(fields={"messaging_tier": {"path": "properties.primary_key"}}),
            minimal(fields={"messaging_tier": {"path": "properties.primary-key"}}),
            minimal(fields={"messaging_tier": {"path": "properties.prim\u0430ryKey"}}),
            minimal(fields={"messaging_tier": {"path": "Credentials"}}),
            minimal(fields={"messaging_tier": {"path": "KafkaBootstrapServers"}}),
            # Keys under a property or a listing named for them.
            minimal(fields={"messaging_tier": {"path": "properties.keys.primary"}}),
            minimal(fields={"messaging_tier": {"path": "properties.Key"}}),
            minimal(children=["keys"]),
            minimal(children=[{"path": "Keys"}]),
            minimal(summaries={rules_of: {"path": "keys", "parts": ["name"]}}),
            # A label that says a secret follows it.
            minimal(
                summaries={
                    rules_of: {"path": "rules", "parts": [{"label": "primaryKey", "path": "name"}]}
                }
            ),
            minimal(
                summaries={
                    rules_of: {"path": "rules", "parts": [{"label": "Primary key", "path": "name"}]}
                }
            ),
            # An access rule is its name and rights, and is read as nothing else.
            minimal(children=["authorizationRules"]),
            minimal(children=[{"path": "AuthorizationRules"}]),
            minimal(fields={"messaging_tier": {"path": "properties.authorizationRules"}}),
            minimal(links=[{"role": "delivers", "path": "authorizationRules.name"}]),
            minimal(summaries={rules_of: {"path": "authorizationRules", "parts": ["name"]}}),
            minimal(
                summaries={
                    rules_of: {
                        "path": "authorizationRules",
                        "parts": ["name", "properties.rights", "properties"],
                    }
                }
            ),
            minimal(
                summaries={
                    rules_of: {
                        "path": "AUTHORIZATIONRULES",
                        "parts": ["name", {"path": "properties.rights", "count": True}],
                    }
                }
            ),
        )
        for document in refused:
            with self.subTest(document=json.dumps(document)[:120]):
                with self.assertRaises(ConfigurationError):
                    parse_rules(document)
        # The same documents without what is refused are rules.
        kept = minimal(
            apiVersion="2026-01-01-preview",
            keys=[{"path": "id"}],
            namedInRoot=True,
            fields={"messaging_encryption": {"path": "StreamEncryption.KeyId", "last": True}},
            keptOnlyPrefixed={"Endpoint": "arn:"},
            summaries={
                rules_of: {"path": "authorizationRules", "parts": ["name", "properties.rights"]},
                "messaging_network_rules": {
                    "path": "networkRuleSets",
                    "parts": [{"label": "Default action", "path": "properties.defaultAction"}],
                },
            },
            links=[
                {"role": "delivers", "path": "Endpoint", "onlyPrefix": "arn:"},
                {"role": "delivers", "path": "pushConfig.pushEndpoint", "format": "host"},
            ],
        )
        kept["sources"]["OCI"]["kinds"][0]["fields"]["messaging_delivery_kind"] = {
            # Whether there is one, and never what it is.
            "path": "pushConfig.pushEndpoint",
            "present": "Push",
        }
        self.assertEqual(len(parse_rules(kept).kinds()), 1)
        # The packaged file holds its guards because the parser makes it.
        packaged = json.loads(
            (Path(rules.__file__).parent / rules.RULES_FILE).read_text(encoding="utf-8")
        )

        def kind_of(source: str, suffix: str) -> Dict[str, Any]:
            kinds: List[Dict[str, Any]] = packaged["sources"][source]["kinds"]
            return next(kind for kind in kinds if kind["type"].endswith(suffix))

        def unguarded(change: Callable[[Dict[str, Any], Dict[str, Any]], object]) -> None:
            held = copy.deepcopy(packaged)
            packaged_now = (kind_of("AWS", "SNS-Subscription"), kind_of("GCP", "/Subscription"))
            change(*packaged_now)
            try:
                with self.assertRaises(ConfigurationError):
                    parse_rules(packaged)
            finally:
                packaged.clear()
                packaged.update(held)

        def link_to(kind: Dict[str, Any], path: str) -> Dict[str, Any]:
            links: List[Dict[str, Any]] = kind["links"]
            return next(link for link in links if link["path"] == path)

        def without_kept(sns: Dict[str, Any], _: Dict[str, Any]) -> object:
            return sns.pop("keptOnlyPrefixed")

        def without_prefix(sns: Dict[str, Any], _: Dict[str, Any]) -> object:
            return link_to(sns, "Endpoint").pop("onlyPrefix")

        def without_format(_: Dict[str, Any], sub: Dict[str, Any]) -> object:
            return link_to(sub, "pushConfig.pushEndpoint").pop("format")

        parse_rules(packaged)
        for change in (without_kept, without_prefix, without_format):
            with self.subTest(change=change.__name__):
                unguarded(change)
        for kind in RULES.kinds():
            self.assertIn(kind.kind, model.MESSAGING_KINDS)

    def test_packaged_rules_that_are_not_json_are_refused(self) -> None:
        default_rules.cache_clear()
        self.addCleanup(default_rules.cache_clear)
        broken = MagicMock()
        broken.joinpath.return_value.read_text.return_value = "{"
        with patch("ardoq_sync.messaging.rules.resources.files", return_value=broken):
            with self.assertRaisesRegex(ConfigurationError, "not JSON"):
                default_rules()


class TestWhatAFieldReads(unittest.TestCase):
    def test_each_way_a_field_is_described(self) -> None:
        document = {
            "on": True,
            "off": False,
            "n": 3,
            "text": "  padded  ",
            "list": ["b", "a", 2, {"no": 1}],
            "nested": {"deep": {"value": "x"}},
            "embedded": json.dumps({"target": "arn:aws:sqs:us-east-2:1:dlq"}),
            "broken": "{not json",
            "seconds": "86400s",
            "days": 7,
            "path": "projects/p/schemas/orders",
        }
        cases: Sequence[Tuple[Dict[str, Any], object]] = (
            ({"value": "Built in"}, "Built in"),
            ({"path": "on"}, "Yes"),
            ({"path": "off"}, "No"),
            ({"path": "n"}, 3),
            ({"path": "text"}, "padded"),
            ({"path": "list"}, "2, a, b"),
            ({"path": "nested.deep.value"}, "x"),
            ({"path": "nested.deep"}, None),
            ({"path": "nested.missing.value"}, None),
            ({"path": "embedded.target"}, "arn:aws:sqs:us-east-2:1:dlq"),
            ({"path": "broken.target"}, None),
            ({"path": "missing", "absent": "None"}, "None"),
            ({"path": "missing", "or": {"path": "n"}}, 3),
            ({"path": "missing", "or": {"path": "gone", "absent": "Pull"}}, "Pull"),
            ({"path": "text", "present": "Configured"}, "Configured"),
            ({"path": "on", "map": {"Yes": "FIFO", "No": "Standard"}}, "FIFO"),
            ({"path": "text", "map": {"x": "y"}}, "padded"),
            (
                {"path": "text", "map": {"x": "y"}, "other": "Customer-managed key"},
                "Customer-managed key",
            ),
            ({"path": "seconds", "unit": "seconds"}, 24.0),
            ({"path": "days", "unit": "days"}, 168.0),
            ({"path": "text", "unit": "seconds"}, None),
            ({"path": "on", "unit": "seconds"}, None),
            ({"path": "path", "last": True}, "orders"),
            ({"flags": {"IAM": "on", "TLS": "off", "SCRAM": "missing"}}, "IAM"),
            ({"join": ["text", "missing", "n"]}, "padded, 3"),
        )
        for spec, expected in cases:
            with self.subTest(spec=spec):
                self.assertEqual(rules.evaluate(spec, document), expected)

    def test_a_number_field_holds_a_number_and_any_other_text(self) -> None:
        document = {"sku": {"capacity": 2.0, "tier": 7}, "wrong": "many", "negative": -5}
        rule = parse_rules(
            minimal(
                fields={
                    "messaging_capacity": {"path": "sku.capacity"},
                    "messaging_partitions": {"path": "wrong"},
                    "messaging_retention_hours": {"path": "negative", "unit": "seconds"},
                    "messaging_tier": {"path": "sku.tier"},
                    "messaging_schema": {"path": "missing"},
                }
            )
        ).kinds()[0]
        facts = default_rules().facts(rule, document)
        self.assertEqual(facts["messaging_capacity"], 2)
        self.assertIsInstance(facts["messaging_capacity"], int)
        self.assertEqual(facts["messaging_tier"], "7")
        for absent in ("messaging_partitions", "messaging_retention_hours", "messaging_schema"):
            self.assertNotIn(absent, facts)

    def test_text_is_bounded_and_an_embedded_document_too_large_is_not_read(self) -> None:
        long = {"text": "x" * 5000, "embedded": json.dumps({"a": "y" * 70_000})}
        # One word longer than is kept is left out whole (ADR 0067).
        self.assertEqual(rules.evaluate({"path": "text"}, long), "")
        words = {"text": "word " * 1000}
        self.assertEqual(rules.evaluate({"path": "text"}, words), ("word " * 51).strip())
        self.assertIsNone(rules.evaluate({"path": "embedded.a"}, long))

    def test_without_a_document_a_resource_says_what_it_is_and_no_more(self) -> None:
        rule = RULES.kind("AWS", "AWS-SQS-Queue")
        assert rule is not None
        self.assertEqual(
            RULES.facts(rule, None),
            {
                "messaging_kind": "Queue",
                "messaging_service": "Amazon SQS",
                "messaging_role": "channel",
                "messaging_read_status": "Not reported",
            },
        )

    def test_a_summary_is_each_row_by_name_with_only_the_parts_named(self) -> None:
        rule = RULES.kind("Azure", "microsoft.eventhub/namespaces")
        assert rule is not None
        access = rule.summaries["messaging_access_rules"]
        rows: List[Dict[str, Any]] = [
            {"name": "sender", "properties": {"rights": ["Send"], "primaryKey": SECRET}},
            {
                "name": "RootManageSharedAccessKey",
                "properties": {"rights": ["Listen", "Manage", "Send"]},
                "primaryConnectionString": SECRET,
            },
            {"properties": {}},
        ]
        text = rules.summary_text(access, rows)
        self.assertEqual(text, "RootManageSharedAccessKey (Listen, Manage, Send), sender (Send)")
        self.assertNotIn("never", text)
        pairing = rule.summaries["messaging_geo_pairing"]
        paired = [
            {
                "name": "dr",
                "properties": {"role": "Primary", "partnerNamespace": f"{GROUP}/x/ns-west"},
            }
        ]
        self.assertEqual(rules.summary_text(pairing, paired), "dr (Primary; ns-west)")
        self.assertEqual(rules.summary_text(pairing, []), "")

    def test_a_network_rule_set_is_counted_and_no_address_is_kept(self) -> None:
        rule = RULES.kind("Azure", "microsoft.eventhub/namespaces")
        assert rule is not None
        network = rule.summaries["messaging_network_rules"]
        rows: List[Dict[str, Any]] = [
            {
                "name": "default",
                "properties": {
                    "defaultAction": "Deny",
                    "ipRules": [{"ipMask": "203.0.113.0/24", "action": "Allow"}, {"ipMask": "x"}],
                    "virtualNetworkRules": [],
                    "publicNetworkAccess": "Enabled",
                    "trustedServiceAccessEnabled": True,
                },
            }
        ]
        text = rules.summary_text(network, rows)
        self.assertEqual(
            text,
            "Default action: Deny (IP rules: 2; Virtual network rules: 0; "
            "Public network access: Enabled; Trusted services: Yes)",
        )
        self.assertNotIn("203.0.113", text)
        # A rule set that names no list holds none.
        self.assertIn("IP rules: 0", rules.summary_text(network, [{"properties": {}}]))

    def test_an_application_group_is_its_name_and_its_policies_names(self) -> None:
        rule = RULES.kind("Azure", "microsoft.eventhub/namespaces")
        assert rule is not None
        groups = rule.summaries["messaging_application_groups"]
        self.assertEqual(groups.not_in_tiers, ("Basic", "Standard"))
        rows: List[Dict[str, Any]] = [
            {
                "name": "billing",
                "properties": {
                    "clientAppGroupIdentifier": "SASKeyName=sender",
                    "isEnabled": True,
                    "policies": [
                        {"name": "slow", "type": "ThrottlingPolicy", "rateLimitThreshold": 7},
                        {"name": "burst", "type": "ThrottlingPolicy"},
                        "not a policy",
                    ],
                },
            },
            {"name": "open", "properties": {"policies": []}},
        ]
        text = rules.summary_text(groups, rows)
        self.assertEqual(text, "billing (burst, slow), open")
        self.assertNotIn("sender", text)

    def test_geo_replication_is_each_region_with_its_role(self) -> None:
        document = {
            "properties": {
                "geoDataReplication": {
                    "maxReplicationLagDurationInSeconds": 0,
                    "locations": [
                        {"locationName": "westus3", "roleType": "Secondary", "clusterArmId": "/x"},
                        {"locationName": "eastus2", "roleType": "Primary"},
                    ],
                }
            }
        }
        said = fields(document, "Azure", "microsoft.eventhub/namespaces")
        self.assertEqual(
            said["messaging_geo_replication"], "eastus2 (Primary), westus3 (Secondary)"
        )
        none = fields({"properties": {}}, "Azure", "microsoft.eventhub/namespaces")
        self.assertNotIn("messaging_geo_replication", none)

    def test_a_part_a_tier_limit_and_a_read_status_of_another_shape_are_refused(self) -> None:
        def with_summary(summary: Dict[str, Any]) -> Dict[str, Any]:
            return minimal(summaries={"messaging_access_rules": summary})

        good = parse_rules(
            with_summary({"path": "rules", "parts": [{"path": "a.b", "label": "L", "count": True}]})
        )
        part = good.kinds()[0].summaries["messaging_access_rules"].parts[0]
        self.assertEqual((part.path, part.label, part.count), ("a.b", "L", True))
        refused: List[Dict[str, Any]] = [
            {"path": "rules", "parts": []},
            {"path": "rules", "parts": [{"path": "a", "secret": True}]},
            {"path": "rules", "parts": [{"label": "L"}]},
            {"path": "rules", "parts": ["a"], "notInTiers": "Basic"},
            {"path": "rules", "parts": ["a"], "also": 1},
        ]
        for bad in refused:
            with self.subTest(bad=bad), self.assertRaises(ConfigurationError):
                parse_rules(with_summary(bad))
        with self.assertRaises(ConfigurationError):
            parse_rules(minimal(readStatus="x"))
        with self.assertRaises(ConfigurationError):
            parse_rules(minimal(fields={"messaging_tier": {"path": "a", "parts": [{"x": 1}]}}))


# What Resource Graph answers for the two namespaces, and Resource Manager for
# the listings under them.
def graph_rows() -> List[Dict[str, Any]]:
    return [
        {
            "id": HUBS,
            "name": "ns-hubs",
            "type": "microsoft.eventhub/namespaces",
            "location": "eastus2",
            "resourceGroup": "rg",
            "tags": {"dog-tag": "APM00062"},
            "properties": {},
        },
        {
            "id": BUS,
            "name": "ns-bus",
            "type": "microsoft.servicebus/namespaces",
            "location": "eastus2",
            "resourceGroup": "rg",
            "tags": {},
            "properties": {},
        },
        {
            "id": STORAGE,
            "name": "capture",
            "type": "microsoft.storage/storageaccounts",
            "location": "eastus2",
            "resourceGroup": "rg",
            "tags": {},
            "properties": {},
        },
    ]


def arm_listings() -> Dict[str, Any]:
    return {
        HUBS_LISTING: [
            {
                # Resource Manager answers in its own case.
                "id": HUBS.replace("resourceGroups", "resourcegroups"),
                "name": "ns-hubs",
                "sku": {"name": "Standard", "tier": "Standard", "capacity": 1},
                "properties": {
                    "zoneRedundant": True,
                    "publicNetworkAccess": "Enabled",
                    "kafkaEnabled": True,
                    "disableLocalAuth": False,
                    "serviceBusEndpoint": "https://ns-hubs.servicebus.windows.net:443/",
                    "geoDataReplication": {
                        "locations": [{"locationName": "eastus2", "roleType": "Primary"}]
                    },
                },
            },
            {"id": 7},
        ],
        f"{HUBS}/networkRuleSets": [
            {
                "name": "default",
                "properties": {
                    "defaultAction": "Deny",
                    "ipRules": [{"ipMask": "203.0.113.0/24", "action": "Allow"}],
                    "virtualNetworkRules": [],
                    "publicNetworkAccess": "Enabled",
                    "trustedServiceAccessEnabled": True,
                },
            }
        ],
        f"{HUBS}/authorizationRules": [
            {
                "name": "RootManageSharedAccessKey",
                "properties": {"rights": ["Listen", "Manage", "Send"], "primaryKey": SECRET},
            }
        ],
        f"{HUBS}/disasterRecoveryConfigs": [],
        f"{HUBS}/eventhubs": [
            {
                "name": "orders",
                "properties": {
                    "partitionCount": 2,
                    "retentionDescription": {"retentionTimeInHours": 24},
                    "captureDescription": {
                        "enabled": True,
                        "destination": {
                            "properties": {
                                "storageAccountResourceId": STORAGE,
                                "blobContainer": "capture",
                            }
                        },
                    },
                },
            },
            {"name": "idle", "properties": {"partitionCount": 1, "messageRetentionInDays": 1}},
        ],
        f"{HUBS}/eventhubs/orders/authorizationRules": [
            {"name": "reader", "properties": {"rights": ["Listen"]}}
        ],
        f"{HUBS}/eventhubs/orders/consumergroups": [{"name": "$Default"}, {"name": "billing"}],
        f"{HUBS}/eventhubs/idle/authorizationRules": [],
        f"{HUBS}/eventhubs/idle/consumergroups": [{"name": "$Default"}],
        f"{HUBS}/schemagroups": [
            {
                "name": "contracts",
                "properties": {"schemaType": "Avro", "schemaCompatibility": "Forward"},
            }
        ],
        BUS_LISTING: [
            {
                "id": BUS,
                "name": "ns-bus",
                "sku": {"name": "Standard", "tier": "Standard"},
                "properties": {"zoneRedundant": False, "disableLocalAuth": True},
            }
        ],
        f"{BUS}/authorizationRules": [],
        f"{BUS}/networkRuleSets": [],
        f"{BUS}/disasterRecoveryConfigs": [
            {
                "name": "pair",
                "properties": {"role": "Primary", "partnerNamespace": f"{GROUP}/p/ns-west"},
            }
        ],
        f"{BUS}/queues": [
            {"name": "work", "properties": {}},
            {"name": "forwarded", "properties": {"forwardDeadLetteredMessagesTo": "work"}},
        ],
        f"{BUS}/topics": [{"name": "events", "properties": {}}, {"name": "quiet"}],
        f"{BUS}/topics/events/subscriptions": [
            {"name": "audit", "properties": {"forwardTo": "work"}}
        ],
        f"{BUS}/topics/quiet/subscriptions": [],
    }


class FakeArm:
    """Resource Manager as the reader asks it: a listing by its path, None for
    one the identity is refused and an error for one that fails."""

    def __init__(self, listings: Mapping[str, Any]) -> None:
        self.listings = dict(listings)
        self.asked: List[Tuple[str, Mapping[str, str]]] = []

    def optional_listing(
        self, path: str, what: str, params: Optional[Mapping[str, str]] = None
    ) -> Optional[List[Dict[str, Any]]]:
        self.asked.append((path, dict(params or {})))
        answer = self.listings.get(path)
        if isinstance(answer, Exception):
            raise answer
        return copy.deepcopy(answer)


def by_name(nodes: Sequence[ResourceNode]) -> Dict[str, ResourceNode]:
    """The resources of a tree by the last part of their name, which is the
    name a listing gave them; one held twice is the later one's with ``#2``
    after it."""
    named: Dict[str, ResourceNode] = {}
    for node in nodes:
        if node.depth == 2:
            last = node.name.rsplit("/", 1)[-1]
            named[f"{last}#2" if last in named else last] = node
    return named


def read_azure(
    listings: Mapping[str, Any], resources: Optional[List[Dict[str, Any]]] = None
) -> Tuple[List[Dict[str, Any]], azure_reader.AzureMessaging, FakeArm]:
    arm = FakeArm(listings)
    resources = graph_rows() if resources is None else resources
    read = AzureMessagingReader(cast(PagedReader, arm), RULES, LOG).read(resources)
    return resources, read, arm


def azure_tree(
    listings: Mapping[str, Any],
) -> Tuple[Dict[str, ResourceNode], MessagingStamp, azure_reader.AzureMessaging]:
    resources, read, _ = read_azure(listings)
    connector = AzureConnector(MagicMock(), SUBSCRIPTION, flags=ON)
    nodes = connector.resource_tree_from([*resources, *read.records])
    stamp = stamp_messaging(nodes, "Azure", RULES, read.unread_types)
    return by_name(nodes), stamp, read


def attention(
    resources: List[Dict[str, Any]], read: azure_reader.AzureMessaging, leave_out: str = ""
) -> Dict[str, Any]:
    """What each node of a stamped Azure tree says needs attention, by ID, but
    for the nodes whose name holds ``leave_out``."""
    nodes = AzureConnector(MagicMock(), SUBSCRIPTION, flags=ON).resource_tree_from(
        [*resources, *read.records]
    )
    stamp_messaging(nodes, "Azure", RULES, read.unread_types)
    return {
        node.id: node.extra_fields.get("messaging_attention")
        for node in nodes
        if not leave_out or leave_out not in node.name
    }


class TestTheAzureReader(ConfigSandbox):
    def test_every_request_is_a_listing_under_a_namespace_with_its_api_version(self) -> None:
        _, _, arm = read_azure(arm_listings())
        self.assertEqual(sorted(path for path, _ in arm.asked), sorted(arm_listings()))
        for path, params in arm.asked:
            version = "2026-01-01" if "EventHub" in path else "2021-11-01"
            self.assertEqual(params, {"api-version": version}, path)
            self.assertNotIn("listkeys", path.lower())

    def test_a_namespace_says_what_its_document_and_its_listings_say(self) -> None:
        nodes, stamp, read = azure_tree(arm_listings())
        self.assertEqual(read.unread_types, set())
        self.assertEqual(
            shown(nodes["ns-hubs"].extra_fields | {}),
            nodes["ns-hubs"].extra_fields,
        )
        hubs = {k: v for k, v in nodes["ns-hubs"].extra_fields.items() if k.startswith("messaging")}
        self.assertEqual(
            hubs,
            {
                "messaging_kind": "Namespace",
                "messaging_service": "Azure Event Hubs",
                "messaging_read_status": "Read",
                "messaging_tier": "Standard",
                "messaging_capacity": 1,
                "messaging_zone_redundant": "Yes",
                "messaging_network_access": "Public",
                "messaging_kafka_surface": "Yes",
                "messaging_encryption": "Provider-managed key",
                "messaging_authentication": "Microsoft Entra ID and shared access keys",
                "messaging_access_rules": "RootManageSharedAccessKey (Listen, Manage, Send)",
                "messaging_geo_replication": "eastus2 (Primary)",
                "messaging_network_rules": (
                    "Default action: Deny (IP rules: 1; Virtual network rules: 0; "
                    "Public network access: Enabled; Trusted services: Yes)"
                ),
            },
        )
        self.assertNotIn("203.0.113", json.dumps(nodes["ns-hubs"].extra_fields))
        bus = nodes["ns-bus"].extra_fields
        self.assertNotIn("messaging_network_rules", bus)
        self.assertEqual(bus["messaging_authentication"], "Microsoft Entra ID only")
        self.assertEqual(bus["messaging_network_access"], "Not reported")
        self.assertEqual(bus["messaging_geo_pairing"], "pair (Primary; ns-west)")
        self.assertNotIn("messaging_capacity", bus)
        self.assertEqual(stamp.resources, 13)
        self.assertEqual(stamp.unmatched, 0)

    def test_what_a_namespace_holds_is_a_node_linked_the_way_messages_pass(self) -> None:
        nodes, stamp, _ = azure_tree(arm_listings())
        orders = nodes["orders"]
        self.assertEqual(orders.resource_type, "microsoft.eventhub/namespaces/eventhubs")
        self.assertEqual(
            {k: v for k, v in orders.extra_fields.items() if k.startswith("messaging")},
            {
                "messaging_kind": "Event hub",
                "messaging_service": "Azure Event Hubs",
                "messaging_read_status": "Read",
                "messaging_partitions": 2,
                "messaging_retention_hours": 24,
                "messaging_delivery_kind": "Capture",
                "messaging_delivery_target": "capture",
                "messaging_parent": "ns-hubs",
                "messaging_access_rules": "reader (Listen)",
                "messaging_consumer_count": 1,
                "messaging_attention": "None",
            },
        )
        by_id = {node.id: name for name, node in nodes.items()}

        def targets(name: str) -> List[str]:
            return sorted(by_id[target] for target in nodes[name].connections)

        self.assertEqual(targets("ns-hubs"), ["contracts", "idle", "orders"])
        # To its consumer groups, and to the storage account Capture writes to.
        self.assertEqual(
            sorted(name.removesuffix("#2") for name in targets("orders")),
            ["$Default", "billing", "capture"],
        )
        self.assertEqual(targets("ns-bus"), ["events", "forwarded", "quiet", "work"])
        self.assertEqual(targets("events"), ["audit"])
        self.assertEqual(targets("audit"), ["work"])
        self.assertEqual(targets("forwarded"), ["work"])
        self.assertEqual(stamp.references, 14)
        # A day of retention, where the hub states days alone.
        self.assertEqual(nodes["idle"].extra_fields["messaging_retention_hours"], 24)
        self.assertEqual(nodes["contracts"].extra_fields["messaging_schema"], "Avro, Forward")
        self.assertEqual(nodes["audit"].extra_fields["messaging_source"], "ns-bus/topics/events")
        self.assertEqual(
            nodes["audit"].extra_fields["messaging_delivery_target"], "ns-bus/queues/work"
        )
        self.assertEqual(
            nodes["forwarded"].extra_fields["messaging_dead_letter_target"], "ns-bus/queues/work"
        )
        self.assertEqual(nodes["work"].extra_fields["messaging_dead_letter"], "Built in")

    def test_what_is_inside_a_namespace_is_its_application_s(self) -> None:
        nodes, _, _ = azure_tree(arm_listings())
        for name in ("ns-hubs", "orders", "billing", "contracts"):
            self.assertEqual(nodes[name].extra_fields.get("dog_tag_apm"), "APM00062", name)
        self.assertIsNone(nodes["work"].extra_fields.get("dog_tag_apm"))
        self.assertEqual(nodes["orders"].extra_fields["azure_id"], f"{HUBS}/eventhubs/orders")
        self.assertEqual(nodes["orders"].parent_id, nodes["ns-hubs"].parent_id)

    def test_a_channel_nothing_consumes_and_one_only_its_default_group_does(self) -> None:
        nodes, stamp, _ = azure_tree(arm_listings())
        # The group every hub is born with is no consumer anyone registered.
        self.assertEqual(nodes["idle"].extra_fields["messaging_consumer_count"], 0)
        self.assertEqual(nodes["idle"].extra_fields["messaging_attention"], "No consumer recorded")
        self.assertEqual(nodes["quiet"].extra_fields["messaging_attention"], "No consumer")
        self.assertEqual(nodes["events"].extra_fields["messaging_attention"], "None")
        self.assertEqual(nodes["billing"].extra_fields["messaging_attention"], "None")
        # A queue's readers are clients the control plane does not name.
        self.assertNotIn("messaging_consumer_count", nodes["work"].extra_fields)
        self.assertEqual(stamp.attention, 2)

    def test_what_a_namespace_holds_is_named_as_its_id_ends(self) -> None:
        listings = arm_listings()
        # A schema group called as an event hub is, a queue called as a
        # subscription's path is, and a hub called as the other namespace's queue.
        listings[f"{HUBS}/schemagroups"].append({"name": "orders", "properties": {}})
        listings[f"{BUS}/queues"].append({"name": "events/audit", "properties": {}})
        listings[f"{HUBS}/eventhubs"].append({"name": "work", "properties": {}})
        resources, read, _ = read_azure(listings)
        connector = AzureConnector(MagicMock(), SUBSCRIPTION, flags=ON)
        nodes = connector.resource_tree_from([*resources, *read.records])
        names = [node.name for node in nodes if node.depth == 2]
        for name in (
            "ns-hubs/eventhubs/orders",
            "ns-hubs/schemagroups/orders",
            "ns-hubs/eventhubs/orders/consumergroups/$Default",
            "ns-hubs/eventhubs/idle/consumergroups/$Default",
            "ns-hubs/eventhubs/work",
            "ns-bus/queues/work",
            "ns-bus/queues/events/audit",
            "ns-bus/topics/events/subscription/audit",
        ):
            self.assertIn(name, names)
        # Each name is its resource's ID from the namespace on, so none of
        # these is another's, and the push renames none. A topic's
        # subscriptions alone are written ``subscription``: what follows
        # ``subscriptions/`` reads as an Azure subscription. A topic whose own
        # name holds that step may share a name; the test below tells it apart.
        self.assertEqual(len(set(names)), len(names))
        for record in read.records:
            tail = record["name"].split("/", 1)[1]
            if record["type"].endswith("/topics/subscriptions"):
                topic, _, own = tail.rpartition("/subscription/")
                tail = f"{topic}/subscriptions/{own}"
            self.assertTrue(record["id"].endswith(tail), record["id"])
        self.assertFalse([name for name in names if "/subscriptions/" in name])
        self.assertEqual(qualify_duplicate_names(nodes), 0)
        stamp_messaging(nodes, "Azure", RULES, read.unread_types)
        by = {node.name: node.extra_fields for node in nodes}
        group = by["ns-hubs/eventhubs/orders/consumergroups/billing"]
        self.assertEqual(group["messaging_parent"], "ns-hubs/eventhubs/orders")
        self.assertEqual(group["messaging_source"], "ns-hubs/eventhubs/orders")
        self.assertEqual(by["ns-bus/queues/work"]["messaging_parent"], "ns-bus")

    def test_a_topic_named_as_another_s_subscription_is_told_apart(self) -> None:
        # A topic's name may hold slashes, so one may be named as the
        # subscription audit of the topic events is: the tree tells the two
        # apart as it does any two components of one name.
        listings = arm_listings()
        listings[f"{BUS}/topics"].append({"name": "events/subscription/audit", "properties": {}})
        resources, read, _ = read_azure(listings)
        connector = AzureConnector(MagicMock(), SUBSCRIPTION, flags=ON)
        nodes = connector.resource_tree_from([*resources, *read.records])
        both = [n for n in nodes if n.name == "ns-bus/topics/events/subscription/audit"]
        self.assertEqual(len(both), 2)
        self.assertEqual(len({n.id for n in both}), 2)
        self.assertGreater(qualify_duplicate_names(nodes), 0)
        self.assertEqual(len({n.name for n in both}), 2)

    def test_a_name_past_the_tree_s_bound_is_cut_by_a_digest_of_its_id(self) -> None:
        hub, group = "h" * 256, "g" * 256
        listings = arm_listings()
        listings[f"{HUBS}/eventhubs"].append({"name": hub, "properties": {}})
        listings[f"{HUBS}/eventhubs/{hub}/consumergroups"] = [{"name": group}, {"name": "g" * 255}]
        listings[f"{HUBS}/eventhubs/{hub}/authorizationRules"] = []
        _, read, _ = read_azure(listings)
        _, again, _ = read_azure(listings)
        names = [record["name"] for record in read.records]
        self.assertLessEqual(max(len(name) for name in names), MAX_QUALIFIED_NAME_LENGTH)
        # A name of one word keeps the steps above it that fit (ADR 0068).
        self.assertEqual(len([name for name in names if name.startswith("ns-hubs/eventhubs [")]), 3)
        self.assertEqual(len([name for name in names if "]/consumergroups [" in name]), 2)
        # Two that are cut at the same place are still two, and the same on every run.
        self.assertEqual(len(set(names)), len(names))
        self.assertEqual(names, [record["name"] for record in again.records])

    def test_a_forward_given_as_a_url_is_the_entity_s_name(self) -> None:
        listings = arm_listings()
        listings[f"{BUS}/queues"].append(
            {
                "name": "by-url",
                "properties": {"forwardTo": "sb://ns-bus.servicebus.windows.net/work?x=never"},
            }
        )
        nodes, _, _ = azure_tree(listings)
        sent = nodes["by-url"]
        self.assertEqual(sent.extra_fields["messaging_delivery_target"], "ns-bus/queues/work")
        self.assertIn(nodes["work"].id, sent.connections)
        self.assertNotIn("never", json.dumps(sent.extra_fields))

    def test_a_hub_not_read_whole_carries_no_count(self) -> None:
        listings = arm_listings()
        # Its consumer groups answered; its authorization rules were refused.
        listings[f"{HUBS}/eventhubs/orders/authorizationRules"] = None
        nodes, _, _ = azure_tree(listings)
        orders = nodes["orders"].extra_fields
        self.assertEqual(orders["messaging_read_status"], "Partly read")
        self.assertNotIn("messaging_consumer_count", orders)
        self.assertEqual(nodes["idle"].extra_fields["messaging_consumer_count"], 0)

    def test_a_hub_not_read_whole_is_not_said_to_lack_a_consumer(self) -> None:
        nodes, _, _ = azure_tree(arm_listings())
        self.assertEqual(nodes["idle"].extra_fields["messaging_attention"], "No consumer recorded")
        listings = arm_listings()
        # Its consumer groups answered with the default alone; its authorization
        # rules were refused, so it was not read whole and is not judged.
        listings[f"{HUBS}/eventhubs/idle/authorizationRules"] = None
        nodes, _, read = azure_tree(listings)
        self.assertEqual(read.unread_types, set())
        idle = nodes["idle"].extra_fields
        self.assertEqual(idle["messaging_read_status"], "Partly read")
        self.assertEqual(idle["messaging_attention"], "Not reported")

    def test_no_secret_a_listing_answers_with_reaches_a_node(self) -> None:
        nodes, _, read = azure_tree(arm_listings())
        text = json.dumps([node.extra_fields for node in nodes.values()]) + json.dumps(read.records)
        self.assertNotIn("never", text)
        self.assertNotIn("SharedAccessKey=", text)
        self.assertNotIn("primaryKey", text)

    def test_a_listing_the_identity_is_refused_leaves_its_kind_unread(self) -> None:
        listings = arm_listings()
        listings[f"{HUBS}/eventhubs"] = None
        listings[f"{BUS}/topics/events/subscriptions"] = APIError("status 500")
        with self.assertLogs(LOG, "WARNING") as logged:
            nodes, _, read = azure_tree(listings)
        self.assertIn("were not read", "\n".join(logged.output))
        self.assertEqual(
            read.unread_types,
            {
                "microsoft.eventhub/namespaces/eventhubs",
                "microsoft.eventhub/namespaces/eventhubs/consumergroups",
                "microsoft.servicebus/namespaces/topics/subscriptions",
            },
        )
        self.assertNotIn("orders", nodes)
        self.assertEqual(nodes["ns-hubs"].extra_fields["messaging_read_status"], "Partly read")
        self.assertEqual(nodes["contracts"].extra_fields["messaging_read_status"], "Read")
        events = nodes["events"].extra_fields
        self.assertEqual(events["messaging_read_status"], "Partly read")
        # A subscription that was not listed may be its consumer.
        self.assertEqual(events["messaging_attention"], "Not reported")
        self.assertEqual(nodes["quiet"].extra_fields["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", events)

    def test_a_namespace_whose_own_document_was_not_read_says_so(self) -> None:
        listings = arm_listings()
        listings[HUBS_LISTING] = None
        nodes, _, _ = azure_tree(listings)
        hubs = nodes["ns-hubs"].extra_fields
        self.assertEqual(hubs["messaging_read_status"], "Partly read")
        self.assertNotIn("messaging_tier", hubs)
        self.assertIn("orders", nodes)
        resources, read, _ = read_azure({})
        self.assertEqual(read.records, [])
        self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Not reported")

    def test_a_tier_that_lacks_a_listing_is_not_asked_for_it(self) -> None:
        listings = arm_listings()
        listings[HUBS_LISTING][0]["sku"] = {"name": "Basic", "tier": "Basic", "capacity": 1}
        listings[BUS_LISTING][0]["sku"] = {"name": "Basic", "tier": "Basic"}
        resources, read, arm = read_azure(listings)
        asked = [path for path, _ in arm.asked]
        self.assertNotIn(f"{HUBS}/schemagroups", asked)
        self.assertNotIn(f"{HUBS}/applicationGroups", asked)
        self.assertIn(f"{HUBS}/networkRuleSets", asked)
        self.assertNotIn(f"{BUS}/topics", asked)
        self.assertIn(f"{BUS}/queues", asked)
        # Nothing was refused: there was nothing to read.
        self.assertEqual(read.unread_types, set())
        self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Read")

    def test_a_failed_sign_in_stops_the_listings_and_fails_nothing(self) -> None:
        listings: Dict[str, Any] = {HUBS_LISTING: SignInError("no token")}
        resources, read, arm = read_azure(listings)
        self.assertEqual(len(arm.asked), 1)
        self.assertEqual(read.records, [])
        self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Not reported")
        self.assertIn("microsoft.servicebus/namespaces/queues", read.unread_types)

    def test_an_id_of_another_shape_is_never_made_a_request_path(self) -> None:
        for identifier in (
            f"{HUBS}/../../../providers/Microsoft.KeyVault/vaults/v/secrets",
            f"{HUBS}?api-version=1",
            "https://attacker.example/ns",
            f"{GROUP}/providers/Microsoft.Storage/namespaces/x",
            # Another provider, or another label, about a well-formed name.
            HUBS.replace("Microsoft.EventHub", "Microsoft.Storage"),
            HUBS.replace("/namespaces/", "/clusters/"),
            HUBS.replace("/resourceGroups/", "/resourceGroup/"),
            # A resource group with no name, a subscription that is no GUID.
            HUBS.replace("/rg/", "//"),
            HUBS.replace(SUBSCRIPTION, "-" * 36),
            # Outside what Azure allows a resource group or a namespace: a
            # trailing period, a symbol, a space, a newline, a name too short.
            HUBS.replace("/rg/", "/rg./"),
            HUBS.replace("/rg/", "/rg-\u2603/"),
            HUBS.replace("/rg/", "/r g/"),
            f"{HUBS}\n",
            HUBS.replace("ns-hubs", "ns-h"),
            HUBS.replace("/rg/", "/" + "r" * 91 + "/"),
        ):
            with self.subTest(identifier=identifier):
                row = {**graph_rows()[0], "id": identifier}
                with self.assertLogs(LOG, "WARNING"):
                    resources, read, arm = read_azure(arm_listings(), [row])
                self.assertEqual(arm.asked, [])
                self.assertEqual(read.records, [])
                self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Not reported")
                # What is inside it could not be asked for, and is not gone.
                self.assertEqual(read.unread_types, HUB_KINDS)
        with self.assertLogs(LOG, "WARNING"):
            _, read, arm = read_azure(arm_listings(), [{**graph_rows()[0], "id": None}])
        self.assertEqual(arm.asked, [])
        self.assertEqual(read.unread_types, HUB_KINDS)

    def test_a_subscription_named_in_either_case_is_asked_for_in_one(self) -> None:
        upper = HUBS.replace(SUBSCRIPTION, SUBSCRIPTION.upper())
        self.assertNotEqual(upper, HUBS)
        _, lower_read, lower_arm = read_azure(arm_listings(), [graph_rows()[0]])
        resources, read, arm = read_azure(arm_listings(), [{**graph_rows()[0], "id": upper}])
        # The same requests, and the same answer, as for the ID in lower case.
        self.assertEqual(arm.asked, lower_arm.asked)
        self.assertEqual(read.unread_types, lower_read.unread_types)
        self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Read")
        # Two namespaces of one service and subscription, named in two cases,
        # share one listing of the service's namespaces.
        rows = [graph_rows()[0], {**graph_rows()[0], "id": upper.replace("ns-hubs", "ns-hubs2")}]
        _, _, arm = read_azure(arm_listings(), rows)
        asked = [path for path, _ in arm.asked]
        self.assertEqual(asked.count(HUBS_LISTING), 1)
        self.assertFalse([path for path in asked if SUBSCRIPTION.upper() in path])

    def test_a_resource_group_named_beyond_ascii_is_read_by_its_encoded_path(self) -> None:
        # Azure allows a resource group letters and digits of any script.
        for group, encoded in (
            ("rg-caf\u00e9", "rg-caf%C3%A9"),
            ("\u8cc7\u6e90(1)_x.y", "%E8%B3%87%E6%BA%90(1)_x.y"),
        ):
            with self.subTest(group=encoded):
                odd = BUS.replace("/rg/", f"/{group}/").replace("ns-bus", "ns-two")
                path = BUS.replace("/rg/", f"/{encoded}/").replace("ns-bus", "ns-two")
                rows = [*graph_rows(), {**graph_rows()[1], "id": odd, "name": "ns-two"}]
                listings = arm_listings()
                listings[BUS_LISTING] = [
                    *listings[BUS_LISTING],
                    {**listings[BUS_LISTING][0], "id": odd, "name": "ns-two"},
                ]
                for collection in (
                    "authorizationRules",
                    "networkRuleSets",
                    "disasterRecoveryConfigs",
                ):
                    listings[f"{path}/{collection}"] = []
                listings[f"{path}/queues"] = [{"name": "inbox", "properties": {}}]
                listings[f"{path}/topics"] = []
                resources, read, arm = read_azure(listings, rows)
                asked = [asked for asked, _ in arm.asked]
                self.assertIn(f"{path}/queues", asked)
                self.assertTrue(all(each.isascii() for each in asked))
                self.assertEqual(read.unread_types, set())
                self.assertEqual(resources[3]["messaging"]["messaging_read_status"], "Read")
                # The node keeps the ID Azure gives it, and the namespace
                # beside it is judged as it was without it.
                self.assertIn(f"{odd}/queues/inbox", [record["id"] for record in read.records])
                self.assertEqual(
                    attention(resources, read, "ns-two"), attention(*read_azure(arm_listings())[:2])
                )

    def test_a_name_is_quoted_into_the_path_and_never_followed(self) -> None:
        listings = arm_listings()
        listings[f"{HUBS}/eventhubs"] = [{"name": "a b"}, {"name": "../../x"}]
        _, read, arm = read_azure(listings)
        asked = [path for path, _ in arm.asked]
        self.assertIn(f"{HUBS}/eventhubs/a%20b/consumergroups", asked)
        self.assertFalse([path for path in asked if "/../" in path])
        self.assertIn("ns-hubs/eventhubs/a b", [record["name"] for record in read.records])

    def test_a_row_the_tree_cannot_keep_leaves_its_listing_unread(self) -> None:
        rows: Tuple[Dict[str, Any], ...] = (
            {"name": ".."},
            {"name": ""},
            {"name": None},
            {"properties": {}},
            {"name": "x" * 300},
        )
        for row in rows:
            with self.subTest(row=str(row)[:20]):
                listings = arm_listings()
                listings[f"{HUBS}/eventhubs"] = [*listings[f"{HUBS}/eventhubs"], row]
                with self.assertLogs(LOG, "WARNING") as logged:
                    resources, read, _ = read_azure(listings)
                self.assertEqual(
                    logged.output,
                    [
                        f"WARNING:{LOG.name}:Azure messaging: 1 of the Namespace eventhubs had "
                        "no name a path can hold; the eventhubs are not reported as read whole."
                    ],
                )
                # A hub the listing holds and the tree lacks is not gone, nor is
                # what it holds, and the namespace was not read whole.
                self.assertEqual(
                    read.unread_types,
                    {
                        "microsoft.eventhub/namespaces/eventhubs",
                        "microsoft.eventhub/namespaces/eventhubs/consumergroups",
                    },
                )
                self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Partly read")
                self.assertIn("ns-hubs/eventhubs/orders", [r["name"] for r in read.records])
        _, read, _ = read_azure(arm_listings())
        self.assertEqual(read.unread_types, set())

    def test_the_requests_and_the_resources_of_one_run_are_bounded(self) -> None:
        with patch.object(azure_reader, "MAX_REQUESTS", 4):
            with self.assertLogs(LOG, "WARNING") as logged:
                _, read, arm = read_azure(arm_listings())
        self.assertEqual(len(arm.asked), 4)
        self.assertIn("more than 4 listings", "\n".join(logged.output))
        self.assertIn("microsoft.servicebus/namespaces/queues", read.unread_types)
        with patch.object(azure_reader, "MAX_CHILDREN", 2):
            with self.assertLogs(LOG, "WARNING") as logged:
                resources, read, _ = read_azure(arm_listings())
        self.assertEqual(len(read.records), 2)
        self.assertEqual(len(logged.output), 1)
        self.assertTrue(read.unread_types)
        # A namespace whose listing was cut short was not read whole.
        self.assertEqual(resources[0]["messaging"]["messaging_read_status"], "Partly read")
        # So was the event hub the bound was met under: its last group is not kept.
        hub = read.records[0]
        self.assertEqual(hub["messaging"]["messaging_read_status"], "Partly read")
        self.assertEqual((hub["name"], len(read.records)), ("ns-hubs/eventhubs/orders", 2))


class TestTheAzureConnector(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        for name in ("QueryRequest", "QueryRequestOptions"):
            patcher = patch(f"ardoq_sync.connectors.azure.{name}", MagicMock())
            patcher.start()
            self.addCleanup(patcher.stop)
        self.client = MagicMock()

        def page(*_: object) -> MagicMock:
            return MagicMock(data=graph_rows(), skip_token=None)

        self.client.resources.side_effect = page

    def test_with_the_flag_off_no_listing_is_asked_for_and_no_field_is_carried(self) -> None:
        credential = MagicMock()
        connector = AzureConnector(self.client, SUBSCRIPTION, credential=credential)
        with patch("ardoq_sync.connectors.azure.PagedReader") as reader:
            results = connector.fetch_data()
        reader.assert_not_called()
        credential.get_token.assert_not_called()
        self.assertEqual(len(results), 3)
        nodes = connector.resource_tree_from(results)
        self.assertFalse([n for n in nodes for k in n.extra_fields if k.startswith("messaging")])
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())

    def test_with_the_flag_on_the_listings_are_read_as_the_inventory_s_identity(self) -> None:
        credential = MagicMock()
        credential.get_token.return_value = SimpleNamespace(token="t")  # noqa: S106
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=ON, credential=credential)
        self.addCleanup(connector.close)
        arm = FakeArm(arm_listings())
        with patch("ardoq_sync.connectors.azure.PagedReader", return_value=arm) as reader:
            results = connector.fetch_data()
        session, base, token, _ = reader.call_args.args
        self.assertIs(session, connector.session)
        self.assertEqual(base, ARM_BASE_URL)
        self.assertEqual(reader.call_args.kwargs, {"source": "Azure", "required": False})
        self.assertEqual(token(), "t")
        credential.get_token.assert_called_once_with("https://management.azure.com/.default")
        self.assertEqual(len(results), 3 + 11)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())

    def test_a_listing_refused_inside_a_namespace_is_unread_once_the_records_are_read(
        self,
    ) -> None:
        """The report names the kind as soon as the records are read, before
        the tree is built from them."""
        credential = MagicMock()
        credential.get_token.return_value = SimpleNamespace(token="t")  # noqa: S106
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=ON, credential=credential)
        self.addCleanup(connector.close)
        listings = arm_listings()
        listings[f"{HUBS}/eventhubs"] = None
        with patch("ardoq_sync.connectors.azure.PagedReader", return_value=FakeArm(listings)):
            connector.fetch_data()
        self.assertEqual(
            connector.read_report().unread_resource_types,
            frozenset(
                {
                    "microsoft.eventhub/namespaces/eventhubs",
                    "microsoft.eventhub/namespaces/eventhubs/consumergroups",
                }
            ),
        )

    def test_without_a_credential_the_inventory_is_as_it_was(self) -> None:
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=ON)
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING") as logged:
            results = connector.fetch_data()
        self.assertIn("no credential", "\n".join(logged.output))
        self.assertEqual(len(results), 3)
        # What no listing was asked for is unread, not gone.
        self.assertEqual(connector.read_report().unread_resource_types, AZURE_LISTED)

    def test_with_the_network_model_on_too_what_was_not_listed_stays_unread(self) -> None:
        both = FakeFlags(
            **{FF_FEATURE_MESSAGING_INTERNALS: True, FF_FEATURE_CLOUD_NETWORK_MODEL: True}
        )
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=both)
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING"):
            results = connector.fetch_data()
        connector.resource_tree_from(results)
        # The network model names what it cut beside what was not listed.
        self.assertEqual(connector.read_report().unread_resource_types, AZURE_LISTED)
        # And a later read that lists everything names nothing.
        credential = MagicMock()
        credential.get_token.return_value = SimpleNamespace(token="t")  # noqa: S106
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=both, credential=credential)
        with patch("ardoq_sync.connectors.azure.PagedReader", return_value=FakeArm(arm_listings())):
            results = connector.fetch_data()
        connector.resource_tree_from(results)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())

    def test_a_second_read_names_only_what_it_could_not_list(self) -> None:
        flags = FakeFlags(
            **{FF_FEATURE_MESSAGING_INTERNALS: True, FF_FEATURE_CLOUD_NETWORK_MODEL: True}
        )
        connector = AzureConnector(self.client, SUBSCRIPTION, flags=flags)
        with self.assertLogs("ardoq_sync.connectors.azure.AzureConnector", "WARNING"):
            connector.resource_tree_from(connector.fetch_data())
        self.assertEqual(connector.read_report().unread_resource_types, AZURE_LISTED)
        # Read again with the internals off: nothing of them is unread.
        flags._overrides[FF_FEATURE_MESSAGING_INTERNALS] = False
        connector.resource_tree_from(connector.fetch_data())
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())


AZURE_LISTED = frozenset(
    {
        "microsoft.eventhub/namespaces/eventhubs",
        "microsoft.eventhub/namespaces/eventhubs/consumergroups",
        "microsoft.eventhub/namespaces/schemagroups",
        "microsoft.servicebus/namespaces/queues",
        "microsoft.servicebus/namespaces/topics",
        "microsoft.servicebus/namespaces/topics/subscriptions",
    }
)


# What is listed inside an Event Hubs namespace.
HUB_KINDS = {kind for kind in AZURE_LISTED if kind.startswith("microsoft.eventhub/")}

SQS_ARN = "arn:aws:sqs:us-east-2:111122223333"
SNS_ARN = "arn:aws:sns:us-east-2:111122223333"
KINESIS_ARN = "arn:aws:kinesis:us-east-2:111122223333:stream"
MSK_ARN = "arn:aws:kafka:us-east-2:111122223333:cluster/payments/abc"
BUCKET_ARN = "arn:aws:s3:::landing"
LAMBDA_ARN = "arn:aws:lambda:us-east-2:111122223333"
FUNCTION_ARN = f"{LAMBDA_ARN}:function:handler"

# Each type's resources as Cloud Control answers for them by identifier.
AWS_ESTATE: Dict[str, Dict[str, Dict[str, Any]]] = {
    "AWS::SQS::Queue": {
        "https://sqs/work": {
            "QueueName": "work",
            "Arn": f"{SQS_ARN}:work",
            "MessageRetentionPeriod": 345600,
            "SqsManagedSseEnabled": True,
            "FifoQueue": False,
            # Cloud Control answers with the policy as an object.
            "RedrivePolicy": {"deadLetterTargetArn": f"{SQS_ARN}:work-dlq", "maxReceiveCount": 5},
            "Tags": [{"Key": "dog-tag", "Value": "APM00062"}],
        },
        "https://sqs/work-dlq": {
            "QueueName": "work-dlq",
            "Arn": f"{SQS_ARN}:work-dlq",
            "MessageRetentionPeriod": 1209600,
            "KmsMasterKeyId": "alias/orders",
        },
        "https://sqs/alone": {"QueueName": "alone", "Arn": f"{SQS_ARN}:alone"},
    },
    "AWS::S3::Bucket": {"landing": {"BucketName": "landing", "Arn": BUCKET_ARN}},
    "AWS::Lambda::Function": {"handler": {"FunctionName": "handler", "Arn": FUNCTION_ARN}},
    "AWS::SNS::Topic": {
        f"{SNS_ARN}:events": {
            "TopicArn": f"{SNS_ARN}:events",
            "TopicName": "events",
            "FifoTopic": False,
            "KmsMasterKeyId": "alias/aws/sns",
        },
        f"{SNS_ARN}:quiet": {"TopicArn": f"{SNS_ARN}:quiet", "TopicName": "quiet"},
    },
    "AWS::SNS::Subscription": {
        f"{SNS_ARN}:events:1": {
            "Arn": f"{SNS_ARN}:events:1",
            "TopicArn": f"{SNS_ARN}:events",
            "Protocol": "sqs",
            "Endpoint": f"{SQS_ARN}:work",
            # The service's own API answers with the policy as JSON text.
            "RedrivePolicy": json.dumps({"deadLetterTargetArn": f"{SQS_ARN}:work-dlq"}),
        },
        f"{SNS_ARN}:events:2": {
            "Arn": f"{SNS_ARN}:events:2",
            "TopicArn": f"{SNS_ARN}:events",
            "Protocol": "email",
            "Endpoint": "person@example.com",
        },
    },
    "AWS::Kinesis::Stream": {
        "clicks": {
            "Name": "clicks",
            "Arn": f"{KINESIS_ARN}/clicks",
            "StreamModeDetails": {"StreamMode": "PROVISIONED"},
            "ShardCount": 2,
            "RetentionPeriodHours": 48,
            "StreamEncryption": {"EncryptionType": "KMS", "KeyId": "alias/aws/kinesis"},
        },
        "unread-by-anyone": {
            "Name": "unread-by-anyone",
            "Arn": f"{KINESIS_ARN}/unread-by-anyone",
            "StreamModeDetails": {"StreamMode": "ON_DEMAND"},
        },
    },
    "AWS::Kinesis::StreamConsumer": {
        f"{KINESIS_ARN}/clicks/consumer/scorer:1": {
            "ConsumerName": "scorer",
            "ConsumerARN": f"{KINESIS_ARN}/clicks/consumer/scorer:1",
            "StreamARN": f"{KINESIS_ARN}/clicks",
        }
    },
    "AWS::KinesisFirehose::DeliveryStream": {
        "to-lake": {
            "DeliveryStreamName": "to-lake",
            "Arn": "arn:aws:firehose:us-east-2:111122223333:deliverystream/to-lake",
            "DeliveryStreamType": "KinesisStreamAsSource",
            "KinesisStreamSourceConfiguration": {"KinesisStreamARN": f"{KINESIS_ARN}/clicks"},
            "ExtendedS3DestinationConfiguration": {"BucketARN": BUCKET_ARN},
            "DeliveryStreamEncryptionConfigurationInput": {"KeyType": "AWS_OWNED_CMK"},
        }
    },
    "AWS::MSK::Cluster": {
        MSK_ARN: {
            "ClusterName": "payments",
            "Arn": MSK_ARN,
            "KafkaVersion": "3.6.0",
            "NumberOfBrokerNodes": 3,
            "BrokerNodeGroupInfo": {"ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}}},
            "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
            "ClientAuthentication": {
                "Sasl": {"Iam": {"Enabled": True}, "Scram": {"Enabled": False}},
                "Tls": {"Enabled": True},
            },
        }
    },
    "AWS::MSK::Topic": {
        f"{MSK_ARN}/topic/settled": {
            "TopicName": "settled",
            "TopicArn": "arn:aws:kafka:us-east-2:111122223333:topic/payments/abc/settled",
            "ClusterArn": MSK_ARN,
            "PartitionCount": 6,
        }
    },
    "AWS::Lambda::EventSourceMapping": {
        "esm-1": {
            "Id": "esm-1",
            "EventSourceMappingArn": f"{LAMBDA_ARN}:event-source-mapping:esm-1",
            "EventSourceArn": f"{KINESIS_ARN}/unread-by-anyone",
            "FunctionName": FUNCTION_ARN,
            "DestinationConfig": {"OnFailure": {"Destination": f"{SQS_ARN}:work-dlq"}},
        }
    },
}
# The parent a nested type is listed under, by the property the model names.
NESTED_PARENT = {"AWS::Kinesis::StreamConsumer": "StreamARN", "AWS::MSK::Topic": "ClusterArn"}


class _Denied(Exception):
    def __init__(self, code: str = "AccessDeniedException") -> None:
        super().__init__(f"{code}: not authorized to perform an action")
        self.response = {"Error": {"Code": code}}


def aws_client(denied: Sequence[str] = (), estate: Optional[Mapping[str, Any]] = None) -> MagicMock:
    held: Mapping[str, Any] = AWS_ESTATE if estate is None else estate

    def paginate(TypeName: str, **scope: Any) -> List[Dict[str, Any]]:
        if TypeName in denied:
            raise _Denied()
        resources: Dict[str, Dict[str, Any]] = held.get(TypeName, {})
        model_text = scope.get("ResourceModel")
        if TypeName in NESTED_PARENT:
            # Cloud Control refuses a nested type listed with no resource model.
            if model_text is None:
                raise _Denied("InvalidRequestException")
            wanted: Dict[str, str] = json.loads(model_text)
            resources = {
                identifier: properties
                for identifier, properties in resources.items()
                if all(properties.get(k) == v for k, v in wanted.items())
            }
        described = [
            {"Identifier": identifier, "Properties": json.dumps({})} for identifier in resources
        ]
        return [{"TypeName": TypeName, "ResourceDescriptions": described}]

    def get_resource(TypeName: str, Identifier: str) -> Dict[str, Any]:
        properties = held.get(TypeName, {}).get(Identifier, {})
        return {
            "TypeName": TypeName,
            "ResourceDescription": {"Identifier": Identifier, "Properties": json.dumps(properties)},
        }

    client = MagicMock()
    client.get_paginator.return_value.paginate.side_effect = paginate
    client.get_resource.side_effect = get_resource
    return client


def aws_tree(
    client: MagicMock, flags: Any = ON
) -> Tuple[AWSConnector, Dict[str, ResourceNode], MessagingStamp]:
    connector = AWSConnector(client, "us-east-2", flags=flags)
    nodes = connector.resource_tree_from(connector.fetch_data())
    stamp = stamp_messaging(nodes, "AWS", RULES, *unread_of(connector))
    return connector, {node.name: node for node in nodes if node.depth == 2}, stamp


def unread_of(connector: Any) -> Tuple[FrozenSet[str], Dict[str, Set[str]]]:
    """What ``connector`` says it could not read, as the run hands it to the stamp."""
    report = connector.read_report()
    return stated_unread(report.unread_resource_types, report.unread_resource_types_by_root)


def aws_unread(connector: AWSConnector, region: str = "us-east-2") -> FrozenSet[str]:
    """What ``connector`` could not read in ``region``. A type unread in a region
    is unread there alone: the source names no type unread everywhere."""
    if connector.read_report().unread_resource_types:
        raise AssertionError(
            f"unread everywhere: {sorted(connector.read_report().unread_resource_types)}"
        )
    return connector.read_report().unread_resource_types_by_root[f"aws-{region}"]


def listed_types(client: MagicMock) -> List[str]:
    calls = client.get_paginator.return_value.paginate.call_args_list
    return [str(call.kwargs["TypeName"]) for call in calls]


def without_document(client: MagicMock, type_name: str, identifier: str) -> MagicMock:
    """``client``, whose own read of one resource answers with no properties:
    the resource is kept as listed, without what its document would say."""
    get_resource = client.get_resource.side_effect

    def answering(TypeName: str, Identifier: str) -> Dict[str, Any]:
        if (TypeName, Identifier) == (type_name, identifier):
            return {
                "TypeName": TypeName,
                "ResourceDescription": {"Identifier": Identifier, "Properties": "{}"},
            }
        return cast(Dict[str, Any], get_resource(TypeName, Identifier))

    client.get_resource.side_effect = answering
    return client


class TestTheAwsTypes(ConfigSandbox):
    def test_a_type_is_named_as_cloud_control_and_as_a_node_names_it(self) -> None:
        self.assertEqual(cloud_control_type("AWS-Kinesis-Stream"), "AWS::Kinesis::Stream")
        self.assertEqual(node_type("AWS::Kinesis::Stream"), "AWS-Kinesis-Stream")
        types = AwsMessagingTypes(RULES, TARGET_RESOURCE_TYPES)
        self.assertEqual(
            types.listed,
            (
                "AWS::Kinesis::Stream",
                "AWS::KinesisFirehose::DeliveryStream",
                "AWS::MSK::Cluster",
                "AWS::MSK::ServerlessCluster",
                "AWS::Lambda::EventSourceMapping",
                "AWS::SNS::Topic",
                "AWS::SNS::Subscription",
            ),
        )
        self.assertEqual(
            [name for name, _ in types.nested], ["AWS::Kinesis::StreamConsumer", "AWS::MSK::Topic"]
        )
        # The queue is listed whatever the flag says.
        self.assertIn("AWS::SQS::Queue", TARGET_RESOURCE_TYPES)
        self.assertNotIn("AWS::SQS::Queue", types.all)

    def test_a_nested_type_is_asked_for_once_for_each_resource_above_it(self) -> None:
        types = AwsMessagingTypes(RULES, ())
        _, by_stream = types.nested[0]
        results: List[Dict[str, Any]] = [
            {"TypeName": "AWS::Kinesis::Stream", "Properties": {"Arn": "arn:1"}},
            {"TypeName": "AWS::Kinesis::Stream", "Properties": {"Name": "no-arn"}},
            {"TypeName": "AWS::Kinesis::Stream", "Properties": "text"},
            {"TypeName": "AWS::SQS::Queue", "Properties": {"Arn": "arn:2"}},
        ]
        # A stream kept without what its consumers are listed by is counted:
        # what is under it cannot be asked for.
        self.assertEqual(
            AwsMessagingTypes.models(by_stream, results),
            ParentModels([{"StreamARN": "arn:1"}], False, 2),
        )
        many = [results[0]] * 5
        with patch("ardoq_sync.messaging.aws_types.MAX_PARENTS", 2):
            self.assertEqual(
                AwsMessagingTypes.models(by_stream, many),
                ParentModels([{"StreamARN": "arn:1"}] * 2, True, 0),
            )
            self.assertEqual(
                AwsMessagingTypes.models(by_stream, many[:2]),
                ParentModels([{"StreamARN": "arn:1"}] * 2, False, 0),
            )
        # A model of two properties is asked by both or not at all.
        by_two = rules.ListBy(
            parents=by_stream.parents, model={"StreamARN": "Arn", "StreamName": "Name"}
        )
        self.assertEqual(AwsMessagingTypes.models(by_two, results), ParentModels([], False, 3))


class TestTheAwsConnector(ConfigSandbox):
    def test_with_the_flag_off_no_type_is_added_and_no_field_is_carried(self) -> None:
        client = aws_client()
        connector, nodes, stamp = aws_tree(client, flags=FakeFlags())
        self.assertEqual(
            set(listed_types(client)) & AwsMessagingTypes(RULES, ()).all, {"AWS::SQS::Queue"}
        )
        self.assertEqual(listed_types(client), list(connector.resource_types()))
        self.assertFalse(
            [n for n in nodes.values() for k in n.extra_fields if k.startswith("messaging")]
        )
        self.assertEqual(stamp, MessagingStamp())
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        self.assertEqual(connector.read_report().unread_resource_types_by_root, {})
        # Nothing is listed by a resource model.
        for call in client.get_paginator.return_value.paginate.call_args_list:
            self.assertNotIn("ResourceModel", call.kwargs)

    def test_with_the_flag_on_each_type_is_listed_and_the_nested_ones_by_their_parent(
        self,
    ) -> None:
        client = aws_client()
        connector, nodes, stamp = aws_tree(client)
        types = connector.messaging_types()
        self.assertLessEqual(set(types.listed), set(connector.resource_types()))
        scoped = {
            call.kwargs["TypeName"]: json.loads(call.kwargs["ResourceModel"])
            for call in client.get_paginator.return_value.paginate.call_args_list
            if "ResourceModel" in call.kwargs
        }
        self.assertEqual(
            scoped,
            {
                "AWS::Kinesis::StreamConsumer": {"StreamARN": f"{KINESIS_ARN}/unread-by-anyone"},
                "AWS::MSK::Topic": {"ClusterArn": MSK_ARN},
            },
        )
        self.assertEqual(aws_unread(connector), frozenset())
        self.assertEqual(stamp.resources, 14)
        self.assertEqual(stamp.unmatched, 0)
        # Each resource of a messaging type is read by its identifier, with GET alone.
        self.assertEqual(
            [
                name
                for name, *_ in client.method_calls
                if name not in ("get_paginator", "get_resource")
            ],
            [],
        )
        self.assertEqual(
            sorted(nodes),
            sorted(
                [
                    "work",
                    "work-dlq",
                    "alone",
                    "landing",
                    "handler",
                    "events",
                    "quiet",
                    f"{SNS_ARN}:events:1",
                    f"{SNS_ARN}:events:2",
                    "clicks",
                    "unread-by-anyone",
                    "scorer",
                    "to-lake",
                    "payments",
                    "settled",
                    "esm-1",
                ]
            ),
        )

    def test_what_each_service_says_of_itself(self) -> None:
        _, nodes, _ = aws_tree(aws_client())

        def said(name: str) -> Dict[str, Any]:
            return {
                k.removeprefix("messaging_"): v
                for k, v in nodes[name].extra_fields.items()
                if k.startswith("messaging_")
            }

        self.assertEqual(
            said("clicks"),
            {
                "kind": "Stream",
                "service": "Amazon Kinesis Data Streams",
                "read_status": "Read",
                "tier": "Provisioned",
                "partitions": 2,
                "retention_hours": 48,
                "encryption": "Provider-managed key",
                "consumer_count": 2,
                "attention": "None",
            },
        )
        self.assertEqual(said("scorer")["source"], "clicks")
        self.assertEqual(
            said("to-lake"),
            {
                "kind": "Delivery stream",
                "service": "Amazon Data Firehose",
                "read_status": "Read",
                "delivery_kind": "Kinesis stream source",
                "encryption": "Provider-managed key",
                "source": "clicks",
                "delivery_target": "landing",
                "attention": "None",
            },
        )
        self.assertEqual(
            said("payments"),
            {
                "kind": "Kafka cluster",
                "service": "Amazon MSK",
                "read_status": "Read",
                "tier": "Provisioned",
                "capacity": 3,
                "engine_version": "3.6.0",
                "kafka_surface": "Yes",
                "network_access": "Private",
                "encryption": "In transit: TLS",
                "authentication": "IAM, Mutual TLS",
            },
        )
        self.assertEqual(said("settled")["parent"], "payments")
        self.assertEqual(said("settled")["partitions"], 6)
        mapping = said("esm-1")
        self.assertEqual(
            (mapping["source"], mapping["delivery_target"], mapping["dead_letter_target"]),
            ("unread-by-anyone", "handler", "work-dlq"),
        )
        self.assertEqual(mapping["dead_letter"], "Configured")
        work = said("work")
        self.assertEqual(
            (work["retention_hours"], work["encryption"], work["tier"], work["dead_letter"]),
            (96, "Provider-managed key", "Standard", "Configured"),
        )
        self.assertEqual(work["dead_letter_target"], "work-dlq")
        self.assertEqual(said("work-dlq")["encryption"], "Customer-managed key")
        # The queue failed messages go to needs no dead-letter target of its own.
        self.assertEqual(said("work-dlq")["attention"], "None")
        self.assertEqual(said("alone")["attention"], "No dead-letter target")
        self.assertEqual(said("events")["consumer_count"], 2)
        self.assertEqual(said("events")["encryption"], "Provider-managed key")
        # A subscription may be held where this read does not list it.
        self.assertEqual(said("quiet")["attention"], "No consumer recorded")
        self.assertEqual(said("quiet")["encryption"], "None")
        to_queue = said(f"{SNS_ARN}:events:1")
        self.assertEqual(
            (
                to_queue["delivery_kind"],
                to_queue["delivery_target"],
                to_queue["dead_letter_target"],
            ),
            ("sqs", "work", "work-dlq"),
        )
        self.assertEqual(nodes["work"].extra_fields.get("dog_tag_apm"), "APM00062")

    def test_a_stream_only_a_function_reads_has_a_consumer(self) -> None:
        _, nodes, _ = aws_tree(aws_client())
        stream = nodes["unread-by-anyone"]
        self.assertEqual(stream.extra_fields["messaging_consumer_count"], 1)
        self.assertEqual(stream.extra_fields["messaging_attention"], "None")
        self.assertIn(nodes["esm-1"].id, stream.connections)
        self.assertIn(nodes["handler"].id, nodes["esm-1"].connections)

    def test_an_endpoint_that_names_a_person_is_no_target(self) -> None:
        _, nodes, _ = aws_tree(aws_client())
        mail = nodes[f"{SNS_ARN}:events:2"].extra_fields
        self.assertEqual(mail["messaging_delivery_kind"], "email")
        self.assertNotIn("messaging_delivery_target", mail)
        self.assertNotIn("Endpoint", mail["properties"])
        self.assertEqual(mail["properties"]["Protocol"], "email")

    def test_no_address_token_or_password_of_a_document_is_kept_anywhere_on_a_node(self) -> None:
        estate = copy.deepcopy(dict(AWS_ESTATE))
        estate["AWS::SNS::Subscription"][f"{SNS_ARN}:events:3"] = {
            "Arn": f"{SNS_ARN}:events:3",
            "TopicArn": f"{SNS_ARN}:events",
            "Protocol": "https",
            "Endpoint": "https://user:pw@hooks.example.com/in?token=SECRETTOKEN",
        }
        estate["AWS::SNS::Subscription"][f"{SNS_ARN}:events:4"] = {
            "Arn": f"{SNS_ARN}:events:4",
            "TopicArn": f"{SNS_ARN}:events",
            "Protocol": "sms",
            "Endpoint": "+15555550100",
        }
        # The shapes of the registry's schema that hold a secret, each nested.
        estate["AWS::KinesisFirehose::DeliveryStream"]["to-lake"].update(
            HttpEndpointDestinationConfiguration={
                "EndpointConfiguration": {
                    "Url": "https://intake.example.com/v1",
                    "AccessKey": "ACCESSKEY-never",
                }
            },
            SplunkDestinationConfiguration={
                "HECEndpoint": "https://splunk.example.com:8088",
                "HECToken": "HECTOKEN-never",
            },
            RedshiftDestinationConfiguration={"Username": "loader", "Password": "PASSWORD-never"},
        )
        estate["AWS::Lambda::EventSourceMapping"]["esm-1"].update(
            SelfManagedEventSource={"Endpoints": {"KafkaBootstrapServers": ["b-1.example:9092"]}},
            SourceAccessConfigurations=[{"Type": "BASIC_AUTH", "URI": "arn:aws:secretsmanager:x"}],
        )
        estate["AWS::SNS::Topic"][f"{SNS_ARN}:events"]["Subscription"] = [
            {"Protocol": "email", "Endpoint": "listed@example.com"}
        ]
        connector = AWSConnector(aws_client(estate=estate), "us-east-2", flags=ON)
        nodes = connector.resource_tree_from(connector.fetch_data())
        stamp_messaging(nodes, "AWS", RULES, *unread_of(connector))
        # The whole node is what is staged, so the whole node is looked at.
        text = json.dumps([asdict(node) for node in nodes], default=str)
        for never in (
            "person@example.com",
            "listed@example.com",
            "+15555550100",
            "SECRETTOKEN",
            "hooks.example.com",
            "user:pw",
            "ACCESSKEY-never",
            "HECTOKEN-never",
            "PASSWORD-never",
            "intake.example.com",
            "splunk.example.com",
            "b-1.example",
            "secretsmanager",
        ):
            with self.subTest(never=never):
                self.assertNotIn(never, text)
        by = {node.name: node for node in nodes}
        # An endpoint that is another resource's ARN is no secret, and is kept.
        self.assertEqual(
            by[f"{SNS_ARN}:events:1"].extra_fields["properties"]["Endpoint"], f"{SQS_ARN}:work"
        )
        self.assertEqual(by[f"{SNS_ARN}:events:3"].extra_fields["messaging_delivery_kind"], "https")
        # A queue of the inventory keeps the properties it kept before the flag.
        off = AWSConnector(aws_client(estate=estate), "us-east-2")
        before = {n.name: n for n in off.resource_tree_from(off.fetch_data())}
        self.assertEqual(
            by["work"].extra_fields["properties"], before["work"].extra_fields["properties"]
        )

    def test_a_stream_a_delivery_stream_may_read_is_not_said_to_have_no_consumer(self) -> None:
        estate = copy.deepcopy(dict(AWS_ESTATE))
        estate["AWS::Kinesis::StreamConsumer"] = {}
        _, nodes, _ = aws_tree(aws_client(estate=estate))
        # Read whole: the delivery stream takes from it.
        self.assertEqual(nodes["clicks"].extra_fields["messaging_consumer_count"], 1)
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            connector, nodes, _ = aws_tree(
                aws_client(("AWS::KinesisFirehose::DeliveryStream",), estate)
            )
        self.assertEqual(aws_unread(connector), frozenset({"AWS-KinesisFirehose-DeliveryStream"}))
        clicks = nodes["clicks"].extra_fields
        self.assertEqual(clicks["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", clicks)
        # A topic's consumers are subscriptions alone, and those were read.
        self.assertEqual(nodes["quiet"].extra_fields["messaging_consumer_count"], 0)

    def test_a_queue_an_unread_kind_may_name_is_not_said_to_lack_a_dead_letter_target(
        self,
    ) -> None:
        estate = copy.deepcopy(dict(AWS_ESTATE))
        # Only the subscription names the queue as where its failures go.
        del estate["AWS::SQS::Queue"]["https://sqs/work"]["RedrivePolicy"]
        del estate["AWS::Lambda::EventSourceMapping"]["esm-1"]["DestinationConfig"]
        _, nodes, _ = aws_tree(aws_client(estate=estate))
        self.assertEqual(nodes["work-dlq"].extra_fields["messaging_attention"], "None")
        self.assertEqual(
            nodes["alone"].extra_fields["messaging_attention"], "No dead-letter target"
        )
        # Either kind that was not listed may be what names a queue.
        unsure = {
            "AWS::SNS::Subscription": ("work-dlq", "alone", "work"),
            "AWS::Lambda::EventSourceMapping": ("alone", "work"),
        }
        for denied, queues in unsure.items():
            with self.subTest(denied=denied):
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
                    _, nodes, _ = aws_tree(aws_client((denied,), estate))
                for queue in queues:
                    self.assertEqual(
                        nodes[queue].extra_fields["messaging_attention"], "Not reported", queue
                    )
        # What a consumer lacks itself is still its own to say.
        self.assertEqual(
            nodes[f"{SNS_ARN}:events:2"].extra_fields["messaging_attention"],
            "No dead-letter target",
        )

    def test_more_parents_than_the_bound_leave_the_nested_type_unread(self) -> None:
        estate = copy.deepcopy(dict(AWS_ESTATE))
        del estate["AWS::Lambda::EventSourceMapping"]["esm-1"]
        with patch.object(aws_types, "MAX_PARENTS", 1):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
                connector, nodes, _ = aws_tree(aws_client(estate=estate))
        self.assertIn(
            "AWS::Kinesis::StreamConsumer is not reported in us-east-2: more than",
            "\n".join(logged.output),
        )
        self.assertEqual(aws_unread(connector), frozenset({"AWS-Kinesis-StreamConsumer"}))
        # What was listed under the bound is kept.
        self.assertIn("scorer", nodes)
        # The stream past the bound may have a consumer that was not listed.
        late = nodes["unread-by-anyone"].extra_fields
        self.assertEqual(late["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", late)

    def test_the_detail_reads_of_a_region_are_bounded_and_what_is_cut_is_unread(self) -> None:
        client = aws_client()
        with patch("ardoq_sync.connectors.aws.MAX_DETAIL_READS", 4):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
                connector, nodes, _ = aws_tree(client)
        messaging = connector.messaging_types().all
        read = [
            call.kwargs["TypeName"]
            for call in client.get_resource.call_args_list
            if call.kwargs["TypeName"] in messaging
        ]
        self.assertEqual(len(read), 4)
        self.assertIn("more than 4 messaging resources to read", "\n".join(logged.output))
        # Every type the bound cut, and every type listed after it, is unread;
        # the inventory's own types are read as ever.
        self.assertIn("AWS-SNS-Subscription", aws_unread(connector))
        self.assertNotIn("AWS-SQS-Queue", aws_unread(connector))
        self.assertIn("work", nodes)
        self.assertNotIn(
            "No consumer recorded",
            {
                n.extra_fields.get("messaging_attention")
                for n in nodes.values()
                if n.extra_fields.get("messaging_kind") in ("Topic", "Stream")
            },
        )

    def test_with_no_read_left_a_nested_type_is_not_listed_and_is_unread(self) -> None:
        estate = {
            name: AWS_ESTATE[name]
            for name in (
                "AWS::Kinesis::Stream",
                "AWS::Kinesis::StreamConsumer",
                "AWS::MSK::Cluster",
                "AWS::MSK::Topic",
            )
        }
        client = aws_client(estate=estate)
        # Two streams and a cluster: every read is spent before a nested type.
        with patch("ardoq_sync.connectors.aws.MAX_DETAIL_READS", 3):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
                connector, nodes, _ = aws_tree(client)
        self.assertEqual(
            aws_unread(connector),
            frozenset({"AWS-Kinesis-StreamConsumer", "AWS-MSK-Topic"}),
        )
        self.assertEqual("\n".join(logged.output).count("more than 3 messaging resources"), 2)
        asked = listed_types(client)
        self.assertNotIn("AWS::Kinesis::StreamConsumer", asked)
        self.assertNotIn("AWS::MSK::Topic", asked)
        self.assertEqual(nodes["clicks"].extra_fields["messaging_attention"], "Not reported")

    def test_a_resource_whose_own_read_gave_nothing_is_not_said_to_be_read(self) -> None:
        gone = f"{SNS_ARN}:events:2"
        answers: Dict[str, Any] = {
            "gone since the listing": _Denied("ResourceNotFoundException"),
            "an empty answer": {"TypeName": "AWS::SNS::Subscription"},
            "an answer that is no document": {
                "ResourceDescription": {"Identifier": gone, "Properties": "{not json"}
            },
        }
        estate = copy.deepcopy(dict(AWS_ESTATE))
        del estate["AWS::SNS::Subscription"][f"{SNS_ARN}:events:1"]
        for label, answer in answers.items():
            with self.subTest(answer=label):
                client = aws_client(estate=estate)
                get_resource = client.get_resource.side_effect

                def answering(
                    TypeName: str,
                    Identifier: str,
                    answer: Any = answer,
                    get_resource: Any = get_resource,
                ) -> Dict[str, Any]:
                    if Identifier != gone:
                        return cast(Dict[str, Any], get_resource(TypeName, Identifier))
                    if isinstance(answer, Exception):
                        raise answer
                    return cast(Dict[str, Any], answer)

                client.get_resource.side_effect = answering
                _, nodes, _ = aws_tree(client)
                subscription = nodes[gone].extra_fields
                self.assertEqual(subscription["messaging_read_status"], "Not reported")
                self.assertEqual(subscription["messaging_attention"], "Not reported")
                # It may be what takes from the topic, so the topic has no count.
                events = nodes["events"].extra_fields
                self.assertEqual(events["messaging_attention"], "Not reported")
                self.assertNotIn("messaging_consumer_count", events)

    def test_a_count_is_never_a_lower_bound(self) -> None:
        # The function that reads the stream was listed; delivery streams were not.
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            _, nodes, _ = aws_tree(aws_client(("AWS::KinesisFirehose::DeliveryStream",)))
        for stream in ("clicks", "unread-by-anyone"):
            said = nodes[stream].extra_fields
            self.assertNotIn("messaging_consumer_count", said, stream)
            # What was found is still linked, and nothing is said to be missing.
            self.assertEqual(said["messaging_attention"], "None", stream)
            self.assertTrue(nodes[stream].connections, stream)
        _, nodes, _ = aws_tree(aws_client())
        self.assertEqual(nodes["clicks"].extra_fields["messaging_consumer_count"], 2)

    def test_a_cluster_that_does_not_answer_leaves_the_other_s_topics_read(self) -> None:
        other = "arn:aws:kafka:us-east-2:111122223333:cluster/old/def"
        estate = copy.deepcopy(dict(AWS_ESTATE))
        estate["AWS::MSK::Cluster"] = {
            other: {"ClusterName": "old", "Arn": other, "KafkaVersion": "2.8.1"},
            **estate["AWS::MSK::Cluster"],
        }
        serverless = "arn:aws:kafka:us-east-2:111122223333:cluster/less/ghi"
        estate["AWS::MSK::ServerlessCluster"] = {
            serverless: {"ClusterName": "less", "Arn": serverless}
        }
        client = aws_client(estate=estate)
        paginate = client.get_paginator.return_value.paginate.side_effect
        asked: List[str] = []

        def answering(TypeName: str, **scope: Any) -> List[Dict[str, Any]]:
            if TypeName == "AWS::MSK::Topic":
                cluster = json.loads(scope["ResourceModel"])["ClusterArn"]
                asked.append(cluster)
                if cluster == other:
                    # An older cluster does not answer the topic listing.
                    raise _Denied("BadRequestException")
            return cast(List[Dict[str, Any]], paginate(TypeName, **scope))

        client.get_paginator.return_value.paginate.side_effect = answering
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
            connector, nodes, _ = aws_tree(client)
        # A serverless cluster has no topic listing, and is asked for none.
        self.assertEqual(asked, [other, MSK_ARN])
        self.assertEqual(aws_unread(connector), frozenset({"AWS-MSK-Topic"}))
        self.assertIn("settled", nodes)
        self.assertEqual("\n".join(logged.output).count("AWS::MSK::Topic is not reported"), 1)
        # A reader that is refused is refused for each: it is not asked for ever.
        many = {f"{other}{n}": {"ClusterName": f"old{n}", "Arn": f"{other}{n}"} for n in range(9)}
        client = aws_client(estate={**estate, "AWS::MSK::Cluster": many})
        paginate = client.get_paginator.return_value.paginate.side_effect

        def refusing(TypeName: str, **scope: Any) -> List[Dict[str, Any]]:
            if TypeName == "AWS::MSK::Topic":
                asked.append("refused")
                raise _Denied()
            return cast(List[Dict[str, Any]], paginate(TypeName, **scope))

        client.get_paginator.return_value.paginate.side_effect = refusing
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            aws_tree(client)
        self.assertEqual(asked.count("refused"), aws_types.MAX_PARENT_FAILURES)

    def test_a_type_refused_in_one_region_is_unread_in_that_region_alone(self) -> None:
        refused = aws_client(("AWS::SNS::Subscription",))
        connector = AWSConnector(
            aws_client(), "us-east-2", flags=ON, additional_clients={"eu-west-1": refused}
        )
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
            nodes = connector.resource_tree_from(connector.fetch_data())
        self.assertIn("AWS::SNS::Subscription is not reported in eu-west-1", logged.output[0])
        self.assertEqual(aws_unread(connector), frozenset())
        self.assertEqual(aws_unread(connector, "eu-west-1"), frozenset({"AWS-SNS-Subscription"}))
        stamp_messaging(nodes, "AWS", RULES, *unread_of(connector))
        quiet = {
            node.extra_fields["region"]: node.extra_fields for node in nodes if node.name == "quiet"
        }
        self.assertEqual(quiet["us-east-2"]["messaging_attention"], "No consumer recorded")
        self.assertEqual(quiet["us-east-2"]["messaging_consumer_count"], 0)
        self.assertEqual(quiet["eu-west-1"]["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", quiet["eu-west-1"])

    def test_a_mapping_refused_in_one_region_may_name_another_regions_queue(self) -> None:
        # A subscription's dead-letter queue is in its own region; a mapping's
        # on-failure destination may be in any (ADR 0062).
        for denied, alone in (
            ("AWS::SNS::Subscription", "No dead-letter target"),
            ("AWS::Lambda::EventSourceMapping", "Not reported"),
        ):
            with self.subTest(denied=denied):
                connector = AWSConnector(
                    aws_client(),
                    "us-east-2",
                    flags=ON,
                    additional_clients={WEST: aws_client((denied,), WEST_ESTATE)},
                )
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
                    nodes = connector.resource_tree_from(connector.fetch_data())
                stamp_messaging(nodes, "AWS", RULES, *unread_of(connector))
                said = {
                    node.name: node.extra_fields.get("messaging_attention")
                    for node in nodes
                    if node.extra_fields.get("region") == "us-east-2"
                }
                self.assertEqual(said["alone"], alone)

    def test_a_subscription_nobody_confirmed_is_passed_over(self) -> None:
        estate = copy.deepcopy(dict(AWS_ESTATE))
        estate["AWS::SNS::Subscription"]["PendingConfirmation"] = {"Arn": "PendingConfirmation"}
        client = aws_client(estate=estate)
        connector, nodes, _ = aws_tree(client)
        self.assertEqual(aws_unread(connector), frozenset())
        self.assertNotIn("PendingConfirmation", nodes)
        read = [call.kwargs.get("Identifier") for call in client.get_resource.call_args_list]
        self.assertNotIn("PendingConfirmation", read)
        self.assertIn(f"{SNS_ARN}:events:2", nodes)

    def test_a_type_the_reader_may_not_list_is_named_unread_and_fails_nothing(self) -> None:
        denied = ("AWS::Kinesis::Stream", "AWS::SNS::Subscription", "AWS::MSK::Cluster")
        client = aws_client(denied)
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
            connector, nodes, _ = aws_tree(client)
        text = "\n".join(logged.output)
        self.assertEqual(text.count("is not reported in us-east-2: AccessDeniedException"), 3)
        self.assertNotIn("not authorized", text)
        self.assertEqual(
            aws_unread(connector),
            frozenset(
                {
                    "AWS-Kinesis-Stream",
                    "AWS-Kinesis-StreamConsumer",
                    "AWS-SNS-Subscription",
                    "AWS-MSK-Cluster",
                    "AWS-MSK-Topic",
                }
            ),
        )
        # What holds them was not listed, so the nested types were never asked for.
        self.assertNotIn("AWS::Kinesis::StreamConsumer", listed_types(client))
        self.assertIn("work", nodes)
        # A subscription that was not listed may be the topic's consumer.
        quiet = nodes["quiet"].extra_fields
        self.assertEqual(quiet["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", quiet)

    def test_a_nested_listing_that_fails_leaves_only_its_own_type_unread(self) -> None:
        estate = {**AWS_ESTATE, "AWS::MSK::Topic": _Denied()}
        client = aws_client(estate=estate)
        paginate = client.get_paginator.return_value.paginate.side_effect

        def failing(TypeName: str, **scope: Any) -> List[Dict[str, Any]]:
            if TypeName == "AWS::MSK::Topic":
                raise _Denied("GeneralServiceException")
            return cast(List[Dict[str, Any]], paginate(TypeName, **scope))

        client.get_paginator.return_value.paginate.side_effect = failing
        with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
            connector, nodes, _ = aws_tree(client)
        self.assertEqual(aws_unread(connector), frozenset({"AWS-MSK-Topic"}))
        self.assertIn("payments", nodes)
        self.assertIn("scorer", nodes)

    def test_what_is_under_a_resource_read_without_its_document_is_unread(self) -> None:
        for parent_type, parent, nested, child in (
            ("AWS::Kinesis::Stream", "clicks", "AWS-Kinesis-StreamConsumer", "scorer"),
            ("AWS::MSK::Cluster", MSK_ARN, "AWS-MSK-Topic", "settled"),
        ):
            with self.subTest(parent=parent_type):
                client = without_document(aws_client(), parent_type, parent)
                with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
                    connector, nodes, _ = aws_tree(client)
                # Kept as listed, it names nothing its children are listed by:
                # they could not be asked for, and are not gone.
                self.assertEqual(aws_unread(connector), frozenset({nested}))
                self.assertNotIn(child, nodes)
                self.assertIn(
                    f"{cloud_control_type(nested)} is not reported in us-east-2: 1 resource(s)",
                    "\n".join(logged.output),
                )

    def test_a_bound_that_cuts_one_resource_of_a_type_names_the_type_unread(self) -> None:
        # Nine resources of the types listed across the region, read in turn;
        # the bound leaves one read for the two subscriptions listed last.
        client = aws_client()
        with patch("ardoq_sync.connectors.aws.MAX_DETAIL_READS", 8):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING"):
                connector, _, _ = aws_tree(client)
        read = [call.kwargs["TypeName"] for call in client.get_resource.call_args_list]
        self.assertEqual(read.count("AWS::SNS::Topic"), 2)
        self.assertEqual(read.count("AWS::SNS::Subscription"), 1)
        self.assertIn("AWS-SNS-Subscription", aws_unread(connector))
        self.assertNotIn("AWS-SNS-Topic", aws_unread(connector))

    def test_a_messaging_type_past_its_page_bound_is_unread_and_fails_nothing(self) -> None:
        client = aws_client()
        paginate = client.get_paginator.return_value.paginate.side_effect

        def paged(TypeName: str, **scope: Any) -> List[Dict[str, Any]]:
            pages = cast(List[Dict[str, Any]], paginate(TypeName, **scope))
            return pages * 2 if TypeName == "AWS::SNS::Topic" else pages

        client.get_paginator.return_value.paginate.side_effect = paged
        with patch.object(AWSConnector, "MAX_PAGES_PER_TYPE", 1):
            with self.assertLogs("ardoq_sync.connectors.aws.AWSConnector", "WARNING") as logged:
                connector, nodes, _ = aws_tree(client)
        self.assertIn(
            "AWS::SNS::Topic is not reported in us-east-2: APIError", "\n".join(logged.output)
        )
        self.assertEqual(aws_unread(connector), frozenset({"AWS-SNS-Topic"}))
        self.assertIn("work", nodes)
        self.assertNotIn("events", nodes)

    def test_a_function_named_without_its_arn_is_matched_to_no_node(self) -> None:
        estate = copy.deepcopy(AWS_ESTATE)
        # A stream that happens to carry the function's bare name.
        estate["AWS::Lambda::EventSourceMapping"]["esm-1"]["FunctionName"] = "clicks"
        _, nodes, _ = aws_tree(aws_client(estate=estate))
        mapping = nodes["esm-1"]
        self.assertEqual(mapping.extra_fields["messaging_delivery_target"], "clicks")
        self.assertNotIn(nodes["clicks"].id, mapping.connections)
        self.assertEqual(mapping.connections, [nodes["work-dlq"].id])

    def test_a_document_nested_too_deep_is_read_as_nothing(self) -> None:
        cut_short = ('{"a":' * 50_000)[: rules.MAX_EMBEDDED_JSON_CHARS]
        self.assertIsNone(rules.walk({"policy": cut_short}, "policy.a"))
        with patch("ardoq_sync.messaging.rules.json.loads", side_effect=RecursionError):
            self.assertIsNone(rules.walk({"policy": '{"a": {"a": 1}}'}, "policy.a.a"))

    def test_a_type_of_the_inventory_that_fails_still_fails_the_source(self) -> None:
        client = aws_client(("AWS::S3::Bucket",))
        with self.assertRaises(APIError):
            AWSConnector(client, "us-east-2", flags=ON).fetch_data()


TOPIC = "//pubsub.googleapis.com/projects/proj/topics"
SUBSCRIPTIONS = "//pubsub.googleapis.com/projects/proj/subscriptions"
SCHEMA = "//pubsub.googleapis.com/projects/proj/schemas/orders"
TABLE = "//bigquery.googleapis.com/projects/proj/datasets/lake/tables/landed"
BUCKET = "//storage.googleapis.com/archive"


def gcp_asset(name: str, asset_type: str, document: Optional[Mapping[str, Any]]) -> SimpleNamespace:
    return SimpleNamespace(
        name=name,
        asset_type=asset_type,
        display_name=name.rsplit("/", 1)[-1],
        location="global",
        labels={},
        versioned_resources=(
            [] if document is None else [SimpleNamespace(resource=dict(document))]
        ),
    )


def gcp_assets() -> List[SimpleNamespace]:
    topic, subscription = "pubsub.googleapis.com/Topic", "pubsub.googleapis.com/Subscription"
    return [
        gcp_asset(
            f"{TOPIC}/orders",
            topic,
            {
                "name": "projects/proj/topics/orders",
                "messageRetentionDuration": "86400s",
                "schemaSettings": {"schema": "projects/proj/schemas/orders", "encoding": "JSON"},
            },
        ),
        gcp_asset(
            f"{TOPIC}/failed",
            topic,
            {"name": "projects/proj/topics/failed", "kmsKeyName": "projects/proj/keys/k"},
        ),
        gcp_asset(f"{TOPIC}/quiet", topic, {}),
        gcp_asset(
            f"{SUBSCRIPTIONS}/pull",
            subscription,
            {
                "topic": "projects/proj/topics/orders",
                "messageRetentionDuration": "172800s",
                "deadLetterPolicy": {
                    "deadLetterTopic": "projects/proj/topics/failed",
                    "maxDeliveryAttempts": 5.0,
                },
            },
        ),
        gcp_asset(
            f"{SUBSCRIPTIONS}/push",
            subscription,
            {
                "topic": "projects/proj/topics/orders",
                "pushConfig": {
                    "pushEndpoint": "https://hooks.example.com/in/secret-path?token=never"
                },
            },
        ),
        gcp_asset(
            f"{SUBSCRIPTIONS}/to-table",
            subscription,
            {
                "topic": "projects/proj/topics/orders",
                "bigqueryConfig": {"table": "proj.lake.landed"},
            },
        ),
        gcp_asset(
            f"{SUBSCRIPTIONS}/to-bucket",
            subscription,
            {"topic": "projects/proj/topics/orders", "cloudStorageConfig": {"bucket": "archive"}},
        ),
        gcp_asset(f"{SUBSCRIPTIONS}/orphan", subscription, {"topic": "_deleted-topic_"}),
        # A schema's asset name carries its revision; its definition is never kept.
        gcp_asset(
            f"{SCHEMA}@1a2b",
            "pubsub.googleapis.com/Schema",
            {"name": "projects/proj/schemas/orders", "type": "AVRO", "definition": "never"},
        ),
        gcp_asset(TABLE, "bigquery.googleapis.com/Table", {}),
        gcp_asset(BUCKET, "storage.googleapis.com/Bucket", {}),
        gcp_asset(
            "//managedkafka.googleapis.com/projects/proj/locations/us/clusters/k",
            "managedkafka.googleapis.com/Cluster",
            {"capacityConfig": {"vcpuCount": "3"}, "gcpConfig": {}},
        ),
        gcp_asset(f"{TOPIC}/bare", topic, None),
    ]


def gcp_tree(flags: Any = ON) -> Tuple[MagicMock, Dict[str, ResourceNode], MessagingStamp]:
    client = MagicMock()
    client.search_all_resources.return_value = iter(gcp_assets())
    connector = GCPConnector(client, "proj", flags=flags)
    nodes = connector.resource_tree_from(connector.fetch_data())
    stamp = stamp_messaging(nodes, "GCP", RULES, connector.read_report().unread_resource_types)
    return client, {node.name: node for node in nodes if node.depth == 2}, stamp


class TestTheGcpConnector(ConfigSandbox):
    def test_with_the_flag_off_no_field_is_carried_and_the_request_is_the_same(self) -> None:
        off_client, nodes, stamp = gcp_tree(FakeFlags())
        self.assertFalse(
            [n for n in nodes.values() for k in n.extra_fields if k.startswith("messaging")]
        )
        self.assertEqual(stamp, MessagingStamp())
        on_client, _, _ = gcp_tree()
        # One search either way: the fields are read from the page already held.
        self.assertEqual(off_client.method_calls, on_client.method_calls)
        self.assertEqual(len(on_client.method_calls), 1)

    def test_a_topic_its_subscriptions_and_where_each_sends(self) -> None:
        _, nodes, stamp = gcp_tree()

        def said(name: str) -> Dict[str, Any]:
            return {
                k.removeprefix("messaging_"): v
                for k, v in nodes[name].extra_fields.items()
                if k.startswith("messaging_")
            }

        # The topic and the schema share a name; the schema's node is named by
        # its revision, as its asset is.
        topic = next(
            node
            for node in nodes.values()
            if node.extra_fields.get("messaging_kind") == "Topic"
            and node.extra_fields.get("messaging_schema") == "orders"
        )
        self.assertEqual(topic.extra_fields["messaging_retention_hours"], 24)
        self.assertEqual(topic.extra_fields["messaging_consumer_count"], 4)
        self.assertEqual(topic.extra_fields["messaging_encryption"], "Provider-managed key")
        self.assertEqual(said("failed")["encryption"], "Customer-managed key")
        self.assertEqual(
            said("pull"),
            {
                "kind": "Subscription",
                "service": "Google Cloud Pub/Sub",
                "read_status": "Read",
                "retention_hours": 48,
                "delivery_kind": "Pull",
                "dead_letter": "Configured",
                "dead_letter_target": "failed",
                "source": "orders",
                "attention": "None",
            },
        )
        self.assertEqual(
            (said("to-table")["delivery_kind"], said("to-table")["delivery_target"]),
            ("BigQuery", "landed"),
        )
        self.assertEqual(
            (said("to-bucket")["delivery_kind"], said("to-bucket")["delivery_target"]),
            ("Cloud Storage", "archive"),
        )
        self.assertEqual(said("to-bucket")["attention"], "No dead-letter target")
        self.assertIn(nodes["archive"].id, nodes["to-bucket"].connections)
        self.assertIn(nodes["failed"].id, nodes["pull"].connections)
        self.assertEqual(
            sorted(topic.connections),
            sorted(
                nodes[name].id for name in ("pull", "push", "to-table", "to-bucket", "orders@1a2b")
            ),
        )
        # A subscription may be held where this read does not list it.
        self.assertEqual(said("quiet")["attention"], "No consumer recorded")
        # The topic of a subscription whose topic was deleted is a name alone.
        self.assertEqual(said("orphan")["source"], "_deleted-topic_")
        # A 64-bit number is text in the document, and a number in the field.
        self.assertEqual(said("k")["capacity"], 3)
        self.assertEqual(said("k")["kind"], "Kafka cluster")
        self.assertEqual(said("bare")["read_status"], "Not reported")
        self.assertEqual(stamp.unmatched, 2)

    def test_a_table_the_tree_does_not_hold_is_shown_by_its_resource_path(self) -> None:
        # Shown as written, ``project.dataset.table`` would carry its project
        # to a masked environment as text no pattern finds; as a resource
        # path, its project is masked as any other Google Cloud project is.
        subscription = "pubsub.googleapis.com/Subscription"
        tables = {
            "dotted": "acme-prod-123.analytics.orders",
            "legacy": "acme-west-456:analytics.orders",
            "scoped": "example.com:acme.analytics.orders",
            # The older form of a domain-scoped project: its colons are two.
            "scoped-legacy": "example.com:acme:analytics.orders",
            "unparsed": "orders",
            "empty-dataset": "acme..orders",
        }
        client = MagicMock()
        client.search_all_resources.return_value = iter(
            [
                *gcp_assets(),
                *(
                    gcp_asset(
                        f"{SUBSCRIPTIONS}/{name}",
                        subscription,
                        {"topic": "projects/proj/topics/orders", "bigqueryConfig": {"table": t}},
                    )
                    for name, t in tables.items()
                ),
            ]
        )
        connector = GCPConnector(client, "proj", flags=ON)
        tree = connector.resource_tree_from(connector.fetch_data())
        stamp = stamp_messaging(tree, "GCP", RULES, connector.read_report().unread_resource_types)
        nodes = {node.name: node.extra_fields for node in tree if node.depth == 2}
        self.assertEqual(
            {name: nodes[name].get("messaging_delivery_target") for name in tables},
            {
                "dotted": "projects/acme-prod-123/datasets/analytics/tables/orders",
                "legacy": "projects/acme-west-456/datasets/analytics/tables/orders",
                "scoped": "projects/example.com:acme/datasets/analytics/tables/orders",
                "scoped-legacy": "projects/example.com:acme/datasets/analytics/tables/orders",
                "unparsed": None,
                "empty-dataset": None,
            },
        )
        self.assertEqual(nodes["unparsed"]["messaging_delivery_kind"], "BigQuery")
        # Each parsed one names a table the tree does not hold; a table not
        # parsed is no link at all, as no form of it is known to be safe.
        self.assertEqual(stamp.unmatched, 2 + 4)
        # A table the tree holds is found by the same parse.
        self.assertEqual(nodes["to-table"]["messaging_delivery_target"], "landed")

    def test_a_subscription_listed_without_its_document_may_be_a_topic_s_consumer(self) -> None:
        topic, subscription = "pubsub.googleapis.com/Topic", "pubsub.googleapis.com/Subscription"
        assets = [
            gcp_asset(f"{TOPIC}/orders", topic, {"name": "projects/proj/topics/orders"}),
            gcp_asset(f"{SUBSCRIPTIONS}/pull", subscription, None),
        ]
        client = MagicMock()
        client.search_all_resources.return_value = iter(assets)
        connector = GCPConnector(client, "proj", flags=ON)
        nodes = connector.resource_tree_from(connector.fetch_data())
        stamp = stamp_messaging(nodes, "GCP", RULES, connector.read_report().unread_resource_types)
        by = {node.name: node.extra_fields for node in nodes if node.depth == 2}
        self.assertEqual(by["pull"]["messaging_read_status"], "Not reported")
        self.assertEqual(by["pull"]["messaging_attention"], "Not reported")
        # What the subscription takes from was not read, so the topic may have it.
        self.assertEqual(by["orders"]["messaging_attention"], "Not reported")
        self.assertNotIn("messaging_consumer_count", by["orders"])
        self.assertEqual(stamp.attention, 0)

    def test_a_push_endpoint_is_its_host_alone_and_a_schema_its_type_alone(self) -> None:
        _, nodes, _ = gcp_tree()
        push = nodes["push"].extra_fields
        self.assertEqual(push["messaging_delivery_kind"], "Push")
        self.assertEqual(push["messaging_delivery_target"], "hooks.example.com")
        schema = nodes["orders@1a2b"].extra_fields
        self.assertEqual(schema["messaging_schema"], "AVRO")
        held = json.dumps(
            [
                {k: v for k, v in node.extra_fields.items() if k.startswith("messaging")}
                for node in nodes.values()
            ]
        )
        for secret in ("never", "secret-path", "token="):
            self.assertNotIn(secret, held)


class TestTheOciConnector(ConfigSandbox):
    def tree(self, flags: Any) -> Dict[str, ResourceNode]:
        connector = OCIConnector(MagicMock(), "ocid1.tenancy.oc1..aaaa1234", flags=flags)
        resources: List[Dict[str, Any]] = [
            {"identifier": "ocid1.stream.oc1.x.s1", "resource_type": "Stream", "display_name": "s"},
            {
                "identifier": "ocid1.onstopic.oc1.x.t1",
                "resource_type": "OnsTopic",
                "display_name": "t",
            },
            {"identifier": "ocid1.bucket.oc1.x.b1", "resource_type": "Bucket", "display_name": "b"},
        ]
        nodes = connector.resource_tree_from(resources)
        stamp_messaging(nodes, "OCI", RULES)
        return {node.name: node for node in nodes if node.depth == 2}

    def test_a_resource_says_what_it_is_and_that_its_internals_are_not_read(self) -> None:
        nodes = self.tree(ON)
        self.assertEqual(
            {k: v for k, v in nodes["s"].extra_fields.items() if k.startswith("messaging")},
            {
                "messaging_kind": "Stream",
                "messaging_service": "OCI Streaming",
                "messaging_read_status": "Not reported",
                "messaging_attention": "Not reported",
            },
        )
        self.assertEqual(nodes["t"].extra_fields["messaging_kind"], "Topic")
        self.assertFalse([k for k in nodes["b"].extra_fields if k.startswith("messaging")])
        off = self.tree(FakeFlags())
        self.assertFalse(
            [n for n in off.values() for k in n.extra_fields if k.startswith("messaging")]
        )


TENANCY = "ocid1.tenancy.oc1..aaaa1234"
COMPARTMENT = "ocid1.compartment.oc1..cccc"
STREAM = "ocid1.stream.oc1.x.s1"
POOL = "ocid1.streampool.oc1.x.p1"
EMPTY_POOL = "ocid1.streampool.oc1.x.p2"
KMS_KEY = "ocid1.key.oc1.x.never-kept"


class _Refused(Exception):
    """A refusal as the SDK raises it: a status, a code and a message."""

    def __init__(self) -> None:
        super().__init__(f"NotAuthorizedOrNotFound for {TENANCY}")
        self.status = 404
        self.code = "NotAuthorizedOrNotFound"


class FakeStreaming:
    """The Streaming administration API: streams and pools by identifier, and
    the pools of each compartment, a page at a time."""

    def __init__(self, refused: Sequence[str] = ()) -> None:
        self.refused = set(refused)
        self.asked: List[Tuple[str, str]] = []
        self.session_closed = False
        self.base_client = SimpleNamespace(session=SimpleNamespace(close=self._close))
        private = SimpleNamespace(
            id=POOL,
            name="orders-pool",
            compartment_id=COMPARTMENT,
            is_private=True,
            lifecycle_state="ACTIVE",
            freeform_tags={"dog-tag": "APM00062"},
            defined_tags={},
            kafka_settings=SimpleNamespace(bootstrap_servers="cell-1.example:9092"),
            custom_encryption_key=SimpleNamespace(kms_key_id=KMS_KEY, key_state="ACTIVE"),
            private_endpoint_settings=SimpleNamespace(subnet_id="ocid1.subnet.oc1.x.n1"),
        )
        public = SimpleNamespace(
            id=EMPTY_POOL,
            name="DefaultPool",
            compartment_id=TENANCY,
            is_private=False,
            lifecycle_state="ACTIVE",
            freeform_tags={},
            defined_tags={},
            kafka_settings=SimpleNamespace(bootstrap_servers="cell-2.example:9092"),
            custom_encryption_key=SimpleNamespace(kms_key_id=None, key_state="NONE"),
        )
        gone = SimpleNamespace(id="ocid1.streampool.oc1.x.p3", lifecycle_state="DELETED")
        self.pools = {POOL: private, EMPTY_POOL: public}
        self.listed = {TENANCY: [public, gone], COMPARTMENT: [private]}

    def _close(self) -> None:
        self.session_closed = True

    def get_stream(self, stream_id: str) -> SimpleNamespace:
        self.asked.append(("get_stream", stream_id))
        if "get_stream" in self.refused:
            raise _Refused()
        return SimpleNamespace(
            data=SimpleNamespace(
                id=stream_id, partitions=3, retention_in_hours=48, stream_pool_id=POOL
            )
        )

    def list_stream_pools(
        self, compartment_id: str, limit: int, page: Optional[str] = None
    ) -> SimpleNamespace:
        self.asked.append(("list_stream_pools", f"{compartment_id}{page or ''}"))
        if "list_stream_pools" in self.refused:
            raise _Refused()
        held = self.listed.get(compartment_id, [])
        if compartment_id == TENANCY and page is None:
            # The tenancy's pools come on a second page.
            return SimpleNamespace(data=[], has_next_page=True, next_page="#2")
        return SimpleNamespace(data=held, has_next_page=False, next_page=None)

    def get_stream_pool(self, stream_pool_id: str) -> SimpleNamespace:
        self.asked.append(("get_stream_pool", stream_pool_id))
        if "get_stream_pool" in self.refused:
            raise _Refused()
        return SimpleNamespace(data=self.pools[stream_pool_id])


def oci_search(flags: Any, streaming: Optional[FakeStreaming]) -> Tuple[OCIConnector, MagicMock]:
    """A connector over a search that lists a compartment, a stream and a bucket."""
    found = [
        ("Compartment", COMPARTMENT, "apps", TENANCY),
        ("Stream", STREAM, "orders", COMPARTMENT),
        ("Bucket", "ocid1.bucket.oc1.x.b1", "b", COMPARTMENT),
    ]
    items = [
        SimpleNamespace(
            identifier=identifier,
            resource_type=kind,
            display_name=name,
            availability_domain=None,
            compartment_id=compartment,
            freeform_tags={},
            defined_tags={},
        )
        for kind, identifier, name, compartment in found
    ]
    search = MagicMock()
    search.search_resources.return_value = SimpleNamespace(
        data=SimpleNamespace(items=items), has_next_page=False
    )
    connector = OCIConnector(search, TENANCY, flags=flags)
    connector.messaging_client = streaming
    return connector, search


def oci_tree(
    flags: Any = ON, streaming: Optional[FakeStreaming] = None
) -> Tuple[OCIConnector, Dict[str, ResourceNode], MessagingStamp]:
    connector, _ = oci_search(flags, streaming)
    with patch("ardoq_sync.connectors.oci.StructuredSearchDetails", MagicMock()):
        nodes = connector.resource_tree_from(connector.fetch_data())
    stamp = stamp_messaging(nodes, "OCI", RULES, connector.read_report().unread_resource_types)
    return connector, {node.name: node for node in nodes if node.depth == 2}, stamp


def said(node: ResourceNode) -> Dict[str, Any]:
    return {k: v for k, v in node.extra_fields.items() if k.startswith("messaging")}


class TestTheOciStreamingReader(ConfigSandbox):
    def test_a_stream_and_its_pool_say_what_the_streaming_service_says(self) -> None:
        streaming = FakeStreaming()
        connector, nodes, stamp = oci_tree(streaming=streaming)
        self.assertEqual(
            said(nodes["orders"]),
            {
                "messaging_kind": "Stream",
                "messaging_service": "OCI Streaming",
                "messaging_read_status": "Read",
                "messaging_partitions": 3,
                "messaging_retention_hours": 48,
                "messaging_parent": "orders-pool",
                "messaging_attention": "None",
            },
        )
        self.assertEqual(
            said(nodes["orders-pool"]),
            {
                "messaging_kind": "Stream pool",
                "messaging_service": "OCI Streaming",
                "messaging_read_status": "Read",
                "messaging_kafka_surface": "Yes",
                "messaging_network_access": "Private",
                "messaging_encryption": "Customer-managed key",
            },
        )
        pool = nodes["orders-pool"]
        self.assertEqual(pool.resource_type, "StreamPool")
        self.assertEqual(pool.extra_fields["dog_tag_apm"], "APM00062")
        self.assertIn(nodes["orders"].id, pool.connections)
        empty = said(nodes["DefaultPool"])
        self.assertEqual(empty["messaging_network_access"], "Public")
        self.assertEqual(empty["messaging_encryption"], "Provider-managed key")
        self.assertEqual((stamp.resources, stamp.references, stamp.unmatched), (3, 1, 0))
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        # A pool on its way out, and one without an identifier, are no resource.
        self.assertEqual(len(nodes), 5)

    def test_only_the_administration_api_is_asked_and_nothing_of_a_key_is_kept(self) -> None:
        streaming = FakeStreaming()
        _, nodes, _ = oci_tree(streaming=streaming)
        self.assertEqual(
            {call for call, _ in streaming.asked},
            {"get_stream", "list_stream_pools", "get_stream_pool"},
        )
        self.assertEqual(
            [what for call, what in streaming.asked if call == "list_stream_pools"],
            [TENANCY, f"{TENANCY}#2", COMPARTMENT],
        )
        held = json.dumps([node.extra_fields for node in nodes.values()])
        for never in (KMS_KEY, "cell-1.example", "ocid1.subnet"):
            self.assertNotIn(never, held)

    def test_with_the_flag_off_the_streaming_service_is_never_asked(self) -> None:
        streaming = FakeStreaming()
        connector, nodes, _ = oci_tree(FakeFlags(), streaming)
        self.assertEqual(streaming.asked, [])
        self.assertEqual(sorted(nodes), ["apps", "b", "orders"])
        self.assertFalse([k for n in nodes.values() for k in said(n)])
        connector.close()
        self.assertTrue(streaming.session_closed)

    def test_a_reader_that_may_list_and_not_read_says_what_the_listing_says(self) -> None:
        streaming = FakeStreaming(refused=("get_stream", "get_stream_pool"))
        with self.assertLogs("ardoq_sync.connectors.oci", "WARNING") as logged:
            connector, nodes, _ = oci_tree(streaming=streaming)
        self.assertEqual(said(nodes["orders"])["messaging_read_status"], "Not reported")
        self.assertNotIn("messaging_partitions", said(nodes["orders"]))
        self.assertEqual(
            said(nodes["orders-pool"]),
            {
                "messaging_kind": "Stream pool",
                "messaging_service": "OCI Streaming",
                "messaging_read_status": "Partly read",
                "messaging_network_access": "Private",
            },
        )
        # Nothing was unlisted, so nothing is kept from deletion.
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        # One warning for each kind, with the code and never the message.
        self.assertEqual(len(logged.output), 2)
        self.assertIn("404 NotAuthorizedOrNotFound", logged.output[0])
        self.assertNotIn(TENANCY, "".join(logged.output))

    def test_a_listing_that_is_refused_names_the_pools_unread_and_fails_nothing(self) -> None:
        streaming = FakeStreaming(refused=("list_stream_pools",))
        with self.assertLogs("ardoq_sync.connectors.oci", "WARNING"):
            connector, nodes, _ = oci_tree(streaming=streaming)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset({"StreamPool"}))
        self.assertNotIn("orders-pool", nodes)
        self.assertEqual(said(nodes["orders"])["messaging_partitions"], 3)
        # The pool is named by its identifier while no node answers to it.
        self.assertEqual(said(nodes["orders"])["messaging_parent"], POOL)

    def test_a_pool_listed_without_its_identifier_names_the_pools_unread(self) -> None:
        streaming = FakeStreaming()
        streaming.listed[TENANCY] = [
            *streaming.listed[TENANCY],
            SimpleNamespace(id=None),
            SimpleNamespace(id=""),
        ]
        with self.assertLogs("ardoq_sync.connectors.oci", "WARNING") as logged:
            connector, nodes, _ = oci_tree(streaming=streaming)
        # Said once, however many there are.
        self.assertEqual(
            [line for line in logged.output if "without its identifier" in line],
            [
                "WARNING:ardoq_sync.connectors.oci.OCIConnector:OCI messaging: a stream pool "
                "was listed without its identifier; the stream pools are not reported as read "
                "whole."
            ],
        )
        # The pool the tree cannot name is not gone, nor is any other.
        self.assertEqual(connector.read_report().unread_resource_types, frozenset({"StreamPool"}))
        self.assertIn("orders-pool", nodes)
        deleted = SimpleNamespace(id=None, lifecycle_state="DELETED")
        streaming = FakeStreaming()
        streaming.listed[TENANCY] = [*streaming.listed[TENANCY], deleted]
        connector, _, _ = oci_tree(streaming=streaming)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())

    def test_without_a_client_the_pools_are_unread_and_the_stream_says_what_it_is(self) -> None:
        with self.assertLogs("ardoq_sync.connectors.oci", "WARNING"):
            connector, nodes, _ = oci_tree(streaming=None)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset({"StreamPool"}))
        self.assertEqual(said(nodes["orders"])["messaging_read_status"], "Not reported")

    def test_the_client_is_made_only_with_the_flag_on_and_signed_as_the_search_is(self) -> None:
        values = {
            "OCI_CONFIG_TENANCY": TENANCY,
            "OCI_CONFIG_USER": "ocid1.user.oc1..u",
            "OCI_CONFIG_FINGERPRINT": "aa:bb",
            "OCI_CONFIG_REGION": "us-ashburn-1",
            "OCI_CONFIG_KEY_CONTENT": "key-content",
        }

        def setting(name: str, default: Optional[str] = None) -> Optional[str]:
            return values.get(name, default)

        admin = MagicMock()
        with_streaming = SimpleNamespace(
            resource_search=MagicMock(), streaming=SimpleNamespace(StreamAdminClient=admin)
        )
        without = SimpleNamespace(resource_search=MagicMock())
        settings = EngineSettings(oci_ardoq_workspace_id="ws-oci")
        for sdk, flag, built in ((with_streaming, True, True), (with_streaming, False, False)):
            flags = FakeFlags(
                **{"connector.oci.enabled": True, FF_FEATURE_MESSAGING_INTERNALS: flag}
            )
            admin.reset_mock()
            signer = MagicMock()
            with (
                self.subTest(flag=flag),
                patch.multiple("ardoq_sync.connectors.oci", oci=sdk, OciSigner=signer),
                patch.object(EngineSettings, "get", side_effect=setting),
            ):
                created = OCIConnector.create(flags, settings=settings)
            assert isinstance(created, OCIConnector)
            self.assertEqual(created.messaging_client is not None, built)
            if built:
                self.assertIs(admin.call_args.kwargs["signer"], signer.return_value)
        flags = FakeFlags(**{"connector.oci.enabled": True, FF_FEATURE_MESSAGING_INTERNALS: True})
        with (
            patch.multiple("ardoq_sync.connectors.oci", oci=without, OciSigner=MagicMock()),
            patch.object(EngineSettings, "get", side_effect=setting),
        ):
            created = OCIConnector.create(flags, settings=settings)
        assert isinstance(created, OCIConnector)
        self.assertIsNone(created.messaging_client)

    def test_the_requests_of_one_run_are_bounded(self) -> None:
        streaming = FakeStreaming()
        with (
            patch("ardoq_sync.messaging.oci_reader.MAX_REQUESTS", 2),
            self.assertLogs("ardoq_sync.connectors.oci", "WARNING"),
        ):
            connector, nodes, _ = oci_tree(streaming=streaming)
        self.assertEqual(len(streaming.asked), 2)
        self.assertEqual(connector.read_report().unread_resource_types, frozenset({"StreamPool"}))
        self.assertIn("orders", nodes)


EAST_ROOT, WEST_ROOT = "aws-us-east-2", "aws-eu-west-1"


def channel(node_id: str, name: str, **extra: Any) -> ResourceNode:
    facts = {
        "messaging_kind": "Topic",
        "messaging_role": "channel",
        "messaging_read_status": "Read",
        "messaging_service": "Amazon SNS",
        "messaging_consumers_recorded": "all",
        "messaging_keys": [node_id],
        **extra,
    }
    return make_node(node_id, name, 2, "AWS", resource_type="AWS-SNS-Topic", extra_fields=facts)


def consumer(node_id: str, name: str, *links: Sequence[str], **extra: Any) -> ResourceNode:
    facts = {
        "messaging_kind": "Subscription",
        "messaging_role": "consumer",
        "messaging_read_status": "Read",
        "messaging_links": [list(link) for link in links],
        **extra,
    }
    return make_node(
        node_id, name, 2, "AWS", resource_type="AWS-SNS-Subscription", extra_fields=facts
    )


class TestTheStamp(unittest.TestCase):
    def test_stamping_twice_leaves_the_tree_as_the_first_time(self) -> None:
        nodes = [
            channel("t", "topic"),
            consumer("s", "sub", ("consumes", "t", "topic"), ("dead_letter", "gone", "gone-dlq")),
        ]
        first = stamp_messaging(nodes, "AWS", RULES)
        held = copy.deepcopy([(node.extra_fields, node.connections) for node in nodes])
        self.assertEqual(first, MessagingStamp(resources=2, references=1, unmatched=1, attention=0))
        self.assertEqual(stamp_messaging(nodes, "AWS", RULES), MessagingStamp())
        self.assertEqual([(node.extra_fields, node.connections) for node in nodes], held)
        self.assertFalse(
            [k for node in nodes for k in node.extra_fields if k in model.WORKING_FIELDS]
        )
        # The name the tree does not hold stays a name, and makes no reference.
        self.assertEqual(nodes[1].extra_fields["messaging_dead_letter_target"], "gone-dlq")
        self.assertEqual(nodes[0].connections, ["s"])
        self.assertEqual(nodes[1].connections, [])

    def test_a_field_names_another_node_by_the_name_it_is_pushed_under(self) -> None:
        root = make_node("r", "region", 1, "AWS")
        first = channel("t1", "events", parent_id="r")
        second = channel("t2", "events", parent_id="r")
        sub = consumer("s", "sub", ("consumes", "t2", "events"), parent_id="r")
        nodes = [root, first, second, sub]
        stamp_messaging(nodes, "AWS", RULES)
        said = sub.extra_fields["messaging_source"]
        # Stamping renames nothing; the push does, and to the name the field says.
        self.assertEqual((first.name, second.name), ("events", "events"))
        self.assertEqual(qualify_duplicate_names(nodes), 2)
        self.assertNotEqual(second.name, "events")
        self.assertEqual(said, second.name)

    def test_a_resource_nothing_was_read_of_is_not_said_to_need_nothing(self) -> None:
        unread = channel("q", "queue", messaging_read_status="Not reported")
        unread.extra_fields.pop("messaging_consumers_recorded")
        listed = consumer("s", "sub", messaging_read_status="Not reported")
        read = consumer("r", "read", messaging_dead_letter="Configured")
        stamp = stamp_messaging([unread, listed, read], "AWS", RULES)
        self.assertEqual(unread.extra_fields["messaging_attention"], "Not reported")
        self.assertEqual(listed.extra_fields["messaging_attention"], "Not reported")
        self.assertEqual(read.extra_fields["messaging_attention"], "None")
        self.assertEqual(stamp.attention, 0)

    def test_a_channel_that_was_not_read_carries_no_count_of_what_was_found(self) -> None:
        for status in ("Not reported", "Partly read"):
            topic = channel("t", "topic", messaging_read_status=status)
            sub = consumer("s", "sub", ("consumes", "t", "topic"))
            stamp_messaging([topic, sub], "AWS", RULES)
            self.assertNotIn("messaging_consumer_count", topic.extra_fields, status)
            self.assertEqual(topic.connections, ["s"])
        topic = channel("t", "topic")
        stamp_messaging([topic, consumer("s", "sub", ("consumes", "t", "topic"))], "AWS", RULES)
        self.assertEqual(topic.extra_fields["messaging_consumer_count"], 1)

    def test_a_kind_unread_under_one_root_leaves_the_others_judged(self) -> None:
        def topic(node_id: str, root: str) -> ResourceNode:
            node = channel(node_id, node_id, messaging_consumers_recorded="scope")
            node.parent_id = root
            return node

        def stamped(scopes: Mapping[str, Sequence[str]], west_root: str = WEST_ROOT) -> List[str]:
            roots = [make_node(root, root, 0, "AWS") for root in (EAST_ROOT, WEST_ROOT)]
            nodes = [*roots, topic("east", EAST_ROOT), topic("west", west_root)]
            stamp_messaging(nodes, "AWS", RULES, ["AWS-SNS-Subscription"], scopes)
            return [node.extra_fields["messaging_attention"] for node in nodes[2:]]

        self.assertEqual(
            stamped({"AWS-SNS-Subscription": [WEST_ROOT]}),
            ["No consumer recorded", "Not reported"],
        )
        # Named under no root, the kind is unread under every one.
        self.assertEqual(stamped({}), ["Not reported", "Not reported"])
        # A node whose root is not in the tree may be under the one refused.
        self.assertEqual(
            stamped({"AWS-SNS-Subscription": [WEST_ROOT]}, west_root="aws-gone"),
            ["No consumer recorded", "Not reported"],
        )
        self.assertEqual(
            stamped({"AWS-SNS-Subscription": ["aws-gone"]}, west_root="aws-gone"),
            ["No consumer recorded", "Not reported"],
        )

    def test_a_consumer_listed_without_its_document_holds_back_its_own_root_alone(self) -> None:
        nodes = [make_node(root, root, 0, "AWS") for root in (EAST_ROOT, WEST_ROOT)]
        for node_id, root in (("east", EAST_ROOT), ("west", WEST_ROOT)):
            topic = channel(node_id, node_id)
            topic.parent_id = root
            nodes.append(topic)
        listed = consumer("s", "sub", messaging_read_status="Not reported")
        listed.extra_fields["messaging_service"] = "Amazon SNS"
        listed.parent_id = WEST_ROOT
        nodes.append(listed)
        stamp_messaging(nodes, "AWS", RULES)
        said = {node.id: node.extra_fields.get("messaging_attention") for node in nodes}
        self.assertEqual(said["east"], "No consumer")
        self.assertEqual(said["west"], "Not reported")

    def test_a_dead_letter_target_another_region_may_hold_is_not_said_to_be_missing(
        self,
    ) -> None:
        def queue(node_id: str, root: str) -> ResourceNode:
            """A queue of ``root`` with no dead-letter target of its own."""
            node = make_node(
                node_id,
                node_id,
                2,
                "AWS",
                resource_type="AWS-SQS-Queue",
                extra_fields={
                    "messaging_kind": "Queue",
                    "messaging_role": "channel",
                    "messaging_read_status": "Read",
                    "messaging_service": "Amazon SQS",
                    "messaging_dead_letter": "None",
                    "messaging_keys": [node_id],
                },
            )
            node.parent_id = root
            return node

        def stamped(unread: str = "", *more: ResourceNode) -> Dict[str, Any]:
            """What each queue needs, with ``unread`` and ``more`` in the west."""
            nodes = [make_node(root, root, 0, "AWS") for root in (EAST_ROOT, WEST_ROOT)]
            nodes += [queue("east", EAST_ROOT), queue("west", WEST_ROOT)]
            for node in more:
                node.parent_id = WEST_ROOT
                nodes.append(node)
            scopes = {unread: [WEST_ROOT]} if unread else {}
            stamp_messaging(nodes, "AWS", RULES, [unread] if unread else [], scopes)
            return {n.id: n.extra_fields["messaging_attention"] for n in nodes if n.depth == 2}

        # A subscription's dead-letter queue is in the subscription's own
        # region, so one unread in the west leaves the east judged.
        self.assertEqual(
            stamped("AWS-SNS-Subscription"),
            {"east": "No dead-letter target", "west": "Not reported"},
        )
        # An event source mapping's on-failure destination may be in any
        # region, so one unread in the west may name the east's queue.
        self.assertEqual(
            stamped("AWS-Lambda-EventSourceMapping"),
            {"east": "Not reported", "west": "Not reported"},
        )
        # So may one listed in the west without its document.
        mapping = make_node(
            "m",
            "m",
            2,
            "AWS",
            resource_type="AWS-Lambda-EventSourceMapping",
            extra_fields={
                "messaging_kind": "Event source mapping",
                "messaging_role": "consumer",
                "messaging_read_status": "Not reported",
                "messaging_service": "AWS Lambda",
            },
        )
        said = stamped("", mapping)
        self.assertEqual((said["east"], said["west"]), ("Not reported", "Not reported"))
        subscription = consumer("s", "sub", messaging_read_status="Not reported")
        said = stamped("", subscription)
        self.assertEqual((said["east"], said["west"]), ("No dead-letter target", "Not reported"))

    def test_a_mapping_unread_in_one_region_takes_from_that_region_alone(self) -> None:
        def stream(node_id: str, root: str) -> ResourceNode:
            """A stream of ``root`` whose consumers the control plane names in part."""
            node = channel(
                node_id,
                node_id,
                messaging_kind="Stream",
                messaging_service="Amazon Kinesis",
                messaging_consumers_recorded="some",
            )
            node.resource_type = "AWS-Kinesis-Stream"
            node.parent_id = root
            return node

        def stamped(scopes: Mapping[str, Sequence[str]], *more: ResourceNode) -> Dict[str, Any]:
            nodes = [make_node(root, root, 0, "AWS") for root in (EAST_ROOT, WEST_ROOT)]
            nodes += [stream("east", EAST_ROOT), stream("west", WEST_ROOT)]
            for node in more:
                node.parent_id = WEST_ROOT
                nodes.append(node)
            stamp_messaging(nodes, "AWS", RULES, list(scopes), scopes)
            return {n.id: n.extra_fields["messaging_attention"] for n in nodes if n.depth == 2}

        # A mapping takes from a stream of its own region: only its
        # on-failure destination may be in another one.
        said = stamped({"AWS-Lambda-EventSourceMapping": [WEST_ROOT]})
        self.assertEqual(said, {"east": "No consumer recorded", "west": "Not reported"})
        mapping = make_node(
            "m",
            "m",
            2,
            "AWS",
            resource_type="AWS-Lambda-EventSourceMapping",
            extra_fields={
                "messaging_kind": "Event source mapping",
                "messaging_role": "consumer",
                "messaging_read_status": "Not reported",
                "messaging_service": "AWS Lambda",
            },
        )
        said = stamped({}, mapping)
        self.assertEqual((said["east"], said["west"]), ("No consumer recorded", "Not reported"))

    def test_a_reference_is_made_once_and_never_to_the_node_itself(self) -> None:
        nodes = [
            channel("t", "topic"),
            consumer(
                "s",
                "sub",
                ("consumes", "t", "topic"),
                ("held_by", "t", "topic"),
                ("delivers", "s", "sub"),
                ("consumes", "", "named only"),
            ),
        ]
        nodes[1].extra_fields["messaging_keys"] = ["s"]
        stamp = stamp_messaging(nodes, "AWS", RULES)
        self.assertEqual(nodes[0].connections, ["s"])
        self.assertEqual(nodes[1].connections, [])
        self.assertEqual(stamp.references, 1)
        self.assertEqual(nodes[1].extra_fields["messaging_source"], "named only, topic")
        self.assertEqual(nodes[1].extra_fields["messaging_parent"], "topic")

    def test_what_takes_from_a_channel_and_what_it_delivers_to_is_stated_as_a_flow(self) -> None:
        # ADR 0074: the connection stays what Ardoq is sent, and the canonical
        # model is told which connections are messages moving.
        topic = channel("t", "topic")
        queue = channel("q", "queue")
        dead = channel("d", "dead")
        schema = channel("c", "schema")
        sub = consumer(
            "s",
            "sub",
            ("consumes", "t", "topic"),
            ("delivers", "q", "queue"),
            ("dead_letter", "d", "dead"),
            ("schema", "c", "schema"),
            ("held_by", "t", "topic"),
            ("delivers", "s", "sub"),
            ("delivers", "gone", "not in the tree"),
        )
        sub.extra_fields["messaging_keys"] = ["s"]
        stamp_messaging([topic, queue, dead, schema, sub], "AWS", RULES)
        self.assertEqual(topic.connections, ["s"])
        self.assertEqual(sorted(sub.connections), ["c", "d", "q"])
        self.assertEqual(topic.extra_fields["flow_relationships"], [["s", "DELIVERS_TO"]])
        # Its dead letters, its schema and the channel that holds it are no flow,
        # and neither is a target the tree does not hold or the node itself.
        self.assertEqual(sub.extra_fields["flow_relationships"], [["q", "DELIVERS_TO"]])
        for node in (queue, dead, schema):
            self.assertNotIn("flow_relationships", node.extra_fields)

    def test_who_holds_a_channel_is_a_plain_connection_and_no_flow(self) -> None:
        # A namespace holds its queue: nothing says a message moves between them.
        namespace = channel("n", "namespace")
        queue = consumer("q", "queue", ("held_by", "n", "namespace"))
        stamp = stamp_messaging([namespace, queue], "AWS", RULES)
        self.assertEqual(stamp.references, 1)
        self.assertEqual(namespace.connections, ["q"])
        self.assertEqual(queue.connections, [])
        for node in (namespace, queue):
            self.assertNotIn("flow_relationships", node.extra_fields)

    def test_a_flow_is_stated_of_a_connection_that_was_there_before(self) -> None:
        topic = channel("t", "topic")
        topic.connections.append("s")
        sub = consumer("s", "sub", ("source", "t", "topic"), ("source", "t", "topic"))
        stamp = stamp_messaging([topic, sub], "AWS", RULES)
        self.assertEqual(stamp.references, 0)
        self.assertEqual(topic.connections, ["s"])
        self.assertEqual(topic.extra_fields["flow_relationships"], [["s", "DELIVERS_TO"]])

    def test_links_and_keys_of_another_shape_are_passed_over(self) -> None:
        odd = channel("t", "topic", messaging_keys="t", messaging_links=["x", ["a", "b"], 7])
        other = make_node("o", "other", 2, "AWS", extra_fields={"properties": "text"})
        stamp = stamp_messaging([odd, other], "AWS", RULES)
        self.assertEqual((stamp.references, stamp.unmatched), (0, 0))
        self.assertEqual(odd.extra_fields["messaging_attention"], "No consumer")

    def test_many_names_are_bounded_in_a_field(self) -> None:
        links = [("delivers", "", f"target-{n:03d}") for n in range(60)]
        node = consumer("s", "sub", *links)
        stamp_messaging([node], "AWS", RULES)
        text = node.extra_fields["messaging_delivery_target"]
        self.assertEqual(len(text.split(", ")), stamps.MAX_NAMES)
        self.assertLessEqual(len(text), stamps.MAX_FIELD_CHARS)
        # The names left out are counted (ADR 0067).
        self.assertTrue(text.endswith("target-019 ... and 40 more"), text[-40:])

    def test_names_longer_than_the_field_are_each_whole(self) -> None:
        links = [("delivers", "", f"target-{n:03d}-" + "t" * 90) for n in range(8)]
        node = consumer("s", "sub", *links)
        stamp_messaging([node], "AWS", RULES)
        text = node.extra_fields["messaging_delivery_target"]
        names = [f"target-{n:03d}-" + "t" * 90 for n in range(8)]
        self.assertEqual(text, ", ".join(names[:4]) + " ... and 4 more")
        self.assertEqual(len(", ".join(names[:5])), 513)

    def test_azure_names_are_matched_whatever_their_case(self) -> None:
        rule = RULES.kind("Azure", "microsoft.eventhub/namespaces/eventhubs")
        assert rule is not None
        hub = make_node(
            "h",
            "hub",
            2,
            "Azure",
            extra_fields=RULES.facts(
                rule, {"id": f"{HUBS}/eventhubs/hub", "messagingParent": HUBS.upper()}
            ),
        )
        namespace = make_node("n", "ns-hubs", 2, "Azure", extra_fields={"azure_id": HUBS})
        stamp = stamp_messaging([namespace, hub], "Azure", RULES)
        self.assertEqual(stamp.references, 1)
        self.assertEqual(namespace.connections, ["h"])

    def test_a_tag_named_like_a_field_is_never_read_as_the_field(self) -> None:
        tagged = make_node(
            "b", "bucket", 2, "AWS", extra_fields={"tags": {"messaging_attention": "No consumer"}}
        )
        plain = make_node("p", "plain", 2, "AWS", extra_fields={"tags": {"team": "x"}})
        self.assertEqual(stamp_messaging([tagged, plain], "AWS", RULES), MessagingStamp())
        self.assertIsNone(tagged.extra_fields["messaging_attention"])
        self.assertNotIn("messaging_attention", plain.extra_fields)
        carried = channel("t", "topic", tags={"messaging_tier": "gold"})
        stamp_messaging([carried], "AWS", RULES)
        self.assertIsNone(carried.extra_fields["messaging_tier"])
        cover_messaging_fields([carried])
        self.assertEqual(carried.extra_fields["messaging_kind"], "Topic")


class _State(SimpleNamespace):
    flags: Any
    log: logging.Logger
    store: Any
    unread_kinds: Dict[str, Any]


def runner(flags: Any) -> TreeRun:
    """What the messaging step is given of a run: its flags, its log and where
    each source's read was whole in part only."""
    state = cast(Any, _State(flags=flags, log=LOG, store=MagicMock(), unread_kinds={}))
    return TreeRun(state, TreeGaps(state), cast(Any, None), cast(Any, None))


def stamp(run: TreeRun, connector: Any, nodes: List[ResourceNode]) -> None:
    """The step as the tree stage runs it: only when it applies."""
    run_steps([TREE_STEPS_BY_NAME["messaging"]], Phase.READ, run, connector, nodes)


class TestTheRun(unittest.TestCase):
    def nodes(self) -> List[ResourceNode]:
        return [channel("t", "topic", tags={"messaging_tier": "gold"})]

    def connector(self, source: str, unread: Sequence[str] = ()) -> Any:
        stub = TreeStub([], source, workspace="ws")
        stub.report = ReadReport(unread_resource_types=frozenset(unread))
        return stub

    def test_with_the_flag_off_the_tree_is_left_as_it_was_read(self) -> None:
        nodes = self.nodes()
        before = copy.deepcopy(nodes[0].extra_fields)
        stamp(runner(FakeFlags()), self.connector("AWS"), nodes)
        self.assertEqual(nodes[0].extra_fields, before)

    def test_with_the_flag_on_a_cloud_s_tree_is_stamped_and_counted(self) -> None:
        nodes = self.nodes()
        with self.assertLogs(LOG, "INFO") as logged:
            stamp(runner(ON), self.connector("AWS"), nodes)
        self.assertIn("[AWS] 1 messaging resources", logged.output[0])
        self.assertEqual(nodes[0].extra_fields["messaging_attention"], "No consumer")
        unread = self.nodes()
        stamp(runner(ON), self.connector("AWS", ["AWS-SNS-Subscription"]), unread)
        self.assertEqual(unread[0].extra_fields["messaging_attention"], "Not reported")
        # A kind of consumer of another service takes nothing from a topic whose
        # every consumer is a subscription of its own.
        other = self.nodes()
        stamp(runner(ON), self.connector("AWS", ["AWS-Kinesis-StreamConsumer"]), other)
        self.assertEqual(other[0].extra_fields["messaging_attention"], "No consumer")
        # One that names only some of its consumers could be read by any kind.
        some = [channel("s", "stream", messaging_consumers_recorded="some")]
        stamp(runner(ON), self.connector("AWS", ["AWS-Kinesis-StreamConsumer"]), some)
        self.assertEqual(some[0].extra_fields["messaging_attention"], "Not reported")
        # A kind refused under one root alone leaves a topic under another judged.
        for root, said in ((EAST_ROOT, "No consumer"), (WEST_ROOT, "Not reported")):
            topic = channel("t", "topic")
            topic.parent_id = root
            elsewhere = [make_node(root, root, 0, "AWS"), topic]
            connector = self.connector("AWS")
            connector._report = replace(
                connector._report,
                unread_resource_types_by_root={
                    EAST_ROOT: frozenset(),
                    WEST_ROOT: frozenset({"AWS-SNS-Subscription"}),
                },
            )
            stamp(runner(ON), connector, elsewhere)
            self.assertEqual(topic.extra_fields["messaging_attention"], said, root)
        # A read that named no type for something may have read any consumer.
        held = self.nodes()
        typeless = runner(ON)
        connector = self.connector("AWS")
        connector._report = replace(connector._report, untyped_resources=1)
        typeless.gaps.hold_every_type(connector, held, datetime(2026, 12, 1, tzinfo=timezone.utc))
        stamp(typeless, connector, held)
        self.assertEqual(held[0].extra_fields["messaging_attention"], "Not reported")

    def test_a_source_that_holds_no_messaging_only_has_its_tags_covered(self) -> None:
        node = make_node(
            "c", "ci", 1, "ServiceNow", extra_fields={"tags": {"messaging_kind": "Queue"}}
        )
        stamp(runner(ON), self.connector("ServiceNow"), [node])
        self.assertIsNone(node.extra_fields["messaging_kind"])


class TestWhatArdoqIsAskedFor(ConfigSandbox):
    FIELDS = frozenset(model.MESSAGING_REGISTRY.values())

    def settings(self) -> EngineSettings:
        registry, defaults = RegistryManager.merged_attributes({})
        return EngineSettings(
            attribute_registry=registry,
            attribute_registry_defaults=defaults,
            type_registry=dict(DEFAULT_TYPE_REGISTRY),
        )

    def test_the_flag_is_off_by_default_and_gates_the_fields_and_the_types(self) -> None:
        self.assertEqual(FF_FEATURE_MESSAGING_INTERNALS, "feature.messaging_internals.enabled")
        self.assertIn((FF_FEATURE_MESSAGING_INTERNALS, model.MESSAGING_ATTRIBUTES), GATED_DEFAULTS)
        self.assertEqual(
            GATED_TYPE_DEFAULTS, ((FF_FEATURE_MESSAGING_INTERNALS, tuple(model.MESSAGING_TYPES)),)
        )
        self.assertIn((model.MESSAGING_PRODUCT, FF_FEATURE_MESSAGING_INTERNALS), PRODUCT_FLAGS)
        self.assertEqual(set(model.MESSAGING_REGISTRY), MESSAGING_ATTRIBUTE_NAMES)
        for name, field in model.MESSAGING_REGISTRY.items():
            self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[name], field)
            self.assertEqual(PRODUCT_ATTRIBUTES[name], (model.MESSAGING_PRODUCT,))
            self.assertTrue(name.startswith("messaging_") and field.startswith("Messaging_"))
        self.assertIn(model.MESSAGING_PRODUCT, SERVICENOW_PRODUCTS)
        self.assertEqual(
            PRODUCT_TYPE_NAMES[model.MESSAGING_PRODUCT], model.MESSAGING_COMPONENT_TYPES
        )

    def test_with_the_flag_off_the_sync_owns_no_field_and_no_type_of_the_internals(self) -> None:
        full = self.settings()
        mapper = ArdoqModelMapper

        def owned(settings: EngineSettings) -> Set[str]:
            return mapper.owned_fields(settings) | mapper.default_owned_fields("AWS", settings)

        self.assertLessEqual(self.FIELDS, owned(full))
        off = ardoq_settings(FakeFlags(), full)
        self.assertEqual(owned(off) & self.FIELDS, set())
        self.assertEqual(set(off.type_registry) & set(model.MESSAGING_TYPES), set())
        self.assertEqual(withheld_types(FakeFlags(), full), frozenset(model.MESSAGING_TYPES))
        on = ardoq_settings(ON, full)
        self.assertLessEqual(self.FIELDS, owned(on))
        self.assertLessEqual(set(model.MESSAGING_TYPES), set(on.type_registry))
        self.assertEqual(withheld_types(ON, full), frozenset())

    def test_a_type_the_operator_published_stays_the_operator_s(self) -> None:
        key = "AWS_AWS-SQS-Queue_2"
        self.assertEqual(DEFAULT_TYPE_REGISTRY[key], "Message Channel")
        published = EngineSettings(type_registry={**DEFAULT_TYPE_REGISTRY, key: "Queue"})
        off = ardoq_settings(FakeFlags(), published)
        self.assertEqual(off.type_registry[key], "Queue")
        self.assertNotIn("GCP_pubsub.googleapis.com/Topic_2", off.type_registry)

    def test_a_queue_keeps_the_type_it_had_while_the_workspace_lacks_the_new_one(self) -> None:
        _, aws, _ = aws_tree(aws_client())
        queue = aws["work"]
        had, new = DEFAULT_TYPE_REGISTRY["AWS_2"], model.CHANNEL_TYPE
        self.assertNotEqual(had, new)
        mapper = ArdoqModelMapper(ardoq_settings(ON, self.settings()))
        # The flag is on and the workspace model has yet to be given the type.
        mapper.set_metamodel({"componentTypes": {"p1": {"id": "p1", "name": had}}})
        self.assertEqual(mapper.type_id_for(queue), "p1")
        mapper.set_metamodel(
            {"componentTypes": {"p1": {"id": "p1", "name": had}, "p2": {"id": "p2", "name": new}}}
        )
        self.assertEqual(mapper.type_id_for(queue), "p2")

    def test_each_cloud_s_node_finds_its_type_by_the_key_the_model_names(self) -> None:
        _, aws, _ = aws_tree(aws_client())
        _, gcp, _ = gcp_tree()
        azure, _, _ = azure_tree(arm_listings())
        expected = [
            (aws["work"], "Message Channel"),
            (aws["payments"], "Message Broker"),
            (aws["scorer"], "Message Consumer"),
            (gcp["pull"], "Message Consumer"),
            (gcp["orders@1a2b"], "Message Schema"),
            (azure["ns-hubs"], "Message Broker"),
            (azure["orders"], "Message Channel"),
            (azure["billing"], "Message Consumer"),
            (azure["contracts"], "Message Schema"),
        ]
        for node, component_type in expected:
            with self.subTest(node=node.name):
                key = ArdoqModelMapper.type_registry_keys(node)[0]
                self.assertEqual(model.MESSAGING_TYPES.get(key), component_type)
        self.assertNotIn(
            ArdoqModelMapper.type_registry_keys(aws["landing"])[0], model.MESSAGING_TYPES
        )

    def test_with_the_product_off_the_blueprint_asks_for_nothing_of_it(self) -> None:
        bare = json.dumps(build_blueprint())
        self.assertNotIn("Messaging", bare)
        self.assertNotIn("Message Channel", bare)
        self.assertEqual([name for name in EXPECTED_REPORT_NAMES if "Messaging" in name], [])

    def test_with_the_product_on_each_cloud_s_workspace_gains_types_fields_and_a_report(
        self,
    ) -> None:
        product = (model.MESSAGING_PRODUCT,)
        gained: Set[str] = set()
        pairs = zip(workspace_requirements(), workspace_requirements(products=product), strict=True)
        for bare, full in pairs:
            added = set(full.component_types) - set(bare.component_types)
            if full.role in model.MESSAGING_WORKSPACE_ROLES:
                source = {"gcp": "GCP"}.get(full.role, full.role.upper()).replace("AZURE", "Azure")
                parts = {
                    model.ROLE_COMPONENT_TYPES[part]
                    for cloud, _, part in model.MESSAGING_TYPE_ROWS
                    if cloud == source
                }
                # A workspace gains the types its cloud has a resource for.
                self.assertEqual(added, parts, full.role)
                gained.add(full.role)
                names = {field.name for field in full.fields}
                self.assertLessEqual(self.FIELDS, names)
            else:
                self.assertEqual(added, set(), full.role)
                self.assertFalse(
                    self.FIELDS & ({f.name for f in full.fields} - {f.name for f in bare.fields})
                )
        self.assertEqual(gained, set(model.MESSAGING_WORKSPACE_ROLES))
        kinds = {f.name: f.type for f in requirement_for("aws", product).fields}
        self.assertEqual(kinds["Messaging_Partitions"], "Number")
        self.assertEqual(kinds["Messaging_Attention"], "List")
        self.assertEqual(kinds["Messaging_Encryption"], "Text")
        added_reports = set(expected_report_names(product)) - set(EXPECTED_REPORT_NAMES)
        self.assertEqual(
            added_reports,
            {
                "Messaging Flows and Gaps (Azure)",
                "Messaging Flows and Gaps (AWS)",
                "Messaging Flows and Gaps (Google Cloud)",
                "Messaging Flows and Gaps (OCI)",
            },
        )
        blueprint = build_blueprint(products=product)
        text = json.dumps(blueprint)
        self.assertIn("Application Messaging Flows", text)
        self.assertIn("Topic with no consumer (Azure)", text)
        self.assertIn("Consumer with no dead-letter target (Google Cloud)", text)
        # Service Bus keeps a dead-letter queue for every entity: nothing to send.
        self.assertNotIn("Consumer with no dead-letter target (Azure)", text)
        # A broadcast that could never find anything would read as no gap: one
        # is asked for only of a cloud with a kind that can say what it sends.
        sources = dict(zip(model.MESSAGING_WORKSPACE_ROLES, model.MESSAGING_SOURCES, strict=True))
        whole = {
            role
            for role, source in sources.items()
            if any(kind.consumers == rules.CONSUMERS_ALL for kind in RULES.kinds(source))
        }
        lacking = {
            role
            for role, source in sources.items()
            if any(
                kind.fields.get("messaging_dead_letter", {}).get("absent") == model.NOTHING
                for kind in RULES.kinds(source)
            )
        }
        self.assertEqual(lacking, {"aws", "gcp"})
        sent = {(row[5], row[2]) for row in model.MESSAGING_BROADCAST_ROWS}
        self.assertEqual(
            sent,
            {(model.NO_CONSUMER, role) for role in whole}
            | {(model.NO_DEAD_LETTER, role) for role in lacking},
        )
        self.assertEqual(whole, {"azure"})

    def test_the_integration_use_case_gains_the_clouds_and_no_use_case_is_added(self) -> None:
        bare = {use_case.id: use_case for use_case in use_cases_for(())}
        full = {use_case.id: use_case for use_case in use_cases_for((model.MESSAGING_PRODUCT,))}
        self.assertEqual(list(bare), list(full))
        before, after = bare[model.UC_MESSAGING], full[model.UC_MESSAGING]
        self.assertLessEqual(set(model.MESSAGING_WORKSPACE_ROLES), set(after.workspaces))
        self.assertEqual(
            set(after.reports) - set(before.reports), set(model.MESSAGING_USE_CASE_REPORTS)
        )
        self.assertLessEqual(self.FIELDS, set(after.fields))
        self.assertFalse(self.FIELDS & set(before.fields))
        for use_case_id, use_case in full.items():
            if use_case_id != model.UC_MESSAGING:
                self.assertEqual(use_case, bare[use_case_id])

    def test_every_attribute_is_catalogued_as_a_data_element(self) -> None:
        path = Path(__file__).resolve().parent.parent / "src/ardoq_sync/cmdb_first"
        catalogue = (path / "data_elements.json").read_text("utf-8")
        for name in model.MESSAGING_ATTRIBUTES:
            self.assertIn(f'"{name}"', catalogue)


if __name__ == "__main__":
    unittest.main()


WEST = "eu-west-1"
WEST_SNS = "arn:aws:sns:eu-west-1:111122223333"
# A second region's topic and subscription, named apart from the first's: a
# name two regions share is spared while either region is refused its type.
WEST_ESTATE: Dict[str, Dict[str, Dict[str, Any]]] = {
    "AWS::SNS::Topic": {
        f"{WEST_SNS}:alerts": {"TopicArn": f"{WEST_SNS}:alerts", "TopicName": "alerts"}
    },
    "AWS::SNS::Subscription": {
        f"{WEST_SNS}:alerts:1": {
            "Arn": f"{WEST_SNS}:alerts:1",
            "TopicArn": f"{WEST_SNS}:alerts",
            "Protocol": "sqs",
            "Endpoint": "arn:aws:sqs:eu-west-1:111122223333:intake",
        }
    },
}


class TestARegionsRefusalAcrossRuns(RunsTest):
    """A messaging type refused in one AWS region, through the real tree stage,
    the aligner and the fake Ardoq: what is gone from a region that listed the
    type whole goes, and what the refusing region holds of it is spared."""

    def run_regions(self, day: int, east: Mapping[str, Any], west: Sequence[str]) -> AWSConnector:
        connector = AWSConnector(
            aws_client(estate=east),
            "us-east-2",
            flags=ON,
            additional_clients={WEST: aws_client(west, WEST_ESTATE)},
        )
        return self.push(connector, day, ON)

    def test_a_subscription_refused_in_one_region_holds_no_deletion_in_another(self) -> None:
        self.run_regions(0, AWS_ESTATE, ())
        gone, spared = f"{SNS_ARN}:events:2", f"{WEST_SNS}:alerts:1"
        self.assertLessEqual({gone, spared}, set(self.held()))
        east = copy.deepcopy(dict(AWS_ESTATE))
        del east["AWS::SNS::Subscription"][gone]
        connector = self.run_regions(1, east, ("AWS::SNS::Subscription",))
        # The refusal is said of the region it happened in, and of no other.
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        by_root = connector.read_report().unread_resource_types_by_root
        self.assertEqual(by_root["aws-us-east-2"], frozenset())
        self.assertEqual(by_root[f"aws-{WEST}"], frozenset({"AWS-SNS-Subscription"}))
        # Gone from the region that listed it whole: marked, and deleted after
        # the grace period. The refusing region's subscription is spared.
        self.assertIn(gone, self.marked())
        self.assertNotIn(spared, self.marked())
        self.run_regions(9, east, ("AWS::SNS::Subscription",))
        now = self.held()
        self.assertNotIn(gone, now)
        self.assertIn(spared, now)
        self.assertIn(f"{SNS_ARN}:events:1", now)
        # The statuses follow the same scope: the refusing region's topic is
        # not judged, and a topic of the other region is.
        staged: Sequence[Mapping[str, Any]] = self.memory.bronze.get("AWS_tree") or []
        said = {
            str(record["name"]): record["extra_fields"].get("messaging_attention")
            for record in staged
        }
        self.assertEqual(said["alerts"], "Not reported")
        self.assertEqual(said["quiet"], "No consumer recorded")

    def test_with_the_network_model_on_each_region_keeps_what_either_could_not_list(
        self,
    ) -> None:
        """A region's root names what the network model and the messaging
        internals each could not list there, side by side."""
        both = FakeFlags(
            **{FF_FEATURE_MESSAGING_INTERNALS: True, FF_FEATURE_CLOUD_NETWORK_MODEL: True}
        )
        gone, spared = f"{SNS_ARN}:events:2", f"{WEST_SNS}:alerts:2"
        west = copy.deepcopy(WEST_ESTATE)
        west["AWS::SNS::Subscription"][spared] = {
            **west["AWS::SNS::Subscription"][f"{WEST_SNS}:alerts:1"],
            "Arn": spared,
        }
        east = copy.deepcopy(dict(AWS_ESTATE))
        del east["AWS::SNS::Subscription"][gone]

        def run(day: int, first: bool) -> AWSConnector:
            connector = AWSConnector(
                aws_client(estate=AWS_ESTATE if first else east),
                "us-east-2",
                flags=both,
                additional_clients={
                    WEST: aws_client((() if first else ("AWS::SNS::Subscription",)), west)
                },
            )
            refused = network_fixtures.services(
                {"describe_subnets": network_fixtures._ClientError("UnauthorizedOperation")}
            )
            connector.network_clients = {
                "us-east-2": dict(network_fixtures.services() if first else refused),
                WEST: west_network(("subnet-w1", "subnet-w2") if first else ("subnet-w1",)),
            }
            return self.push(connector, day, both)

        run(0, True)
        self.assertLessEqual({gone, spared, "subnet-1", "subnet-2", "subnet-w2"}, set(self.held()))
        connector = run(1, False)
        by_root = connector.read_report().unread_resource_types_by_root
        # East could not list its subnets; west, its subscriptions. Neither is
        # said of the other region.
        self.assertIn("AWS-EC2-Subnet", by_root["aws-us-east-2"])
        self.assertNotIn("AWS-SNS-Subscription", by_root["aws-us-east-2"])
        self.assertIn("AWS-SNS-Subscription", by_root[f"aws-{WEST}"])
        self.assertNotIn("AWS-EC2-Subnet", by_root[f"aws-{WEST}"])
        self.assertLessEqual({gone, "subnet-w2"}, self.marked())
        self.assertFalse({spared, "subnet-1", "subnet-2"} & self.marked())
        run(9, False)
        now = set(self.held())
        self.assertFalse({gone, "subnet-w2"} & now)
        self.assertLessEqual({spared, "subnet-1", "subnet-2", "subnet-w1"}, now)


def west_network(subnets: Sequence[str]) -> Dict[str, Any]:
    """The network clients of the second region: one VPC and ``subnets``."""
    answers: Dict[str, Any] = {name: {} for name in network_fixtures.EC2_ANSWERS}
    answers["describe_vpcs"] = {"Vpcs": [{"VpcId": "vpc-w", "CidrBlock": "10.70.0.0/16"}]}
    answers["describe_subnets"] = {
        "Subnets": [{"SubnetId": subnet, "VpcId": "vpc-w"} for subnet in subnets]
    }
    return dict(network_fixtures.services(ec2=answers))


class TestWhatIsUnderAResourceReadWithoutItsDocument(RunsTest):
    """A stream kept as listed, without its own read, over runs: the consumers
    registered on it could not be asked for, and are not deleted."""

    def test_a_consumer_of_a_stream_read_without_its_document_is_kept(self) -> None:
        self.push(AWSConnector(aws_client(), "us-east-2", flags=ON), 0, ON)
        self.assertIn("scorer", self.held())
        for day in (1, 9, 17):
            client = without_document(aws_client(), "AWS::Kinesis::Stream", "clicks")
            self.push(AWSConnector(client, "us-east-2", flags=ON), day, ON)
            self.assertIn("scorer", self.held(), day)
            self.assertNotIn("scorer", self.marked(), day)


class TestANamespaceInAResourceGroupNamedBeyondAscii(RunsTest):
    """A namespace in a resource group named with letters beyond ASCII, through
    the real tree stage, the aligner and the fake Ardoq: it is read, and the
    source's other namespaces lose what Azure no longer holds."""

    GROUP = "rg-caf\u00e9"

    def run_azure(self, day: int, queues: Sequence[str]) -> AzureConnector:
        odd = BUS.replace("/rg/", f"/{self.GROUP}/").replace("ns-bus", "ns-two")
        path = BUS.replace("/rg/", "/rg-caf%C3%A9/").replace("ns-bus", "ns-two")
        rows = [*graph_rows(), {**graph_rows()[1], "id": odd, "name": "ns-two"}]
        listings = arm_listings()
        listings[f"{BUS}/queues"] = [{"name": name, "properties": {}} for name in queues]
        listings[BUS_LISTING] = [
            *listings[BUS_LISTING],
            {**listings[BUS_LISTING][0], "id": odd, "name": "ns-two"},
        ]
        for collection in ("authorizationRules", "networkRuleSets", "disasterRecoveryConfigs"):
            listings[f"{path}/{collection}"] = []
        listings[f"{path}/queues"] = [{"name": "inbox", "properties": {}}]
        listings[f"{path}/topics"] = []
        client = MagicMock()

        def page(*_: object) -> MagicMock:
            return MagicMock(data=copy.deepcopy(rows), skip_token=None)

        client.resources.side_effect = page
        connector = AzureConnector(client, SUBSCRIPTION, flags=ON, credential=MagicMock())
        self.addCleanup(connector.close)
        with (
            patch("ardoq_sync.connectors.azure.QueryRequest", MagicMock()),
            patch("ardoq_sync.connectors.azure.QueryRequestOptions", MagicMock()),
            patch("ardoq_sync.connectors.azure.PagedReader", return_value=FakeArm(listings)),
        ):
            return self.push(connector, day, ON)

    def test_its_namespace_is_read_and_holds_no_deletion_elsewhere(self) -> None:
        self.run_azure(0, ("work", "forwarded", "gone"))
        self.assertLessEqual(
            {"ns-two", "ns-two/queues/inbox", "ns-bus/queues/gone"}, set(self.held())
        )
        connector = self.run_azure(1, ("work", "forwarded"))
        self.assertEqual(connector.read_report().unread_resource_types, frozenset())
        self.assertIn("ns-bus/queues/gone", self.marked())
        self.run_azure(9, ("work", "forwarded"))
        now = set(self.held())
        self.assertNotIn("ns-bus/queues/gone", now)
        self.assertLessEqual({"ns-two/queues/inbox", "ns-bus/queues/work"}, now)
