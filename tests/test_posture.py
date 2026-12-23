"""The posture a sync stamps on components: drift, dog-tag and AI governance (ADR 0031)."""

import json
import logging
import tempfile
import unittest
from contextlib import ExitStack
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from _testsupport import ConfigSandbox, FakeFlags, as_mock, make_node, stored
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture.manifest_parser import (
    ArchitectureManifestError,
    validate_manifest_structure,
)
from ardoq_sync.cmdb_first.attributes import (
    CMDB_STAMPED_ATTRIBUTES,
)
from ardoq_sync.config import Config
from ardoq_sync.connectors import github, vmware
from ardoq_sync.connectors.architecture_as_code import (
    ArchitectureAsCodeConnector,
    component_node_id,
)
from ardoq_sync.csdm import (
    AI_APPLICATION_CLASS,
    AI_DIGITAL_ASSET_TYPE,
    AI_PRODUCT_MODEL_TYPE,
    BUSINESS_APPLICATION_TYPE,
    TECHNOLOGY_PRODUCT_TYPE,
)
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    POSTURE_ATTRIBUTES,
    POSTURE_STEP_ATTRIBUTES,
    ROTATION_POSTURE,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.field_model import workspace_fields
from ardoq_sync.models import TECHNOLOGY_STANDARD_TYPE, ResourceNode
from ardoq_sync.sync import posture
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.posture import (
    AI_POSTURES,
    CONFIGURATION_DRIFT,
    DOG_TAG_STATUSES,
    DRIFT_STATUSES,
    GOVERNED,
    HIGH_RISK_REVIEW,
    IN_SYNC,
    MAX_DRIFT_SUMMARY,
    NOT_OBSERVABLE,
    PHANTOM,
    RESILIENCY_DRIFT,
    SHADOW_AI_CANDIDATE,
    TAG_MALFORMED,
    TAG_MISSING,
    TAG_VALID,
    UNAPPROVED_AI,
    ArchitectureRun,
    ai_governance_posture,
    ai_inventory,
    dog_tag_status,
    drift_postures,
    stamp_posture,
)
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.flag_keys import FF_FEATURE_MODEL_ALIGNER
from ardoq_sync.utils.logging import AUDIT_LOG_NAME
from ardoq_sync.utils.resource_ids import arn_tail
from ardoq_sync.utils.security import REDACTED

RDS = "orders-db"
AGENT_ARN = "arn:aws:bedrock:eu-west-1:111122223333:agent/AGENT1"


def rds(properties: Optional[Dict[str, Any]] = None, identifier: str = RDS) -> ResourceNode:
    return make_node(
        f"aws#{identifier}",
        identifier,
        depth=2,
        source="AWS",
        resource_type="AWS-RDS-DBInstance",
        extra_fields={"identifier": identifier, "properties": properties or {}},
    )


def model(runtime: Dict[str, Any], nfr: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "schemaVersion": 2,
        "components": [
            {"id": "prod", "name": "Prod", "type": "Env", "c4Level": "DeploymentNode"},
            {
                "id": "store",
                "name": "Store",
                "type": "Managed DB",
                "parentId": "prod",
                "c4Level": "InfrastructureNode",
                "nfr": nfr or {},
                "runtime": runtime,
            },
        ],
    }


def tagged(source: str, resource_type: str, depth: int = 2, *tags: str) -> ResourceNode:
    node = make_node(source=source, resource_type=resource_type, depth=depth)
    stamp_dog_tag_fields(node.extra_fields, {"dog-tag": list(tags)} if tags else {})
    return node


class DriftPostureTest(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        self.connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 12, 5))

    def posture(
        self,
        runtime: Dict[str, Any],
        trees: Dict[str, List[ResourceNode]],
        nfr: Optional[Dict[str, Any]] = None,
    ) -> Any:
        parsed = self.connector.parse_manifest(model(runtime, nfr))
        return drift_postures(parsed, None, trees)["store"]

    def test_a_found_resource_with_nothing_differing_is_in_sync(self) -> None:
        bound = {"provider": "aws", "resourceId": RDS.upper()}
        self.assertEqual(self.posture(bound, {"AWS": [rds()]}), (IN_SYNC, ""))

    def test_a_resource_its_provider_does_not_hold_is_phantom(self) -> None:
        status, summary = self.posture({"provider": "aws", "resourceId": RDS}, {"AWS": []})
        self.assertEqual(status, PHANTOM)
        self.assertEqual(summary, f"aws resource {RDS} was not found")

    def test_a_provider_that_was_not_pushed_is_not_observable_and_never_phantom(self) -> None:
        for trees in ({}, {"Azure": [rds()]}):
            with self.subTest(trees=sorted(trees)):
                status, summary = self.posture({"provider": "aws", "resourceId": RDS}, trees)
                self.assertEqual(status, NOT_OBSERVABLE)
                self.assertIn("no aws inventory", summary)

    def test_a_differing_type_or_property_is_configuration_drift(self) -> None:
        bound = {
            "provider": "aws",
            "resourceId": RDS,
            "resourceType": "AWS::S3::Bucket",
            "properties": {"Engine": "postgres"},
        }
        status, summary = self.posture(bound, {"AWS": [rds({"Engine": "mysql"})]})
        self.assertEqual(status, CONFIGURATION_DRIFT)
        self.assertIn("resourceType: declared AWS::S3::Bucket, actual AWS-RDS-DBInstance", summary)
        self.assertIn("properties.Engine: declared postgres, actual mysql", summary)

    def test_a_credential_named_property_shows_no_value(self) -> None:
        declared = "declared-pw-value"
        actual = "actual-pw-value"
        bound = {
            "provider": "aws",
            "resourceId": RDS,
            "properties": {
                "MasterUserPassword": declared,
                "auth_token": declared,
                "Engine": "postgres",
            },
        }
        tree = {
            "AWS": [
                rds(
                    {
                        "MasterUserPassword": actual,
                        "auth_token": actual,
                        "Engine": "mysql",
                    }
                )
            ]
        }
        status, summary = self.posture(bound, tree)
        self.assertEqual(status, CONFIGURATION_DRIFT)
        self.assertNotIn(declared, summary)
        self.assertNotIn(actual, summary)
        self.assertIn(
            f"properties.MasterUserPassword: declared {REDACTED}, actual {REDACTED}", summary
        )
        self.assertIn("properties.Engine: declared postgres, actual mysql", summary)

    def test_an_unmet_declared_capability_is_resiliency_drift(self) -> None:
        bound = {"provider": "aws", "resourceId": RDS}
        status, summary = self.posture(
            bound, {"AWS": [rds({"MultiAZ": False})]}, nfr={"multiZone": True}
        )
        self.assertEqual(status, RESILIENCY_DRIFT)
        self.assertIn("expected True, actual False", summary)

    def test_the_cmdb_item_of_the_resource_adds_what_it_holds(self) -> None:
        # ADR 0032: the ServiceNow tree pushed this run names the same resource.
        bound = {"provider": "aws", "resourceId": RDS}
        item = make_node(
            "servicenow-c1",
            "db01",
            depth=2,
            source="ServiceNow",
            extra_fields={
                "runtime_bindings": [f"aws|{RDS.lower()}"],
                "hardware_end_of_support_date": "2026-01-01",
            },
        )
        status, summary = self.posture(bound, {"AWS": [rds()], "ServiceNow": [item]})
        self.assertEqual(status, RESILIENCY_DRIFT)
        self.assertEqual(
            summary, "hardwareSupport: expected in support, actual end of support 2026-01-01"
        )
        item.extra_fields["eol_software"] = "Zope"
        status, summary = self.posture(bound, {"AWS": [rds()], "ServiceNow": [item]})
        self.assertEqual(status, CONFIGURATION_DRIFT)
        self.assertEqual(summary, "technologies: declared None, actual Zope")
        self.assertEqual(self.posture(bound, {"AWS": [rds()]}), (IN_SYNC, ""))

    def test_configuration_drift_is_named_before_resiliency_drift(self) -> None:
        bound = {"provider": "aws", "resourceId": RDS, "properties": {"Engine": "postgres"}}
        status, summary = self.posture(
            bound, {"AWS": [rds({"Engine": "mysql", "MultiAZ": False})]}, nfr={"multiZone": True}
        )
        self.assertEqual(status, CONFIGURATION_DRIFT)
        self.assertNotIn("expected True", summary)

    def test_the_summary_is_bounded(self) -> None:
        properties = {f"Key{n}": "v" * 60 for n in range(20)}
        bound = {"provider": "aws", "resourceId": RDS, "properties": properties}
        _, summary = self.posture(bound, {"AWS": [rds()]})
        self.assertLessEqual(len(summary), MAX_DRIFT_SUMMARY)
        self.assertGreater(len(summary), MAX_DRIFT_SUMMARY - 70)
        self.assertTrue(summary.endswith(" ..."))

    def test_the_same_trees_give_the_same_values(self) -> None:
        bound = {"provider": "aws", "resourceId": RDS, "properties": {"Engine": "postgres"}}
        trees = {"AWS": [rds({"Engine": "mysql"})]}
        self.assertEqual(self.posture(bound, trees), self.posture(bound, trees))

    def test_only_bound_nodes_are_stamped_and_a_set_field_is_kept(self) -> None:
        parsed = self.connector.parse_manifest(model({"provider": "aws", "resourceId": RDS}))
        nodes = self.connector.resource_tree(parsed)
        by_id = {node.id: node for node in nodes}
        stamp_posture("ArchitectureAsCode", nodes, {"AWS": []}, ArchitectureRun(parsed))
        self.assertEqual(by_id[component_node_id("store")].extra_fields["drift_status"], PHANTOM)
        self.assertNotIn("drift_status", by_id[component_node_id("prod")].extra_fields)
        self.assertNotIn("drift_summary", by_id[component_node_id("prod")].extra_fields)

        nodes = self.connector.resource_tree(parsed)
        store = next(node for node in nodes if node.id == component_node_id("store"))
        store.extra_fields["drift_status"] = "Declared"
        stamp_posture("ArchitectureAsCode", nodes, {"AWS": []}, ArchitectureRun(parsed))
        self.assertEqual(store.extra_fields["drift_status"], "Declared")

    def test_the_statuses_are_the_five(self) -> None:
        self.assertEqual(
            DRIFT_STATUSES,
            (IN_SYNC, PHANTOM, CONFIGURATION_DRIFT, RESILIENCY_DRIFT, NOT_OBSERVABLE),
        )


class DogTagStatusTest(unittest.TestCase):
    TAGGABLE = (
        ("Azure", "microsoft.compute/virtualmachines", 2),
        ("AWS", "AWS-EC2-Instance", 2),
        ("GCP", "compute.googleapis.com/Instance", 2),
        ("OCI", "Instance", 2),
        (vmware.SOURCE_NAME, vmware.RESOURCE_TYPES[vmware.VM], 3),
        (github.SOURCE_NAME, github.REPOSITORY_RESOURCE_TYPE, 1),
        ("ServiceNow", BUSINESS_APPLICATION_TYPE, 2),
        ("ServiceNow", TECHNOLOGY_PRODUCT_TYPE, 2),
        ("ServiceNow", AI_PRODUCT_MODEL_TYPE, 2),
        ("IBM_ACE", "IntegrationServer", 0),
        ("IBM_ACE", "ACEApplication", 1),
        ("Ansible", "AWXHost", 2),
        ("ArchitectureAsCode", TECHNOLOGY_STANDARD_TYPE, 1),
        ("Collibra", "CollibraSystem", 0),
    )

    def test_each_taggable_type_is_valid_missing_or_malformed(self) -> None:
        for source, resource_type, depth in self.TAGGABLE:
            with self.subTest(source=source, resource_type=resource_type):
                self.assertEqual(
                    dog_tag_status(tagged(source, resource_type, depth, "APM12345")), TAG_VALID
                )
                self.assertEqual(
                    dog_tag_status(tagged(source, resource_type, depth, "trmp00042")), TAG_VALID
                )
                self.assertEqual(dog_tag_status(tagged(source, resource_type, depth)), TAG_MISSING)
                self.assertEqual(
                    dog_tag_status(tagged(source, resource_type, depth, "APM12")), TAG_MALFORMED
                )

    def test_one_malformed_tag_of_two_is_malformed(self) -> None:
        node = tagged("AWS", "AWS-EC2-Instance", 2, "APM12345", "TRMP-1")
        self.assertEqual(dog_tag_status(node), TAG_MALFORMED)

    def test_a_type_that_carries_no_tag_has_no_status(self) -> None:
        for source, resource_type, depth in (
            ("Azure", "Subscription", 0),
            ("Azure", "Region", 1),
            ("AWS", "AWS-EC2-Instance", 1),
            ("OCI", "Compartment", 2),
            (vmware.SOURCE_NAME, vmware.RESOURCE_TYPES[vmware.CLUSTER], 1),
            (github.SOURCE_NAME, "GitHubUser", 2),
            ("ServiceNow", "ServiceNowGroup", 1),
            ("ServiceNow", "cmdb_ci_server", 2),
            ("ArchitectureAsCode", "Reference Pattern", 0),
            ("ArchitectureAsCode", "Risk", 1),
            ("Lucidchart", "LucidchartShape", 2),
            ("IBM_ACE", "ACEMessageFlow", 2),
            ("Ansible", "AWXGroup", 1),
            ("Collibra", "CollibraDataset", 1),
        ):
            with self.subTest(source=source, resource_type=resource_type):
                self.assertIsNone(dog_tag_status(tagged(source, resource_type, depth, "APM12345")))

    def test_the_statuses_are_the_three(self) -> None:
        self.assertEqual(DOG_TAG_STATUSES, (TAG_VALID, TAG_MISSING, TAG_MALFORMED))


def ai_node(status: Optional[str] = None, tier: Optional[str] = None) -> ResourceNode:
    fields = {"ai_approval_status": status, "ai_risk_tier": tier}
    return make_node(
        source="ServiceNow",
        resource_type=AI_DIGITAL_ASSET_TYPE,
        depth=2,
        extra_fields={name: value for name, value in fields.items() if value},
    )


def agent(arn: str = AGENT_ARN, **extra: Any) -> ResourceNode:
    return make_node(
        "aws#agent",
        "agent",
        depth=2,
        source="AWS",
        resource_type="AWS-Bedrock-Agent",
        extra_fields={"identifier": "AGENT1", "properties": {"Arn": arn}, **extra},
    )


def servicenow_ai(*bindings: str) -> ResourceNode:
    return make_node(
        "sn-ai",
        "Agent runtime",
        depth=2,
        source="ServiceNow",
        resource_type=AI_APPLICATION_CLASS,
        extra_fields={"runtime_bindings": list(bindings)},
    )


class AiPostureTest(unittest.TestCase):
    def test_the_nodes_own_status_and_tier_decide_first(self) -> None:
        for status, tier, expected in (
            ("REJECTED", "LOW", UNAPPROVED_AI),
            ("Unapproved", None, UNAPPROVED_AI),
            ("APPROVED", "UNACCEPTABLE", UNAPPROVED_AI),
            (None, "Unacceptable", UNAPPROVED_AI),
            ("APPROVED", "HIGH", HIGH_RISK_REVIEW),
            ("Approved", "MEDIUM", GOVERNED),
            ("APPROVED", None, GOVERNED),
            ("PENDING", "LOW", None),
            (None, "HIGH", None),
            (None, None, None),
        ):
            with self.subTest(status=status, tier=tier):
                self.assertEqual(ai_governance_posture(ai_node(status, tier), None), expected)

    def test_an_unnamed_cloud_ai_resource_is_a_shadow_candidate(self) -> None:
        inventory = ai_inventory([servicenow_ai("aws|arn:aws:bedrock:eu-west-1:1:agent/other")])
        self.assertEqual(ai_governance_posture(agent(), inventory), SHADOW_AI_CANDIDATE)

    def test_a_resource_an_ai_record_names_is_no_candidate(self) -> None:
        for binding in (f"aws|{AGENT_ARN}", f"aws|{arn_tail(AGENT_ARN)}", "aws|agent1"):
            with self.subTest(binding=binding):
                inventory = ai_inventory([servicenow_ai(binding.lower())])
                self.assertIsNone(ai_governance_posture(agent(), inventory))

    def test_without_ai_records_nothing_is_a_candidate(self) -> None:
        application = make_node(
            source="ServiceNow", resource_type=BUSINESS_APPLICATION_TYPE, depth=2
        )
        for tree in (None, [], [application]):
            with self.subTest(tree=tree):
                self.assertIsNone(ai_inventory(tree))
                self.assertIsNone(ai_governance_posture(agent(), ai_inventory(tree)))

    def test_only_a_classified_resource_at_resource_depth_is_a_candidate(self) -> None:
        inventory = ai_inventory([servicenow_ai()])
        bucket = make_node(source="AWS", resource_type="AWS-S3-Bucket", depth=2)
        group = make_node(source="AWS", resource_type="AWS-Bedrock-Agent", depth=1)
        repository = make_node(source="GitHub", resource_type="GitHubRepository", depth=1)
        for node in (bucket, group, repository):
            with self.subTest(node=node.resource_type, depth=node.depth):
                self.assertIsNone(ai_governance_posture(node, inventory))

    def test_an_azure_account_is_ai_by_its_kind(self) -> None:
        inventory = ai_inventory([servicenow_ai()])

        def account(kind: str) -> ResourceNode:
            return make_node(
                source="Azure",
                resource_type="microsoft.cognitiveservices/accounts",
                depth=2,
                extra_fields={"azure_id": "/subscriptions/0/x", "kind": kind},
            )

        self.assertEqual(ai_governance_posture(account("OpenAI"), inventory), SHADOW_AI_CANDIDATE)
        self.assertIsNone(ai_governance_posture(account("TextTranslation2"), inventory))

    def test_the_postures_are_the_four(self) -> None:
        self.assertEqual(
            AI_POSTURES, (GOVERNED, SHADOW_AI_CANDIDATE, UNAPPROVED_AI, HIGH_RISK_REVIEW)
        )


class StampPostureTest(ConfigSandbox):
    def test_every_posture_of_a_tree_is_stamped_once(self) -> None:
        nodes = [tagged("AWS", "AWS-EC2-Instance", 2, "APM12345"), agent()]
        stamp_posture("AWS", nodes, {"ServiceNow": [servicenow_ai()]})
        self.assertEqual(nodes[0].extra_fields["dog_tag_status"], TAG_VALID)
        self.assertNotIn("ai_governance_posture", nodes[0].extra_fields)
        self.assertEqual(nodes[1].extra_fields["ai_governance_posture"], SHADOW_AI_CANDIDATE)
        self.assertEqual(nodes[1].extra_fields["dog_tag_status"], TAG_MISSING)

    def test_a_servicenow_tree_is_its_own_inventory(self) -> None:
        nodes = [servicenow_ai(), ai_node("APPROVED", "HIGH")]
        stamp_posture("ServiceNow", nodes, {})
        self.assertNotIn("ai_governance_posture", nodes[0].extra_fields)
        self.assertEqual(nodes[1].extra_fields["ai_governance_posture"], HIGH_RISK_REVIEW)

    def test_a_posture_that_fails_is_logged_and_the_others_are_stamped(self) -> None:
        nodes = [tagged("AWS", "AWS-EC2-Instance", 2, "APM12345"), ai_node("APPROVED")]
        with (
            patch.object(posture, "dog_tag_status", side_effect=RuntimeError("boom\nline")),
            self.assertLogs("ardoq_sync.sync.posture", "ERROR") as logs,
        ):
            stamp_posture("AWS", nodes, {})
        self.assertIn("dog-tag status could not be worked out", logs.output[0])
        self.assertNotIn("dog_tag_status", nodes[0].extra_fields)
        self.assertEqual(nodes[1].extra_fields["ai_governance_posture"], GOVERNED)

    def test_a_posture_that_fails_partway_gives_no_node_a_value(self) -> None:
        nodes = [tagged("AWS", "AWS-EC2-Instance", 2, "APM12345") for _ in range(3)]
        evaluated: List[ResourceNode] = []

        def fails_on_the_third(node: ResourceNode) -> Optional[str]:
            evaluated.append(node)
            if len(evaluated) == 3:
                raise RuntimeError("third node")
            return TAG_VALID

        with (
            patch.object(posture, "dog_tag_status", side_effect=fails_on_the_third),
            self.assertLogs("ardoq_sync.sync.posture", "ERROR"),
            self.assertLogs(AUDIT_LOG_NAME, "INFO") as audit,
        ):
            stamp_posture("AWS", nodes, {})
        for node in nodes:
            self.assertNotIn("dog_tag_status", node.extra_fields)
            self.assertEqual(node.extra_fields[UNSETTLED_POSTURE_FIELDS], ["dog_tag_status"])
            self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields.get("tags", {}))
        events = [line for line in audit.output if "posture.failed" in line]
        self.assertEqual(len(events), 1)
        self.assertIn('"tree_source": "AWS"', events[0])
        self.assertIn("dog-tag status", events[0])
        self.assertIn("RuntimeError", events[0])
        self.assertNotIn("third node", events[0])

    def test_a_tree_whose_postures_are_worked_out_carries_no_unsettled_mark(self) -> None:
        nodes = [tagged("AWS", "AWS-EC2-Instance", 2, "APM12345"), agent()]
        stamp_posture("AWS", nodes, {"ServiceNow": [servicenow_ai()]})
        for node in nodes:
            self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields)

    def test_a_mark_a_node_arrives_with_is_dropped(self) -> None:
        node = tagged("AWS", "AWS-EC2-Instance", 2, "APM12345")
        node.extra_fields[UNSETTLED_POSTURE_FIELDS] = ["cost_center"]
        stamp_posture("AWS", [node], {})
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, node.extra_fields)

    def test_a_failed_step_marks_only_posture_step_attributes(self) -> None:
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 12, 5))
        parsed = connector.parse_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {"id": "plain", "name": "Plain", "type": "Service", "c4Level": "Container"}
                ],
            }
        )
        nodes = connector.resource_tree(parsed)
        steps = ("_each", "_ai_stamps", "_declaration_stamps", "_drift_stamps")
        with ExitStack() as stack:
            for name in steps:
                stack.enter_context(patch.object(posture, name, side_effect=RuntimeError(name)))
            stack.enter_context(self.assertLogs("ardoq_sync.sync.posture", "ERROR"))
            stamp_posture("ArchitectureAsCode", nodes, {}, ArchitectureRun(parsed))
        for node in nodes:
            # The rotation summary has a step of its own (ADR 0033), and so has the
            # comparison with the CMDB (ADR 0045).
            self.assertEqual(
                node.extra_fields[UNSETTLED_POSTURE_FIELDS],
                sorted(
                    set(POSTURE_STEP_ATTRIBUTES)
                    - set(ROTATION_POSTURE)
                    - set(CMDB_STAMPED_ATTRIBUTES)
                ),
            )

    def test_an_ai_declaration_adds_its_registry_sources(self) -> None:
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        connector = ArchitectureAsCodeConnector("unused.json", "ws", today=date(2026, 12, 5))
        parsed = connector.parse_manifest(
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "assistant",
                        "name": "Assistant",
                        "type": "Service",
                        "c4Level": "Container",
                        "aiGovernance": {
                            "aiSystemId": "AI-0001",
                            "aiRiskTier": "High",
                            "approvalStatus": "Approved",
                            "guardrailsRequired": True,
                            "humanInTheLoop": False,
                        },
                    },
                    {"id": "plain", "name": "Plain", "type": "Service", "c4Level": "Container"},
                ],
            }
        )
        nodes = connector.resource_tree(parsed)
        stamp_posture("ArchitectureAsCode", nodes, {}, ArchitectureRun(parsed))
        by_id = {node.id: node.extra_fields for node in nodes}
        assistant = by_id[component_node_id("assistant")]
        self.assertIs(assistant["ai_guardrails_required"], True)
        self.assertIs(assistant["ai_human_in_the_loop"], False)
        self.assertEqual(assistant["ai_governance_posture"], HIGH_RISK_REVIEW)
        self.assertNotIn("declared_aigf_controls", assistant)
        plain = by_id[component_node_id("plain")]
        self.assertFalse({"ai_guardrails_required", "ai_governance_posture"} & set(plain))


class PostureInTheMapperTest(ConfigSandbox):
    """A posture is a registry source: sent where the workspace has its field,
    cleared when it no longer applies."""

    FIELDS = ["Drift_Status", "Drift_Summary", "Dog_Tag_Status", "AI_Governance_Posture"]

    def setUp(self) -> None:
        super().setUp()
        Config.TYPE_REGISTRY = {}
        Config.ATTRIBUTE_REGISTRY = dict(DEFAULT_ATTRIBUTE_REGISTRY)
        Config.ATTRIBUTE_REGISTRY_DEFAULTS = frozenset(DEFAULT_ATTRIBUTE_REGISTRY)
        Config.ARDOQ_COMPONENT_TYPE_ID = "ct-1"
        Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID = "ct-1"
        self.mapper = ArdoqModelMapper()
        context = {
            "customFields": [
                {"apiKey": name, "calculated": False, "readOnly": False} for name in self.FIELDS
            ],
            "componentTypes": [{"typeId": "ct-1", "name": "General", "customFields": self.FIELDS}],
            "referenceTypes": [],
        }
        self.mapper.set_workspace_fields(workspace_fields(context), True)

    def payload(self, node: ResourceNode) -> Dict[str, Any]:
        return stored(self.mapper.build_ops([node], "ws-1")[0]["data"])

    def test_a_posture_reaches_its_field_and_is_cleared_when_it_goes(self) -> None:
        node = agent()
        stamp_posture("AWS", [node], {"ServiceNow": [servicenow_ai()]})
        sent = self.payload(node)
        self.assertEqual(sent["AI_Governance_Posture"], SHADOW_AI_CANDIDATE)
        self.assertEqual(sent["Dog_Tag_Status"], TAG_MISSING)

        registered = agent()
        stamp_posture("AWS", [registered], {"ServiceNow": [servicenow_ai(f"aws|{AGENT_ARN}")]})
        sent = self.payload(registered)
        self.assertIsNone(sent["AI_Governance_Posture"])
        # Only the architecture source carries a drift status: on a cloud component
        # the field is not the sync's, so it is neither sent nor emptied.
        self.assertNotIn("Drift_Status", sent)

    def test_a_posture_that_could_not_be_worked_out_is_kept_not_emptied(self) -> None:
        node = agent()
        with (
            patch.object(posture, "ai_inventory", side_effect=RuntimeError("boom")),
            self.assertLogs("ardoq_sync.sync.posture", "ERROR"),
        ):
            stamp_posture("AWS", [node], {"ServiceNow": [servicenow_ai()]})
        sent = self.payload(node)
        self.assertNotIn("AI_Governance_Posture", sent)
        self.assertEqual(sent["Dog_Tag_Status"], TAG_MISSING)
        self.assertFalse(any(UNSETTLED_POSTURE_FIELDS in str(value) for value in sent.values()))
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, sent)

        # The next run that works it out sends it again, and empties it as before.
        later = agent()
        stamp_posture("AWS", [later], {"ServiceNow": [servicenow_ai(f"aws|{AGENT_ARN}")]})
        self.assertIsNone(self.payload(later)["AI_Governance_Posture"])

    def test_a_mark_keeps_only_posture_fields(self) -> None:
        names = [*self.FIELDS, "Cost_Center"]
        context = {
            "customFields": [
                {"apiKey": name, "calculated": False, "readOnly": False} for name in names
            ],
            "componentTypes": [{"typeId": "ct-1", "name": "General", "customFields": names}],
            "referenceTypes": [],
        }
        self.mapper.set_workspace_fields(workspace_fields(context), True)
        node = agent()
        stamp_posture("AWS", [node], {"ServiceNow": [servicenow_ai(f"aws|{AGENT_ARN}")]})
        # A mark that reached the mapper some other way: a cost center is no posture.
        node.extra_fields[UNSETTLED_POSTURE_FIELDS] = ["cost_center", "ai_governance_posture"]
        sent = self.payload(node)
        self.assertIsNone(sent["Cost_Center"])
        self.assertNotIn("AI_Governance_Posture", sent)

    def test_a_published_mapping_of_the_mark_publishes_nothing(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {
            **DEFAULT_ATTRIBUTE_REGISTRY,
            UNSETTLED_POSTURE_FIELDS: "Dog_Tag_Status",
        }
        node = agent()
        node.extra_fields[UNSETTLED_POSTURE_FIELDS] = ["ai_governance_posture"]
        mapper = ArdoqModelMapper()
        self.assertNotIn(UNSETTLED_POSTURE_FIELDS, mapper._flat_extras(node))

    def test_an_extra_field_of_the_same_name_wins(self) -> None:
        node = agent(ai_governance_posture="Reviewed by hand", dog_tag_status="Exempt")
        stamp_posture("AWS", [node], {"ServiceNow": [servicenow_ai()]})
        sent = self.payload(node)
        self.assertEqual(sent["AI_Governance_Posture"], "Reviewed by hand")
        self.assertEqual(sent["Dog_Tag_Status"], "Exempt")


class PostureInTheRunTest(ConfigSandbox):
    """The tree runner stamps after the Bronze copy and pushes ServiceNow first."""

    def setUp(self) -> None:
        super().setUp()
        self.aws = TreeStub([agent()], name="AWS", workspace="ws-aws")
        self.servicenow = TreeStub([servicenow_ai()], name="ServiceNow", workspace="ws-sn")
        flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False})
        self.mgr = bare_manager([self.aws, self.servicenow], flags)

    def pushed(self) -> List[List[ResourceNode]]:
        return [
            call.args[0] for call in as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        ]

    def kept(self) -> List[Dict[str, Any]]:
        calls = as_mock(self.mgr.state.store.write_source_raw).call_args_list
        return [record for call in calls for record in call.args[1]]

    def test_servicenow_is_pushed_first_and_the_cloud_tree_is_judged_against_it(self) -> None:
        self.mgr.trees.push_model_trees()
        first, second = self.pushed()
        self.assertEqual([first[0].source, second[0].source], ["ServiceNow", "AWS"])
        self.assertEqual(second[0].extra_fields["ai_governance_posture"], SHADOW_AI_CANDIDATE)

    def test_the_record_kept_for_bronze_carries_no_posture(self) -> None:
        self.mgr.trees.push_model_trees()
        kept = self.kept()
        self.assertEqual(len(kept), 2)
        for record in kept:
            fields: Dict[str, Any] = record.get("extra_fields") or {}
            with self.subTest(record=record.get("id")):
                self.assertFalse({"ai_governance_posture", "dog_tag_status"} & set(fields))

    def test_a_failing_posture_does_not_fail_the_source(self) -> None:
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        with patch.object(posture, "ai_inventory", side_effect=RuntimeError("boom")):
            self.mgr.trees.push_model_trees()
        self.assertEqual(len(self.pushed()), 2)
        self.assertEqual(self.mgr.state.failed_sources, set())


class DriftInTheRunTest(ConfigSandbox):
    """The architecture source's own parsed model reaches the posture step, and its
    runtime-bound element is judged against the cloud tree pushed before it."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARDOQ_REFERENCE_TYPE_CONNECTS = "Connects"
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        manifest = Path(folder.name) / "architecture.json"
        bound = {"provider": "aws", "resourceId": RDS, "properties": {"Engine": "postgres"}}
        manifest.write_text(json.dumps(model(bound)), encoding="utf-8")
        self.architecture = ArchitectureAsCodeConnector(
            str(manifest), "ws-arch", today=date(2026, 12, 5), enforce_risk_policy=False
        )
        aws = TreeStub([rds({"Engine": "mysql"})], name="AWS", workspace="ws-aws")
        flags = FakeFlags(**{FF_FEATURE_MODEL_ALIGNER: False})
        # Listed first, so only the runner's order can put the AWS tree before it.
        self.mgr = bare_manager([self.architecture, aws], flags)

    def test_a_runtime_bound_element_carries_the_drift_the_cloud_tree_gives(self) -> None:
        self.mgr.trees.push_model_trees()
        calls = as_mock(self.mgr.state.ardoq.push_model_tree).call_args_list
        first, second = (call.args[0] for call in calls)
        self.assertEqual(first[0].source, "AWS")
        store = next(node for node in second if node.id == component_node_id("store"))
        self.assertEqual(store.extra_fields["drift_status"], CONFIGURATION_DRIFT)
        self.assertIn(
            "properties.Engine: declared postgres, actual mysql",
            store.extra_fields["drift_summary"],
        )
        environment = next(node for node in second if node.id == component_node_id("prod"))
        self.assertNotIn("drift_status", environment.extra_fields)
        self.assertEqual(self.mgr.state.failed_sources, set())


class ManifestPostureFieldsTest(unittest.TestCase):
    """A manifest cannot declare a field the posture step computes: the posture step
    only fills a field that is absent, so a declared one would stand unchecked."""

    def test_each_computed_field_is_refused_where_a_component_declares_it(self) -> None:
        for name in POSTURE_ATTRIBUTES:
            with self.subTest(field=name):
                document = model({})
                document["components"][1]["fields"] = {"owner": "team-a", name: "in_sync"}
                with self.assertRaisesRegex(
                    ArchitectureManifestError, rf"components\[1\]\.fields sets \['{name}'\]"
                ):
                    validate_manifest_structure(document)

    def test_the_unsettled_mark_is_refused_too(self) -> None:
        document = model({})
        document["components"][1]["fields"] = {UNSETTLED_POSTURE_FIELDS: ["Vendor"]}
        with self.assertRaisesRegex(
            ArchitectureManifestError, rf"sets \['{UNSETTLED_POSTURE_FIELDS}'\]"
        ):
            validate_manifest_structure(document)

    def test_other_declared_fields_still_parse(self) -> None:
        document = model({})
        document["components"][1]["fields"] = {"owner": "team-a"}
        parsed = validate_manifest_structure(document)
        self.assertEqual(parsed.records[1]["fields"]["owner"], "team-a")


if __name__ == "__main__":
    unittest.main()


def asset(**fields: Any) -> ResourceNode:
    node = make_node("servicenow-c1", "web01", depth=2, source="ServiceNow")
    node.resource_type = "cmdb_ci_linux_server"
    node.extra_fields.update(fields)
    return node


class AssetAndExposurePostureTest(unittest.TestCase):
    """The two postures of hardware, software and vulnerability response (ADR 0032)."""

    TODAY = date(2026, 12, 6)

    def test_the_exposure_posture_is_the_first_that_holds(self) -> None:
        for fields, expected in (
            ({"vr_remediation_status": "CLEAN"}, posture.EXPOSURE_CLEAN),
            ({"vr_remediation_status": "WITHIN_TTR"}, posture.MANAGED_WITHIN_SLA),
            ({"vr_remediation_status": "approaching_ttr"}, posture.MANAGED_WITHIN_SLA),
            ({"vr_remediation_status": "DEFERRED"}, posture.DEFERRED_RISK),
            ({"vr_remediation_status": "PAST_DUE_TTR"}, posture.SLA_BREACHED),
            ({"vr_remediation_status": "EXPIRED_DEFERRAL"}, posture.SLA_BREACHED),
            (
                {
                    "vr_remediation_status": "WITHIN_TTR",
                    "vr_critical_vit_count": 2,
                    "end_of_support_date": "2026-12-05",
                },
                posture.CRITICAL_UNPATCHED_EXPOSURE,
            ),
            (
                {
                    "vr_remediation_status": "PAST_DUE_TTR",
                    "vr_critical_vit_count": "1",
                    "end_of_life_date": "2020-01-01 00:00:00",
                },
                posture.CRITICAL_UNPATCHED_EXPOSURE,
            ),
            # Support that ends today has not ended; no critical item is no such exposure.
            (
                {
                    "vr_remediation_status": "PAST_DUE_TTR",
                    "vr_critical_vit_count": 1,
                    "end_of_support_date": "2026-12-06",
                },
                posture.SLA_BREACHED,
            ),
            (
                {
                    "vr_remediation_status": "DEFERRED",
                    "vr_critical_vit_count": 0,
                    "end_of_life_date": "2020-01-01",
                },
                posture.DEFERRED_RISK,
            ),
        ):
            with self.subTest(fields=fields):
                self.assertEqual(posture.vr_exposure_posture(asset(**fields), self.TODAY), expected)

    def test_a_node_with_no_or_an_unknown_status_has_no_exposure_posture(self) -> None:
        for fields in ({}, {"vr_remediation_status": "SOMETHING"}, {"vr_critical_vit_count": 3}):
            self.assertIsNone(posture.vr_exposure_posture(asset(**fields), self.TODAY))

    def test_the_life_cycle_posture_is_the_first_that_holds(self) -> None:
        for fields, expected in (
            ({"end_of_support_date": "2027-06-05"}, posture.SUPPORTED),
            ({"end_of_life_date": "2030-01-01"}, posture.SUPPORTED),
            ({"end_of_support_date": "2027-06-04"}, posture.APPROACHING_END_OF_SUPPORT),
            ({"end_of_support_date": "2026-12-06"}, posture.APPROACHING_END_OF_SUPPORT),
            ({"end_of_support_date": "2026-12-05"}, posture.PAST_END_OF_SUPPORT),
            (
                {"end_of_support_date": "2026-01-01", "end_of_life_date": "2026-12-05"},
                posture.PAST_END_OF_LIFE,
            ),
            (
                {"end_of_life_date": "2020-01-01", "asset_lifecycle_state": "DISPOSED"},
                posture.LIFECYCLE_DISPOSED,
            ),
            (
                {"end_of_support_date": "2030-01-01", "asset_lifecycle_state": "retired"},
                posture.LIFECYCLE_DISPOSED,
            ),
        ):
            with self.subTest(fields=fields):
                self.assertEqual(posture.lifecycle_posture(asset(**fields), self.TODAY), expected)

    def test_a_node_with_no_support_date_has_no_life_cycle_posture(self) -> None:
        for fields in (
            {},
            {"asset_lifecycle_state": "DISPOSED"},
            {"end_of_support_date": "soon"},
            {"end_of_life_date": 20260101},
            {"warranty_expiration_date": "2020-01-01"},
        ):
            self.assertIsNone(posture.lifecycle_posture(asset(**fields), self.TODAY))

    def test_the_postures_are_the_five_of_each(self) -> None:
        self.assertEqual(
            posture.VR_EXPOSURE_POSTURES,
            (
                "Clean",
                "Managed Within SLA",
                "SLA Breached",
                "Deferred Risk",
                "Critical Unpatched Exposure",
            ),
        )
        self.assertEqual(
            posture.LIFECYCLE_POSTURES,
            (
                "Supported",
                "Approaching End of Support",
                "Past End of Support",
                "Past End of Life",
                "Disposed",
            ),
        )

    def test_a_second_run_stamps_the_same_values_and_keeps_a_set_one(self) -> None:
        def stamped() -> List[Dict[str, Any]]:
            nodes = [
                asset(vr_remediation_status="PAST_DUE_TTR", end_of_support_date="2020-01-01"),
                asset(vr_remediation_status="CLEAN"),
                asset(end_of_life_date="2020-01-01", lifecycle_posture="Set by hand"),
                asset(),
            ]
            stamp_posture("ServiceNow", nodes, {})
            return [dict(node.extra_fields) for node in nodes]

        first = stamped()
        self.assertEqual(first, stamped())
        self.assertEqual(first[0]["vr_exposure_posture"], "SLA Breached")
        self.assertEqual(first[0]["lifecycle_posture"], "Past End of Support")
        self.assertEqual(first[1]["vr_exposure_posture"], "Clean")
        self.assertNotIn("lifecycle_posture", first[1])
        self.assertEqual(first[2]["lifecycle_posture"], "Set by hand")
        self.assertNotIn("vr_exposure_posture", first[3])
        self.assertNotIn("lifecycle_posture", first[3])
