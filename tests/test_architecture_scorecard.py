"""The architecture scorecard (ADR 0050): the rule file and what it refuses, each
condition, the packaged rules judged on what the connectors really write, a
score that is never built on missing data, the tree and its fields, the
connector, the run that scores last or not at all, what a deployment with the
scorecards off is asked for, and the rows of the Unity Catalog read model."""

import dataclasses
import json
import logging
import unittest
from datetime import date
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, Union, cast
from unittest.mock import MagicMock, patch

from _catalog_doubles import scripted
from _testsupport import ConfigSandbox, FakeFlags, as_mock, every_gated_flag_on, make_node
from test_manager import TreeStub, bare_manager

from ardoq_sync.architecture import (
    ardoq_use_cases,
    scorecard,
    scorecard_fields,
    scorecard_use_cases,
)
from ardoq_sync.architecture.ardoq_blueprint import build_blueprint
from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    EMPTY_LIBRARY,
    CapabilityLibrary,
    load_library,
)
from ardoq_sync.architecture.scorecard import (
    PACKAGE_VOCABULARY,
    Rule,
    RuleBook,
    ScorecardRuleError,
    Vocabulary,
    load_rule_book,
    packaged_rule_book,
    score_application,
    scorecards,
)
from ardoq_sync.architecture.scorecard_fields import (
    ALL_ATTRIBUTES,
    FIELD_TYPES,
    NIST_OBJECTIVES,
    NIST_TECHNIQUES,
    OBJECTIVE_FIELDS,
    PILLAR_FIELDS,
    READ_MODEL_COLUMN_COMMENTS,
    READ_MODEL_FINDING_COLUMNS,
    READ_MODEL_SCORECARD_COLUMNS,
    TECHNIQUE_OBJECTIVES,
    WAF_PILLARS,
    ardoq_field,
)
from ardoq_sync.architecture.technology_products import NAMED_PRODUCTS
from ardoq_sync.canonical.site_rotation_views import COMPLIANCE_STATUSES
from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement, architecture_scorecard, github
from ardoq_sync.connectors import terraform_governance as governance
from ardoq_sync.connectors.architecture_scorecard import (
    ArchitectureScorecardConnector,
    described_by,
    read_model_rows,
    scorecard_tree,
    unsettled_inputs,
)
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.servicenow_records import finops_rollup
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE
from ardoq_sync.data_architecture import model as data_model
from ardoq_sync.default_registries import (
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    PRODUCT_SCORECARD,
    ROTATION_POSTURE,
    UNSETTLED_POSTURE_FIELDS,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import run_started_at
from ardoq_sync.registries import RegistryManager
from ardoq_sync.security_findings import catalog as findings_catalog
from ardoq_sync.security_findings import model as findings_model
from ardoq_sync.security_findings.attach import FindingsReader, with_findings
from ardoq_sync.security_findings.readers import FindingsNotEnabled, FindingsUnavailable
from ardoq_sync.store import read_model_tables
from ardoq_sync.store.read_model_tables import TABLE_SCORECARD_FINDINGS, TABLE_SCORECARDS, TABLES
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync import posture, terraform_links
from ardoq_sync.sync.ardoq_readiness import products_switched_on
from ardoq_sync.sync.gated_defaults import ardoq_settings
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.rotation_posture import IN_ROTATION_SCOPE, RotationPosture, summary_of
from ardoq_sync.utils.dog_tag import DOG_TAG_FIELDS
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_ARCHITECTURE_SCORECARD,
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
)

APP = "APM10001"
LIBRARY_PATH = Path(__file__).parent.parent / "examples" / "product-reference-architectures"
# The names a test's own rules may use beside the package's.
WORDS = Vocabulary(
    PACKAGE_VOCABULARY.fields | {"f", "other", "absent"},
    PACKAGE_VOCABULARY.sources,
    PACKAGE_VOCABULARY.resource_types,
)


def rule(**changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "id": "REL-05",
        "title": "Workload runs at least two replicas",
        "wafPillar": "Reliability",
        "nistTechnique": "Redundancy",
        "nistObjectives": ["Continue"],
        "field": "replicas",
        "condition": {"atLeast": 2},
        "weight": 3,
        "remediation": "Run two or more replicas.",
    }
    held.update(changes)
    return {key: value for key, value in held.items() if value is not ...}


def document(*rules: Dict[str, Any], **top: Any) -> str:
    return json.dumps({"schemaVersion": 1, "rules": list(rules or (rule(),)), **top})


def book(*rules: Dict[str, Any]) -> RuleBook:
    return load_rule_book(document(*rules), WORDS)


def resource(
    name: str = "vm-1",
    source: str = "Azure",
    resource_type: str = "microsoft.compute/virtualmachines",
    application: Optional[str] = APP,
    **fields: Any,
) -> ResourceNode:
    extra: Dict[str, Any] = dict(fields)
    if application:
        extra["dog_tag_apm"] = application
    return make_node(
        f"{source}#{name}",
        name,
        depth=2,
        source=source,
        resource_type=resource_type,
        extra_fields=extra,
    )


def verdict(condition: Dict[str, Any], value: Any, **more: Any) -> Optional[bool]:
    only = book(rule(field="f", condition=condition, **more)).rules[0]
    return only.judge(resource(f=value, other=5))


def cloud_finding(severity: str, name: str = "f") -> findings_model.Finding:
    return findings_model.Finding(name, ("arn",), f"Finding {name}", severity, "", "", "", "")


def cloud_finding_fields(*severities: str) -> Dict[str, Any]:
    """What the findings step writes on a resource with open findings of
    ``severities``, read whole (ADR 0048)."""
    node = make_node("r", "r", 2, "AWS", resource_type="t")
    held = [cloud_finding(severity, str(n)) for n, severity in enumerate(severities)]
    findings_model._stamp_resource(node, held, "Security Hub", date(2026, 12, 19))
    return dict(node.extra_fields)


def packaged(rule_id: str) -> Rule:
    return next(held for held in packaged_rule_book().rules if held.id == rule_id)


def library() -> CapabilityLibrary:
    return load_library(str(LIBRARY_PATH))


# What SP 800-160 Vol. 2 Rev. 1 publishes: the objectives of its Table 3, and
# for each technique of its Table D-2 the objectives Table D-13 marks for it.
PUBLISHED_OBJECTIVES = (
    "Prevent or Avoid",
    "Prepare",
    "Continue",
    "Constrain",
    "Reconstitute",
    "Understand",
    "Transform",
    "Re-Architect",
)
PUBLISHED_TECHNIQUES: Mapping[str, str] = {
    "Adaptive Response": "Prevent or Avoid, Prepare, Continue, Constrain, Reconstitute, Understand",
    "Analytic Monitoring": "Continue, Constrain, Reconstitute, Understand",
    "Contextual Awareness": "Prepare, Continue, Reconstitute, Understand",
    "Coordinated Protection": (
        "Prevent or Avoid, Prepare, Continue, Reconstitute, Understand, Transform, Re-Architect"
    ),
    "Deception": "Prevent or Avoid, Understand",
    "Diversity": "Prevent or Avoid, Prepare, Continue, Constrain, Re-Architect",
    "Dynamic Positioning": "Prevent or Avoid, Continue, Constrain, Reconstitute, Understand",
    "Non-Persistence": "Prevent or Avoid, Constrain, Transform, Re-Architect",
    "Privilege Restriction": "Prevent or Avoid, Constrain, Reconstitute",
    "Realignment": "Prevent or Avoid, Transform, Re-Architect",
    "Redundancy": "Prevent or Avoid, Prepare, Continue, Reconstitute, Transform, Re-Architect",
    "Segmentation": "Prevent or Avoid, Constrain, Reconstitute, Re-Architect",
    "Substantiated Integrity": "Continue, Constrain, Reconstitute, Understand",
    "Unpredictability": "Prevent or Avoid, Constrain",
}
# The values each field a packaged rule reads can hold, as its writer names them.
FIELD_VALUES: Mapping[str, Sequence[str]] = {
    "rotation_compliance_status": COMPLIANCE_STATUSES,
    "vr_exposure_posture": posture.VR_EXPOSURE_POSTURES,
    "lifecycle_posture": posture.LIFECYCLE_POSTURES,
    "dependabot_highest_severity": github._SEVERITY_ORDER,
    "security_highest_severity": (*findings_catalog.SEVERITIES, findings_catalog.NO_FINDINGS),
    "managed_by_code": (
        terraform_links.MANAGED,
        terraform_links.NOT_MANAGED,
        terraform_links.UNKNOWN,
    ),
    "terraform_drift_status": (governance.DRIFTED, governance.IN_SYNC, governance.NOT_ASSESSED),
    "terraform_module_status": (
        governance.CURRENT,
        governance.BEHIND,
        governance.NO_MODULES,
        governance.NOT_REPORTED,
    ),
    "drift_status": posture.DRIFT_STATUSES,
    "data_classification_level": (*data_model.LEVELS, data_model.NOT_CLASSIFIED),
}


class TestRuleFile(unittest.TestCase):
    def test_the_packaged_file_names_every_pillar_and_only_known_terms(self) -> None:
        packaged_rules = packaged_rule_book().rules
        self.assertEqual({r.pillar for r in packaged_rules}, set(WAF_PILLARS))
        for held in packaged_rules:
            with self.subTest(rule=held.id):
                self.assertIn(held.technique, ("", *NIST_TECHNIQUES))
                self.assertLessEqual(set(held.objectives), set(NIST_OBJECTIVES))
                self.assertTrue(held.remediation)
        # The rules read each cloud and VMware where the field exists.
        typed = {name for r in packaged_rules for name in r.resource_types}
        self.assertTrue({"aws-s3-bucket", "vmwarecluster"} <= typed)
        self.assertIn("microsoft.storage/storageaccounts", typed)
        self.assertTrue(any(not r.resource_types and not r.sources for r in packaged_rules))

    def test_the_framework_terms_are_the_published_ones(self) -> None:
        self.assertEqual(
            WAF_PILLARS,
            (
                "Reliability",
                "Security",
                "Cost Optimization",
                "Operational Excellence",
                "Performance Efficiency",
            ),
        )
        # By name, not by count: a list of eight wrong names is not the list.
        self.assertEqual(NIST_OBJECTIVES, PUBLISHED_OBJECTIVES)
        self.assertEqual(NIST_TECHNIQUES, tuple(PUBLISHED_TECHNIQUES))
        self.assertEqual(
            {name: ", ".join(held) for name, held in TECHNIQUE_OBJECTIVES.items()},
            dict(PUBLISHED_TECHNIQUES),
        )
        self.assertEqual(tuple(PILLAR_FIELDS), WAF_PILLARS)
        self.assertEqual(tuple(OBJECTIVE_FIELDS), NIST_OBJECTIVES)

    def test_a_rule_pairs_a_technique_only_with_the_objectives_published_for_it(self) -> None:
        for held in packaged_rule_book().rules:
            if held.technique:
                with self.subTest(rule=held.id):
                    self.assertLessEqual(
                        set(held.objectives), set(TECHNIQUE_OBJECTIVES[held.technique])
                    )
        # Dynamic Positioning is not given as a way to Prepare.
        with self.assertRaisesRegex(ScorecardRuleError, "Dynamic Positioning"):
            book(rule(nistTechnique="Dynamic Positioning", nistObjectives=["Prepare"]))

    def test_a_malformed_rule_is_refused(self) -> None:
        cases: Dict[str, Dict[str, Any]] = {
            "unknown key": rule(severity="high"),
            "no id": rule(id=...),
            "long id": rule(id="x" * 33),
            "unknown pillar": rule(wafPillar="Sustainability"),
            "unknown technique": rule(nistTechnique="Resilience"),
            "unknown objective": rule(nistObjectives=["Survive"]),
            "technique without objectives": rule(nistObjectives=...),
            "objectives not a list": rule(nistObjectives="Continue"),
            "objective not text": rule(nistObjectives=[1]),
            "blank": rule(blank="skip"),
            "blank on a capability": rule(
                field="product_capabilities", condition={"capability": "versioning"}, blank="fail"
            ),
            "weight zero": rule(weight=0),
            "weight true": rule(weight=True),
            "weight high": rule(weight=11),
            "no condition": rule(condition=...),
            "two checks": rule(condition={"equals": 1, "atLeast": 1}),
            "unknown check": rule(condition={"matches": ".*"}),
            "a check that was withdrawn": rule(condition={"countAtLeast": 2}),
            "empty in": rule(condition={"in": []}),
            "limit as text": rule(condition={"atLeast": "2"}),
            "field not named": rule(condition={"atMostField": ""}),
            "capability not named": rule(condition={"capability": " "}),
            "capability on another field": rule(condition={"capability": "versioning"}),
            "equals a list": rule(condition={"equals": ["a"]}),
            "no remediation": rule(remediation=" "),
            "no field": rule(field=...),
            "no title": rule(title=...),
            "separator on another check": rule(separator=","),
            "separator of two characters": rule(condition={"distinctAtLeast": 2}, separator=", "),
            "separator not text": rule(condition={"distinctAtLeast": 2}, separator=1),
            "requires not an object": rule(requires=["in_rotation_scope"]),
            "requires nothing": rule(requires={}),
            "requires a list": rule(requires={"in_rotation_scope": [True]}),
            "requires an empty value": rule(requires={"in_rotation_scope": ""}),
            "requires an unnamed field": rule(requires={" ": True}),
            "a pass requires nothing": rule(passRequires={}),
            "a pass requires a list": rule(passRequires={"f": [0]}),
            "a pass requires an empty value": rule(passRequires={"f": ""}),
            "a field required twice": rule(requires={"f": 1}, passRequires={"f": 0}),
            "a pass required of a count over resources": rule(
                field="f", condition={"distinctAtLeast": 2}, passRequires={"other": 0}
            ),
        }
        for label, entry in cases.items():
            with self.subTest(label), self.assertRaises(ScorecardRuleError):
                book(entry)
        with self.assertRaisesRegex(ScorecardRuleError, "must be an object"):
            load_rule_book(json.dumps({"schemaVersion": 1, "rules": ["REL-01"]}), WORDS)

    def test_a_rule_that_would_apply_to_everything_by_mistake_is_refused(self) -> None:
        # Left out, a rule is for every resource; written, appliesTo must narrow it.
        narrowing: Dict[str, Any] = {
            "a list": ["Azure"],
            "an empty list": [],
            "a text": "AWS",
            "zero": 0,
            "nothing": None,
            "an empty object": {},
            "an unknown key": {"regions": ["eastus"]},
            "no source": {"sources": []},
            "no type": {"resourceTypes": []},
            "sources not a list": {"sources": "AWS"},
        }
        for label, applies in narrowing.items():
            with self.subTest(label), self.assertRaises(ScorecardRuleError):
                book(rule(appliesTo=applies))
        self.assertEqual(book(rule()).rules[0].sources, frozenset())

    def test_a_count_is_a_whole_number_of_at_least_one(self) -> None:
        for count in (0, -3, 2.9, True, "2", None, scorecard.MAX_DISTINCT + 1):
            with self.subTest(count=count), self.assertRaises(ScorecardRuleError):
                book(rule(condition={"distinctAtLeast": count}))
        self.assertEqual(book(rule(condition={"distinctAtLeast": 1})).rules[0].expected, 1)

    def test_a_rule_names_only_what_something_writes(self) -> None:
        cases = {
            "field": rule(field="no_such_field"),
            "field compared with": rule(condition={"atMostField": "no_such_field"}),
            "required field": rule(requires={"no_such_field": True}),
            "field a pass requires": rule(passRequires={"no_such_field": 0}),
            "source": rule(appliesTo={"sources": ["Azur"]}),
            "resource type": rule(appliesTo={"resourceTypes": ["AWS-S3-Buckett"]}),
        }
        for label, entry in cases.items():
            with self.subTest(label), self.assertRaisesRegex(ScorecardRuleError, "no|there is"):
                book(entry)
        # Without a vocabulary of its own a file is held to the package's.
        with self.assertRaisesRegex(ScorecardRuleError, "no source writes a field named f"):
            load_rule_book(document(rule(field="f")))
        # A registry entry of the operator's adds a name a rule may use.
        words = Vocabulary.of({"custom_field": "Custom_Field"}, {"Custom_CustomThing_2": "Thing"})
        only = load_rule_book(
            document(
                rule(
                    field="custom_field",
                    appliesTo={"sources": ["Custom"], "resourceTypes": ["CustomThing"]},
                )
            ),
            words,
        ).rules[0]
        self.assertEqual((only.field, only.resource_types), ("custom_field", {"customthing"}))

    def test_a_file_is_whole_or_it_is_refused(self) -> None:
        cases = {
            "not JSON": "{",
            "a list": "[]",
            "another version": json.dumps({"schemaVersion": 2, "rules": [rule()]}),
            "a version that is true": json.dumps({"schemaVersion": True, "rules": [rule()]}),
            "a version that is a fraction": json.dumps({"schemaVersion": 1.0, "rules": [rule()]}),
            "no version": json.dumps({"rules": [rule()]}),
            "no rules": json.dumps({"schemaVersion": 1, "rules": []}),
            "rules not a list": json.dumps({"schemaVersion": 1, "rules": {}}),
            "an unknown key": document(rule(), rulez=[rule()]),
        }
        for label, text in cases.items():
            with self.subTest(label), self.assertRaises(ScorecardRuleError):
                load_rule_book(text, WORDS)
        with self.assertRaisesRegex(ScorecardRuleError, "twice"):
            book(rule(), rule())
        # A finding's ID is the rule's in lower case: two that differ only in
        # case would be one finding.
        with self.assertRaisesRegex(ScorecardRuleError, "rel-05 is in the file twice"):
            book(rule(), rule(id="rel-05"))
        with (
            patch.object(scorecard, "MAX_FILE_BYTES", 10),
            self.assertRaisesRegex(ScorecardRuleError, "larger"),
        ):
            book()

    def test_a_key_given_twice_is_refused_not_overwritten(self) -> None:
        text = document(rule(weight=1)).replace('"weight": 1', '"weight": 1, "weight": 9')
        with self.assertRaisesRegex(ScorecardRuleError, "the key weight twice"):
            load_rule_book(text, WORDS)
        twice = '{"schemaVersion": 1, "schemaVersion": 1, "rules": []}'
        with self.assertRaisesRegex(ScorecardRuleError, "the key schemaVersion twice"):
            load_rule_book(twice, WORDS)

    def test_a_rule_needs_no_cyber_resiliency_mapping(self) -> None:
        only = book(rule(nistTechnique=..., nistObjectives=..., weight=...)).rules[0]
        self.assertEqual((only.technique, only.objectives, only.weight), ("", (), 1))


class TestPackagedRulesReadWhatIsWritten(unittest.TestCase):
    """Every packaged rule names a field, a type and values something writes."""

    def test_every_field_is_registered_or_written_without_a_field_of_ardoqs(self) -> None:
        for held in packaged_rule_book().rules:
            names = [held.field, *(name for name, _ in (*held.requires, *held.pass_requires))]
            if held.condition == scorecard.AT_MOST_FIELD:
                names.append(str(held.expected))
            for name in names:
                with self.subTest(rule=held.id, field=name):
                    self.assertTrue(
                        name in DEFAULT_ATTRIBUTE_REGISTRY or name in scorecard.UNMAPPED_FIELDS
                    )
        # The two that have no field of Ardoq's are written where the engine says.
        kubernetes = Path(scorecard.__file__).parents[1] / "connectors" / "kubernetes.py"
        self.assertIn('"replicas": ', kubernetes.read_text(encoding="utf-8"))
        self.assertIn(IN_ROTATION_SCOPE, scorecard.UNMAPPED_FIELDS)
        self.assertEqual(scorecard.UNMAPPED_FIELDS & set(DEFAULT_ATTRIBUTE_REGISTRY), set())

    def test_every_source_and_resource_type_is_one_a_connector_gives(self) -> None:
        registered = {
            key.split("_", 1)[1].rsplit("_", 1)[0].lower(): key.split("_", 1)[0]
            for key in DEFAULT_TYPE_REGISTRY
        }
        classified = {name: source for source, name in NAMED_PRODUCTS}
        for held in packaged_rule_book().rules:
            for name in held.resource_types:
                with self.subTest(rule=held.id, resource_type=name):
                    self.assertTrue(name in registered or name in classified)
            for source in held.sources:
                with self.subTest(rule=held.id, source=source):
                    self.assertIn(source, {*registered.values(), *classified.values()})

    def test_every_expected_value_is_one_the_field_can_hold(self) -> None:
        described = {
            capability.capability_id
            for product in library().products.values()
            for capability in product.capabilities
        }
        for held in packaged_rule_book().rules:
            with self.subTest(rule=held.id):
                if held.condition == scorecard.CAPABILITY:
                    self.assertIn(held.expected, described)
                    continue
                if held.condition in (scorecard.EQUALS, scorecard.NOT_EQUALS):
                    expected = [str(held.expected)]
                elif held.condition in (scorecard.IN, scorecard.NOT_IN):
                    expected = [str(value) for value in cast(List[object], held.expected)]
                else:
                    self.assertNotIn(held.field, FIELD_VALUES)
                    continue
                known = {value.lower() for value in FIELD_VALUES[held.field]}
                self.assertLessEqual({value.lower() for value in expected}, known)
                self.assertLessEqual(held.not_assessed, known)

    def test_every_required_value_is_of_the_type_its_writer_stamps(self) -> None:
        # A requirement is met only by a value of the same type, so each is
        # checked against what its writer gives for what its source sends: the
        # SQL warehouse sends a BOOLEAN as text, and a rule that asks for true
        # would otherwise never be judged.
        _, in_scope = summary_of([APP, "eastus", None, None, "OVERDUE", "400", "true"])
        _, out_of_scope = summary_of([APP, "eastus", None, None, "OVERDUE", "400", "false"])
        running = active_placement.aws(
            {"AvailabilityZone": "us-east-1a", "State": {"Name": "running"}}, "us-east-1"
        )
        stopped = active_placement.aws(
            {"AvailabilityZone": "us-east-1a", "State": {"Name": "stopped"}}, "us-east-1"
        )
        clean = cloud_finding_fields()
        stamped: Dict[str, List[object]] = {
            IN_ROTATION_SCOPE: [in_scope[IN_ROTATION_SCOPE], out_of_scope[IN_ROTATION_SCOPE]],
            "active_state": [running["active_state"], stopped["active_state"]],
            "security_findings_status": [
                clean["security_findings_status"],
                findings_catalog.NOT_REPORTED,
            ],
            "security_findings_unknown": [
                clean["security_findings_unknown"],
                cloud_finding_fields("Unknown")["security_findings_unknown"],
            ],
        }
        seen: Set[str] = set()
        for held in packaged_rule_book().rules:
            for name, wanted in (*held.requires, *held.pass_requires):
                seen.add(name)
                with self.subTest(rule=held.id, requires=name):
                    self.assertIn(name, stamped)
                    self.assertEqual({type(value) for value in stamped[name]}, {type(wanted)})
                    self.assertIn(wanted, stamped[name])
                    # And the rule reads a resource that carries the stamped value.
                    carried: Dict[str, Any] = {
                        held.field: "",
                        **dict(held.requires),
                        **dict(held.pass_requires),
                    }
                    carried[name] = stamped[name][0]
                    node = resource(
                        "n",
                        next(iter(held.sources), "Azure"),
                        next(iter(held.resource_types), "t"),
                        **carried,
                    )
                    self.assertTrue(held.reads(node))
        self.assertEqual(seen, set(stamped))

    def test_no_rule_reads_a_field_that_every_scored_resource_passes(self) -> None:
        # Only a tagged resource is scored, so its tag is valid by construction:
        # a rule on the tag would be a pass given to every application.
        fields = {held.field for held in packaged_rule_book().rules}
        self.assertEqual(fields & {*DOG_TAG_FIELDS, "dog_tag_status"}, set())
        self.assertEqual(len(packaged_rule_book().rules), 26)


class TestConditions(unittest.TestCase):
    def test_each_condition_judges_a_value(self) -> None:
        cases: List[Tuple[Dict[str, Any], Any, Optional[bool]]] = [
            ({"equals": "Valid"}, " valid ", True),
            ({"equals": "Valid"}, "Missing", False),
            ({"equals": True}, True, True),
            ({"equals": 1}, True, False),
            ({"notEquals": "critical"}, "low", True),
            ({"notEquals": "critical"}, "Critical", False),
            ({"in": ["Clean", "Managed Within SLA"]}, "clean", True),
            ({"in": ["Clean"]}, "Exposed", False),
            ({"notIn": ["critical", "high"]}, "medium", True),
            ({"notIn": ["critical", "high"]}, "HIGH", False),
            ({"contains": "versioning"}, ["lifecycle", "Versioning"], True),
            ({"contains": "versioning"}, ["lifecycle"], False),
            # A text is one value: a name may hold a comma.
            ({"contains": "versioning"}, "lifecycle, versioning", False),
            ({"contains": 3}, 3, True),
            ({"atLeast": 2}, "3", True),
            ({"atLeast": 2}, 1, False),
            ({"atMost": 2.5}, 2, True),
            ({"atMost": 2}, 3, False),
            ({"atMostField": "other"}, 5, True),
            ({"atMostField": "other"}, 6, False),
        ]
        for condition, value, expected in cases:
            with self.subTest(condition=condition, value=value):
                self.assertIs(verdict(condition, value), expected)

    def test_a_number_that_is_missing_is_not_assessed(self) -> None:
        # Neither a pass nor a failure: nothing was compared.
        for condition, value in (
            ({"atLeast": 2}, "many"),
            ({"atLeast": 2}, True),
            ({"atLeast": 2}, [3]),
            ({"atMost": 2}, "n/a"),
            ({"atMostField": "absent"}, 1),
            ({"atMostField": "other"}, "n/a"),
        ):
            with self.subTest(condition=condition, value=value):
                self.assertIsNone(verdict(condition, value))
        only = book(rule(field="f", condition={"atMostField": "other"})).rules[0]
        self.assertIsNone(only.judge(resource(f=1, other="unknown")))
        self.assertIsNone(only.judge(resource(f=1, other=None)))

    def test_a_field_that_was_never_written_is_not_assessed(self) -> None:
        absent = resource()
        for blank in (..., "pass", "fail"):
            only = book(rule(field="f", condition={"notIn": ["high"]}, blank=blank)).rules[0]
            with self.subTest(blank=blank):
                # blank speaks of a field that is there and empty, never of one
                # that is not there: what was not read is not a pass.
                self.assertIsNone(only.judge(absent))
                self.assertIsNone(only.judge(resource(f=None)))
        self.assertIsNone(verdict({"equals": "x"}, ""))
        self.assertIsNone(verdict({"equals": "x"}, []))
        self.assertIsNone(verdict({"equals": "x"}, " Unknown", notAssessedValues=["unknown"]))

    def test_an_empty_field_is_judged_as_the_rule_says(self) -> None:
        empty: Tuple[Any, ...] = ("", "  ", [])
        for value in empty:
            with self.subTest(value=value):
                self.assertIs(verdict({"notIn": ["high"]}, value, blank="pass"), True)
                self.assertIs(verdict({"equals": "x"}, value, blank="fail"), False)

    def test_a_rule_reads_only_what_it_applies_to(self) -> None:
        only = book(rule(appliesTo={"sources": ["AWS"], "resourceTypes": ["AWS-S3-Bucket"]})).rules[
            0
        ]
        self.assertIs(only.judge(resource("b", "AWS", "aws-s3-bucket", replicas=2)), True)
        self.assertIsNone(only.judge(resource("b", "Azure", "AWS-S3-Bucket", replicas=2)))
        self.assertIsNone(only.judge(resource("q", "AWS", "AWS-SQS-Queue", replicas=2)))

    def test_a_rule_judges_only_a_resource_that_carries_what_it_requires(self) -> None:
        only = book(rule(requires={"f": True, "other": "yes"})).rules[0]
        self.assertIs(only.judge(resource(replicas=1, f=True, other=" YES ")), False)
        lacking: Dict[str, Dict[str, Any]] = {
            "one is absent": {"f": True},
            "one differs": {"f": False, "other": "yes"},
            "true is not one": {"f": 1, "other": "yes"},
        }
        for label, fields in lacking.items():
            with self.subTest(label):
                self.assertIsNone(only.judge(resource(replicas=1, **fields)))

    def test_a_failure_stands_without_what_only_a_pass_requires(self) -> None:
        # What is known to be wrong is not undone by what is not known.
        only = book(rule(passRequires={"f": 0, "other": "yes"})).rules[0]
        self.assertEqual(only.pass_requires, (("f", 0), ("other", "yes")))
        self.assertLessEqual({"f", "other"}, only.fields_read)
        self.assertIs(only.judge(resource(replicas=3, f=0, other="Yes")), True)
        self.assertIs(only.judge(resource(replicas=1, f=0, other="yes")), False)
        lacking: Dict[str, Dict[str, Any]] = {
            "differs": {"f": 2, "other": "yes"},
            "absent": {"other": "yes"},
        }
        for label, fields in lacking.items():
            with self.subTest(label):
                self.assertIsNone(only.judge(resource(replicas=3, **fields)))
                self.assertIs(only.judge(resource(replicas=1, **fields)), False)
        # A blank that passes is a pass like any other.
        on_blank = {"field": "other", "condition": {"equals": "x"}, "passRequires": {"f": 0}}
        passing = book(rule(blank="pass", **on_blank)).rules[0]
        self.assertIs(passing.judge(resource(other="", f=0)), True)
        self.assertIsNone(passing.judge(resource(other="", f=1)))
        failing = book(rule(blank="fail", **on_blank)).rules[0]
        self.assertIs(failing.judge(resource(other="", f=1)), False)


class TestZones(unittest.TestCase):
    """REL-01: each kind of an application's running zonal resources, in more
    than one zone."""

    def placed(
        self, source: str, name: str, placement: Mapping[str, str], kind: str = "t"
    ) -> ResourceNode:
        return resource(name, source, kind, **placement)

    def cloud(
        self, zone: str, name: str = "vm", kind: str = "t", state: str = "running"
    ) -> ResourceNode:
        read = active_placement.aws({"AvailabilityZone": zone, "State": {"Name": state}}, "r")
        return self.placed("AWS", name, read, kind)

    def azure(self, zones: Sequence[str], power: str, name: str, kind: str = "vm") -> ResourceNode:
        leaves = {"extended.instanceView.powerState.code": f"PowerState/{power}"}
        read = active_placement.azure(
            {"location": "eastus", "zones": list(zones), active_placement.LEAVES: leaves}
        )
        return self.placed("Azure", name, read, kind)

    def test_only_a_source_whose_unit_is_a_zone_is_read(self) -> None:
        zones = packaged("REL-01")
        self.assertEqual(zones.sources, {"AWS", "Azure", "GCP", "OCI"})
        unit = active_placement.vmware_unit
        not_zones = {
            "VMware": active_placement.vmware("ACTIVE", "DC1", unit("Prod", "esx01", "host-1")),
            # A cluster's name may hold a comma; it is not two zones.
            "VMware ": active_placement.vmware(
                "ACTIVE", "DC1", unit("Prod, East", "esx01", "host-1")
            ),
            "Ansible": active_placement.ansible(
                {"enabled": True}, {"site": "DC1"}, "app01.example.test", "SN1"
            ),
            "ServiceNow": active_placement.servicenow("1", "Operational", (), "DC1", "Rack 12"),
            "Kubernetes": active_placement.site_and_unit("eastus", "aks-prod"),
        }
        for source, placement in not_zones.items():
            with self.subTest(source=source):
                self.assertTrue(placement["hosting_unit"])
                node = self.placed(source.strip(), "x", placement)
                self.assertIsNone(zones.judge(node))
                card = score_application(packaged_rule_book(), APP, [node, node])
                self.assertIsNone(card.pillar_score("Reliability"))

    def test_the_zones_are_counted_over_the_application_not_on_each_resource(self) -> None:
        rules = RuleBook((packaged("REL-01"),))
        two = score_application(
            rules, APP, [self.cloud("us-east-1a", "a"), self.cloud("us-east-1b", "b")]
        )
        self.assertEqual((two.waf_score, len(two.failed)), (100, 0))
        self.assertEqual((two.results[0].assessed, two.results[0].passed), (2, 2))
        one = score_application(
            rules, APP, [self.cloud("us-east-1a", "a"), self.cloud("US-EAST-1A", "b")]
        )
        self.assertEqual(one.waf_score, 0)
        self.assertEqual(one.failed[0].failing, ("a", "b"))
        self.assertEqual((one.failed[0].assessed, one.failed[0].passed), (2, 0))

    def test_a_zone_nothing_runs_in_is_not_counted(self) -> None:
        # A running machine in one zone and a deallocated one in another: the
        # application runs in one zone.
        rules = RuleBook((packaged("REL-01"),))
        running = self.azure(["1"], "running", "vm-1")
        stopped = self.azure(["2"], "deallocated", "vm-2")
        self.assertEqual(running.extra_fields["active_state"], "ACTIVE")
        self.assertEqual(stopped.extra_fields["active_state"], "STOPPED")
        self.assertEqual(stopped.extra_fields["hosting_unit"], "eastus-2")
        card = score_application(rules, APP, [running, stopped])
        self.assertEqual(card.waf_score, 0)
        self.assertEqual((card.failed[0].assessed, card.failed[0].failing), (1, ("vm-1",)))
        # Nor is one whose state could not be read: it is not known to run.
        unknown = self.placed(
            "AWS", "x", active_placement.aws({"AvailabilityZone": "us-east-1a"}, "r")
        )
        self.assertEqual(unknown.extra_fields["active_state"], "UNKNOWN")
        self.assertIsNone(score_application(rules, APP, [unknown, stopped]).waf_score)
        both = score_application(rules, APP, [running, self.azure(["2"], "running", "vm-2")])
        self.assertEqual(both.waf_score, 100)

    def test_each_kind_of_resource_spans_the_zones_itself(self) -> None:
        # A database in one zone is not made redundant by a scale set in two.
        rules = RuleBook((packaged("REL-01"),))
        self.assertEqual(packaged("REL-01").within, "resourceType")
        database = self.cloud("us-east-1a", "db", kind="AWS-RDS-Instance", state="available")
        group = self.placed(
            "AWS",
            "asg",
            active_placement.aws(
                {"AvailabilityZones": ["us-east-1b", "us-east-1a"], "Status": "active"}, "r"
            ),
            "AWS-AutoScaling-Group",
        )
        card = score_application(rules, APP, [database, group])
        result = card.results[0]
        self.assertEqual((result.assessed, result.passed, result.failing), (2, 1, ("db",)))
        self.assertEqual(card.waf_score, 50)
        # A second database in another zone, and every kind spans two.
        second = self.cloud("us-east-1b", "db-2", kind="AWS-RDS-Instance", state="available")
        self.assertEqual(score_application(rules, APP, [database, group, second]).waf_score, 100)
        self.assertIn("kind", packaged("REL-01").title)
        # Without the grouping the same resources are counted together.
        together = dataclasses.replace(packaged("REL-01"), within="")
        self.assertEqual(
            score_application(RuleBook((together,)), APP, [database, group]).waf_score, 100
        )

    def test_a_zone_redundant_resource_passes_alone(self) -> None:
        zones = packaged("REL-01")
        azure = self.azure(["1", "2"], "running", "set")
        self.assertEqual(azure.extra_fields["hosting_unit"], "eastus-1,eastus-2")
        self.assertIs(zones.judge(azure), True)
        self.assertIs(zones.judge(self.cloud("us-east-1a")), False)
        oci = active_placement.oci(
            {
                "availability_domain": "AD-1",
                active_placement.LEAVES: {"lifecycle_state": "RUNNING"},
            },
            "us-ashburn-1",
        )
        self.assertEqual(oci["active_state"], "ACTIVE")
        self.assertIs(zones.judge(self.placed("OCI", "i", oci)), False)

    def test_a_resource_with_no_zone_is_not_counted(self) -> None:
        rules = RuleBook((packaged("REL-01"),))
        regional = resource("bucket", "AWS", "t", active_state="ACTIVE")
        empty = resource("lb", "AWS", "t", hosting_unit=" , ", active_state="ACTIVE")
        self.assertIsNone(score_application(rules, APP, [regional, empty]).waf_score)
        card = score_application(rules, APP, [regional, self.cloud("us-east-1a", "vm")])
        self.assertEqual((card.results[0].assessed, card.failed[0].failing), (1, ("vm",)))

    def test_a_rule_counts_within_a_type_only_where_it_counts(self) -> None:
        with self.assertRaisesRegex(ScorecardRuleError, "within"):
            book(rule(within="resourceType"))
        with self.assertRaisesRegex(ScorecardRuleError, "within"):
            book(rule(field="f", condition={"distinctAtLeast": 2}, within="source"))
        with self.assertRaisesRegex(ScorecardRuleError, "within"):
            book(rule(field="f", condition={"distinctAtLeast": 2}, within=""))

    def test_a_text_is_split_only_where_the_rule_says_so(self) -> None:
        whole = book(rule(field="f", condition={"distinctAtLeast": 2})).rules[0]
        self.assertIs(whole.judge(resource(f="Prod, East")), False)
        self.assertIs(whole.judge(resource(f=["a", "b", None])), True)
        split = book(rule(field="f", condition={"distinctAtLeast": 2}, separator=",")).rules[0]
        self.assertIs(split.judge(resource(f="a, b")), True)
        skipped = book(
            rule(
                field="f",
                condition={"distinctAtLeast": 2},
                separator=",",
                notAssessedValues=["none"],
            )
        ).rules[0]
        self.assertIs(skipped.judge(resource(f="a,None")), False)
        self.assertIsNone(skipped.judge(resource(f="none")))
        only = score_application(RuleBook((split,)), APP, [resource(f="a"), resource("vm-2")])
        self.assertEqual((only.results[0].assessed, only.results[0].passed), (1, 0))
        many = [resource(f"vm-{n}", f="a") for n in range(12)]
        sample = score_application(RuleBook((split,)), APP, many).failed[0].failing
        self.assertEqual(len(sample), scorecard.MAX_FAILING_SAMPLE)


class TestPackagedRulesOnWhatConnectorsWrite(unittest.TestCase):
    def test_dependency_alerts_that_were_not_read_are_not_a_pass(self) -> None:
        alerts = packaged("SEC-09")
        repository = resource("repo", "GitHub", "GitHubRepository")
        # The connector writes the alert fields only when it could read the alerts.
        self.assertIsNone(alerts.judge(repository))
        card = score_application(packaged_rule_book(), APP, [repository])
        self.assertIsNone(card.pillar_score("Security"))
        none_open = GitHubConnector._alert_summary([])["fields"]
        self.assertEqual(none_open["dependabot_highest_severity"], "")
        self.assertIs(
            alerts.judge(resource("repo", "GitHub", "GitHubRepository", **none_open)), True
        )
        high = GitHubConnector._alert_summary([{"security_vulnerability": {"severity": "high"}}])[
            "fields"
        ]
        self.assertIs(alerts.judge(resource("repo", "GitHub", "GitHubRepository", **high)), False)

    def test_cloud_findings_fail_only_where_they_were_read_and_their_severity_is_known(
        self,
    ) -> None:
        findings = packaged("SEC-10")

        def judged(*severities: str) -> Optional[bool]:
            return findings.judge(resource("vm", "AWS", "t", **cloud_finding_fields(*severities)))

        self.assertIs(judged(), True)
        self.assertEqual(cloud_finding_fields()["security_highest_severity"], "None")
        self.assertIs(judged("Medium", "Low", "Informational"), True)
        self.assertIs(judged("Critical"), False)
        self.assertIs(judged("Low", "High"), False)
        # A finding whose severity the mapping does not know may be critical:
        # the resource does not pass on what the others say.
        self.assertIsNone(judged("Unknown"))
        self.assertIsNone(judged("Low", "Unknown"))
        # A critical or high finding that is known fails it whatever else is not.
        self.assertIs(judged("Critical", "Unknown"), False)
        self.assertIs(judged("Unknown", "High", "Unknown"), False)
        # Only a pass needs the findings reported whole: a failure stands on a
        # critical or high finding that was read, whatever was not.
        self.assertEqual(findings.requires, ())
        self.assertEqual(
            findings.pass_requires,
            (("security_findings_status", "Reported"), ("security_findings_unknown", 0)),
        )
        for status in ("Partly reported", "Service not enabled", "Not reported"):
            with self.subTest(status=status):
                partly = cloud_finding_fields("Medium")
                partly["security_findings_status"] = status
                self.assertIsNone(findings.judge(resource("vm", "AWS", "t", **partly)))
                partly = cloud_finding_fields()
                partly["security_findings_status"] = status
                self.assertIsNone(findings.judge(resource("vm", "AWS", "t", **partly)))
        failing = cloud_finding_fields("High")
        failing["security_findings_status"] = findings_catalog.PARTLY_REPORTED
        self.assertEqual(findings_catalog.PARTLY_REPORTED, "Partly reported")
        self.assertIs(findings.judge(resource("vm", "AWS", "t", **failing)), False)
        # The cloud's service said nothing of the resource this run, which is
        # not the same as saying it has no finding.
        unheard = resource("vm", "AWS", "t", security_findings_status=findings_catalog.NOT_REPORTED)
        self.assertEqual(findings_catalog.NOT_REPORTED, "Not reported")
        self.assertIsNone(findings.judge(unheard))
        # Nor is a resource of a run with the findings off, which has no field.
        self.assertIsNone(findings.judge(resource("vm", "AWS", "t")))
        card = score_application(packaged_rule_book(), APP, [unheard])
        self.assertIsNone(card.pillar_score("Security"))

    def test_an_open_alert_of_no_known_severity_is_not_a_pass(self) -> None:
        alerts = packaged("SEC-09")

        def judged(*severities: object) -> Optional[bool]:
            held = [{"security_vulnerability": {"severity": severity}} for severity in severities]
            fields = GitHubConnector._alert_summary(held)["fields"]
            self.assertEqual(fields["dependabot_open_alerts"], len(held))
            return alerts.judge(resource("repo", "GitHub", "GitHubRepository", **fields))

        # GitHub writes them in lower case; another case is the same severity.
        self.assertIs(judged("Critical"), False)
        self.assertIs(judged(" HIGH "), False)
        self.assertIs(judged("LOW", "medium"), True)
        # "moderate", a missing severity: the highest is not known, so the
        # field is not written and the rule is not assessed.
        for unknown in ("moderate", None, "", 4):
            with self.subTest(unknown=unknown):
                self.assertIsNone(judged(unknown))
                self.assertIsNone(judged("low", unknown))
                self.assertNotIn(
                    "dependabot_highest_severity",
                    GitHubConnector._alert_summary(
                        [{"security_vulnerability": {"severity": unknown}}]
                    )["fields"],
                )

    def cost(self, **row: Any) -> Dict[str, Any]:
        period = {"fiscal_period": "2026-11", "dog_tag_apm": APP, "currency_code": "USD"}
        return finops_rollup([{**period, **row}])[APP]

    def test_an_amount_nobody_recorded_is_not_a_cost_of_zero(self) -> None:
        budget = packaged("COST-01")
        cases: Dict[str, Tuple[Dict[str, Any], Sequence[str], Optional[bool]]] = {
            "no amounts": ({"actual_cost": "", "budget_cost": ""}, (), None),
            "no budget": ({"actual_cost": "100", "budget_cost": None}, ("tbm_actual_cost",), None),
            "no actual": ({"actual_cost": None, "budget_cost": "90"}, ("tbm_budget_cost",), None),
            "not numbers": ({"actual_cost": "n/a", "budget_cost": "n/a"}, (), None),
            "within": (
                {"actual_cost": "80", "budget_cost": "90"},
                ("tbm_actual_cost", "tbm_budget_cost"),
                True,
            ),
            "over": (
                {"actual_cost": "100", "budget_cost": "90"},
                ("tbm_actual_cost", "tbm_budget_cost"),
                False,
            ),
            # A zero that was recorded is an amount.
            "a budget of zero": (
                {"actual_cost": "1", "budget_cost": "0"},
                ("tbm_actual_cost", "tbm_budget_cost"),
                False,
            ),
        }
        for label, (row, amounts, expected) in cases.items():
            with self.subTest(label):
                fields = self.cost(**row)
                self.assertEqual(tuple(name for name in fields if name.endswith("_cost")), amounts)
                node = resource("app", "ServiceNow", BUSINESS_APPLICATION_TYPE, **fields)
                self.assertIs(budget.judge(node), expected)

    def test_a_spend_recorded_in_part_is_not_compared_with_the_whole_budget(self) -> None:
        # Two rows of one period, one with no actual cost: 900 of an unknown
        # spend against a budget of 1,000 is not a spend within budget.
        period = {"fiscal_period": "2026-11", "dog_tag_apm": APP, "currency_code": "USD"}
        rows = [
            {**period, "actual_cost": "900", "budget_cost": "500"},
            {**period, "actual_cost": "", "budget_cost": "500"},
        ]
        fields = finops_rollup(rows)[APP]
        self.assertNotIn("tbm_actual_cost", fields)
        self.assertEqual(fields["tbm_budget_cost"], 1000.0)
        node = resource("app", "ServiceNow", BUSINESS_APPLICATION_TYPE, **fields)
        self.assertIsNone(packaged("COST-01").judge(node))
        # Every row with an amount, and the period is compared.
        rows[1]["actual_cost"] = "200"
        whole = finops_rollup(rows)[APP]
        self.assertEqual((whole["tbm_actual_cost"], whole["tbm_budget_cost"]), (1100.0, 1000.0))
        node = resource("app", "ServiceNow", BUSINESS_APPLICATION_TYPE, **whole)
        self.assertIs(packaged("COST-01").judge(node), False)
        # An amount that is not a number is no amount either.
        rows[0]["budget_cost"] = "x"
        self.assertNotIn("tbm_budget_cost", finops_rollup(rows)[APP])

    def rotation(self, status: str, scope: object = "true") -> Optional[bool]:
        # As the SQL warehouse returns the row: every value is text.
        _, fields = summary_of([APP, "eastus", None, None, status, "3", scope])
        node = resource("app", "ServiceNow", BUSINESS_APPLICATION_TYPE, **fields)
        return packaged("REL-06").judge(node)

    def test_rotation_is_judged_only_where_it_is_asked_for_and_can_be_done(self) -> None:
        expected: Dict[str, Optional[bool]] = {
            "COMPLIANT": True,
            # Inside its deadline: nothing is late yet.
            "DUE_SOON": True,
            "SOAK_INSUFFICIENT": False,
            "NEVER_ROTATED": False,
            "OVERDUE": False,
            # Nothing is running, so there is nothing to rotate.
            "NO_ACTIVE_WORKLOAD": None,
        }
        self.assertEqual(set(expected), set(COMPLIANCE_STATUSES))
        for status, result in expected.items():
            with self.subTest(status=status):
                self.assertIs(self.rotation(status), result)
                # An application nothing holds to a rotation interval is not judged,
                # and nor is one whose row does not say.
                self.assertIsNone(self.rotation(status, scope="false"))
                self.assertIsNone(self.rotation(status, scope=None))
                self.assertIs(self.rotation(status, scope=True), result)

    def bucket(self, capabilities: object) -> ResourceNode:
        fields: Dict[str, Any] = (
            {} if capabilities is None else {"product_capabilities": capabilities}
        )
        return resource("b", "AWS", "AWS-S3-Bucket", **fields)

    def test_a_capability_is_judged_only_where_the_library_describes_it(self) -> None:
        logging_rule = packaged("SEC-06")
        full = described_by(library())
        observed = library().stated(
            "AWS", "AWS-S3-Bucket", {"LoggingConfiguration": {"DestinationBucketName": "logs"}}
        )["product_capabilities"]
        self.assertEqual(observed, ["access-logging"])
        self.assertIs(logging_rule.judge(self.bucket(observed), full), True)
        # Described and not in use: a failure, and an empty list is not a blank.
        self.assertIs(logging_rule.judge(self.bucket([]), full), False)
        # No word on capabilities at all: the resource is not of a described product.
        self.assertIsNone(logging_rule.judge(self.bucket(None), full))
        # A text is not the list the connectors write.
        self.assertIsNone(logging_rule.judge(self.bucket("access-logging"), full))
        # No library, or one that does not describe the product: not assessed.
        self.assertIsNone(logging_rule.judge(self.bucket([])))
        self.assertIsNone(logging_rule.judge(self.bucket([]), described_by(EMPTY_LIBRARY)))

    def test_the_storage_rules_judge_the_buckets_of_the_clouds_that_settle_them(self) -> None:
        aws, google, oracle = "AWS-S3-Bucket", "storage.googleapis.com/Bucket", "Bucket"
        sources = {aws: "AWS", google: "GCP", oracle: "OCI"}
        described = described_by(library())
        for rule_id, judged in {
            "REL-02": {aws, google, oracle},
            "REL-03": {aws, oracle},
            "SEC-02": {aws},
            "SEC-03": {aws, oracle},
            "SEC-06": {aws},
            "COST-02": {aws, google, oracle},
        }.items():
            rule = packaged(rule_id)
            for kind, source in sources.items():
                with self.subTest(rule=rule_id, kind=kind):
                    known = library().defined(source, kind)
                    assert known is not None
                    without = resource("b", source, kind, product_capabilities=[])
                    held = resource("b", source, kind, product_capabilities=sorted(known))
                    wanted = (False, True) if kind in judged else (None, None)
                    self.assertEqual(
                        (rule.judge(without, described), rule.judge(held, described)), wanted
                    )

    def test_a_capability_the_operators_library_leaves_out_is_not_assessed(self) -> None:
        products = dict(library().products)
        bucket = products["product-aws-s3-bucket"]
        kept = tuple(c for c in bucket.capabilities if c.capability_id != "access-logging")
        self.assertEqual(len(kept), len(bucket.capabilities) - 1)
        products[bucket.product_id] = dataclasses.replace(bucket, capabilities=kept)
        partial = CapabilityLibrary(products)
        logs = {"LoggingConfiguration": {"DestinationBucketName": "logs"}}
        observed = partial.stated("AWS", "AWS-S3-Bucket", logs)["product_capabilities"]
        self.assertEqual(observed, [])
        # The bucket does log; the library never looked, so nothing is said.
        self.assertIsNone(packaged("SEC-06").judge(self.bucket(observed), described_by(partial)))
        self.assertIs(packaged("REL-02").judge(self.bucket(observed), described_by(partial)), False)
        card = score_application(
            packaged_rule_book(), APP, [self.bucket(observed)], described_by(partial)
        )
        self.assertIn("SEC-06", [r.rule.id for r in card.not_assessed])
        self.assertIn("REL-02", [r.rule.id for r in card.failed])

    def test_the_library_says_what_it_describes_for_a_product(self) -> None:
        held = library()
        described = held.defined("AWS", "AWS-S3-Bucket")
        assert described is not None
        self.assertIn("versioning", described)
        self.assertIsNone(held.defined("AWS", "AWS-SQS-Queue"))
        self.assertIsNone(EMPTY_LIBRARY.defined("AWS", "AWS-S3-Bucket"))
        asked: List[Tuple[str, str, Optional[str]]] = []

        class Counting(CapabilityLibrary):
            def defined(
                self, source: str, resource_type: str, kind: Optional[str] = None
            ) -> Optional[FrozenSet[str]]:
                asked.append((source, resource_type, kind))
                return super().defined(source, resource_type, kind)

        defined = described_by(Counting(held.products))
        site = resource("s", "Azure", "microsoft.web/sites", kind="functionapp")
        for node in (self.bucket([]), self.bucket([]), site):
            defined(node)
        # Asked once for each kind of resource, not once for each resource.
        self.assertEqual(
            asked, [("AWS", "AWS-S3-Bucket", None), ("Azure", "microsoft.web/sites", "functionapp")]
        )


class TestScores(unittest.TestCase):
    def rules(self) -> RuleBook:
        return book(
            rule(),
            rule(
                id="SEC-01",
                wafPillar="Security",
                nistTechnique="Segmentation",
                nistObjectives=["Prevent or Avoid", "Constrain"],
                field="f",
                condition={"contains": "public-access-block"},
                weight=1,
            ),
            rule(
                id="OPS-01",
                wafPillar="Operational Excellence",
                nistTechnique=...,
                nistObjectives=...,
                field="managed_by_code",
                condition={"equals": "Managed by code"},
                notAssessedValues=["Unknown"],
                weight=2,
            ),
            rule(
                id="COST-01",
                wafPillar="Cost Optimization",
                nistTechnique=...,
                nistObjectives=...,
                field="tbm_actual_cost",
                condition={"atMostField": "tbm_budget_cost"},
                weight=1,
            ),
        )

    def test_a_score_is_the_weighted_share_of_what_could_be_judged(self) -> None:
        nodes = [
            resource("vm-1", replicas=3, managed_by_code="Managed by code"),
            resource("vm-2", replicas=1, managed_by_code="Not managed by code"),
            resource("vm-3", managed_by_code="Unknown"),
        ]
        card = score_application(self.rules(), APP, nodes)
        self.assertEqual(card.resources, 3)
        self.assertEqual(card.pillar_score("Reliability"), 50)
        self.assertEqual(card.pillar_score("Operational Excellence"), 50)
        # Nothing carries the field: not assessed, which is not zero.
        self.assertIsNone(card.pillar_score("Security"))
        self.assertIsNone(card.pillar_score("Cost Optimization"))
        self.assertEqual(card.waf_score, 50)
        self.assertEqual(card.objective_score("Continue"), 50)
        self.assertIsNone(card.objective_score("Constrain"))
        self.assertEqual(card.nist_score, 50)
        self.assertEqual([r.rule.id for r in card.failed], ["REL-05", "OPS-01"])
        self.assertEqual([r.rule.id for r in card.not_assessed], ["SEC-01", "COST-01"])
        self.assertEqual(card.passed, ())
        self.assertEqual(card.assessed_percent, 50)
        self.assertEqual(
            card.pillars_not_assessed(), ("Security", "Cost Optimization", "Performance Efficiency")
        )
        self.assertNotIn("Continue", card.objectives_not_assessed())
        # A technique is evidenced by a rule the application passes, and the
        # only rule that names Redundancy fails here.
        self.assertEqual(card.techniques_evidenced(), ())
        self.assertEqual(card.failed[0].failing, ("vm-2",))
        passing = score_application(self.rules(), APP, [resource("vm-1", replicas=3, f=["open"])])
        self.assertEqual([r.rule.id for r in passing.passed], ["REL-05"])
        self.assertEqual([r.rule.id for r in passing.failed], ["SEC-01"])
        self.assertEqual(passing.techniques_evidenced(), ("Redundancy",))

    def test_weights_decide_between_rules(self) -> None:
        nodes = [
            resource("b", replicas=2, f=["versioning"], tbm_actual_cost=10, tbm_budget_cost=12)
        ]
        card = score_application(self.rules(), APP, nodes)
        # Reliability (3) and cost (1) pass, security (1) fails: 4 of 5.
        self.assertEqual(card.waf_score, 80)
        self.assertEqual(card.nist_score, 75)
        self.assertEqual([r.rule.id for r in card.passed], ["REL-05", "COST-01"])

    def test_an_amount_that_is_missing_scores_nothing(self) -> None:
        # Spend with no budget beside it: the cost pillar is not assessed, where
        # a comparison with a missing number once read as a failure.
        card = score_application(self.rules(), APP, [resource("app", tbm_actual_cost=10)])
        self.assertIsNone(card.pillar_score("Cost Optimization"))
        self.assertIsNone(card.waf_score)

    def test_an_application_with_nothing_to_judge_has_no_score(self) -> None:
        card = score_application(self.rules(), APP, [resource("vm")])
        self.assertIsNone(card.waf_score)
        self.assertIsNone(card.nist_score)
        self.assertEqual(card.assessed_percent, 0)
        self.assertEqual(score_application(RuleBook(()), APP, []).assessed_percent, 0)

    def test_a_full_score_is_never_shown_beside_a_failed_rule(self) -> None:
        one = book(rule())
        nearly = [resource(f"n{n}", replicas=2) for n in range(199)] + [resource("bad", replicas=1)]
        card = score_application(one, APP, nearly)
        self.assertEqual(len(card.failed), 1)
        self.assertEqual((card.waf_score, card.nist_score), (99, 99))
        self.assertEqual(card.pillar_score("Reliability"), 99)
        self.assertEqual(card.objective_score("Continue"), 99)
        barely = [resource(f"n{n}", replicas=1) for n in range(200)] + [resource("ok", replicas=2)]
        card = score_application(one, APP, barely)
        # Something passes, so the score is not nothing.
        self.assertEqual((card.waf_score, card.pillar_score("Reliability")), (1, 1))
        every = score_application(one, APP, [resource(replicas=2)])
        self.assertEqual((every.waf_score, every.failed), (100, ()))
        none = score_application(one, APP, [resource(replicas=1)])
        self.assertEqual(none.waf_score, 0)

    def test_only_a_sample_of_the_failing_resources_is_named(self) -> None:
        nodes = [resource(f"vm-{n}", replicas=1) for n in range(12)]
        card = score_application(book(), APP, nodes)
        self.assertEqual(len(card.failed[0].failing), scorecard.MAX_FAILING_SAMPLE)
        self.assertEqual(card.failed[0].assessed, 12)

    def test_a_resource_counts_for_every_application_it_is_tagged_with(self) -> None:
        shared = resource("shared", replicas=2, dog_tag_apm_all=[APP, "APM10002", ""])
        untagged = resource("free", application=None, replicas=1)
        cards = scorecards(book(), {"Azure": [shared, untagged], "AWS": []})
        self.assertEqual([card.application for card in cards], [APP, "APM10002"])
        self.assertEqual([card.waf_score for card in cards], [100, 100])
        self.assertEqual(scorecard.applications_of(untagged), ())


def application_record(name: str = "Payments", tag: str = APP) -> ResourceNode:
    return make_node(
        "sn#app",
        name,
        depth=2,
        source="ServiceNow",
        resource_type=BUSINESS_APPLICATION_TYPE,
        extra_fields={"dog_tag_apm": tag},
    )


class TestTree(unittest.TestCase):
    def tree(self) -> List[ResourceNode]:
        trees = {
            "Azure": [
                resource("vm-1", replicas=3),
                resource("vm-2", replicas=1),
                resource("vm-3", application="APM10002", replicas=2),
            ],
            "ServiceNow": [application_record()],
            # Never scored again: what the sync itself derived from the trees.
            "ArchitectureScorecard": [resource("old", replicas=1)],
            "ProductReference": [resource("product", replicas=1)],
        }
        return scorecard_tree(book(), trees, scored_at="2026-12-18T10:00:00Z")

    def test_the_tree_is_the_set_its_scorecards_and_their_findings(self) -> None:
        nodes = self.tree()
        self.assertEqual(
            [(n.id, n.depth, n.parent_id, n.resource_type) for n in nodes],
            [
                ("scorecard-set", 0, None, "ScorecardSet"),
                ("scorecard-apm10001", 1, "scorecard-set", "ApplicationScorecard"),
                ("scorecard-apm10001-rel-05", 2, "scorecard-apm10001", "ScorecardFinding"),
                ("scorecard-apm10002", 1, "scorecard-set", "ApplicationScorecard"),
            ],
        )
        self.assertEqual(nodes[1].name, "APM10001 Payments")
        self.assertEqual(nodes[3].name, "APM10002")
        self.assertEqual({node.source for node in nodes}, {"ArchitectureScorecard"})

    def test_a_scorecard_carries_its_scores_and_what_was_not_assessed(self) -> None:
        card = self.tree()[1].extra_fields
        # Three resources: the two machines and the application's own record.
        self.assertEqual(card["scorecard_resources"], 3)
        self.assertEqual(card["waf_reliability_score"], 50)
        self.assertEqual(card["waf_overall_score"], 50)
        self.assertEqual(card["nist_continue_score"], 50)
        self.assertEqual(card["nist_overall_score"], 50)
        self.assertNotIn("waf_security_score", card)
        self.assertNotIn("nist_prepare_score", card)
        self.assertIn("Security", card["waf_pillars_not_assessed"])
        self.assertNotIn("Continue", card["nist_objectives_not_assessed"])
        # Its one rule fails, so it gives evidence of no technique; the other
        # application passes the rule.
        self.assertEqual(card["nist_techniques_evidenced"], [])
        self.assertEqual(self.tree()[3].extra_fields["nist_techniques_evidenced"], ["Redundancy"])
        self.assertEqual(
            (
                card["scorecard_rules_passed"],
                card["scorecard_rules_failed"],
                card["scorecard_rules_not_assessed"],
                card["scorecard_assessed_percent"],
            ),
            (0, 1, 0, 100),
        )
        self.assertEqual(
            card["scorecard_failed_rules"], ["REL-05 Workload runs at least two replicas"]
        )
        # The tag the application's CMDB record is linked to its scorecard by.
        self.assertEqual((card["dog_tag_apm"], card["dog_tag_apm_all"]), (APP, [APP]))

    def test_a_finding_and_the_internet_are_not_resources_of_the_application(self) -> None:
        # A cloud's finding hangs beneath its resource with the resource's
        # dog-tag (ADR 0048); scored, it would be a second resource, judged by
        # every rule on a field each node carries.
        machine = resource("vm", "AWS", "t", lifecycle_posture="Supported")
        finding = findings_model._finding_node(
            machine, cloud_finding("Critical"), "Security Hub", date(2026, 12, 19)
        )
        finding.extra_fields["lifecycle_posture"] = "End of Life"
        finding.extra_fields[UNSETTLED_POSTURE_FIELDS] = ["lifecycle_posture"]
        self.assertEqual(finding.resource_type, "SecurityFinding")
        self.assertEqual(finding.extra_fields["dog_tag_apm"], APP)
        internet = resource("Internet", "AWS", "InternetBoundary", lifecycle_posture="End of Life")
        nodes = scorecard_tree(packaged_rule_book(), {"AWS": [machine, finding, internet]})
        self.assertEqual([node.id for node in nodes], ["scorecard-set", "scorecard-apm10001"])
        card = nodes[1].extra_fields
        self.assertEqual((card["scorecard_resources"], card["scorecard_rules_failed"]), (1, 0))
        self.assertEqual(card["waf_security_score"], 100)
        # Nor does a mark on one hold the scorecards back.
        self.assertEqual(
            unsettled_inputs(packaged_rule_book(), {"AWS": [machine, finding, internet]}, {}), []
        )
        self.assertEqual(
            architecture_scorecard.NOT_RESOURCES, {"SecurityFinding", "InternetBoundary"}
        )

    def test_a_scorecard_says_when_it_was_scored(self) -> None:
        # The time the run started, handed in: the same run gives the same tree.
        for node in self.tree():
            with self.subTest(node=node.id):
                held = node.extra_fields.get("scorecard_scored_at")
                expected = "2026-12-18T10:00:00Z" if node.depth == 1 else None
                self.assertEqual(held, expected)
        undated = scorecard_tree(book(), {"Azure": [resource("vm-1", replicas=3)]})
        self.assertNotIn("scorecard_scored_at", undated[1].extra_fields)
        self.assertEqual(FIELD_TYPES["Scorecard_Scored_At"], "Date")
        self.assertIn(("scorecard_scored_at", "STRING"), READ_MODEL_SCORECARD_COLUMNS)
        self.assertIn("scorecard_scored_at", scorecard_fields.SCORECARD_ATTRIBUTES)
        cards, _ = read_model_rows(self.tree())
        self.assertEqual({row["scorecard_scored_at"] for row in cards}, {"2026-12-18T10:00:00Z"})

    def test_a_finding_says_what_fails_and_what_to_change(self) -> None:
        finding = self.tree()[2]
        self.assertEqual(finding.name, "REL-05 Workload runs at least two replicas")
        self.assertEqual(finding.description, "Run two or more replicas.")
        self.assertEqual(
            finding.extra_fields,
            {
                "scorecard_rule_id": "REL-05",
                "scorecard_waf_pillar": "Reliability",
                "scorecard_nist_technique": "Redundancy",
                "scorecard_nist_objectives": ["Continue"],
                "scorecard_rule_weight": 3,
                "scorecard_failing_resources": 1,
                "scorecard_assessed_resources": 2,
                "scorecard_failing_sample": ["vm-2"],
                "scorecard_remediation": "Run two or more replicas.",
            },
        )

    def test_every_field_and_type_reaches_ardoq(self) -> None:
        nodes = self.tree()
        for node in nodes:
            key = f"{node.source}_{node.resource_type}_{node.depth}"
            with self.subTest(key=key):
                self.assertIn(key, DEFAULT_TYPE_REGISTRY)
        written = {name for node in nodes for name in node.extra_fields} - set(DOG_TAG_FIELDS)
        self.assertEqual(written - set(DEFAULT_ATTRIBUTE_REGISTRY), set())
        for name in ALL_ATTRIBUTES:
            with self.subTest(name=name):
                self.assertEqual(DEFAULT_ATTRIBUTE_REGISTRY[name], ardoq_field(name))
        self.assertEqual(ardoq_field("waf_overall_score"), "WAF_Overall_Score")
        self.assertEqual(ardoq_field("nist_re_architect_score"), "NIST_Re_Architect_Score")
        self.assertEqual(FIELD_TYPES["WAF_Overall_Score"], "Number")
        self.assertEqual(FIELD_TYPES["Scorecard_WAF_Pillar"], "List")

    def test_the_visuals_name_fields_the_scorecard_writes(self) -> None:
        fields = {ardoq_field(name) for name in ALL_ATTRIBUTES}
        reports = [r for r in ardoq_use_cases.REPORTS if r.workspace == "architecture_scorecard"]
        self.assertEqual(
            [report.name for report in reports],
            [
                "Well-Architected Scorecard",
                "Cyber Resiliency Scorecard",
                "Scorecard Findings by Pillar",
            ],
        )
        for report in reports:
            with self.subTest(report=report.name):
                self.assertLessEqual(set(report.columns), fields)
                self.assertEqual(report.products, (PRODUCT_SCORECARD,))
        heat_maps = [v for v in ardoq_use_cases.VIEWPOINTS if v.name.endswith("Heat Map")]
        self.assertEqual(
            [(v.name, v.use_case) for v in heat_maps],
            [("Well-Architected Heat Map", UC), ("Cyber Resiliency Heat Map", UC)],
        )
        for viewpoint in heat_maps:
            self.assertIn("Application Scorecard", viewpoint.component_types)
        widgets = {
            dashboard.name: [
                widget.field
                for widget in dashboard.widgets
                if widget.workspace == "architecture_scorecard"
            ]
            for dashboard in ardoq_use_cases.DASHBOARDS
        }
        shown = [field for held in widgets.values() for field in held]
        self.assertLessEqual(set(shown), fields)
        # A score is shown with the share of the rules it was worked out from:
        # on the report of the cyber resiliency scores as on the other, and
        # beside the scores of every dashboard.
        for report in reports[:2]:
            self.assertIn("Scorecard_Assessed_Percent", report.columns)
        for name, held in widgets.items():
            if held:
                with self.subTest(dashboard=name):
                    self.assertIn("Scorecard_Assessed_Percent", held)
        self.assertIn("Scorecard_Scored_At", scorecard_use_cases.USE_CASE.more_fields)
        # The enterprise, infrastructure and security architects each have one.
        self.assertGreaterEqual(sum(1 for held in widgets.values() if held), 3)


class TestConnector(ConfigSandbox):
    def setUp(self) -> None:
        super().setUp()
        Config.ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID = "ws-scorecards"
        self.flags = FakeFlags(**{FF_CONNECTOR_ARCHITECTURE_SCORECARD: True})

    def connector(self) -> ArchitectureScorecardConnector:
        made = ArchitectureScorecardConnector.create(self.flags)
        assert isinstance(made, ArchitectureScorecardConnector)
        return made

    def test_it_is_created_only_with_its_flag_and_its_workspace(self) -> None:
        made = self.connector()
        self.assertEqual(
            (made.source_name, made.get_ardoq_workspace_id(), made.fetch_data()),
            ("ArchitectureScorecard", "ws-scorecards", []),
        )
        self.assertIsNone(ArchitectureScorecardConnector.create(FakeFlags()))
        Config.ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID = None
        self.assertIsNone(ArchitectureScorecardConnector.create(self.flags))

    def test_a_rule_file_that_cannot_be_read_stops_the_run(self) -> None:
        with (
            patch.object(scorecard, "RULES_FILE", "no_such_rules.json"),
            self.assertRaises(FileNotFoundError),
        ):
            ArchitectureScorecardConnector.create(self.flags)

    def test_it_scores_the_trees_it_was_given_and_forgets_them(self) -> None:
        made = self.connector()
        made.take_trees({"Azure": [resource("vm", hosting_unit="eastus-1")]})
        self.assertEqual(made.unscored(["Azure", "AWS", "ProductReference"]), ["AWS"])
        with self.assertLogs("ardoq_sync.connectors.architecture_scorecard", "INFO") as logs:
            nodes = made.fetch_resource_tree()
        self.assertEqual([node.depth for node in nodes][:2], [0, 1])
        self.assertTrue(any("1 application scorecards" in line for line in logs.output))
        self.assertTrue(any("from 1 sources" in line for line in logs.output))
        # Read once: the trees of the whole estate are not kept until the run ends.
        self.assertEqual(made._trees, {})
        self.assertEqual(len(made.fetch_resource_tree()), 1)
        made.take_trees({"Azure": [resource("vm", hosting_unit="eastus-1")]})
        made.release_run_data()
        self.assertEqual(made._trees, {})

    def test_the_trees_are_let_go_when_the_scorecards_cannot_be_built(self) -> None:
        made = self.connector()
        made.take_trees(
            {"Azure": [resource("a", hosting_unit="x"), resource("b", application="APM10002")]}
        )
        with (
            patch.object(architecture_scorecard, "MAX_APPLICATIONS", 1),
            self.assertRaises(APIError),
        ):
            made.fetch_resource_tree()
        self.assertEqual(made._trees, {})

    def test_capabilities_are_judged_against_the_configured_library(self) -> None:
        bucket = resource("b", "AWS", "AWS-S3-Bucket", product_capabilities=["versioning"])

        def failed() -> List[str]:
            made = self.connector()
            made.take_trees({"AWS": [bucket]})
            nodes = made.fetch_resource_tree()
            return [str(n.extra_fields["scorecard_rule_id"]) for n in nodes if n.depth == 2]

        # No library is configured: nothing says which capabilities were looked
        # for, so no capability rule is assessed.
        self.assertEqual(failed(), [])
        Config.PRODUCT_REFERENCE_PATH = str(LIBRARY_PATH)
        found = failed()
        self.assertIn("SEC-06", found)
        self.assertNotIn("REL-02", found)

    def test_a_registry_entry_of_the_operators_does_not_stop_the_rules_loading(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, "custom_field": "Custom_Field"}
        self.assertEqual(len(self.connector()._book.rules), 26)

    def test_more_applications_than_it_holds_fail_the_source(self) -> None:
        made = self.connector()
        made.take_trees(
            {"Azure": [resource("a", hosting_unit="x"), resource("b", application="APM10002")]}
        )
        with (
            patch.object(architecture_scorecard, "MAX_APPLICATIONS", 1),
            self.assertRaisesRegex(APIError, "more than 1"),
        ):
            made.fetch_resource_tree()


class AlertStub(TreeStub):
    """A source that says which of its inputs the last read did not load."""

    unloaded: Tuple[str, ...] = ()

    def unloaded_inputs(self) -> Tuple[str, ...]:
        return self.unloaded


BUCKET_ARN = "arn:aws:s3:::scored-bucket"


def cloud_record(severity: str) -> Dict[str, Any]:
    """A Security Hub finding on the bucket, as the service returns one."""
    return {
        "Id": f"arn:aws:securityhub:us-east-2:111122223333:finding/{severity}",
        "Title": "Bucket is public",
        "Severity": {"Label": severity.upper()},
        "Workflow": {"Status": "NEW"},
        "RecordState": "ACTIVE",
        "Resources": [{"Id": BUCKET_ARN, "Type": "AwsS3Bucket"}],
    }


class FindingsStub(TreeStub, FindingsReader):
    """A cloud source that gives its tree the findings its service reports, as
    the cloud connectors do, or the service's refusal. Every cloud it stands
    for holds the one bucket shape; the node IDs carry the source's name."""

    records: Union[List[Dict[str, Any]], Exception] = []
    heard: Optional[Tuple[str, ...]] = None

    def __init__(self, name: str, workspace: str) -> None:
        super().__init__([], name=name, workspace=workspace)

    def _read(self, mapping: Any) -> List[object]:
        if isinstance(self.records, Exception):
            raise self.records
        return list(self.records)

    def fetch_resource_tree(self) -> List[ResourceNode]:
        account_id = f"{self.source_name.lower()}-acct"
        account = make_node(account_id, "acct", 0, "AWS", resource_type="AWSAccount")
        bucket = make_node(
            f"{self.source_name.lower()}-bucket",
            "scored-bucket",
            1,
            "AWS",
            parent_id=account_id,
            resource_type="AWS-S3-Bucket",
            extra_fields={"dog_tag_apm": APP, "identifier": "scored-bucket"},
        )
        heard = self.heard
        return with_findings(
            "aws",
            [account, bucket],
            FakeFlags(**{FF_FEATURE_CLOUD_SECURITY_FINDINGS: True}),
            logging.getLogger("tests.scorecard.findings"),
            self._read,
            read_heard=(lambda mapping: heard) if heard is not None else None,
            reader=self,
        )


class TestTheRun(ConfigSandbox):
    """Scorecards are built after every other tree, from all of them or not at all."""

    def setUp(self) -> None:
        super().setUp()
        Config.ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID = "ws-scorecards"
        self.flags = FakeFlags(
            **{FF_CONNECTOR_ARCHITECTURE_SCORECARD: True, "feature.model_aligner.enabled": False}
        )
        made = ArchitectureScorecardConnector.create(self.flags)
        assert isinstance(made, ArchitectureScorecardConnector)
        self.scorecards = made

    def pushed(self, mgr: Any) -> Dict[str, List[ResourceNode]]:
        return {
            call.args[1]: call.args[0]
            for call in as_mock(mgr.state.ardoq.push_model_tree).call_args_list
        }

    def cloud(self, tree: Optional[Any] = None) -> TreeStub:
        zonal = resource("vm", hosting_unit="eastus-1", active_state="ACTIVE")
        return TreeStub([zonal] if tree is None else tree, name="Azure", workspace="ws-azure")

    def withheld(self, mgr: Any, unread: str) -> None:
        """The run pushes every tree but the scorecards', and says what it lacks."""
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            mgr.trees.push_model_trees()
        self.assertNotIn("ws-scorecards", self.pushed(mgr))
        self.assertIn("ArchitectureScorecard", mgr.state.withheld_this_run)
        self.assertEqual(self.scorecards._trees, {})
        said = [line for line in logs.output if "Not built this run" in line]
        self.assertEqual(len(said), 1)
        self.assertIn(unread, said[0])

    def test_alerts_that_could_not_be_read_leave_the_scorecards_as_they_were(self) -> None:
        # Run 1 reads a critical alert; run 2 is refused the alerts. Built from
        # run 2, the scorecard would lose the finding and Security read 100.
        alerts = GitHubConnector._alert_summary(
            [{"security_vulnerability": {"severity": "critical"}}]
        )
        repository = resource("repo", "GitHub", "GitHubRepository", **alerts["fields"])
        source = AlertStub([repository], name="GitHub", workspace="ws-github")
        mgr = bare_manager([self.scorecards, source], self.flags)
        mgr.trees.push_model_trees()
        self.assertEqual(
            [node.id for node in self.pushed(mgr)["ws-scorecards"][2:]],
            ["scorecard-apm10001-sec-09"],
        )
        as_mock(mgr.state.ardoq.push_model_tree).reset_mock()
        source.tree = [
            resource("repo", "GitHub", "GitHubRepository", lifecycle_posture="Supported")
        ]
        source.unloaded = github.ALERT_FIELDS
        self.withheld(mgr, "GitHub: dependabot_highest_severity")
        # The next run that reads them builds the scorecards again.
        source.unloaded = ()
        mgr.trees.push_model_trees()
        self.assertIn("ws-scorecards", self.pushed(mgr))

    def test_findings_that_could_not_be_read_leave_the_scorecards_as_they_were(self) -> None:
        # Run 1 reads a critical finding; in run 2 the cloud's service gives no
        # list. Every resource then says "Not reported" and carries no severity:
        # built from that, the scorecard would lose the finding and Security
        # read higher.
        source = FindingsStub("AWS", "ws-aws")
        source.records = [cloud_record("Critical")]
        mgr = bare_manager([self.scorecards, source], self.flags)
        mgr.trees.push_model_trees()
        self.assertEqual(source.unloaded_inputs(), ())
        self.assertEqual(
            [node.id for node in self.pushed(mgr)["ws-scorecards"][2:]],
            ["scorecard-apm10001-sec-10"],
        )
        as_mock(mgr.state.ardoq.push_model_tree).reset_mock()
        source.records = FindingsUnavailable("timed out")
        self.withheld(mgr, "AWS: security_highest_severity")
        bucket = self.pushed(mgr)["ws-aws"][-1]
        self.assertEqual(bucket.extra_fields["security_findings_status"], "Not reported")
        # A run that reads them again builds the scorecards again.
        source.records = []
        mgr.trees.push_model_trees()
        self.assertEqual(len(self.pushed(mgr)["ws-scorecards"]), 2)

    def test_a_cloud_whose_findings_service_is_not_enabled_does_not_hold_the_scorecards(
        self,
    ) -> None:
        # One cloud answers, run after run, that its findings service is not
        # there for the account; another reads a critical finding. That is no
        # failed read: the scorecards are built, the rule fails where it was
        # read and is not assessed for the cloud that is off.
        off = FindingsStub("AWS", "ws-aws")
        off.records = FindingsNotEnabled("AccessDeniedException")
        reading = FindingsStub("GCP", "ws-gcp")
        reading.records = [cloud_record("Critical")]
        mgr = bare_manager([self.scorecards, off, reading], self.flags)
        for _ in range(2):
            as_mock(mgr.state.ardoq.push_model_tree).reset_mock()
            mgr.trees.push_model_trees()
            pushed = self.pushed(mgr)
            self.assertEqual(mgr.state.withheld_this_run, set())
            self.assertEqual((off.unloaded_inputs(), reading.unloaded_inputs()), ((), ()))
            self.assertEqual(
                pushed["ws-aws"][-1].extra_fields["security_findings_status"],
                "Service not enabled",
            )
            self.assertEqual(
                [node.id for node in pushed["ws-scorecards"][2:]], ["scorecard-apm10001-sec-10"]
            )
            card, finding = pushed["ws-scorecards"][1:3]
            # Two buckets are the application's; the rule judged the one read.
            self.assertEqual(card.extra_fields["scorecard_resources"], 2)
            self.assertEqual(finding.extra_fields["scorecard_assessed_resources"], 1)
            self.assertEqual(finding.extra_fields["scorecard_failing_resources"], 1)
        # With the reading cloud clean, the rule passes on what was read, and
        # the cloud that is off still adds nothing to it.
        reading.records = []
        as_mock(mgr.state.ardoq.push_model_tree).reset_mock()
        mgr.trees.push_model_trees()
        self.assertEqual(len(self.pushed(mgr)["ws-scorecards"]), 2)
        # Alone, the cloud that is off leaves the rule not assessed: the
        # scorecard is built and holds no finding for it.
        alone = bare_manager([self.scorecards, off], self.flags)
        alone.trees.push_model_trees()
        self.assertEqual(alone.state.withheld_this_run, set())
        self.assertEqual(len(self.pushed(alone)["ws-scorecards"]), 2)
        card = self.pushed(alone)["ws-scorecards"][1]
        self.assertEqual(card.extra_fields["scorecard_rules_passed"], 0)
        self.assertEqual(card.extra_fields["scorecard_rules_failed"], 0)
        self.assertIn("Security", card.extra_fields["waf_pillars_not_assessed"])

    def test_a_resource_the_findings_service_never_speaks_for_is_still_scored(self) -> None:
        # The read succeeded; the service spoke for another part of the cloud.
        source = FindingsStub("AWS", "ws-aws")
        source.heard = ("arn:aws:s3:::elsewhere",)
        mgr = bare_manager([self.scorecards, source], self.flags)
        mgr.trees.push_model_trees()
        bucket = self.pushed(mgr)["ws-aws"][-1]
        self.assertEqual(bucket.extra_fields["security_findings_status"], "Service not enabled")
        self.assertEqual(source.unloaded_inputs(), ())
        self.assertIn("ws-scorecards", self.pushed(mgr))
        self.assertEqual(mgr.state.withheld_this_run, set())

    def test_an_input_no_rule_reads_does_not_keep_the_scorecards_from_being_built(self) -> None:
        source = AlertStub([resource("vm", replicas=2)], name="Azure", workspace="ws-azure")
        source.unloaded = ("dependabot_open_alerts", "owner_email")
        mgr = bare_manager([self.scorecards, source], self.flags)
        with patch.object(posture, "dog_tag_status", side_effect=RuntimeError("no")):
            with self.assertLogs("ardoq_sync.sync.posture", "ERROR"):
                mgr.trees.push_model_trees()
        self.assertIn("ws-scorecards", self.pushed(mgr))
        self.assertEqual(mgr.state.withheld_this_run, set())

    def test_a_bucket_that_could_not_be_read_for_now_leaves_the_scorecards_as_they_were(
        self,
    ) -> None:
        # A storage rule would lose the bucket and pass on the ones that were read.
        source = AlertStub([resource("vm", replicas=2)], name="OCI", workspace="ws-oci")
        source.unloaded = (CAPABILITIES_FIELD,)
        mgr = bare_manager([self.scorecards, source], self.flags)
        self.withheld(mgr, f"OCI: {CAPABILITIES_FIELD}")
        self.assertIn("ws-oci", self.pushed(mgr))

    def test_an_unreadable_rotation_view_leaves_the_scorecards_as_they_were(self) -> None:
        records = TreeStub([application_record()], name="ServiceNow", workspace="ws-sn")
        mgr = bare_manager([self.scorecards, records], self.flags)
        # Without a view every read fails, as with a warehouse that is down.
        mgr.state.rotation_posture = RotationPosture(MagicMock(), None)
        with self.assertLogs("ardoq_sync.sync.rotation_posture", "ERROR"):
            self.withheld(mgr, "rotation compliance view: rotation_compliance_status")

    def test_an_application_the_rotation_view_has_no_row_of_is_still_scored(self) -> None:
        records = TreeStub([application_record()], name="ServiceNow", workspace="ws-sn")
        mgr = bare_manager([self.scorecards, records], self.flags)
        warehouse = MagicMock()
        warehouse.execute.return_value = []
        mgr.state.rotation_posture = RotationPosture(
            lambda: warehouse, Relation("main", "gold", "v_site_rotation_compliance")
        )
        mgr.trees.push_model_trees()
        # The step marks it unsettled all the same; the view was read.
        application = self.pushed(mgr)["ws-sn"][0]
        self.assertEqual(
            application.extra_fields[UNSETTLED_POSTURE_FIELDS], sorted(ROTATION_POSTURE)
        )
        self.assertIn("ws-scorecards", self.pushed(mgr))

    def test_a_posture_that_could_not_be_worked_out_leaves_the_scorecards_as_they_were(
        self,
    ) -> None:
        mgr = bare_manager([self.scorecards, self.cloud()], self.flags)
        with patch.object(posture, "lifecycle_posture", side_effect=RuntimeError("no")):
            with self.assertLogs("ardoq_sync.sync.posture", "ERROR"):
                self.withheld(mgr, "Azure: lifecycle_posture")

    def test_code_coverage_that_could_not_be_read_leaves_the_scorecards_as_they_were(self) -> None:
        # HCP Terraform says what code manages; unread, no resource says whether
        # code manages it, and the rule that fails one that is not would pass.
        self.flags = FakeFlags(
            **{
                FF_CONNECTOR_ARCHITECTURE_SCORECARD: True,
                FF_FEATURE_TERRAFORM_STATE_LINKS: True,
                "feature.model_aligner.enabled": False,
            }
        )
        unread = TreeStub(
            APIError("TerraformCloud Fetch Failed: denied"),
            name=terraform_links.TERRAFORM_SOURCE,
            workspace="ws-terraform",
        )
        mgr = bare_manager([self.scorecards, self.cloud(), unread], self.flags)
        self.withheld(mgr, "TerraformCloud")
        self.assertNotIn("managed_by_code", self.pushed(mgr)["ws-azure"][0].extra_fields)

    def test_only_a_scored_resource_and_a_field_a_rule_reads_count_as_unsettled(self) -> None:
        rules = packaged_rule_book()
        self.assertIn("rotation_compliance_status", rules.fields_read)
        self.assertIn(IN_ROTATION_SCOPE, rules.fields_read)
        self.assertIn("tbm_budget_cost", rules.fields_read)
        marked: Dict[str, Any] = {
            UNSETTLED_POSTURE_FIELDS: ["drift_status", "dog_tag_status", "active_sites"]
        }
        trees = {
            "Azure": [resource("vm", **marked), resource("lb", application=None, **marked)],
            "AWS": [resource("i", "AWS", "t", application=None, **marked)],
            "ArchitectureScorecard": [resource("old", **marked)],
            "GCP": [resource("g", "GCP", "t", **{UNSETTLED_POSTURE_FIELDS: "drift_status"})],
        }
        self.assertEqual(unsettled_inputs(rules, trees, {}), ["Azure: drift_status"])
        unloaded = {"GitHub": ["dependabot_highest_severity", "dependabot_open_alerts", "x"]}
        self.assertEqual(
            unsettled_inputs(rules, trees, unloaded, answered=["drift_status"]),
            ["GitHub: dependabot_highest_severity"],
        )
        self.assertEqual(unsettled_inputs(rules, {}, {}), [])

    def test_the_scorecards_are_pushed_last_from_the_trees_before_them(self) -> None:
        mgr = bare_manager([self.scorecards, self.cloud()], self.flags)
        mgr.trees.push_model_trees()
        pushed = self.pushed(mgr)
        self.assertEqual(list(pushed), ["ws-azure", "ws-scorecards"])
        card = pushed["ws-scorecards"][1]
        self.assertEqual(card.id, "scorecard-apm10001")
        self.assertEqual(card.extra_fields["scorecard_resources"], 1)
        self.assertIn("ArchitectureScorecard", mgr.state.pushed_trees)
        # Kept as it was read, and copied for the curated data as a statement.
        written = [
            call.args[0] for call in as_mock(mgr.state.store.write_source_raw).call_args_list
        ]
        self.assertEqual(written, ["Azure_tree", "ArchitectureScorecard_tree"])
        mgr.state.canonical = MagicMock()
        with patch.object(mgr.handoff, "keep_canonical") as keep:
            mgr.trees.push_model_trees()
        self.assertEqual(
            [call.args[0] for call in keep.call_args_list], ["Azure", "ArchitectureScorecard"]
        )

    def test_a_source_that_failed_leaves_the_scorecards_as_they_were(self) -> None:
        failed = self.cloud(APIError("Azure Fetch Failed: denied"))
        mgr = bare_manager([self.scorecards, failed], self.flags)
        with self.assertLogs("test.SyncManager", "WARNING") as logs:
            mgr.trees.push_model_trees()
        self.assertEqual(self.pushed(mgr), {})
        self.assertIn("ArchitectureScorecard", mgr.state.withheld_this_run)
        self.assertTrue(any("Azure" in line for line in logs.output))

    def test_a_source_left_out_of_the_run_leaves_the_scorecards_as_they_were(self) -> None:
        mgr = bare_manager([self.scorecards], self.flags)
        mgr.state.excluded = [self.cloud()]
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.trees.push_model_trees()
        self.assertEqual(self.pushed(mgr), {})
        # Nothing is built from the trees it was handed, so they are let go.
        self.assertEqual(self.scorecards._trees, {})

    def empty(self) -> TreeStub:
        return TreeStub([], name="Jira", workspace="ws-jira")

    def holds_something_of_jira(self, mgr: Any) -> None:
        as_mock(mgr.state.ardoq.fetch_components).return_value = [
            {"_id": "c1", "name": "SYNC-1", "description": "Text\n\nSource: Jira | Type: Issue"}
        ]

    def test_a_source_that_holds_nothing_does_not_keep_the_scorecards_from_being_built(
        self,
    ) -> None:
        mgr = bare_manager([self.scorecards, self.cloud(), self.empty()], self.flags)
        # It has nothing in Ardoq and nothing now: its empty read is whole.
        mgr.trees.push_model_trees()
        self.assertEqual(list(self.pushed(mgr)), ["ws-azure", "ws-scorecards"])
        self.assertEqual(mgr.state.withheld_this_run, set())
        # Forgotten with the run: the next one decides again.
        self.holds_something_of_jira(mgr)
        mgr.trees.push_model_trees()
        self.assertIn("ArchitectureScorecard", mgr.state.withheld_this_run)

    def test_a_source_synced_as_a_flat_catalogue_does_not_either(self) -> None:
        mgr = bare_manager([self.scorecards, self.cloud(), self.empty()], self.flags)
        mgr.state.extracted_records = {"Jira": [{"id": "SYNC-1"}]}
        mgr.trees.push_model_trees()
        self.assertEqual(list(self.pushed(mgr)), ["ws-azure", "ws-scorecards"])
        self.assertEqual(mgr.state.withheld_this_run, set())

    def test_an_empty_read_that_may_be_partial_leaves_the_scorecards_as_they_were(self) -> None:
        for label, tripped in (("unconfirmed", False), ("breaker tripped", True)):
            with self.subTest(label):
                mgr = bare_manager([self.scorecards, self.cloud(), self.empty()], self.flags)
                if tripped:
                    mgr.state.extracted_records = {"Jira": [{"id": "SYNC-1"}]}
                    scripted(mgr.state.lifecycle).tripped_sources = frozenset({"Jira"})
                self.holds_something_of_jira(mgr)
                with self.assertLogs("test.SyncManager", "WARNING"):
                    mgr.trees.push_model_trees()
                self.assertEqual(list(self.pushed(mgr)), ["ws-azure"])
                self.assertEqual(mgr.state.withheld_this_run, {"Jira", "ArchitectureScorecard"})

    def test_a_whole_run_publishes_its_scorecards_to_the_read_model(self) -> None:
        mgr = bare_manager([self.scorecards, self.cloud()], self.flags)
        mgr.state.read_model = MagicMock()
        mgr.run()
        self.assertEqual(list(self.pushed(mgr)), ["ws-azure", "ws-scorecards"])
        # The trees are let go before the read model is published; the rows
        # were taken from them first.
        self.assertEqual(mgr.state.pushed_trees, {})
        run_id, cards, findings = mgr.state.read_model.publish_scorecards.call_args.args
        self.assertEqual(run_id, mgr.state.run_id)
        self.assertEqual([card["application"] for card in cards], [APP])
        self.assertEqual([row["scorecard_rule_id"] for row in findings], ["REL-01"])
        # Scored when the run started, which its ID says: not when it was written.
        started = run_started_at(mgr.state.run_id or "")
        assert started is not None
        self.assertEqual(cards[0]["scorecard_scored_at"], f"{started:%Y-%m-%dT%H:%M:%SZ}")
        self.assertEqual(
            self.pushed(mgr)["ws-scorecards"][1].extra_fields["scorecard_scored_at"],
            cards[0]["scorecard_scored_at"],
        )

    def test_a_whole_run_with_no_application_publishes_an_empty_set(self) -> None:
        # Every source was read whole and none of its resources is tagged: the
        # read model is told there are no scorecards, where saying nothing
        # would leave those of applications that are gone on show.
        untagged = self.cloud([make_node("vm", "vm", 0, "Azure", resource_type="VM")])
        mgr = bare_manager([self.scorecards, untagged], self.flags)
        mgr.state.read_model = MagicMock()
        mgr.run()
        self.assertEqual([len(tree) for tree in self.pushed(mgr).values()], [1, 1])
        run_id, cards, findings = mgr.state.read_model.publish_scorecards.call_args.args
        self.assertEqual((run_id, cards, findings), (mgr.state.run_id, [], []))

    def test_a_run_that_was_not_read_whole_leaves_the_published_scorecards(self) -> None:
        failed = self.cloud(APIError("Azure Fetch Failed: denied"))
        mgr = bare_manager([self.scorecards, failed], self.flags)
        mgr.state.read_model = MagicMock()
        with self.assertLogs("test.SyncManager", "WARNING"):
            mgr.run()
        self.assertIn("ArchitectureScorecard", mgr.state.withheld_this_run)
        mgr.state.read_model.publish_scorecards.assert_not_called()

    def test_a_whole_run_that_pushed_no_scorecards_publishes_none(self) -> None:
        mgr = bare_manager([self.cloud()], self.flags)
        mgr.state.read_model = MagicMock()
        mgr.run()
        mgr.state.read_model.publish_run_results.assert_called_once()
        mgr.state.read_model.publish_scorecards.assert_not_called()


class TestReadModel(unittest.TestCase):
    def nodes(self) -> List[ResourceNode]:
        trees = {
            "Azure": [resource("vm-1", replicas=1)],
            "ServiceNow": [application_record()],
        }
        return scorecard_tree(book(), trees)

    def test_a_pushed_tree_gives_a_row_per_scorecard_and_per_finding(self) -> None:
        cards, findings = read_model_rows(self.nodes())
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertEqual((card["application"], card["name"]), (APP, "APM10001 Payments"))
        self.assertEqual(card["waf_reliability_score"], 0)
        # Not assessed is empty, never zero.
        self.assertIsNone(card["waf_security_score"])
        self.assertIn("Security", card["waf_pillars_not_assessed"])
        self.assertEqual(
            card["scorecard_failed_rules"], "REL-05 Workload runs at least two replicas"
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual((finding["application"], finding["scorecard_rule_id"]), (APP, "REL-05"))
        self.assertEqual(finding["scorecard_nist_objectives"], "Continue")
        self.assertEqual(finding["scorecard_failing_sample"], "vm-1")

    def test_every_row_key_is_a_described_column(self) -> None:
        cards, findings = read_model_rows(self.nodes())
        for rows, table, columns in (
            (cards, TABLE_SCORECARDS, READ_MODEL_SCORECARD_COLUMNS),
            (findings, TABLE_SCORECARD_FINDINGS, READ_MODEL_FINDING_COLUMNS),
        ):
            with self.subTest(table=table):
                self.assertEqual(TABLES[table][0], columns)
                named = [name for name, _ in columns]
                self.assertEqual(["run_id", *rows[0]], named[:-1])
                described = {*READ_MODEL_COLUMN_COMMENTS, "run_id", "name", "published_at"}
                self.assertLessEqual(set(named), described)
        types = dict(READ_MODEL_SCORECARD_COLUMNS)
        self.assertEqual(types["waf_overall_score"], "BIGINT")
        self.assertEqual(types["waf_pillars_not_assessed"], "STRING")
        self.assertEqual(dict(READ_MODEL_FINDING_COLUMNS)["scorecard_rule_weight"], "BIGINT")
        self.assertFalse(any("'" in text for text in READ_MODEL_COLUMN_COMMENTS.values()))
        self.assertEqual(scorecard_fields.READ_MODEL_SCORECARDS_VIEW, "v_architecture_scorecards")

    def test_the_findings_view_follows_the_newest_run_of_the_scorecards(self) -> None:
        from ardoq_sync.sync import read_model

        quoted = "`c`.`s`.`architecture_scorecard_findings`"
        view = read_model._view(TABLE_SCORECARD_FINDINGS, quoted)
        self.assertIn(f"FROM {quoted} WHERE run_id = ", view)
        # Not its own newest run: a run with no finding would leave the last
        # run's failures on show.
        self.assertTrue(
            view.endswith("(SELECT max(run_id) FROM `c`.`s`.`architecture_scorecards`)"), view
        )
        own = read_model._view(TABLE_SCORECARDS, "`c`.`s`.`architecture_scorecards`")
        self.assertTrue(
            own.endswith(
                "(SELECT max(run_id) FROM `c`.`s`.`architecture_scorecards`) AND application <> ''"
            ),
            own,
        )

    def test_a_run_with_no_application_empties_both_views(self) -> None:
        import sqlite3
        from contextlib import closing

        from ardoq_sync.sync import read_model

        tables = {TABLE_SCORECARDS: "cards", TABLE_SCORECARD_FINDINGS: "findings"}

        def shown(connection: sqlite3.Connection, table: str) -> List[Any]:
            query = read_model._view(table, tables[table], tables[TABLE_SCORECARDS])
            return [row[1] for row in connection.execute(query)]

        with closing(sqlite3.connect(":memory:")) as connection:
            for table, name in tables.items():
                columns = ", ".join(column for column, _ in read_model_tables.TABLES[table][0])
                connection.execute(f"CREATE TABLE {name} ({columns})")
            connection.execute("INSERT INTO cards (run_id, application) VALUES ('1', 'APM1')")
            connection.execute("INSERT INTO findings (run_id, application) VALUES ('1', 'APM1')")
            self.assertEqual(shown(connection, TABLE_SCORECARDS), ["APM1"])
            self.assertEqual(shown(connection, TABLE_SCORECARD_FINDINGS), ["APM1"])
            # The row a whole run writes when it found no application to score.
            marker = scorecard_fields.READ_MODEL_NO_APPLICATION
            connection.execute("INSERT INTO cards (run_id, application) VALUES ('2', ?)", (marker,))
            self.assertEqual(shown(connection, TABLE_SCORECARDS), [])
            self.assertEqual(shown(connection, TABLE_SCORECARD_FINDINGS), [])


# The scorecards' use case, wherever the catalogue numbers it.
UC = scorecard_use_cases.USE_CASE_ID


class TestGating(unittest.TestCase):
    """With the scorecards off, nothing of theirs is asked of a tenant."""

    REPORTS = (
        "Well-Architected Scorecard",
        "Cyber Resiliency Scorecard",
        "Scorecard Findings by Pillar",
    )

    def test_the_flag_is_what_switches_the_product_on(self) -> None:
        self.assertEqual(products_switched_on(FakeFlags()), ())
        on = FakeFlags(**{FF_CONNECTOR_ARCHITECTURE_SCORECARD: True})
        self.assertEqual(products_switched_on(on), (PRODUCT_SCORECARD,))
        self.assertEqual(ardoq_use_cases.SCORECARD, PRODUCT_SCORECARD)

    def test_off_the_sync_owns_none_of_the_scorecard_fields(self) -> None:
        # A default makes the sync the owner of a field, which it empties where
        # it has no value: with the scorecards off, a field of the same name a
        # workspace keeps by hand is left alone, as before the scorecards.
        registry, defaults = RegistryManager.merged_attributes({})
        full = EngineSettings(attribute_registry=registry, attribute_registry_defaults=defaults)
        fields = {DEFAULT_ATTRIBUTE_REGISTRY[name] for name in scorecard_fields.ALL_ATTRIBUTES}
        self.assertEqual(len(fields), 34)

        def owned(settings: EngineSettings) -> Set[str]:
            sources = (scorecard_fields.SOURCE_NAME, "AWS", "ServiceNow", "TerraformCloud")
            return ArdoqModelMapper.owned_fields(settings).union(
                *(ArdoqModelMapper.default_owned_fields(source, settings) for source in sources)
            )

        others = every_gated_flag_on()
        on = ardoq_settings(FakeFlags(**others), full)
        self.assertIs(on, full)
        self.assertTrue(fields <= owned(on))
        off = ardoq_settings(
            FakeFlags(**{**others, FF_CONNECTOR_ARCHITECTURE_SCORECARD: False}), full
        )
        self.assertEqual(owned(off), owned(full) - fields)
        self.assertEqual(set(off.attribute_registry.values()) & fields, set())
        # What is owned with the flag off is what a registry that never held
        # the scorecards owns.
        before = {k: v for k, v in registry.items() if k not in scorecard_fields.ALL_ATTRIBUTES}
        without = EngineSettings(
            attribute_registry=before,
            attribute_registry_defaults=defaults - set(scorecard_fields.ALL_ATTRIBUTES),
        )
        self.assertEqual(owned(off), owned(without))

    def test_off_the_blueprint_holds_nothing_of_the_scorecards(self) -> None:
        off = build_blueprint()
        self.assertEqual(set(self.REPORTS) & {r["name"] for r in off["reports"]}, set())
        self.assertEqual(set(self.REPORTS) & set(ardoq_use_cases.EXPECTED_REPORT_NAMES), set())
        self.assertNotIn(UC, [u["id"] for u in off["useCases"]])
        self.assertEqual([v for v in off["viewpoints"] if "Heat Map" in v["name"]], [])
        widgets = [w for d in off["dashboards"] for w in d["widgets"]]
        self.assertEqual([w for w in widgets if w["workspace"] == "architecture_scorecard"], [])
        self.assertFalse(any(UC in d["useCases"] for d in off["dashboards"]))
        workspace = off["workspaces"]["architecture_scorecard"]
        self.assertEqual((workspace["componentTypes"], workspace["fields"]), ([], []))
        # No use case that is always wanted names a scorecard field or workspace.
        for use_case in off["useCases"]:
            with self.subTest(use_case=use_case["id"]):
                self.assertNotIn("architecture_scorecard", use_case["workspaces"])
                self.assertFalse([f for f in use_case["fields"] if f.startswith(("WAF_", "NIST_"))])

    def test_on_the_blueprint_holds_the_reports_the_heat_maps_and_the_widgets(self) -> None:
        on = build_blueprint(products=(PRODUCT_SCORECARD,))
        self.assertLessEqual(set(self.REPORTS), {r["name"] for r in on["reports"]})
        use_case = next(u for u in on["useCases"] if u["id"] == UC)
        self.assertEqual(use_case["reports"], list(self.REPORTS))
        self.assertEqual(use_case["workspaces"], ["architecture_scorecard"])
        self.assertEqual(use_case["products"], [PRODUCT_SCORECARD])
        self.assertEqual(
            [v["name"] for v in on["viewpoints"] if v["useCase"] == UC],
            ["Well-Architected Heat Map", "Cyber Resiliency Heat Map"],
        )
        shown = {
            d["name"]: [
                w["field"] for w in d["widgets"] if w["workspace"] == "architecture_scorecard"
            ]
            for d in on["dashboards"]
        }
        # The enterprise, infrastructure and security architects, and FinOps.
        self.assertEqual(
            sorted(name for name, fields in shown.items() if fields),
            ["Architecture Review Board", "CISO Risk and Threat", "CTO Technology", "FinOps Cost"],
        )
        workspace = on["workspaces"]["architecture_scorecard"]
        self.assertEqual(
            workspace["componentTypes"],
            ["Application Scorecard", "Scorecard Finding", "Scorecard Set"],
        )
        held = {field["name"] for field in workspace["fields"]}
        self.assertLessEqual({ardoq_field(name) for name in ALL_ATTRIBUTES}, held)
        self.assertLessEqual(set(use_case["fields"]), held)

    def test_everything_but_the_scorecards_is_the_same_on_and_off(self) -> None:
        off = build_blueprint()
        on = build_blueprint(products=(PRODUCT_SCORECARD,))
        on["useCases"] = [u for u in on["useCases"] if u["id"] != UC]
        on["reports"] = [r for r in on["reports"] if r["name"] not in self.REPORTS]
        on["viewpoints"] = [v for v in on["viewpoints"] if v["useCase"] != UC]
        for dashboard in on["dashboards"]:
            dashboard["useCases"] = [u for u in dashboard["useCases"] if u != UC]
            dashboard["widgets"] = [
                w for w in dashboard["widgets"] if w["workspace"] != "architecture_scorecard"
            ]
        on["workspaces"]["architecture_scorecard"] = off["workspaces"]["architecture_scorecard"]
        self.assertEqual(on, off)


if __name__ == "__main__":
    unittest.main()
