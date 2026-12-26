"""Every evidence envelope the package writes, as a masked deployment publishes
it (ADR 0061): built by the code that writes it, masked, and searched for what
its fixture holds. A key no part of the classification names fails here before
it is published under a pseudonym."""

import json
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, cast
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, as_mock
from test_canonical_site_rotation import RotationScenario, workload
from test_data_quality import TestTaskFive
from test_drift import ARM_DB, ARM_UNMODELLED
from test_evidence_views import TestDriftFindings

from ardoq_sync.architecture.ardoq_judgement import EVIDENCE_CATEGORY as READINESS_CATEGORY
from ardoq_sync.architecture.ardoq_judgement import ReadinessCheck
from ardoq_sync.canonical.data_quality import CANONICAL_DATA_QUALITY_CATEGORY
from ardoq_sync.canonical.site_rotation import EVIDENCE_CATEGORY as ROTATION_CATEGORY
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.intel.enricher import ThreatIntelReport
from ardoq_sync.intel.models import Exposure, IntelLink, IntelObject
from ardoq_sync.main import DRIFT_EVIDENCE_CATEGORY
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.documents import masked_document, snake_case, unnamed_keys
from ardoq_sync.masking.pseudonyms import KIND_PLAIN, Pseudonymizer
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.sync.manager_handoff import (
    ARCHITECTURE_POLICY_EVIDENCE_CATEGORY,
    DATA_QUALITY_EVIDENCE_CATEGORY,
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
)
from ardoq_sync.sync.node_quality import SourceQuality
from ardoq_sync.sync.run_records import data_quality_evidence, policy_evidence
from ardoq_sync.utils.json_types import is_json_array

MASKER = Pseudonymizer(bytes.fromhex("11" * 32))
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)
HOST = "pay-db-prod-01.corp.example.com"
NODE_ID = f"vmware-vm-vm-1042:{HOST}"
ADDRESS = "10.20.30.40"
PERSON = "ada.lovelace@example.com"
ACCOUNT = "123456789012"
# What the fixtures hold that no masked reader may be shown.
REAL = (HOST, "pay-db-prod-01", ADDRESS, PERSON, ACCOUNT, ARM_DB, ARM_UNMODELLED)


def threat_intel() -> Dict[str, Any]:
    report = ThreatIntelReport(NOW, ["nvd", "kev"], components_considered=7)
    vulnerability = IntelObject.build(
        "nvd",
        "CVE-2026-0001",
        "vulnerability",
        "CVE-2026-0001",
        f"Seen on {ADDRESS}",
        cve_id="CVE-2026-0001",
        cpes=("cpe:2.3:a:postgresql:postgresql:14.0",),
        attributes={"cvss": "9.8", "exploited": "true"},
    )
    report.objects[vulnerability.key] = vulnerability
    report.links.add(IntelLink(vulnerability.key, "kev:CVE-2026-0001", "listed-by"))
    report.exposures.add(Exposure(NODE_ID, vulnerability.key, "cpe", "PostgreSQL"))
    report.errors.append(f"kev: arn:aws:iam::{ACCOUNT}:role/reader was refused")
    report.capped.append("nvd: 500 objects kept")
    return {"runId": "20261101T000000Z", **report.to_evidence()}


def data_quality() -> Dict[str, Any]:
    quality = SourceQuality("AWS", 4, 310, {"complete": 3, "incomplete": 1}, {"owner_email": 1})
    return data_quality_evidence("20261101T000000Z", {"AWS": quality}, 2)


def drift() -> Dict[str, Any]:
    """Every kind of drift finding, as ``main`` signs the report."""
    case = TestDriftFindings("test_every_field_the_view_reads_is_written")
    case.setUp()
    try:
        content = case.content()
    finally:
        case.doCleanups()
    violation = {"riskId": "RISK-0001", "message": f"{PERSON} accepted it"}
    return {**content, "riskPolicyViolations": [violation]}


def policy() -> Dict[str, Any]:
    """What ``record_policy_evidence`` signs for a manifest that breaks rules."""
    components = [
        {"id": "shop", "name": "Shop", "type": "System", "c4Level": "Context"},
        {"id": "Bad_Name", "name": "Bad", "type": "System", "c4Level": "Context"},
    ]
    risk = {
        "id": "RISK-0001",
        "category": "availability",
        "statement": "Zone loss.",
        "likelihood": "high",
        "impact": "high",
        "riskOwner": "sre",
        "reviewCadence": "quarterly",
        "componentIds": ["shop"],
    }
    document = {"schemaVersion": 2, "components": components, "risks": [risk]}
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / "manifest.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        connector = ArchitectureAsCodeConnector(
            str(path), "ws", today=date(2026, 11, 7), enforce_risk_policy=False
        )
        connector.fetch_resource_tree()
    content = policy_evidence(connector, "20261101T000000Z")
    assert content is not None and content["violations"] and content["riskPolicyViolations"]
    return content


def readiness() -> Dict[str, Any]:
    check = ReadinessCheck(
        "DEV", "estate", "field", "Technology_Owner", "missing", True, ("inventory",), "Add it."
    )
    return {
        "runId": "20261101T000000Z",
        "generatedAt": NOW.isoformat(timespec="seconds"),
        "blueprintVersion": "1",
        "environments": ["DEV"],
        "summary": {"missing": 1},
        "checks": [check.as_dict()],
    }


def site_rotation() -> Dict[str, Any]:
    scenario = RotationScenario()
    scenario.run(0, workload("w1", "eu-west-1"))
    scenario.run(4, workload("w1", "eu-west-2"))
    scenario.run(200, workload("w1", "eu-west-3"))
    envelopes = scenario.files.envelopes()
    assert envelopes, "the scenario recorded no rotation"
    merged: Dict[str, Any] = {}
    for envelope in envelopes:
        for key, value in envelope["content"].items():
            held = merged.setdefault(key, value)
            if is_json_array(held) and held is not value:
                held.extend(value)
    return merged


def canonical_data_quality() -> Dict[str, Any]:
    case = TestTaskFive("test_every_source_is_signed_with_the_canonical_key")
    store = MagicMock()
    case.reconcile(case.scored(), store)
    content: Dict[str, Any] = as_mock(store.write_evidence).call_args.args[2]
    return content


ENVELOPES: Mapping[str, Callable[[], Dict[str, Any]]] = {
    THREAT_INTEL_EVIDENCE_CATEGORY: threat_intel,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY: threat_intel,
    DATA_QUALITY_EVIDENCE_CATEGORY: data_quality,
    DRIFT_EVIDENCE_CATEGORY: drift,
    ARCHITECTURE_POLICY_EVIDENCE_CATEGORY: policy,
    READINESS_CATEGORY: readiness,
    ROTATION_CATEGORY: site_rotation,
    CANONICAL_DATA_QUALITY_CATEGORY: canonical_data_quality,
}


def keys_of(value: Any) -> List[str]:
    found: List[str] = []
    if isinstance(value, dict):
        for key, item in cast(Dict[str, Any], value).items():
            found.append(str(key))
            found.extend(keys_of(item))
    elif is_json_array(value):
        for item in value:
            found.extend(keys_of(item))
    return found


class TestEveryEnvelopeThePackageWrites(ConfigSandbox):
    def test_every_category_a_typed_view_reads_is_built_here(self) -> None:
        read = {
            category
            for view in EVIDENCE_VIEWS
            for array in view.arrays
            for category in array.categories
        }
        self.assertLessEqual(read, set(ENVELOPES))

    def test_every_key_of_every_envelope_is_named_in_the_classification(self) -> None:
        classification = load_classification()
        for category, build in ENVELOPES.items():
            with self.subTest(category=category):
                self.assertEqual(unnamed_keys(build(), classification), [])

    def test_nothing_real_is_left_in_a_masked_envelope(self) -> None:
        classification = load_classification()
        for category, build in ENVELOPES.items():
            content = build()
            masked = json.dumps(masked_document(content, MASKER, classification))
            for value in REAL:
                with self.subTest(category=category, value=value):
                    self.assertNotIn(value, masked)

    def test_the_fixtures_hold_what_is_looked_for(self) -> None:
        held = json.dumps([build() for build in ENVELOPES.values()])
        for value in REAL:
            with self.subTest(value=value):
                self.assertIn(value, held)

    def test_a_masked_envelope_keeps_its_shape_and_its_keys(self) -> None:
        classification = load_classification()
        for category, build in ENVELOPES.items():
            content = build()
            masked = masked_document(content, MASKER, classification)
            with self.subTest(category=category):
                self.assertEqual(keys_of(masked), keys_of(content))

    def test_what_a_reader_joins_and_filters_on_is_kept(self) -> None:
        classification = load_classification()
        masked = masked_document(threat_intel(), MASKER, classification)
        exposure = masked["exposures"][0]
        self.assertEqual(exposure["intel"], "nvd:CVE-2026-0001")
        self.assertEqual(exposure["match"], "cpe")
        # The component is the node's ID: the pseudonym the typed view shows.
        self.assertEqual(exposure["component"], MASKER.name(NODE_ID))
        self.assertEqual(masked["objects"][0]["attributes"], {"cvss": "9.8", "exploited": "true"})
        self.assertEqual(masked["componentsConsidered"], 7)
        self.assertEqual(masked["links"][0]["target"], "kev:CVE-2026-0001")

    def test_a_rotation_names_its_application_by_the_pseudonym_the_views_show(self) -> None:
        # The enterprise entity ID is minted with no key (ADR 0070): a masked
        # envelope holds the pseudonym a masked view holds for the same entity.
        content = site_rotation()
        masked = masked_document(content, MASKER, load_classification())
        real = [rotation["app_enterprise_entity_id"] for rotation in content["rotations"]]
        shown = [rotation["app_enterprise_entity_id"] for rotation in masked["rotations"]]
        self.assertTrue(real)
        for application in real:
            self.assertRegex(application, r"^ENT-[0-9a-f]{16}$")
            self.assertNotIn(application, json.dumps(masked))
        self.assertEqual(shown, [MASKER.shown_identifier(application) for application in real])
        # What tells one move from another, and one application's tag, is kept.
        for before, after in zip(content["rotations"], masked["rotations"], strict=True):
            self.assertEqual(after["rotation_id"], before["rotation_id"])
            self.assertEqual(after["dog_tag_apm"], before["dog_tag_apm"])

    def test_a_key_kept_whole_or_plain_is_one_the_file_lists(self) -> None:
        classification = load_classification()
        for key in classification.envelope_whole:
            self.assertEqual(key, snake_case(key))
        for key, kind in classification.envelope_keys.items():
            self.assertEqual(key, snake_case(key))
            if kind == KIND_PLAIN:
                self.assertNotIn(key, classification.view_columns)
                self.assertNotIn(key, classification.attributes)


if __name__ == "__main__":
    unittest.main()
