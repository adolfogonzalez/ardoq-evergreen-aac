"""The typed evidence views read only what the platform writes: every field a view
reads from an envelope's content is a key of the findings the drift engine, the
policy engine, the architecture connector and the threat-intel enricher produce."""

import json
import re
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set

import duckdb
from _fakewarehouse import SPARK_MACROS, for_duckdb
from test_canonical_site_rotation import SIGNING_KEY, RotationScenario, batch, workload
from test_drift import ARM_DB, ARM_UNMODELLED, GROUPING_NODE, DriftTestCase, aws_node, azure_node
from test_drift import manifest as drift_manifest
from test_intel_enricher import LOG4J_CPE, EnricherTestCase, component, fake_gti, gti_vuln
from test_resiliency_drift import ResiliencyDriftCase
from test_resiliency_drift import azure_node as resilient_azure_node
from test_resiliency_drift import model as resiliency_model

from ardoq_sync.canonical import site_rotation
from ardoq_sync.canonical.classification import _DEPTH_SQL
from ardoq_sync.canonical.site_rotation_moves import MOVE_NAMES
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.main import DRIFT_EVIDENCE_CATEGORY
from ardoq_sync.sync.evidence_views import (
    _INTEL_OBJECT_FIELDS,
    DATA_QUALITY_VIEW,
    DRIFT_CATEGORY,
    DRIFT_FINDINGS_VIEW,
    EVIDENCE_VIEWS,
    POLICY_CATEGORY,
    POLICY_VIOLATIONS_VIEW,
    SITE_ROTATION_CATEGORY,
    SITE_ROTATIONS_VIEW,
    THREAT_CATEGORIES,
    THREAT_EXPOSURES_VIEW,
    EvidenceArray,
    EvidenceView,
    intel_key_fault,
)
from ardoq_sync.sync.manager_handoff import (
    ARCHITECTURE_POLICY_EVIDENCE_CATEGORY,
    THREAT_INTEL_EVIDENCE_CATEGORY,
    THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY,
)

TODAY = date(2026, 11, 7)
_FIELD = re.compile(r"\bf\.(\w+)")


def keys_of(items: Iterable[Dict[str, Any]]) -> Set[str]:
    return {key for item in items for key in item}


class EvidenceViewCase(unittest.TestCase):
    def assert_reads_what_is_written(self, array: EvidenceArray, written: Dict[str, Any]) -> None:
        with self.subTest(array=array.path):
            self.assertIn(array.path, written, f"content has no {array.path}")
            items = written[array.path]
            self.assertTrue(items, f"the fixture produced no {array.path}")
            declared = {name for name, _ in array.fields}
            self.assertEqual(sorted(declared - keys_of(items)), [])
            read = {m for expr in array.select.values() for m in _FIELD.findall(expr)}
            self.assertEqual(sorted(read - declared), [])


class TestDriftFindings(DriftTestCase, EvidenceViewCase):
    def content(self) -> Dict[str, Any]:
        found = self.drift(
            drift_manifest(
                ("db", {"provider": "azure", "resourceId": ARM_DB}),
                (
                    "orders",
                    {
                        "provider": "aws",
                        "resourceId": "orders-db",
                        "resourceType": "AWS::EC2::Instance",
                        "properties": {"Engine": "postgres", "MultiAZ": True},
                    },
                ),
            ),
            {
                "azure": [GROUPING_NODE, azure_node(ARM_UNMODELLED, "microsoft.web/sites")],
                "aws": [aws_node("orders-db", {"Engine": "mysql"})],
            },
        ).to_dict()
        resiliency = ResiliencyDriftCase("setUp")
        resiliency.setUp()
        self.addCleanup(resiliency.doCleanups)
        report = resiliency.drift(
            resiliency_model({"multiZone": True}, {"provider": "azure", "resourceId": ARM_DB}),
            {
                "azure": [
                    resilient_azure_node(
                        ARM_DB, "microsoft.documentdb/databaseaccounts", {"zones": ["1"]}
                    )
                ]
            },
        ).to_dict()
        found["resiliencyDrift"] = report["resiliencyDrift"]
        found["resiliencyNotObservable"] = report["resiliencyNotObservable"]
        return found

    def test_every_field_the_view_reads_is_written(self) -> None:
        content = self.content()
        for array in DRIFT_FINDINGS_VIEW.arrays:
            self.assert_reads_what_is_written(array, content)


class TestAnsiSafeCounts(unittest.TestCase):
    def test_counts_read_from_evidence_text_are_try_cast(self) -> None:
        # Under ANSI mode one value that was not a number failed
        # the whole view.
        for view in (POLICY_VIOLATIONS_VIEW, DATA_QUALITY_VIEW):
            body = view.body("`arch`.`ardoq`.`v_evidence`")
            with self.subTest(view=view.name):
                self.assertIn("try_cast(get_json_object(e.content,", body)
                self.assertNotIn(" CAST(get_json_object(", body)
        self.assertTrue(_DEPTH_SQL.startswith("try_cast("))


class TestPolicyViolations(EvidenceViewCase):
    def test_every_field_the_view_reads_is_written(self) -> None:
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
                str(path), "ws", today=TODAY, enforce_risk_policy=False
            )
            connector.fetch_resource_tree()
        # The envelope SyncHandoffPublisher.record_policy_evidence writes.
        report = connector.last_policy_report
        self.assertIsNotNone(report)
        assert report is not None
        content: Dict[str, Any] = {
            **report.to_dict(),
            "riskPolicy": connector.last_risk_summary,
            "riskPolicyViolations": connector.last_risk_violations,
        }
        for array in POLICY_VIOLATIONS_VIEW.arrays:
            self.assert_reads_what_is_written(array, content)
        body = POLICY_VIOLATIONS_VIEW.body("`a`.`b`.`evidence`")
        for key in content["riskPolicy"]:
            self.assertIn(f"$.content.riskPolicy.{key}", body)


class TestThreatExposures(EnricherTestCase, EvidenceViewCase):
    def test_every_field_the_view_reads_is_written(self) -> None:
        _, report = self.enrich(
            [component(technologies=[{"name": "Apache Log4j", "cpe": LOG4J_CPE}])],
            gti=fake_gti(search=[gti_vuln()]),
        )
        content = report.to_evidence()
        for array in THREAT_EXPOSURES_VIEW.arrays:
            self.assert_reads_what_is_written(array, content)
        objects = content["objects"]
        self.assertEqual(sorted({name for name, _ in _INTEL_OBJECT_FIELDS} - keys_of(objects)), [])
        object_keys = {obj["key"] for obj in objects}
        for exposure in content["exposures"]:
            with self.subTest(exposure=exposure["intel"]):
                self.assertIn(exposure["intel"], object_keys)
        self.assertTrue(any("exploitation_state" in obj["attributes"] for obj in objects))


class TestSiteRotations(EvidenceViewCase):
    """``v_evidence_site_rotations`` over the envelopes the ledger of ADR 0033 writes."""

    scenario: RotationScenario

    @classmethod
    def setUpClass(cls) -> None:
        cls.scenario = RotationScenario()
        cls.scenario.run(0, workload("w1", "eu-west-1"), workload("w2", "eu-west-1"))
        cls.scenario.run(4, workload("w1", "eu-west-2"), workload("w2", "eu-west-3"))
        cls.scenario.run(8, workload("w1", "eu-west-1"), workload("w2", "eu-west-3"))

    def test_every_field_the_view_reads_is_written(self) -> None:
        (array,) = SITE_ROTATIONS_VIEW.arrays
        self.assertEqual(array.categories, (site_rotation.EVIDENCE_CATEGORY,))
        self.assertEqual(SITE_ROTATION_CATEGORY, site_rotation.EVIDENCE_CATEGORY)
        self.assertEqual(tuple(name for name, _ in array.fields), MOVE_NAMES)
        self.assertEqual(array.fields, site_rotation.MOVE_FIELDS)
        for envelope in self.scenario.files.envelopes():
            self.assert_reads_what_is_written(array, envelope["content"])

    def test_it_gives_one_row_for_each_rotation_an_envelope_holds(self) -> None:
        connection = duckdb.connect()
        for macro in SPARK_MACROS:
            connection.execute(f"CREATE MACRO {macro}")
        connection.execute(
            "CREATE TABLE evidence (evidence_id VARCHAR, category VARCHAR, source VARCHAR, "
            "created_at TIMESTAMP, sha256 VARCHAR, signed BOOLEAN, content VARCHAR)"
        )
        for path, text in self.scenario.files.files.items():
            envelope = json.loads(text)
            created = datetime.fromisoformat(envelope["createdAt"]).replace(tzinfo=None)
            connection.execute(
                "INSERT INTO evidence VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    Path(path).stem,
                    envelope["category"],
                    envelope["source"],
                    created,
                    envelope["sha256"],
                    envelope["hmacSha256"] is not None,
                    text,
                ],
            )
        # An envelope of another category is not read.
        connection.execute(
            "INSERT INTO evidence SELECT 'other', 'data_quality', source, created_at, sha256, "
            "signed, content FROM evidence LIMIT 1"
        )
        names = [name for name, _ in SITE_ROTATIONS_VIEW.columns]
        self.assertEqual(
            names,
            [
                "evidence_id",
                "created_at",
                "sha256",
                "signed",
                "batch_id",
                "observed_at",
                *MOVE_NAMES,
            ],
        )
        body = for_duckdb(SITE_ROTATIONS_VIEW.body("evidence"))
        found = [
            dict(zip(names, row, strict=True))
            for row in connection.execute(
                f"SELECT * FROM ({body}) ORDER BY observed_at, to_site"  # noqa: S608
            ).fetchall()
        ]
        ledger_rows = self.scenario.rotations()
        self.assertEqual(len(found), 3)
        self.assertEqual(len(found), len(ledger_rows))
        start = datetime(2026, 11, 1, 6)
        for row, kept in zip(found, ledger_rows, strict=True):
            self.assertEqual(row["evidence_id"], kept["evidence_id"])
            self.assertEqual(row["sha256"], kept["evidence_sha256"])
            self.assertIs(row["signed"], True)
            self.assertEqual(row["batch_id"], kept["batch_id"])
            for name in MOVE_NAMES:
                self.assertEqual(row[name], kept[name], name)
        self.assertEqual(
            [(row["batch_id"], row["observed_at"]) for row in found],
            [
                (batch(4), start + timedelta(hours=4)),
                (batch(4), start + timedelta(hours=4)),
                (batch(8), start + timedelta(hours=8)),
            ],
        )
        self.assertEqual(len({row["evidence_id"] for row in found}), 2)
        self.assertTrue(SIGNING_KEY)


class TestCategories(unittest.TestCase):
    def test_each_view_reads_the_category_its_writer_files_under(self) -> None:
        # read_model cannot import its writers (the manager imports read_model).
        self.assertEqual(DRIFT_CATEGORY, DRIFT_EVIDENCE_CATEGORY)
        self.assertEqual(POLICY_CATEGORY, ARCHITECTURE_POLICY_EVIDENCE_CATEGORY)
        self.assertEqual(
            THREAT_CATEGORIES,
            (THREAT_INTEL_EVIDENCE_CATEGORY, THREAT_INTEL_PARTIAL_EVIDENCE_CATEGORY),
        )


class TestRenderedViews(unittest.TestCase):
    EVIDENCE = "`arch`.`inventory`.`evidence`"

    def parts(self, view: EvidenceView) -> List[str]:
        return view.body(self.EVIDENCE).split(" UNION ALL ")

    def test_each_array_is_one_part_selecting_every_column_in_order(self) -> None:
        for view in EVIDENCE_VIEWS:
            parts = self.parts(view)
            with self.subTest(view=view.name):
                self.assertEqual(len(parts), len(view.arrays))
                for part, array in zip(parts, view.arrays, strict=True):
                    select = part.split(" FROM ", 1)[0]
                    aliases = re.findall(r" AS (\w+)(?:,|$)", select)
                    expected = [n for n, _ in view.columns][4:]
                    self.assertEqual(aliases, expected)
                    self.assertTrue(select.startswith("SELECT e.evidence_id, e.created_at"))
                    self.assertIn(f"'$.content.{array.path}'", part)
                    self.assertIn(self.EVIDENCE, part)
                    self.assertIn(" e LATERAL VIEW explode(", part)
                    for category in array.categories:
                        self.assertIn(f"'{category}'", part.rsplit("WHERE", 1)[1])

    def test_columns_an_array_does_not_supply_are_typed_nulls(self) -> None:
        phantom = self.parts(DRIFT_FINDINGS_VIEW)[0]
        self.assertIn("CAST(NULL AS STRING) AS severity", phantom)
        policy = self.parts(POLICY_VIOLATIONS_VIEW)[0]
        self.assertIn("CAST(NULL AS STRING) AS risk_id", policy)

    def test_ccc_controls_are_a_typed_array_where_a_finding_carries_them(self) -> None:
        drift = self.parts(DRIFT_FINDINGS_VIEW)
        self.assertIn("CAST(NULL AS ARRAY<STRING>) AS ccc_control_ids", drift[0])
        for part in drift[3:]:
            self.assertIn("f.cccControlIds AS ccc_control_ids", part)
            self.assertIn("cccControlIds: ARRAY<STRING>", part)
        violations, risks = self.parts(POLICY_VIOLATIONS_VIEW)
        self.assertIn("f.cccControlIds AS ccc_control_ids", violations)
        self.assertIn("CAST(NULL AS ARRAY<STRING>) AS ccc_control_ids", risks)

    def test_aigf_mitigations_are_a_typed_array_beside_the_ccc_controls(self) -> None:
        drift = self.parts(DRIFT_FINDINGS_VIEW)
        self.assertIn("CAST(NULL AS ARRAY<STRING>) AS aigf_control_ids", drift[0])
        for part in drift[3:]:
            self.assertIn("f.aigfControlIds AS aigf_control_ids", part)
            self.assertIn("aigfControlIds: ARRAY<STRING>", part)
        violations, risks = self.parts(POLICY_VIOLATIONS_VIEW)
        self.assertIn("f.aigfControlIds AS aigf_control_ids", violations)
        self.assertIn("CAST(NULL AS ARRAY<STRING>) AS aigf_control_ids", risks)
        for view in (DRIFT_FINDINGS_VIEW, POLICY_VIOLATIONS_VIEW):
            names = [name for name, _ in view.columns]
            self.assertEqual(names[-2:], ["ccc_control_ids", "aigf_control_ids"])

    def test_every_view_column_is_described(self) -> None:
        for view in EVIDENCE_VIEWS:
            with self.subTest(view=view.name):
                semantics = view.semantics()
                self.assertEqual([c for c, _ in semantics.columns], [n for n, _ in view.columns])

    def test_threat_exposures_look_up_their_intel_object_in_a_map(self) -> None:
        # Each exposure scanned every intel object of its envelope, three times.
        body = THREAT_EXPOSURES_VIEW.body(self.EVIDENCE)
        self.assertNotIn("filter(e.intel_objects", body)
        self.assertEqual(body.count("map_from_entries("), 1)
        self.assertIn("o -> o.key IS NOT NULL), o -> struct(o.key, o))) AS intel_objects", body)
        self.assertIn("try_element_at(e.intel_objects, f.intel).provider AS provider", body)
        self.assertIn(
            "try_element_at(e.intel_objects, f.intel).attributes['exploitation_state'] "
            "AS exploitation_state",
            body,
        )

    def test_an_envelope_whose_intel_keys_cannot_be_a_map_is_told_apart(self) -> None:
        def envelope(category: str, *keys: object) -> Dict[str, object]:
            return {"category": category, "content": {"objects": [{"key": k} for k in keys]}}

        for category in THREAT_CATEGORIES:
            with self.subTest(category=category):
                self.assertIsNone(intel_key_fault(envelope(category, "a", "b", None, None)))
                self.assertEqual(
                    intel_key_fault(envelope(category, "a", "b", "a")), "DuplicateIntelKey"
                )
                # Read as text in the view, 1 is "1" and would meet the "1" beside it.
                for key in (1, 1.5, True, ["a"], {"a": 1}):
                    self.assertEqual(
                        intel_key_fault(envelope(category, "1", key)), "IntelKeyNotText", key
                    )
        self.assertIsNone(intel_key_fault(envelope("architecture_drift", "a", "a", 1)))
        for content in (None, {}, {"objects": "none"}, {"objects": ["a", "a"]}):
            with self.subTest(content=content):
                self.assertIsNone(intel_key_fault({"category": "threat_intel", "content": content}))


class TestMcpFindingsParity(unittest.TestCase):
    def test_every_mcp_finding_row_includes_all_view_columns_defaulting_unset_to_none(self) -> None:
        from ardoq_sync.mcp import findings

        drift_rows = findings.drift_findings(
            {
                "category": DRIFT_CATEGORY,
                "content": {
                    "phantom": [{"elementId": "db", "provider": "aws", "resourceId": "arn:1"}],
                    "shadow": [
                        {
                            "provider": "azure",
                            "resourceId": "/s/1",
                            "name": "legacy",
                            "resourceType": "site",
                        }
                    ],
                },
            }
        )
        expected_drift = [name for name, _ in DRIFT_FINDINGS_VIEW.columns[4:]]
        self.assertEqual(len(drift_rows), 2)
        for row in drift_rows:
            self.assertEqual(list(row), expected_drift)
        self.assertIsNone(drift_rows[0]["severity"])
        self.assertIsNone(drift_rows[0]["ccc_control_ids"])

        policy_rows = findings.policy_violations(
            {
                "category": POLICY_CATEGORY,
                "content": {
                    "riskPolicy": {"elevated": 2, "exceptionsExpiring30d": 0},
                    "violations": [
                        {
                            "rule": "approved-technology",
                            "severity": "warning",
                            "elementId": "api",
                            "message": "unapproved",
                        }
                    ],
                    "riskPolicyViolations": [{"riskId": "RISK-1", "message": "missing control"}],
                },
            }
        )
        expected_policy = [name for name, _ in POLICY_VIOLATIONS_VIEW.columns[4:]]
        self.assertEqual(len(policy_rows), 2)
        self.assertEqual(len(expected_drift) + len(expected_policy), 22)
        for row in policy_rows:
            self.assertEqual(list(row), expected_policy)
            self.assertEqual((row["elevated_risks"], row["exceptions_expiring_30d"]), (2, 0))
        self.assertIsNone(policy_rows[0]["risk_id"])
        self.assertIsNone(policy_rows[1]["element_id"])

        exposure_rows = findings.threat_exposures(
            {
                "category": "threat_intel",
                "content": {
                    "objects": [
                        {
                            "key": "vuln-1",
                            "provider": "gti",
                            "cveId": "CVE-2026-0001",
                            "attributes": {"exploitation_state": "Wide"},
                        }
                    ],
                    "exposures": [{"component": "api", "intel": "vuln-1", "match": "cpe"}],
                },
            }
        )
        expected_exposure = [name for name, _ in THREAT_EXPOSURES_VIEW.columns[4:]]
        self.assertEqual(len(exposure_rows), 1)
        self.assertEqual(list(exposure_rows[0]), expected_exposure)
        self.assertEqual(exposure_rows[0]["category"], "threat_intel")
        self.assertIsNone(exposure_rows[0]["matched_on"])

    def test_matching_treats_only_none_as_empty_and_preserves_false_and_zero(self) -> None:
        from ardoq_sync.mcp import findings

        rows: List[Dict[str, Any]] = [
            {"id": "bool-false", "flag": False, "count": 1, "note": None},
            {"id": "int-zero", "flag": True, "count": 0, "note": None},
            {"id": "all-none", "flag": None, "count": None, "note": None},
        ]
        self.assertEqual(
            [r["id"] for r in findings.matching(rows, {"flag": "false"}, 10)["items"]],
            ["bool-false"],
        )
        self.assertEqual(
            [r["id"] for r in findings.matching(rows, {"count": "0"}, 10)["items"]],
            ["int-zero"],
        )
        self.assertEqual(findings.matching(rows, {"note": "none"}, 10)["items"], [])


if __name__ == "__main__":
    unittest.main()
