import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from unittest.mock import patch

from ardoq_sync.architecture import technology as technology_module
from ardoq_sync.architecture.technology import (
    MATCH_CPE,
    MATCH_DECLARED_CVE,
    MATCH_NAME,
    Technology,
    matches_cpe,
)
from ardoq_sync.intel.exposure_check import (
    Component,
    Finding,
    find_exposures,
    load_snapshot,
    main,
    match_exposures,
)
from ardoq_sync.store.evidence import EvidenceError, build_envelope

LOG4J_CPE = "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"
LOG4J_VULN = {
    "key": "GTI:vulnerability--cve-2021-44228",
    "kind": "vulnerability",
    "name": "CVE-2021-44228",
    "cveId": "CVE-2021-44228",
    "cpes": [LOG4J_CPE],
    "attributes": {"exploitation_state": "Wide"},
}
NGINX_VULN: Dict[str, Any] = {
    "key": "GTI:vulnerability--cve-2021-23017",
    "kind": "vulnerability",
    "name": "CVE-2021-23017",
    "cveId": "CVE-2021-23017",
    "cpes": [],
    "attributes": {"exploitation_state": "No Known"},
}


class ExposureCheckTestCase(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.dir = temp_dir.name
        self.manifest = self.write(
            "manifest.json",
            {
                "schemaVersion": 2,
                "components": [
                    {
                        "id": "portal",
                        "name": "Portal",
                        "type": "Application",
                        "technologies": [
                            {"name": "Apache Log4j", "cpe": LOG4J_CPE},
                            {"name": "nginx"},
                        ],
                    },
                    {
                        "id": "db",
                        "name": "DB",
                        "type": "Database",
                        "knownVulnerabilities": ["CVE-2021-44228"],
                    },
                ],
            },
        )

    def write(self, name: str, data: Dict[str, Any]):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        return path

    def snapshot(
        self,
        created_at: Optional[datetime] = None,
        key: str = "k",
        content: Optional[Dict[str, Any]] = None,
    ) -> str:
        content = content or {
            "objects": [LOG4J_VULN, NGINX_VULN],
            "exposures": [
                {
                    "component": "x",
                    "intel": NGINX_VULN["key"],
                    "match": "name",
                    "matchedOn": "nginx",
                }
            ],
        }
        created_at = created_at or datetime.now(timezone.utc)
        return self.write(
            "snapshot.json",
            build_envelope("threat_intel", "s", content, created_at, signing_key=key),
        )

    def run_main(self, *args: Any, env: Optional[Dict[str, str]] = None):
        # CI sets GITHUB_ACTIONS, which switches output to annotations; pin it.
        environment = {"GITHUB_ACTIONS": "false", **(env or {})}
        out = io.StringIO()
        with patch.dict(os.environ, environment, clear=False), redirect_stdout(out):
            code = main([self.manifest, "--snapshot", self.snapshot(), *args])
        return code, out.getvalue()


class TestFindings(ExposureCheckTestCase):
    def test_finds_cpe_name_and_declared_cve_exposures(self):
        findings = find_exposures(self.manifest, load_snapshot(self.snapshot(), None))
        summary = {(f.component, f.vulnerability, f.match) for f in findings}
        self.assertEqual(
            summary,
            {
                ("Portal", "CVE-2021-44228", "cpe"),
                ("Portal", "CVE-2021-23017", "name"),
                ("DB", "CVE-2021-44228", "declared-cve"),
            },
        )

    def test_warns_by_default_and_fails_on_exploited_when_asked(self):
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("WARNING: Portal is exposed to CVE-2021-44228", out)

        code, out = self.run_main("--fail-on", "exploited")
        self.assertEqual(code, 1)
        self.assertIn("ERROR: Portal is exposed to CVE-2021-44228", out)
        self.assertIn("WARNING: Portal is exposed to CVE-2021-23017", out)

    def test_github_annotations_are_emitted_in_actions(self):
        # Escaping itself is covered in test_github_actions.py.
        _, out = self.run_main(env={"GITHUB_ACTIONS": "true"})
        self.assertIn("::warning title=Threat intel exposure::", out)


class TestOneFindingPerMatch(unittest.TestCase):
    def test_a_cve_both_providers_name_is_one_finding_at_its_most_severe_state(self):
        # GTI and Sentinel each gave a finding, one exploited and
        # one not, for the same component and CVE.
        sentinel = {**LOG4J_VULN, "key": "Sentinel:cve-2021-44228", "attributes": {}}
        snapshot = {"objects": [sentinel, LOG4J_VULN], "exposures": []}
        components: List[Component] = [("DB", [], ["CVE-2021-44228"])]
        findings = match_exposures(components, snapshot)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].exploitation_state, "Wide")
        self.assertTrue(findings[0].exploited)


def _scan_every_vulnerability(
    components: List[Component], snapshot: Dict[str, Any]
) -> List[Finding]:
    """The matching rule written as the plain scan of every vulnerability."""
    named = {
        (str(e.get("matchedOn", "")).lower(), e.get("intel"))
        for e in snapshot["exposures"]
        if e.get("match") == MATCH_NAME
    }
    found: Set[Finding] = set()
    for name, technologies, known in components:
        for vuln in snapshot["objects"]:
            label = str(vuln.get("cveId") or vuln.get("name") or "")
            attributes: Dict[str, Any] = vuln.get("attributes") or {}
            state = str(attributes.get("exploitation_state") or "")
            for tech in technologies:
                if tech.cpe and matches_cpe(tech, vuln.get("cpes", [])):
                    found.add(Finding(name, label, MATCH_CPE, tech.name, state))
                elif (tech.name.lower(), vuln.get("key")) in named:
                    found.add(Finding(name, label, MATCH_NAME, tech.name, state))
            if vuln.get("cveId") in known:
                found.add(Finding(name, label, MATCH_DECLARED_CVE, label, state))
    return sorted(found, key=lambda f: (f.component, f.vulnerability, f.match, f.matched_on))


def _vulnerability(index: int) -> Dict[str, Any]:
    return {
        "key": f"GTI:vulnerability--cve-2030-{index:05d}",
        "kind": "vulnerability",
        "name": f"CVE-2030-{index:05d}",
        "cveId": f"CVE-2030-{index:05d}",
        "cpes": [f"cpe:2.3:a:vendor{index % 7}:product{index}:1.{index}:*:*:*:*:*:*:*"],
        "attributes": {"exploitation_state": "Wide" if index % 3 == 0 else "No Known"},
    }


class TestIndexedMatching(unittest.TestCase):
    # Every component was compared with every vulnerability.

    def setUp(self):
        self.vulns = [_vulnerability(i) for i in range(300)]
        self.snapshot: Dict[str, Any] = {
            "objects": self.vulns,
            "exposures": [
                {"component": "x", "intel": v["key"], "match": MATCH_NAME, "matchedOn": f"Lib{i}"}
                for i, v in enumerate(self.vulns)
                if i % 5 == 0
            ],
        }
        self.components: List[Component] = [
            (
                f"Component {i}",
                [
                    Technology(
                        f"Product {i}", f"cpe:2.3:a:vendor{i % 7}:product{i}:9:*:*:*:*:*:*:*"
                    ),
                    Technology(f"lib{i}"),
                ],
                [f"CVE-2030-{(i * 3) % 300:05d}", "CVE-1999-00001"],
            )
            for i in range(0, 300, 2)
        ]

    def test_findings_match_the_plain_scan(self):
        found = match_exposures(self.components, self.snapshot)
        ordered = sorted(found, key=lambda f: (f.component, f.vulnerability, f.match, f.matched_on))
        expected = _scan_every_vulnerability(self.components, self.snapshot)
        self.assertEqual(ordered, expected)
        self.assertEqual({f.match for f in found}, {MATCH_CPE, MATCH_NAME, MATCH_DECLARED_CVE})

    def test_two_vulnerabilities_with_one_key_both_match_by_name(self):
        twin = {**self.vulns[0], "cveId": "CVE-2030-99999", "name": "CVE-2030-99999"}
        snapshot = {**self.snapshot, "objects": [*self.vulns, twin]}
        found = match_exposures([("App", [Technology("Lib0")], [])], snapshot)
        self.assertEqual({f.vulnerability for f in found}, {"CVE-2030-00000", "CVE-2030-99999"})

    def test_each_technology_is_keyed_once_not_once_per_vulnerability(self):
        calls: List[str] = []
        original = technology_module.cpe_product_key

        def counting(cpe: str) -> Optional[Tuple[str, str, str]]:
            calls.append(cpe)
            return original(cpe)

        with patch.object(technology_module, "cpe_product_key", counting):
            match_exposures(self.components, self.snapshot)
        technologies_with_cpe = len(self.components)
        self.assertLessEqual(len(calls), technologies_with_cpe)


class TestSnapshotIntegrity(ExposureCheckTestCase):
    def test_tampered_snapshot_is_rejected(self):
        path = self.snapshot()
        with open(path, encoding="utf-8") as handle:
            envelope = json.load(handle)
        envelope["content"]["objects"] = []
        self.write("snapshot.json", envelope)
        with self.assertRaises(EvidenceError):
            load_snapshot(path, None)

    def test_a_snapshot_of_another_category_is_rejected(self):
        # Any signed envelope passed as a threat-intel snapshot.
        path = self.snapshot()
        with open(path, encoding="utf-8") as handle:
            envelope = json.load(handle)
        relabelled = build_envelope(
            "data_quality", envelope["source"], envelope["content"], datetime.now(timezone.utc)
        )
        self.write("snapshot.json", relabelled)
        with self.assertRaisesRegex(EvidenceError, "expected category"):
            load_snapshot(path, None)
        self.write("snapshot.json", {**relabelled, "category": "threat_intel"})
        with self.assertRaisesRegex(EvidenceError, "digest"):
            load_snapshot(path, None)

    def test_signature_is_checked_when_a_key_is_supplied(self):
        with self.assertRaises(SystemExit):
            with redirect_stdout(io.StringIO()), patch("sys.stderr", io.StringIO()):
                main(
                    [
                        self.manifest,
                        "--snapshot",
                        self.snapshot(key="real"),
                        "--signing-key-env",
                        "EVIDENCE_KEY",
                    ]
                )
        with patch.dict(os.environ, {"EVIDENCE_KEY": "wrong"}):
            with self.assertRaises(SystemExit):
                with redirect_stdout(io.StringIO()), patch("sys.stderr", io.StringIO()):
                    main(
                        [
                            self.manifest,
                            "--snapshot",
                            self.snapshot(key="real"),
                            "--signing-key-env",
                            "EVIDENCE_KEY",
                        ]
                    )
        with patch.dict(os.environ, {"EVIDENCE_KEY": "real"}), redirect_stdout(io.StringIO()):
            self.assertEqual(
                main(
                    [
                        self.manifest,
                        "--snapshot",
                        self.snapshot(key="real"),
                        "--signing-key-env",
                        "EVIDENCE_KEY",
                    ]
                ),
                0,
            )

    def test_stale_snapshot_is_flagged(self):
        stale = self.snapshot(created_at=datetime.now(timezone.utc) - timedelta(days=30))
        out = io.StringIO()
        with redirect_stdout(out):
            main([self.manifest, "--snapshot", stale])
        self.assertIn("older than 7 days", out.getvalue())

    def test_oversized_snapshot_is_rejected(self):
        path = os.path.join(self.dir, "big.json")
        with open(path, "wb") as handle:
            handle.write(b" " * (20 * 1024 * 1024 + 2))
        with self.assertRaisesRegex(EvidenceError, "byte limit"):
            load_snapshot(path, None)


class TestExampleSnapshot(unittest.TestCase):
    """The checked-in snapshot CI uses for the offline exposure gate."""

    SNAPSHOT = (
        Path(__file__).resolve().parents[1] / "examples" / "threat-intel" / "example-snapshot.json"
    )

    def test_the_example_snapshot_verifies_and_yields_a_non_blocking_finding(self):
        repository = str(self.SNAPSHOT.parents[1] / "architecture-repository")
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(
                [
                    repository,
                    "--snapshot",
                    str(self.SNAPSHOT),
                    "--fail-on",
                    "exploited",
                    "--max-age-days",
                    "36500",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("exposed to CVE-2099-0001 via PostgreSQL (cpe match; None)", out.getvalue())
