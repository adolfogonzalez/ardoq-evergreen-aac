"""The pinned FINOS AI Governance Framework catalogue and how a CALM control
requirement names one of its mitigations, offline (ADR 0030)."""

import ast
import re
import unittest
from datetime import date
from pathlib import Path
from typing import Any, List

from _calm_support import CalmCase, architecture, control, node, requirement

from ardoq_sync.architecture import aigf_controls as aigf
from ardoq_sync.architecture import calm_loader, policy_engine
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.architecture.calm_controls import declared_control_id, pinned_control_from_uri

PAGE = aigf.AIGF_URI_PREFIX + "mi-20_mcp-server-security-governance"


class CatalogueTest(unittest.TestCase):
    def test_the_release_holds_twenty_five_mitigations(self) -> None:
        self.assertEqual(aigf.AIGF_RELEASE, "v3")
        self.assertEqual(list(aigf.AIGF_MITIGATIONS), [f"MI-{n:02d}" for n in range(1, 26)])
        for identifier, mitigation in aigf.AIGF_MITIGATIONS.items():
            with self.subTest(identifier):
                self.assertEqual(mitigation.mitigation_id, identifier)
                self.assertTrue(mitigation.title.isascii() and mitigation.title)
                self.assertIn(mitigation.kind, (aigf.PREVENTATIVE, aigf.DETECTIVE))
                self.assertTrue(mitigation.slug.startswith(f"mi-{int(identifier[3:])}_"))
                self.assertTrue(mitigation.url.startswith(aigf.AIGF_URI_PREFIX))
        self.assertEqual(len({m.slug for m in aigf.AIGF_MITIGATIONS.values()}), 25)

    def test_titles_types_and_statuses_are_the_release_s(self) -> None:
        for identifier, title, kind, status in (
            ("MI-01", "AI Data Leakage Prevention and Detection", aigf.DETECTIVE, aigf.APPROVED),
            ("MI-03", "User/App/Model Firewalling/Filtering", aigf.PREVENTATIVE, aigf.APPROVED),
            ("MI-04", "AI System Observability", aigf.DETECTIVE, aigf.APPROVED),
            ("MI-14", "Encryption of AI Data at Rest", aigf.PREVENTATIVE, aigf.APPROVED),
            ("MI-20", "MCP Server Security Governance", aigf.PREVENTATIVE, aigf.APPROVED),
            ("MI-24", "Human-in-the-Loop Action Approval Gate", aigf.PREVENTATIVE, aigf.DRAFT),
            ("MI-25", "Skill/Plugin Integrity and Governance", aigf.PREVENTATIVE, aigf.DRAFT),
        ):
            found = aigf.AIGF_MITIGATIONS[identifier]
            self.assertEqual((found.title, found.kind, found.status), (title, kind, status))
        drafts = [i for i, m in aigf.AIGF_MITIGATIONS.items() if m.status == aigf.DRAFT]
        self.assertEqual(drafts, ["MI-24", "MI-25"])
        self.assertEqual(
            sum(1 for m in aigf.AIGF_MITIGATIONS.values() if m.kind == aigf.DETECTIVE), 8
        )

    def test_the_rule_s_constants_are_catalogued(self) -> None:
        self.assertEqual(
            (
                aigf.MI_DATA_LEAKAGE,
                aigf.MI_FILTERING,
                aigf.MI_OBSERVABILITY,
                aigf.MI_DATA_CLASSIFICATION,
                aigf.MI_ENCRYPTION_AT_REST,
                aigf.MI_AI_FIREWALL,
                aigf.MI_MCP_SERVER_GOVERNANCE,
                aigf.MI_HUMAN_IN_THE_LOOP,
            ),
            ("MI-01", "MI-03", "MI-04", "MI-06", "MI-14", "MI-17", "MI-20", "MI-24"),
        )

    def test_no_other_module_writes_a_mitigation_identifier(self) -> None:
        # One module holds the release; every other names a mitigation by a constant of it.
        source = Path(aigf.__file__).resolve().parent.parent
        identifier = re.compile(r"(AIGF\.)?MI-\d{2}")
        written: List[str] = []
        for path in sorted(source.rglob("*.py")):
            if path.name == "aigf_controls.py":
                continue
            for found in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(found, ast.Constant)
                    and isinstance(found.value, str)
                    and identifier.fullmatch(found.value)
                ):
                    written.append(f"{path.relative_to(source)}: {found.value}")
        self.assertEqual(written, [])

    def test_a_page_url_names_its_mitigation_with_or_without_html(self) -> None:
        for url in (PAGE, PAGE + ".html"):
            self.assertEqual(aigf.aigf_control_from_uri(url, "x"), "AIGF.MI-20")
            self.assertEqual(pinned_control_from_uri(url, "x"), "AIGF.MI-20")
        # A slug that ends in a hyphen is matched as published.
        judge = aigf.AIGF_MITIGATIONS["MI-15"]
        self.assertEqual(aigf.aigf_control_from_uri(judge.url, "x"), "AIGF.MI-15")

    def test_a_url_outside_the_site_is_not_aigf(self) -> None:
        for url in (
            "https://example.com/mitigations/mi-20_mcp-server-security-governance",
            "http://air-governance-framework.finos.org/mitigations/mi-1_x",
            "controls/local.json",
            "",
        ):
            self.assertIsNone(aigf.aigf_control_from_uri(url, "x"))

    def test_a_page_under_the_site_that_is_no_mitigation_fails(self) -> None:
        for tail in ("mi-99_nope", "", "MI-20", "mi-20_mcp-server-security-governance/x", "ri-1_x"):
            with self.subTest(tail=tail), self.assertRaises(C4Error) as caught:
                aigf.aigf_control_from_uri(aigf.AIGF_URI_PREFIX + tail, "node.controls.c")
            self.assertIn("node.controls.c", str(caught.exception))
            self.assertIn("v3", str(caught.exception))

    def test_a_declared_identifier_must_be_in_the_release(self) -> None:
        self.assertEqual(declared_control_id("AIGF.MI-24", "x"), "AIGF.MI-24")
        self.assertEqual(declared_control_id("ACME.MI-99", "x"), "ACME.MI-99")
        for bad in ("AIGF.MI-26", "AIGF.MI-00", "AIGF.", "AIGF.mi-01", "AIGF.AIR-PREV-002"):
            with self.subTest(bad), self.assertRaises(C4Error):
                declared_control_id(bad, "x")

    def test_only_a_qualified_identifier_is_a_mitigation(self) -> None:
        self.assertEqual(aigf.unqualified("AIGF.MI-03"), "MI-03")
        for other in ("MI-03", "CCC.Core.CN01", "AIGF.MI-77", "", None):
            self.assertIsNone(aigf.unqualified(other))
        pattern = re.compile(aigf.AIGF_ID_PATTERN)
        self.assertTrue(all(pattern.match(identifier) for identifier in aigf.AIGF_MITIGATIONS))
        for refused in ("AIGF.MI-03", "MI-00", "MI-26", "MI-3", "mi-03", "MI-031"):
            self.assertIsNone(pattern.match(refused))
        self.assertEqual(aigf.AIGF_ID_RANGE, "MI-01 to MI-25")
        self.assertEqual(
            aigf.sorted_mitigations(["MI-20", "x", "MI-03", "MI-20"]), ("MI-03", "MI-20")
        )


class CalmRequirementTest(CalmCase):
    """A bundle cites a mitigation by its page or by a document it holds; nothing
    is fetched (the case blocks the network)."""

    def bundle_with(self, *requirements: Any) -> None:
        agent = node("api", controls={"ai": control(*requirements)})
        self.bundle(architecture(nodes=[agent], relationships=[]))

    def test_a_page_url_and_a_bundle_document_are_both_mitigations(self) -> None:
        self.write(
            "controls/hitl.requirement.json",
            {"control-id": "AIGF.MI-24", "name": "HITL", "description": "Approve actions."},
        )
        self.write(
            "controls/pinned-urls.json",
            {
                "pinnedUrls": [
                    {"url": "https://example.com/hitl", "path": "controls/hitl.requirement.json"}
                ]
            },
        )
        self.bundle_with(
            requirement(PAGE + ".html"),
            requirement("https://example.com/hitl"),
            requirement("controls/hitl.requirement.json"),
        )
        model = self.load().model
        self.assertEqual(model.aigf_control_ids, ("MI-20", "MI-24"))
        self.assertEqual(model.ccc_control_ids, ())
        self.assertEqual(model.controls[0].to_dict()["aigf_control_ids"], ["MI-20", "MI-24"])
        parsed = self.parse()
        assert parsed.calm is not None
        self.assertEqual(parsed.calm.aigf_control_ids, ("MI-20", "MI-24"))
        # The signed policy evidence records what the model's controls cite.
        report = policy_engine.evaluate(parsed, date(2026, 12, 5), patterns={})
        self.assertEqual(report.declared_aigf_control_ids, ("MI-20", "MI-24"))
        self.assertEqual(report.to_dict()["declaredAigfControlIds"], ["MI-20", "MI-24"])

    def test_an_unknown_page_or_identifier_fails_the_source(self) -> None:
        self.bundle_with(requirement(aigf.AIGF_URI_PREFIX + "mi-26_unknown"))
        with self.assertRaises(C4Error):
            self.load()
        self.write(
            "controls/bad.requirement.json",
            {"control-id": "AIGF.MI-31", "name": "Bad", "description": "No such mitigation."},
        )
        self.bundle_with(requirement("controls/bad.requirement.json"))
        with self.assertRaises(C4Error) as caught:
            self.load()
        self.assertIn("AIGF.MI-31", str(caught.exception))

    def test_an_aigf_config_url_resolves_only_inside_the_bundle(self) -> None:
        self.write("controls/hitl.config.json", {"approver": "risk-office"})
        self.bundle_with({"requirement-url": PAGE, "config-url": "controls/hitl.config.json"})
        self.assertEqual(self.load().model.aigf_control_ids, ("MI-20",))
        self.bundle_with({"requirement-url": PAGE, "config-url": PAGE})
        with self.assertRaises(C4Error) as caught:
            self.load()
        self.assertIn("not pinned", str(caught.exception))

    def test_an_in_memory_document_accepts_a_pinned_mitigation_and_no_file(self) -> None:
        agent = node("api", controls={"ai": control(requirement(PAGE))})
        _, model = calm_loader.project_calm_in_memory(architecture(nodes=[agent], relationships=[]))
        self.assertEqual(model.aigf_control_ids, ("MI-20",))
        local = node("api", controls={"ai": control(requirement("controls/x.json"))})
        with self.assertRaises(C4Error):
            calm_loader.project_calm_in_memory(architecture(nodes=[local], relationships=[]))


if __name__ == "__main__":
    unittest.main()
