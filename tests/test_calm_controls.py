"""The pinned FINOS Common Cloud Controls catalogue, CALM controls, and what each
control means to the platform's NFRs, policy rules and drift checks (ADR 0029)."""

import unittest
from typing import Any, Dict, Mapping, Optional

from ardoq_sync.architecture import calm_controls
from ardoq_sync.architecture.c4 import C4Error
from ardoq_sync.architecture.calm_controls import (
    CCC_CONTROLS,
    CCC_URI_PREFIX,
    SCOPE_NODE,
    CalmControl,
    ControlRequirement,
    capability_ccc_controls,
    ccc_control_from_uri,
    declared_control_id,
    implied_nfr,
    merge_nfr,
    parse_controls,
)
from ardoq_sync.architecture.resiliency_evidence import (
    CAPABILITY_BACKUP_RETENTION,
    CAPABILITY_ENCRYPTION_AT_REST,
    CAPABILITY_MULTI_ZONE,
)


def ccc_uri(control_id: str) -> str:
    return CCC_URI_PREFIX + control_id


class References:
    """Resolves CCC URIs and an in-memory set of local documents."""

    def __init__(self, documents: Optional[Dict[str, Dict[str, Any]]] = None) -> None:
        self.documents = documents or {}

    def requirement_control_id(self, url: str, where: str) -> Optional[str]:
        found = ccc_control_from_uri(url, where)
        if found is not None:
            return found
        value = self.documents[url].get("control-id")
        return value if isinstance(value, str) else None

    def configuration(self, url: str, where: str) -> Mapping[str, Any]:
        return self.documents[url]


def controls(entries: Dict[str, Any], references: Optional[References] = None) -> Any:
    return parse_controls(entries, SCOPE_NODE, "db", "db.controls", references or References())


def one(url: str, **config: Any) -> Dict[str, Any]:
    return {
        "description": "A control.",
        "requirements": [{"requirement-url": url, "config": config}],
    }


class CatalogueTest(unittest.TestCase):
    def test_the_core_catalogue_is_pinned_without_cn12(self) -> None:
        self.assertEqual(calm_controls.CCC_RELEASE, "v2025.10")
        self.assertEqual(len(CCC_CONTROLS), 15)
        self.assertNotIn("CCC.Core.CN12", CCC_CONTROLS)
        self.assertEqual(
            sorted(CCC_CONTROLS),
            [f"CCC.Core.CN{n:02d}" for n in range(1, 17) if n != 12],
        )

    def test_a_control_uri_names_one_control_of_the_release(self) -> None:
        uri = ccc_uri("CCC.Core.CN05")
        self.assertTrue(uri.startswith(CCC_URI_PREFIX))
        self.assertEqual(ccc_control_from_uri(uri, "x"), "CCC.Core.CN05")
        self.assertIsNone(ccc_control_from_uri("https://example.com/CCC.Core.CN05", "x"))
        for unknown in ("CCC.Core.CN12", "CCC.Core.CN99", "", "CCC.Core.CN01/extra"):
            with self.subTest(unknown=unknown):
                with self.assertRaisesRegex(C4Error, "not a control of the CCC core catalogue"):
                    ccc_control_from_uri(f"{CCC_URI_PREFIX}{unknown}", "x")

    def test_each_compared_capability_names_the_control_it_gives_evidence_for(self) -> None:
        self.assertEqual(
            {c: capability_ccc_controls((c,)) for c in calm_controls._CAPABILITY_CONTROLS},
            {
                "encryptionInTransit": ("CCC.Core.CN01",),
                "encryptionAtRest": ("CCC.Core.CN02",),
                "monitored": ("CCC.Core.CN04",),
                "multiZone": ("CCC.Core.CN08",),
                "backupRetentionDays": ("CCC.Core.CN14",),
                "backup": ("CCC.Core.CN14",),
                "authentication": ("CCC.Core.CN05",),
            },
        )
        for capability in (
            CAPABILITY_MULTI_ZONE,
            CAPABILITY_ENCRYPTION_AT_REST,
            CAPABILITY_BACKUP_RETENTION,
        ):
            self.assertIn(capability, calm_controls._CAPABILITY_CONTROLS)
        self.assertEqual(capability_ccc_controls(("unknown", "rto", "")), ())
        self.assertEqual(
            capability_ccc_controls(("multiZone", "backup", "backupRetentionDays", "multiZone")),
            ("CCC.Core.CN08", "CCC.Core.CN14"),
        )
        for control_id in calm_controls._CAPABILITY_CONTROLS.values():
            self.assertIn(control_id, CCC_CONTROLS)

    def test_a_declared_ccc_identifier_must_be_in_the_release(self) -> None:
        self.assertEqual(declared_control_id("CCC.Core.CN11", "x"), "CCC.Core.CN11")
        self.assertEqual(declared_control_id("PAY-SEG-01", "x"), "PAY-SEG-01")
        for unknown in ("CCC.Core.CN12", "CCC.Core.CN99", "CCC.Storage.CN01"):
            with self.subTest(unknown=unknown):
                with self.assertRaisesRegex(C4Error, "not a control of the CCC core catalogue"):
                    declared_control_id(unknown, "x")


class ParseControlsTest(unittest.TestCase):
    def test_a_control_lists_its_requirements_and_their_ccc_controls(self) -> None:
        documents = {"local.json": {"control-id": "PAY-SEG-01"}}
        (parsed,) = controls(
            {
                "segmentation": {
                    "description": "Segment the network.",
                    "requirements": [
                        {"requirement-url": "local.json", "config": {}},
                        {"requirement-url": ccc_uri("CCC.Core.CN05"), "config": {}},
                    ],
                }
            },
            References(documents),
        )
        self.assertEqual(parsed.ccc_control_ids, ("CCC.Core.CN05",))
        self.assertEqual(
            parsed.to_dict(),
            {
                "scope": "node",
                "element_id": "db",
                "control_id": "segmentation",
                "description": "Segment the network.",
                "requirement_urls": ["local.json", ccc_uri("CCC.Core.CN05")],
                "ccc_control_ids": ["CCC.Core.CN05"],
                "aigf_control_ids": [],
            },
        )

    def test_a_config_url_is_resolved_by_the_references(self) -> None:
        documents = {"backup.json": {"backupRetentionDays": 30}}
        (parsed,) = controls(
            {
                "backups": {
                    "description": "Back up.",
                    "requirements": [
                        {"requirement-url": ccc_uri("CCC.Core.CN14"), "config-url": "backup.json"}
                    ],
                }
            },
            References(documents),
        )
        self.assertEqual(dict(parsed.requirements[0].config), {"backupRetentionDays": 30})
        with self.assertRaises(TypeError):
            parsed.requirements[0].config["backupRetentionDays"] = 1  # type: ignore[index]

    def test_every_malformed_control_fails(self) -> None:
        url = ccc_uri("CCC.Core.CN01")
        cases: Dict[str, Any] = {
            "an object": [],
            "letters, digits and hyphens": {"bad key": one(url)},
            "must be an object": {"c": "x"},
            "description": {"c": {"requirements": [{"requirement-url": url, "config": {}}]}},
            "1-100 entries": {"c": {"description": "d", "requirements": []}},
            "requirement-url": {"c": {"description": "d", "requirements": [{"config": {}}]}},
            "config must be an object": {
                "c": {"description": "d", "requirements": [{"requirement-url": url, "config": 1}]}
            },
            "config-url must be": {
                "c": {
                    "description": "d",
                    "requirements": [{"requirement-url": url, "config-url": 1}],
                }
            },
        }
        for fragment, raw in cases.items():
            with self.subTest(fragment=fragment):
                with self.assertRaisesRegex(C4Error, fragment):
                    controls(raw)


class ImpliedNfrTest(unittest.TestCase):
    def control(self, *requirements: ControlRequirement) -> CalmControl:
        return CalmControl(SCOPE_NODE, "db", "c", "d", requirements)

    @staticmethod
    def ccc(number: str, **config: Any) -> ControlRequirement:
        control_id = f"CCC.Core.{number}"
        return ControlRequirement(ccc_uri(control_id), control_id, config)

    def test_node_controls_imply_the_nfrs_the_drift_and_resiliency_checks_verify(self) -> None:
        implied = implied_nfr(
            [
                self.control(self.ccc("CN01"), self.ccc("CN02"), self.ccc("CN04")),
                self.control(self.ccc("CN08"), self.ccc("CN14", backupRetentionDays=35)),
                self.control(self.ccc("CN05"), ControlRequirement("local.json", "PAY-1", {})),
            ],
            "db",
        )
        self.assertEqual(
            {key: value for key, (value, _) in implied.items()},
            {
                "encryptionInTransit": True,
                "encryptionAtRest": True,
                "monitored": True,
                "multiZone": True,
                "backupRetentionDays": 35,
            },
        )
        self.assertEqual(implied["multiZone"][1], "CCC.Core.CN08")

    def test_a_backup_control_without_days_implies_no_retention(self) -> None:
        self.assertEqual(implied_nfr([self.control(self.ccc("CN14"))], "db"), {})

    def test_retentions_are_checked(self) -> None:
        for days in (-1, 0, 3651, "30", True, 1.5):
            with self.subTest(days=days):
                with self.assertRaisesRegex(C4Error, "integer from 1 to 3650"):
                    implied_nfr([self.control(self.ccc("CN14", backupRetentionDays=days))], "db")
        twice = self.control(
            self.ccc("CN14", backupRetentionDays=30), self.ccc("CN14", backupRetentionDays=35)
        )
        with self.assertRaisesRegex(C4Error, "two backup retentions, 30 and 35"):
            implied_nfr([twice], "db")
        same = self.control(
            self.ccc("CN14", backupRetentionDays=30), self.ccc("CN14", backupRetentionDays=30)
        )
        self.assertEqual(implied_nfr([same], "db")["backupRetentionDays"][0], 30)

    def test_declared_nfrs_merge_with_the_implied_ones(self) -> None:
        implied = implied_nfr([self.control(self.ccc("CN02"))], "db")
        self.assertEqual(
            merge_nfr({"tier": 1, "encryptionAtRest": True}, implied, "db"),
            {"tier": 1, "encryptionAtRest": True},
        )
        self.assertEqual(merge_nfr(None, implied, "db"), {"encryptionAtRest": True})
        for declared in (False, 1, "true"):
            with self.subTest(declared=declared):
                with self.assertRaisesRegex(C4Error, "CCC.Core.CN02 implies nfr.encryptionAtRest"):
                    merge_nfr({"encryptionAtRest": declared}, implied, "db")
        days = implied_nfr([self.control(self.ccc("CN14", backupRetentionDays=30))], "db")
        with self.assertRaisesRegex(C4Error, "implies nfr.backupRetentionDays = 30"):
            merge_nfr({"backupRetentionDays": 30.0}, days, "db")


if __name__ == "__main__":
    unittest.main()
