"""The checked-in FINOS CALM example is loaded, gated, drawn, inspected and checked
for exposures with every socket blocked: nothing a CALM source names is fetched
(ADR 0029)."""

import contextlib
import hashlib
import io
import json
import socket
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import jsonschema
import referencing
import referencing.jsonschema
from _calm_support import NetworkGuard, OfflineCase, no_network

from ardoq_sync.architecture import diagrams
from ardoq_sync.architecture.policy_engine import evaluate, load_patterns
from ardoq_sync.architecture.policy_engine import main as policy_main
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector, ParsedManifest
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.intel import exposure_check
from ardoq_sync.mcp import architecture_model

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = REPO_ROOT / "examples" / "calm-architecture"
PATTERNS = REPO_ROOT / "examples" / "reference-architectures"
SNAPSHOT = REPO_ROOT / "examples" / "threat-intel" / "example-snapshot.json"
TODAY = date(2026, 12, 3)


def load() -> ParsedManifest:
    connector = ArchitectureAsCodeConnector(
        str(EXAMPLE), "ws", enforce_risk_policy=False, settings=EngineSettings()
    )
    return connector.load_manifest()


CONTRACTS = REPO_ROOT / "schemas" / "calm"


def contract_validator(release: str, reference: str) -> Any:
    """A validator for one definition of the published CALM schemas of a release,
    resolved from the files under contracts/ only."""
    resources: List[Tuple[str, Any]] = []
    for path in sorted((CONTRACTS / release / "meta").glob("*.json")):
        schema: Dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        resources.append(
            (
                str(schema["$id"]),
                referencing.Resource.from_contents(
                    schema, default_specification=referencing.jsonschema.DRAFT202012
                ),
            )
        )
    registry_type: Any = referencing.Registry
    registry: Any = registry_type().with_resources(resources)
    return jsonschema.Draft202012Validator(
        {"$ref": f"https://calm.finos.org/release/{release}/meta/{reference}"}, registry=registry
    )


def schema_errors(validator: Any, document: Any) -> List[str]:
    return [str(error.message) for error in validator.iter_errors(document)]


class BlockedNetworkTest(unittest.TestCase):
    def test_the_guard_refuses_and_records_every_way_out(self) -> None:
        guard = NetworkGuard()
        attempts = [
            lambda: socket.create_connection(("example.com", 443)),
            lambda: socket.getaddrinfo("example.com", 443),
            lambda: socket.gethostbyname("example.com"),
            lambda: socket.gethostbyname_ex("example.com"),
        ]
        with guard.blocking():
            for attempt in attempts:
                with self.assertRaises(OSError):
                    attempt()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                with self.assertRaises(OSError):
                    udp.sendto(b"x", ("192.0.2.1", 53))
                with self.assertRaises(OSError):
                    udp.connect(("192.0.2.1", 53))
        self.assertEqual(
            guard.attempts,
            [
                "create_connection",
                "getaddrinfo",
                "gethostbyname",
                "gethostbyname_ex",
                "sendto",
                "connect",
            ],
        )

    def test_a_swallowed_refusal_still_fails(self) -> None:
        with self.assertRaisesRegex(AssertionError, "tried the network"):
            with no_network():
                with contextlib.suppress(OSError):
                    socket.getaddrinfo("example.com", 443)


class CalmExampleTest(OfflineCase):
    def test_the_example_loads_offline(self) -> None:
        with no_network():
            parsed = load()
        assert parsed.calm is not None and parsed.repository is not None
        self.assertEqual(parsed.calm.version, "1.3")
        self.assertEqual(len(parsed.records), 11)
        self.assertEqual(len(parsed.deployments), 4)
        self.assertEqual(sum(len(v) for v in parsed.interfaces.values()), 5)
        self.assertEqual([risk.id for risk in parsed.risks], ["RISK-0301"])
        self.assertEqual(parsed.c4_levels["prod-eu-west"], "DeploymentNode")
        self.assertEqual(parsed.c4_levels["payments-vnet"], "InfrastructureNode")
        self.assertIn("card-network", parsed.external)
        self.assertEqual(parsed.nfr["sql-prod"]["backupRetentionDays"], 35)
        self.assertEqual([flow.unique_id for flow in parsed.calm.flows], ["card-payment"])
        self.assertIn("CCC.Core.CN11", parsed.calm.ccc_control_ids)
        with self.assertLogs("ardoq_sync.architecture.calm_decorators", "INFO") as logs:
            load()
        self.assertIn(
            "CALM decorators of type observability are skipped",
            "\n".join(logs.output),
            "the example holds a decorator of a type it does not read",
        )
        self.assertEqual(len(parsed.repository.requirements), 1)
        self.assertEqual(len(parsed.repository.decisions), 1)

    def test_every_relationship_type_and_every_decorator_type_is_exercised(self) -> None:
        parsed = load()
        assert parsed.calm is not None
        self.assertEqual(
            {r.kind for r in parsed.calm.relationships.values()},
            {"connects", "interacts", "composed-of", "deployed-in"},
        )
        types = {
            json.loads(path.read_text(encoding="utf-8"))["type"]
            for path in (EXAMPLE / "decorators").glob("*.json")
        }
        self.assertEqual(
            {t for t in types if t.startswith("ardoq-sync/")},
            {
                "ardoq-sync/governance",
                "ardoq-sync/runtime",
                "ardoq-sync/security",
                "ardoq-sync/pattern-binding",
            },
        )
        # And each is read: what it declares reaches the manifest.
        self.assertIn("sql-prod", parsed.runtime)
        self.assertIn("payments-platform", parsed.pattern_bindings)
        self.assertEqual([risk.id for risk in parsed.risks], ["RISK-0301"])
        self.assertEqual(parsed.c4_levels["payments-vnet"], "InfrastructureNode")

    def test_the_example_passes_its_policies_and_its_pattern(self) -> None:
        with no_network():
            parsed = load()
            report = evaluate(parsed, TODAY, patterns=load_patterns(str(PATTERNS)))
        self.assertTrue(report.passed, [v.to_dict() for v in report.errors])
        self.assertEqual([entry["status"] for entry in report.pattern_conformance], ["Compliant"])
        payload = report.to_dict()
        self.assertIn("CCC.Core.CN05", payload["cccControlIds"])
        # Key management is declared by a control-requirement document, but no rule checks it.
        self.assertNotIn("CCC.Core.CN11", payload["cccControlIds"])
        self.assertIn("CCC.Core.CN11", payload["declaredCccControlIds"])
        self.assertLessEqual(
            {"CCC.Core.CN01", "CCC.Core.CN02", "CCC.Core.CN04", "CCC.Core.CN08"},
            set(payload["declaredCccControlIds"]),
        )
        out = io.StringIO()
        with no_network(), contextlib.redirect_stdout(out):
            code = policy_main(["--patterns", str(PATTERNS), str(EXAMPLE)])
        self.assertEqual(code, 0, out.getvalue())

    def test_a_ccc_control_reaches_a_drift_finding_naming_it(self) -> None:
        # sql-prod's CN08 control implies multiZone; one zone in the inventory is drift.
        from test_resiliency_drift import azure_node

        from ardoq_sync.architecture.drift import detect_drift

        arm = (
            "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/"
            "rg-payments-prod/providers/Microsoft.DBforPostgreSQL/flexibleServers/"
            "psql-payments-prod"
        )
        inventory = {
            "azure": [
                azure_node(arm, "microsoft.dbforpostgresql/flexibleservers", {"zones": ["1"]})
            ]
        }
        report = detect_drift(
            load(), inventory, datetime(2026, 12, 3, tzinfo=timezone.utc)
        ).to_dict()
        (finding,) = report["resiliencyDrift"]
        self.assertEqual(
            (finding["elementId"], finding["property"], finding["cccControlIds"]),
            ("sql-prod", "multiZone", ["CCC.Core.CN08"]),
        )
        unobservable = {
            f["property"]: f["cccControlIds"] for f in report["resiliencyNotObservable"]
        }
        self.assertEqual(
            unobservable,
            {"backupRetentionDays": ["CCC.Core.CN14"], "encryptionAtRest": ["CCC.Core.CN02"]},
        )

    def test_the_checked_in_diagrams_match_the_example(self) -> None:
        out = io.StringIO()
        with no_network(), contextlib.redirect_stdout(out):
            code = diagrams.main(
                [
                    str(EXAMPLE),
                    "--out",
                    str(EXAMPLE / "11-diagrams"),
                    "--name",
                    "Payments Platform",
                    "--check",
                ]
            )
        self.assertEqual(code, 0, out.getvalue())
        flow = (EXAMPLE / "11-diagrams" / "flow-card_payment.mmd").read_text(encoding="utf-8")
        self.assertTrue(flow.startswith("sequenceDiagram\n"))
        self.assertIn("e_payments_api->>e_card_network: 3. Request authorisation", flow)

    def test_the_model_is_inspected_offline(self) -> None:
        with no_network():
            summary = architecture_model.inspect(str(EXAMPLE), "summary", 50, TODAY)
            flows = architecture_model.inspect(str(EXAMPLE), "flows", 50, TODAY)
            controls = architecture_model.inspect(str(EXAMPLE), "controls", 200, TODAY)
        self.assertEqual(summary["calm_version"], "1.3")
        self.assertEqual([item["id"] for item in flows["items"]], ["card-payment"])
        self.assertEqual(len(flows["items"][0]["messages"]), 4)
        scopes = {item["scope"] for item in controls["items"]}
        self.assertEqual(scopes, {"node", "relationship", "flow"})
        self.assertTrue(json.dumps(controls))

    def test_an_exposure_is_found_through_a_security_decorator(self) -> None:
        out = io.StringIO()
        with no_network(), contextlib.redirect_stdout(out):
            code = exposure_check.main(
                [
                    str(EXAMPLE),
                    "--snapshot",
                    str(SNAPSHOT),
                    "--fail-on",
                    "exploited",
                    "--max-age-days",
                    "36500",
                ]
            )
        self.assertEqual(code, 0, out.getvalue())
        self.assertIn(
            "Payments Database is exposed to CVE-2099-0001 via PostgreSQL", out.getvalue()
        )

    def test_the_contract_schemas_are_the_published_files(self) -> None:
        """Each file under contracts/ has the SHA-256 recorded when it was vendored."""
        recorded = {
            name: digest
            for digest, name in (
                line.split() for line in (CONTRACTS / "SHA256SUMS").read_text().splitlines()
            )
        }
        present = {
            path.relative_to(CONTRACTS).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(CONTRACTS.rglob("*.json"))
        }
        self.assertEqual(present, recorded)
        self.assertEqual(len(present), 18)

    def test_the_example_conforms_to_the_published_calm_schemas_offline(self) -> None:
        with no_network():
            for release in ("1.2", "1.3"):
                architecture = contract_validator(release, "core.json")
                paths = sorted((EXAMPLE / "architectures").glob("*.json"))
                self.assertTrue(paths)
                for path in paths:
                    document = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(schema_errors(architecture, document), [], path.name)
            decorator = contract_validator("1.3", "decorators.json#/defs/decorator")
            paths = sorted((EXAMPLE / "decorators").glob("*.json"))
            self.assertTrue(paths)
            for path in paths:
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(schema_errors(decorator, document), [], path.name)
            requirement = contract_validator("1.3", "control-requirement.json")
            paths = sorted((EXAMPLE / "controls").glob("*.requirement.json"))
            self.assertTrue(paths)
            for path in paths:
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(schema_errors(requirement, document), [], path.name)

    def test_the_published_schemas_refuse_what_the_loader_refuses(self) -> None:
        with no_network():
            decorator_path = sorted((EXAMPLE / "decorators").glob("*.json"))[0]
            decorator = json.loads(decorator_path.read_text(encoding="utf-8"))
            for release, expected in (("1.3", False), ("1.2", True)):
                # CALM 1.2 has no $schema or target-type on a decorator; 1.3 has.
                errors = schema_errors(
                    contract_validator(release, "decorators.json#/defs/decorator"), decorator
                )
                self.assertEqual(bool(errors), expected, release)
            self.assertTrue(
                schema_errors(
                    contract_validator("1.3", "decorators.json#/defs/decorator"),
                    {**decorator, "owner": "nobody"},
                )
            )
            architecture_path = EXAMPLE / "architectures" / "payments.calm.json"
            architecture = json.loads(architecture_path.read_text(encoding="utf-8"))
            nameless = {
                **architecture,
                "nodes": [
                    {k: v for k, v in architecture["nodes"][0].items() if k != "name"},
                    *architecture["nodes"][1:],
                ],
            }
            self.assertTrue(schema_errors(contract_validator("1.3", "core.json"), nameless))
            self.assertTrue(
                schema_errors(
                    contract_validator("1.3", "interface.json#/defs/interface-definition"),
                    {
                        "unique-id": "api",
                        "definition-url": "specs/api.yaml",
                        "config": {},
                        "protocol": "HTTPS",
                    },
                )
            )
            self.assertTrue(
                schema_errors(
                    contract_validator("1.3", "control-requirement.json"), {"name": "No ID"}
                )
            )


if __name__ == "__main__":
    unittest.main()
