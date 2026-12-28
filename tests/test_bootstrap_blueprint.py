"""scripts/bootstrap_platform.py --export-ardoq-blueprint, the readiness parameters
and the command line of the three Ardoq use-case commands (ADR 0031)."""

import importlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict
from unittest import mock

from test_bootstrap_platform import (
    EXAMPLE,
    FAKE_TOKEN,
    SCRIPT,
    BootstrapCase,
    artefacts,
    bootstrap,
    example,
    field_specs,
    tree,
)

from ardoq_sync.architecture.ardoq_blueprint import (
    REFERENCE_TYPE_KEYS,
    ROLE_NAMES,
    build_blueprint,
    render_blueprint,
    render_guide,
)
from ardoq_sync.architecture.ardoq_use_cases import (
    EXPECTED_REPORT_NAMES,
    SERVICENOW_PRODUCTS,
    use_cases_for,
)
from ardoq_sync.setting_parsers import parse_report_names

blueprint_script = importlib.import_module("_bootstrap_blueprint")
fields_script = importlib.import_module("_bootstrap_fields")

BLUEPRINT = ".bootstrap/ardoq-use-case-blueprint.json"
GUIDE = ".bootstrap/ardoq-use-case-setup-guide.md"


def with_readiness(**readiness: Any) -> Dict[str, Any]:
    document = example()
    document["ardoq"]["readiness"] = readiness
    return document


class TestExport(BootstrapCase):
    def test_the_blueprint_and_guide_are_the_only_files_written(self) -> None:
        code = self.run_config(example(), "--export-ardoq-blueprint")
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertEqual(tree(self.root), [".bootstrap", BLUEPRINT, GUIDE])
        self.assertIn(f"created        {BLUEPRINT}", self.out.getvalue())

    def test_the_files_are_the_catalogue_rendered_with_the_parameter_file_names(self) -> None:
        self.run_config(example(), "--export-ardoq-blueprint")
        expected = build_blueprint({"lucidchart": "Diagrams"}, None)
        self.assertEqual(
            (self.root / BLUEPRINT).read_text(encoding="utf-8"), render_blueprint(expected)
        )
        self.assertEqual((self.root / GUIDE).read_text(encoding="utf-8"), render_guide(expected))

    def test_the_same_parameter_file_gives_the_same_bytes(self) -> None:
        self.run_config(example(), "--export-ardoq-blueprint")
        first = (self.root / BLUEPRINT).read_bytes(), (self.root / GUIDE).read_bytes()
        self.run_config(example(), "--export-ardoq-blueprint", "--overwrite")
        self.assertEqual(
            ((self.root / BLUEPRINT).read_bytes(), (self.root / GUIDE).read_bytes()), first
        )

    def test_an_existing_file_is_kept_without_overwrite(self) -> None:
        (self.root / ".bootstrap").mkdir()
        (self.root / BLUEPRINT).write_text("operator's own\n", encoding="utf-8")
        code = self.run_config(example(), "--export-ardoq-blueprint")
        self.assertEqual(code, 0)
        self.assertEqual((self.root / BLUEPRINT).read_text(encoding="utf-8"), "operator's own\n")
        self.assertIn("kept (exists; --overwrite replaces it)", self.out.getvalue())
        self.run_config(example(), "--export-ardoq-blueprint", "--overwrite")
        self.assertNotEqual((self.root / BLUEPRINT).read_text(encoding="utf-8"), "operator's own\n")

    def test_a_dry_run_writes_nothing(self) -> None:
        code = self.run_config(example(), "--export-ardoq-blueprint", "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(tree(self.root), [])
        self.assertIn(f"would create   {BLUEPRINT}", self.out.getvalue())

    def test_the_files_hold_no_secret_id_or_url(self) -> None:
        self.run_config(example(), "--export-ardoq-blueprint")
        text = (self.root / BLUEPRINT).read_text(encoding="utf-8") + (self.root / GUIDE).read_text(
            encoding="utf-8"
        )
        self.assertTrue(text.isascii())
        for workspace_id in example()["ardoq"]["workspaces"].values():
            self.assertNotIn(workspace_id, text)
        for forbidden in ("https://", "vault.azure.net", "@Microsoft.KeyVault", FAKE_TOKEN):
            self.assertNotIn(forbidden, text)

    def test_names_from_the_parameter_file_replace_the_blueprint_names(self) -> None:
        document = with_readiness(
            workspaceNames={"github": "Source Code"}, expectedReports=["Board Pack"]
        )
        self.run_config(document, "--export-ardoq-blueprint")
        data = json.loads((self.root / BLUEPRINT).read_text(encoding="utf-8"))
        self.assertEqual(data["workspaces"]["github"]["expectedName"], "Source Code")
        self.assertEqual(data["workspaces"]["azure"]["expectedName"], "Azure")
        self.assertEqual([report["name"] for report in data["reports"]], ["Board Pack"])

    def test_without_a_readiness_section_the_blueprint_names_are_used(self) -> None:
        document = example()
        del document["ardoq"]["readiness"]
        self.run_config(document, "--export-ardoq-blueprint")
        data = json.loads((self.root / BLUEPRINT).read_text(encoding="utf-8"))
        self.assertEqual(
            [report["name"] for report in data["reports"]], list(EXPECTED_REPORT_NAMES)
        )

    def test_the_export_runs_from_a_checkout_without_the_installed_package(self) -> None:
        # -S leaves out site-packages, where ardoq_sync is installed, so the
        # catalogue can come only from the checkout's src beside the script.
        target = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, target, True)
        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-I",
                "-S",
                str(SCRIPT),
                "--config",
                str(EXAMPLE),
                "--export-ardoq-blueprint",
                "--dry-run",
                "--target-dir",
                str(target),
            ],
            capture_output=True,
            text=True,
            cwd=target,
            check=False,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(BLUEPRINT, result.stdout)
        self.assertEqual(tree(target), [])

    def test_without_the_catalogue_the_command_says_what_it_needs(self) -> None:
        with mock.patch.dict(sys.modules, {"_bootstrap_blueprint": None}):
            code = self.run_config(example(), "--export-ardoq-blueprint")
        self.assertEqual(code, 1)
        self.assertIn("need the ardoq_sync package", self.err.getvalue())
        self.assertEqual(tree(self.root), [])


class TestCommandLine(BootstrapCase):
    def test_the_ardoq_commands_need_a_parameter_file(self) -> None:
        for flag in ("--export-ardoq-blueprint", "--discover-ardoq", "--audit-ardoq-readiness"):
            with self.subTest(flag=flag), mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit) as caught:
                    self.run_script(flag)
                self.assertEqual(caught.exception.code, 2)

    def test_out_goes_with_discovery_only(self) -> None:
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit) as caught:
            self.run_config(example(), "--export-ardoq-blueprint", "--out", "block.json")
        self.assertEqual(caught.exception.code, 2)

    def test_the_commands_exclude_one_another(self) -> None:
        pairs = (
            ("--export-ardoq-blueprint", "--audit-ardoq-readiness"),
            ("--discover-ardoq", "--verify-connectivity"),
        )
        for pair in pairs:
            with self.subTest(pair=pair), mock.patch("sys.stderr"):
                with self.assertRaises(SystemExit) as caught:
                    self.run_config(example(), *pair)
                self.assertEqual(caught.exception.code, 2)


class TestReadinessParameters(BootstrapCase):
    def test_each_workspace_role_has_a_parameter(self) -> None:
        self.assertEqual(tuple(key for key, _, _ in field_specs.WORKSPACES), ROLE_NAMES)
        names = {
            item.path[-1]
            for item in bootstrap.FIELDS
            if item.path[:3] == ("ardoq", "readiness", "workspaceNames")
        }
        self.assertEqual(names, set(ROLE_NAMES))

    def test_each_reference_type_has_a_parameter(self) -> None:
        keys = {
            item.path[-1]
            for item in bootstrap.FIELDS
            if item.path[:2] == ("ardoq", "referenceTypes")
        }
        self.assertEqual(keys, set(REFERENCE_TYPE_KEYS))

    def test_expected_reports_become_the_named_value_the_engine_reads(self) -> None:
        parameters = self.validated(with_readiness(expectedReports=["Board Pack", "Cost View"]))
        values = {name: value for name, value, _ in artefacts.named_values(parameters)}
        self.assertEqual(values["ARDOQ_EXPECTED_REPORTS"], "Board Pack,Cost View")
        self.assertEqual(
            parse_report_names(values["ARDOQ_EXPECTED_REPORTS"], "ARDOQ_EXPECTED_REPORTS"),
            ["Board Pack", "Cost View"],
        )

    def test_without_expected_reports_no_named_value_is_written(self) -> None:
        values = {name for name, _, _ in artefacts.named_values(self.validated())}
        self.assertNotIn("ARDOQ_EXPECTED_REPORTS", values)

    def test_a_name_the_engine_would_split_or_refuse_is_rejected(self) -> None:
        for readiness in (
            {"expectedReports": ["Board, Pack"]},
            {"expectedReports": [""]},
            {"expectedReports": ["x" * 256]},
            {"expectedReports": [f"Report {n}" for n in range(101)]},
            {"workspaceNames": {"github": "Source\nCode"}},
            {"workspaceNames": {"nowhere": "Name"}},
            {"servicenowProducts": ["itam"]},
            {"servicenowProducts": "ham"},
            {"servicenowProducts": ["HAM"]},
            {
                "servicenowProducts": [
                    "ham",
                    "sam",
                    "vr",
                    "rotation",
                    "cmdb",
                    "business",
                    "identity",
                    "findings",
                    "exposure",
                    "scorecard",
                    "data",
                    "kubernetes",
                    "vmware",
                    "aws_identity",
                    "gcp_identity",
                    "oci_identity",
                    "names",
                    "network",
                    "messaging",
                    "openshift",
                    "openshift_cluster_manager",
                    "migrate",
                    "migrate_dependencies",
                    "design",
                    "decisions",
                    "merged_record",
                    "ham",
                ]
            },
            {"servicenowProducts": ["vsphere"]},
        ):
            with self.subTest(readiness=readiness):
                with self.assertRaises(bootstrap.ParameterError):
                    self.validated(with_readiness(**readiness))

    def test_every_product_may_be_named_at_once_and_no_more(self) -> None:
        everything = list(SERVICENOW_PRODUCTS)
        self.assertTrue(everything)
        self.assertEqual(fields_script.MAX_SERVICENOW_PRODUCTS, len(everything))
        parameters = self.validated(with_readiness(servicenowProducts=everything))
        self.assertEqual(blueprint_script.servicenow_products(parameters), SERVICENOW_PRODUCTS)
        with self.assertRaises(bootstrap.ParameterError) as refused:
            self.validated(with_readiness(servicenowProducts=[*everything, everything[0]]))
        self.assertIn(f"at most {len(everything)} items", str(refused.exception))

    def test_the_cluster_manager_is_named_only_with_openshift(self) -> None:
        # The engine reads Red Hat's cluster manager only with OpenShift read:
        # alone, the blueprint would ask Ardoq for fields nothing writes.
        with self.assertRaises(bootstrap.ParameterError) as refused:
            self.validated(
                with_readiness(servicenowProducts=["kubernetes", "openshift_cluster_manager"])
            )
        said = str(refused.exception)
        self.assertIn("openshift_cluster_manager without openshift", said)
        self.assertIn("name both or neither", said)
        for products in (["openshift"], ["openshift_cluster_manager", "openshift"]):
            with self.subTest(products=products):
                parameters = self.validated(with_readiness(servicenowProducts=products))
                self.assertEqual(
                    set(blueprint_script.servicenow_products(parameters)), set(products)
                )

    def test_the_dependencies_are_named_only_with_azure_migrate(self) -> None:
        # The engine exports the dependencies between servers only while it reads
        # Azure Migrate: alone, the blueprint would ask Ardoq for fields nothing writes.
        with self.assertRaises(bootstrap.ParameterError) as refused:
            self.validated(with_readiness(servicenowProducts=["vmware", "migrate_dependencies"]))
        said = str(refused.exception)
        self.assertIn("migrate_dependencies without migrate", said)
        self.assertIn("name both or neither", said)
        for products in (["migrate"], ["migrate_dependencies", "migrate"]):
            with self.subTest(products=products):
                parameters = self.validated(with_readiness(servicenowProducts=products))
                self.assertEqual(
                    set(blueprint_script.servicenow_products(parameters)), set(products)
                )

    def test_the_example_says_every_product_and_the_use_case_each_adds(self) -> None:
        comment = str(json.loads(EXAMPLE.read_text("utf-8"))["ardoq"]["readiness"]["$comment"])
        listed = comment.split("servicenowProducts lists", 1)[1]
        clauses = dict(re.findall(r"(UC-\d+) with (.*?)(?=, UC-|\))", listed))
        base = {use_case.id for use_case in use_cases_for(())}
        for product in SERVICENOW_PRODUCTS:
            with self.subTest(product=product):
                self.assertRegex(listed, rf"\b{product}\b")
                for added in sorted({u.id for u in use_cases_for((product,))} - base):
                    self.assertRegex(clauses.get(added, ""), rf"\b{product}\b")
        for needing, needed in fields_script._PRODUCT_NEEDS.items():
            with self.subTest(needing=needing):
                said = listed.split(f" {needing}, ", 1)[1].split("; ", 1)[0]
                self.assertIn(f"named only with {needed}", said)

    def test_the_parameter_file_names_override_the_blueprint(self) -> None:
        parameters = self.validated(with_readiness(workspaceNames={"aws": "Amazon"}))
        self.assertEqual(blueprint_script.workspace_names(parameters), {"aws": "Amazon"})
        self.assertIsNone(blueprint_script.expected_reports(parameters))

    def test_the_servicenow_products_are_the_engine_s_and_written_to_no_named_value(
        self,
    ) -> None:
        self.assertEqual(blueprint_script.servicenow_products(self.validated()), ())
        field = next(
            item
            for item in bootstrap.FIELDS
            if item.path == ("ardoq", "readiness", "servicenowProducts")
        )
        self.assertIsNone(field.named_value)
        for products in (["vr"], ["vr", "ham"], ["sam", "vr", "ham"], ["cmdb", "vr"]):
            with self.subTest(products=products):
                parameters = self.validated(with_readiness(servicenowProducts=products))
                listed = blueprint_script.servicenow_products(parameters)
                self.assertEqual(listed, tuple(p for p in SERVICENOW_PRODUCTS if p in products))
                values = {name for name, _, _ in artefacts.named_values(parameters)}
                self.assertNotIn("SERVICENOW_PRODUCTS", values)

    def test_the_exported_blueprint_holds_what_the_products_add(self) -> None:
        self.run_config(with_readiness(servicenowProducts=["vr"]), "--export-ardoq-blueprint")
        data = json.loads((self.root / BLUEPRINT).read_text(encoding="utf-8"))
        self.assertEqual(data, build_blueprint(products=("vr",)))
        self.assertEqual(data["useCases"][-1]["id"], "UC-16")
        self.assertIn(
            "Vulnerability Response Posture", [report["name"] for report in data["reports"]]
        )
