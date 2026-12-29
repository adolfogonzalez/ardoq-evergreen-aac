"""scripts/bootstrap_platform.py: parameter loading, the wizard, dry runs, scaffolding,
path and identifier guards, and the script's modules. What it writes and its parity
with the platform are in test_bootstrap_outputs.py, connectivity in
test_bootstrap_connectivity.py."""

import ast
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import unittest.mock
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ardoq_sync.architecture.policy_engine import evaluate
from ardoq_sync.collibra_relation_rules import (
    DEFAULT_RELATION_RULES,
    MAX_RELATION_RULES,
    NO_RELATIONS,
    parse_relation_rules,
)
from ardoq_sync.connectors.architecture_as_code import ArchitectureAsCodeConnector
from ardoq_sync.data_flows import log_names
from ardoq_sync.data_flows.observed import DEFAULT_WINDOW_HOURS, MAX_WINDOW_HOURS
from ardoq_sync.setting_parsers import (
    FLOW_LOG_GROUP,
    MAX_AWS_ADDITIONAL_REGIONS,
    MAX_CONNECTION_WORKSPACES,
    MAX_FLOW_LOG_GROUPS,
    MAX_NAMED_LOGS,
    ROTATION_BOUND_SETTINGS,
    SERVICENOW_BUSINESS_COLUMNS,
    RotationBounds,
    parse_aws_regions,
    parse_flow_log_groups,
    parse_gcp_flow_logs,
    parse_oci_flow_logs,
    parse_window_hours,
    parse_workspace_ids,
    servicenow_tables,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.numbers import MAX_DIGITS, ascii_int
from ardoq_sync.utils.security import validate_url

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "bootstrap_platform.py"
EXAMPLE = REPO_ROOT / "scripts" / "platform_parameters.example.json"
VARIABLES_TF = REPO_ROOT / "infra" / "terraform" / "variables.tf"

_spec = importlib.util.spec_from_file_location("bootstrap_platform", SCRIPT)
assert _spec is not None and _spec.loader is not None
bootstrap = importlib.util.module_from_spec(_spec)
sys.modules["bootstrap_platform"] = bootstrap
_spec.loader.exec_module(bootstrap)
# The script's siblings, loaded with it: tests read their names from them.
artefacts = sys.modules["_bootstrap_artefacts"]
validators = sys.modules["_bootstrap_validators"]
field_specs = sys.modules["_bootstrap_fields"]

FAKE_TOKEN = "fake-ardoq-token-value-0123456789abcdef"


def example() -> Dict[str, Any]:
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def tree(root: Path) -> List[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def context_response(reference_types: List[Dict[str, Any]]) -> bytes:
    return json.dumps({"rootWorkspace": "ws", "referenceTypes": reference_types}).encode()


EVERY_TYPE = [
    {"type": 1, "name": "Contains"},
    {"type": 2, "name": "Connects"},
    {"type": 3, "name": "ConformsTo"},
    {"type": 4, "name": "Affects"},
    {"type": 5, "name": "Targets"},
    {"type": 6, "name": "Uses"},
    {"type": 7, "name": "Repository"},
    {"type": 8, "name": "Threat model"},
    {"type": 9, "name": "Threatens"},
    {"type": 10, "name": "Realized by"},
    {"type": 11, "name": "Discovered as"},
    {"type": 12, "name": "Supported by"},
    {"type": 13, "name": "Standardized on"},
    {"type": 14, "name": "Flows To"},
    {"type": 15, "name": "Manages"},
    {"type": 16, "name": "Runs on"},
    {"type": 17, "name": "Is identity of"},
    {"type": 18, "name": "Is the identity of"},
    {"type": 19, "name": "Admits"},
    {"type": 26, "name": "Designs"},
]


# What marks a decision, and the path that opens one, with whether it is taken.
MARKERS: Dict[str, bool] = {
    "artifact:architectural_category.name=Architecture Decision": True,
    "version:template=abc123": True,
    "artifact:u_kind=a=b": True,
    "architectural_category=ADR": False,
    "document:u_kind=ADR": False,
    "artifact:u_kind,description=ADR": False,
    # A column that holds what a decision says is never asked for.
    **{
        f"{of}:{column}=ADR": False
        for of, column in (
            ("artifact", "description"),
            ("artifact", "short_description"),
            ("artifact", "comments"),
            ("artifact", "work_notes"),
            ("artifact", "comments_and_work_notes"),
            ("artifact", "external_file_url"),
            ("artifact", "attachment"),
            ("artifact", "content"),
            ("artifact", "architectural_category.description"),
            ("artifact", "description.name"),
            ("version", "body"),
            ("version", "notes"),
            ("version", "approval_notes"),
            ("version", "discussion"),
            ("version", "url"),
            # What a customer adds, by a name that ends like one of these.
            ("artifact", "u_description"),
            ("artifact", "u_work_notes"),
            ("artifact", "x_app_comment"),
            ("version", "document_body"),
            ("version", "body_html"),
            ("version", "body_text"),
            ("artifact", "u__description"),
            ("artifact", "u_descriptions"),
            ("artifact", "u_urls"),
        )
    },
    # A kind of a body, or of a content, is no text of one.
    "version:body_type=ADR": True,
    "artifact:u_description_kind=ADR": True,
    "artifact:u_content_type=ADR": True,
    "artifact:footnotes=ADR": True,
    "artifact:u_kind.notes_kind=ADR": True,
    "artifact:u_kind=description=ADR": True,
    "artifact:a.b.c=ADR": False,
    "artifact:U_Kind=ADR": False,
    "artifact:u_kind=": False,
    "artifact:u_kind=\u0001": False,
    f"artifact:u_kind={'x' * 101}": False,
}
PATHS: Dict[str, bool] = {
    "/now/nav/ui/classic/params/target/a.do?sys_id={sys_id}": True,
    "/now/nav/ui/classic/params/target/a.do%3Fsys_id%3D{sys_id}%26view%3dmain": True,
    "/now/nav/ui/classic/params/target%2Fa.do%3fsys_id={sys_id}": True,
    # Another host, or a folder above, in an encoded form.
    "/nav_to.do?uri=%2F%2Ffiles.example.com%2F{sys_id}": False,
    "/nav_to.do?uri=/%2ffiles.example.com/{sys_id}": False,
    "/nav_to.do?uri=https%3A%2F%2Ffiles.example.com%2F{sys_id}": False,
    "/nav_to.do?uri=https%3A/files.example.com/{sys_id}": False,
    "/a/%2e%2e/{sys_id}": False,
    "/a/%252F%252Ffiles.example.com/{sys_id}": False,
    "/a/%5Cfiles.example.com/{sys_id}": False,
    "/a/%/{sys_id}": False,
    "/{sys_id}%2F%2Ffiles.example.com": False,
    "/now/apm..home/{sys_id}": False,
    "/now/../{sys_id}": False,
    "/{sys_id}/..": False,
    "/now//files.example.com/{sys_id}": False,
    "/{sys_id}//files.example.com": False,
    "//files.example.com/{sys_id}": False,
    "https://files.example.com/{sys_id}": False,
    "/a.do": False,
    "/{sys_id}/{sys_id}": False,
    "/a b/{sys_id}": False,
}


class FakeOpener:
    """Records requests and answers each with ``body`` (or raises ``error``)."""

    def __init__(
        self, body: bytes = context_response(EVERY_TYPE), error: Optional[Exception] = None
    ) -> None:
        self.body = body
        self.error = error
        self.requests: List[Any] = []

    def __call__(self, request: Any, timeout: float) -> io.BytesIO:
        self.requests.append((request, timeout))
        if self.error is not None:
            raise self.error
        return io.BytesIO(self.body)


class BootstrapCase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.out = io.StringIO()
        self.err = io.StringIO()

    def write_params(self, document: Any) -> Path:
        handle, name = tempfile.mkstemp(suffix="-params.json")
        os.close(handle)
        path = Path(name)
        self.addCleanup(path.unlink, missing_ok=True)
        text = document if isinstance(document, str) else json.dumps(document)
        path.write_text(text, encoding="utf-8")
        return path

    def unwrapped_report(self) -> str:
        """The report with wrapped box rows joined back into single lines."""
        return re.sub(r"\s*\|\n\|\s+", " ", self.out.getvalue())

    def run_script(
        self,
        *args: str,
        inputs: Optional[Any] = None,
        environ: Optional[Dict[str, str]] = None,
        opener: Optional[FakeOpener] = None,
    ) -> int:
        def no_input(prompt: str) -> str:
            raise AssertionError(f"unexpected prompt {prompt!r}")

        result: int = bootstrap.run(
            ["--target-dir", str(self.root), *args],
            input_fn=inputs or no_input,
            out=self.out,
            err=self.err,
            environ=environ if environ is not None else {},
            opener=opener,
        )
        return result

    def run_config(self, document: Any, *args: str, **kwargs: Any) -> int:
        return self.run_script("--config", str(self.write_params(document)), *args, **kwargs)

    def validated(self, document: Optional[Dict[str, Any]] = None) -> Any:
        return bootstrap.validate_parameters(document or example())


class TestParameterFile(BootstrapCase):
    def test_the_example_is_valid_and_names_every_secret_by_key_vault(self):
        parameters = self.validated()
        entries = bootstrap.named_values(parameters)
        names = {name for name, _, _ in entries}
        self.assertLessEqual(
            {
                "ARDOQ_BASE_URL_4",
                "ARDOQ_API_TOKEN_4",
                "ARDOQ_BASE_URL_1",
                "ARDOQ_WORKSPACE_ID",
                "ARDOQ_COMPONENT_TYPE_ID",
                "DBFS_BASE_PATH",
                "ENTRIO_BASE_URL",
                "ENTRIO_API_KEY",
                "LAUNCHDARKLY_SDK_KEY",
                "HMAC_SALT_KEY",
                "TYPE_REGISTRY",
            },
            names,
        )
        for name, value, from_key_vault in entries:
            with self.subTest(name=name):
                self.assertEqual(
                    from_key_vault,
                    value.startswith("https://")
                    and ".vault.azure." in value
                    and "/secrets/" in value,
                )

    def test_a_valid_file_writes_every_artefact(self):
        self.assertEqual(self.run_config(example()), 0, self.err.getvalue())
        for relative in (bootstrap.NAMED_VALUES_FILE, bootstrap.ENV_FILE, bootstrap.TFVARS_FILE):
            with self.subTest(relative=relative):
                path = self.root / relative
                self.assertTrue(path.is_file())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.root / bootstrap.SAVED_PARAMETERS_FILE).exists())

    def test_malformed_json_fails_with_its_position_and_writes_nothing(self):
        self.assertEqual(self.run_config('{"schemaVersion": 1,,}'), 1)
        self.assertIn("not valid JSON (line 1, column", self.err.getvalue())
        self.assertEqual(tree(self.root), [])

    def test_structural_problems_are_rejected(self):
        for label, text, message in (
            ("not an object", "[1, 2]", "must be a JSON object"),
            ("duplicate key", '{"schemaVersion": 1, "schemaVersion": 1}', "Duplicate key"),
            ("wrong version", '{"schemaVersion": 2}', "schemaVersion must be 1"),
        ):
            with self.subTest(label):
                self.err = io.StringIO()
                self.assertEqual(self.run_config(text), 1)
                self.assertIn(message, self.err.getvalue())

    def test_a_file_that_is_not_utf8_is_rejected(self):
        path = self.write_params("")
        path.write_bytes(b'{"schemaVersion": "\xff"}')
        with self.assertRaisesRegex(bootstrap.ParameterError, "is not UTF-8"):
            bootstrap.load_parameter_file(path)

    def test_an_oversized_file_is_rejected_before_parsing(self):
        path = self.write_params(" " * (validators.MAX_PARAMETER_FILE_BYTES + 1))
        with self.assertRaisesRegex(bootstrap.ParameterError, "larger than"):
            bootstrap.load_parameter_file(path)

    def test_a_directory_is_not_a_parameter_file(self):
        with self.assertRaisesRegex(bootstrap.ParameterError, "not a regular file"):
            bootstrap.load_parameter_file(self.root)

    def test_unknown_keys_are_rejected_and_comments_allowed(self):
        document = example()
        document["ardoq"]["$comment"] = "allowed anywhere"
        self.validated(document)
        document["ardoq"]["workspace"] = {"default": "typo"}
        with self.assertRaisesRegex(bootstrap.ParameterError, "Unknown parameter ardoq.workspace"):
            self.validated(document)

    def test_every_problem_is_reported_at_once(self):
        document = example()
        del document["sources"]["entrio"]["baseUrl"]
        document["azure"]["tenantId"] = "not-a-guid"
        with self.assertRaises(bootstrap.ParameterError) as caught:
            self.validated(document)
        message = str(caught.exception)
        self.assertIn("sources.entrio.baseUrl is required.", message)
        self.assertIn("azure.tenantId must be a GUID.", message)

    def test_a_literal_secret_is_rejected_without_being_echoed(self):
        document = example()
        document["ardoq"]["environments"]["production"]["apiToken"] = FAKE_TOKEN
        self.assertEqual(self.run_config(document), 1)
        self.assertIn("holds a literal value. Store the secret in Key Vault", self.err.getvalue())
        self.assertNotIn(FAKE_TOKEN, self.err.getvalue() + self.out.getvalue())
        self.assertEqual(tree(self.root), [])

    def test_a_secret_must_be_a_key_vault_secret_identifier(self):
        for secret_id in (
            "https://evil.example.com/secrets/x",
            "http://kv-ok.vault.azure.net/secrets/x",
            "https://kv-ok.vault.azure.net/keys/x",
            "https://kv-ok.vault.azure.net/secrets/x/notahexversion",
        ):
            with self.subTest(secret_id=secret_id):
                document = example()
                document["governance"]["hmacSaltKey"] = {"keyVaultSecretId": secret_id}
                with self.assertRaisesRegex(bootstrap.ParameterError, "keyVaultSecretId must be"):
                    self.validated(document)

    def test_platform_constants_may_be_restated_but_not_changed(self):
        for key, value in (
            ("deletionCircuitBreakerPercent", 25),
            ("softDeleteRetentionDays", 30),
            ("syncScheduleUtcHours", [0, 12]),
        ):
            with self.subTest(key=key):
                document = example()
                document["governance"][key] = value
                with self.assertRaisesRegex(bootstrap.ParameterError, "fixed at .* platform"):
                    self.validated(document)

    def test_optional_sections_may_be_left_out(self):
        document = example()
        for section in ("github", "iriusrisk", "architectureAsCode"):
            del document["sources"][section]
        del document["threatIntel"], document["observability"], document["registries"]
        del document["ardoq"]["environments"]["qa"]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn("GTI_API_KEY", names)
        self.assertNotIn("ARDOQ_BASE_URL_2", names)
        self.assertNotIn("TYPE_REGISTRY", names)

    def test_production_is_required(self):
        document = example()
        del document["ardoq"]["environments"]["production"]
        with self.assertRaisesRegex(
            bootstrap.ParameterError, "ardoq.environments.production.baseUrl is required"
        ):
            self.validated(document)

    def canonical_problems(self, document: Dict[str, Any]) -> str:
        with self.assertRaises(bootstrap.ParameterError) as caught:
            self.validated(document)
        return str(caught.exception)

    def test_the_canonical_schemas_differ_and_are_not_the_syncs_own(self):
        document = example()
        document["databricks"]["canonical"]["schemas"]["gold"] = "01_bronze_raw"
        self.assertIn(
            "The five databricks.canonical.schemas must differ.", self.canonical_problems(document)
        )
        document = example()
        document["databricks"]["canonical"]["schemas"]["gold"] = document["databricks"][
            "unityCatalog"
        ]["schema"]
        self.assertIn("databricks.unityCatalog.schema", self.canonical_problems(document))

    def test_the_canonical_job_needs_a_volume_and_an_identity_of_its_own(self):
        document = example()
        canonical = document["databricks"]["canonical"]
        canonical["jobEnabled"] = True
        self.validated(document)
        document["databricks"]["dbfsBasePath"] = "/mnt/ardoq-sync"
        canonical.pop("stagePath", None)
        canonical["servicePrincipalApplicationId"] = document["databricks"][
            "servicePrincipalApplicationId"
        ].upper()
        canonical["secretScope"] = document["databricks"]["secretScope"]
        problems = self.canonical_problems(document)
        for expected in (
            "databricks.dbfsBasePath under /Volumes/",
            "databricks.canonical.servicePrincipalApplicationId",
            "databricks.canonical.secretScope",
        ):
            self.assertIn(expected, problems)

    def test_cross_field_rules(self):
        document = example()
        document["api"]["purgeableWorkspaceIds"] = ["notlisted"]
        document["ardoq"]["environments"]["uat"]["baseUrl"] = "https://acme.ardoq.com"
        with self.assertRaises(bootstrap.ParameterError) as caught:
            self.validated(document)
        self.assertIn("must also be listed in api.workspaceIds: notlisted", str(caught.exception))
        self.assertIn("needs its own baseUrl", str(caught.exception))

    def problems_of(self, document: Dict[str, Any]) -> str:
        with self.assertRaises(bootstrap.ParameterError) as caught:
            self.validated(document)
        return str(caught.exception)

    def test_vmware_needs_a_token_or_a_whole_user_and_password(self) -> None:
        secret = {"keyVaultSecretId": "https://kv-ardoq-sync-dev.vault.azure.net/secrets/vm"}
        vmware = example()["sources"]["vmware"]
        for label, given, expected in (
            ("password alone", {"apiPassword": secret}, "must be given together"),
            ("user alone", {"apiUser": "svc-ardoq"}, "must be given together"),
            ("neither", {}, "needs apiToken, or apiUser and apiPassword"),
            (
                "user and token",
                {"apiUser": "svc-ardoq", "apiToken": secret},
                "must be given together",
            ),
        ):
            with self.subTest(label):
                document = example()
                document["sources"]["vmware"] = {"vcenterUrl": vmware["vcenterUrl"], **given}
                self.assertIn(expected, self.problems_of(document))
        for given in ({"apiToken": secret}, {"apiUser": "svc-ardoq", "apiPassword": secret}):
            document = example()
            document["sources"]["vmware"] = {"vcenterUrl": vmware["vcenterUrl"], **given}
            self.validated(document)

    def test_vmware_may_be_read_from_azure_migrate_alone(self) -> None:
        subscription = "00000000-1111-2222-3333-444444444444"
        document = example()
        document["sources"]["vmware"] = {
            "azureMigrateSubscriptionId": subscription,
            "azureMigrateResourceGroup": "rg-migrate",
        }
        # No vCenter, so no vCenter credential is asked for (ADR 0064).
        self.validated(document)
        secret = {"keyVaultSecretId": "https://kv-ardoq-sync-dev.vault.azure.net/secrets/vm"}
        document["sources"]["vmware"] = {
            "vcenterUrl": example()["sources"]["vmware"]["vcenterUrl"],
            "apiToken": secret,
            "azureMigrateSubscriptionId": subscription,
        }
        self.validated(document)
        for label, given, expected in (
            ("neither", {}, "needs vcenterUrl, azureMigrateSubscriptionId or both"),
            ("no subscription", {"azureMigrateSubscriptionId": "mine"}, "azureMigrateSubscription"),
            (
                "no group",
                {"azureMigrateSubscriptionId": subscription, "azureMigrateResourceGroup": "a/b"},
                "azureMigrateResourceGroup",
            ),
        ):
            with self.subTest(label):
                document = example()
                document["sources"]["vmware"] = given
                self.assertIn(expected, self.problems_of(document))

    def test_dedicated_link_types_must_differ(self) -> None:
        document = example()
        document["ardoq"]["referenceTypes"]["threatEngineLink"] = document["ardoq"][
            "referenceTypes"
        ]["repositoryLink"]
        self.assertIn(
            "repositoryLink, threatLink, architectureRuntimeLink, threatEngineLink, "
            "servicenowDiscoveryRuntimeLink, servicenowDogTagAppLink, "
            "servicenowDogTagTechProductLink, terraformManagedLink, kubernetesCloudLink, "
            "awsIamResourceLink, gcpIdentityResourceLink, ociIdentityResourceLink, "
            "designRunningLink must each be a different",
            self.problems_of(document),
        )

    def test_the_servicenow_link_types_are_dedicated_too(self) -> None:
        document = example()
        types = document["ardoq"]["referenceTypes"]
        types["servicenowDogTagAppLink"] = types["servicenowDiscoveryRuntimeLink"]
        self.assertIn("must each be a different", self.problems_of(document))

    def test_servicenow_needs_whole_credentials(self) -> None:
        cases = (
            ({"clientSecret": None}, "clientId and clientSecret must be given together"),
            ({"clientId": None, "clientSecret": None}, "needs clientId and clientSecret"),
            (
                {"clientId": None, "clientSecret": None, "apiUser": "svc"},
                "apiUser and apiPassword must be given together",
            ),
        )
        for changes, message in cases:
            with self.subTest(message=message):
                document = example()
                source = document["sources"]["servicenow"]
                for key, value in changes.items():
                    if value is None:
                        source.pop(key, None)
                    else:
                        source[key] = value
                self.assertIn(message, self.problems_of(document))

    def test_servicenow_settings_are_named_values(self) -> None:
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        self.assertEqual(values["SERVICENOW_INSTANCE_URL"], "https://acme.service-now.com")
        self.assertEqual(values["SERVICENOW_TBM_COST_TABLE"], "u_tbm_cost_allocation")
        self.assertEqual(values["SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE"], "12")

    def test_the_ai_control_tower_tables_are_named_values(self) -> None:
        # ADR 0030: each layer of AI Control Tower tables is a setting of its own.
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        self.assertEqual(
            values["SERVICENOW_AI_CI_CLASSES"], "cmdb_ci_function_ai,cmdb_ci_appl_ai_application"
        )
        document = example()
        document["sources"]["servicenow"].update(
            {
                "aiProductModelTables": ["cmdb_ai_content_product_model"],
                "aiDigitalAssetTables": ["none"],
                "aiAssetCiTable": "u_ai_asset_ci",
            }
        )
        values = {
            name: value for name, value, _ in bootstrap.named_values(self.validated(document))
        }
        self.assertEqual(
            values["SERVICENOW_AI_PRODUCT_MODEL_TABLES"], "cmdb_ai_content_product_model"
        )
        self.assertEqual(values["SERVICENOW_AI_DIGITAL_ASSET_TABLES"], "none")
        self.assertEqual(values["SERVICENOW_AI_ASSET_CI_TABLE"], "u_ai_asset_ci")
        for key, bad in (
            ("aiProductModelTables", ["cmdb_ai;drop"]),
            ("aiDigitalAssetTables", [f"alm_ai_{n}" for n in range(21)]),
            ("aiCiClasses", "cmdb_ci_function_ai"),
            ("aiAssetCiTable", "u ai asset"),
        ):
            with self.subTest(key=key):
                document = example()
                document["sources"]["servicenow"][key] = bad
                self.assertIn(f"sources.servicenow.{key}", self.problems_of(document))

    def test_the_bootstrap_refuses_the_business_columns_the_engine_refuses(self) -> None:
        # A value the bootstrap let through would stop every source when the
        # engine's settings load, so both refuse the same ones.
        self.assertEqual(validators.SERVICENOW_BA_COLUMN_FIELDS, SERVICENOW_BUSINESS_COLUMNS)
        for bad in (
            ["foo=bar"],
            ["capabilities=x"],
            ["enables=x"],
            ["delivery_model=a", "delivery_model=b"],
            ["delivery_model=x^ORactive=true"],
            ["delivery_model"],
        ):
            with self.subTest(bad=bad):
                document = example()
                document["sources"]["servicenow"]["baColumns"] = bad
                self.assertIn("sources.servicenow.baColumns", self.problems_of(document))
                with self.assertRaises(ConfigurationError):
                    servicenow_tables(EnvironmentSettings({"SERVICENOW_BA_COLUMNS": ",".join(bad)}))
        every = [f"{name}=x_{name}" for name in SERVICENOW_BUSINESS_COLUMNS]
        document = example()
        document["sources"]["servicenow"]["baColumns"] = every
        values = {
            name: value for name, value, _ in bootstrap.named_values(self.validated(document))
        }
        read = servicenow_tables(EnvironmentSettings(values)).business
        self.assertEqual(read.stream_type, "x_stream_type")
        self.assertEqual(read.capability_parent, "x_capability_parent")

    def test_the_asset_and_vulnerability_settings_are_named_values(self) -> None:
        # ADR 0032: each table of the three products is a setting of its own.
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        self.assertEqual(values["SERVICENOW_ASSET_COST_CURRENCY"], "USD")
        self.assertEqual(values["SERVICENOW_HAM_CONTRACT_ASSET_TABLE"], "u_contract_asset")
        self.assertEqual(values["SERVICENOW_SAM_AI_PRODUCT_KEYWORDS"], "copilot,openai")
        self.assertEqual(values["SERVICENOW_VR_APP_VIT_TABLES"], "sn_vul_app_vulnerable_item")
        self.assertNotIn("SERVICENOW_VR_TASK_TABLES", values)
        self.assertEqual(values["THREAT_INTEL_MAX_TECHNOLOGIES"], "75")
        self.assertEqual(values["THREAT_INTEL_MAX_CVES"], "400")
        document = example()
        document["sources"]["servicenow"].update(
            {
                "hamAssetTables": ["alm_hardware", "u_alm_rack"],
                "samReclamationTable": "none",
                "vrExceptionTables": ["none"],
                "baValueStreamTable": "x_value_stream",
                "baStageTable": "none",
                "baColumns": ["delivery_model=x_model", "stage_sequence=x_order"],
                "baEnablesRelationship": "Depends on::Used by",
            }
        )
        values = {
            name: value for name, value, _ in bootstrap.named_values(self.validated(document))
        }
        self.assertEqual(values["SERVICENOW_HAM_ASSET_TABLES"], "alm_hardware,u_alm_rack")
        self.assertEqual(values["SERVICENOW_SAM_RECLAMATION_TABLE"], "none")
        self.assertEqual(values["SERVICENOW_VR_EXCEPTION_TABLES"], "none")
        self.assertNotIn("SERVICENOW_BA_CAPABILITY_TABLE", values)
        self.assertEqual(values["SERVICENOW_BA_VALUE_STREAM_TABLE"], "x_value_stream")
        self.assertEqual(values["SERVICENOW_BA_STAGE_TABLE"], "none")
        self.assertEqual(
            values["SERVICENOW_BA_COLUMNS"], "delivery_model=x_model,stage_sequence=x_order"
        )
        self.assertEqual(values["SERVICENOW_BA_ENABLES_RELATIONSHIP"], "Depends on::Used by")
        # The engine reads back what the bootstrap wrote.
        read = servicenow_tables(EnvironmentSettings(values)).business
        self.assertEqual(
            (read.value_streams, read.stages, read.delivery_model, read.stage_sequence),
            ("x_value_stream", None, "x_model", "x_order"),
        )
        self.assertEqual(read.enables, "Depends on::Used by")
        for section, key, bad in (
            ("servicenow", "hamModelTables", ["cmdb;drop"]),
            ("servicenow", "samEntitlementTables", [f"alm_license_{n}" for n in range(21)]),
            ("servicenow", "vrVitTables", "sn_vul_vulnerable_item"),
            ("servicenow", "samInstallTable", "cmdb sam"),
            ("servicenow", "assetCostCurrency", "usd"),
            ("servicenow", "samAiProductKeywords", ["copilot", "x"]),
            ("servicenow", "samAiProductKeywords", [f"word{n}" for n in range(51)]),
            ("servicenow", "baStageTable", "x stage"),
            ("servicenow", "baColumns", ["delivery_model=x^ORactive=true"]),
            ("servicenow", "baColumns", "delivery_model=x_model"),
            ("servicenow", "baColumns", [f"f{n}=c" for n in range(15)]),
            ("servicenow", "baEnablesRelationship", "Enabled by::Enables^ORtype.nameISNOTEMPTY"),
            ("servicenow", "baEnablesRelationship", "A::" + "b" * 90),
        ):
            with self.subTest(key=key, bad=bad):
                document = example()
                document["sources"][section][key] = bad
                self.assertIn(f"sources.{section}.{key}", self.problems_of(document))
        for key, limit in (("maxTechnologies", 0), ("maxCves", 5001)):
            with self.subTest(key=key):
                document = example()
                document["threatIntel"]["limits"][key] = limit
                self.assertIn(f"threatIntel.limits.{key}", self.problems_of(document))

    def test_the_rotation_settings_are_named_values_with_the_engine_s_limits(self) -> None:
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        self.assertEqual(values["AWS_ADDITIONAL_REGIONS"], "eu-west-2")
        defaults = RotationBounds()
        bounds = {key: (name, low, high) for key, name, low, high in ROTATION_BOUND_SETTINGS}
        self.assertTrue(bounds)
        self.assertEqual(len(validators.ROTATION_BOUNDS), len(bounds))
        for key, named, tfvar, low, high, _ in validators.ROTATION_BOUNDS:
            name, engine_low, engine_high = bounds[named]
            with self.subTest(setting=named):
                self.assertEqual((low, high), (engine_low, engine_high))
                self.assertEqual(tfvar, f"canonical_rotation_{name}")
                # The example states each default.
                self.assertEqual(values[named], str(getattr(defaults, name)))
                for bad in (low - 1, high + 1, "30", 30.5, True):
                    document = example()
                    document["databricks"]["canonical"]["rotation"][key] = bad
                    self.assertIn(
                        f"databricks.canonical.rotation.{key}", self.problems_of(document)
                    )
                for edge in (low, high):
                    document = example()
                    document["databricks"]["canonical"]["rotation"][key] = edge
                    named_values = dict(
                        (n, v) for n, v, _ in bootstrap.named_values(self.validated(document))
                    )
                    self.assertEqual(named_values[named], str(edge))
                    self.assertRegex(
                        bootstrap.tfvars(self.validated(document)), rf"{tfvar}\s+= {edge}\n"
                    )

    def test_the_rotation_settings_may_be_left_out(self) -> None:
        document = example()
        del document["sources"]["aws"]
        del document["databricks"]["canonical"]["rotation"]
        parameters = self.validated(document)
        names = {name for name, _, _ in bootstrap.named_values(parameters)}
        self.assertFalse({n for n in names if "ROTATION" in n or n == "AWS_ADDITIONAL_REGIONS"})
        self.assertNotIn("canonical_rotation", bootstrap.tfvars(parameters))

    def test_the_connection_logs_are_refused_where_the_engine_refuses_them(self) -> None:
        # ADR 0080: the bootstrap's own copy of the limits is the engine's.
        self.assertEqual(validators.MAX_CONNECTION_WORKSPACES, MAX_CONNECTION_WORKSPACES)
        self.assertEqual(validators.MAX_FLOW_LOG_GROUPS, MAX_FLOW_LOG_GROUPS)
        self.assertEqual(validators.FLOW_LOG_GROUP.pattern, FLOW_LOG_GROUP.pattern)
        self.assertEqual(validators.MAX_NAMED_LOGS, MAX_NAMED_LOGS)
        self.assertEqual(
            validators.FLOW_LOG_DATASET.pattern,
            rf"{log_names.PROJECT_ID.pattern}\.{log_names.DATASET_NAME.pattern}",
        )
        self.assertEqual(validators.OCI_FLOW_LOG.pattern, log_names.OCI_LOG_NAME.pattern)
        self.assertEqual(validators.DEFAULT_CONNECTION_WINDOW_HOURS, DEFAULT_WINDOW_HOURS)
        self.assertEqual(
            validators.CONNECTION_WINDOW_HOURS, (DEFAULT_WINDOW_HOURS, MAX_WINDOW_HOURS)
        )
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        for key in ("AZURE_TELEMETRY_WORKSPACE_IDS", "AZURE_TRAFFIC_WORKSPACE_IDS"):
            self.assertEqual(len(parse_workspace_ids(values[key], key)), 1)
        self.assertEqual(
            parse_flow_log_groups(values["AWS_FLOW_LOG_GROUPS"], "AWS_FLOW_LOG_GROUPS"),
            (("", "/vpc/flow-logs"), ("eu-west-2", "/vpc/flow-logs")),
        )
        self.assertEqual(
            parse_gcp_flow_logs(values["GCP_FLOW_LOG_DATASETS"], "GCP_FLOW_LOG_DATASETS"),
            (("example-logs-project", "vpc_flow_logs"),),
        )
        (flow_log,) = parse_oci_flow_logs(values["OCI_FLOW_LOGS"], "OCI_FLOW_LOGS")
        self.assertTrue(flow_log.log.startswith("ocid1.log."))
        window = "CLOUD_CONNECTIONS_WINDOW_HOURS"
        self.assertEqual(parse_window_hours(values[window], window), 24)
        workspace = "1b2c3d4e-5f6a-7b8c-9d0e-1f2a3b4c5d6e"
        for source, key, refused in (
            ("cloudConnections", "azureTelemetryWorkspaceIds", ["law-prod"]),
            (
                "cloudConnections",
                "azureTrafficWorkspaceIds",
                [f"{workspace[:-1]}{n}" for n in range(6)],
            ),
            ("aws", "flowLogGroups", ["vpc flow"]),
            ("aws", "flowLogGroups", [f"group-{n}" for n in range(11)]),
            ("gcp", "flowLogDatasets", ["vpc_flow_logs"]),
            ("gcp", "flowLogDatasets", ["example-project.flows` UNION"]),
            ("gcp", "flowLogDatasets", [f"example-project.flows_{n}" for n in range(11)]),
            ("oci", "flowLogs", ["ocid1.log.oc1..a"]),
            ("oci", "flowLogs", [f"{'/'.join(flow_log)}{n}" for n in range(11)]),
            ("cloudConnections", "windowHours", 23),
            ("cloudConnections", "windowHours", 25),
            ("cloudConnections", "windowHours", 744),
            ("cloudConnections", "windowHours", "24"),
        ):
            with self.subTest(key=key, refused=refused):
                document = example()
                document["sources"][source][key] = refused
                self.assertIn(f"sources.{source}.{key}", self.problems_of(document))
        document = example()
        del document["sources"]["cloudConnections"]
        named = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertFalse(named & {"AZURE_TELEMETRY_WORKSPACE_IDS", window})

    def test_the_additional_aws_regions_are_region_names_and_at_most_ten(self) -> None:
        self.assertEqual(validators.MAX_AWS_ADDITIONAL_REGIONS, MAX_AWS_ADDITIONAL_REGIONS)
        for regions in (["eu-west-2", "us-gov-west-1"], ["ap-southeast-2"]):
            document = example()
            document["sources"]["aws"]["additionalRegions"] = regions
            values = dict((n, v) for n, v, _ in bootstrap.named_values(self.validated(document)))
            self.assertEqual(values["AWS_ADDITIONAL_REGIONS"], ",".join(regions))
            self.assertEqual(
                parse_aws_regions(values["AWS_ADDITIONAL_REGIONS"], "AWS_ADDITIONAL_REGIONS"),
                tuple(regions),
            )
        too_many = [f"eu-west-{n}" for n in range(1, 10)] + ["us-east-1", "us-east-2"]
        for bad in (["EU-WEST-2"], ["eu west 2"], ["https://x"], "eu-west-2", too_many):
            with self.subTest(bad=bad):
                document = example()
                document["sources"]["aws"]["additionalRegions"] = bad
                self.assertIn("sources.aws.additionalRegions", self.problems_of(document))

    def test_the_collibra_relation_types_are_the_rules_the_engine_reads(self) -> None:
        key = "COLLIBRA_RELATION_TYPES"
        self.assertEqual(validators.MAX_COLLIBRA_RELATION_RULES, MAX_RELATION_RULES)
        self.assertEqual(validators.COLLIBRA_NO_RELATIONS, NO_RELATIONS)
        values = dict((n, v) for n, v, _ in bootstrap.named_values(self.validated()))
        # The example states the defaults, the documented out-of-the-box types.
        self.assertEqual(parse_relation_rules(values[key], key), DEFAULT_RELATION_RULES)
        resource_id = "12345678-AAAA-bbbb-cccc-1234567890ab"
        for given in (
            ["none"],
            ["SystemImplementsDataSet=contains", f"{resource_id}=flows:tail", "X_C=element:head"],
        ):
            with self.subTest(given=given):
                document = example()
                document["sources"]["collibra"]["relationTypes"] = given
                named = dict((n, v) for n, v, _ in bootstrap.named_values(self.validated(document)))
                self.assertEqual(named[key], ",".join(given))
                self.assertEqual(
                    len(parse_relation_rules(named[key], key)), 0 if given == ["none"] else 3
                )
        document = example()
        del document["sources"]["collibra"]["relationTypes"]
        left_out = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn(key, left_out)
        for bad in (
            "SchemaContainsTable=contains",
            ["SchemaContainsTable"],
            ["SchemaContainsTable=holds"],
            ["SchemaContainsTable=contains:left"],
            ["SchemaContainsTable=contains:"],
            ["Schema ContainsTable=contains"],
            ["Schema/x=contains"],
            ["Schema\u0663=contains"],
            ["none", "SchemaContainsTable=contains"],
            ["SchemaContainsTable=contains", "SchemaContainsTable=flows"],
            [f"{resource_id}=flows", f"{resource_id.lower()}=contains"],
            [f"Type{number}_C=flows" for number in range(MAX_RELATION_RULES + 1)],
        ):
            with self.subTest(bad=str(bad)[:60]):
                document = example()
                document["sources"]["collibra"]["relationTypes"] = bad
                self.assertIn("sources.collibra.relationTypes", self.problems_of(document))
                if isinstance(bad, list):
                    with self.assertRaises(ConfigurationError):
                        parse_relation_rules(",".join(bad), key)

    def test_each_cloud_source_gets_the_credentials_its_connector_reads(self) -> None:
        entries = bootstrap.named_values(self.validated(example()))
        values = {name: value for name, value, _ in entries}
        from_vault = {name for name, _, from_key_vault in entries if from_key_vault}
        secrets = {
            "AWS_ACCESS_KEY_ID": "aws-access-key-id",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-access-key",
            "GCP_SERVICE_ACCOUNT_JSON": "gcp-service-account-json",
            "OCI_CONFIG_KEY_CONTENT": "oci-api-private-key",
        }
        for name, secret in secrets.items():
            self.assertIn(name, from_vault)
            self.assertTrue(values[name].endswith(f"/secrets/{secret}"), values[name])
        oci = example()["sources"]["oci"]
        plain = {
            "AWS_REGION": "eu-west-1",
            "OCI_CONFIG_TENANCY": oci["tenancy"],
            "OCI_CONFIG_USER": oci["user"],
            "OCI_CONFIG_FINGERPRINT": oci["fingerprint"],
            "OCI_CONFIG_REGION": oci["region"],
            # The Azure source reads this subscription and no other.
            "AZURE_SUBSCRIPTION_ID": example()["azure"]["subscriptionId"],
        }
        for name, value in plain.items():
            self.assertNotIn(name, from_vault)
            self.assertEqual(values[name], value)

    def test_a_cloud_source_left_out_writes_none_of_its_settings(self) -> None:
        document = example()
        for source in ("aws", "gcp", "oci"):
            del document["sources"][source]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertFalse(
            {
                n
                for n in names
                # A workspace and a link's reference type are Ardoq's, not the source's.
                if n.startswith(("AWS_", "GCP_", "OCI_"))
                and "WORKSPACE" not in n
                and "REFERENCE_TYPE" not in n
            }
        )

    def test_the_aws_region_may_be_left_out_but_the_credentials_may_not(self) -> None:
        document = example()
        del document["sources"]["aws"]["region"]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn("AWS_REGION", names)
        for key in ("accessKeyId", "secretAccessKey"):
            with self.subTest(key=key):
                document = example()
                del document["sources"]["aws"][key]
                self.assertIn(f"sources.aws.{key}", self.problems_of(document))

    def test_a_cloud_credential_is_a_key_vault_reference_and_never_a_literal(self) -> None:
        cases = (("aws", "secretAccessKey"), ("gcp", "serviceAccountJson"), ("oci", "keyContent"))
        for source, key in cases:
            with self.subTest(source=source):
                document = example()
                document["sources"][source][key] = "literal"
                self.assertIn(f"sources.{source}.{key}", self.problems_of(document))

    def test_the_oci_settings_are_checked_for_their_shape(self) -> None:
        bad = {
            "tenancy": "ocid1.user.oc1..aaaa",
            "user": "someone@example.com",
            "fingerprint": "12:34",
            "region": "EU-FRANKFURT-1",
        }
        for key, value in bad.items():
            with self.subTest(key=key):
                document = example()
                document["sources"]["oci"][key] = value
                self.assertIn(f"sources.oci.{key}", self.problems_of(document))
        document = example()
        document["sources"]["aws"]["region"] = "Ireland"
        self.assertIn("sources.aws.region", self.problems_of(document))

    def test_rotation_is_a_product_the_parameter_file_may_name(self) -> None:
        document = example()
        document["ardoq"]["readiness"]["servicenowProducts"] = ["ham", "sam", "vr", "rotation"]
        parameters = self.validated(document)
        self.assertEqual(
            parameters.get(("ardoq", "readiness", "servicenowProducts")),
            ["ham", "sam", "vr", "rotation"],
        )
        # ADR 0047: so is the Entra ID source.
        document = example()
        document["ardoq"]["readiness"]["servicenowProducts"] = ["identity"]
        parameters = self.validated(document)
        self.assertEqual(parameters.get(("ardoq", "readiness", "servicenowProducts")), ["identity"])
        for bad in (["Rotation"], ["rotations"], ["dr"], ["Identity"], ["entra"]):
            with self.subTest(bad=bad):
                document = example()
                document["ardoq"]["readiness"]["servicenowProducts"] = bad
                self.assertIn("ardoq.readiness.servicenowProducts", self.problems_of(document))

    def test_lucidchart_settings_are_named_values(self) -> None:
        named = {
            name: (value, kind) for name, value, kind in bootstrap.named_values(self.validated())
        }
        self.assertEqual(named["LUCIDCHART_ARDOQ_WORKSPACE_ID"][0], "f3a4b5c6d7e8f9a0b1c2d3e4")
        self.assertEqual(named["LUCIDCHART_BASE_URL"][0], "https://api.lucid.co")
        self.assertEqual(
            named["LUCIDCHART_API_KEY"][0],
            "https://kv-ardoq-sync-dev.vault.azure.net/secrets/lucidchart-api-key",
        )
        self.assertNotEqual(named["LUCIDCHART_API_KEY"][1], named["LUCIDCHART_BASE_URL"][1])

    def test_lucidchart_base_url_defaults_and_is_checked(self) -> None:
        from ardoq_sync.setting_parsers import DEFAULT_LUCIDCHART_BASE_URL

        self.assertEqual(validators.DEFAULT_LUCIDCHART_BASE_URL, DEFAULT_LUCIDCHART_BASE_URL)
        document = example()
        document["sources"]["lucidchart"]["baseUrl"] = "https://lucid.example.com"
        values = {
            name: value for name, value, _ in bootstrap.named_values(self.validated(document))
        }
        self.assertEqual(values["LUCIDCHART_BASE_URL"], "https://lucid.example.com")
        document["sources"]["lucidchart"]["baseUrl"] = "http://api.lucid.co"
        self.assertIn("sources.lucidchart.baseUrl", self.problems_of(document))

    def test_the_marker_and_path_of_a_decision_are_what_the_engine_takes(self) -> None:
        """What one of the two refuses, the other refuses (ADR 0084): a value
        the bootstrap wrote and the engine refuses would stop every source."""
        held = {"decisionMarker": MARKERS, "decisionPath": PATHS}
        for name, cases in held.items():
            key = {"decisionMarker": "SERVICENOW_DECISION_MARKER"}.get(
                name, "SERVICENOW_DECISION_PATH"
            )
            for value, taken in cases.items():
                with self.subTest(name=name, value=value):
                    document = example()
                    document["sources"]["servicenow"][name] = value
                    source = EnvironmentSettings({key: value})
                    if taken:
                        named = {
                            n: v for n, v, _ in bootstrap.named_values(self.validated(document))
                        }
                        self.assertEqual(named[key], value)
                        servicenow_tables(source)
                    else:
                        self.assertIn(f"sources.servicenow.{name}", self.problems_of(document))
                        with self.assertRaises(ConfigurationError):
                            servicenow_tables(source)

    def test_lucidchart_needs_its_api_key_and_is_optional(self) -> None:
        document = example()
        del document["sources"]["lucidchart"]["apiKey"]
        self.assertIn("sources.lucidchart.apiKey is required", self.problems_of(document))
        document = example()
        del document["sources"]["lucidchart"]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn("LUCIDCHART_API_KEY", names)
        self.assertNotIn("LUCIDCHART_BASE_URL", names)

    def test_the_kubernetes_cluster_list_is_a_secret_and_optional(self) -> None:
        named = {
            name: (value, kind) for name, value, kind in bootstrap.named_values(self.validated())
        }
        self.assertEqual(named["KUBERNETES_ARDOQ_WORKSPACE_ID"][0], "c6d7e8f9a0b1c2d3e4f5a6b7")
        self.assertEqual(
            named["KUBERNETES_CLUSTERS"][0],
            "https://kv-ardoq-sync-dev.vault.azure.net/secrets/kubernetes-clusters",
        )
        self.assertEqual(named["KUBERNETES_CLUSTERS"][1], named["LUCIDCHART_API_KEY"][1])
        document = example()
        del document["sources"]["kubernetes"]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn("KUBERNETES_CLUSTERS", names)
        self.assertNotIn("DATADOG_ORGANISATIONS", names)

    def test_the_datadog_organisations_are_a_secret_and_optional(self) -> None:
        named = {
            name: (value, kind) for name, value, kind in bootstrap.named_values(self.validated())
        }
        self.assertEqual(
            named["DATADOG_ORGANISATIONS"],
            (
                "https://kv-ardoq-sync-dev.vault.azure.net/secrets/datadog-organisations",
                named["KUBERNETES_CLUSTERS"][1],
            ),
        )
        document = example()
        del document["sources"]["kubernetes"]["datadogOrganisations"]
        names = {name for name, _, _ in bootstrap.named_values(self.validated(document))}
        self.assertNotIn("DATADOG_ORGANISATIONS", names)
        self.assertIn("KUBERNETES_CLUSTERS", names)
        document["sources"]["kubernetes"]["datadogOrganisations"] = "[]"
        self.assertIn(
            "sources.kubernetes.datadogOrganisations holds a literal value",
            self.problems_of(document),
        )

    def test_the_threat_engine_link_type_is_a_named_value(self) -> None:
        values = {name: value for name, value, _ in bootstrap.named_values(self.validated())}
        self.assertEqual(values["THREAT_ENGINE_REFERENCE_TYPE"], "9")

    def test_the_canonical_job_s_cribl_needs_the_token_key(self) -> None:
        document = example()
        document["databricks"]["canonical"]["jobEnabled"] = True
        del document["databricks"]["canonical"]["criblTokenKey"]
        self.assertIn("needs databricks.canonical.criblTokenKey", self.problems_of(document))

    def test_the_canonical_job_needs_a_signing_key_of_its_own(self) -> None:
        for given in (None, "canonical-client-secret", "canonical-cribl-token"):
            document = example()
            document["databricks"]["canonical"]["jobEnabled"] = True
            if given is None:
                del document["databricks"]["canonical"]["signingKeyKey"]
            else:
                document["databricks"]["canonical"]["signingKeyKey"] = given
            with self.subTest(signing_key_key=given):
                self.assertIn(
                    "needs databricks.canonical.signingKeyKey", self.problems_of(document)
                )

    def test_the_signing_key_and_the_genie_groups_reach_terraform(self) -> None:
        written = bootstrap.tfvars(self.validated())
        self.assertRegex(written, r'canonical_signing_key_key\s+= "canonical-evidence-signing-key"')
        for persona in ("arb", "product_owner", "business_owner", "c_suite"):
            with self.subTest(persona=persona):
                self.assertRegex(written, rf"genie_{persona}_groups\s+= \[")

    def test_the_sync_takes_the_canonical_key_from_key_vault_only_when_given(self) -> None:
        names = {name for name, _, _ in bootstrap.named_values(self.validated())}
        self.assertNotIn("CANONICAL_EVIDENCE_SIGNING_KEY", names)
        document = example()
        document["governance"]["canonicalEvidenceSigningKey"] = {
            "keyVaultSecretId": "https://kv-ardoq-sync-dev.vault.azure.net/secrets/canonical-key"
        }
        entries = {n: (v, kv) for n, v, kv in bootstrap.named_values(self.validated(document))}
        self.assertTrue(entries["CANONICAL_EVIDENCE_SIGNING_KEY"][1])

    def test_the_canonical_cribl_url_reaches_terraform_only_with_its_token_key(self) -> None:
        with_key = bootstrap.tfvars(self.validated())
        self.assertIn("canonical_cribl_ingest_url", with_key)
        document = example()
        del document["databricks"]["canonical"]["criblTokenKey"]
        without_key = bootstrap.tfvars(self.validated(document))
        self.assertNotIn("canonical_cribl_ingest_url", without_key)
        self.assertNotIn("canonical_cribl_token_key", without_key)

    def test_canonical_registries_take_lists_and_rule_settings(self) -> None:
        check = validators.structured_registry
        self.assertEqual(
            check({"owner_email": ["Collibra"], "$comment": "x"}, "r"),
            {"owner_email": ["Collibra"]},
        )
        self.assertEqual(
            check({"SINGLETON": {"priority": 6, "enabled": True}}, "r"),
            {"SINGLETON": {"priority": 6, "enabled": True}},
        )
        invalid: List[Any] = [
            [],
            {"a": "text"},
            {"a": [""]},
            {"a": [1]},
            {"a": {"p": None}},
            {"a": ["x" * 5000]},
        ]
        for bad in invalid:
            with self.subTest(bad=bad), self.assertRaises(bootstrap.ParameterError):
                check(bad, "r")

    def test_a_registry_must_fit_one_named_value(self):
        document = example()
        document["registries"]["typeRegistry"] = {f"Key_{i}_0": "x" * 40 for i in range(100)}
        with self.assertRaisesRegex(bootstrap.ParameterError, "4096 characters"):
            self.validated(document)
        document["registries"]["typeRegistry"] = {"Key_0": 1}
        with self.assertRaisesRegex(bootstrap.ParameterError, "must be a non-empty string"):
            self.validated(document)


class TestWizard(BootstrapCase):
    ANSWERS = {
        "Entra ID tenant ID": "11111111-2222-3333-4444-555555555555",
        "Azure subscription ID": "66666666-7777-8888-9999-000000000000",
        "Resource group for Redis": "rg-ardoq-sync-dev",
        "API Management instance name": "apim-ardoq-sync-dev",
        "API Management resource group": "rg-apim-dev",
        "AKS cluster name": "aks-dev",
        "AKS resource group": "rg-aks-dev",
        "Ardoq PROD base URL": "https://acme.ardoq.com",
        "Ardoq PROD API token": "https://kv-ardoq.vault.azure.net/secrets/ardoq-prod",
        "Default workspace ID": "ws-default",
        "General component type ID": "p123",
        "Workspace URL": "https://adb-1.2.azuredatabricks.net",
        "State, catalogue and evidence path": "/Volumes/arch/inventory/sync/ardoq-sync",
        "Unity Catalog catalog": "arch",
        "Unity Catalog schema": "inventory",
        "ardoq-sync wheel": "/Volumes/arch/inventory/sync/a/ardoq_sync-1.0.0-py3-none-any.whl",
        "Sync service principal": "12345678-90ab-cdef-1234-567890abcdef",
        "Workspace group": "ardoq-sync-admins",
        "Subnet ID": "/subscriptions/66666666-7777-8888-9999-000000000000/resourceGroups/rg"
        "/providers/Microsoft.Network/virtualNetworks/v/subnets/s",
        "private DNS zone ID": "/subscriptions/66666666-7777-8888-9999-000000000000/"
        "resourceGroups/rg/providers/Microsoft.Network/privateDnsZones/"
        "privatelink.redis.azure.net",
        "Kubeconfig context": "aks-dev",
        "API image": "acr.example.io/ardoq-sync-api@sha256:" + "0" * 64,
        "Host name the ingress": "api.dev.example.com",
        "Application (client) ID of the API": "77777777-8888-9999-aaaa-bbbbbbbbbbbb",
        "Trusted proxy": "10.240.0.0/16",
        "LaunchDarkly SDK key": "https://kv-ardoq.vault.azure.net/secrets/ld-key",
        "Entrio API base URL": "https://api.entrio.example.com",
        "Entrio API key": "https://kv-ardoq.vault.azure.net/secrets/entrio-key",
        "Evidence signing key": "https://kv-ardoq.vault.azure.net/secrets/hmac",
        "Configure Ardoq UAT": "y",
        "Ardoq UAT base URL": "https://acme-uat.ardoq.com",
        "Ardoq UAT API token": "https://kv-ardoq.vault.azure.net/secrets/ardoq-uat",
    }

    def scripted(self, overrides: Optional[Dict[str, List[str]]] = None):
        queued = {key: list(values) for key, values in (overrides or {}).items()}
        self.prompts: List[str] = []

        def answer(prompt: str) -> str:
            self.prompts.append(prompt)
            for key, values in queued.items():
                if key in prompt and values:
                    return values.pop(0)
            for key, value in self.ANSWERS.items():
                if key in prompt:
                    return value
            return ""

        return answer

    def test_a_reference_type_is_a_number_only_when_int_can_read_it(self):
        field = next(item for item in bootstrap.FIELDS if item.kind == "reftype")
        self.assertEqual(bootstrap._parse_answer(field, "12", self.root), 12)
        self.assertEqual(bootstrap._parse_answer(field, "Contains", self.root), "Contains")
        # str.isdigit() is true for these, and int() used to raise on them.
        for text in ("\u00b2", "1\u00b2"):
            self.assertEqual(bootstrap._parse_answer(field, text, self.root), text)
        # More digits than a number is read from is a name, as any other text.
        for text in ("9" * 19, "9" * 5_000):
            self.assertEqual(bootstrap._parse_answer(field, text, self.root), text)

    def test_the_bootstrap_reads_a_number_as_the_package_does(self):
        # The bootstrap runs without the package (ADR 0013) and keeps a copy.
        self.assertEqual(validators.MAX_NUMBER_DIGITS, MAX_DIGITS)
        texts = [
            "",
            "0",
            "7",
            "007",
            "42",
            "9" * 17,
            "9" * 18,
            "0" * 18,
            "9" * 19,
            "0" * 19,
            "9" * 5_000,
        ]
        texts += ["-1", "+1", " 1", "1 ", "1\n", "1_000", "1.0", "1e3", "0x1f", "abc", "1a"]
        texts += ["\u00b2", "1\u00b2", "\u0663", "\uff13", "\u0967", "\u2460", "\u00bd"]
        for text in texts:
            with self.subTest(text=text[:20].encode("unicode_escape")):
                self.assertEqual(validators.ascii_int(text), ascii_int(text))

    def test_the_wizard_collects_a_valid_configuration_and_saves_it(self):
        self.assertEqual(self.run_script(inputs=self.scripted()), 0, self.err.getvalue())
        saved = json.loads((self.root / bootstrap.SAVED_PARAMETERS_FILE).read_text())
        parameters = bootstrap.validate_parameters(saved)
        self.assertEqual(parameters.get(("environment",)), "dev")
        self.assertIn("uat", parameters.sections)
        self.assertNotIn("qa", parameters.sections)
        names = {name for name, _, _ in bootstrap.named_values(parameters)}
        self.assertIn("ARDOQ_BASE_URL_3", names)
        self.assertTrue((self.root / bootstrap.TFVARS_FILE).is_file())

    def test_the_wizard_only_ever_asks_for_key_vault_identifiers_for_secrets(self):
        self.run_script(inputs=self.scripted())
        secret_prompts = [
            p
            for p in self.prompts
            if "token" in p.lower() or "key:" in p.lower() or "password" in p.lower()
        ]
        self.assertTrue(secret_prompts)
        for prompt in secret_prompts:
            with self.subTest(prompt=prompt):
                self.assertIn("Key Vault secret identifier", prompt)

    def test_an_invalid_answer_is_asked_again(self):
        inputs = self.scripted({"Entra ID tenant ID": ["nope"]})
        self.assertEqual(self.run_script(inputs=inputs), 0, self.err.getvalue())
        self.assertIn("azure.tenantId must be a GUID.", self.out.getvalue())
        self.assertEqual(sum("Entra ID tenant ID" in p for p in self.prompts), 2)

    def test_three_invalid_answers_stop_the_wizard_without_writing(self):
        inputs = self.scripted({"Entra ID tenant ID": ["a", "b", "c"]})
        self.assertEqual(self.run_script(inputs=inputs), 1)
        self.assertIn("No valid value for azure.tenantId", self.err.getvalue())
        self.assertEqual(tree(self.root), [])

    def test_end_of_input_points_at_unattended_mode(self):
        def eof(prompt: str) -> str:
            raise EOFError

        self.assertEqual(self.run_script(inputs=eof), 1)
        self.assertIn("use --config", self.err.getvalue())

    def test_a_registry_answer_is_read_from_a_json_file(self):
        registry_file = self.root / "types.json"
        registry_file.write_text('{"GitHub_GitHubRepository_1": "SDLC Component"}')
        inputs = self.scripted(
            {"Configure Ardoq registries": ["y"], "TYPE_REGISTRY JSON file": ["types.json"]}
        )
        self.assertEqual(self.run_script(inputs=inputs), 0, self.err.getvalue())
        template = json.loads((self.root / bootstrap.NAMED_VALUES_FILE).read_text())
        values = {
            r["properties"]["displayName"]: r["properties"].get("value")
            for r in template["resources"]
        }
        self.assertEqual(values["TYPE_REGISTRY"], '{"GitHub_GitHubRepository_1":"SDLC Component"}')


class TestDryRun(BootstrapCase):
    def test_a_dry_run_validates_and_writes_nothing(self):
        self.assertEqual(self.run_config(example(), "--dry-run"), 0, self.err.getvalue())
        self.assertEqual(tree(self.root), [])
        report = self.out.getvalue()
        self.assertIn("dry run: nothing written", report)
        self.assertIn("would create   .bootstrap/apim-named-values.json", report)

    def test_a_dry_run_still_rejects_invalid_parameters(self):
        document = example()
        document["azure"]["apimServiceName"] = "-bad"
        self.assertEqual(self.run_config(document, "--dry-run"), 1)
        self.assertIn("azure.apimServiceName", self.err.getvalue())

    def test_a_dry_run_with_connectivity_checks_writes_nothing(self):
        environ = {f"ARDOQ_API_TOKEN_{p}": FAKE_TOKEN for p in (1, 2, 3, 4)}
        code = self.run_config(
            example(), "--dry-run", "--verify-connectivity", environ=environ, opener=FakeOpener()
        )
        self.assertEqual(code, 0, self.err.getvalue())
        self.assertEqual(tree(self.root), [])


class TestScaffolding(BootstrapCase):
    def test_directories_and_a_baseline_repository_are_created(self):
        self.assertEqual(self.run_config(example()), 0, self.err.getvalue())
        for directory in artefacts.SCAFFOLD_DIRECTORIES:
            with self.subTest(directory=directory):
                self.assertTrue((self.root / directory).is_dir())
        for directory in ("src", "tests", "schemas", "docs", "examples/reference-architectures"):
            with self.subTest(directory=directory):
                self.assertFalse((self.root / directory).exists())
        repository = self.root / bootstrap.DEFAULT_ARCHITECTURE_REPOSITORY
        for section in (
            "01-context",
            "02-containers",
            "03-components",
            "04-deployment",
            "05-infrastructure",
            "06-security",
            "07-interfaces",
            "08-requirements",
            "09-decisions",
            "10-standards",
            "policies",
        ):
            with self.subTest(section=section):
                self.assertTrue(any((repository / section).iterdir()))

    def test_the_baseline_loads_and_passes_every_policy(self):
        self.run_config(example())
        repository = self.root / bootstrap.DEFAULT_ARCHITECTURE_REPOSITORY
        parsed = ArchitectureAsCodeConnector(str(repository), "bootstrap").load_manifest()
        report = evaluate(parsed, date(2026, 11, 7))
        self.assertEqual(report.errors, [])
        self.assertEqual(report.warnings, [])
        self.assertTrue(report.passed)

    def test_a_repository_with_content_is_not_seeded(self):
        existing = self.root / bootstrap.DEFAULT_ARCHITECTURE_REPOSITORY
        existing.mkdir(parents=True)
        (existing / "mine.json").write_text("{}")
        self.assertEqual(self.run_config(example()), 0, self.err.getvalue())
        self.assertEqual(sorted(p.name for p in existing.iterdir()), ["mine.json"])
        self.assertIn(
            "already has content; the C4 baseline was not seeded", self.unwrapped_report()
        )

    def test_existing_files_are_kept_unless_overwrite_is_given(self):
        tfvars = self.root / bootstrap.TFVARS_FILE
        tfvars.parent.mkdir(parents=True)
        tfvars.write_text("hand-edited\n")
        self.run_config(example())
        self.assertEqual(tfvars.read_text(), "hand-edited\n")
        self.assertIn("kept (exists; --overwrite replaces it)", self.out.getvalue())
        self.run_config(example(), "--overwrite")
        self.assertIn("environment", tfvars.read_text())
        self.assertEqual(tfvars.stat().st_mode & 0o777, 0o600)
        self.assertEqual([p.name for p in tfvars.parent.iterdir() if p.name.startswith(".")], [])

    def test_a_failed_write_leaves_no_partial_file(self):
        writer = bootstrap.Writer(self.root, dry_run=False, overwrite=False)
        with unittest.mock.patch("os.fdopen", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                writer.file("out.json", "{}")
        self.assertFalse((self.root / "out.json").exists())

    def test_the_architecture_repository_path_is_configurable(self):
        document = example()
        document["scaffold"]["architectureRepositoryPath"] = "architecture"
        self.assertEqual(self.run_config(document), 0, self.err.getvalue())
        self.assertTrue((self.root / "architecture" / "01-context" / "system.json").is_file())

    def test_a_missing_target_directory_is_reported(self):
        self.assertEqual(
            bootstrap.run(
                ["--config", str(EXAMPLE), "--target-dir", str(self.root / "absent")],
                out=self.out,
                err=self.err,
                environ={},
            ),
            1,
        )
        self.assertIn("does not exist", self.err.getvalue())


class TestPathContainment(BootstrapCase):
    def test_traversal_is_rejected(self):
        for relative in ("../etc/passwd", "a/../../etc/passwd", "/etc/passwd", ""):
            with self.subTest(relative=relative):
                with self.assertRaises(ValueError):
                    bootstrap.contained_path(self.root, relative)

    def test_a_symlink_out_of_the_target_is_rejected(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (self.root / "link").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "resolves outside"):
            bootstrap.contained_path(self.root, "link/file.json")

    def test_a_contained_path_resolves_inside_the_target(self):
        resolved = bootstrap.contained_path(self.root, "a/./b/../c.json")
        self.assertEqual(resolved, Path(os.path.realpath(self.root)) / "a" / "c.json")

    def test_a_traversing_repository_path_is_rejected_before_any_write(self):
        for value in ("../outside", "/abs/path", "a/~/b", "repo*"):
            with self.subTest(value=value):
                document = example()
                document["scaffold"]["architectureRepositoryPath"] = value
                self.err = io.StringIO()
                self.assertEqual(self.run_config(document), 1)
                self.assertIn("scaffold.architectureRepositoryPath", self.err.getvalue())
                self.assertEqual(tree(self.root), [])

    def test_a_symlinked_output_file_is_not_followed(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (self.root / ".bootstrap").mkdir()
        os.symlink(outside / "stolen.env", self.root / bootstrap.ENV_FILE)
        self.assertEqual(self.run_config(example(), "--overwrite"), 1)
        self.assertIn("Unsafe path", self.err.getvalue())
        self.assertFalse((outside / "stolen.env").exists())


class TestIdentifierWhitelists(BootstrapCase):
    INVALID = {
        ("environment",): ["Prod", "d", "dev-1", "toolongenvname"],
        ("azure", "tenantId"): ["not-a-guid", "11111111-2222-3333-4444-55555555555"],
        ("azure", "resourceGroupName"): ["rg.", "rg/../x", "rg;rm"],
        ("azure", "apimServiceName"): ["-bad", "bad-", "a" * 51, "has space"],
        ("azure", "aksClusterName"): ["-aks", "aks!"],
        ("ardoq", "workspaces", "default"): ["ws/../x", "ws id", "w" * 129, "ws\n"],
        ("ardoq", "componentTypeId"): ["p 1", "p/1", "p;1"],
        ("ardoq", "referenceTypes", "contains"): ["Contains;DROP", "1Contains", -1, True],
        ("ardoq", "referenceTypes", "repositoryLink"): ["Repository", -1],
        ("ardoq", "environments", "production", "orgLabel"): ["acme org", "-acme"],
        ("databricks", "unityCatalog", "catalog"): ["Arch", "arch-1", "1arch"],
        ("databricks", "sqlWarehouseId"): ["abc-123", "a" * 65],
        ("databricks", "host"): ["https://example.com", "https://adb-1.azuredatabricks.net/x"],
        ("databricks", "wheelPath"): ["/opt/a.whl", "/Volumes/a/b/c/../x.whl"],
        ("databricks", "dbfsBasePath"): ["relative/path", "/Volumes/../etc"],
        ("api", "image"): ["acr.io/api:latest", "acr.io/api@sha256:abc"],
        ("api", "trustedProxies"): ["10.0.0.0/33", "proxy.example.com"],
        ("api", "hostname"): ["Api.Example.com", "localhost", "a..b.com"],
        ("sources", "github", "orgName"): ["-org", "org/name"],
        ("sources", "iriusrisk", "projects"): [["bad id"], "not-a-list"],
        ("threatIntel", "sentinel", "logAnalyticsWorkspaceId"): ["workspace"],
        ("threatIntel", "gti", "requestBudget"): [0, 5001, "300"],
        ("observability", "cribl", "logLevel"): ["TRACE"],
        ("network", "privateEndpointSubnetId"): ["/subscriptions/x/subnets/y"],
    }

    def test_every_listed_identifier_rejects_malformed_values(self):
        invalid_cases: dict[tuple[str, ...], list[object]] = self.INVALID  # type: ignore[assignment]
        for path, values in invalid_cases.items():
            for value in values:
                with self.subTest(path=".".join(path), value=value):
                    document = example()
                    target = document
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    with self.assertRaisesRegex(
                        bootstrap.ParameterError, re.escape(".".join(path))
                    ):
                        self.validated(document)

    def test_every_text_field_rejects_control_characters(self):
        for item in bootstrap.FIELDS:
            if item.kind != "text":
                continue
            with self.subTest(field=".".join(item.path)):
                with self.assertRaises(bootstrap.ParameterError):
                    item.check("value\nwith-newline", ".".join(item.path))

    def test_urls_are_https_without_credentials_or_internal_hosts(self):
        for url in (
            "http://acme.ardoq.com",
            "https://user:pw@acme.ardoq.com",
            "https://127.0.0.1",
            "https://localhost",
            "https://10.0.0.5",
            "https://169.254.169.254",
            "https://[::1]",
            "https://2130706433",
            "https://127.1",
            "https://acme.ardoq.com/?a=1",
            "https://acme.ardoq.com/#x",
            "https://acme.ardoq.com/a/../b",
            "ftp://acme.ardoq.com",
            "https://acme.ardoq.com:99999",
            "https://[fec0::1]",
            "https://168.63.129.16",
            "https://exa\u00dfmple.com",
            "https://b\u00fccher.example.com",
        ):
            with self.subTest(url=url):
                with self.assertRaises(bootstrap.ParameterError):
                    validators.https_url(url, "url")

    def test_the_url_guard_rejects_everything_the_platform_rejects(self):
        for url in (
            "https://user:pw@acme.ardoq.com",
            "https://127.0.0.1",
            "https://localhost",
            "https://10.0.0.5",
            "https://[::1]",
            "https://2130706433",
            "https://127.1",
            "https://acme.ardoq.com/a/../b",
            "https://acme.ardoq.com/%2e%2e/b",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ConfigurationError):
                    validate_url(url, "url")
                with self.assertRaises(bootstrap.ParameterError):
                    validators.https_url(url, "url")

    def test_a_source_workspace_may_be_on_any_cloud_and_the_platforms_is_azures(self):
        from ardoq_sync.utils.databricks_auth import DATABRICKS_DOMAINS

        self.assertEqual(validators.DATABRICKS_DOMAINS, DATABRICKS_DOMAINS)
        for url in (
            "https://adb-1.2.azuredatabricks.net",
            "https://dbc-1a2b.cloud.databricks.com",
            "https://1.2.gcp.databricks.com",
        ):
            with self.subTest(url=url):
                self.assertEqual(validators.databricks_source_host(url + "/", "host"), url)
        for url in (
            "https://cloud.databricks.com",
            "https://databricks.com.evil.example",
            "https://dbc-1a2b.cloud.databricks.com/api",
            "https://dbc-1a2b.cloud.databricks.com:8443",
            "http://dbc-1a2b.cloud.databricks.com",
        ):
            with self.subTest(url=url), self.assertRaises(bootstrap.ParameterError):
                validators.databricks_source_host(url, "host")
        with self.assertRaises(bootstrap.ParameterError):
            validators.databricks_host("https://dbc-1a2b.cloud.databricks.com", "host")

    def test_valid_identifiers_are_accepted(self):
        document = example()
        document["ardoq"]["referenceTypes"]["contains"] = 12
        document["ardoq"]["workspaces"]["default"] = "ws_default-01"
        self.validated(document)


SIBLING_MODULES = (
    "_bootstrap_validators",
    "_bootstrap_fields",
    "_bootstrap_runtime_fields",
    "_bootstrap_servicenow_fields",
    "_bootstrap_schema",
    "_bootstrap_artefacts",
    "_bootstrap_masking",
)
# The Ardoq use-case commands (ADR 0031): imported only when one of them runs, and
# reading the use-case catalogue from the package.
ARDOQ_SIBLING_MODULES = ("_bootstrap_blueprint", "_bootstrap_readiness")
SCRIPT_FILES = [SCRIPT] + [REPO_ROOT / "scripts" / f"{name}.py" for name in SIBLING_MODULES]
ARDOQ_SCRIPT_FILES = [REPO_ROOT / "scripts" / f"{name}.py" for name in ARDOQ_SIBLING_MODULES]
# The catalogue modules the Ardoq commands import, which import nothing outside
# the standard library and one another.
CATALOGUE_MODULES = (
    "ardoq_sync.architecture.ardoq_blueprint",
    "ardoq_sync.architecture.ardoq_judgement",
    "ardoq_sync.architecture.ardoq_use_cases",
    # A feature's own rows of the catalogue, plain tuples (ADR 0046).
    "ardoq_sync.architecture.ardoq_business_architecture",
    # Network exposure's fields, types and visuals, from the standard library alone (ADR 0049).
    "ardoq_sync.architecture.network_exposure_catalogue",
    "ardoq_sync.architecture.cloud_network_catalogue",
    # The names an application scorecard is published under (ADR 0050).
    "ardoq_sync.architecture.scorecard_fields",
    # What the scorecards add to the use-case catalogue (ADR 0050).
    "ardoq_sync.architecture.scorecard_use_cases",
    "ardoq_sync.architecture_decisions",
    "ardoq_sync.default_registries",
    "ardoq_sync.csdm",
    # The fields and visuals of the CMDB first, held as constants (ADR 0045).
    "ardoq_sync.cmdb_first.attributes",
    # The Entra ID fields, reports and use case, kept together (ADR 0047).
    "ardoq_sync.entra_attributes",
    # What every identity source says alike, and what AWS IAM adds (ADR 0054).
    "ardoq_sync.identity_attributes",
    "ardoq_sync.aws_iam_attributes",
    "ardoq_sync.gcp_identity_attributes",
    # The Oracle Cloud identity fields, reports and viewpoint (ADR 0056).
    "ardoq_sync.oci_identity_attributes",
    # The fields, types and reports of the architects' designs (ADR 0065).
    "ardoq_sync.lucid_design_attributes",
    # Every source and workspace, described once (ADR 0040).
    "ardoq_sync.source_descriptors",
    # What a number in text is, for an environment's label (ADR 0066).
    "ardoq_sync.utils.numbers",
    # The mapping files of declared sources, for their types (ADR 0041).
    "ardoq_sync.declared_sources.definition",
    # What the cloud security findings give the model, as data (ADR 0048).
    "ardoq_sync.security_findings.catalog",
    # What the data store stamps need in Ardoq, as plain data (ADR 0051).
    "ardoq_sync.data_architecture.model",
    # What the messaging internals need in Ardoq, as plain data (ADR 0062).
    "ardoq_sync.messaging.model",
    # The two fields of a component that stands for several records (ADR 0086).
    "ardoq_sync.merged_attributes",
    # The names of VMware's platform fields (ADR 0053).
    "ardoq_sync.vmware_property_fields",
    # The names of the name normalisation's fields (ADR 0059).
    "ardoq_sync.entrio_attributes",
    # And of what Azure Migrate's discovery says of a VMware estate (ADR 0064).
    "ardoq_sync.azure_migrate_fields",
    # The mapper's reading of a workspace context, which the judgement shares.
    "ardoq_sync.field_model",
    # A feature behind a flag, one row each, and the flags' keys (ADR 0066).
    "ardoq_sync.feature_manifest",
    "ardoq_sync.utils.flag_keys",
    "ardoq_sync.utils.json_types",
    # The Kubernetes cluster fields, report and viewpoint (ADR 0052).
    "ardoq_sync.kubernetes_attributes",
    # The OpenShift fields, reports, viewpoints and broadcasts (ADR 0063).
    "ardoq_sync.openshift_attributes",
)


def _imported_modules(path: Path, top_level_only: bool) -> List[str]:
    """The modules ``path`` imports: everywhere, or only in its module body."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    nodes: List[ast.AST] = list(tree.body) if top_level_only else list(ast.walk(tree))
    imported: List[str] = []
    for node in nodes:
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    return imported


class TestScriptModules(unittest.TestCase):
    """The script is split into ten files; the eight that build the environment
    still run before the package is installed."""

    def test_every_sibling_is_held_to_the_strict_flags(
        self,
    ) -> None:
        on_disk = sorted(path.stem for path in (REPO_ROOT / "scripts").glob("_bootstrap_*.py"))
        self.assertEqual(on_disk, sorted(SIBLING_MODULES + ARDOQ_SIBLING_MODULES))
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        strict = {
            module
            for override in pyproject["tool"]["mypy"]["overrides"]
            if override.get("disallow_untyped_defs")
            for module in override["module"]
        }
        for name in on_disk:
            with self.subTest(module=name):
                self.assertIn(name, strict)

    def test_the_script_and_its_siblings_import_only_the_standard_library(self) -> None:
        for path in SCRIPT_FILES:
            imported = _imported_modules(path, top_level_only=False)
            # The script imports the Ardoq siblings inside the command that runs them.
            allowed = SIBLING_MODULES + (ARDOQ_SIBLING_MODULES if path == SCRIPT else ())
            with self.subTest(path=path.name):
                foreign = sorted(
                    name
                    for name in {module.split(".")[0] for module in imported}
                    if name not in sys.stdlib_module_names and name not in allowed
                )
                self.assertEqual(foreign, [])

    def test_the_ardoq_siblings_import_only_the_catalogue(self) -> None:
        allowed = set(SIBLING_MODULES + ARDOQ_SIBLING_MODULES + CATALOGUE_MODULES)
        for path in ARDOQ_SCRIPT_FILES:
            with self.subTest(path=path.name):
                foreign = sorted(
                    module
                    for module in set(_imported_modules(path, top_level_only=False))
                    if module.split(".")[0] not in sys.stdlib_module_names and module not in allowed
                )
                self.assertEqual(foreign, [])

    def test_the_catalogue_imports_only_the_standard_library(self) -> None:
        for module in CATALOGUE_MODULES:
            path = REPO_ROOT / "src" / Path(*module.split(".")).with_suffix(".py")
            with self.subTest(module=module):
                foreign = sorted(
                    name
                    for name in set(_imported_modules(path, top_level_only=False))
                    if name.split(".")[0] not in sys.stdlib_module_names
                    and name not in CATALOGUE_MODULES
                )
                self.assertEqual(foreign, [])

    def test_the_script_imports_the_ardoq_siblings_only_inside_their_command(self) -> None:
        top_level = _imported_modules(SCRIPT, top_level_only=True)
        everywhere = _imported_modules(SCRIPT, top_level_only=False)
        for name in ARDOQ_SIBLING_MODULES:
            with self.subTest(module=name):
                self.assertNotIn(name, top_level)
                self.assertIn(name, everywhere)

    def test_the_script_imports_only_what_it_uses(self) -> None:
        # A 164-line block re-exported every sibling name.
        tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
        used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        imported = [
            alias.asname or alias.name
            for node in tree.body
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("_bootstrap_")
            for alias in node.names
        ]
        self.assertEqual(sorted(set(imported) - used), [])
        self.assertTrue(all(alias == name for alias, name in self._aliases(tree)))

    @staticmethod
    def _aliases(tree: ast.Module) -> List[Tuple[str, str]]:
        return [
            (alias.asname or alias.name, alias.name)
            for node in tree.body
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        ]

    def test_a_dry_run_needs_neither_the_package_nor_the_working_directory(self) -> None:
        # -S leaves out site-packages, where ardoq_sync is installed; -I leaves the
        # working directory and the script's own directory to the script.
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
        self.assertEqual(tree(target), [])


class TestTheExampleOfEntrio(unittest.TestCase):
    def test_only_the_keys_that_have_a_default_are_called_defaults(self) -> None:
        from ardoq_sync.entrio.settings import EntrioEnrichmentSettings

        entrio: Dict[str, Any] = json.loads(EXAMPLE.read_text(encoding="utf-8"))["sources"][
            "entrio"
        ]
        comment = str(entrio["$comment"])
        defaults = EntrioEnrichmentSettings()
        self.assertEqual(
            (entrio["portfolioTransport"], entrio["answers"], tuple(entrio["namesSent"])),
            (defaults.transport, defaults.answers, defaults.names_sent),
        )
        self.assertIn("portfolioTransport, answers and namesSent", comment)
        # A path is set in the example and none is the default.
        self.assertIsNone(defaults.overrides_path)
        self.assertIn("nameOverridesPath has no default", comment)
        # No name of a tree is sent to be cleansed, so the comment promises none.
        self.assertNotIn("cleansing", comment)


if __name__ == "__main__":
    unittest.main()
