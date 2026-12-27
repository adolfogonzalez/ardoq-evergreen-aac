"""What scripts/bootstrap_platform.py writes, and its parity with the platform: the
ARM template, .env and terraform.tfvars, Terraform's variables, Config.load and
the platform constants, and the sanitiser."""

import json
import re
import unittest
from dataclasses import fields
from pathlib import Path
from typing import Dict, List, Optional

from _testsupport import ConfigSandbox
from test_bootstrap_platform import (
    FAKE_TOKEN,
    VARIABLES_TF,
    BootstrapCase,
    FakeOpener,
    artefacts,
    bootstrap,
    example,
    validators,
)

from ardoq_sync import catalog_identity, setting_parsers
from ardoq_sync import main as platform_main
from ardoq_sync.architecture.ardoq_blueprint import ENVIRONMENT_LABELS, ENVIRONMENT_NAMES
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.config import Config
from ardoq_sync.connectors import aws as aws_connector
from ardoq_sync.connectors import azure as azure_connector
from ardoq_sync.connectors import gcp as gcp_connector
from ardoq_sync.connectors import oci as oci_connector
from ardoq_sync.intel import gti, sentinel
from ardoq_sync.registries import RegistryManager
from ardoq_sync.setting_parsers import (
    CRIBL_LOG_LEVELS,
    MAX_GTI_REQUEST_BUDGET,
    MAX_IRIUSRISK_PROJECTS,
)
from ardoq_sync.settings_sources import SecretsManager
from ardoq_sync.sync import client, lifecycle, multi_client
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array
from ardoq_sync.utils.security import sanitize_for_log


class TestGeneratedArtefacts(BootstrapCase):
    def generated(self) -> Dict[str, str]:
        self.assertEqual(self.run_config(example()), 0, self.err.getvalue())
        return {
            name: (self.root / name).read_text()
            for name in (bootstrap.NAMED_VALUES_FILE, bootstrap.ENV_FILE, bootstrap.TFVARS_FILE)
        }

    def test_the_arm_template_uses_key_vault_references_for_secrets(self):
        template = json.loads(self.generated()[bootstrap.NAMED_VALUES_FILE])
        self.assertEqual(
            template["parameters"]["apimServiceName"]["defaultValue"], "apim-ardoq-sync-dev"
        )
        for resource in template["resources"]:
            properties = resource["properties"]
            with self.subTest(name=properties["displayName"]):
                self.assertEqual(resource["type"], "Microsoft.ApiManagement/service/namedValues")
                self.assertEqual(resource["apiVersion"], "2024-05-01")
                self.assertRegex(properties["displayName"], r"^[A-Za-z0-9-._]+$")
                if properties["secret"]:
                    self.assertNotIn("value", properties)
                    self.assertRegex(
                        properties["keyVault"]["secretIdentifier"],
                        r"^https://[a-z0-9-]+\.vault\.azure\.net/secrets/",
                    )
                    self.assertEqual(
                        properties["keyVault"]["identityClientId"],
                        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    )
                else:
                    self.assertNotIn("keyVault", properties)
                    self.assertLessEqual(len(properties["value"]), 4096)
        names = [r["properties"]["displayName"] for r in template["resources"]]
        self.assertNotIn("SYNC_SCHEDULE_OWNER", names)  # Terraform owns it (ADR 0010).
        self.assertEqual(len(names), len(set(names)))

    def test_a_value_starting_with_a_bracket_is_escaped_for_arm(self):
        self.assertEqual(artefacts._arm_literal("[not an expression]"), "[[not an expression]")
        self.assertEqual(artefacts._arm_literal("plain"), "plain")

    def test_the_env_file_holds_only_the_apim_coordinates(self):
        lines = [
            line
            for line in self.generated()[bootstrap.ENV_FILE].splitlines()
            if line and not line.startswith("#")
        ]
        self.assertEqual(
            lines,
            [
                "AZURE_SUBSCRIPTION_ID=66666666-7777-8888-9999-000000000000",
                "RESOURCE_GROUP_NAME=rg-apim-dev",
                "APIM_SERVICE_NAME=apim-ardoq-sync-dev",
            ],
        )

    def test_no_generated_file_holds_a_secret_value(self):
        environ = {f"ARDOQ_API_TOKEN_{p}": FAKE_TOKEN for p in (1, 2, 3, 4)}
        code = self.run_config(
            example(), "--verify-connectivity", environ=environ, opener=FakeOpener()
        )
        self.assertEqual(code, 0, self.err.getvalue())
        for path in self.root.rglob("*"):
            if path.is_file():
                with self.subTest(path=str(path.relative_to(self.root))):
                    self.assertNotIn(FAKE_TOKEN, path.read_text())
        self.assertNotIn(FAKE_TOKEN, self.out.getvalue() + self.err.getvalue())

    def test_the_report_is_ascii(self):
        self.generated()
        self.assertTrue(self.out.getvalue().isascii())
        self.assertIn("Deletion circuit breaker   > 20%", self.out.getvalue())
        self.assertIn("ardoq-sync --verify-secrets", self.out.getvalue())

    def test_hcl_strings_escape_templates_and_quotes(self):
        self.assertEqual(artefacts._hcl_value('a"${b}%{c}'), '"a\\"$${b}%%{c}"')
        self.assertEqual(artefacts._hcl_value([True, 2]), "[true, 2]")
        self.assertEqual(artefacts._hcl_value({"k": "v"}), '{ "k" = "v" }')


def _terraform_variables() -> Dict[str, Dict[str, Optional[str]]]:
    """variable name -> {"default": raw text or None, "regex": validation regex or None}."""
    variables: Dict[str, Dict[str, Optional[str]]] = {}
    for match in re.finditer(
        r'^variable "(\w+)" \{\n(.*?)^\}', VARIABLES_TF.read_text(), re.MULTILINE | re.DOTALL
    ):
        body = match.group(2)
        regex = re.search(r'can\(regex\("((?:[^"\\]|\\.)*)", var\.\w+\)\)', body)
        if regex is None:
            regex = re.search(r'can\(regex\("((?:[^"\\]|\\.)*)", id\)\)', body)
        variables[match.group(1)] = {
            "default": "set" if re.search(r"^\s+default\s+=", body, re.MULTILINE) else None,
            "regex": json.loads(f'"{regex.group(1)}"') if regex else None,
        }
    return variables


# Terraform variables the parameter file does not set, each with why: the bootstrap
# writes what a new platform must decide, and these keep their defaults until an
# operator has a reason to change them in terraform.tfvars.
TERRAFORM_ONLY_VARIABLES = {
    "api_cribl_log_level": "set by hand to change the API's level from INFO; the parameter "
    "observability.cribl.logLevel is the engine's level only",
    "api_cribl_token_secret": "the name of a Kubernetes Secret the operator creates by hand",
    "api_dns_resolver_cidrs": "set by hand when the cluster's node-local DNS answers on "
    "addresses other than the AKS LocalDNS pair; an empty list leaves only CoreDNS",
    "api_egress_cidrs": "set by hand to pin outbound API destinations to private endpoint and "
    "service-tag CIDRs; defaults to 0.0.0.0/0 with Azure IMDS and WireServer excluded",
    "api_egress_tcp_ports": "set by hand when the API calls a port other than 443 and 10000, "
    "as a Cribl source on 10080 needs once api.forwardLogs is true",
    "api_serving_store": "set by hand to lakebase in the last step of Runbook 32, after the "
    "copy exists and its role holds its grants; a new platform reads the warehouse",
    "canonical_stale_discovery_days": "a data quality threshold tuned after the first runs",
    "connector_packages": "follows pyproject.toml's extras, not a platform's parameters",
    "lakebase_database": "the Postgres database a Lakebase project is created with; set by "
    "hand only when the copy is to live in another one",
    "lakebase_max_age_seconds": "how old a copy the API still reads, tuned by hand to the "
    "refresh schedule once the copy is served",
    "lakebase_max_compute_units": "the endpoint's largest size, tuned by hand after the copy "
    "has carried the API's reads",
    "lakebase_min_compute_units": "the endpoint's smallest size, already the least Lakebase "
    "offers; raised by hand when a wake from zero is too slow",
    "lakebase_serving_enabled": "set by hand in Runbook 32 on a platform that already runs: "
    "the copy is made from views that must exist first, and it is a service paid for",
    "lakebase_suspend_after_seconds": "the idle time before the endpoint scales to zero, "
    "tuned by hand against its cost",
    "lakebase_synced_schema": "the schema that holds the synced tables; set by hand only when "
    "the default name is taken",
    "read_model_masking_removed": "set by hand, once, when the masking is taken away from a "
    "platform whose views are masked (Runbook 34): a new platform has no masked view to unmask, "
    "and Terraform refuses it beside a masking secret scope, which is what the bootstrap writes",
    "review_pack_seconds": "how long a review pack may take before it is stopped, tuned by hand "
    "to what the warehouse needs once packs are asked for on a real estate",
}


class TestTerraformParity(BootstrapCase):
    def test_every_variable_has_a_parameter_or_a_reason_to_have_none(self):
        variables = set(_terraform_variables())
        # What a field writes, and what the bootstrap composes from several
        # parameters: the canonical schemas, written as one object.
        written = set(re.findall(r"^(\w+)\s+=", bootstrap.tfvars(self.validated()), re.MULTILINE))
        by_field = {f.tfvar for f in bootstrap.FIELDS if f.tfvar}
        self.assertEqual(written - by_field, {"canonical_schemas"})
        generated = by_field | written
        self.assertEqual(sorted(variables - generated - set(TERRAFORM_ONLY_VARIABLES)), [])
        # A reason is for a variable that exists, has a default and no parameter.
        self.assertEqual(sorted(set(TERRAFORM_ONLY_VARIABLES) - variables), [])
        self.assertEqual(sorted(set(TERRAFORM_ONLY_VARIABLES) & generated), [])
        for name, reason in TERRAFORM_ONLY_VARIABLES.items():
            with self.subTest(variable=name):
                self.assertIsNotNone(_terraform_variables()[name]["default"])
                self.assertGreater(len(reason), 20)

    def test_every_required_variable_is_generated_and_every_generated_one_declared(self):
        variables = _terraform_variables()
        self.assertIn("api_image", variables)
        generated = {f.tfvar for f in bootstrap.FIELDS if f.tfvar}
        required = {name for name, spec in variables.items() if spec["default"] is None}
        self.assertEqual(sorted(required - generated), [])
        self.assertEqual(sorted(generated - set(variables)), [])
        written = set(re.findall(r"^(\w+)\s+=", bootstrap.tfvars(self.validated()), re.MULTILINE))
        self.assertLessEqual(required, written)

    def test_the_mcp_route_is_off_until_the_parameters_expose_it(self):
        self.assertIs(example()["api"]["exposeMcp"], False)
        for given, written in ((None, "false"), (False, "false"), (True, "true")):
            document = example()
            if given is None:
                del document["api"]["exposeMcp"]
            else:
                document["api"]["exposeMcp"] = given
            with self.subTest(exposeMcp=given):
                tfvars = bootstrap.tfvars(self.validated(document))
                found = re.findall(r"^api_expose_mcp\s+= (.+)$", tfvars, re.MULTILINE)
                self.assertEqual(found, [] if given is None else [written])

    def test_the_mcp_exposure_must_be_a_boolean(self):
        document = example()
        document["api"]["exposeMcp"] = "true"
        with self.assertRaises(bootstrap.ParameterError):
            self.validated(document)

    def test_the_canonical_schemas_reach_terraform_as_their_named_values(self):
        document = example()
        del document["databricks"]["canonical"]["schemas"]["bronze"]
        document["databricks"]["canonical"]["schemas"]["gold"] = "gold_architecture"
        parameters = self.validated(document)
        written = bootstrap.tfvars(parameters)
        match = re.search(r"^canonical_schemas\s+= (.+)$", written, re.MULTILINE)
        assert match is not None
        self.assertEqual(
            match.group(1),
            '{ "bronze" = "01_bronze_raw", '
            '"silver_cleansed" = "02_silver_cleansed", '
            '"silver_identity" = "02b_silver_identity", '
            '"silver_canonical" = "03_silver_canonical", '
            '"gold" = "gold_architecture" }',
        )
        named = {name: value for name, value, _ in bootstrap.named_values(parameters)}
        self.assertEqual(named["CANONICAL_SCHEMA_GOLD"], "gold_architecture")

    def test_the_canonical_schema_defaults_are_the_platforms(self):
        defaults = CanonicalSchemas()
        self.assertEqual(
            {tf: name for _, tf, name in validators.CANONICAL_SCHEMA_DEFAULTS},
            {f.name: getattr(defaults, f.name) for f in fields(CanonicalSchemas)},
        )
        variables = VARIABLES_TF.read_text(encoding="utf-8")
        for _, tf_key, name in validators.CANONICAL_SCHEMA_DEFAULTS:
            self.assertRegex(variables, rf'{tf_key}\s+= optional\(string, "{name}"\)')

    def test_the_scaffold_makes_only_the_directories_files_are_written_to(self):
        # No empty source or test directory trees are created inside operator workspaces.
        written = {
            str(Path(name).parent)
            for name in (
                artefacts.NAMED_VALUES_FILE,
                artefacts.ENV_FILE,
                artefacts.SAVED_PARAMETERS_FILE,
                artefacts.TFVARS_FILE,
            )
        }
        self.assertEqual(set(artefacts.SCAFFOLD_DIRECTORIES), written)

    def test_the_canonical_registries_reach_terraform_as_their_named_values(self):
        parameters = self.validated()
        named = {name: value for name, value, _ in bootstrap.named_values(parameters)}
        written = bootstrap.tfvars(parameters)
        for tfvar, named_value in (
            ("canonical_survivorship_registry", "CANONICAL_SURVIVORSHIP_REGISTRY"),
            ("canonical_match_registry", "CANONICAL_MATCH_REGISTRY"),
        ):
            with self.subTest(tfvar):
                match = re.search(rf"^{tfvar}\s+= (.+)$", written, re.MULTILINE)
                assert match is not None
                self.assertEqual(json.loads(match.group(1)), named[named_value])

    def test_the_example_satisfies_every_terraform_validation_regex(self):
        variables = _terraform_variables()
        parameters = self.validated()
        checked = 0
        for item in bootstrap.FIELDS:
            spec = variables.get(item.tfvar or "")
            if not spec or not spec["regex"] or item.path not in parameters.values:
                continue
            value = parameters.values[item.path]
            entries = value if is_json_array(value) else [value]
            for entry in entries:
                with self.subTest(variable=item.tfvar, value=entry):
                    self.assertRegex(entry, spec["regex"])
                    checked += 1
        self.assertGreaterEqual(checked, 4)


class _RecordingSecrets(SecretsManager):
    """APIM stand-in: serves the generated named values and records every key read."""

    def __init__(self, values: Dict[str, str]) -> None:
        self.values = values
        self.requested: List[str] = []
        self.service_name = "apim-ardoq-sync-dev"
        self.resource_group = "rg-apim-dev"
        self._cache = {}

    def get_secret(
        self, key: str, default: Optional[str] = None, required: bool = False
    ) -> Optional[str]:
        self.requested.append(key)
        value = self.values.get(key, default)
        if value is None and required:
            raise ConfigurationError(f"missing {key}")
        return value


class TestPlatformParity(ConfigSandbox):
    def test_config_load_accepts_the_generated_named_values_and_reads_each_one(self):
        entries = bootstrap.named_values(bootstrap.validate_parameters(example()))
        # API Management resolves a Key Vault reference to the secret's value.
        values = {
            name: ("k" * 40 if from_key_vault else value) for name, value, from_key_vault in entries
        }
        secrets = _RecordingSecrets(values)
        Config.load(secrets)
        self.assertEqual(sorted(Config.ARDOQ_ENVIRONMENTS), [1, 2, 3, 4])
        self.assertEqual(Config.ARDOQ_REFERENCE_TYPE_CONFORMS_TO, "ConformsTo")
        self.assertEqual(Config.ARCHITECTURE_REPOSITORY_REFERENCE_TYPE, 7)
        self.assertEqual(Config.IRIUSRISK_PROJECTS, ("customer-platform", "payments"))
        uat = example()["ardoq"]["environments"]["uat"]["workspaces"]
        workspaces = example()["ardoq"]["workspaces"]
        self.assertEqual(
            Config.ARDOQ_WORKSPACE_ROUTES,
            {
                4: {},
                3: {
                    workspaces["default"]: uat["default"],
                    workspaces["architecture"]: uat["architecture"],
                },
                2: {},
                1: {},
            },
        )
        self.assertEqual(Config.TYPE_REGISTRY["GitHub_GitHubRepository_1"], "SDLC Component")
        # LAUNCHDARKLY_SDK_KEY is read by ardoq_sync.main, not Config.load.
        self.assertIn(
            'settings.get("LAUNCHDARKLY_SDK_KEY"', Path(platform_main.__file__).read_text()
        )
        # Each cloud source reads its own credentials when it is built.
        at_creation = {
            aws_connector: ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION"),
            azure_connector: ("AZURE_SUBSCRIPTION_ID",),
            gcp_connector: ("GCP_SERVICE_ACCOUNT_JSON",),
            oci_connector: (
                "OCI_CONFIG_TENANCY",
                "OCI_CONFIG_USER",
                "OCI_CONFIG_FINGERPRINT",
                "OCI_CONFIG_REGION",
                "OCI_CONFIG_KEY_CONTENT",
            ),
        }
        for module, names in at_creation.items():
            source = Path(str(module.__file__)).read_text()
            for name in names:
                self.assertIn(f'active.get("{name}"', source)
                self.assertIn(name, values)
        read_later = {"LAUNCHDARKLY_SDK_KEY"}.union(*at_creation.values())
        unread = set(values) - set(secrets.requested) - read_later
        self.assertEqual(sorted(unread), [])

    def test_the_example_registries_are_overrides_of_keys_a_node_produces(self):
        # The template once restated every built-in entry. The built-in tables now
        # cover every source (ADR 0031), so it shows only what a tenant overrides,
        # under keys the mapper tries.
        registries = example()["registries"]
        types = {k: v for k, v in registries["typeRegistry"].items() if k != "$comment"}
        attributes = {k: v for k, v in registries["attributeRegistry"].items() if k != "$comment"}
        self.assertLessEqual(len(types), 10)
        self.assertLessEqual(len(attributes), 10)
        for key in types:
            with self.subTest(key=key):
                self.assertIn(key, RegistryManager.DEFAULT_TYPE_REGISTRY)
        for key in attributes:
            with self.subTest(key=key):
                self.assertIn(key, RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY)

    def test_constants_match_the_platform(self):
        self.assertEqual(
            bootstrap.DELETION_CIRCUIT_BREAKER_PERCENT,
            round(lifecycle.GC_SAFETY_THRESHOLD_PERCENT * 100),
        )
        self.assertEqual(bootstrap.SOFT_DELETE_RETENTION_DAYS, catalog_identity.GC_STALE_DAYS_LIMIT)
        self.assertEqual(
            bootstrap.SYNC_SCHEDULE_UTC_HOURS, platform_main.REGIONAL_SYNC_SCHEDULE_UTC
        )
        self.assertEqual(bootstrap.BATCH_SIZE, client.DEFAULT_BATCH_SIZE)
        self.assertEqual(bootstrap.BATCH_PUSH_DELAY_SECONDS, Config.ARDOQ_BATCH_DELAY_MS / 1000)
        self.assertEqual(bootstrap.SECONDARY_SYNC_ATTEMPTS, multi_client.SECONDARY_SYNC_ATTEMPTS)
        labels = {"production": "PROD", "uat": "UAT", "qa": "QA", "development": "DEV"}
        self.assertEqual(
            {p: labels[n] for n, p in bootstrap.ENVIRONMENT_PRIORITIES.items()},
            ENVIRONMENT_LABELS,
        )
        # The parameter file's environment names are the readiness evidence's.
        self.assertEqual(
            {p: n for n, p in bootstrap.ENVIRONMENT_PRIORITIES.items()}, ENVIRONMENT_NAMES
        )
        self.assertEqual(validators.MAX_GTI_REQUEST_BUDGET, MAX_GTI_REQUEST_BUDGET)
        self.assertEqual(validators.DEFAULT_GTI_REQUEST_BUDGET, gti.DEFAULT_REQUEST_BUDGET)
        self.assertEqual(validators.MAX_SENTINEL_LOOKBACK_DAYS, sentinel.MAX_LOOKBACK_DAYS)
        self.assertEqual(validators.DEFAULT_SENTINEL_LOOKBACK_DAYS, sentinel.DEFAULT_LOOKBACK_DAYS)
        self.assertEqual(validators.MAX_IRIUSRISK_PROJECTS, MAX_IRIUSRISK_PROJECTS)
        self.assertEqual(set(validators.CRIBL_LOG_LEVELS), set(CRIBL_LOG_LEVELS))
        from ardoq_sync.canonical import layout

        self.assertEqual(validators.CANONICAL_ATTRIBUTES, layout.CANONICAL_ATTRIBUTES)
        self.assertEqual(validators.SURVIVORSHIP_SOURCES, layout.SURVIVORSHIP_SOURCES)
        self.assertEqual(validators.MATCH_RULES, layout.MATCH_RULES)

    def test_the_asset_and_vulnerability_limits_match_the_platform(self):
        # ADR 0032: the bootstrap refuses what the engine would refuse at load.
        for name in (
            "MAX_SERVICENOW_AI_TABLES",
            "MAX_SERVICENOW_AI_KEYWORDS",
            "DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES",
            "MAX_THREAT_INTEL_MAX_TECHNOLOGIES",
            "DEFAULT_THREAT_INTEL_MAX_CVES",
            "MAX_THREAT_INTEL_MAX_CVES",
        ):
            with self.subTest(name=name):
                self.assertEqual(getattr(validators, name), getattr(setting_parsers, name))
        self.assertEqual(
            validators._SERVICENOW_AI_KEYWORD.pattern,
            setting_parsers._SERVICENOW_AI_KEYWORD.pattern,
        )
        self.assertEqual(validators._CURRENCY_CODE.pattern, setting_parsers._CURRENCY_CODE.pattern)

    def test_the_asset_and_vulnerability_settings_reach_the_engine(self):
        entries = bootstrap.named_values(bootstrap.validate_parameters(example()))
        values = {
            name: ("k" * 40 if from_key_vault else value) for name, value, from_key_vault in entries
        }
        Config.load(_RecordingSecrets(values))
        tables = Config.SERVICENOW_TABLES
        self.assertEqual(tables.asset_cost_currency, "USD")
        self.assertEqual(tables.ham.contract_assets, "u_contract_asset")
        self.assertEqual(tables.sam.ai_keywords, ("copilot", "openai"))
        self.assertEqual(tables.vr.app_vulnerable_items, ("sn_vul_app_vulnerable_item",))
        self.assertEqual(tables.vr.tasks, ())
        self.assertEqual(Config.THREAT_INTEL_MAX_TECHNOLOGIES, 75)
        self.assertEqual(Config.THREAT_INTEL_MAX_CVES, 400)


class TestSanitiserParity(unittest.TestCase):
    SAMPLES = ["plain", "line\nbreak\r\x1b[31mred", "tab\tand\x7fdel", "caf\u00e9", "x" * 500]

    def test_printable_removes_what_sanitize_for_log_removes(self):
        for sample in self.SAMPLES:
            with self.subTest(sample=sample[:20]):
                expected = sanitize_for_log(sample, 200).encode("ascii", "replace").decode("ascii")
                self.assertEqual(bootstrap.printable(sample, limit=200), expected)


if __name__ == "__main__":
    unittest.main()
