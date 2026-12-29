"""Keeps infra/terraform in step with the code and with ADR 0009 and 0010.

CI validates the module itself; these checks pin the settings a review must
not lose: the job's lock, its parameters, keyless private Redis,
digest-pinned images and which requests the gateway admits without a token.
"""

import re
import unittest
from dataclasses import fields
from pathlib import Path
from typing import Dict, Iterator, List, Mapping, Set

from starlette.routing import Route

from ardoq_sync import cli_arguments
from ardoq_sync.api.app import OPENAPI_PATH, PUBLIC_PATHS, ROUTERS
from ardoq_sync.api.service.handlers import JOB_PARAMETER_NAMES
from ardoq_sync.architecture.ardoq_judgement import READINESS_VIEW
from ardoq_sync.canonical import data_quality, finops, gold_reconciliation
from ardoq_sync.canonical.application_build_views import (
    APPLICATION_BUILD_DETAIL_VIEWS,
    APPLICATION_BUILD_SHARED_VIEWS,
    APPLICATION_BUILD_VIEWS,
)
from ardoq_sync.canonical.architecture_decisions_views import ARCHITECTURE_DECISIONS_VIEWS
from ardoq_sync.canonical.architecture_findings_views import (
    ARCHITECTURE_FINDINGS_DETAIL_VIEWS,
    ARCHITECTURE_FINDINGS_SHARED_VIEWS,
    ARCHITECTURE_FINDINGS_VIEWS,
)
from ardoq_sync.canonical.bronze_silver import QUARANTINE_TABLE as BRONZE_SILVER_QUARANTINE
from ardoq_sync.canonical.cloud_network_views import CLOUD_NETWORK_VIEWS
from ardoq_sync.canonical.data_flow_views import (
    DATA_FLOW_DETAIL_VIEWS,
    DATA_FLOW_SHARED_VIEWS,
    DATA_FLOW_VIEWS,
)
from ardoq_sync.canonical.data_quality import DATA_QUALITY_VIEWS
from ardoq_sync.canonical.design_consistency_views import DESIGN_CONSISTENCY_VIEWS
from ardoq_sync.canonical.dlt_pipeline import CATALOG_KEY, SCHEMA_KEYS, SURVIVORSHIP_KEY
from ardoq_sync.canonical.entity_records_views import ENTITY_RECORDS_VIEWS
from ardoq_sync.canonical.exposure_and_assets import VIEW_VR_EXPOSURE_CURRENT
from ardoq_sync.canonical.genie_metric_views import METRIC_VIEW_SITE_ROTATION
from ardoq_sync.canonical.genie_ontology import PERSONAS, build_genie_ontology_spec
from ardoq_sync.canonical.gold_reconciliation import GOLD_VIEWS, VIEW_EXPOSURES_CURRENT
from ardoq_sync.canonical.hosting_exposure_views import (
    HOSTING_EXPOSURE_DETAIL_VIEWS,
    HOSTING_EXPOSURE_SHARED_VIEWS,
    HOSTING_EXPOSURE_VIEWS,
)
from ardoq_sync.canonical.identity_resolution import (
    CANDIDATES_TABLE,
    EXCLUSIONS_TABLE,
    HISTORY_TABLE,
)
from ardoq_sync.canonical.impact_coverage_views import IMPACT_COVERAGE_VIEWS
from ardoq_sync.canonical.layout import EXECUTION_JOB, CanonicalSchemas
from ardoq_sync.canonical.messaging_views import MESSAGING_VIEWS
from ardoq_sync.canonical.name_normalisation import NAME_NORMALISATION_VIEWS, VIEW_PORTFOLIO
from ardoq_sync.canonical.orchestrator import CANONICAL_TASKS
from ardoq_sync.canonical.scorecard_capability_views import (
    SCORECARD_CAPABILITY_DETAIL_VIEWS,
    SCORECARD_CAPABILITY_SHARED_VIEWS,
    SCORECARD_CAPABILITY_VIEWS,
)
from ardoq_sync.canonical.security_findings_views import SECURITY_FINDINGS_VIEWS
from ardoq_sync.canonical.settings import (
    CLIENT_ID_SETTING,
    CLIENT_SECRET_SETTING,
    SETTINGS_FROM_ENVIRONMENT,
    SETTINGS_SOURCE_VARIABLE,
    CanonicalSettings,
)
from ardoq_sync.canonical.site_rotation_views import ROTATION_VIEWS
from ardoq_sync.canonical.survivorship import QUARANTINE_TABLE as SURVIVORSHIP_QUARANTINE
from ardoq_sync.canonical.vmware_guest_views import (
    VIEW_DEPENDENCIES_CURRENT,
    VIEW_INSTALLED_SOFTWARE_CURRENT,
    VIEW_MACHINES_CURRENT,
    VMWARE_GUEST_VIEWS,
)
from ardoq_sync.read_surface import VIEW_CATALOG_ITEMS, VIEW_SOURCES, VIEW_SYNC_RUNS
from ardoq_sync.setting_parsers import ROTATION_BOUND_SETTINGS, RotationBounds
from ardoq_sync.store.masking_record import TABLE_MASKING_RECORD
from ardoq_sync.store.read_model_tables import SCORECARD_TABLES, TABLES
from ardoq_sync.store.stage_batches import STAGE_DIRNAME

TERRAFORM = Path(__file__).resolve().parent.parent / "infra" / "terraform"


def read(name: str) -> str:
    return (TERRAFORM / name).read_text(encoding="utf-8")


def job_parameter_names() -> List[str]:
    block = re.search(r"job_parameters = \{(.*?)\n  \}", read("main.tf"), re.DOTALL)
    assert block is not None
    return re.findall(r"^\s+(\w+)\s+=", block.group(1), re.MULTILINE)


def resources(name: str) -> Dict[str, str]:
    """Each top-level resource block of a file, keyed "<type>.<name>"."""
    blocks = re.finditer(
        r'^resource "(\w+)" "(\w+)" \{\n(.*?)^\}\n', read(name), re.MULTILINE | re.DOTALL
    )
    return {f"{m.group(1)}.{m.group(2)}": m.group(3) for m in blocks}


API_PRINCIPAL = "databricks_service_principal.api.application_id"
SYNC_PRINCIPAL = "data.databricks_service_principal.sync.application_id"
CANONICAL_PRINCIPAL = "local.canonical_principal"
CANONICAL_MARKER = "# --- Canonical data model (ADR 0015)"


def canonical_section() -> str:
    text = read("databricks.tf")
    return text[text.index(CANONICAL_MARKER) :]


def canonical_job_environment() -> Dict[str, str]:
    """The canonical job cluster's variables, name to HCL expression."""
    block = re.search(
        r"canonical_spark_env = merge\((.*?)\n  \)\n", read("databricks.tf"), re.DOTALL
    )
    assert block is not None
    return dict(
        re.findall(
            r"(?:^\s+|\{ )([A-Z][A-Z0-9_]+)\s+= (.+?)(?: \}.*)?$", block.group(1), re.MULTILINE
        )
    )


ROTATION_BOUND_NAMES = frozenset(
    {
        "CANONICAL_ROTATION_MIN_SOAK_HOURS",
        "CANONICAL_ROTATION_RETENTION_DAYS",
        "CANONICAL_ROTATION_SLA_DAYS",
        "CANONICAL_ROTATION_TIER1_SLA_DAYS",
    }
)


class RecordingEnvironment(Mapping[str, str]):
    """An environment that records every variable read from it."""

    def __init__(self, variables: Dict[str, str]) -> None:
        self.variables = variables
        self.read: Set[str] = set()

    def __getitem__(self, key: str) -> str:
        self.read.add(key)
        return self.variables[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self.variables)

    def __len__(self) -> int:
        return len(self.variables)


def canonical_tasks() -> List[Dict[str, str]]:
    entries = re.findall(
        r'\{ key = "(\w+)", operation = ([^,]+), depends_on = ([^,]+), pipeline = ([^}]+) \}',
        read("databricks.tf"),
    )
    return [
        {
            "key": key,
            "operation": operation.strip(),
            "depends_on": depends.strip(),
            "pipeline": pipeline.strip(),
        }
        for key, operation, depends, pipeline in entries
    ]


def probe_operation_ids() -> List[str]:
    block = re.search(
        r'_api_operation" "probes" \{\n\s+for_each\s+= toset\(\[([^\]]*)\]\)', read("apim_api.tf")
    )
    assert block is not None
    return re.findall(r'"(\w+)"', block.group(1))


class TerraformTest(unittest.TestCase):
    def test_job_parameters_match_what_the_api_sends(self):
        self.assertEqual(sorted(job_parameter_names()), sorted(JOB_PARAMETER_NAMES))

    def test_every_job_parameter_is_a_cli_option(self):
        options = {
            option
            for action in cli_arguments.build_parser()._actions
            for option in action.option_strings
        }
        for name in job_parameter_names():
            with self.subTest(name):
                self.assertIn("--" + name.replace("_", "-"), options)

    def test_the_job_is_the_lock(self):
        databricks = read("databricks.tf")
        self.assertRegex(databricks, r"max_concurrent_runs = 1\n")
        self.assertRegex(databricks, r"queue \{\n\s+enabled = true")
        self.assertIn('quartz_cron_expression = "0 0 0,6,12,18 * * ?"', databricks)

    def test_the_api_identity_gets_only_run_and_read_access(self):
        blocks = resources("databricks.tf")
        api_grants = [
            body
            for key, body in blocks.items()
            if key.startswith("databricks_grant.") and API_PRINCIPAL in body
        ]
        privileges = [
            re.search(r"privileges = \[([^\]]*)\]", body).group(1)  # type: ignore[union-attr]
            for body in api_grants
        ]
        self.assertEqual(
            privileges,
            # The last is the views of a review pack (ADR 0078).
            ['"USE_CATALOG"', '"USE_SCHEMA"', '"SELECT"', '"USE_SCHEMA"'] + ['"SELECT"'] * 4,
        )
        level = r'\n\s+permission_level\s+= "(\w+)"'
        api_levels = re.findall(
            r"service_principal_name = " + re.escape(API_PRINCIPAL) + level, read("databricks.tf")
        )
        self.assertEqual(sorted(api_levels), ["CAN_MANAGE_RUN", "CAN_USE"])
        # The canonical model grants the API's identity nothing, but the
        # Gold schema and its data quality exceptions view (ADR 0023).
        for key, body in blocks.items():
            if "canonical" in key:
                with self.subTest(key):
                    self.assertNotIn(API_PRINCIPAL, body)
        exceptions = blocks["databricks_grant.api_data_quality_exceptions"]
        self.assertIn(".vw_data_quality_exceptions", exceptions)
        self.assertIn("local.canonical_enabled ? 1 : 0", exceptions)
        self.assertIn("${local.canonical_schemas.gold}", blocks["databricks_grant.api_gold_schema"])

    def test_the_mcp_endpoint_is_off_and_ungranted_until_it_is_asked_for(self):
        # ADR 0028: the route, and the Gold views its tools read, exist only with
        # api_expose_mcp, which defaults to false.
        variable = re.search(r'variable "api_expose_mcp" \{(.*?)\n\}', read("variables.tf"), re.S)
        assert variable is not None
        self.assertIn("default     = false", variable.group(1))
        self.assertRegex(
            read("kubernetes.tf"),
            r'var\.api_expose_mcp \? \{\n\s+ARDOQ_API_EXPOSE_MCP = "true"\n\s+\} : \{\}',
        )
        grant = resources("databricks.tf")["databricks_grant.api_mcp_gold_views"]
        self.assertIn("var.api_expose_mcp && local.canonical_enabled ?", grant)
        self.assertIn(": toset([])", grant)
        self.assertIn('privileges = ["SELECT"]', grant)
        granted = set(re.findall(r'"(vw_\w+)"', grant))
        queried = {
            gold_reconciliation.VIEW_ENTITY_CURRENT,
            gold_reconciliation.VIEW_RELATIONSHIPS_CURRENT,
            gold_reconciliation.VIEW_EXPOSURES_CURRENT,
            finops.VIEW_FINOPS_CURRENT,
            data_quality.VIEW_DQ_DIMENSIONS,
            data_quality.VIEW_DQ_QUARANTINE,
        }
        self.assertEqual(granted, queried)

    def test_the_api_identity_can_read_every_view_it_queries(self):
        views = set(re.findall(r'"(v_\w+)"', read("main.tf")))
        expected = {view for _, view in TABLES.values()}
        expected |= {VIEW_SOURCES, VIEW_CATALOG_ITEMS, VIEW_SYNC_RUNS}
        # The one typed evidence view the API queries; the rest it decodes from v_evidence.
        expected.add(READINESS_VIEW)
        # No endpoint reads the scorecards, and their views exist only once a
        # run has published some (ADR 0050): a grant on them could not be applied.
        expected -= {TABLES[table][1] for table in SCORECARD_TABLES}
        self.assertEqual(views, expected)

    def test_redis_is_keyless_and_private(self):
        redis = read("redis.tf")
        self.assertIn("access_keys_authentication_enabled = false", redis)
        self.assertIn('public_network_access     = "Disabled"', redis)
        self.assertIn('ARDOQ_API_REDIS_AUTH              = "entra"', read("kubernetes.tf"))

    def test_pods_are_restricted_and_images_pinned(self):
        kubernetes = read("kubernetes.tf")
        for setting in (
            '"pod-security.kubernetes.io/enforce" = "restricted"',
            "run_as_non_root = true",
            "read_only_root_filesystem  = true",
            "allow_privilege_escalation = false",
            'drop = ["ALL"]',
        ):
            with self.subTest(setting):
                self.assertIn(setting, kubernetes)
        self.assertIn("@sha256:[0-9a-f]{64}$", read("variables.tf"))
        # The pod and the container each say it: a container block that leaves it
        # out is sent as false, and the restricted namespace refuses the pod.
        deployment = resources("kubernetes.tf")["kubernetes_deployment_v1.api"]
        self.assertEqual(len(re.findall(r"run_as_non_root\s+= true", deployment)), 2)

    def test_the_api_identity_has_the_entitlements_its_calls_need(self):
        identity = resources("databricks.tf")["databricks_service_principal.api"]
        self.assertRegex(identity, r"workspace_access\s+= true")
        self.assertRegex(identity, r"databricks_sql_access\s+= true")

    def test_the_canonical_identity_has_the_entitlements_its_job_needs(self):
        identity = resources("databricks.tf")["databricks_service_principal.canonical"]
        for entitlement in ("workspace_access", "allow_cluster_create", "databricks_sql_access"):
            self.assertRegex(identity, rf"{entitlement}\s+= true")

    def test_api_egress_pins_cidrs_and_excludes_metadata_endpoints(self):
        egress = resources("kubernetes.tf")["kubernetes_network_policy_v1.api_egress"]
        self.assertIn("for_each = var.api_egress_cidrs", egress)
        self.assertIn("ip_block {", egress)
        self.assertIn("cidr = to.value", egress)
        self.assertIn("169.254.169.254", egress)
        self.assertIn("168.63.129.16", egress)
        variables = read("variables.tf")
        block = re.search(
            r'variable "api_egress_cidrs" \{\n(.*?)^\}', variables, re.DOTALL | re.MULTILINE
        )
        assert block is not None
        self.assertIn('default     = ["0.0.0.0/0"]', block.group(1))
        self.assertIn("169.254.169.254/32", block.group(1))
        self.assertIn("168.63.129.16/32", block.group(1))

    def test_dns_leaves_only_for_the_clusters_resolvers(self):
        egress = resources("kubernetes.tf")["kubernetes_network_policy_v1.api_egress"]
        dns_rule = egress[: egress.index("for_each = var.api_egress_cidrs")]
        self.assertIn('port     = "53"', dns_rule)
        self.assertIn('"kubernetes.io/metadata.name" = "kube-system"', dns_rule)
        self.assertIn('"k8s-app" = "kube-dns"', dns_rule)
        self.assertIn("for_each = var.api_dns_resolver_cidrs", dns_rule)
        # Every rule names where it goes: a rule with ports alone is open to all.
        for rule in re.split(r"\n    egress \{\n", egress)[1:]:
            self.assertRegex(rule, r"\bto \{|dynamic \"to\"")
        block = re.search(
            r'variable "api_dns_resolver_cidrs" \{\n(.*?)^\}',
            read("variables.tf"),
            re.DOTALL | re.MULTILINE,
        )
        assert block is not None
        self.assertIn('default     = ["169.254.10.10/32", "169.254.10.11/32"]', block.group(1))
        self.assertIn("/32$", block.group(1))

    def test_an_egress_cidr_is_written_without_leading_zeros(self):
        block = re.search(
            r'variable "api_egress_cidrs" \{\n(.*?)^\}',
            read("variables.tf"),
            re.DOTALL | re.MULTILINE,
        )
        assert block is not None
        pattern = re.search(r'regex\("([^"]+)", cidr\)', block.group(1))
        assert pattern is not None
        accepted = re.compile(pattern.group(1).replace("\\\\", "\\"))
        for cidr in ("0.0.0.0/0", "10.20.0.0/16", "169.254.169.254/32", "8.8.8.8/32"):
            with self.subTest(cidr=cidr):
                self.assertIsNotNone(accepted.fullmatch(cidr))
        for cidr in ("169.254.169.0254/32", "0168.63.129.16/32", "010.0.0.0/8", "10.0.0.0/08"):
            with self.subTest(cidr=cidr):
                self.assertIsNone(accepted.fullmatch(cidr))
        # The metadata addresses are compared as addresses, not as text.
        self.assertIn(
            'contains(["169.254.169.254", "168.63.129.16"], try(cidrhost(cidr, 0), ""))',
            block.group(1),
        )

    def test_the_gateway_serves_the_probes_the_service_leaves_public(self):
        # Every request used to need a token at the gateway, so the acceptance
        # check's unauthenticated /healthz and /readyz got 401.
        apim = read("apim_api.tf")
        self.assertEqual({f"/{name}" for name in probe_operation_ids()}, set(PUBLIC_PATHS))
        probes = apim[apim.index('"probes"') : apim.index('"azurerm_api_management_api_policy"')]
        self.assertRegex(probes, r'method\s+= "GET"\n')
        self.assertRegex(probes, r'url_template\s+= "/\$\{each\.value\}"\n')

    def test_only_the_probe_operations_skip_token_validation(self):
        apim = read("apim_api.tf")
        branches = re.search(
            r'<when condition="@\((.*?)\)">(.*?)</when>\s*<otherwise>(.*?)</otherwise>',
            apim,
            re.DOTALL,
        )
        assert branches is not None
        condition, public, protected = branches.groups()
        self.assertEqual(
            condition,
            " || ".join(
                f"context.Operation.Id == &quot;{name}&quot;" for name in probe_operation_ids()
            ),
        )
        self.assertNotIn("validate-azure-ad-token", public)
        self.assertIn("context.Request.IpAddress", public)
        self.assertIn("<validate-azure-ad-token", protected)
        # A token without a subject must not fail the policy.
        self.assertIn("&quot;jwt&quot;)?.Subject ?? context.Request.IpAddress", protected)
        self.assertEqual(apim.count("<validate-azure-ad-token"), 1)
        # The tenant-specific tenant-id is what restricts the issuer; the policy has
        # no issuers element, and a well-known multi-tenant value would widen it.
        tenant = re.search(r'<validate-azure-ad-token tenant-id="([^"]+)"', protected)
        assert tenant is not None
        self.assertEqual(tenant.group(1), "${var.tenant_id}")

    def test_no_request_matches_a_probe_and_the_catch_all(self):
        # The exemption is decided by operation ID, which is only unambiguous
        # while the operations' URL templates cannot match the same request.
        templates = re.findall(r'url_template\s+= "([^"]+)"', read("apim_api.tf"))
        self.assertEqual(templates, ["/api/*", "/${each.value}"])
        routes = [route for router in ROUTERS for route in router.routes]
        self.assertTrue(all(isinstance(route, Route) for route in routes))
        served = {route.path for route in routes if isinstance(route, Route)}
        served.add(OPENAPI_PATH)
        outside = {path for path in served if not path.startswith("/api/")}
        self.assertEqual(outside, set(PUBLIC_PATHS))


class ApiPrivilegeTerraformTest(unittest.TestCase):
    """Forwarding the API's logs put API Management's location in
    its pod, so the API identity needed to read every engine secret there."""

    def test_the_api_pod_is_never_given_api_management(self) -> None:
        kubernetes = read("kubernetes.tf")
        for name in ("APIM_SERVICE_NAME", "RESOURCE_GROUP_NAME", "AZURE_SUBSCRIPTION_ID"):
            with self.subTest(name=name):
                self.assertNotIn(name, kubernetes)

    def test_the_api_cribl_token_is_referenced_never_read(self) -> None:
        kubernetes = read("kubernetes.tf")
        self.assertIn("CRIBL_INGEST_URL = var.canonical_cribl_ingest_url", kubernetes)
        self.assertRegex(
            kubernetes,
            r'secret_key_ref \{\s+name = env\.value\s+key  = "CRIBL_AUTH_TOKEN"',
        )
        self.assertNotIn("api_cribl_token =", read("variables.tf"))


class CanonicalTerraformTest(unittest.TestCase):
    """The canonical data model's job, pipeline and grants (ADR 0015)."""

    def test_each_canonical_task_is_retried_once(self):
        # One transient warehouse failure failed the whole DAG.
        block = canonical_section().split('dynamic "task" {', 1)[1].split("dynamic", 1)[0]
        self.assertRegex(block, r"\n\s*max_retries\s*=\s*1\n")

    def test_the_dag_runs_the_five_tasks_in_order(self):
        tasks = {task["key"]: task for task in canonical_tasks()}
        self.assertEqual(
            sorted(tasks),
            sorted(
                [
                    "bronze_silver_cleanse",
                    "identity_resolution_and_xref",
                    "canonical_tombstone_sync",
                    "canonical_dlt_pipeline",
                    "canonical_survivorship_apply",
                    "gold_reconciliation",
                ]
            ),
        )
        edges = {key: task["depends_on"] for key, task in tasks.items()}
        self.assertEqual(edges["bronze_silver_cleanse"], '""')
        self.assertEqual(edges["identity_resolution_and_xref"], '"bronze_silver_cleanse"')
        self.assertEqual(edges["canonical_tombstone_sync"], '"identity_resolution_and_xref"')
        self.assertEqual(edges["canonical_dlt_pipeline"], '"canonical_tombstone_sync"')
        self.assertEqual(edges["canonical_survivorship_apply"], '"canonical_dlt_pipeline"')
        self.assertEqual(
            edges["gold_reconciliation"],
            'local.canonical_pipeline ? "canonical_survivorship_apply" : "canonical_dlt_pipeline"',
        )
        self.assertEqual(tasks["canonical_dlt_pipeline"]["pipeline"], "local.canonical_pipeline")

    def test_every_wheel_task_runs_a_canonical_cli_operation(self):
        named = set(
            re.findall(
                r'"(canonical_\w+)"', " ".join(task["operation"] for task in canonical_tasks())
            )
        )
        self.assertEqual(named, set(CANONICAL_TASKS))
        self.assertTrue(set(CANONICAL_TASKS) <= set(cli_arguments.OPERATIONS))
        job = resources("databricks.tf")["databricks_job.canonical"]
        self.assertIn('parameters   = ["--operation", python_wheel_task.value]', job)
        self.assertIn("full_refresh = false", job)

    def test_the_job_is_its_own_lock_and_waits_for_staged_files(self):
        job = resources("databricks.tf")["databricks_job.canonical"]
        self.assertRegex(job, r"max_concurrent_runs = 1\n")
        self.assertRegex(job, r"queue \{\n\s+enabled = true")
        self.assertIn(
            'url                               = "${local.canonical_stage_base}/'
            '${local.canonical_stage_dirname}/"',
            job,
        )
        self.assertIn(f'canonical_stage_dirname = "{STAGE_DIRNAME}"', read("databricks.tf"))
        self.assertIn(f"service_principal_name = {CANONICAL_PRINCIPAL}", job)

    def test_the_pipeline_is_serverless_and_configured_for_the_package(self):
        blocks = resources("databricks.tf")
        pipeline = blocks["databricks_pipeline.canonical_dlt"]
        for setting in (
            "serverless  = true",
            "photon      = true",
            "continuous  = false",
            "development = false",
            "dependencies = [var.wheel_path]",
        ):
            with self.subTest(setting):
                self.assertIn(setting, pipeline)
        keys = set(re.findall(r'"(ardoq_sync\.canonical\.[\w.]+)"', pipeline))
        self.assertEqual(keys, {CATALOG_KEY, SURVIVORSHIP_KEY, *SCHEMA_KEYS.values()})
        source = blocks["databricks_workspace_file.canonical_pipeline"]
        self.assertIn("from ardoq_sync.canonical.dlt_pipeline import register", source)
        self.assertIn("register(spark)", source)

    def test_no_canonical_layer_may_be_the_syncs_schema(self):
        job = resources("databricks.tf")["databricks_job.canonical"]
        self.assertIn("!contains(values(var.canonical_schemas), var.unity_catalog_schema)", job)

    def test_schema_defaults_are_the_medallion_names(self):
        variables = read("variables.tf")
        defaults = CanonicalSchemas()
        for field in fields(CanonicalSchemas):
            with self.subTest(field.name):
                self.assertRegex(
                    variables,
                    rf"{field.name}\s+= optional\(string, "
                    rf'"{getattr(defaults, field.name)}"\)',
                )

    def test_readers_get_the_redirect_views_only(self):
        databricks = read("databricks.tf")
        shared = re.search(r"canonical_shared_views = concat\(\[([^\]]*)\]", databricks)
        rotation = re.search(r"canonical_rotation_views = \[([^\]]*)\]", databricks)
        assert rotation is not None
        self.assertEqual(tuple(re.findall(r'"(\w+)"', rotation.group(1))), ROTATION_VIEWS)
        self.assertIn("], local.canonical_rotation_views)", databricks)
        exposure = re.search(r"canonical_exposure_views\s+= \[([^\]]*)\]", databricks)
        assert shared is not None and exposure is not None
        # The exposure facts, the vulnerability response rollup (ADR 0032), the
        # cloud security findings (ADR 0048) and the cloud network model, which
        # holds address ranges (ADR 0060), are read by the exposure readers
        # only, never by every consumer.
        restricted = set(re.findall(r'"(\w+)"', exposure.group(1)))
        self.assertEqual(
            restricted,
            {
                VIEW_EXPOSURES_CURRENT,
                VIEW_VR_EXPOSURE_CURRENT,
                *SECURITY_FINDINGS_VIEWS,
                *CLOUD_NETWORK_VIEWS,
                # What is installed where says what may be vulnerable where (ADR 0064).
                VIEW_INSTALLED_SOFTWARE_CURRENT,
                # And whom each machine calls, with addresses, how it is reached.
                VIEW_DEPENDENCIES_CURRENT,
                # Each machine's IP addresses, host name and vCenter.
                VIEW_MACHINES_CURRENT,
                # Each flow and connection, an observed one with its address,
                # ports and processes (ADR 0074).
                *DATA_FLOW_DETAIL_VIEWS,
                # The software installed on the machines of each application (ADR 0075).
                *APPLICATION_BUILD_DETAIL_VIEWS,
                # Each resource with its account, with the address, host names
                # and rule that expose it, and the privilege of the identities
                # tied to an application (ADR 0076).
                *HOSTING_EXPOSURE_DETAIL_VIEWS,
                # The ID its provider knows a running resource by, its name and
                # the values that differ, for each finding of one (ADR 0079).
                *ARCHITECTURE_FINDINGS_DETAIL_VIEWS,
                # Each record by the ID of its source, which can hold an account
                # or a host name, with the entity it is (ADR 0086).
                *ENTITY_RECORDS_VIEWS,
                # Each rule failed and each capability, with the names of the
                # resources that lack a protection (ADR 0090).
                *SCORECARD_CAPABILITY_DETAIL_VIEWS,
            },
        )
        open_to_consumers = set(re.findall(r'"(\w+)"', shared.group(1))) | set(ROTATION_VIEWS)
        self.assertFalse(open_to_consumers & restricted)
        # The summary, the coverage and the permissions hold no address, port
        # or process, and are for every consumer (ADR 0074).
        self.assertLessEqual(set(DATA_FLOW_SHARED_VIEWS), open_to_consumers)
        # What an application is built from, with nothing installed on a
        # machine, is for every consumer too (ADR 0075).
        self.assertLessEqual(set(APPLICATION_BUILD_SHARED_VIEWS), open_to_consumers)
        # The summary of hosting and exposure and the links between sources hold
        # no address, host name, account or identity (ADR 0076).
        self.assertLessEqual(set(HOSTING_EXPOSURE_SHARED_VIEWS), open_to_consumers)
        self.assertFalse(set(HOSTING_EXPOSURE_DETAIL_VIEWS) & open_to_consumers)
        # What a failure reaches and what the data answers of a review name no
        # account, address or host name: every one is for every consumer (ADR 0077).
        self.assertLessEqual(set(IMPACT_COVERAGE_VIEWS), open_to_consumers)
        # Each finding with the application it is tied to, and the evaluations,
        # hold no ID, no name and no value of a running resource (ADR 0079).
        self.assertLessEqual(set(ARCHITECTURE_FINDINGS_SHARED_VIEWS), open_to_consumers)
        self.assertFalse(set(ARCHITECTURE_FINDINGS_DETAIL_VIEWS) & open_to_consumers)
        # A decision names no running resource and never says what it decides
        # (ADR 0084).
        self.assertLessEqual(set(ARCHITECTURE_DECISIONS_VIEWS), open_to_consumers)
        # A scorecard names no resource (ADR 0090).
        self.assertLessEqual(set(SCORECARD_CAPABILITY_SHARED_VIEWS), open_to_consumers)
        self.assertFalse(set(SCORECARD_CAPABILITY_DETAIL_VIEWS) & open_to_consumers)
        self.assertEqual(
            open_to_consumers | restricted,
            set(GOLD_VIEWS)
            | set(DATA_QUALITY_VIEWS)
            | set(ROTATION_VIEWS)
            | set(SECURITY_FINDINGS_VIEWS)
            | set(NAME_NORMALISATION_VIEWS)
            | set(CLOUD_NETWORK_VIEWS)
            | set(MESSAGING_VIEWS)
            | set(VMWARE_GUEST_VIEWS)
            | set(DESIGN_CONSISTENCY_VIEWS)
            | set(ENTITY_RECORDS_VIEWS)
            | set(DATA_FLOW_VIEWS)
            | set(APPLICATION_BUILD_VIEWS)
            | set(HOSTING_EXPOSURE_VIEWS)
            | set(IMPACT_COVERAGE_VIEWS)
            | set(ARCHITECTURE_FINDINGS_VIEWS)
            | set(ARCHITECTURE_DECISIONS_VIEWS)
            | set(SCORECARD_CAPABILITY_VIEWS),
        )
        # The sync reads the portfolio view, and only that one, of the name views.
        self.assertIn(f"{{local.canonical_schemas.gold}}.{VIEW_PORTFOLIO}", databricks)
        self.assertIn(
            "setproduct(local.canonical_exposure_views, local.canonical_exposure_groups)",
            databricks,
        )
        blocks = resources("databricks.tf")
        self.assertIn('privileges = ["SELECT"]', blocks["databricks_grant.canonical_views"])
        self.assertIn(
            'privileges = ["USE_SCHEMA"]', blocks["databricks_grant.canonical_reader_gold_schema"]
        )
        # No reader grant names a base table.
        for key in (
            "databricks_grant.canonical_reader_catalog",
            "databricks_grant.canonical_reader_gold_schema",
        ):
            self.assertNotIn("table", blocks[key])

    def test_the_sync_learns_that_the_job_runs_the_tasks(self):
        apim = resources("apim.tf")
        execution = apim["azurerm_api_management_named_value.canonical_execution"]
        self.assertIn('name                = "CANONICAL_EXECUTION"', execution)
        self.assertIn(f'value               = "{EXECUTION_JOB}"', execution)
        pipeline = apim["azurerm_api_management_named_value.canonical_pipeline_id"]
        self.assertIn('name                = "DATABRICKS_DLT_PIPELINE_ID"', pipeline)
        self.assertIn("databricks_pipeline.canonical_dlt[0].id", pipeline)


class CanonicalIdentityTerraformTest(unittest.TestCase):
    """The canonical job's own identity, warehouse and stewards."""

    def test_the_job_and_the_pipeline_run_as_the_canonical_identity(self):
        blocks = resources("databricks.tf")
        self.assertIn(
            "canonical_principal = one(databricks_service_principal.canonical[*].application_id)",
            read("databricks.tf"),
        )
        job = blocks["databricks_job.canonical"]
        self.assertIn(f"service_principal_name = {CANONICAL_PRINCIPAL}", job)
        self.assertIn(f"single_user_name   = {CANONICAL_PRINCIPAL}", job)
        self.assertIn("spark_env_vars = local.canonical_spark_env", job)
        self.assertIn(
            f"service_principal_name = {CANONICAL_PRINCIPAL}",
            blocks["databricks_pipeline.canonical_dlt"],
        )
        permissions = blocks["databricks_permissions.canonical_pipeline"]
        self.assertRegex(
            permissions,
            rf"service_principal_name = {CANONICAL_PRINCIPAL}\n"
            r'\s+permission_level       = "CAN_RUN"',
        )
        # The sync identity holds nothing of the canonical model but the one view
        # its rotation posture step reads (ADR 0033), the one it hands to
        # Entrio (ADR 0059), the two it builds the merged components from (ADR
        # 0088) and the row that says what the job masks, with READ on the
        # masking key's scope (ADR 0061).
        self.assertEqual(canonical_section().count("databricks_service_principal.sync"), 6)
        merged = blocks["databricks_grant.sync_merged_record"]
        self.assertEqual(
            ["vw_canonical_entity_current", "vw_entity_records_current"],
            re.findall(r'"(vw_\w+)"', merged),
        )
        self.assertIn(f"principal  = {SYNC_PRINCIPAL}", merged)
        self.assertIn('privileges = ["SELECT"]', merged)
        portfolio = blocks["databricks_grant.sync_entrio_portfolio"]
        self.assertIn(".vw_entrio_portfolio", portfolio)
        self.assertIn(f"principal  = {SYNC_PRINCIPAL}", portfolio)
        self.assertIn('privileges = ["SELECT"]', portfolio)
        gold = '"${var.unity_catalog_catalog}.${local.canonical_schemas.gold}'
        schema = blocks["databricks_grant.sync_gold_schema"]
        self.assertIn(f'schema     = {gold}"', schema)
        self.assertIn(f"principal  = {SYNC_PRINCIPAL}", schema)
        self.assertIn('privileges = ["USE_SCHEMA"]', schema)
        view = blocks["databricks_grant.sync_rotation_compliance"]
        self.assertIn(f'table      = {gold}.vw_app_site_rotation_compliance"', view)
        self.assertIn(f"principal  = {SYNC_PRINCIPAL}", view)
        self.assertIn('privileges = ["SELECT"]', view)
        self.assertIn("count      = local.canonical_enabled ? 1 : 0", view)
        self.assertNotIn("var.secret_scope}", canonical_section())

    def test_the_identity_is_its_own_with_a_secret_scope_of_its_own(self):
        blocks = resources("databricks.tf")
        principal = blocks["databricks_service_principal.canonical"]
        self.assertIn("application_id = var.canonical_service_principal_application_id", principal)
        self.assertIn(
            "lower(var.canonical_service_principal_application_id) != "
            "lower(var.sync_service_principal_application_id)",
            principal,
        )
        self.assertIn("var.canonical_secret_scope != var.secret_scope", principal)
        acl = blocks["databricks_secret_acl.canonical"]
        self.assertIn("scope      = var.canonical_secret_scope", acl)
        self.assertIn(f"principal  = {CANONICAL_PRINCIPAL}", acl)
        self.assertIn('permission = "READ"', acl)

    def test_the_identity_has_a_warehouse_of_its_own(self):
        blocks = resources("databricks.tf")
        warehouse = blocks["databricks_sql_endpoint.canonical"]
        for setting in (
            'cluster_size              = "2X-Small"',
            "max_num_clusters          = 1",
            "enable_serverless_compute = true",
            "auto_stop_mins            = 10",
        ):
            with self.subTest(setting):
                self.assertIn(setting, warehouse)
        permissions = blocks["databricks_permissions.canonical_warehouse"]
        self.assertRegex(
            permissions,
            rf"service_principal_name = {CANONICAL_PRINCIPAL}\n"
            r'\s+permission_level       = "CAN_USE"',
        )
        environment = canonical_job_environment()
        self.assertEqual(
            environment["DATABRICKS_SQL_WAREHOUSE_ID"],
            "one(databricks_sql_endpoint.canonical[*].id)",
        )

    def test_the_job_environment_holds_what_the_tasks_read_and_nothing_of_apim(self):
        environment = canonical_job_environment()
        self.assertEqual(environment[SETTINGS_SOURCE_VARIABLE], f'"{SETTINGS_FROM_ENVIRONMENT}"')
        self.assertEqual(environment["CANONICAL_EXECUTION"], f'"{EXECUTION_JOB}"')
        self.assertEqual(
            environment["AZURE_CLIENT_ID"], "var.canonical_service_principal_application_id"
        )
        self.assertIn("${var.canonical_secret_scope}/", environment["AZURE_CLIENT_SECRET"])
        self.assertIn("${var.canonical_secret_scope}/", environment["CRIBL_AUTH_TOKEN"])
        for apim in ("RESOURCE_GROUP_NAME", "APIM_SERVICE_NAME", "AZURE_SUBSCRIPTION_ID"):
            self.assertNotIn(apim, environment)
        # Every variable the tasks read is one Terraform sets.
        recording = RecordingEnvironment(
            {
                **{name: "" for name in environment},
                "DATABRICKS_HOST": "https://adb-1234567890123456.7.azuredatabricks.net",
                "DATABRICKS_SQL_WAREHOUSE_ID": "abcdef0123456789",
                "UNITY_CATALOG_CATALOG": "arch",
                "UNITY_CATALOG_SCHEMA": "ardoq_sync",
                "DBFS_BASE_PATH": "/Volumes/arch/inventory/sync",
            }
        )
        CanonicalSettings.from_environment(recording)
        # The module deploys the Azure arrangement, where the job signs in to the
        # warehouse with its Azure identity; a workspace service principal is for a
        # workspace outside Azure, which this module does not deploy (ADR 0035).
        outside_azure = {CLIENT_ID_SETTING, CLIENT_SECRET_SETTING}
        self.assertLessEqual(outside_azure, recording.read)
        self.assertFalse(outside_azure & set(environment))
        self.assertLessEqual(recording.read - outside_azure, set(environment))

    def test_the_identity_reaches_its_layers_volumes_and_catalogs(self):
        blocks = resources("databricks.tf")
        schemas = blocks["databricks_grant.canonical_identity_schemas"]
        self.assertIn(f"principal = {CANONICAL_PRINCIPAL}", schemas)
        self.assertIn('["USE_SCHEMA", "CREATE_TABLE", "MODIFY", "SELECT"]', schemas)
        self.assertIn('"CREATE_MATERIALIZED_VIEW"', schemas)
        # Only a masked deployment's publisher makes functions, and in Gold alone.
        self.assertIn(
            'each.key == "gold" && var.read_model_masking_secret_scope != "" '
            '? ["CREATE_FUNCTION"] : []',
            schemas,
        )
        self.assertEqual(read("databricks.tf").count("CREATE_FUNCTION"), 1)
        databricks = read("databricks.tf")
        self.assertIn(
            '{ volume = local.canonical_stage_volume, privileges = ["READ_VOLUME", '
            '"WRITE_VOLUME"] }',
            databricks,
        )
        self.assertIn(
            '{ volume = local.canonical_wheel_volume, privileges = ["READ_VOLUME"] }', databricks
        )
        for key in (
            "databricks_grant.canonical_identity_catalogs",
            "databricks_grant.canonical_identity_volume_schemas",
            "databricks_grant.canonical_identity_volumes",
        ):
            with self.subTest(key):
                self.assertIn(f"principal  = {CANONICAL_PRINCIPAL}", blocks[key])

    def test_stewards_review_their_tables_and_write_only_the_exclusions(self):
        blocks = resources("databricks.tf")
        databricks = read("databricks.tf")
        self.assertIn(f'canonical_exclusions_table = "{EXCLUSIONS_TABLE}"', databricks)
        exclusions = blocks["databricks_grant.canonical_steward_exclusions"]
        self.assertIn(
            "${local.canonical_schemas.silver_identity}.${local.canonical_exclusions_table}",
            exclusions,
        )
        self.assertIn('privileges = ["MODIFY", "SELECT"]', exclusions)
        reads = re.search(r"canonical_steward_reads = \{\n(.*?)\n  \}", databricks, re.DOTALL)
        assert reads is not None
        self.assertEqual(
            dict(re.findall(r"(\w+)\s+= local\.canonical_schemas\.(\w+)", reads.group(1))),
            {
                BRONZE_SILVER_QUARANTINE: "silver_cleansed",
                CANDIDATES_TABLE: "silver_identity",
                HISTORY_TABLE: "silver_canonical",
                SURVIVORSHIP_QUARANTINE: "silver_canonical",
            },
        )
        self.assertIn('privileges = ["SELECT"]', blocks["databricks_grant.canonical_steward_reads"])
        self.assertIn(
            'privileges = ["USE_SCHEMA"]', blocks["databricks_grant.canonical_steward_schemas"]
        )
        self.assertIn(
            "for_each   = local.canonical_catalog_groups",
            blocks["databricks_grant.canonical_reader_catalog"],
        )
        self.assertRegex(
            read("databricks.tf"),
            r"setunion\(\s*local\.canonical_reader_groups, local\.canonical_steward_groups, "
            r"local\.genie_read_groups\s*\)",
        )

    def test_the_rotation_bounds_are_variables_with_the_engine_s_limits(self):
        variables = read("variables.tf")
        environment = canonical_job_environment()
        defaults = RotationBounds()
        self.assertEqual(
            sorted(s for s, _, _, _ in ROTATION_BOUND_SETTINGS), sorted(ROTATION_BOUND_NAMES)
        )
        for setting, name, low, high in ROTATION_BOUND_SETTINGS:
            variable = f"canonical_rotation_{name}"
            with self.subTest(setting):
                block = re.search(
                    rf'variable "{variable}" \{{\n(.*?)^\}}', variables, re.DOTALL | re.MULTILINE
                )
                assert block is not None
                body = block.group(1)
                self.assertRegex(body, rf"\n  default\s+= {getattr(defaults, name)}\n")
                self.assertIn(
                    f"var.{variable} >= {low} && var.{variable} <= {high} "
                    f"&& floor(var.{variable}) == var.{variable}",
                    body,
                )
                self.assertEqual(environment[setting], f"tostring(var.{variable})")

    def test_the_api_reads_the_rotation_views_and_their_metric_view(self):
        grant = resources("databricks.tf")["databricks_grant.api_site_rotation_views"]
        self.assertIn("for_each = local.canonical_enabled ? toset(concat(", grant)
        self.assertIn(f'local.canonical_rotation_views, ["{METRIC_VIEW_SITE_ROTATION}"]', grant)
        self.assertIn(": toset([])", grant)
        self.assertIn('privileges = ["SELECT"]', grant)
        self.assertIn(f"principal  = {API_PRINCIPAL}", grant)
        self.assertIn("depends_on = [databricks_grant.api_gold_schema]", grant)
        # The same identity serves the MCP tools, which read the same views.
        self.assertNotIn("api_expose_mcp", grant)

    def test_the_new_settings_are_optional_variables(self):
        variables = read("variables.tf")
        for name in (
            "canonical_service_principal_application_id",
            "canonical_secret_scope",
            "canonical_client_secret_key",
            "canonical_match_registry",
            "canonical_cribl_ingest_url",
            "canonical_cribl_token_key",
            "canonical_steward_groups",
        ):
            with self.subTest(name):
                block = re.search(
                    rf'variable "{name}" \{{\n(.*?)^\}}', variables, re.DOTALL | re.MULTILINE
                )
                assert block is not None
                self.assertRegex(block.group(1), r"\n  default\s+= ")
        outputs = read("outputs.tf")
        self.assertIn('output "canonical_warehouse_id"', outputs)
        self.assertIn('output "canonical_service_principal"', outputs)


class MaskingKeyTerraformTest(unittest.TestCase):
    """The masking key of a DEV or QA deployment (ADR 0061): the two identities
    that write the masked rows read it, and no reader of a view does."""

    def setUp(self) -> None:
        self.resources = resources("databricks.tf")

    def test_only_the_publishers_are_given_the_scope_and_only_to_read(self) -> None:
        on_scope = {
            name: block
            for name, block in self.resources.items()
            if "var.read_model_masking_secret_scope" in block
            and name.startswith("databricks_secret_acl.")
        }
        self.assertEqual(
            sorted(on_scope),
            [
                "databricks_secret_acl.masking_key_canonical",
                "databricks_secret_acl.masking_key_sync",
            ],
        )
        principals = {
            name: re.search(r"principal\s+= (\S+)", block) for name, block in on_scope.items()
        }
        found = {name: match.group(1) for name, match in principals.items() if match}
        self.assertEqual(
            found,
            {
                "databricks_secret_acl.masking_key_sync": SYNC_PRINCIPAL,
                "databricks_secret_acl.masking_key_canonical": CANONICAL_PRINCIPAL,
            },
        )
        for block in on_scope.values():
            self.assertIn('permission = "READ"', block)
            # Neither exists where the deployment is not masked.
            self.assertRegex(block, r'var\.read_model_masking_secret_scope [!=]= ""')

    def test_nothing_else_names_the_scope_and_terraform_never_holds_the_key(self) -> None:
        text = read("databricks.tf") + read("main.tf") + read("variables.tf")
        self.assertNotIn('databricks_secret_scope" "masking', text)
        self.assertNotIn('databricks_secret" "masking', text)
        for name, block in self.resources.items():
            if "read_model_masking_secret_scope" in block and "secret_acl" in name:
                self.assertNotIn(API_PRINCIPAL, block)
        self.assertNotIn('masking_key"', read("variables.tf"))

    def test_the_sync_may_read_what_the_canonical_job_says_it_masks(self) -> None:
        grant = self.resources["databricks_grant.sync_masking_record"]
        self.assertIn(f'.{TABLE_MASKING_RECORD}"', grant)
        self.assertIn(f"principal  = {SYNC_PRINCIPAL}", grant)
        self.assertIn('privileges = ["SELECT"]', grant)
        self.assertIn(self.MASKED_CANONICAL, grant)

    MASKED_CANONICAL = (
        'local.canonical_enabled && var.read_model_masking_secret_scope != "" ? 1 : 0'
    )

    def test_the_canonical_job_may_read_what_the_sync_says_it_masks_and_no_more(self) -> None:
        grant = self.resources["databricks_grant.canonical_sync_masking_record"]
        self.assertIn(
            f'"${{var.unity_catalog_catalog}}.${{var.unity_catalog_schema}}.{TABLE_MASKING_RECORD}"',
            grant,
        )
        self.assertIn(f"principal  = {CANONICAL_PRINCIPAL}", grant)
        self.assertIn('privileges = ["SELECT"]', grant)
        schema = self.resources["databricks_grant.canonical_read_schema"]
        self.assertIn('privileges = ["USE_SCHEMA"]', schema)
        self.assertIn(f"principal  = {CANONICAL_PRINCIPAL}", schema)

    def test_a_deployment_that_masks_nothing_has_no_grant_of_the_masking_records(self) -> None:
        for name in (
            "databricks_grant.sync_masking_record",
            "databricks_grant.canonical_sync_masking_record",
            "databricks_grant.canonical_read_schema",
        ):
            self.assertIn(self.MASKED_CANONICAL, self.resources[name], name)

    def test_a_steward_group_reads_the_base_tables_of_a_masked_deployment_only_unmasked(
        self,
    ) -> None:
        databricks = read("databricks.tf")
        names = re.search(r"canonical_steward_group_names = \[\n(.*?)\n  \]", databricks, re.DOTALL)
        assert names is not None
        self.assertIn("for group in var.canonical_steward_groups : group", names.group(1))
        self.assertIn(
            'if var.read_model_masking_secret_scope == "" || '
            "group == var.read_model_unmasked_group",
            names.group(1),
        )
        # Every steward grant is made from the filtered groups, none from the variable.
        self.assertEqual(databricks.count("var.canonical_steward_groups"), 1)
        for local in ("canonical_steward_read_grants", "canonical_steward_schema_grants"):
            block = re.search(rf"{local} = .*?\n  \}} : \{{\}}", databricks, re.DOTALL)
            assert block is not None
            self.assertIn("local.canonical_steward_group_names", block.group(0))
        self.assertIn(
            "toset(local.canonical_steward_group_names)",
            databricks,
        )
        self.assertIn(
            "for_each   = local.canonical_steward_groups",
            self.resources["databricks_grant.canonical_steward_exclusions"],
        )

    def test_the_job_is_told_the_publishing_target_and_given_nothing_of_ardoq(self) -> None:
        given = canonical_job_environment()
        # The view of review coverage repeats it (ADR 0077); the job holds no
        # Ardoq address, organisation or token to act on it with.
        self.assertEqual(given["PUBLISH_TARGET"], "var.publish_target")
        self.assertEqual(
            sorted(name for name in given if name.startswith("ARDOQ_")),
            ["ARDOQ_MASKING_PUBLIC_DOMAINS", "ARDOQ_SYNC_CANONICAL_SETTINGS"],
        )

    def test_the_job_is_told_that_masking_was_taken_away_and_never_while_it_masks(self) -> None:
        self.assertIn(
            'var.read_model_masking_removed ? { READ_MODEL_MASKING_REMOVED = "true" } : {}',
            read("databricks.tf"),
        )
        variable = re.search(
            r'variable "read_model_masking_removed" \{(.*?)\n\}\n', read("variables.tf"), re.DOTALL
        )
        assert variable is not None
        self.assertIn("default     = false", variable.group(1))
        self.assertIn(
            '!(var.read_model_masking_removed && var.read_model_masking_secret_scope != "")',
            variable.group(1),
        )


class GenieAndSigningTerraformTest(unittest.TestCase):
    def spaces(self) -> Dict[str, Dict[str, Set[str]]]:
        block = re.search(r"genie_spaces = \{(.*?)\n  \}\n", read("databricks.tf"), re.DOTALL)
        assert block is not None
        found: Dict[str, Dict[str, Set[str]]] = {}
        for persona, body in re.findall(r"(\w+) = \{(.*?)\n    \}", block.group(1), re.DOTALL):
            found[persona] = {
                layer: set(re.findall(r'"(\w+)"', items))
                for layer, items in re.findall(r"(gold|read) = \[(.*?)\]", body, re.DOTALL)
            }
        return found

    def test_the_rotation_metric_view_is_listed_for_every_space(self):
        for persona, layers in self.spaces().items():
            with self.subTest(persona=persona):
                self.assertIn(METRIC_VIEW_SITE_ROTATION, layers["gold"])
                self.assertLessEqual(len(layers["gold"]) + len(layers["read"]), 30)

    def test_each_persona_is_granted_exactly_what_its_space_reads(self):
        schemas = CanonicalSchemas()
        spec = build_genie_ontology_spec("arch", schemas, "inventory")
        spaces = self.spaces()
        self.assertEqual(sorted(spaces), sorted(PERSONAS))
        for persona in PERSONAS:
            select = spec["spaces"][persona]["grants"]["select"]
            expected = {
                "gold": {i.rsplit(".", 1)[1] for i in select if f".{schemas.gold}." in i},
                "read": {i.rsplit(".", 1)[1] for i in select if ".inventory." in i},
            }
            with self.subTest(persona=persona):
                self.assertEqual(spaces[persona], expected)
                self.assertRegex(read("variables.tf"), rf'variable "genie_{persona}_groups"')

    def test_product_owners_are_exposure_readers(self):
        databricks = read("databricks.tf")
        self.assertIn(
            "canonical_exposure_groups = distinct(concat(var.canonical_exposure_reader_groups, "
            "var.genie_product_owner_groups))",
            databricks,
        )
        restricted = build_genie_ontology_spec("arch", CanonicalSchemas(), "inventory")
        names = {
            i.rsplit(".", 1)[1]
            for i in restricted["spaces"]["product_owner"]["grants"]["restricted"]
        }
        self.assertEqual(names, {VIEW_EXPOSURES_CURRENT, "v_evidence_threat_exposures"})
        granted: Set[str] = set()
        for objects in self.spaces()["product_owner"].values():
            granted |= objects
        self.assertLessEqual(names, granted)

    def test_genie_grants_are_select_and_use_schema_on_the_read_schema(self):
        blocks = resources("databricks.tf")
        self.assertIn('privileges = ["SELECT"]', blocks["databricks_grant.genie_read_views"])
        self.assertIn('privileges = ["USE_SCHEMA"]', blocks["databricks_grant.genie_read_schema"])
        self.assertIn("local.genie_grants.gold", read("databricks.tf"))

    def test_the_canonical_job_signs_with_its_own_key(self):
        environment = canonical_job_environment()
        self.assertEqual(
            environment["CANONICAL_EVIDENCE_SIGNING_KEY"],
            '"{{secrets/${var.canonical_secret_scope}/${var.canonical_signing_key_key}}}"',
        )
        self.assertNotIn("HMAC_SALT_KEY", environment)
        canonical = resources("databricks.tf")["databricks_service_principal.canonical"]
        self.assertIn('var.canonical_signing_key_key != ""', canonical)
        self.assertIn("var.canonical_client_secret_key, var.canonical_cribl_token_key", canonical)


if __name__ == "__main__":
    unittest.main()
