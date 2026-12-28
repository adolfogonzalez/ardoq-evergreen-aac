"""Keeps infra/terraform/lakebase.tf in step with the code and with ADR 0057.

CI validates the module itself; these checks pin what a review must not lose:
the copy is off by default, it adds no credential, it copies exactly the views
the API may read, and it is refreshed after the jobs that change them.
"""

import json
import re
import unittest
from pathlib import Path
from typing import Dict

from ardoq_sync.api.core import lakebase
from ardoq_sync.api.core.serving_tables import SCHEDULING_POLICY, served_tables
from ardoq_sync.api.settings import (
    DEFAULT_LAKEBASE_DATABASE,
    DEFAULT_LAKEBASE_MAX_AGE_SECONDS,
    LAKEBASE_KEYS,
    SERVING_STORES,
)
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.pseudonyms import KIND_ID, KIND_NAME, KIND_PLAIN
from ardoq_sync.masking.views import MASKED_TABLE_SUFFIX

ROOT = Path(__file__).resolve().parent.parent
TERRAFORM = ROOT / "infra" / "terraform"
API_PRINCIPAL = "databricks_service_principal.api.application_id"


def read(name: str) -> str:
    return (TERRAFORM / name).read_text(encoding="utf-8")


def resources(name: str) -> Dict[str, str]:
    """Each top-level resource block of a file, keyed "<type>.<name>"."""
    blocks = re.finditer(
        r'^resource "(\w+)" "(\w+)" \{\n(.*?)^\}\n', read(name), re.MULTILINE | re.DOTALL
    )
    return {f"{m.group(1)}.{m.group(2)}": m.group(3) for m in blocks}


def variable(name: str) -> str:
    found = re.search(
        rf'^variable "{name}" \{{\n(.*?)^\}}\n', read("variables.tf"), re.MULTILINE | re.DOTALL
    )
    assert found is not None, name
    return found.group(1)


def api_environment() -> Dict[str, str]:
    """The settings the API pod gets when api_serving_store is lakebase."""
    block = re.search(
        r'var\.api_serving_store == "lakebase" \? \{\n(.*?)\n    \} : \{\}',
        read("kubernetes.tf"),
        re.DOTALL,
    )
    assert block is not None
    return dict(re.findall(r"^\s+([A-Z][A-Z0-9_]+)\s+= (.+)$", block.group(1), re.MULTILINE))


class LakebaseTerraformTest(unittest.TestCase):
    def test_the_copy_and_the_switch_are_both_off_by_default(self) -> None:
        self.assertRegex(variable("lakebase_serving_enabled"), r"default\s+= false")
        self.assertRegex(variable("api_serving_store"), r'default\s+= "warehouse"')
        for store in SERVING_STORES:
            self.assertIn(f'"{store}"', variable("api_serving_store"))
        blocks = resources("lakebase.tf")
        self.assertGreaterEqual(len(blocks), 9)
        for key, body in blocks.items():
            with self.subTest(resource=key):
                # Nothing of the copy exists unless it is asked for.
                self.assertRegex(
                    body,
                    r"(count\s+= local\.lakebase_enabled \? 1 : 0"
                    r"|for_each\s+= local\.lakebase_other_tables"
                    r"|for_each\s+= local\.lakebase_tables)",
                )
        self.assertIn("if local.lakebase_enabled &&", read("lakebase.tf"))

    def test_the_switch_needs_the_copy(self) -> None:
        self.assertIn(
            'var.api_serving_store != "lakebase" || var.lakebase_serving_enabled',
            read("kubernetes.tf"),
        )

    def test_the_api_is_given_where_the_copy_is_and_no_credential(self) -> None:
        environment = api_environment()
        self.assertEqual(
            set(environment),
            {
                "ARDOQ_API_SERVING_STORE",
                *LAKEBASE_KEYS,
                "ARDOQ_API_LAKEBASE_DATABASE",
                "ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS",
                "SSL_CERT_FILE",
            },
        )
        # The authorities the Postgres connection trusts are a named file, the
        # first place the API looks without it too.
        self.assertEqual(environment["SSL_CERT_FILE"], f'"{lakebase.SYSTEM_CA_BUNDLES[0]}"')
        for name, value in environment.items():
            with self.subTest(setting=name):
                for word in ("PASSWORD", "SECRET", "TOKEN", "KEY"):
                    self.assertNotIn(word, name)
                self.assertNotIn("secret", value.lower())
                self.assertNotIn("password", value.lower())
        # The role is the API's own Databricks identity, the one it reads the
        # warehouse as.
        self.assertEqual(environment["ARDOQ_API_LAKEBASE_ROLE"], API_PRINCIPAL)
        self.assertNotIn("kubernetes_secret", read("lakebase.tf"))
        self.assertNotIn("password", read("lakebase.tf").replace("No password signs in", ""))

    def test_no_password_can_sign_in_to_the_project(self) -> None:
        project = resources("lakebase.tf")["databricks_postgres_project.serving"]
        self.assertRegex(project, r"enable_pg_native_login\s+= false")

    def test_the_api_role_is_its_service_principal_with_no_membership(self) -> None:
        role = resources("lakebase.tf")["databricks_postgres_role.api"]
        self.assertRegex(role, r'identity_type\s+= "SERVICE_PRINCIPAL"')
        self.assertRegex(role, rf"postgres_role\s+= {re.escape(API_PRINCIPAL)}")
        self.assertRegex(role, r'auth_method\s+= "LAKEBASE_OAUTH_V1"')
        # Never a member of the superuser role, which could write.
        self.assertRegex(role, r"membership_roles\s+= \[\]")
        self.assertNotIn("DATABRICKS_SUPERUSER", read("lakebase.tf"))

    def test_the_api_may_see_the_pipeline_and_not_run_it(self) -> None:
        """The workspace answers the state of a synced table with 403 to an
        identity that may not see its pipeline, and the API then never reads
        the copy."""
        body = resources("lakebase.tf")["databricks_permissions.lakebase_pipeline"]
        self.assertRegex(body, r"pipeline_id\s+= local\.lakebase_pipeline_id")
        granted = re.findall(
            r"(group_name|service_principal_name)\s+= (\S+)\s+permission_level\s+= \"(\w+)\"", body
        )
        self.assertEqual(
            granted,
            [
                ("group_name", "var.job_admin_group", "CAN_MANAGE"),
                ("service_principal_name", API_PRINCIPAL, "CAN_VIEW"),
            ],
        )

    def test_the_tables_copied_are_the_ones_the_api_may_read(self) -> None:
        text = read("lakebase.tf")
        self.assertIn(
            'jsondecode(file("${path.module}/../../src/ardoq_sync/api/serving_tables.json")).tables',
            text,
        )
        declared = TERRAFORM / ".." / ".." / "src" / "ardoq_sync" / "api" / "serving_tables.json"
        document = json.loads(declared.read_text(encoding="utf-8"))
        self.assertEqual(
            [(t["view"], t["layer"], tuple(t["primary_key"])) for t in document["tables"]],
            [(t.view, t.layer, t.primary_key) for t in served_tables()],
        )
        # The two layers the file names are the two the module can place.
        self.assertEqual(
            set(re.findall(r"^\s+(read_model|gold)\s+= ", text, re.MULTILINE)),
            {t.layer for t in served_tables()},
        )
        self.assertRegex(
            text,
            r'table\.layer == "read_model" \|\|\n\s+\(local\.canonical_enabled && '
            r"\(var\.api_expose_mcp \|\| !try\(table\.mcp, false\)\)\)",
        )

    def test_a_masked_deployment_copies_the_masked_rows_and_never_the_guarded_view(self) -> None:
        # A copy carries no mask and holds what its pipeline's identity reads,
        # and a guarded view answers by who reads it (ADR 0061).
        text = read("lakebase.tf")
        self.assertIn(
            'lakebase_source_suffix = var.read_model_masking_secret_scope == "" ? "" : '
            f'"{MASKED_TABLE_SUFFIX}"',
            text,
        )
        self.assertIn("${table.view}${local.lakebase_source_suffix}", text)
        # The source is written once, so no table can be copied from elsewhere.
        self.assertEqual(len(re.findall(r"^\s+source\s+= ", text, re.MULTILINE)), 1)
        copied = re.findall(r"^\s+source_table_full_name\s+= (.+)$", text, re.MULTILINE)
        self.assertEqual(
            copied,
            ["local.lakebase_tables[local.lakebase_first_table].source", "each.value.source"],
        )

    def test_a_key_of_a_copy_stays_a_key_when_its_rows_are_masked(self) -> None:
        # Three key columns are masked, and no other: the pseudonym of a name
        # and of an identifier is never null and differs where the real
        # values do. A key column of any other sensitive kind is a decision
        # to take here: a cost, a text or an address could repeat or be absent.
        # The enterprise entity ID (ADR 0070) is of a shape that is replaced
        # whole by the keyed pseudonym, never shown by its last characters.
        classification = load_classification()
        masked = {
            (column, classification.column_kind(column))
            for table in served_tables()
            for column in table.primary_key
            if classification.column_kind(column) != KIND_PLAIN
        }
        self.assertEqual(
            masked,
            {
                ("item_id", KIND_NAME),
                ("quarantine_summary_id", KIND_ID),
                ("enterprise_entity_id", KIND_ID),
            },
        )

    def test_the_views_only_the_mcp_tools_read_are_copied_only_with_the_endpoint(self) -> None:
        declared = ROOT / "src" / "ardoq_sync" / "api" / "serving_tables.json"
        document = json.loads(declared.read_text(encoding="utf-8"))
        marked = {t["view"] for t in document["tables"] if t.get("mcp")}
        granted = resources("databricks.tf")["databricks_grant.api_mcp_gold_views"]
        self.assertIn("var.api_expose_mcp && local.canonical_enabled", granted)
        # The same views the API's identity may read in the warehouse on that
        # condition, the view of exposures among them: the copy widens nothing.
        self.assertEqual(marked, set(re.findall(r'^\s+"(vw_\w+)",$', granted, re.MULTILINE)))
        self.assertIn("vw_fact_entity_exposures_current", marked)
        self.assertEqual({t.view for t in served_tables() if t.mcp}, marked)
        for table in served_tables():
            if table.mcp:
                self.assertEqual(table.layer, "gold")

    def test_the_api_identity_is_granted_each_copied_table_and_never_the_schema(self) -> None:
        blocks = resources("lakebase.tf")
        schema = blocks["databricks_grant.api_lakebase_schema"]
        self.assertRegex(schema, r'privileges\s+= \["USE_SCHEMA"\]')
        tables = blocks["databricks_grant.api_lakebase_tables"]
        self.assertRegex(tables, r"for_each\s+= local\.lakebase_tables")
        self.assertRegex(
            tables, r'table\s+= "\$\{local\.lakebase_synced_schema\}\.\$\{each\.key\}"'
        )
        self.assertRegex(tables, r'privileges\s+= \["SELECT"\]')
        grants = [body for key, body in blocks.items() if key.startswith("databricks_grant.")]
        self.assertEqual(len(grants), 2)
        for body in grants:
            # No one but the API's identity is granted anything of the copy.
            self.assertRegex(body, rf"principal\s+= {re.escape(API_PRINCIPAL)}")
            self.assertNotIn("ALL_PRIVILEGES", body)
            self.assertNotIn("MODIFY", body)

    def test_a_table_that_is_replaced_is_granted_again_in_the_same_apply(self) -> None:
        # Dropping a table drops its grant, and the state would still hold it.
        tables = resources("lakebase.tf")["databricks_grant.api_lakebase_tables"]
        triggers = re.search(r"replace_triggered_by = \[(.*?)\]", tables, re.DOTALL)
        assert triggers is not None
        self.assertEqual(
            {name.strip() for name in triggers.group(1).split(",") if name.strip()},
            {"databricks_postgres_synced_table.first", "databricks_postgres_synced_table.others"},
        )

    def test_the_postgres_grants_name_each_copied_table_and_nothing_wider(self) -> None:
        output = re.search(
            r'^output "lakebase_role_grants" \{\n(.*?)^\}\n',
            read("outputs.tf"),
            re.MULTILINE | re.DOTALL,
        )
        assert output is not None
        body = output.group(1).split("value = ", 1)[1]
        self.assertIn("for view in sort(keys(local.lakebase_tables))", body)
        self.assertEqual(
            re.findall(r'"(GRANT [^;]+;)"', body),
            [
                'GRANT USAGE ON SCHEMA \\"${var.lakebase_synced_schema}\\" '
                f'TO \\"${{{API_PRINCIPAL}}}\\";',
                'GRANT SELECT ON \\"${var.lakebase_synced_schema}\\".\\"${view}\\" '
                f'TO \\"${{{API_PRINCIPAL}}}\\";',
            ],
        )
        for wider in ("ALL TABLES", "DEFAULT PRIVILEGES", "ALL PRIVILEGES"):
            self.assertNotIn(wider, body)

    def test_the_pods_may_reach_postgres_only_while_the_copy_is_served(self) -> None:
        policy = resources("kubernetes.tf")["kubernetes_network_policy_v1.api_egress"]
        self.assertRegex(
            policy,
            r"for_each = distinct\(concat\(\n\s+var\.api_egress_tcp_ports, "
            r'var\.api_serving_store == "lakebase" \? \[5432\] : \[\]\n\s+\)\)',
        )
        self.assertEqual(lakebase.POSTGRES_PORT, 5432)
        # Not a port every installation opens.
        self.assertRegex(variable("api_egress_tcp_ports"), r"default\s+= \[443, 10000\]")
        self.assertIn("5432", variable("api_egress_tcp_ports"))

    def test_every_view_is_copied_as_a_snapshot_into_one_pipeline(self) -> None:
        blocks = resources("lakebase.tf")
        first = blocks["databricks_postgres_synced_table.first"]
        others = blocks["databricks_postgres_synced_table.others"]
        for body in (first, others):
            self.assertRegex(body, rf'scheduling_policy\s+= "{SCHEDULING_POLICY}"')
            self.assertRegex(body, r"postgres_database\s+= var\.lakebase_database")
        self.assertIn("new_pipeline_spec", first)
        self.assertRegex(others, r"existing_pipeline_id\s+= local\.lakebase_pipeline_id")
        self.assertNotIn("new_pipeline_spec", others)

    def test_the_endpoint_scales_to_zero(self) -> None:
        blocks = resources("lakebase.tf")
        for key in ("databricks_postgres_project.serving", "databricks_postgres_endpoint.serving"):
            with self.subTest(resource=key):
                self.assertRegex(
                    blocks[key],
                    r'suspend_timeout_duration = "\$\{var\.lakebase_suspend_after_seconds\}s"',
                )
                self.assertNotIn("no_suspension", blocks[key])
        self.assertRegex(variable("lakebase_min_compute_units"), r"default\s+= 0\.5")

    def test_the_copy_is_refreshed_after_each_job_that_changes_a_view(self) -> None:
        text = read("databricks.tf")
        tasks = re.findall(
            r'task_key = "lakebase_refresh"\n\s+run_if   = "ALL_DONE"\n\n'
            r'\s+depends_on \{\n\s+task_key = "(\w+)"\n\s+\}\n\n'
            r"\s+run_job_task \{\n\s+job_id = task\.value",
            text,
        )
        self.assertEqual(tasks, ["ardoq_sync", "gold_reconciliation"])
        self.assertEqual(
            text.count(
                "for_each = local.lakebase_enabled ? "
                "[one(databricks_job.lakebase_refresh[*].id)] : []"
            ),
            2,
        )

    def test_one_refresh_runs_at_a_time_and_the_next_waits(self) -> None:
        blocks = resources("lakebase.tf")
        job = blocks["databricks_job.lakebase_refresh"]
        self.assertRegex(job, r"max_concurrent_runs\s+= 1")
        self.assertRegex(job, r"queue \{\n\s+enabled = true")
        self.assertRegex(job, r"pipeline_id\s+= local\.lakebase_pipeline_id")
        self.assertRegex(job, r"on_failure = var\.failure_notification_emails")
        permissions = blocks["databricks_permissions.lakebase_refresh_job"]
        self.assertIn("data.databricks_service_principal.sync.application_id", permissions)
        self.assertRegex(permissions, r'permission_level\s+= "CAN_MANAGE_RUN"')
        # The API starts the sync job, never the refresh.
        self.assertNotIn(API_PRINCIPAL, permissions)

    def test_the_variables_allow_what_the_api_allows(self) -> None:
        self.assertRegex(
            variable("lakebase_max_age_seconds"),
            rf"default\s+= {DEFAULT_LAKEBASE_MAX_AGE_SECONDS}\n",
        )
        self.assertIn(
            "var.lakebase_max_age_seconds >= 60 && var.lakebase_max_age_seconds <= 2592000",
            variable("lakebase_max_age_seconds"),
        )
        self.assertRegex(
            variable("lakebase_database"), rf'default\s+= "{DEFAULT_LAKEBASE_DATABASE}"'
        )
        for name in ("lakebase_database", "lakebase_synced_schema"):
            pattern = re.search(r'regex\("([^"]+)"', variable(name))
            assert pattern is not None
            self.assertEqual(pattern.group(1), lakebase._IDENTIFIER.pattern)

    def test_the_provider_is_one_that_has_the_synced_table_resource(self) -> None:
        self.assertRegex(read("versions.tf"), r'version = "~> 1\.113"')
        lock = read(".terraform.lock.hcl")
        version = re.search(
            r'registry\.terraform\.io/databricks/databricks" \{\n\s+version\s+= "1\.(\d+)\.', lock
        )
        assert version is not None
        self.assertGreaterEqual(int(version.group(1)), 113)


if __name__ == "__main__":
    unittest.main()
