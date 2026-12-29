import ast
import unittest
from pathlib import Path
from typing import Any, List
from unittest.mock import MagicMock, patch

from ardoq_sync.utils import feature_flags as ff
from ardoq_sync.utils import flag_keys as fk
from ardoq_sync.utils.exceptions import ConfigurationError

SDK_KEY = "sdk-test-key"  # noqa: S105 - dummy value, not a credential
REPO_ROOT = Path(__file__).resolve().parent.parent


FLAG_KEYS = frozenset(
    {
        "connector.ansible.enabled",
        "connector.architecture_as_code.enabled",
        "connector.architecture_scorecard.enabled",
        "connector.aws.enabled",
        "connector.aws_iam.enabled",
        "connector.azure.enabled",
        "connector.b2bi.enabled",
        "connector.collibra.enabled",
        "connector.databricks.enabled",
        "connector.entra_id.enabled",
        "connector.entrio.enabled",
        "connector.gcp.enabled",
        "connector.gcp_identity.enabled",
        "connector.github.enabled",
        "connector.ibm_ace.enabled",
        "connector.iriusrisk.enabled",
        "connector.jira.enabled",
        "connector.kubernetes.enabled",
        "connector.lucidchart.enabled",
        "connector.oci.enabled",
        "connector.oci_identity.enabled",
        "connector.product_reference.enabled",
        "connector.servicenow.enabled",
        "connector.terraform_cloud.enabled",
        "connector.vmware.enabled",
        "feature.aligner_orphan_deletion.enabled",
        "feature.architecture_repository_links.enabled",
        "feature.architecture_runtime_links.enabled",
        "feature.architecture_threat_model_links.enabled",
        "feature.ardoq_readiness_audit.enabled",
        "feature.aws_ai_discovery.enabled",
        "feature.canonical_data_model.enabled",
        "feature.clear_unsourced_fields.enabled",
        "feature.cloud_network_model.enabled",
        "feature.cloud_observed_connections.enabled",
        "feature.cloud_security_findings.enabled",
        "feature.cmdb_first.enabled",
        "feature.data_architecture.enabled",
        "feature.datadog_observed_connections.enabled",
        "feature.dog_tag_links.enabled",
        "feature.entra_sign_in_activity.enabled",
        "feature.entrio_cleansing.enabled",
        "feature.entrio_name_normalisation.enabled",
        "feature.entrio_vendor_profile.enabled",
        "feature.environment_masking.enabled",
        "feature.environment_masking_unmask_dev.enabled",
        "feature.environment_masking_unmask_qa.enabled",
        "feature.gcp_identity_activity.enabled",
        "feature.gcp_resource_manager_tags.enabled",
        "feature.github_dependabot_alerts.enabled",
        "feature.github_dependency_reports.enabled",
        "feature.gke_cluster_contents_excluded.enabled",
        "feature.identity_hide_names.enabled",
        "feature.kubernetes_cloud_links.enabled",
        "feature.kubernetes_openshift.enabled",
        "feature.lucidchart_design_workspace.enabled",
        "feature.merged_record.enabled",
        "feature.messaging_internals.enabled",
        "feature.model_aligner.enabled",
        "feature.network_exposure.enabled",
        "feature.openshift_cluster_manager.enabled",
        "feature.servicenow_ai_control_tower.enabled",
        "feature.servicenow_architecture_decisions.enabled",
        "feature.servicenow_business_architecture.enabled",
        "feature.servicenow_flow_relationships.enabled",
        "feature.servicenow_ham.enabled",
        "feature.servicenow_name_write_back.enabled",
        "feature.servicenow_runtime_links.enabled",
        "feature.servicenow_sam.enabled",
        "feature.servicenow_vr.enabled",
        "feature.site_rotation_attestation.enabled",
        "feature.terraform_governance.enabled",
        "feature.terraform_state_links.enabled",
        "feature.threat_engine_links.enabled",
        "feature.threat_intel_gti.enabled",
        "feature.threat_intel_sentinel.enabled",
        "feature.unity_catalog_publish.enabled",
        "feature.vmware_azure_migrate.enabled",
        "feature.vmware_azure_migrate_dependencies.enabled",
        "feature.vmware_platform_properties.enabled",
    }
)


class FeatureFlagTestCase(unittest.TestCase):
    """Builds a client against stubbed SDKs so no network call is ever made."""

    def _patch_sdks(
        self, initialized: bool = True, boolean_value: bool = True, evaluation_error: Any = None
    ):
        provider = MagicMock()
        provider.client.is_initialized.return_value = initialized

        of_client = MagicMock()
        if evaluation_error is not None:
            of_client.get_boolean_value.side_effect = evaluation_error
        else:
            of_client.get_boolean_value.return_value = boolean_value

        api = MagicMock()
        api.get_client.return_value = of_client

        patches = [
            patch.object(ff, "LaunchDarklyProvider", MagicMock(return_value=provider)),
            patch.object(ff, "LDConfig", MagicMock()),
            patch.object(ff, "openfeature_api", api),
            patch.object(ff, "EvaluationContext", MagicMock()),
        ]
        # The stubbed OpenFeature stops no provider, so a close would wait the
        # whole of this out; a test of the stop sets its own.
        no_wait = patch.object(ff, "PROVIDER_STOP_WAIT_SECONDS", 0.0)
        no_wait.start()
        self.addCleanup(no_wait.stop)
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return api, provider, of_client


class TestInitialisation(FeatureFlagTestCase):
    def test_missing_sdk_key_aborts(self):
        for key in (None, ""):
            with self.assertRaises(ConfigurationError):
                ff.FeatureFlagClient(key)

    def test_uninitialised_provider_aborts(self):
        # Fail-safe: an unreachable LaunchDarkly must stop the sync rather than
        # let every flag silently fall back to its default.
        self._patch_sdks(initialized=False)
        with self.assertRaises(ConfigurationError) as ctx:
            ff.FeatureFlagClient(SDK_KEY)
        self.assertIn("failed to initialize", str(ctx.exception))

    def test_provider_construction_failure_aborts_with_a_useful_message(self):
        self._patch_sdks()
        with patch.object(ff, "LaunchDarklyProvider", MagicMock(side_effect=RuntimeError())):
            with self.assertRaises(ConfigurationError) as ctx:
                ff.FeatureFlagClient(SDK_KEY)
        # Several SDK errors stringify to "", so the type name must survive.
        self.assertIn("RuntimeError", str(ctx.exception))

    def test_failed_initialisation_shuts_the_provider_down(self):
        api, _, _ = self._patch_sdks(initialized=False)
        with self.assertRaises(ConfigurationError):
            ff.FeatureFlagClient(SDK_KEY)
        # Its own domain is given a provider that does nothing, which stops the
        # one it replaces; the providers of other domains are left running.
        api.set_provider.assert_called_once()
        api.shutdown.assert_not_called()

    def test_successful_initialisation_waits_for_the_provider(self):
        api, _, _ = self._patch_sdks()
        ff.FeatureFlagClient(SDK_KEY)
        api.set_provider_and_wait.assert_called_once()


class TestEvaluation(FeatureFlagTestCase):
    def test_returns_the_provider_value(self):
        self._patch_sdks(boolean_value=True)
        self.assertTrue(ff.FeatureFlagClient(SDK_KEY).is_enabled("connector.aws.enabled"))

    def test_returns_false_when_the_provider_says_so(self):
        self._patch_sdks(boolean_value=False)
        client = ff.FeatureFlagClient(SDK_KEY)
        self.assertFalse(client.is_enabled("connector.aws.enabled", default=True))

    def test_targeting_key_and_default_are_forwarded(self):
        _, _, of_client = self._patch_sdks()
        ff.FeatureFlagClient(SDK_KEY).is_enabled("flag.x", default=True)
        args = of_client.get_boolean_value.call_args.args
        self.assertEqual(args[0], "flag.x")
        self.assertIs(args[1], True)

    def test_evaluation_failure_aborts_rather_than_defaulting(self):
        self._patch_sdks(evaluation_error=RuntimeError("stream lost"))
        client = ff.FeatureFlagClient(SDK_KEY)
        with self.assertRaises(ConfigurationError):
            client.is_enabled("connector.aws.enabled", default=False)

    def test_closed_client_fails_closed(self):
        self._patch_sdks()
        client = ff.FeatureFlagClient(SDK_KEY)
        client.close()
        with self.assertRaises(ConfigurationError):
            client.is_enabled("flag.x", default=True)


class TestShutdown(FeatureFlagTestCase):
    def test_close_is_idempotent(self):
        self._patch_sdks()
        client = ff.FeatureFlagClient(SDK_KEY)
        client.close()
        client.close()

    def test_close_swallows_shutdown_errors(self):
        api, _, _ = self._patch_sdks()
        client = ff.FeatureFlagClient(SDK_KEY)
        api.set_provider.side_effect = RuntimeError("already gone")
        client.close()  # must not raise

    def test_close_stops_only_this_client_s_provider(self):
        api, provider, _ = self._patch_sdks()
        stops: List[str] = []
        provider.shutdown = lambda: stops.append("stopped")
        first = ff.FeatureFlagClient(SDK_KEY)
        second = ff.FeatureFlagClient(SDK_KEY)
        domains = [call.args[1] for call in api.set_provider_and_wait.call_args_list]
        self.assertEqual(len(set(domains)), 2)
        self.assertEqual([c.args[0] for c in api.get_client.call_args_list], domains)

        def replace(replacement: Any, domain: str) -> None:
            # As OpenFeature does: the provider the domain held is shut down.
            self.assertEqual(domain, domains[0])
            first_provider.shutdown()

        first_provider = api.set_provider_and_wait.call_args_list[0].args[0]
        api.set_provider.side_effect = replace
        with patch.object(ff, "PROVIDER_STOP_WAIT_SECONDS", 0.5):
            first.close()
        self.assertEqual(stops, ["stopped"])
        self.assertTrue(first._stopped.is_set())
        api.shutdown.assert_not_called()
        # The other client still answers.
        self.assertTrue(second.is_enabled("flag.x"))
        first.close()
        api.set_provider.assert_called_once()


class TestFlagKeys(unittest.TestCase):
    def test_keys_are_unique_and_namespaced(self):
        keys = [
            value
            for name, value in vars(fk).items()
            if name.startswith(("FF_CONNECTOR_", "FF_FEATURE_"))
        ]
        self.assertEqual(len(keys), len(set(keys)))
        for key in keys:
            self.assertRegex(key, r"^(connector|feature)\.[a-z0-9_]+\.enabled$")

    def test_the_ai_flags_are_off_unless_set(self):
        # ADR 0030: a table or type the tenant lacks fails its whole source.
        self.assertEqual(
            fk.FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
            "feature.servicenow_ai_control_tower.enabled",
        )
        self.assertEqual(fk.FF_FEATURE_AWS_AI_DISCOVERY, "feature.aws_ai_discovery.enabled")
        for key in (
            fk.FF_FEATURE_SERVICENOW_AI_CONTROL_TOWER,
            fk.FF_FEATURE_AWS_AI_DISCOVERY,
        ):
            self.assertNotIn(key, fk.ON_UNLESS_SET)

    def test_the_three_servicenow_products_are_off_unless_set(self):
        # ADR 0032: each product is licensed apart, and a table the instance lacks
        # fails the whole source.
        keys = {
            fk.FF_FEATURE_SERVICENOW_HAM: "feature.servicenow_ham.enabled",
            fk.FF_FEATURE_SERVICENOW_SAM: "feature.servicenow_sam.enabled",
            fk.FF_FEATURE_SERVICENOW_VR: "feature.servicenow_vr.enabled",
        }
        for key, expected in keys.items():
            self.assertEqual(key, expected)
            self.assertNotIn(key, fk.ON_UNLESS_SET)
        self.assertEqual(len(set(keys)), 3)

    def test_rotation_attestation_is_off_unless_set(self):
        # ADR 0033: off, no connector reads a state and no tree changes.
        self.assertEqual(
            fk.FF_FEATURE_SITE_ROTATION_ATTESTATION,
            "feature.site_rotation_attestation.enabled",
        )
        self.assertNotIn(fk.FF_FEATURE_SITE_ROTATION_ATTESTATION, fk.ON_UNLESS_SET)
        keys = [
            value
            for name, value in vars(fk).items()
            if name.startswith(("FF_CONNECTOR_", "FF_FEATURE_"))
        ]
        self.assertEqual(sorted(keys), sorted(FLAG_KEYS))

    def test_gcp_resource_manager_tags_are_off_unless_set(self):
        # ADR 0038: on, unlabelled resources of a tagged project gain an application.
        self.assertEqual(
            fk.FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS,
            "feature.gcp_resource_manager_tags.enabled",
        )
        self.assertNotIn(fk.FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS, fk.ON_UNLESS_SET)

    def test_the_readiness_audit_is_off_unless_set(self):
        # ADR 0031: the check adds read requests to every run, so a tenant opts in.
        self.assertEqual(
            fk.FF_FEATURE_ARDOQ_READINESS_AUDIT, "feature.ardoq_readiness_audit.enabled"
        )
        self.assertNotIn(fk.FF_FEATURE_ARDOQ_READINESS_AUDIT, fk.ON_UNLESS_SET)

    def test_every_read_passes_the_default_the_keys_declare(self):
        # The flag table of the configuration guide is written from
        # ``ON_UNLESS_SET`` (``ardoq_sync.doc_tables``), so the set has to be
        # what each read site passes.
        keys = {
            name: value
            for name, value in vars(fk).items()
            if name.startswith(("FF_CONNECTOR_", "FF_FEATURE_"))
        }
        self.assertLessEqual(fk.ON_UNLESS_SET, set(keys.values()))
        read_on: set[str] = set()
        # Flags read through a variable (the link flags) are passed default=False.
        for path in sorted((REPO_ROOT / "src" / "ardoq_sync").rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not (
                    isinstance(node, ast.Call)
                    and getattr(node.func, "attr", "") == "is_enabled"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and node.args[0].id in keys
                ):
                    continue
                default = next((k.value for k in node.keywords if k.arg == "default"), None)
                key = keys[node.args[0].id]
                with self.subTest(flag=node.args[0].id, file=path.name):
                    assert isinstance(default, ast.Constant)
                    self.assertIs(default.value, key in fk.ON_UNLESS_SET)
                    if default.value:
                        read_on.add(key)
        self.assertEqual(read_on, set(fk.ON_UNLESS_SET))

    def test_only_these_flags_are_on_unless_set(self):
        # ADR 0044: a flag that is on by default stays only while turning it off
        # still protects something. A new one is added here with that reason.
        kept_on = {
            fk.FF_CONNECTOR_AZURE,  # a source is switched by its flag like any other
            fk.FF_CONNECTOR_ENTRIO,  # the same
            fk.FF_FEATURE_CLEANSING,  # stops a tree's root being renamed; it sends nothing now
            fk.FF_FEATURE_MODEL_ALIGNER,  # stops all the aligner removes (ADR 0088)
            fk.FF_FEATURE_ALIGNER_ORPHAN_DELETION,  # stops deletes in Ardoq
            fk.FF_FEATURE_CLEAR_UNSOURCED_FIELDS,  # stops fields being emptied in Ardoq
        }
        self.assertEqual(fk.ON_UNLESS_SET, kept_on)

    def test_a_retired_flag_is_read_nowhere(self):
        retired = ("feature.model_tree.enabled", "feature.multi_url_sync.enabled")
        defined = {
            value
            for name, value in vars(fk).items()
            if name.startswith(("FF_CONNECTOR_", "FF_FEATURE_"))
        }
        self.assertFalse(defined.intersection(retired))
        for path in sorted((REPO_ROOT / "src" / "ardoq_sync").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            for key in retired:
                with self.subTest(flag=key, file=path.name):
                    self.assertNotIn(key, text)


if __name__ == "__main__":
    unittest.main()
