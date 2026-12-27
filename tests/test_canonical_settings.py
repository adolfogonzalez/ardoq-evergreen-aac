"""The canonical tasks' settings: from the sync's configuration, or from the canonical
job's environment for its own identity."""

import dataclasses
import json
import os
import unittest
from typing import Any, Dict, Optional, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox
from test_canonical_orchestrator import Result

from ardoq_sync import main as cli
from ardoq_sync.canonical.layout import EXECUTION_JOB, EXECUTION_SYNC, CanonicalSchemas
from ardoq_sync.canonical.orchestrator import CANONICAL_GOLD_RECONCILE
from ardoq_sync.canonical.settings import (
    REQUIRED_SETTINGS,
    SETTINGS_FROM_ENVIRONMENT,
    SETTINGS_SOURCE_VARIABLE,
    SIGNING_KEY_SETTING,
    CanonicalSettings,
    reads_environment,
)
from ardoq_sync.config import Config
from ardoq_sync.publish_target import TARGET_NONE
from ardoq_sync.registries import RegistryManager, parse_registry
from ardoq_sync.registry_validator import (
    MATCH_REGISTRY,
    SURVIVORSHIP_REGISTRY,
    RegistryValidationError,
)
from ardoq_sync.setting_parsers import STATE_FILENAME
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.utils.databricks_auth import DatabricksOAuthCredential
from ardoq_sync.utils.exceptions import ConfigurationError

HOST = "https://adb-1234567890123456.7.azuredatabricks.net"
PIPELINE = "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"
VOLUME = "/Volumes/arch/inventory/sync"


def environment(**overrides: Optional[str]) -> Dict[str, str]:
    """The canonical job cluster's variables, as Terraform sets them."""
    values: Dict[str, Optional[str]] = {
        SETTINGS_SOURCE_VARIABLE: SETTINGS_FROM_ENVIRONMENT,
        "DATABRICKS_HOST": HOST,
        "DATABRICKS_SQL_WAREHOUSE_ID": "abcdef0123456789",
        "UNITY_CATALOG_CATALOG": "arch",
        "UNITY_CATALOG_SCHEMA": "ardoq_sync",
        "CANONICAL_EXECUTION": EXECUTION_JOB,
        "DBFS_BASE_PATH": VOLUME,
    }
    values.update(overrides)
    return {key: value for key, value in values.items() if value is not None}


class TestEnvironmentSettings(unittest.TestCase):
    def test_an_unset_or_empty_variable_is_absent(self) -> None:
        source = EnvironmentSettings({"SET": "value", "EMPTY": ""})
        self.assertEqual(source.get_secret("SET"), "value")
        self.assertIsNone(source.get_secret("EMPTY"))
        self.assertEqual(source.get_secret("UNSET", default="fallback"), "fallback")
        with self.assertRaises(ConfigurationError):
            source.get_secret("EMPTY", required=True)

    def test_the_marker_is_environment_or_unset(self) -> None:
        self.assertFalse(reads_environment({}))
        self.assertFalse(reads_environment({SETTINGS_SOURCE_VARIABLE: " "}))
        self.assertTrue(reads_environment({SETTINGS_SOURCE_VARIABLE: " Environment "}))
        with self.assertRaises(ConfigurationError):
            reads_environment({SETTINGS_SOURCE_VARIABLE: "apim"})


class TestFromEnvironment(unittest.TestCase):
    def test_the_job_environment_gives_every_setting(self) -> None:
        settings = CanonicalSettings.from_environment(
            environment(
                DATABRICKS_DLT_PIPELINE_ID=PIPELINE.upper(),
                CANONICAL_SCHEMA_GOLD="gold_architecture",
            )
        )
        self.assertEqual(settings.host, HOST)
        self.assertEqual(settings.warehouse_id, "abcdef0123456789")
        self.assertEqual(settings.catalog, "arch")
        self.assertEqual(settings.schemas, CanonicalSchemas(gold="gold_architecture"))
        self.assertEqual(settings.execution, EXECUTION_JOB)
        self.assertEqual(settings.pipeline_id, PIPELINE)
        self.assertEqual(settings.dbfs_base_path, VOLUME)
        self.assertEqual(settings.match_registry, RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY)
        self.assertEqual(
            settings.survivorship_registry, RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY
        )

    def test_registry_overrides_replace_only_what_they_name(self) -> None:
        settings = CanonicalSettings.from_environment(
            environment(
                **{
                    MATCH_REGISTRY: json.dumps({"EXACT_CPE": {"enabled": True}}),
                    SURVIVORSHIP_REGISTRY: json.dumps({"region": ["AWS", "Azure"]}),
                }
            )
        )
        self.assertEqual(settings.match_registry["EXACT_CPE"], {"priority": 3, "enabled": True})
        self.assertEqual(
            settings.match_registry["EXACT_NATURAL_KEY"],
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY["EXACT_NATURAL_KEY"],
        )
        self.assertEqual(settings.survivorship_registry["region"], ["AWS", "Azure"])
        self.assertEqual(
            settings.survivorship_registry["c4_level"],
            RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY["c4_level"],
        )

    def test_missing_settings_are_named_together(self) -> None:
        with self.assertRaises(ConfigurationError) as raised:
            CanonicalSettings.from_environment(
                environment(
                    DATABRICKS_HOST=None,
                    DBFS_BASE_PATH="",
                )
            )
        self.assertIn("DATABRICKS_HOST, DBFS_BASE_PATH", str(raised.exception))
        for key in REQUIRED_SETTINGS:
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                CanonicalSettings.from_environment(environment(**{key: None}))

    def test_invalid_settings_are_refused(self) -> None:
        invalid: Tuple[Tuple[Dict[str, Optional[str]], type], ...] = (
            ({"DATABRICKS_HOST": "https://example.com"}, ConfigurationError),
            ({"CANONICAL_EXECUTION": "inline"}, ConfigurationError),
            (
                {"CANONICAL_EXECUTION": EXECUTION_SYNC, "DATABRICKS_DLT_PIPELINE_ID": PIPELINE},
                ConfigurationError,
            ),
            ({"DATABRICKS_DLT_PIPELINE_ID": "not-a-pipeline"}, ConfigurationError),
            # A layer may not be the sync's own schema.
            ({"CANONICAL_SCHEMA_GOLD": "ardoq_sync"}, ConfigurationError),
            ({MATCH_REGISTRY: "{not json"}, RegistryValidationError),
            # Enabled, it would share EXACT_NATURAL_KEY's priority.
            (
                {MATCH_REGISTRY: json.dumps({"EXACT_CPE": {"priority": 1, "enabled": True}})},
                RegistryValidationError,
            ),
            ({SURVIVORSHIP_REGISTRY: json.dumps({"region": "Azure"})}, RegistryValidationError),
        )
        for overrides, error in invalid:
            with self.subTest(overrides=overrides), self.assertRaises(error):
                CanonicalSettings.from_environment(environment(**overrides))

    def test_the_client_uses_the_given_or_the_process_identity(self) -> None:
        settings = CanonicalSettings.from_environment(environment())
        credential = MagicMock()
        with patch("ardoq_sync.canonical.settings.SqlWarehouseClient") as client:
            settings.warehouse_client(credential)
            client.assert_called_once_with(HOST, "abcdef0123456789", credential)
        with (
            patch("ardoq_sync.canonical.settings.SqlWarehouseClient") as client,
            patch("azure.identity.DefaultAzureCredential", return_value=credential),
        ):
            settings.warehouse_client()
            client.assert_called_once_with(HOST, "abcdef0123456789", credential)

    def test_a_service_principal_comes_from_the_environment_and_signs_in(self) -> None:
        host = "https://dbc-1a2b3c4d-5e6f.cloud.databricks.com"
        secret = "s" * 12
        settings = CanonicalSettings.from_environment(
            environment(
                DATABRICKS_HOST=host, DATABRICKS_CLIENT_ID="client", DATABRICKS_CLIENT_SECRET=secret
            )
        )
        self.assertEqual((settings.client_id, settings.client_secret), ("client", secret))
        self.assertNotIn(secret, repr(settings))
        with patch("ardoq_sync.canonical.settings.SqlWarehouseClient") as client:
            settings.warehouse_client()
        credential = client.call_args.args[2]
        self.assertIsInstance(credential, DatabricksOAuthCredential)
        credential.close()
        # Outside Azure there is no identity to fall back on.
        alone = CanonicalSettings.from_environment(environment(DATABRICKS_HOST=host))
        self.assertIsNone(alone.client_id)
        with self.assertRaises(ConfigurationError):
            alone.warehouse_client()


class TestSigningKey(unittest.TestCase):
    def test_the_job_reads_its_own_key_and_never_shows_it(self) -> None:
        key = "job-own-key-" + "k" * 32
        settings = CanonicalSettings.from_environment(environment(**{SIGNING_KEY_SETTING: key}))
        self.assertEqual(settings.signing_key, key)
        self.assertNotIn(key, repr(settings))
        self.assertIsNone(CanonicalSettings.from_environment(environment()).signing_key)

    def test_a_short_key_is_refused(self) -> None:
        # A short key makes signatures easy to forge.
        with self.assertRaisesRegex(ConfigurationError, "at least 32 characters"):
            CanonicalSettings.from_environment(environment(**{SIGNING_KEY_SETTING: "short"}))


class TestFromConfig(ConfigSandbox):
    def test_the_rotation_bounds_come_from_the_environment(self) -> None:
        # ADR 0033: the ledger's limits reach the job as the sync's named values.
        from ardoq_sync.setting_parsers import RotationBounds

        self.assertEqual(
            CanonicalSettings.from_environment(environment()).rotation,
            RotationBounds(2555, 365, 180, 4),
        )
        settings = CanonicalSettings.from_environment(
            environment(
                CANONICAL_ROTATION_RETENTION_DAYS="1825",
                CANONICAL_ROTATION_SLA_DAYS="180",
                CANONICAL_ROTATION_TIER1_SLA_DAYS="90",
                CANONICAL_ROTATION_MIN_SOAK_HOURS="8",
            )
        )
        self.assertEqual(settings.rotation, RotationBounds(1825, 180, 90, 8))
        with self.assertRaises(ConfigurationError):
            CanonicalSettings.from_environment(environment(CANONICAL_ROTATION_RETENTION_DAYS="30"))

    def test_the_syncs_configuration_gives_the_rotation_bounds(self) -> None:
        from ardoq_sync.setting_parsers import RotationBounds

        Config.DATABRICKS_HOST = HOST
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abcdef0123456789"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.CANONICAL_ROTATION = RotationBounds(400, 90, 60, 2)
        settings = CanonicalSettings.from_config()
        assert settings is not None
        self.assertEqual(settings.rotation, RotationBounds(400, 90, 60, 2))

    def test_the_syncs_configuration_gives_the_same_settings(self) -> None:
        Config.DATABRICKS_HOST = HOST
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abcdef0123456789"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.CANONICAL_EXECUTION = EXECUTION_JOB
        Config.DATABRICKS_DLT_PIPELINE_ID = PIPELINE
        Config.CANONICAL_MATCH_REGISTRY = RegistryManager.merged_match({})
        Config.CANONICAL_SURVIVORSHIP_REGISTRY = RegistryManager.merged_survivorship({})
        Config.DBFS_BASE_PATH = VOLUME
        expected = CanonicalSettings.from_environment(
            environment(DATABRICKS_DLT_PIPELINE_ID=PIPELINE, PUBLISH_TARGET="ardoq")
        )
        # But for what only a job on its own holds: it checks its masking
        # against the sync's, which the sync has no need to (ADR 0061).
        self.assertTrue(expected.standalone)
        self.assertEqual(expected.read_schema, "ardoq_sync")
        expected = dataclasses.replace(expected, standalone=False, read_schema=None)
        self.assertEqual(CanonicalSettings.from_config(), expected)

    def test_a_job_on_its_own_says_where_the_deployment_publishes_only_when_told(self) -> None:
        # Not stated: nothing is assumed of the deployment.
        self.assertIsNone(CanonicalSettings.from_environment(environment()).publishes_to_ardoq)
        self.assertIsNone(
            CanonicalSettings.from_environment(environment(PUBLISH_TARGET=" ")).publishes_to_ardoq
        )
        for stated, publishes in (("ardoq", True), ("none", False), (" None ", False)):
            with self.subTest(stated=stated):
                settings = CanonicalSettings.from_environment(environment(PUBLISH_TARGET=stated))
                self.assertIs(settings.publishes_to_ardoq, publishes)
        # A word that is neither target is never read as one of them.
        with self.assertRaises(ConfigurationError):
            CanonicalSettings.from_environment(environment(PUBLISH_TARGET="nowhere"))

    def test_the_sync_s_own_target_reaches_the_tasks_it_runs(self) -> None:
        Config.DATABRICKS_HOST = HOST
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abcdef0123456789"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.DBFS_BASE_PATH = VOLUME
        settings = CanonicalSettings.from_config()
        assert settings is not None
        self.assertIs(settings.publishes_to_ardoq, True)
        nowhere = dataclasses.replace(Config.current(), publish_target=TARGET_NONE)
        settings = CanonicalSettings.from_config(nowhere)
        assert settings is not None
        self.assertIs(settings.publishes_to_ardoq, False)

    def test_a_job_is_told_that_masking_was_taken_away_or_masks_never_both(self) -> None:
        self.assertFalse(CanonicalSettings.from_environment(environment()).masking_removed)
        removed = CanonicalSettings.from_environment(environment(READ_MODEL_MASKING_REMOVED="true"))
        self.assertTrue(removed.masking_removed)
        self.assertIsNone(removed.view_masking)
        for extra in (
            {"READ_MODEL_MASKING_REMOVED": "yes"},
            {
                "READ_MODEL_MASKING_REMOVED": "true",
                "READ_MODEL_MASKING_SECRET_SCOPE": "ardoq-sync-masking",
                "READ_MODEL_MASKING_SECRET_KEY": "masking-key",
                "READ_MODEL_UNMASKED_GROUP": "ardoq-sync-unmasked",
            },
        ):
            with self.subTest(extra=sorted(extra)), self.assertRaises(ConfigurationError) as raised:
                CanonicalSettings.from_environment(environment(**extra))
            self.assertIn("READ_MODEL_MASKING_REMOVED", str(raised.exception))

    def test_the_sync_signs_with_the_canonical_named_value_not_its_own_key(self) -> None:
        Config.DATABRICKS_HOST = HOST
        Config.DATABRICKS_SQL_WAREHOUSE_ID = "abcdef0123456789"
        Config.UNITY_CATALOG_CATALOG = "arch"
        Config.HMAC_SALT_KEY = "the-syncs-key"
        Config.CANONICAL_EVIDENCE_SIGNING_KEY = None
        settings = CanonicalSettings.from_config()
        assert settings is not None
        self.assertIsNone(settings.signing_key)
        Config.CANONICAL_EVIDENCE_SIGNING_KEY = "the-canonical-key"
        settings = CanonicalSettings.from_config()
        assert settings is not None
        self.assertEqual(settings.signing_key, "the-canonical-key")

    def test_a_missing_warehouse_warns_and_gives_none(self) -> None:
        Config.DATABRICKS_HOST = HOST
        Config.DATABRICKS_SQL_WAREHOUSE_ID = None
        Config.UNITY_CATALOG_CATALOG = None
        with self.assertLogs("ardoq_sync.canonical.settings", "WARNING") as logs:
            self.assertIsNone(CanonicalSettings.from_config())
        self.assertIn("DATABRICKS_SQL_WAREHOUSE_ID, UNITY_CATALOG_CATALOG", logs.output[0])


class TestRegistries(unittest.TestCase):
    def test_an_empty_or_absent_registry_parses_to_nothing(self) -> None:
        self.assertEqual(parse_registry(MATCH_REGISTRY, None), {})
        self.assertEqual(parse_registry(MATCH_REGISTRY, ""), {})

    def test_merged_match_keeps_the_defaults_it_does_not_override(self) -> None:
        merged = RegistryManager.merged_match({"FUZZY_NAME_REGION": {"enabled": True}})
        self.assertTrue(merged["FUZZY_NAME_REGION"]["enabled"])
        self.assertEqual(merged["SINGLETON"], {"priority": 7, "enabled": True})
        self.assertFalse(
            RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY["FUZZY_NAME_REGION"]["enabled"]
        )


class TestJobCommandLine(ConfigSandbox):
    """The canonical job's tasks run on their environment, never on APIM."""

    def run_task(self, ok: bool, env: Dict[str, str]) -> Tuple[int, Dict[str, Any]]:
        orchestrator = MagicMock()
        orchestrator.run_task.return_value = Result(None if ok else "write")
        seen: Dict[str, Any] = {}

        def build(settings: CanonicalSettings, store: Any) -> Any:
            seen.update(settings=settings, store=store)
            return orchestrator

        with (
            patch.dict(os.environ, env, clear=True),
            patch.object(cli, "_load_config", side_effect=AssertionError("APIM")),
            patch.object(cli, "_build_flags", side_effect=AssertionError("flags")),
            patch.object(cli, "DatabricksStore") as store,
            patch.object(cli, "attach_cribl_handler") as cribl,
            patch.object(cli, "canonical_orchestrator", side_effect=build),
        ):
            code = cli.run_canonical_task(CANONICAL_GOLD_RECONCILE)
        orchestrator.run_task.assert_called_once_with(CANONICAL_GOLD_RECONCILE)
        seen.update(store_args=store.call_args.args, cribl=cribl.call_args.args)
        return code, seen

    def test_the_task_runs_on_its_environment_and_the_staging_folder(self) -> None:
        for ok, expected in ((True, cli.EXIT_OK), (False, cli.EXIT_FAILURE)):
            with self.subTest(ok=ok):
                code, seen = self.run_task(ok, environment())
                self.assertEqual(code, expected)
                self.assertEqual(seen["settings"].catalog, "arch")
                self.assertEqual(seen["store_args"], (VOLUME, os.path.join(VOLUME, STATE_FILENAME)))
                self.assertEqual(seen["cribl"][:2], (None, None))

    def test_log_forwarding_comes_from_the_environment(self) -> None:
        _, seen = self.run_task(
            True,
            environment(
                CRIBL_INGEST_URL="https://cribl.example.com:10080",
                CRIBL_AUTH_TOKEN="t",
            ),
        )
        self.assertEqual(seen["cribl"][:2], ("https://cribl.example.com:10080", "t"))

    def test_an_incomplete_environment_fails_the_task(self) -> None:
        with (
            patch.dict(os.environ, environment(UNITY_CATALOG_CATALOG=None), clear=True),
            patch.object(cli, "_load_config", side_effect=AssertionError("APIM")),
            patch.object(cli, "setup_root_logger"),
            self.assertLogs("ardoq_sync.main", "ERROR") as logs,
        ):
            code = cli.main(["--operation", CANONICAL_GOLD_RECONCILE])
        self.assertEqual(code, cli.EXIT_FAILURE)
        self.assertIn("UNITY_CATALOG_CATALOG", logs.output[0])

    def test_without_the_marker_the_task_loads_apim_and_the_flag(self) -> None:
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(cli, "_load_config") as load,
            patch.object(cli, "_build_flags") as flags,
            patch.object(cli, "_new_store"),
            patch.object(cli, "build_canonical_orchestrator", return_value=None),
            self.assertLogs("ardoq_sync.main", "ERROR"),
        ):
            self.assertEqual(cli.run_canonical_task(CANONICAL_GOLD_RECONCILE), cli.EXIT_FAILURE)
        load.assert_called_once_with()
        flags.return_value.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
