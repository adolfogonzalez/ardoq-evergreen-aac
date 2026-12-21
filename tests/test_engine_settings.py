"""``EngineSettings`` as an immutable value, the ``Config`` facade over one, and two
settings objects driving two sets of engine objects in one process (ADR 0027)."""

import ast
import dataclasses
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock

from _testsupport import ConfigSandbox, ConfigValues, FakeFlags, make_node, setting

from ardoq_sync import engine_settings
from ardoq_sync.canonical.settings import CanonicalSettings
from ardoq_sync.config import Config
from ardoq_sync.connectors.entrio import EntrioConnector
from ardoq_sync.connectors.lucidchart import LucidchartConnector
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings, frozen, thawed
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings
from ardoq_sync.setting_parsers import (
    ServiceNowHamTables,
    ServiceNowSamTables,
    ServiceNowTables,
    ServiceNowVrTables,
    servicenow_tables,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.sync.catalog_ops import upsert_operations
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.multi_client import ArdoqMultiClient
from ardoq_sync.sync.threat_engine import ThreatEngine
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "ardoq_sync"
SECRET = "s3cr3t-value-that-must-not-print"


def settings_for(name: str, **values: Any) -> EngineSettings:
    """Settings of one imagined tenant, every value carrying its name."""
    return EngineSettings(
        ardoq_environments={
            4: {"url": f"https://{name}.ardoq.test", "token": f"token-{name}", "org_label": None}
        },
        ardoq_workspace_id=f"ws-{name}",
        ardoq_component_type_id=f"type-{name}",
        ardoq_fallback_component_type_id=f"fallback-{name}",
        type_registry={"AWS_2": f"Server of {name}"},
        attribute_registry={"owner": f"owner_{name}"},
        threat_registry={"s3": f"threat-{name}"},
        **values,
    )


class TestAiControlTowerTables(unittest.TestCase):
    """The AI Control Tower table settings (ADR 0030)."""

    def tables(self, **environ: str) -> ServiceNowTables:
        return servicenow_tables(EnvironmentSettings(environ))

    def test_defaults(self) -> None:
        tables = self.tables()
        self.assertEqual(
            tables.ai_product_models,
            ("cmdb_ai_system_component_product_model", "cmdb_ai_content_product_model"),
        )
        self.assertEqual(
            tables.ai_digital_assets,
            (
                "alm_ai_system_digital_asset",
                "alm_ai_model_digital_asset",
                "alm_ai_dataset_digital_asset",
                "alm_ai_prompt_digital_asset",
            ),
        )
        self.assertEqual(
            tables.ai_ci_classes, ("cmdb_ci_function_ai", "cmdb_ci_appl_ai_application")
        )
        self.assertIsNone(tables.ai_asset_ci)
        # The CI classes read without the flag are what they were.
        self.assertFalse(set(tables.ai_ci_classes) & set(tables.ci_classes))
        self.assertEqual(tables, EngineSettings().servicenow_tables)

    def test_named_tables_replace_the_defaults_once_each(self) -> None:
        tables = self.tables(
            SERVICENOW_AI_PRODUCT_MODEL_TABLES="cmdb_ai_system_product_model",
            SERVICENOW_AI_DIGITAL_ASSET_TABLES=" alm_asset , alm_asset ",
            SERVICENOW_AI_CI_CLASSES="cmdb_ci_function_ai,cmdb_ci_function_mcp",
            SERVICENOW_AI_ASSET_CI_TABLE="cmdb_rel_asset_ci",
        )
        self.assertEqual(tables.ai_product_models, ("cmdb_ai_system_product_model",))
        self.assertEqual(tables.ai_digital_assets, ("alm_asset",))
        self.assertEqual(tables.ai_ci_classes, ("cmdb_ci_function_ai", "cmdb_ci_function_mcp"))
        self.assertEqual(tables.ai_asset_ci, "cmdb_rel_asset_ci")

    def test_none_turns_a_layer_off(self) -> None:
        tables = self.tables(
            SERVICENOW_AI_PRODUCT_MODEL_TABLES="none",
            SERVICENOW_AI_DIGITAL_ASSET_TABLES="None",
            SERVICENOW_AI_CI_CLASSES=" NONE ",
            SERVICENOW_AI_ASSET_CI_TABLE="none",
        )
        self.assertEqual(
            (tables.ai_product_models, tables.ai_digital_assets, tables.ai_ci_classes),
            ((), (), ()),
        )
        self.assertIsNone(tables.ai_asset_ci)

    def test_an_unsafe_or_overlong_value_fails_naming_the_setting(self) -> None:
        many = ",".join(f"u_ai_{n}" for n in range(21))
        for key, value in (
            ("SERVICENOW_AI_PRODUCT_MODEL_TABLES", "cmdb_ai;drop"),
            ("SERVICENOW_AI_DIGITAL_ASSET_TABLES", "alm_asset,Alm/Asset"),
            ("SERVICENOW_AI_CI_CLASSES", "cmdb_ci_function_ai?x=1"),
            ("SERVICENOW_AI_ASSET_CI_TABLE", "../cmdb_rel_asset_ci"),
            ("SERVICENOW_AI_ASSET_CI_TABLE", "a,b"),
            ("SERVICENOW_AI_PRODUCT_MODEL_TABLES", many),
            ("SERVICENOW_AI_DIGITAL_ASSET_TABLES", many),
            ("SERVICENOW_AI_CI_CLASSES", many),
        ):
            with self.subTest(key=key, value=value[:30]):
                with self.assertRaises(IntegrationError) as caught:
                    self.tables(**{key: value})
                self.assertIn(key, str(caught.exception))

    def test_twenty_tables_are_accepted(self) -> None:
        names = ",".join(f"u_ai_{n}" for n in range(20))
        self.assertEqual(len(self.tables(SERVICENOW_AI_CI_CLASSES=names).ai_ci_classes), 20)


class TestAssetAndVulnerabilityTables(unittest.TestCase):
    """The hardware, software and vulnerability response settings (ADR 0032)."""

    LISTS = (
        "SERVICENOW_HAM_ASSET_TABLES",
        "SERVICENOW_HAM_MODEL_TABLES",
        "SERVICENOW_HAM_LIFECYCLE_TABLES",
        "SERVICENOW_HAM_CONTRACT_TABLES",
        "SERVICENOW_HAM_CI_CLASSES",
        "SERVICENOW_SAM_MODEL_TABLES",
        "SERVICENOW_SAM_LIFECYCLE_TABLES",
        "SERVICENOW_SAM_ENTITLEMENT_TABLES",
        "SERVICENOW_SAM_RESULT_TABLES",
        "SERVICENOW_SAM_SAAS_TABLES",
        "SERVICENOW_VR_VIT_TABLES",
        "SERVICENOW_VR_TASK_TABLES",
        "SERVICENOW_VR_APP_VIT_TABLES",
        "SERVICENOW_VR_EXCEPTION_TABLES",
    )
    SINGLES = (
        "SERVICENOW_HAM_CONTRACT_ASSET_TABLE",
        "SERVICENOW_SAM_INSTALL_TABLE",
        "SERVICENOW_SAM_RECLAMATION_TABLE",
    )

    def tables(self, **environ: str) -> ServiceNowTables:
        return servicenow_tables(EnvironmentSettings(environ))

    def test_defaults(self) -> None:
        tables = self.tables()
        self.assertEqual(
            tables.ham,
            ServiceNowHamTables(
                assets=("alm_hardware",),
                models=("cmdb_hardware_product_model",),
                lifecycles=("cmdb_hardware_model_lifecycle",),
                contracts=("ast_contract",),
                ci_classes=("cmdb_ci_esx_server", "cmdb_ci_rack", "cmdb_ci_chassis_server"),
                contract_assets=None,
            ),
        )
        self.assertEqual(
            tables.sam,
            ServiceNowSamTables(
                models=("cmdb_software_product_model",),
                lifecycles=("sam_sw_product_lifecycle",),
                installs="cmdb_sam_sw_install",
                entitlements=("alm_license",),
                results=("samp_product_result",),
                reclamation="samp_sw_reclamation_candidate",
                subscriptions=("samp_sw_subscription",),
                ai_keywords=(),
            ),
        )
        self.assertEqual(
            tables.vr,
            ServiceNowVrTables(
                vulnerable_items=("sn_vul_vulnerable_item",),
                tasks=(),
                app_vulnerable_items=(),
                exceptions=(),
            ),
        )
        self.assertIsNone(tables.asset_cost_currency)
        # The CI classes read with every flag off are what they were.
        self.assertFalse(set(tables.ham.ci_classes) & set(tables.ci_classes))
        self.assertEqual(tables, EngineSettings().servicenow_tables)

    def test_named_values_replace_the_defaults(self) -> None:
        tables = self.tables(
            SERVICENOW_HAM_ASSET_TABLES=" alm_hardware , u_hw , u_hw ",
            SERVICENOW_HAM_CONTRACT_ASSET_TABLE="clm_m2m_contract_asset",
            SERVICENOW_SAM_INSTALL_TABLE="u_installs",
            SERVICENOW_VR_TASK_TABLES="sn_vul_vulnerability",
            SERVICENOW_SAM_AI_PRODUCT_KEYWORDS="Copilot, GPT-4 , copilot",
            SERVICENOW_ASSET_COST_CURRENCY="EUR",
        )
        self.assertEqual(tables.ham.assets, ("alm_hardware", "u_hw"))
        self.assertEqual(tables.ham.contract_assets, "clm_m2m_contract_asset")
        self.assertEqual(tables.sam.installs, "u_installs")
        self.assertEqual(tables.vr.tasks, ("sn_vul_vulnerability",))
        self.assertEqual(tables.sam.ai_keywords, ("copilot", "gpt-4"))
        self.assertEqual(tables.asset_cost_currency, "EUR")

    def test_none_turns_a_layer_off(self) -> None:
        off = dict.fromkeys((*self.LISTS, *self.SINGLES), " None ")
        tables = self.tables(**off)
        self.assertEqual(tables.ham, ServiceNowHamTables((), (), (), (), (), None))
        self.assertEqual(tables.sam, ServiceNowSamTables((), (), None, (), (), None, (), ()))
        self.assertEqual(tables.vr, ServiceNowVrTables((), (), (), ()))

    def test_an_unsafe_or_overlong_value_fails_naming_the_setting(self) -> None:
        many = ",".join(f"u_t_{n}" for n in range(21))
        cases = [(key, many) for key in self.LISTS]
        cases += [(key, "alm;drop") for key in (*self.LISTS, *self.SINGLES)]
        cases += [(key, "a,b") for key in self.SINGLES]
        cases += [
            ("SERVICENOW_SAM_AI_PRODUCT_KEYWORDS", ",".join(f"word{n}" for n in range(51))),
            ("SERVICENOW_SAM_AI_PRODUCT_KEYWORDS", "copilot,x"),
            ("SERVICENOW_SAM_AI_PRODUCT_KEYWORDS", "co.*pilot"),
            ("SERVICENOW_SAM_AI_PRODUCT_KEYWORDS", "a" * 41),
            ("SERVICENOW_ASSET_COST_CURRENCY", "euro"),
            ("SERVICENOW_ASSET_COST_CURRENCY", "eur"),
            ("SERVICENOW_ASSET_COST_CURRENCY", "E1R"),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value[:30]):
                with self.assertRaises(IntegrationError) as caught:
                    self.tables(**{key: value})
                self.assertIn(key, str(caught.exception))

    def test_twenty_tables_and_fifty_keywords_are_accepted(self) -> None:
        names = ",".join(f"u_t_{n}" for n in range(20))
        self.assertEqual(len(self.tables(SERVICENOW_VR_VIT_TABLES=names).vr.vulnerable_items), 20)
        words = ",".join(f"word{n}" for n in range(50))
        self.assertEqual(
            len(self.tables(SERVICENOW_SAM_AI_PRODUCT_KEYWORDS=words).sam.ai_keywords), 50
        )

    def test_the_lookup_limits_have_a_default_and_a_range(self) -> None:
        connects = EngineSettings().ardoq_reference_type_connects

        def limits(**environ: str) -> Dict[str, Any]:
            return engine_settings._threat_intel_settings(  # pyright: ignore[reportPrivateUsage]
                EnvironmentSettings(environ), connects
            )

        defaults = limits()
        self.assertEqual(defaults["threat_intel_max_technologies"], 50)
        self.assertEqual(defaults["threat_intel_max_cves"], 200)
        self.assertEqual(EngineSettings().threat_intel_max_technologies, 50)
        self.assertEqual(EngineSettings().threat_intel_max_cves, 200)
        set_values = limits(THREAT_INTEL_MAX_TECHNOLOGIES="2000", THREAT_INTEL_MAX_CVES="5000")
        self.assertEqual(set_values["threat_intel_max_technologies"], 2000)
        self.assertEqual(set_values["threat_intel_max_cves"], 5000)
        for key, value in (
            ("THREAT_INTEL_MAX_TECHNOLOGIES", "0"),
            ("THREAT_INTEL_MAX_TECHNOLOGIES", "2001"),
            ("THREAT_INTEL_MAX_TECHNOLOGIES", "many"),
            ("THREAT_INTEL_MAX_CVES", "0"),
            ("THREAT_INTEL_MAX_CVES", "5001"),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ConfigurationError) as caught:
                    limits(**{key: value})
                self.assertIn(key, str(caught.exception))
        for name in ("THREAT_INTEL_MAX_TECHNOLOGIES", "THREAT_INTEL_MAX_CVES"):
            self.assertIn(name, SETTING_NAMES)


class TestRotationSettings(unittest.TestCase):
    """ADR 0033: the ledger limits and the AWS regions read beside the primary."""

    def test_the_four_bounds_have_defaults_and_ranges(self) -> None:
        from ardoq_sync.setting_parsers import RotationBounds, rotation_bounds

        self.assertEqual(
            rotation_bounds(EnvironmentSettings({})), RotationBounds(2555, 365, 180, 4)
        )
        self.assertEqual(EngineSettings().canonical_rotation, RotationBounds(2555, 365, 180, 4))
        set_values = rotation_bounds(
            EnvironmentSettings(
                {
                    "CANONICAL_ROTATION_RETENTION_DAYS": "3650",
                    "CANONICAL_ROTATION_SLA_DAYS": "30",
                    "CANONICAL_ROTATION_TIER1_SLA_DAYS": "730",
                    "CANONICAL_ROTATION_MIN_SOAK_HOURS": "0",
                }
            )
        )
        self.assertEqual(set_values, RotationBounds(3650, 30, 730, 0))
        for key, value in (
            ("CANONICAL_ROTATION_RETENTION_DAYS", "364"),
            ("CANONICAL_ROTATION_RETENTION_DAYS", "3651"),
            ("CANONICAL_ROTATION_SLA_DAYS", "29"),
            ("CANONICAL_ROTATION_SLA_DAYS", "731"),
            ("CANONICAL_ROTATION_TIER1_SLA_DAYS", "29"),
            ("CANONICAL_ROTATION_TIER1_SLA_DAYS", "731"),
            ("CANONICAL_ROTATION_MIN_SOAK_HOURS", "-1"),
            ("CANONICAL_ROTATION_MIN_SOAK_HOURS", "721"),
            ("CANONICAL_ROTATION_MIN_SOAK_HOURS", "long"),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaises(ConfigurationError) as caught:
                    rotation_bounds(EnvironmentSettings({key: value}))
                self.assertIn(key, str(caught.exception))
        self.assertIn("CANONICAL_ROTATION", SETTING_NAMES)

    def test_the_iam_link_reference_type_is_a_setting_and_unset_by_default(self) -> None:
        self.assertIn("AWS_IAM_RESOURCE_REFERENCE_TYPE", SETTING_NAMES)
        self.assertIsNone(EngineSettings().aws_iam_resource_reference_type)

    def test_additional_aws_regions_are_bounded_and_shaped(self) -> None:
        from ardoq_sync.setting_parsers import parse_aws_regions

        key = "AWS_ADDITIONAL_REGIONS"
        self.assertEqual(EngineSettings().aws_additional_regions, ())
        self.assertEqual(parse_aws_regions(None, key), ())
        self.assertEqual(parse_aws_regions(" ", key), ())
        self.assertEqual(
            parse_aws_regions("us-west-2, eu-central-1,us-west-2,us-gov-east-1", key),
            ("us-west-2", "eu-central-1", "us-gov-east-1"),
        )
        ten = ",".join(f"us-east-{n}" for n in range(10))
        self.assertEqual(len(parse_aws_regions(ten, key)), 10)
        for value in (ten + ",us-west-1", "US-EAST-1", "us-east", "us-east-1;drop", "http://x"):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError) as caught:
                    parse_aws_regions(value, key)
                self.assertIn(key, str(caught.exception))
        self.assertIn(key, SETTING_NAMES)


class TestImmutability(unittest.TestCase):
    def test_a_field_cannot_be_assigned(self) -> None:
        settings = EngineSettings()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            settings.ardoq_workspace_id = "other"  # type: ignore[misc]

    def test_mappings_and_lists_cannot_be_changed_in_place_at_any_depth(self) -> None:
        source: Dict[str, Any] = {"AWS_2": {"names": ["a"]}}
        settings = EngineSettings(
            type_registry=source,
            ardoq_environments={4: {"url": "https://a.test", "token": "t"}},
            canonical_survivorship_registry=cast_list({"name": ["Entrio", "AWS"]}),
            iriusrisk_projects=cast_list(["p1", "p2"]),
        )
        registry: Any = settings.type_registry
        environments: Any = settings.ardoq_environments
        for change in (
            lambda: registry.__setitem__("x", "y"),
            lambda: registry["AWS_2"].__setitem__("x", "y"),
            lambda: registry["AWS_2"]["names"].append("b"),
            lambda: environments[4].__setitem__("token", "stolen"),
        ):
            with self.assertRaises((TypeError, AttributeError)):
                change()
        self.assertIsInstance(settings.type_registry, MappingProxyType)
        self.assertEqual(settings.iriusrisk_projects, ("p1", "p2"))
        self.assertEqual(settings.canonical_survivorship_registry["name"], ("Entrio", "AWS"))
        # What the caller built the settings from is not the settings.
        source["AWS_2"]["names"].append("later")
        source["added"] = 1
        self.assertEqual(thawed(settings.type_registry), {"AWS_2": {"names": ["a"]}})

    def test_freezing_and_thawing_round_trip_and_freezing_twice_is_free(self) -> None:
        value = {"a": [1, {"b": {2, 3}}], "c": ("x",)}
        once = frozen(value)
        self.assertIs(frozen(once), once)
        self.assertEqual(thawed(once), {"a": [1, {"b": frozenset({2, 3})}], "c": ["x"]})
        # A named tuple is a value of its own, not a list.
        self.assertIs(
            thawed(EngineSettings().servicenow_tables), EngineSettings().servicenow_tables
        )

    def test_repr_holds_no_credential(self) -> None:
        secret_fields = {
            spec.name
            for spec in dataclasses.fields(EngineSettings)
            if any(part in spec.name for part in ("key", "token", "password", "secret"))
            and not spec.name.endswith(("_ids", "_budget"))
            and spec.name != "secrets"
        } | {"b2bi_db_connection_string"}
        self.assertGreater(len(secret_fields), 15)
        values: Dict[str, Any] = dict.fromkeys(secret_fields, SECRET)
        values["ardoq_environments"] = {4: {"url": "https://a.test", "token": SECRET}}
        shown = repr(EngineSettings(**values, secrets=MagicMock(name=SECRET)))
        self.assertNotIn(SECRET, shown)
        self.assertIn("ardoq_workspace_id", shown)

    def test_equal_values_are_equal_whatever_they_were_read_from(self) -> None:
        one = replace(settings_for("a"), secrets=MagicMock())
        two = replace(settings_for("a"), secrets=MagicMock())
        self.assertEqual(one, two)
        self.assertNotEqual(one, settings_for("b"))


def cast_list(values: object) -> Any:
    """Lists where tuples are declared: what a caller may pass, and is frozen."""
    return values


class TestLoading(unittest.TestCase):
    def test_log_forwarding_alone_reads_only_the_cribl_settings(self) -> None:
        source = EnvironmentSettings(
            {
                "CRIBL_INGEST_URL": "https://cribl.example.com:10080",
                "CRIBL_AUTH_TOKEN": SECRET,
                "CRIBL_LOG_LEVEL": "warning",
            }
        )
        loaded = EngineSettings.load_log_forwarding(source)
        self.assertEqual(loaded.cribl_ingest_url, "https://cribl.example.com:10080")
        self.assertEqual(loaded.cribl_auth_token, SECRET)
        self.assertEqual(
            replace(loaded, cribl_ingest_url=None, cribl_auth_token=None).cribl_log_level, 30
        )
        self.assertEqual(loaded.ardoq_workspace_id, "")
        with self.assertRaises(ConfigurationError):
            EngineSettings.load_log_forwarding(EnvironmentSettings({"CRIBL_LOG_LEVEL": "loud"}))

    def test_a_setting_read_on_demand_needs_a_source(self) -> None:
        with self.assertRaises(ConfigurationError):
            EngineSettings().get("AWS_REGION")
        secrets = MagicMock()
        secrets.get_secret.return_value = "eu-west-1"
        self.assertEqual(EngineSettings(secrets=secrets).get("AWS_REGION", "x"), "eu-west-1")
        secrets.get_secret.assert_called_once_with("AWS_REGION", "x", False)
        self.assertEqual(EngineSettings().describe_provider()["provider"], "none")


class TestTwoSettingsInOneProcess(unittest.TestCase):
    """Nothing here touches ``Config``: each object is handed its settings."""

    def setUp(self) -> None:
        self.before = Config.current()
        self.a = settings_for("a")
        self.b = settings_for("b")

    def tearDown(self) -> None:
        # The same value as before, not an equal one: Config was never rebound.
        self.assertIs(Config.current(), self.before)

    def test_two_mappers_type_the_same_node_by_their_own_registry(self) -> None:
        node = make_node(source="AWS", depth=2)
        self.assertEqual(ArdoqModelMapper(self.a).type_id_for(node), "Server of a")
        self.assertEqual(ArdoqModelMapper(self.b).type_id_for(node), "Server of b")
        self.assertEqual(
            ArdoqModelMapper.owned_fields(self.a) & {"owner_a", "owner_b"}, {"owner_a"}
        )

    def test_two_clients_reach_their_own_environment_with_their_own_token(self) -> None:
        clients = [ArdoqClient(session=MagicMock(), settings=s) for s in (self.a, self.b)]
        self.assertEqual(
            [client.base_url for client in clients],
            ["https://a.ardoq.test", "https://b.ardoq.test"],
        )
        self.assertEqual(
            [client.headers["Authorization"] for client in clients],
            ["Bearer token-a", "Bearer token-b"],
        )

    def test_two_fan_outs_hold_their_own_environments(self) -> None:
        both = replace(
            self.b,
            ardoq_environments={
                4: {"url": "https://b.ardoq.test", "token": "t4", "org_label": None},
                2: {"url": "https://b-qa.ardoq.test", "token": "t2", "org_label": None},
            },
        )
        one = ArdoqMultiClient(FakeFlags(), session=MagicMock(), settings=self.a)
        two = ArdoqMultiClient(FakeFlags(), session=MagicMock(), settings=both)
        self.addCleanup(one.close)
        self.addCleanup(two.close)
        self.assertEqual([e.host for e in one.environments()], ["a.ardoq.test"])
        self.assertEqual([e.host for e in two.environments()], ["b.ardoq.test", "b-qa.ardoq.test"])

    def test_two_connectors_name_their_own_workspace(self) -> None:
        flags = FakeFlags(
            **{"connector.entrio.enabled": True, "connector.lucidchart.enabled": True}
        )
        for settings, name in ((self.a, "a"), (self.b, "b")):
            configured = replace(
                settings,
                entrio_base_url=f"https://{name}.entrio.test",
                entrio_api_key=f"key-{name}",
                entrio_enrichment=EntrioEnrichmentSettings(answers="api"),
                lucidchart_api_key=f"lucid-{name}",
            )
            entrio = EntrioConnector.create(flags, session=MagicMock(), settings=configured)
            lucid = LucidchartConnector.create(flags, session=MagicMock(), settings=configured)
            assert entrio is not None and lucid is not None
            self.addCleanup(lucid.close)
            with self.subTest(settings=name):
                self.assertIs(entrio.settings, configured)
                self.assertEqual(entrio.get_ardoq_workspace_id(), f"ws-{name}")
                self.assertEqual(lucid.get_ardoq_workspace_id(), f"ws-{name}")

    def test_two_threat_engines_and_catalogues_use_their_own_registries(self) -> None:
        bucket = make_node(source="AWS", depth=2, resource_type="AWS::S3::Bucket")
        self.assertEqual(
            [m.threat_id for m in ThreatEngine(self.a).process([bucket])], ["threat-a"]
        )
        self.assertEqual(
            [m.threat_id for m in ThreatEngine(self.b).process([bucket])], ["threat-b"]
        )
        item: List[Dict[str, Any]] = [{"name": "Acme"}]
        self.assertEqual(
            [upsert_operations(item, "ws", "S", s)[0]["data"]["typeId"] for s in (self.a, self.b)],
            ["type-a", "type-b"],
        )

    def test_the_canonical_settings_take_plain_copies_of_the_registries(self) -> None:
        configured = replace(
            self.a,
            databricks_host="https://adb-1234567890123456.7.azuredatabricks.net",
            databricks_sql_warehouse_id="abcdef0123456789",
            unity_catalog_catalog="arch",
            canonical_survivorship_registry=cast_list({"name": ["Entrio"]}),
            canonical_match_registry={"dog_tag": {"priority": 1}},
        )
        canonical: Optional[CanonicalSettings] = CanonicalSettings.from_config(configured)
        assert canonical is not None
        self.assertEqual(canonical.survivorship_registry, {"name": ["Entrio"]})
        self.assertIsInstance(canonical.survivorship_registry["name"], list)
        self.assertIsInstance(canonical.match_registry["dog_tag"], dict)


class TestTheFacade(ConfigSandbox):
    def test_assigning_a_setting_puts_a_new_value_in_force(self) -> None:
        before = Config.current()
        Config.ARDOQ_WORKSPACE_ID = "ws-new"
        self.assertEqual(Config.current().ardoq_workspace_id, "ws-new")
        self.assertIsNot(Config.current(), before)
        self.assertNotEqual(before.ardoq_workspace_id, "ws-new")

    def test_a_dictionary_assigned_is_kept_read_only(self) -> None:
        registry = {"AWS_2": "Server"}
        Config.TYPE_REGISTRY = registry
        registry["later"] = "x"
        self.assertEqual(dict(Config.TYPE_REGISTRY), {"AWS_2": "Server"})
        with self.assertRaises(TypeError):
            cast_any(Config.TYPE_REGISTRY)["x"] = "y"

    def test_every_setting_is_declared_and_no_other_name_is_one(self) -> None:
        self.assertEqual(set(Config.__annotations__), set(SETTING_NAMES))
        self.assertNotIn("SECRETS", SETTING_NAMES)

    def test_use_scopes_settings_to_the_calling_context(self) -> None:
        bound = Config.current()
        scoped = settings_for("scoped")
        seen: List[str] = []
        with Config.use(scoped) as active:
            self.assertIs(active, scoped)
            self.assertIs(Config.current(), scoped)
            self.assertEqual(Config.ARDOQ_WORKSPACE_ID, "ws-scoped")
            worker = threading.Thread(target=lambda: seen.append(Config.ARDOQ_WORKSPACE_ID))
            worker.start()
            worker.join()
            # An assignment inside the block changes the block's settings only.
            Config.ARDOQ_WORKSPACE_ID = "ws-inside"
            self.assertEqual(Config.current().ardoq_workspace_id, "ws-inside")
        self.assertEqual(seen, [bound.ardoq_workspace_id])
        self.assertIs(Config.current(), bound)

    def test_bind_changes_what_every_thread_reads(self) -> None:
        Config.bind(settings_for("bound"))
        seen: List[str] = []
        worker = threading.Thread(target=lambda: seen.append(Config.ARDOQ_WORKSPACE_ID))
        worker.start()
        worker.join()
        self.assertEqual(seen, ["ws-bound"])

    def test_the_test_helpers_put_the_settings_back(self) -> None:
        before = Config.current()
        with setting("ARDOQ_WORKSPACE_ID", "ws-1"):
            self.assertEqual(Config.ARDOQ_WORKSPACE_ID, "ws-1")
        self.assertIs(Config.current(), before)
        values = ConfigValues(ARDOQ_WORKSPACE_ID="ws-2", HMAC_SALT_KEY="k")
        values.start()
        self.assertEqual((Config.ARDOQ_WORKSPACE_ID, Config.HMAC_SALT_KEY), ("ws-2", "k"))
        values.stop()
        values.stop()
        self.assertIs(Config.current(), before)

    def test_an_object_built_without_settings_reads_the_ones_in_force(self) -> None:
        mapper = ArdoqModelMapper()
        node = make_node(source="AWS", depth=2)
        Config.TYPE_REGISTRY = {"AWS_2": "First"}
        self.assertEqual(mapper.type_id_for(node), "First")
        Config.TYPE_REGISTRY = {"AWS_2": "Second"}
        self.assertEqual(mapper.type_id_for(node), "Second")


def cast_any(value: object) -> Any:
    return value


class TestNoModuleReadsAGlobalSetting(unittest.TestCase):
    def test_only_the_facade_reads_config_by_setting_name(self) -> None:
        readers: List[str] = []
        for path in sorted(PACKAGE.rglob("*.py")):
            if path.name == "config.py" and path.parent == PACKAGE:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "Config"
                    and node.attr not in ("current", "load")
                ):
                    readers.append(f"{path.relative_to(PACKAGE)}:{node.lineno} Config.{node.attr}")
        self.assertEqual(readers, [], "Take the settings as a parameter (ADR 0027).")

    def test_the_api_package_never_imports_the_engine_s_facade(self) -> None:
        importers = [
            str(path.relative_to(PACKAGE))
            for path in sorted((PACKAGE / "api").rglob("*.py"))
            if "ardoq_sync.config" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(importers, [])


if __name__ == "__main__":
    unittest.main()
