import json
import logging
import threading
import unittest
from dataclasses import replace
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Set, cast
from unittest.mock import MagicMock, patch

from _testsupport import ConfigSandbox
from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
)

from ardoq_sync import config as config_module
from ardoq_sync import engine_settings
from ardoq_sync.canonical.layout import CANONICAL_ATTRIBUTES, MATCH_RULES, CanonicalSchemas
from ardoq_sync.config import Config
from ardoq_sync.connectors.lucidchart import page_contents as lucidchart_page_contents
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.csdm import SERVICENOW_RESOURCE_TYPES
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings
from ardoq_sync.models import DEFAULT_REF_TYPE_CONNECTS, DEFAULT_REF_TYPE_CONTAINS, ResourceNode
from ardoq_sync.registries import RegistryManager
from ardoq_sync.registry_validator import RegistryValidationError
from ardoq_sync.setting_parsers import (
    WORKSPACE_ID_SETTINGS,
    ServiceNowTables,
    load_schedule_owner,
    parse_reference_type,
)
from ardoq_sync.settings_sources import SecretsManager
from ardoq_sync.sync.batch_ops import DEFAULT_BATCH_SIZE
from ardoq_sync.sync.mapper import SURVEY_ANSWER_FIELDS, ArdoqModelMapper
from ardoq_sync.utils.exceptions import (
    APIError,
    AuthenticationError,
    ConfigurationError,
)
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import validate_url


def _only_the_subscription(name: str, *_: Any) -> Optional[str]:
    """os.getenv with AZURE_SUBSCRIPTION_ID set and every other variable missing."""
    return {"AZURE_SUBSCRIPTION_ID": "sub"}.get(name)


class TestSecretsManagerInit(unittest.TestCase):
    @patch("ardoq_sync.settings_sources.ApiManagementClient")
    @patch("ardoq_sync.settings_sources.DefaultAzureCredential")
    @patch("os.getenv", return_value=None)
    def test_missing_environment_aborts(
        self, _getenv: MagicMock, _cred: MagicMock, _apim: MagicMock
    ):
        with self.assertRaises(ConfigurationError):
            SecretsManager()

    @patch("ardoq_sync.settings_sources.ApiManagementClient")
    @patch("ardoq_sync.settings_sources.DefaultAzureCredential")
    @patch("os.getenv", side_effect=_only_the_subscription)
    def test_partial_environment_names_the_missing_keys(
        self, _getenv: MagicMock, _cred: MagicMock, _apim: MagicMock
    ) -> None:
        with self.assertRaises(ConfigurationError) as ctx:
            SecretsManager()
        self.assertIn("RESOURCE_GROUP_NAME", str(ctx.exception))
        self.assertNotIn("AZURE_SUBSCRIPTION_ID", str(ctx.exception))


class SecretsManagerTestCase(unittest.TestCase):
    """Builds a SecretsManager without touching Azure."""

    def setUp(self):
        self.manager = SecretsManager.__new__(SecretsManager)
        import logging

        self.manager._log = logging.getLogger("test.SecretsManager")
        self.manager._audit = AuditLogger("SecretsManager")
        self.manager._cache = {}
        self.manager._absent = set()
        # Listing off: these tests look each key up on its own.
        self.manager._held = None
        self.manager._listed = True
        self.manager._lock = threading.RLock()
        self.manager._references = {}
        self.manager._vaults = {}
        self.manager.credential = MagicMock()
        self.apim = MagicMock()
        self.manager.apim_client = self.apim
        self.manager.resource_group = "rg"
        self.manager.service_name = "svc"
        self.manager.subscription_id = "sub"


class TestSecretRetrieval(SecretsManagerTestCase):
    def _apim_returns(self, value: Optional[str]):
        self.apim.named_value.list_value.return_value = MagicMock(value=value)

    def test_value_is_returned_and_cached(self):
        self._apim_returns("secret-value")
        self.assertEqual(self.manager.get_secret("KEY"), "secret-value")
        self.assertEqual(self.manager.get_secret("KEY"), "secret-value")
        self.assertEqual(self.apim.named_value.list_value.call_count, 1)

    def _apim_raises(self, error: Any):
        self.apim.named_value.list_value.side_effect = error

    def test_missing_key_falls_back_to_the_default(self):
        self._apim_raises(ResourceNotFoundError("NotFound"))
        self.assertEqual(self.manager.get_secret("KEY", default="fallback"), "fallback")

    def test_a_key_apim_lacks_is_looked_up_once(self):
        # Each read of an absent optional setting was an ARM call.
        self._apim_raises(ResourceNotFoundError("NotFound"))
        for _ in range(3):
            self.assertIsNone(self.manager.get_secret("OPTIONAL"))
        self.assertEqual(self.manager.get_secret("OPTIONAL", default="d"), "d")
        self.assertEqual(self.apim.named_value.list_value.call_count, 1)

    def test_keys_apim_does_not_list_cost_no_call(self):
        # Every absent optional setting was its own ARM call.
        self.manager._listed = False
        self.apim.named_value.list_by_service.return_value = [SimpleNamespace(name="KEY")]
        self._apim_returns("secret-value")
        for key in ("OPTIONAL_A", "OPTIONAL_B", "OPTIONAL_A"):
            self.assertIsNone(self.manager.get_secret(key))
        self.assertEqual(self.apim.named_value.list_value.call_count, 0)
        self.assertEqual(self.manager.get_secret("KEY"), "secret-value")
        self.assertEqual(self.apim.named_value.list_value.call_count, 1)
        self.apim.named_value.list_by_service.assert_called_once_with("rg", "svc")

    def test_an_identity_that_may_not_list_looks_each_key_up(self):
        self.manager._listed = False
        forbidden = HttpResponseError("AuthorizationFailed")
        forbidden.status_code = 403
        self.apim.named_value.list_by_service.side_effect = forbidden
        self._apim_returns("secret-value")
        with self.assertLogs("test.SecretsManager", "WARNING") as logs:
            self.assertEqual(self.manager.get_secret("KEY"), "secret-value")
        self.assertIn("namedValues/read", logs.output[0])
        self.assertEqual(self.manager.get_secret("OTHER", default="d"), "secret-value")
        self.apim.named_value.list_by_service.assert_called_once()

    def test_missing_required_key_aborts(self):
        self._apim_raises(ResourceNotFoundError("NotFound"))
        with self.assertRaises(ConfigurationError):
            self.manager.get_secret("KEY", required=True)

    def test_authorisation_failure_is_never_downgraded_to_a_default(self):
        # Falling back here would run the sync with the wrong credentials.
        forbidden = HttpResponseError("AuthorizationFailed")
        forbidden.status_code = 403
        self._apim_raises(forbidden)
        with self.assertRaisesRegex(AuthenticationError, "listValue/action"):
            self.manager.get_secret("KEY", default="fallback")

    def test_access_denials_are_audited(self):
        forbidden = HttpResponseError("AuthorizationFailed")
        forbidden.status_code = 403
        self._apim_raises(forbidden)
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            with self.assertRaises(AuthenticationError):
                self.manager.get_secret("KEY")
        record = json.loads(logs.records[0].getMessage())
        self.assertEqual(record["event"], "secrets.access.denied")
        self.assertEqual(record["reason"], "http_403")

    def test_missing_azure_identity_is_fatal(self):
        # A credential failure carries no "AuthorizationFailed" text; it must
        # still be fatal rather than fall back to a default.
        self._apim_raises(ClientAuthenticationError("DefaultAzureCredential failed"))
        with self.assertRaisesRegex(AuthenticationError, "authenticate to Azure"):
            self.manager.get_secret("KEY", default="fallback")

    def test_server_errors_are_never_downgraded_to_a_default(self):
        # A default here would stand in for a value APIM does hold.
        for status in (429, 500, 502, 503, 504):
            with self.subTest(status=status):
                failure = HttpResponseError("Unavailable")
                failure.status_code = status
                self._apim_raises(failure)
                with self.assertRaises(APIError):
                    self.manager.get_secret("KEY", default="fallback")
                with self.assertRaises(APIError):
                    self.manager.get_secret("KEY")

    def test_network_failures_are_never_downgraded_to_a_default(self):
        self._apim_raises(TimeoutError("timeout"))
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY", default="fallback")

    def test_a_failed_lookup_is_not_cached(self):
        self._apim_raises(TimeoutError("timeout"))
        with self.assertRaises(APIError):
            self.manager.get_secret("KEY", default="fallback")
        self.apim.named_value.list_value.side_effect = None
        self._apim_returns("real-value")
        self.assertEqual(self.manager.get_secret("KEY", default="fallback"), "real-value")

    def test_unknown_errors_are_wrapped_as_api_errors(self):
        self.apim.named_value.list_value.side_effect = Exception("boom")
        with self.assertRaises(APIError):
            self.manager._fetch_from_apim("KEY")

    def test_require_secret_never_returns_none(self):
        self._apim_returns(None)
        with self.assertRaises(ConfigurationError):
            self.manager.require_secret("KEY")

    def test_secret_names_are_sanitised_in_error_messages(self):
        self._apim_raises(ResourceNotFoundError("NotFound"))
        with self.assertRaises(ConfigurationError) as ctx:
            self.manager.get_secret("KEY\nINJECTED", required=True)
        self.assertNotIn("\n", str(ctx.exception))


class TestUrlValidator(unittest.TestCase):
    def test_blocks_loopback_and_private_ranges(self):
        for url in ("http://127.0.0.1", "http://10.0.0.1", "http://169.254.169.254"):
            with self.assertRaises(ConfigurationError, msg=url):
                validate_url(url, "TEST_URL")

    def test_accepts_a_public_url(self):
        validate_url("https://api.ardoq.com", "TEST_URL")


class TestReferenceTypeParsing(unittest.TestCase):
    def test_numeric_values_become_integers(self):
        self.assertEqual(parse_reference_type("7", "d", "KEY"), 7)
        self.assertEqual(parse_reference_type(" 7 ", "d", "KEY"), 7)

    def test_labels_are_preserved(self):
        self.assertEqual(parse_reference_type("Contains", "d", "KEY"), "Contains")

    def test_only_ascii_digits_are_an_id(self):
        # (the setting, what ``int`` in a ``try`` read it as, what is read now).
        # The first rows are every form a model ID is written in and are read
        # as before; the rest were numbers to ``int`` alone and are labels
        # now, as the same text is of a type's key in Ardoq's model (ADR 0066).
        nineteen = "1" * 19
        table = [
            ("7", 7, 7),
            ("0", 0, 0),
            ("07", 7, 7),
            (" 7 ", 7, 7),
            ("\t7\n", 7, 7),
            ("9" * 18, int("9" * 18), int("9" * 18)),
            ("Contains", "Contains", "Contains"),
            (" Flows To ", "Flows To", "Flows To"),
            ("7 7", "7 7", "7 7"),
            ("7.0", "7.0", "7.0"),
            ("1e3", "1e3", "1e3"),
            ("0x7", "0x7", "0x7"),
            ("_7", "_7", "_7"),
            (" ", "", ""),
            ("9" * 4301, "9" * 4301, "9" * 4301),
            ("+7", 7, "+7"),
            ("-7", -7, "-7"),
            ("1_0", 10, "1_0"),
            ("\u0667", 7, "\u0667"),
            ("\uff17", 7, "\uff17"),
            ("7\u0667", 77, "7\u0667"),
            (nineteen, int(nineteen), nineteen),
        ]
        for raw, before, now in table:
            with self.subTest(raw=raw[:24]):
                try:
                    was: object = int(raw.strip())
                except ValueError:
                    was = raw.strip()
                self.assertEqual(was, before)
                read = parse_reference_type(raw, "d", "KEY")
                self.assertEqual((type(read), read), (type(now), now))

    def test_a_label_is_said_once_and_an_id_is_not(self):
        with self.assertLogs("ardoq_sync.setting_parsers", "INFO") as logs:
            parse_reference_type("+7", "d", "KEY")
        self.assertEqual(
            [record.getMessage() for record in logs.records],
            ["KEY is not numeric - using it as a reference type label."],
        )
        with self.assertNoLogs("ardoq_sync.setting_parsers", "INFO"):
            parse_reference_type("7", "d", "KEY")

    def test_unset_values_use_the_default(self):
        # Regression: int() on the built-in label default aborted Config.load().
        self.assertEqual(parse_reference_type(None, DEFAULT_REF_TYPE_CONTAINS, "KEY"), "Contains")
        self.assertEqual(parse_reference_type("", DEFAULT_REF_TYPE_CONNECTS, "KEY"), "Connects")


class TestRegistryManager(unittest.TestCase):
    def _manager(self, values: Dict[str, Any]):
        def get_secret(key: str, default: Any = None, **_: Any) -> Any:
            return values.get(key, default)

        secrets = MagicMock()
        secrets.get_secret.side_effect = get_secret
        return RegistryManager(secrets)

    def test_invalid_json_stops_the_run(self):
        # Defaults would silently map every component to the wrong Ardoq type.
        with (
            self.assertLogs("ardoq_sync.registries", "ERROR") as logs,
            self.assertRaisesRegex(RegistryValidationError, "TYPE_REGISTRY is not valid JSON"),
        ):
            self._manager({"TYPE_REGISTRY": "invalid-json{"})
        # One template for every registry, so repeated failures group in the logs.
        self.assertEqual(logs.records[0].msg, "Registry %s is not valid JSON: %s")
        self.assertEqual(logs.records[0].getMessage().split(" ")[1], "TYPE_REGISTRY")

    def test_absent_registry_uses_defaults(self):
        registry = self._manager({}).type_registry
        self.assertEqual(registry["Entrio_Application_0"], "Business Application")

    def test_empty_registry_falls_back_to_defaults(self):
        self.assertIn("sys_id", self._manager({"ATTRIBUTE_REGISTRY": "{}"}).attribute_registry)

    def test_published_types_and_threats_are_merged_over_the_defaults(self):
        # Publishing one mapping dropped every default mapping,
        # the ServiceNow CSDM types among them.
        manager = self._manager(
            {
                "TYPE_REGISTRY": json.dumps(
                    {"Custom_0": "Custom Type", "Entrio_Application_0": "Application"}
                ),
                "THREAT_REGISTRY": json.dumps({"lambda": "iriusrisk_threat_lambda"}),
            }
        )
        types = manager.type_registry
        self.assertEqual(types["Custom_0"], "Custom Type")
        self.assertEqual(types["Entrio_Application_0"], "Application")
        self.assertEqual(
            {k: v for k, v in types.items() if k not in ("Custom_0", "Entrio_Application_0")},
            {
                k: v
                for k, v in RegistryManager.DEFAULT_TYPE_REGISTRY.items()
                if k != "Entrio_Application_0"
            },
        )
        self.assertEqual(
            manager.threat_registry,
            {**RegistryManager.DEFAULT_THREAT_REGISTRY, "lambda": "iriusrisk_threat_lambda"},
        )
        self.assertNotIn("Custom_0", RegistryManager.DEFAULT_TYPE_REGISTRY)

    def test_non_object_json_stops_the_run(self):
        with self.assertRaisesRegex(RegistryValidationError, "must be a JSON dictionary"):
            self._manager({"TYPE_REGISTRY": "[1, 2, 3]"})

    def test_a_registry_keyed_for_the_library_under_its_old_source_keeps_working(self):
        with self.assertLogs("ardoq_sync.registries.RegistryManager", "WARNING") as logs:
            registry = self._manager(
                {
                    "TYPE_REGISTRY": json.dumps(
                        {
                            "IriusRisk_Threat_0": "Threat Type",
                            "IriusRisk_Weakness_0": "Old Weakness",
                            "IriusRiskLibrary_Weakness_0": "New Weakness",
                        }
                    )
                }
            ).type_registry
        self.assertEqual(registry["IriusRiskLibrary_Threat_0"], "Threat Type")
        # A key that is already under the new source wins.
        self.assertEqual(registry["IriusRiskLibrary_Weakness_0"], "New Weakness")
        self.assertEqual(len(logs.records), 1)
        self.assertIn("IriusRiskLibrary_Threat_0", logs.records[0].getMessage())

    def test_a_failed_lookup_does_not_fall_back_to_the_built_in_registries(self):
        secrets = MagicMock()
        secrets.get_secret.side_effect = APIError("APIM lookup failed.")
        with self.assertRaises(APIError):
            RegistryManager(secrets)

    def test_schema_violations_are_raised(self):
        with self.assertRaises(Exception):
            self._manager({"ATTRIBUTE_REGISTRY": json.dumps({"k": {"nested": 1}})})


class TestCanonicalRegistries(unittest.TestCase):
    def _manager(self, values: Dict[str, Any]) -> RegistryManager:
        def get_secret(key: str, default: Any = None, **_: Any) -> Any:
            return values.get(key, default)

        secrets = MagicMock()
        secrets.get_secret.side_effect = get_secret
        return RegistryManager(secrets)

    def test_default_precedence_follows_who_owns_each_attribute(self):
        registry = self._manager({}).canonical_survivorship_registry
        self.assertEqual(set(registry), set(CANONICAL_ATTRIBUTES))
        # Entrio names, the clouds place and type, AaC models, Collibra classifies.
        self.assertEqual(registry["canonical_name"][0], "Entrio")
        self.assertEqual(registry["application_criticality"][0], "Entrio")
        self.assertEqual(registry["data_sensitivity"][0], "Collibra")
        self.assertEqual(registry["region"][:4], ["Azure", "AWS", "GCP", "OCI"])
        self.assertEqual(registry["entity_type"][:4], ["Azure", "AWS", "GCP", "OCI"])
        self.assertEqual(registry["exploitation_state"], ["GTI", "Sentinel"])
        for attribute in ("pattern_id", "pattern_role", "pattern_conformance"):
            self.assertEqual(registry[attribute], ["ArchitectureAsCode"])
        # A drawing's C4 level counts only where the declared model gives none.
        self.assertEqual(registry["c4_level"], ["ArchitectureAsCode", "Lucidchart"])
        for attribute in ("canonical_name", "owner_email", "application_criticality"):
            self.assertEqual(registry[attribute][-1], "Lucidchart")

    def test_the_pipeline_merges_overrides_the_same_way(self):
        merged = RegistryManager.merged_survivorship({"owner_email": ["Collibra"]})
        self.assertEqual(merged["owner_email"], ["Collibra"])
        self.assertEqual(
            merged["canonical_name"],
            RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY["canonical_name"],
        )
        with self.assertRaises(RegistryValidationError):
            RegistryManager.merged_survivorship({"owner_email": ["Trello"]})

    def test_a_survivorship_override_replaces_only_the_attributes_it_names(self):
        registry = self._manager(
            {
                "CANONICAL_SURVIVORSHIP_REGISTRY": json.dumps(
                    {"owner_email": ["Collibra", "ArchitectureAsCode"]}
                )
            }
        ).canonical_survivorship_registry
        self.assertEqual(registry["owner_email"], ["Collibra", "ArchitectureAsCode"])
        self.assertEqual(
            registry["canonical_name"],
            RegistryManager.DEFAULT_CANONICAL_SURVIVORSHIP_REGISTRY["canonical_name"],
        )

    def test_the_defaults_are_not_changed_by_an_override(self):
        before = json.dumps(RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY, sort_keys=True)
        self._manager(
            {"CANONICAL_MATCH_REGISTRY": json.dumps({"FUZZY_NAME_REGION": {"enabled": True}})}
        )
        self.assertEqual(
            json.dumps(RegistryManager.DEFAULT_CANONICAL_MATCH_REGISTRY, sort_keys=True), before
        )

    def test_default_match_rules_apply_exact_keys_only(self):
        rules = self._manager({}).canonical_match_registry
        enabled = sorted((s["priority"], r) for r, s in rules.items() if s["enabled"])
        self.assertEqual(
            enabled,
            [
                (1, "EXACT_NATURAL_KEY"),
                (2, "EXACT_DOG_TAG"),
                (4, "EXACT_CLEANSED_NAME_TYPE"),
                (7, "SINGLETON"),
            ],
        )
        self.assertEqual(set(rules), set(MATCH_RULES))

    def test_a_match_override_merges_into_its_rule(self):
        rules = self._manager(
            {"CANONICAL_MATCH_REGISTRY": json.dumps({"FUZZY_NAME_REGION": {"enabled": True}})}
        ).canonical_match_registry
        self.assertEqual(rules["FUZZY_NAME_REGION"], {"priority": 6, "enabled": True})

    def test_an_override_that_breaks_the_merged_rules_stops_the_run(self):
        for override in (
            {"EXACT_CPE": {"enabled": True, "priority": 1}},
            {"SINGLETON": {"priority": 2}},
        ):
            with self.subTest(override=override), self.assertRaises(RegistryValidationError):
                self._manager({"CANONICAL_MATCH_REGISTRY": json.dumps(override)})

    def test_an_unknown_source_or_attribute_stops_the_run(self):
        for override in (
            {"owner_email": ["Trello"]},
            {"colour": ["Azure"]},
            {"inherent_risk_score": ["Entrio"]},
        ):
            with self.subTest(override=override), self.assertRaises(RegistryValidationError):
                self._manager({"CANONICAL_SURVIVORSHIP_REGISTRY": json.dumps(override)})


def lucidchart_tree(depth: int) -> List[ResourceNode]:
    """A Lucidchart document whose page nests shapes down to ``depth``."""
    from ardoq_sync.connectors.lucidchart import LucidchartConnector

    shapes = [
        {
            "id": f"s{level}",
            "class": "Block",
            "contains": {"shapes": [f"s{level + 1}"]} if level < depth else {},
        }
        for level in range(2, depth + 1)
    ]
    items = {"shapes": shapes, "groups": [{"id": "g1", "members": ["s2"]}]}
    reader = LucidchartConnector("key", session=MagicMock())
    pages = {"doc": [lucidchart_page_contents({"id": "p1", "items": items})]}
    reader._last_pages = pages
    return reader.resource_tree_from([{"id": "doc", "name": "Doc", "fields": {}}])


def lucidchart_design_tree() -> List[ResourceNode]:
    """A design with a shape at each C4 level, and the comparison's records (ADR 0065)."""
    from ardoq_sync.architecture import design_consistency
    from ardoq_sync.connectors.lucidchart import LucidchartConnector
    from ardoq_sync.lucid_design_attributes import C4_LEVELS

    shapes = [
        {"id": f"s{n}", "class": "Block", "customData": [{"name": "c4_level", "value": level}]}
        for n, level in enumerate(C4_LEVELS)
    ]
    reader = LucidchartConnector("key", session=MagicMock(), design_workspace=True)
    reader._last_pages = {
        "doc": [lucidchart_page_contents({"id": "p1", "items": {"shapes": shapes}}, True)]
    }
    nodes = reader.resource_tree_from([{"id": "doc", "name": "Doc", "fields": {}}])
    running = design_consistency.RunningEstate(counts={"APM00001": 1})
    return nodes + design_consistency.finding_nodes(design_consistency.compare(nodes, running))


class TestDefaultTypeRegistry(ConfigSandbox):
    """A default key maps something only if a connector emits a node the mapper
    tries that key for."""

    def _keys(self, nodes: List[ResourceNode]) -> Set[str]:
        return {key for node in nodes for key in ArdoqModelMapper.type_registry_keys(node)}

    def _emitted(self) -> Set[str]:
        from ardoq_sync.connectors.ace import ACEConnector
        from ardoq_sync.connectors.aws import AWSConnector
        from ardoq_sync.connectors.azure import AzureConnector
        from ardoq_sync.connectors.collibra import CollibraConnector
        from ardoq_sync.connectors.github import repository_node
        from ardoq_sync.connectors.iriusrisk import IriusRiskConnector
        from ardoq_sync.connectors.vmware import VMwareConnector

        aws = AWSConnector(MagicMock(), "eu-west-1").resource_tree_from(
            [{"TypeName": "AWS::EC2::Instance", "Identifier": "i-1", "Properties": {}}]
        )
        # Resource Graph reports the type in lower case.
        azure = AzureConnector(MagicMock(), "sub-1").resource_tree_from(
            [
                {
                    "id": "/r/1",
                    "name": "vm1",
                    "type": "microsoft.compute/virtualmachines",
                    "location": "westeurope",
                }
            ]
        )

        def ace_children(url: str, root: bool = False) -> List[Dict[str, Any]]:
            return [{"name": "server1"}] if url.endswith("/servers") else []

        pages: Dict[str, List[Dict[str, Any]]] = {
            "assets": [{"id": "t1", "name": "users", "type": {"name": "Table"}}],
        }

        def collibra_pages(
            endpoint: str, page_size: int, params: Any = None
        ) -> List[Dict[str, Any]]:
            return pages.get(endpoint, [])

        ace = ACEConnector(MagicMock(), "https://ace.example.com")
        collibra = CollibraConnector(MagicMock(), "https://collibra.example.com", relation_rules=())
        with (
            patch.object(ace, "_fetch_children", side_effect=ace_children),
            patch.object(collibra, "_fetch_paged", side_effect=collibra_pages),
        ):
            trees = ace.fetch_resource_tree() + collibra.fetch_resource_tree()
        vmware = VMwareConnector(MagicMock(), "https://vcenter.example.com").resource_tree_from(
            [
                {
                    "id": "datacenter-1",
                    "kind": "datacenter",
                    "name": "DC1",
                    "datacenter": "datacenter-1",
                    "datacenter_name": "DC1",
                },
                {
                    "id": "vm-101",
                    "kind": "vm",
                    "name": "web01",
                    "datacenter": "datacenter-1",
                    "datacenter_name": "DC1",
                    "cluster": None,
                    "host": "host-21",
                },
            ]
        )
        library = IriusRiskConnector(
            "https://irius.example.com", "tok", session=MagicMock()
        ).parse_libraries(
            [
                {
                    "ref": "lib",
                    "riskPatterns": [
                        {
                            "threats": [
                                {
                                    "ref": "t1",
                                    "name": "T",
                                    "weaknesses": [{"ref": "w1", "name": "W"}],
                                    "countermeasures": [{"ref": "c1", "name": "C"}],
                                }
                            ]
                        }
                    ],
                }
            ]
        )
        snow = ServiceNowConnector(MagicMock(), "https://acme.service-now.com", ServiceNowTables())
        servicenow = snow.resource_tree_from(
            [
                {"id": f"s{n}", "name": f"r{n}", "type": resource_type, "fields": {}}
                for n, resource_type in enumerate(SERVICENOW_RESOURCE_TYPES)
            ]
        )
        return self._keys(
            aws
            + azure
            + vmware
            + trees
            + library
            + servicenow
            + lucidchart_tree(4)
            + lucidchart_design_tree()
            + [repository_node("acme/api", "api")]
        )

    def test_no_default_field_is_a_survey_answer(self):
        mapped = set(RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY.values())
        self.assertEqual(sorted(mapped & SURVEY_ANSWER_FIELDS), [])

    def test_every_default_key_of_a_sampled_source_is_one_its_connector_emits(self):
        # The sample trees hold the sources whose every type one small tree shows.
        # tests/test_default_registries.py holds every source to the connectors'
        # constants.
        emitted = self._emitted()
        sampled = ("IriusRiskLibrary_", "Lucidchart_", "ServiceNow_cmdb_ci_")
        defaults = {key for key in RegistryManager.DEFAULT_TYPE_REGISTRY if key.startswith(sampled)}
        self.assertTrue(defaults)
        self.assertEqual(sorted(defaults - emitted), [])
        self.assertIn("IBM_ACE_IntegrationServer_0", emitted)


class TestConfigLoad(ConfigSandbox):
    def _secrets(self, overrides: Optional[Dict[str, Any]] = None):
        values = {
            "ENTRIO_API_KEY": "key",
            "ENTRIO_BASE_URL": "https://entrio.example.com",
            "ARDOQ_BASE_URL": "https://ardoq.example.com",
            "ARDOQ_API_TOKEN": "token",
            "ARDOQ_WORKSPACE_ID": "ws-1",
            "ARDOQ_COMPONENT_TYPE_ID": "ct-1",
            "DBFS_BASE_PATH": "/dbfs/ardoq",
        }
        values.update(overrides or {})

        def get_secret(key: str, default: Any = None, **_: Any) -> Any:
            return values.get(key, default)

        def require_secret(key: str, default: Any = None) -> Any:
            return values.get(key, default) or ""

        secrets = MagicMock()
        secrets.get_secret.side_effect = get_secret
        secrets.require_secret.side_effect = require_secret
        # These are plain strings on the real SecretsManager.
        secrets.service_name = "apim-test"
        secrets.resource_group = "rg-test"
        return secrets

    def test_a_reload_that_fails_leaves_every_setting_as_it_was(self):
        # In continuous mode a reload runs between two syncs; half applied, the
        # next sync ran on a mix of the old and the new configuration.
        good = self._secrets({"ARDOQ_WORKSPACE_ID": "ws-old", "DATABRICKS_HOST": ""})
        before = Config.load(secrets_manager=good)
        bad = self._secrets(
            {"ARDOQ_WORKSPACE_ID": "ws-new", "DATABRICKS_HOST": "http://not-https.example.com"}
        )
        with self.assertRaises(ConfigurationError):
            Config.load(secrets_manager=bad)
        # The same value, not an equal one: nothing of the failed load was applied.
        self.assertIs(Config.current(), before)
        self.assertEqual(Config.ARDOQ_WORKSPACE_ID, "ws-old")
        self.assertIs(Config.current().secrets, good)
        # And a good reload still applies.
        Config.load(secrets_manager=self._secrets({"ARDOQ_WORKSPACE_ID": "ws-new"}))
        self.assertEqual(Config.ARDOQ_WORKSPACE_ID, "ws-new")

    def test_nothing_changes_until_the_whole_load_has_been_read(self):
        # A reader never finds one setting new and the next one old.
        Config.load(secrets_manager=self._secrets({"ARDOQ_WORKSPACE_ID": "ws-old"}))
        old_secrets = Config.current().secrets
        seen: List[Any] = []
        values = {"ARDOQ_WORKSPACE_ID": "ws-new", "ARDOQ_ORG_LABEL": "new-org"}
        reloading = self._secrets(values)
        answer = reloading.get_secret.side_effect

        def get_secret(key: str, default: Any = None, **kwargs: Any) -> Any:
            seen.append(
                (Config.ARDOQ_WORKSPACE_ID, Config.ARDOQ_ORG_LABEL, Config.current().secrets)
            )
            return answer(key, default, **kwargs)

        reloading.get_secret.side_effect = get_secret
        Config.load(secrets_manager=reloading)
        self.assertGreater(len(seen), 50)
        self.assertEqual({(w, o) for w, o, _ in seen}, {("ws-old", None)})
        self.assertTrue(all(secrets is old_secrets for _, _, secrets in seen))
        self.assertEqual((Config.ARDOQ_WORKSPACE_ID, Config.ARDOQ_ORG_LABEL), ("ws-new", "new-org"))
        self.assertIs(Config.current().secrets, reloading)

    def test_a_setting_the_facade_does_not_declare_is_refused(self):
        self.assertEqual(set(Config.__annotations__), set(SETTING_NAMES))
        with self.assertRaises(AttributeError):
            setattr(Config, "ADDED_BY_A_TEST", 1)  # noqa: B010
        with self.assertRaises(AttributeError):
            getattr(Config, "ADDED_BY_A_TEST")  # noqa: B009

    def test_databricks_host_is_validated_and_normalised(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "DATABRICKS_HOST": "https://adb-1.2.azuredatabricks.net/",
                    "UNITY_CATALOG_CATALOG": "arch",
                }
            )
        )
        self.assertEqual(Config.DATABRICKS_HOST, "https://adb-1.2.azuredatabricks.net")
        self.assertEqual(Config.UNITY_CATALOG_CATALOG, "arch")
        with self.assertRaises(ConfigurationError):
            Config.load(
                secrets_manager=self._secrets({"DATABRICKS_HOST": "https://databricks.example.com"})
            )

    def test_base_urls_and_workspace_ids_are_checked_as_they_are_used(self):
        # The validated URL was dropped and a fragment or query
        # kept, and a primary workspace ID went into request paths unchecked.
        for overrides in (
            {"ENTRIO_BASE_URL": "https://entrio.example.com/#x"},
            {"ARDOQ_BASE_URL": "https://ardoq.example.com/?org=1"},
            {"ARDOQ_WORKSPACE_ID": "../workspaces"},
            {"AWS_ARDOQ_WORKSPACE_ID": "ws/1"},
            {"ENTRIO_BASE_URL": "https://entrio/"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ConfigurationError):
                Config.load(secrets_manager=self._secrets(overrides))

    def test_lucidchart_base_url_defaults_and_is_validated(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.LUCIDCHART_BASE_URL, "https://api.lucid.co")
        self.assertIsNone(Config.LUCIDCHART_API_KEY)
        Config.load(
            secrets_manager=self._secrets(
                {
                    "LUCIDCHART_API_KEY": "key",
                    "LUCIDCHART_BASE_URL": "https://api.lucid.example.com",
                    "LUCIDCHART_ARDOQ_WORKSPACE_ID": "ws-lucid",
                }
            )
        )
        self.assertEqual(Config.LUCIDCHART_BASE_URL, "https://api.lucid.example.com")
        self.assertEqual(Config.LUCIDCHART_ARDOQ_WORKSPACE_ID, "ws-lucid")
        self.assertIn("LUCIDCHART_ARDOQ_WORKSPACE_ID", WORKSPACE_ID_SETTINGS)
        for overrides in (
            {"LUCIDCHART_BASE_URL": "http://api.lucid.co"},
            {"LUCIDCHART_BASE_URL": "https://api.lucid.co/?x=1"},
            {"LUCIDCHART_BASE_URL": "https://127.0.0.1"},
            {"LUCIDCHART_ARDOQ_WORKSPACE_ID": "ws/1"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ConfigurationError):
                Config.load(secrets_manager=self._secrets(overrides))

    def test_batch_size_and_pacing_are_settings_with_bounds(self):
        # A hundred operations a batch and a second between batches were sized for
        # a small tenant: a hundred thousand operations spent 17 minutes waiting.
        Config.load(secrets_manager=self._secrets())
        self.assertEqual((Config.ARDOQ_BATCH_SIZE, Config.ARDOQ_BATCH_DELAY_MS), (500, 200))
        self.assertEqual((EngineSettings().ardoq_batch_size, DEFAULT_BATCH_SIZE), (500, 500))
        self.assertEqual(EngineSettings().ardoq_batch_delay_ms, 200)
        for size, delay in (("10", "0"), ("5000", "10000"), ("100", "1000")):
            Config.load(
                secrets_manager=self._secrets(
                    {"ARDOQ_BATCH_SIZE": size, "ARDOQ_BATCH_DELAY_MS": delay}
                )
            )
            self.assertEqual(
                (Config.ARDOQ_BATCH_SIZE, Config.ARDOQ_BATCH_DELAY_MS), (int(size), int(delay))
            )
        for overrides in (
            {"ARDOQ_BATCH_SIZE": "5001"},
            {"ARDOQ_BATCH_SIZE": "9"},
            {"ARDOQ_BATCH_DELAY_MS": "-1"},
            {"ARDOQ_BATCH_DELAY_MS": "10001"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ConfigurationError):
                Config.load(secrets_manager=self._secrets(overrides))

    def test_a_setting_refuses_a_value_of_another_kind(self):
        # Any value was taken for any setting, and failed far from where it was set.
        refused = (
            ("ARDOQ_BATCH_SIZE", "500"),
            ("ARDOQ_BATCH_SIZE", True),
            ("ARDOQ_BATCH_SIZE", 1.5),
            ("ARDOQ_BASE_URL", 443),
            ("ARDOQ_BASE_URL", b"https://example.com"),
            ("ARDOQ_ENVIRONMENTS", "prod"),
            ("ARDOQ_ENVIRONMENTS", [("prod", "url")]),
            ("ATTRIBUTE_REGISTRY_DEFAULTS", "dog_tag_apm"),
            ("ATTRIBUTE_REGISTRY_DEFAULTS", {"dog_tag_apm": "x"}),
            ("ARDOQ_REFERENCE_TYPE_CONNECTS", 1.5),
            ("ARDOQ_REFERENCE_TYPE_CONNECTS", ["Connects"]),
            ("CANONICAL_SCHEMAS", "silver"),
        )
        before = Config.current()
        for name, value in refused:
            with self.subTest(setting=name, kind=type(value).__name__):
                with self.assertRaises(TypeError) as raised:
                    setattr(Config, name, value)
                self.assertIn(f"Config.{name}", str(raised.exception))
                self.assertIn(type(value).__name__, str(raised.exception))
        self.assertIs(Config.current(), before)

    def test_a_refused_value_is_never_named(self):
        with self.assertRaises(TypeError) as raised:
            Config.ARDOQ_BATCH_SIZE = "not-a-number-secret"  # type: ignore[assignment]
        self.assertNotIn("not-a-number-secret", str(raised.exception))

    def test_a_setting_takes_every_kind_it_declares_and_none_for_unset(self):
        accepted = (
            ("ARDOQ_BATCH_SIZE", 250),
            ("ARDOQ_BASE_URL", "https://example.com"),
            ("ARDOQ_ORG_LABEL", None),
            ("ARDOQ_BASE_URL", None),
            ("ARDOQ_REFERENCE_TYPE_CONNECTS", "Connects"),
            ("ARDOQ_REFERENCE_TYPE_CONNECTS", 2),
            ("ARDOQ_WORKSPACE_ID", "ws"),
            ("ARDOQ_ENVIRONMENTS", {4: {"url": "https://example.com", "token": "t"}}),
            ("ATTRIBUTE_REGISTRY_DEFAULTS", frozenset({"dog_tag_apm"})),
            ("ATTRIBUTE_REGISTRY_DEFAULTS", ["dog_tag_apm"]),
            ("ATTRIBUTE_REGISTRY", {"cost": "Cost_Center"}),
            ("CANONICAL_SCHEMAS", CanonicalSchemas()),
        )
        for name, value in accepted:
            with self.subTest(setting=name, kind=type(value).__name__):
                setattr(Config, name, value)
                # A list is kept as a tuple, as EngineSettings keeps it.
                kept = tuple(value) if isinstance(value, list) else value
                self.assertEqual(getattr(Config, name), kept)

    def test_every_setting_has_a_declared_type_to_check(self):
        declared = config_module._setting_types()
        self.assertLessEqual(set(SETTING_NAMES), {name.upper() for name in declared})

    def test_canonical_settings_default_to_the_medallion_layout(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.CANONICAL_SCHEMAS, CanonicalSchemas())
        self.assertEqual(Config.CANONICAL_SCHEMAS.bronze, "01_bronze_raw")
        self.assertIsNone(Config.DATABRICKS_DLT_PIPELINE_ID)
        self.assertEqual(Config.CANONICAL_EXECUTION, "sync")
        self.assertEqual(Config.CANONICAL_MATCH_REGISTRY["SINGLETON"]["priority"], 7)
        self.assertIn("canonical_name", Config.CANONICAL_SURVIVORSHIP_REGISTRY)

    def test_canonical_schemas_and_pipeline_can_be_configured(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "CANONICAL_SCHEMA_BRONZE": " raw_landing ",
                    "CANONICAL_SCHEMA_GOLD": "gold",
                    "CANONICAL_EXECUTION": " Job ",
                    "DATABRICKS_DLT_PIPELINE_ID": "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9",
                }
            )
        )
        self.assertEqual(Config.CANONICAL_EXECUTION, "job")
        self.assertEqual(Config.CANONICAL_SCHEMAS.bronze, "raw_landing")
        self.assertEqual(Config.CANONICAL_SCHEMAS.gold, "gold")
        self.assertEqual(Config.CANONICAL_SCHEMAS.silver_cleansed, "02_silver_cleansed")
        self.assertEqual(Config.DATABRICKS_DLT_PIPELINE_ID, "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9")

    def test_invalid_canonical_settings_stop_the_load(self):
        for overrides in (
            {"CANONICAL_SCHEMA_BRONZE": "01-bronze"},
            {"CANONICAL_SCHEMA_BRONZE": "123"},
            {"CANONICAL_SCHEMA_GOLD": "Gold"},
            {"CANONICAL_SCHEMA_GOLD": "01_bronze_raw"},
            {"UNITY_CATALOG_SCHEMA": "03_silver_canonical"},
            {"DATABRICKS_DLT_PIPELINE_ID": "pipeline-1", "CANONICAL_EXECUTION": "job"},
            {"CANONICAL_EXECUTION": "inline"},
            # Only the canonical job refreshes the pipeline's snapshot before Task 4.
            {"DATABRICKS_DLT_PIPELINE_ID": "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ConfigurationError):
                Config.load(secrets_manager=self._secrets(overrides))

    def test_the_public_domains_of_masked_text_are_read_and_checked(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.ARDOQ_MASKING_PUBLIC_DOMAINS, ())
        Config.load(
            secrets_manager=self._secrets(
                {"ARDOQ_MASKING_PUBLIC_DOMAINS": "Vendorfake.example, docs.partner.example"}
            )
        )
        self.assertEqual(
            Config.ARDOQ_MASKING_PUBLIC_DOMAINS, ("docs.partner.example", "vendorfake.example")
        )
        self.assertIsNone(Config.ARDOQ_MASKING_PUBLIC_DOMAINS_FAULT)

    def test_public_domains_masking_cannot_use_never_stop_the_load(self):
        # Whether the feature is on is known only when the clients are built,
        # from its flag: with a masking key or without one, the value is
        # reported, without itself, and left out, and why is kept for a run
        # with the feature on to refuse (test_masked_client).
        for key in ({}, {"ARDOQ_MASKING_KEY": "ab" * 32}):
            for value in ("com.au, example", "co.uk"):
                with (
                    self.subTest(key=bool(key), value=value),
                    self.assertLogs("ardoq_sync.engine_settings", "WARNING") as logged,
                ):
                    Config.load(
                        secrets_manager=self._secrets(
                            {**key, "ARDOQ_MASKING_PUBLIC_DOMAINS": value}
                        )
                    )
                self.assertEqual(Config.ARDOQ_MASKING_PUBLIC_DOMAINS, ())
                fault = Config.ARDOQ_MASKING_PUBLIC_DOMAINS_FAULT
                assert fault is not None
                for said in (logged.output[0], fault):
                    self.assertIn("ARDOQ_MASKING_PUBLIC_DOMAINS", said)
                    self.assertNotIn(value.split(",")[0], said)

    def test_the_public_domains_fault_is_logged_without_control_characters(self):
        class Unreadable:
            def get_secret(
                self, key: str, default: Optional[str] = None, required: bool = False
            ) -> Optional[str]:
                raise ConfigurationError(f"{key} could not be read\x1b[2J")

        with self.assertLogs("ardoq_sync.engine_settings", "WARNING") as logged:
            domains, fault = engine_settings._masking_public_domains(Unreadable())
        self.assertEqual(domains, ())
        self.assertIn("ARDOQ_MASKING_PUBLIC_DOMAINS could not be read", logged.output[0])
        self.assertNotIn("\x1b", logged.output[0])
        self.assertEqual(fault, "ARDOQ_MASKING_PUBLIC_DOMAINS could not be read\x1b[2J")

    def test_reference_type_defaults_do_not_abort_the_load(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.ARDOQ_REFERENCE_TYPE_CONTAINS, "Contains")
        self.assertEqual(Config.ARDOQ_REFERENCE_TYPE_CONNECTS, "Connects")

    def test_numeric_reference_types_are_honoured(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "ARDOQ_REFERENCE_TYPE_CONTAINS": "1",
                    "ARDOQ_REFERENCE_TYPE_CONNECTS": "2",
                }
            )
        )
        self.assertEqual(Config.ARDOQ_REFERENCE_TYPE_CONTAINS, 1)

    def test_conforms_to_reference_type_is_optional(self):
        for raw, expected in ((None, None), ("  ", None), ("12", 12), ("ConformsTo", "ConformsTo")):
            with self.subTest(raw=raw):
                overrides = {} if raw is None else {"ARDOQ_REFERENCE_TYPE_CONFORMS_TO": raw}
                Config.load(secrets_manager=self._secrets(overrides))
                self.assertEqual(Config.ARDOQ_REFERENCE_TYPE_CONFORMS_TO, expected)

    def test_a_network_reference_typed_as_a_tree_s_own_reference_is_refused(self):
        # The network model removes its own references when a tree stops
        # stating them, so its types may not be the tree's own (ADR 0060).
        for other, held, given in (
            ("ARDOQ_REFERENCE_TYPE_CONTAINS", "Contains", "Contains"),
            ("ARDOQ_REFERENCE_TYPE_CONNECTS", "7", " 7 "),
            ("ARDOQ_REFERENCE_TYPE_CONFORMS_TO", "ConformsTo", "ConformsTo"),
        ):
            for setting in ("LOCATED_IN", "PEERS_WITH", "GOVERNED_BY"):
                name = f"CLOUD_NETWORK_REFERENCE_TYPE_{setting}"
                with self.subTest(other=other, setting=name):
                    with self.assertRaises(ConfigurationError) as refused:
                        Config.load(secrets_manager=self._secrets({other: held, name: given}))
                    self.assertIn(name, str(refused.exception))
                    self.assertIn(other, str(refused.exception))
        # Nor the type of any other relationship or link the sync writes, nor
        # that of another reference of the model: a tree that owns the one
        # would take the other's references for its own and remove them.
        for other in (
            "AWS_IAM_RESOURCE_REFERENCE_TYPE",
            "GCP_IDENTITY_RESOURCE_REFERENCE_TYPE",
            "CALM_REFERENCE_TYPE_USES",
            "KUBERNETES_CLOUD_REFERENCE_TYPE",
            "TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE",
            "THREAT_INTEL_REFERENCE_TYPE_TARGETS",
            "ARCHITECTURE_RUNTIME_REFERENCE_TYPE",
            "CLOUD_NETWORK_REFERENCE_TYPE_ATTACHED_TO",
        ):
            name = "CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH"
            with self.subTest(other=other):
                with self.assertRaises(ConfigurationError) as refused:
                    Config.load(secrets_manager=self._secrets({other: "77", name: " 77 "}))
                self.assertIn("CLOUD_NETWORK_REFERENCE_TYPE", str(refused.exception))
                self.assertIn(other, str(refused.exception))
                # Two of the others may share a type, as they always could.
                Config.load(secrets_manager=self._secrets({other: "77"}))
        Config.load(
            secrets_manager=self._secrets(
                {"AWS_IAM_RESOURCE_REFERENCE_TYPE": "78", "KUBERNETES_CLOUD_REFERENCE_TYPE": "78"}
            )
        )
        # Unset, the conformance type is no type at all and refuses nothing.
        Config.load(
            secrets_manager=self._secrets({"CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN": "None"})
        )
        self.assertEqual(Config.CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN, "None")

    def test_the_vmware_dependency_reference_type_is_read_and_refuses_nothing_at_load(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.VMWARE_DEPENDENCY_REFERENCE_TYPE, "Depends On")
        Config.load(secrets_manager=self._secrets({"VMWARE_DEPENDENCY_REFERENCE_TYPE": " 31 "}))
        self.assertEqual(Config.VMWARE_DEPENDENCY_REFERENCE_TYPE, 31)
        # The type is the VMware source's own only with the dependencies' flag
        # on (ADR 0064), which the settings do not know: a configuration that
        # gives another reference the same type loads as it did before.
        for other in (
            "CALM_REFERENCE_TYPE_USES",
            "THREAT_INTEL_REFERENCE_TYPE_AFFECTS",
            "ARDOQ_REFERENCE_TYPE_CONFORMS_TO",
            "ARDOQ_REFERENCE_TYPE_CONNECTS",
        ):
            with self.subTest(other=other):
                Config.load(secrets_manager=self._secrets({other: "Depends On"}))
                self.assertEqual(Config.VMWARE_DEPENDENCY_REFERENCE_TYPE, "Depends On")
        # Nor does a network type that is the dependencies' type.
        Config.load(
            secrets_manager=self._secrets({"CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH": "Depends On"})
        )

    def test_reference_patterns_path_is_read(self):
        Config.load(secrets_manager=self._secrets({"REFERENCE_PATTERNS_PATH": "/mnt/patterns"}))
        self.assertEqual(Config.REFERENCE_PATTERNS_PATH, "/mnt/patterns")

    def test_single_environment_is_derived_from_the_base_url(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(list(Config.ARDOQ_ENVIRONMENTS), [4])
        self.assertEqual(Config.ARDOQ_ENVIRONMENTS[4]["url"], "https://ardoq.example.com")

    def test_numbered_environments_are_collected(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "ARDOQ_BASE_URL_1": "https://dev.example.com",
                    "ARDOQ_BASE_URL_4": "https://prod.example.com",
                }
            )
        )
        self.assertEqual(sorted(Config.ARDOQ_ENVIRONMENTS), [1, 4])

    def test_environment_without_a_token_aborts(self):
        with self.assertRaises(ConfigurationError):
            Config.load(
                secrets_manager=self._secrets(
                    {
                        "ARDOQ_BASE_URL_1": "https://dev.example.com",
                        "ARDOQ_API_TOKEN": "",
                    }
                )
            )

    def test_no_environments_aborts(self):
        with self.assertRaises(ConfigurationError):
            Config.load(
                secrets_manager=self._secrets({"ARDOQ_BASE_URL": "", "ARDOQ_API_TOKEN": ""})
            )

    def test_internal_urls_are_rejected(self):
        with self.assertRaises(ConfigurationError):
            Config.load(
                secrets_manager=self._secrets({"ENTRIO_BASE_URL": "http://169.254.169.254"})
            )

    def test_component_types_default_to_the_general_type(self):
        Config.load(secrets_manager=self._secrets())
        self.assertEqual(Config.ARDOQ_FALLBACK_COMPONENT_TYPE_ID, "ct-1")

    def test_state_file_lives_under_the_dbfs_base(self):
        Config.load(secrets_manager=self._secrets())
        self.assertTrue(Config.STATE_FILE.startswith("/dbfs/ardoq"))

    def test_threat_intel_settings_default_safely(self):
        Config.load(secrets_manager=self._secrets({"ARDOQ_REFERENCE_TYPE_CONNECTS": "7"}))
        self.assertIsNone(Config.GTI_API_KEY)
        self.assertEqual(Config.GTI_REQUEST_BUDGET, 300)
        self.assertEqual(Config.SENTINEL_LOOKBACK_DAYS, 90)
        # Unset threat-intel reference types fall back to the configured Connects type.
        self.assertEqual(Config.THREAT_INTEL_REFERENCE_TYPE_AFFECTS, 7)
        self.assertEqual(Config.THREAT_INTEL_REFERENCE_TYPE_TARGETS, 7)

    def test_threat_engine_reference_type_is_numeric_or_off(self):
        for raw, expected in ((None, None), ("12", 12), ("Threatens", None), ("-1", None)):
            with self.subTest(raw=raw):
                overrides = {} if raw is None else {"THREAT_ENGINE_REFERENCE_TYPE": raw}
                Config.load(secrets_manager=self._secrets(overrides))
                self.assertEqual(Config.THREAT_ENGINE_REFERENCE_TYPE, expected)

    def test_threat_intel_settings_are_read_from_apim(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "GTI_API_KEY": "gti-key",
                    "GTI_THREAT_PROFILE_ID": "profile-1",
                    "GTI_REQUEST_BUDGET": "50",
                    "SENTINEL_LOG_ANALYTICS_WORKSPACE_ID": "11111111-2222-3333-4444-555555555555",
                    "SENTINEL_LOOKBACK_DAYS": "30",
                    "THREAT_INTEL_REFERENCE_TYPE_AFFECTS": "Affects",
                }
            )
        )
        self.assertEqual(Config.GTI_API_KEY, "gti-key")
        self.assertEqual(Config.GTI_REQUEST_BUDGET, 50)
        self.assertEqual(Config.SENTINEL_LOOKBACK_DAYS, 30)
        self.assertEqual(Config.THREAT_INTEL_REFERENCE_TYPE_AFFECTS, "Affects")

    def test_out_of_range_or_non_numeric_threat_intel_settings_abort(self):
        for key, value in (
            ("GTI_REQUEST_BUDGET", "0"),
            ("GTI_REQUEST_BUDGET", "lots"),
            ("SENTINEL_LOOKBACK_DAYS", "99999"),
        ):
            with self.subTest(key=key, value=value):
                with self.assertRaisesRegex(ConfigurationError, key):
                    Config.load(secrets_manager=self._secrets({key: value}))

    def test_cribl_forwarding_is_off_until_configured(self):
        Config.load(secrets_manager=self._secrets())
        self.assertIsNone(Config.CRIBL_INGEST_URL)
        self.assertEqual(Config.CRIBL_LOG_LEVEL, logging.INFO)

    def test_cribl_settings_are_validated(self):
        Config.load(
            secrets_manager=self._secrets(
                {
                    "CRIBL_INGEST_URL": "https://cribl.example.com:10080",
                    "CRIBL_AUTH_TOKEN": "tok",
                    "CRIBL_LOG_LEVEL": "warning",
                }
            )
        )
        self.assertEqual(Config.CRIBL_LOG_LEVEL, logging.WARNING)
        for key, value in (
            ("CRIBL_INGEST_URL", "http://cribl.example.com"),
            ("CRIBL_LOG_LEVEL", "VERBOSE"),
        ):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ConfigurationError, key):
                    Config.load(secrets_manager=self._secrets({key: value}))

    def _secrets_failing_on(self, failing_key: str, overrides: Optional[Dict[str, str]] = None):
        """Secrets whose lookup of ``failing_key`` fails as APIM throttling would."""
        secrets = self._secrets(overrides)
        lookup = secrets.get_secret.side_effect

        def get_secret(key: str, default: Optional[str] = None, **kwargs: Any):
            if key == failing_key:
                raise APIError("APIM lookup failed. See logs for details.")
            return lookup(key, default, **kwargs)

        secrets.get_secret.side_effect = get_secret
        return secrets

    def test_a_failed_production_lookup_does_not_promote_a_lower_environment(self):
        # Without ARDOQ_BASE_URL_4, UAT would become the authoritative environment.
        secrets = self._secrets_failing_on(
            "ARDOQ_BASE_URL_4",
            {
                "ARDOQ_BASE_URL_3": "https://uat.example.com",
                "ARDOQ_BASE_URL_4": "https://prod.example.com",
            },
        )
        with self.assertRaises(APIError):
            Config.load(secrets_manager=secrets)

    def test_a_failed_signing_key_lookup_does_not_leave_evidence_unsigned(self):
        with self.assertRaises(APIError):
            Config.load(
                secrets_manager=self._secrets_failing_on(
                    "HMAC_SALT_KEY", {"HMAC_SALT_KEY": "signing-key"}
                )
            )

    def test_get_before_load_is_refused(self):
        Config.bind(replace(Config.current(), secrets=None))
        with self.assertRaises(ConfigurationError):
            Config.current().get("ANY_KEY")

    def test_provider_description_never_exposes_secrets(self):
        Config.load(secrets_manager=self._secrets())
        described = Config.current().describe_provider()
        self.assertIn("provider", described)
        self.assertNotIn("token", json.dumps(described).lower())


class TestIriusRiskProjects(unittest.TestCase):
    def test_comma_separated_reference_ids_are_parsed_and_deduplicated(self):
        from ardoq_sync.setting_parsers import parse_reference_ids

        self.assertEqual(
            parse_reference_ids(" badger-app, payments:v2 ,badger-app,", "KEY"),
            ["badger-app", "payments:v2"],
        )
        self.assertEqual(parse_reference_ids(None, "KEY"), [])

    def test_invalid_reference_ids_stop_the_run(self):
        from ardoq_sync.setting_parsers import parse_reference_ids

        for raw in ("badger app", "../etc", ",".join(f"p{i}" for i in range(201))):
            with self.subTest(raw=raw[:20]), self.assertRaises(ConfigurationError):
                parse_reference_ids(raw, "IRIUSRISK_PROJECTS")


class TestScheduleOwner(unittest.TestCase):
    def _secrets(self, value: Optional[str]):
        secrets = MagicMock(spec=SecretsManager)
        secrets.get_secret.return_value = value
        return secrets

    def test_defaults_to_continuous_and_normalises(self):
        self.assertEqual(load_schedule_owner(self._secrets(None)), "continuous")
        self.assertEqual(load_schedule_owner(self._secrets(" Databricks ")), "databricks")

    def test_rejects_unknown_owners(self):
        with self.assertRaises(ConfigurationError):
            load_schedule_owner(self._secrets("cron"))

    def test_an_unreadable_owner_is_never_read_as_continuous(self):
        # "continuous" here would start a sync beside the Databricks job's lock.
        secrets = MagicMock(spec=SecretsManager)
        secrets.get_secret.side_effect = APIError("APIM lookup failed.")
        with self.assertRaises(APIError):
            load_schedule_owner(secrets)


if __name__ == "__main__":
    unittest.main()


class TestTheSandboxPutsConfigBack(unittest.TestCase):
    def test_what_a_test_sets_adds_or_loads_is_gone_after_it(self) -> None:
        class Probe(ConfigSandbox):
            def runTest(self) -> None:
                Config.TYPE_REGISTRY = {"x": "y"}
                Config.bind(replace(Config.current(), secrets=cast(Any, object())))

        before = Config.current()
        result = Probe().run()
        assert result is not None
        self.assertTrue(result.wasSuccessful())
        self.assertIs(Config.current(), before)
