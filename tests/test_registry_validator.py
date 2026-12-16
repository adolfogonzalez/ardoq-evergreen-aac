import unittest
from typing import Any, Tuple

from ardoq_sync.models import CALM_UNIQUE_ID_FIELD
from ardoq_sync.registries import RegistryManager
from ardoq_sync.utils.exceptions import ValidationError
from ardoq_sync.utils.registry_validator import RegistryValidationError, RegistryValidator


class TestRegistryValidator(unittest.TestCase):
    def test_accepts_a_well_formed_registry(self):
        RegistryValidator.validate("ATTRIBUTE_REGISTRY", {"sys_id": "ServiceNow_SysID"})

    def test_empty_registry_is_valid(self):
        RegistryValidator.validate("TYPE_REGISTRY", {})

    def test_non_dict_payloads_are_rejected(self) -> None:
        invalid: Tuple[Any, ...] = ([], "string", 42, None)
        for payload in invalid:
            with self.assertRaises(RegistryValidationError):
                RegistryValidator.validate("TYPE_REGISTRY", payload)

    def test_non_string_keys_are_rejected(self):
        with self.assertRaises(RegistryValidationError):
            RegistryValidator.validate("TYPE_REGISTRY", {1: "value"})

    def test_string_valued_registries_reject_nested_values(self):
        for name in ("TYPE_REGISTRY", "ATTRIBUTE_REGISTRY", "THREAT_REGISTRY"):
            with self.assertRaises(RegistryValidationError):
                RegistryValidator.validate(name, {"key": {"nested": "object"}})

    def test_the_default_registry_publishes_the_calm_unique_id(self) -> None:
        defaults = RegistryManager.DEFAULT_ATTRIBUTE_REGISTRY
        self.assertEqual(defaults[CALM_UNIQUE_ID_FIELD], "CALM_Unique_ID")
        RegistryValidator.validate("ATTRIBUTE_REGISTRY", defaults)

    def test_error_is_a_validation_error(self):
        # Callers catch the shared SecurityError/ValidationError hierarchy.
        with self.assertRaises(ValidationError):
            RegistryValidator.validate("TYPE_REGISTRY", [])


SURVIVORSHIP = "CANONICAL_SURVIVORSHIP_REGISTRY"
MATCH = "CANONICAL_MATCH_REGISTRY"


class TestCanonicalRegistries(unittest.TestCase):
    def test_accepts_precedence_lists_of_known_sources(self):
        RegistryValidator.validate(
            SURVIVORSHIP,
            {
                "canonical_name": ["Entrio", "ArchitectureAsCode"],
                "exploitation_state": ["GTI", "Sentinel"],
            },
        )

    def test_rejects_malformed_precedence(self) -> None:
        invalid: Tuple[Any, ...] = (
            {"colour": ["Azure"]},
            {"owner_email": "Azure"},
            {"owner_email": []},
            {"owner_email": ["Azure"] + ["AWS"] * 32},
            {"owner_email": ["Azure", "Azure"]},
            {"owner_email": ["Trello"]},
            {"owner_email": [1]},
        )
        for registry in invalid:
            with self.subTest(registry=registry), self.assertRaises(RegistryValidationError):
                RegistryValidator.validate(SURVIVORSHIP, registry)

    def test_accepts_complete_and_partial_match_rules(self):
        RegistryValidator.validate(
            MATCH,
            {
                "EXACT_NATURAL_KEY": {"priority": 1, "enabled": True},
                "FUZZY_NAME_REGION": {"priority": 5, "enabled": False},
                "SINGLETON": {"priority": 6, "enabled": True},
            },
        )
        RegistryValidator.validate(MATCH, {"FUZZY_NAME_REGION": {"enabled": True}})

    def test_rejects_malformed_match_rules(self) -> None:
        invalid: Tuple[Any, ...] = (
            {"FUZZY_EVERYTHING": {"priority": 1}},
            {"EXACT_CPE": "on"},
            {"EXACT_CPE": {"priority": 0}},
            {"EXACT_CPE": {"priority": 101}},
            {"EXACT_CPE": {"priority": True}},
            {"EXACT_CPE": {"enabled": "yes"}},
            {"EXACT_CPE": {"weight": 3}},
            {"SINGLETON": {"enabled": False}},
            {
                "EXACT_CPE": {"priority": 2, "enabled": True},
                "EXACT_NATURAL_KEY": {"priority": 2, "enabled": True},
            },
            {
                "EXACT_CPE": {"priority": 7, "enabled": True},
                "SINGLETON": {"priority": 6, "enabled": True},
            },
        )
        for registry in invalid:
            with self.subTest(registry=registry), self.assertRaises(RegistryValidationError):
                RegistryValidator.validate(MATCH, registry)

    def test_a_disabled_rule_may_share_a_priority(self):
        RegistryValidator.validate(
            MATCH,
            {
                "EXACT_CPE": {"priority": 2, "enabled": False},
                "EXACT_NATURAL_KEY": {"priority": 2, "enabled": True},
            },
        )


if __name__ == "__main__":
    unittest.main()
