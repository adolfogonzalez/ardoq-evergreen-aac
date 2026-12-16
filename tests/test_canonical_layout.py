"""Names and vocabulary of the canonical data model."""

import unittest

from ardoq_sync.canonical.layout import (
    SOURCE_TABLE_TOKENS,
    THREAT_INTEL_PROVIDERS,
    CanonicalSchemas,
    source_token,
    validate_object_name,
)
from ardoq_sync.connectors.github import SOURCE_NAME as GITHUB_SOURCE
from ardoq_sync.connectors.iriusrisk import LIBRARY_SOURCE_NAME
from ardoq_sync.connectors.iriusrisk import SOURCE_NAME as IRIUSRISK_SOURCE
from ardoq_sync.intel.models import PROVIDER_GTI, PROVIDER_SENTINEL
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.utils.exceptions import ConfigurationError, ValidationError


class TestObjectNames(unittest.TestCase):
    def test_medallion_names_with_a_leading_digit_are_accepted(self):
        for name in ("01_bronze_raw", "02b_silver_identity", "arch", "_private", "a" * 255):
            with self.subTest(name=name):
                self.assertEqual(validate_object_name(name, "schema"), name)

    def test_unsafe_or_numeric_names_are_refused(self):
        for name in ("", "123", "Bronze", "a-b", "a.b", "a b", "a`b", "a" * 256, None, 7):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                validate_object_name(name, "schema")


class TestCanonicalSchemas(unittest.TestCase):
    def test_defaults_are_the_five_medallion_schemas(self):
        self.assertEqual(
            (
                CanonicalSchemas().bronze,
                CanonicalSchemas().silver_cleansed,
                CanonicalSchemas().silver_identity,
                CanonicalSchemas().silver_canonical,
                CanonicalSchemas().gold,
            ),
            (
                "01_bronze_raw",
                "02_silver_cleansed",
                "02b_silver_identity",
                "03_silver_canonical",
                "04_gold_architecture",
            ),
        )

    def test_layers_never_share_a_schema_with_each_other_or_the_publishers(self):
        with self.assertRaisesRegex(ConfigurationError, "different names"):
            CanonicalSchemas(gold="01_bronze_raw").validated()
        with self.assertRaisesRegex(ConfigurationError, "UNITY_CATALOG_SCHEMA"):
            CanonicalSchemas().validated("02_silver_cleansed")
        self.assertEqual(CanonicalSchemas().validated("inventory"), CanonicalSchemas())


class TestSourceAllowlist(unittest.TestCase):
    def test_each_token_is_the_stores_name_for_the_source(self):
        for source, token in SOURCE_TABLE_TOKENS.items():
            with self.subTest(source=source):
                self.assertEqual(token, DatabricksStore.safe_name(source))
                self.assertEqual(validate_object_name(f"{token}_raw", "table"), f"{token}_raw")

    def test_the_connectors_named_sources_are_accepted(self):
        for source in (GITHUB_SOURCE, IRIUSRISK_SOURCE, LIBRARY_SOURCE_NAME):
            with self.subTest(source=source):
                self.assertIn(source, SOURCE_TABLE_TOKENS)
        self.assertEqual(THREAT_INTEL_PROVIDERS, (PROVIDER_GTI, PROVIDER_SENTINEL))

    def test_any_other_source_is_refused(self):
        for source in ("Trello", "azure", "Azure_tree", "../azure"):
            with self.subTest(source=source), self.assertRaises(ValidationError):
                source_token(source)


if __name__ == "__main__":
    unittest.main()
