"""The classification of what is sensitive (ADR 0061): every published attribute,
every source's component names and every column of a published view is
classified, so a new one cannot reach a masked environment unseen."""

import importlib
import json
import pkgutil
import re
import unittest
from importlib import resources
from typing import Any, Dict, Set

import ardoq_sync
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_TYPE_REGISTRY
from ardoq_sync.masking.classification import (
    CLASSIFICATION_FILE,
    Classification,
    load_classification,
    parse_classification,
)
from ardoq_sync.masking.names import PLACEHOLDER_WORDS, is_placeholder
from ardoq_sync.masking.pseudonyms import (
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
    KINDS,
    Pseudonymizer,
)
from ardoq_sync.store import evidence_views, read_model_tables
from ardoq_sync.store.uc_semantics import Semantics
from ardoq_sync.sync.mapper import MAPPER_FIELDS
from ardoq_sync.utils.exceptions import ConfigurationError

_DEPTH = re.compile(r"_[0-9]+$")
# The names the connectors, their catalogues and the canonical model give the
# word they write where a value is missing.
_NO_VALUE = re.compile(
    r"^(NOT_REPORTED|NOT_SET|NOT_APPLICABLE|NOT_KNOWN|UNKNOWN|NOTHING|NO_FINDINGS|[A-Z_]*NONE)$"
)
# Constants of such a name that say something: a trust policy that names no
# principal, a user with no console access. Each is a value of its field.
_STATEMENTS = frozenset({"No principal", "No console access"})


def words_for_no_value() -> Dict[str, Set[str]]:
    """Each value of a constant named as a word for a missing value, with the
    constants that hold it, in every module of the package."""
    found: Dict[str, Set[str]] = {}
    for module_info in pkgutil.walk_packages(ardoq_sync.__path__, "ardoq_sync."):
        try:
            module = importlib.import_module(module_info.name)
        except ImportError:
            continue
        for name, value in vars(module).items():
            if isinstance(value, str) and _NO_VALUE.fullmatch(name):
                found.setdefault(value, set()).add(f"{module_info.name}.{name}")
    return found


def shipped() -> Dict[str, Any]:
    text = resources.files("ardoq_sync.masking").joinpath(CLASSIFICATION_FILE).read_text("utf-8")
    document: Dict[str, Any] = json.loads(text)
    return document


def published_view_columns() -> Dict[str, Set[str]]:
    """Every column of every view and table the platform describes, by column:
    the semantics its modules declare, and the ones the read model and the
    evidence views build."""
    columns: Dict[str, Set[str]] = {}

    def add(name: str, semantics: Semantics) -> None:
        for column, _ in semantics.columns:
            columns.setdefault(column, set()).add(name)

    for module_info in pkgutil.walk_packages(ardoq_sync.__path__, "ardoq_sync."):
        try:
            module = importlib.import_module(module_info.name)
        except ImportError:
            # A module of an optional extra that is not installed declares no view.
            continue
        for name, value in vars(module).items():
            if isinstance(value, Semantics):
                add(name, value)
            elif isinstance(value, dict):
                for key, item in value.items():  # pyright: ignore[reportUnknownVariableType]
                    if isinstance(item, Semantics):
                        add(str(key), item)  # pyright: ignore[reportUnknownArgumentType]
    for table in read_model_tables.TABLES:
        add(table, read_model_tables.view_semantics(table))
    for view in evidence_views.EVIDENCE_VIEWS:
        add(view.name, view.semantics())
    return columns


class CompletenessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.known = load_classification()

    def test_every_attribute_of_the_default_registry_is_classified(self) -> None:
        unclassified = sorted(
            attribute
            for attribute in DEFAULT_ATTRIBUTE_REGISTRY
            if self.known.attribute_kind(attribute) == KIND_UNCLASSIFIED
        )
        self.assertEqual(
            unclassified,
            [],
            "add each to attributes.sensitive (with its kind) or attributes.plain in "
            f"src/ardoq_sync/masking/{CLASSIFICATION_FILE}",
        )

    def test_the_file_classifies_no_attribute_the_registry_lacks(self) -> None:
        self.assertEqual(sorted(set(self.known.attributes) - set(DEFAULT_ATTRIBUTE_REGISTRY)), [])

    def test_every_field_the_default_registry_writes_has_a_kind(self) -> None:
        kinds = self.known.field_kinds(DEFAULT_ATTRIBUTE_REGISTRY)
        for target in {*DEFAULT_ATTRIBUTE_REGISTRY.values(), *MAPPER_FIELDS}:
            with self.subTest(field=target):
                self.assertIn(kinds.get(target), KINDS - {KIND_UNCLASSIFIED})

    def test_every_source_of_the_default_type_registry_is_listed(self) -> None:
        sources = sorted(self.known.sources, key=len, reverse=True)
        for key in DEFAULT_TYPE_REGISTRY:
            with self.subTest(key=key):
                source = next((s for s in sources if key.startswith(f"{s}_")), None)
                self.assertIsNotNone(
                    source, f"list the source of {key} under component_names.sources"
                )
                resource_type = _DEPTH.sub("", key[len(str(source)) + 1 :])
                if resource_type.isdigit():
                    resource_type = ""
                self.assertIn(
                    self.known.name_kind(str(source), resource_type), KINDS - {KIND_UNCLASSIFIED}
                )

    def test_a_source_or_type_that_is_not_listed_is_masked(self) -> None:
        self.assertNotEqual(self.known.name_kind("A source nobody listed", "Thing"), KIND_PLAIN)
        self.assertFalse(self.known.names_source("A source nobody listed"))
        self.assertNotEqual(self.known.name_kind("Azure", "a type nobody listed"), KIND_PLAIN)
        self.assertEqual(self.known.name_kind("Azure", "Region"), KIND_PLAIN)

    def test_the_names_sent_exactly_as_they_are_written_are_these_and_no_other(self) -> None:
        # A plain name is sent to a masked environment as it is, with whatever
        # is written into it; a name a reader needs is text, which is searched.
        # So a name becomes plain here, by a decision, and nowhere else.
        names = shipped()["component_names"]
        plain = {
            (source, resource_type)
            for source, entry in names["sources"].items()
            for resource_type, kind in entry.get("types", {}).items()
            if kind == KIND_PLAIN
        }
        self.assertEqual(
            plain,
            {
                ("AWS", "InternetBoundary"),
                ("Azure", "InternetBoundary"),
                ("Azure", "Region"),
                ("GCP", "GCPLocation"),
                ("GCP", "InternetBoundary"),
                ("OCI", "InternetBoundary"),
            },
        )
        defaults = {names["default"], *(entry["default"] for entry in names["sources"].values())}
        self.assertNotIn(KIND_PLAIN, defaults)
        for source, resource_type in sorted(plain):
            self.assertEqual(self.known.name_kind(source, resource_type), KIND_PLAIN)
        self.assertEqual(self.known.name_kind("ServiceNow", "BusinessApplication"), KIND_TEXT)

    def test_every_column_of_a_published_view_is_classified(self) -> None:
        unclassified = {
            column: sorted(views)
            for column, views in sorted(published_view_columns().items())
            if self.known.column_kind(column) == KIND_UNCLASSIFIED
        }
        self.assertEqual(
            unclassified,
            {},
            "add each to view_columns.sensitive (with its kind) or view_columns.plain in "
            f"src/ardoq_sync/masking/{CLASSIFICATION_FILE}",
        )

    def test_the_approved_kinds_of_value_are_sensitive(self) -> None:
        expected = {
            "Risk Owner": "name",
            "entra_owners": "name_list",
            "runs_as_identity": "name",
            "gcp_service_account": "email",
            "entra_home_tenant": "id",
            "ip_address": "ip",
            "fqdn": "name",
            "cmdb_ci_name": "name",
            "tbm_actual_cost": "cost",
            "license_cost": "cost",
            "business_description": "text",
        }
        for attribute, kind in expected.items():
            self.assertEqual(self.known.attribute_kind(attribute), kind, attribute)
        self.assertEqual(self.known.mapper_fields["Survey_Owner_Email"], "email")
        for column, kind in (("name", "name"), ("owner_email", "email"), ("actual_cost", "cost")):
            self.assertEqual(self.known.column_kind(column), kind, column)

    def test_every_word_a_source_writes_for_no_value_is_a_placeholder(self) -> None:
        # Masking keeps them, and never takes one for a name of its tree: the
        # list is the words the code writes, and none it does not.
        found = words_for_no_value()
        words = {value for value in found if value not in _STATEMENTS}
        self.assertEqual(
            sorted(value for value in words if not is_placeholder(value)),
            [],
            "add each to PLACEHOLDERS in src/ardoq_sync/masking/names.py if a source "
            "writes it for a missing value; if none does, give the constant another name",
        )
        self.assertEqual({value.lower() for value in words}, set(PLACEHOLDER_WORDS))
        self.assertLessEqual(_STATEMENTS, set(found))

    def test_the_names_a_node_holds_leave_out_a_word_for_no_value(self) -> None:
        fields = {
            "runtime_resource_name": "Not reported",
            "sample_instances": "web-01; None, db-01",
            "openshift_platform": {
                "infrastructure_name": "shop-x7k2p",
                "rosa_cluster_name": "unknown",
                "rosa_cluster_manager_id": "Not set",
            },
        }
        held = self.known.names_held(fields, Pseudonymizer(bytes(32)))
        self.assertEqual(
            sorted(held), [("db-01", "name"), ("shop-x7k2p", "name"), ("web-01", "name")]
        )

    def test_a_field_two_attributes_share_is_as_sensitive_as_either(self) -> None:
        kinds = self.known.field_kinds(
            {"location": "Shared", "fqdn": "Shared", "mine": "Mine", "vendor": "Mine"}
        )
        self.assertEqual(kinds["Shared"], "name")
        self.assertEqual(kinds["Mine"], KIND_UNCLASSIFIED)
        self.assertEqual(
            self.known.field_kinds({"vendor": "V", "mine": "V"})["V"], KIND_UNCLASSIFIED
        )


class ParsingTest(unittest.TestCase):
    def broken(self, change: Any) -> None:
        document = shipped()
        change(document)
        with self.assertRaises(ConfigurationError):
            parse_classification(document)

    def test_the_shipped_file_parses(self) -> None:
        self.assertIsInstance(parse_classification(shipped()), Classification)

    def test_a_file_that_is_not_as_documented_is_refused(self) -> None:
        def unknown_kind(document: Dict[str, Any]) -> None:
            document["attributes"]["sensitive"]["fqdn"] = "secret"

        def plain_among_the_sensitive(document: Dict[str, Any]) -> None:
            document["attributes"]["sensitive"]["fqdn"] = "plain"

        def listed_twice(document: Dict[str, Any]) -> None:
            document["attributes"]["plain"].append("fqdn")

        def unmasked_default(document: Dict[str, Any]) -> None:
            document["component_names"]["default"] = "plain"

        def source_without_default(document: Dict[str, Any]) -> None:
            document["component_names"]["sources"]["Azure"] = {"types": {}}

        def types_not_an_object(document: Dict[str, Any]) -> None:
            document["component_names"]["sources"]["Azure"]["types"] = []

        def source_not_an_object(document: Dict[str, Any]) -> None:
            document["component_names"]["sources"]["Azure"] = "name"

        def unclassified_is_no_kind(document: Dict[str, Any]) -> None:
            document["mapper_fields"]["Survey_Owner_Email"] = "unclassified"

        def no_view_columns(document: Dict[str, Any]) -> None:
            del document["view_columns"]

        def columns_without_plain(document: Dict[str, Any]) -> None:
            document["view_columns"] = {"sensitive": {}}

        def no_sources(document: Dict[str, Any]) -> None:
            document["component_names"] = {"default": "name"}

        def no_names(document: Dict[str, Any]) -> None:
            del document["component_names"]

        def view_column_no_view_masks(document: Dict[str, Any]) -> None:
            # A view masks its columns in SQL, which has no function for a URL.
            document["view_columns"]["sensitive"]["software"] = "url_list"

        for change in (
            unknown_kind,
            plain_among_the_sensitive,
            listed_twice,
            unmasked_default,
            source_without_default,
            types_not_an_object,
            source_not_an_object,
            unclassified_is_no_kind,
            no_view_columns,
            columns_without_plain,
            no_sources,
            no_names,
            view_column_no_view_masks,
        ):
            with self.subTest(change=change.__name__):
                self.broken(change)
        with self.assertRaises(ConfigurationError):
            parse_classification([])


if __name__ == "__main__":
    unittest.main()
