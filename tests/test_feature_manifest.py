"""The feature rows (ADR 0066): the rows are consistent, a row that leaves out
what it must say or contradicts another is refused, the lists built from the
rows say what the rows say, and the bootstrap's copy of the product names,
which it keeps because it runs without the package (ADR 0013), is the rows'."""

import dataclasses
import importlib
import json
import subprocess
import sys
import unittest
from typing import Any, Dict, Tuple
from unittest.mock import MagicMock

from _testsupport import FakeFlags, every_gated_flag_on
from test_bootstrap_platform import bootstrap

from ardoq_sync import feature_manifest
from ardoq_sync.architecture.ardoq_blueprint import field_sources
from ardoq_sync.connectors.aws import AWSConnector
from ardoq_sync.connectors.oci import OCIConnector
from ardoq_sync.default_registries import DEFAULT_ATTRIBUTE_REGISTRY, DEFAULT_TYPE_REGISTRY
from ardoq_sync.feature_manifest import (
    FEATURES,
    FEATURES_BY_FLAG,
    FLAG_NEEDS,
    GATED_DEFAULTS,
    GATED_TYPE_DEFAULTS,
    PRODUCT_FLAGS,
    PRODUCT_NAME,
    PRODUCTS,
    Feature,
    FeatureManifestError,
    decided_or_read,
    in_effect,
    product_needs,
    read_order,
    validate,
)
from ardoq_sync.utils import flag_keys

fields_script = importlib.import_module("_bootstrap_fields")

FLAG = "feature.sample.enabled"
OTHER = "feature.other.enabled"
THIRD = "feature.third.enabled"
ATTRIBUTE, SECOND_ATTRIBUTE = tuple(DEFAULT_ATTRIBUTE_REGISTRY)[:2]
TYPE_KEY = next(iter(DEFAULT_TYPE_REGISTRY))
ROW = Feature(FLAG, product="sample", attributes=(ATTRIBUTE,))


def changed(feature: Feature, **values: Any) -> Feature:
    described: Dict[str, Any] = {**dataclasses.asdict(feature), **values}
    return Feature(**described)


class TestValidation(unittest.TestCase):
    def refused(self, pattern: str, *features: Feature) -> None:
        with self.assertRaisesRegex(FeatureManifestError, pattern):
            validate(features)

    def test_the_shipped_rows_are_consistent(self) -> None:
        validate(FEATURES)
        self.assertTrue(FEATURES)

    def test_a_row_of_each_shape_is_accepted(self) -> None:
        validate(
            (
                ROW,
                Feature(OTHER, needs=FLAG, product="other"),
                Feature("connector.third.enabled", types=(TYPE_KEY,)),
                Feature("feature.fourth.enabled", attributes=(ATTRIBUTE, SECOND_ATTRIBUTE)),
                Feature(
                    "feature.fifth.enabled", needs="connector.none_of_the_rows.enabled", product="p"
                ),
                Feature("feature.sixth.enabled", product="p" * 64),
            )
        )

    def test_a_flag_is_a_flag_key(self) -> None:
        for flag in ("sample", "feature.sample", "Feature.sample.enabled", "flag.sample.enabled"):
            with self.subTest(flag=flag):
                self.refused("is not a flag key", changed(ROW, flag=flag))

    def test_a_product_is_a_name_a_deployment_can_write(self) -> None:
        for product in ("Sample", "sam ple", "9", "s-ample", "p" * 65):
            with self.subTest(product=product):
                self.refused("is not a product name", changed(ROW, product=product))

    def test_a_row_says_something(self) -> None:
        self.refused("the row says nothing", Feature(FLAG))
        self.refused("the row says nothing", Feature(FLAG, needs=OTHER))
        for row in (
            Feature(FLAG, product="sample"),
            Feature(FLAG, attributes=(ATTRIBUTE,)),
            Feature(FLAG, types=(TYPE_KEY,)),
        ):
            with self.subTest(row=row):
                validate((row,))

    def test_a_feature_needs_another_flag_that_needs_none(self) -> None:
        self.refused("needs a flag other than its own", changed(ROW, needs=FLAG))
        self.refused("needs a flag other than its own", changed(ROW, needs="other"))
        third = Feature("feature.third.enabled", needs=OTHER, product="third")
        self.refused(
            "needs feature.other.enabled, which needs a flag itself",
            ROW,
            Feature(OTHER, needs=FLAG, product="other"),
            third,
        )

    def test_attributes_and_types_are_known_and_named_once(self) -> None:
        for values, what in (
            ({"attributes": ("no_such_attribute",)}, "attribute"),
            ({"attributes": (ATTRIBUTE, ATTRIBUTE)}, "attribute"),
            ({"types": ("No_Such_Key",)}, "type registry key"),
            ({"types": (TYPE_KEY, TYPE_KEY)}, "type registry key"),
        ):
            with self.subTest(values=values):
                self.refused(f"each {what} is a known one, named once", changed(ROW, **values))
        self.refused("unknown: no_such_attribute", changed(ROW, attributes=("no_such_attribute",)))

    def test_flags_and_products_are_each_in_one_row(self) -> None:
        self.refused(
            "Feature flag described more than once: " + FLAG, ROW, changed(ROW, product="b")
        )
        self.refused("Product described more than once: sample", ROW, changed(ROW, flag=OTHER))
        # A feature without a product is no repeat of another without one.
        validate((Feature(FLAG, attributes=(ATTRIBUTE,)), Feature(OTHER, attributes=(ATTRIBUTE,))))

    def test_a_source_is_brought_by_one_product(self) -> None:
        validate((changed(ROW, sources=("One", "Two")), Feature(OTHER, product="other")))
        self.refused(
            f"Feature {FLAG} names sources and no product that brings them.",
            Feature(FLAG, attributes=(ATTRIBUTE,), sources=("One",)),
        )
        self.refused(
            "Source a product brings described more than once: One",
            changed(ROW, sources=("One",)),
            Feature(OTHER, product="other", sources=("Two", "One")),
        )
        self.refused(
            "Source a product brings described more than once: One",
            changed(ROW, sources=("One", "One")),
        )


class TestCarriers(unittest.TestCase):
    def refused(self, message: str, *features: Feature) -> None:
        with self.assertRaises(FeatureManifestError) as raised:
            validate(features)
        self.assertEqual(str(raised.exception), message)

    def test_a_carrier_follows_a_product_and_names_known_attributes(self) -> None:
        validate((changed(ROW, carriers=(("One", (ATTRIBUTE,)),)),))
        self.refused(
            f"Feature {FLAG} names carriers and no product they follow.",
            Feature(FLAG, attributes=(ATTRIBUTE,), carriers=(("One", (ATTRIBUTE,)),)),
        )
        self.refused(
            f"Feature {FLAG}: each carried attribute is a known one, named once; unknown: nope.",
            changed(ROW, carriers=(("One", ("nope",)),)),
        )

    def test_the_carriers_are_aws_and_oci_for_a_location_with_placement(self) -> None:
        self.assertEqual(
            feature_manifest.GATED_CARRIERS,
            tuple(
                (
                    flag_keys.FF_FEATURE_SITE_ROTATION_ATTESTATION,
                    "rotation",
                    source,
                    ("location",),
                )
                for source in ("AWS", "OCI")
            ),
        )

    def test_every_carrier_is_a_source_the_blueprint_names_for_the_field(self) -> None:
        carried = field_sources()
        for _, product, source, attributes in feature_manifest.GATED_CARRIERS:
            self.assertIn(product, feature_manifest.PRODUCTS)
            for attribute in attributes:
                with self.subTest(source=source, attribute=attribute):
                    sources = carried[DEFAULT_ATTRIBUTE_REGISTRY[attribute]]
                    self.assertIn(source, sources)
                    # Another source states it always, or the attribute's own
                    # row of the feature would do.
                    self.assertGreater(len(sources), 1)

    def test_a_carrier_s_connector_reads_placement_by_the_flag_of_its_row(self) -> None:
        # The row decides what the sync owns and the connector decides what it
        # states; the two agree only while both ask the same flag.
        connectors = {"AWS": AWSConnector, "OCI": OCIConnector}
        for flag, _, source, _ in feature_manifest.GATED_CARRIERS:
            with self.subTest(source=source):
                asked = FakeFlags(**{flag: True})
                reader = connectors[source](MagicMock(), "eu-west-1", flags=asked)
                self.assertTrue(reader.placement_on())
                self.assertEqual(asked.calls, [flag])
                others = {name: True for name in every_gated_flag_on() if name != flag}
                unread = connectors[source](MagicMock(), "eu-west-1", flags=FakeFlags(**others))
                self.assertFalse(unread.placement_on())


class TestDerivedLists(unittest.TestCase):
    def test_every_flag_is_a_named_flag_of_the_package(self) -> None:
        named = {
            value
            for name, value in vars(flag_keys).items()
            if name.startswith("FF_") and isinstance(value, str)
        }
        self.assertTrue(named)
        used = {f.flag for f in FEATURES} | {f.needs for f in FEATURES if f.needs}
        self.assertEqual(sorted(used - named), [])

    def test_the_needs_are_the_rows(self) -> None:
        self.assertTrue(FLAG_NEEDS)
        self.assertEqual(dict(FLAG_NEEDS), {f.flag: f.needs for f in FEATURES if f.needs})
        for flag, needed in FLAG_NEEDS.items():
            self.assertNotEqual(flag, needed)
            self.assertNotIn(needed, FLAG_NEEDS)

    def test_the_gated_defaults_are_the_rows_that_write_attributes(self) -> None:
        self.assertTrue(GATED_DEFAULTS)
        self.assertEqual(
            sorted(GATED_DEFAULTS), sorted((f.flag, f.attributes) for f in FEATURES if f.attributes)
        )
        for flag, attributes in GATED_DEFAULTS:
            self.assertTrue(attributes, flag)
        self.assertTrue(GATED_TYPE_DEFAULTS)
        self.assertEqual(
            list(GATED_TYPE_DEFAULTS), [(f.flag, f.types) for f in FEATURES if f.types]
        )
        without = [f.flag for f in FEATURES if not f.attributes]
        self.assertTrue(without)
        self.assertFalse({flag for flag, _ in GATED_DEFAULTS} & set(without))

    def test_the_products_are_the_rows_that_name_one_in_the_rows_order(self) -> None:
        self.assertTrue(PRODUCTS)
        self.assertEqual(list(PRODUCTS), [f.product for f in FEATURES if f.product])
        self.assertEqual(
            sorted(PRODUCT_FLAGS), sorted((f.product, f.flag) for f in FEATURES if f.product)
        )
        self.assertLess(len(PRODUCTS), len(FEATURES))
        for product in PRODUCTS:
            self.assertRegex(product, PRODUCT_NAME)

    def test_the_flags_are_read_in_the_order_they_always_were(self) -> None:
        # Which flag is read first is what a run asks its flag service, and the
        # flag its log names when the service cannot answer: the lists keep the
        # order they had before the rows, and a row added since follows it.
        gates = [flag for flag, _ in GATED_DEFAULTS]
        first = list(feature_manifest._GATES_READ_FIRST)
        self.assertEqual(gates[: len(first)], first)
        rows = [f.flag for f in FEATURES if f.attributes and f.flag not in first]
        self.assertTrue(rows)
        self.assertEqual(gates[len(first) :], rows)
        self.assertEqual(
            gates[:5],
            [
                flag_keys.FF_FEATURE_SITE_ROTATION_ATTESTATION,
                flag_keys.FF_FEATURE_TERRAFORM_STATE_LINKS,
                flag_keys.FF_FEATURE_TERRAFORM_GOVERNANCE,
                flag_keys.FF_FEATURE_DATA_ARCHITECTURE,
                flag_keys.FF_FEATURE_CMDB_FIRST,
            ],
        )
        read = [product for product, _ in PRODUCT_FLAGS]
        self.assertEqual(sorted(read), sorted(PRODUCTS))
        # AWS IAM's flag is read right after Entra ID's, where the products
        # list it after the VMware platform's.
        self.assertEqual(read[6:8], ["identity", "aws_identity"])
        self.assertEqual(PRODUCTS.index("aws_identity"), PRODUCTS.index("vmware") + 1)
        self.assertEqual([p for p in read if p != "aws_identity"], [*PRODUCTS[:13], *PRODUCTS[14:]])

    def test_a_read_order_leads_with_its_flags_and_keeps_the_rest_as_given(self) -> None:
        one, two, three = ROW, Feature(OTHER, product="other"), Feature(THIRD, product="third")
        self.assertEqual(read_order((one, two, three), (THIRD,)), (three, one, two))
        self.assertEqual(read_order((one, two, three), (OTHER, FLAG)), (two, one, three))
        self.assertEqual(read_order((one, two, three), ()), (one, two, three))
        for first in ((THIRD, THIRD), ("feature.absent.enabled",)):
            with self.subTest(first=first):
                with self.assertRaisesRegex(FeatureManifestError, "A read order names each flag"):
                    read_order((one, two, three), first)

    def test_a_product_needs_the_product_of_the_flag_its_feature_needs(self) -> None:
        needs = product_needs()
        self.assertTrue(needs)
        by_product = {f.product: f for f in FEATURES if f.product}
        for product, needed in needs.items():
            with self.subTest(product=product):
                self.assertEqual(by_product[needed].flag, by_product[product].needs)
        # A needed flag that is no product's, as a connector's, makes no product needed.
        outside = [f for f in FEATURES if f.needs and f.needs not in FEATURES_BY_FLAG]
        self.assertTrue(outside)
        for feature in outside:
            self.assertNotIn(feature.product, needs)
        # Nor does a needed feature that is no product, and a feature that is no
        # product needs none.
        plain = Feature(OTHER, attributes=(ATTRIBUTE,))
        self.assertEqual(product_needs((plain, changed(ROW, needs=OTHER))), {})
        needed_product = Feature(OTHER, product="other")
        self.assertEqual(
            product_needs((needed_product, changed(ROW, needs=OTHER))), {"sample": "other"}
        )
        self.assertEqual(product_needs((needed_product, changed(ROW, product="", needs=OTHER))), {})
        with_needs = [f for f in FEATURES if f.product and f.needs in FEATURES_BY_FLAG]
        self.assertEqual(sorted(needs), sorted(f.product for f in with_needs))


class TestInEffect(unittest.TestCase):
    def setUp(self) -> None:
        self.flag, self.needed = next(iter(FLAG_NEEDS.items()))
        self.alone = next(f.flag for f in FEATURES if not f.needs)

    def test_a_flag_is_in_effect_only_with_the_flag_it_needs(self) -> None:
        self.assertFalse(in_effect(FakeFlags(), self.flag))
        self.assertFalse(in_effect(FakeFlags(**{self.flag: True}), self.flag))
        self.assertFalse(in_effect(FakeFlags(**{self.needed: True}), self.flag))
        self.assertTrue(in_effect(FakeFlags(**{self.flag: True, self.needed: True}), self.flag))

    def test_a_flag_that_needs_none_is_in_effect_when_on_and_off_by_default(self) -> None:
        self.assertTrue(in_effect(FakeFlags(**{self.alone: True}), self.alone))
        self.assertFalse(in_effect(FakeFlags(), self.alone))

    def test_a_decision_of_the_run_is_taken_before_the_flag_is_read(self) -> None:
        on = FakeFlags(**{self.flag: True, self.needed: True})
        self.assertTrue(decided_or_read(on, self.flag))
        self.assertTrue(decided_or_read(on, self.flag, {}))
        self.assertTrue(decided_or_read(on, self.flag, {self.alone: False}))
        self.assertFalse(decided_or_read(on, self.flag, {self.flag: False}))
        self.assertEqual(on.calls.count(self.flag), 3)
        off = FakeFlags()
        self.assertFalse(decided_or_read(off, self.flag))
        self.assertTrue(decided_or_read(off, self.flag, {self.flag: True}))
        # Without the needed flag, a flag read now is off.
        self.assertFalse(decided_or_read(FakeFlags(**{self.flag: True}), self.flag, None))


class TestTheBootstrapCopy(unittest.TestCase):
    """scripts/_bootstrap_fields.py names the products itself; it must name the
    rows' products, in their order, and refuse what the engine would not read."""

    def named(self) -> Tuple[str, ...]:
        pattern: str = fields_script._SERVICENOW_PRODUCT.pattern
        self.assertTrue(pattern.startswith("^(") and pattern.endswith(")$"), pattern)
        return tuple(pattern[2:-2].split("|"))

    def test_the_pattern_names_the_products_of_the_rows_in_their_order(self) -> None:
        self.assertEqual(self.named(), PRODUCTS)
        for product in PRODUCTS:
            with self.subTest(product=product):
                self.assertIsNotNone(fields_script._SERVICENOW_PRODUCT.fullmatch(product))
                self.assertIsNone(fields_script._SERVICENOW_PRODUCT.fullmatch(product + "x"))

    def test_as_many_may_be_named_as_there_are_products(self) -> None:
        self.assertEqual(fields_script.MAX_SERVICENOW_PRODUCTS, len(PRODUCTS))
        everything = fields_script.readiness_products(list(PRODUCTS), "here")
        self.assertEqual(tuple(everything), PRODUCTS)
        with self.assertRaisesRegex(bootstrap.ParameterError, f"at most {len(PRODUCTS)} items"):
            fields_script.readiness_products([*PRODUCTS, PRODUCTS[0]], "here")

    def test_the_refusal_names_every_product(self) -> None:
        said = fields_script._PRODUCTS_TEXT.replace(" or ", ", ")
        self.assertEqual(tuple(name.strip() for name in said.split(",")), PRODUCTS)

    def test_a_product_is_refused_without_the_product_it_needs(self) -> None:
        needs = product_needs()
        self.assertTrue(needs)
        self.assertEqual(dict(fields_script._PRODUCT_NEEDS), needs)
        for product, needed in needs.items():
            with self.subTest(product=product):
                with self.assertRaisesRegex(
                    bootstrap.ParameterError, f"{product} without {needed}"
                ):
                    fields_script.readiness_products([product], "here")
                both = fields_script.readiness_products([product, needed], "here")
                self.assertEqual(set(both), {product, needed})


class TestWhoReadsTheRows(unittest.TestCase):
    def test_the_engine_s_lists_are_the_rows_and_the_catalogue_s_agree(self) -> None:
        from ardoq_sync.architecture import ardoq_blueprint, ardoq_use_cases
        from ardoq_sync.sync import ardoq_readiness, gated_defaults

        self.assertIs(gated_defaults.GATED_DEFAULTS, GATED_DEFAULTS)
        self.assertIs(gated_defaults.GATED_TYPE_DEFAULTS, GATED_TYPE_DEFAULTS)
        self.assertIs(ardoq_readiness.PRODUCT_FLAGS, PRODUCT_FLAGS)
        # The catalogue's products and the blueprint's sources are the rows'.
        self.assertIs(ardoq_use_cases.SERVICENOW_PRODUCTS, PRODUCTS)
        self.assertEqual(
            dict(feature_manifest.PRODUCT_SOURCES),
            {
                "AwsIam": "aws_identity",
                "GCPIdentity": "gcp_identity",
                "OCIIdentity": "oci_identity",
            },
        )
        self.assertEqual(
            sorted(set(ardoq_blueprint.PRODUCT_REFERENCE_TYPES.values()) - set(PRODUCTS)), []
        )
        self.assertIs(feature_manifest.FEATURES, FEATURES)

    def test_the_rows_are_read_without_the_flag_client_or_the_engine(self) -> None:
        # In a process of its own: the catalogue is exported to places that hold
        # neither the flag client's libraries nor a connector's.
        script = (
            "import json, sys\n"
            "import ardoq_sync.architecture.ardoq_blueprint\n"
            "import ardoq_sync.architecture.ardoq_use_cases\n"
            "print(json.dumps(sorted(m for m in sys.modules if m == 'ldclient'\n"
            "    or m.startswith(('ldclient.', 'ardoq_sync.utils.feature_flags',\n"
            "                     'ardoq_sync.connectors', 'ardoq_sync.sync')))))\n"
        )
        done = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=120, check=False
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout.strip().splitlines()[-1]), [])


if __name__ == "__main__":
    unittest.main()
