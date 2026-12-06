"""The strict YAML reader: JSON's data model, nothing YAML adds beyond it."""

import json
import unittest

from ardoq_sync.architecture.yaml_loader import StrictYamlError, load_yaml_document


class TestJsonValues(unittest.TestCase):
    def test_a_document_reads_as_the_json_it_mirrors(self) -> None:
        text = (
            "schemaVersion: 2\n"
            "elements:\n"
            "  - id: shop\n"
            "    name: 'Shop'\n"
            "    nfr: {tier: 1, multiZone: true, rtoMinutes: 30}\n"
            "    ratio: -1.5e3\n"
            "    nothing: null\n"
            "    tilde: ~\n"
            "    empty:\n"
        )
        mirror = (
            '{"schemaVersion": 2, "elements": [{"id": "shop", "name": "Shop", '
            '"nfr": {"tier": 1, "multiZone": true, "rtoMinutes": 30}, "ratio": -1.5e3, '
            '"nothing": null, "tilde": null, "empty": null}]}'
        )
        self.assertEqual(load_yaml_document(text), json.loads(mirror))

    def test_yaml_1_1_scalars_stay_strings(self) -> None:
        cases = {
            "yes": "yes",
            "no": "no",
            "on": "on",
            "off": "off",
            "Y": "Y",
            "2026-12-31": "2026-12-31",
            "2026-12-31T10:00:00Z": "2026-12-31T10:00:00Z",
            "1:30": "1:30",
            "0x1F": "0x1F",
            "0o17": "0o17",
            "012": "012",
            "1_000": "1_000",
            "+1": "+1",
            ".inf": ".inf",
            ".nan": ".nan",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(load_yaml_document(f"value: {raw}\n"), {"value": expected})

    def test_json_literals_and_numbers_resolve_as_json_does(self) -> None:
        cases = {
            "true": True,
            "False": False,
            "0": 0,
            "-12": -12,
            "1.5": 1.5,
            "2e3": 2000.0,
            "-0.25E-2": -0.0025,
            "null": None,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(load_yaml_document(f"value: {raw}\n"), {"value": expected})

    def test_an_empty_document_is_none(self) -> None:
        self.assertIsNone(load_yaml_document(""))
        self.assertIsNone(load_yaml_document("# only a comment\n"))

    def test_a_byte_order_mark_is_accepted(self) -> None:
        self.assertEqual(load_yaml_document("\ufeffa: 1\n"), {"a": 1})


class TestRefusedConstructs(unittest.TestCase):
    def assert_refused(self, text: str, message: str) -> None:
        with self.assertRaisesRegex(StrictYamlError, message):
            load_yaml_document(text)

    def test_anchors_and_aliases_are_refused(self) -> None:
        self.assert_refused("a: &base 1\n", "anchors are not allowed")
        self.assert_refused("b: *base\n", "aliases are not allowed")
        laughs = "a: &a [x, x]\nb: &b [*a, *a]\nc: [*b, *b]\n"
        self.assert_refused(laughs, "anchors are not allowed")

    def test_every_explicit_tag_is_refused(self) -> None:
        for tag in ("!!str", "!!int", "!!binary", "!!timestamp", "!thing", "!", "!!python/name:os"):
            with self.subTest(tag=tag):
                self.assert_refused(f"a: {tag} 1\n", "tags are not allowed")
        self.assert_refused("a: !!set {x: null}\n", "tags are not allowed")
        self.assert_refused("a: !!seq [1]\n", "tags are not allowed")

    def test_duplicate_keys_are_refused_at_any_depth(self) -> None:
        self.assert_refused("a: 1\na: 2\n", r"Duplicate key 'a' \(line 2, column 1\)")
        self.assert_refused("a:\n  - b: 1\n    b: 2\n", r"Duplicate key 'b' \(line 3")

    def test_keys_must_be_strings(self) -> None:
        for key in ("1", "true", "~", "1.5", "[a]", "{a: 1}"):
            with self.subTest(key=key):
                self.assert_refused(f"? {key}\n: x\n", "keys must be strings")
        self.assertEqual(load_yaml_document("'1': x\n"), {"1": "x"})

    def test_a_merge_key_is_a_plain_key(self) -> None:
        self.assertEqual(
            load_yaml_document("a:\n  <<: {b: 1}\n"),
            {"a": {"<<": {"b": 1}}},
        )

    def test_one_document_per_file(self) -> None:
        self.assert_refused("a: 1\n---\nb: 2\n", "expected a single document")

    def test_syntax_errors_give_a_position_but_no_text(self) -> None:
        with self.assertRaises(StrictYamlError) as raised:
            load_yaml_document("secret: [hunter2\n")
        message = str(raised.exception)
        self.assertRegex(message, r"line \d+, column \d+")
        self.assertNotIn("hunter2", message)

    def test_control_characters_and_deep_nesting_are_refused(self) -> None:
        self.assert_refused("a: \x07\n", "special characters are not allowed")
        self.assert_refused("a: " + "[" * 5000 + "]" * 5000 + "\n", "nested too deeply")


if __name__ == "__main__":
    unittest.main()
