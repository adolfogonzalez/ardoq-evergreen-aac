"""The secret setting that lists the Datadog organisations (ADR 0089): what is
accepted, what is refused, and that no refusal repeats a part of it."""

import json
import unittest
from typing import Any, Dict, Tuple

from ardoq_sync.connectors.datadog_organisations import (
    MAX_ENVIRONMENT_LENGTH,
    MAX_ORGANISATIONS,
    MAX_SERVICE_LENGTH,
    MAX_TOKEN_LENGTH,
    SITES,
    Organisation,
    parse_organisations,
    tag_value,
)
from ardoq_sync.utils.exceptions import ConfigurationError

TOKEN = "token-value.for-tests"
READ = ("shop", "bank", "depot")


def entry(**changes: Any) -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "name": "main",
        "site": "datadoghq.eu",
        "token": TOKEN,
        "clusters": [{"name": "shop"}],
    }
    held.update(changes)
    return {key: value for key, value in held.items() if value is not ...}


def parsed(*entries: Any) -> Tuple[Organisation, ...]:
    return parse_organisations(json.dumps(list(entries)), READ)


class TestOrganisations(unittest.TestCase):
    def test_an_organisation_has_its_site_its_token_and_its_clusters(self) -> None:
        second = entry(
            name="group-2",
            site="ap2.datadoghq.com",
            clusters=[{"name": "bank", "environment": " Prod "}, {"name": "depot"}],
        )
        first, main = parsed(entry(), second)
        self.assertEqual((first.name, main.name), ("group-2", "main"))
        self.assertEqual(first.clusters, {"bank": "prod", "depot": ""})
        self.assertEqual(first.api, "https://api.ap2.datadoghq.com")
        self.assertEqual((main.token, main.clusters), (TOKEN, {"shop": ""}))

    def test_the_sites_are_the_nine_datadog_documents(self) -> None:
        self.assertEqual(len(SITES), 9)
        for site in SITES:
            (found,) = parsed(entry(site=site))
            self.assertEqual(found.api, f"https://api.{site}")

    def test_the_token_is_not_in_the_text_of_an_organisation(self) -> None:
        self.assertNotIn(TOKEN, repr(parsed(entry())))

    def test_the_bounds_are_those_the_guide_states(self) -> None:
        self.assertEqual((MAX_ORGANISATIONS, MAX_TOKEN_LENGTH), (5, 1024))
        self.assertEqual((MAX_SERVICE_LENGTH, MAX_ENVIRONMENT_LENGTH), (100, 196))
        (found,) = parsed(entry(token="x" * MAX_TOKEN_LENGTH))
        self.assertEqual(len(found.token), MAX_TOKEN_LENGTH)
        (found,) = parsed(entry(clusters=[{"name": "shop", "environment": "e" * 196}]))
        self.assertEqual(found.clusters, {"shop": "e" * 196})

    def test_a_token_written_with_a_line_break_after_it_is_the_token(self) -> None:
        (found,) = parsed(entry(token=f"{TOKEN}\n"))
        self.assertEqual(found.token, TOKEN)

    def test_a_refusal_names_the_place_of_what_is_wrong(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "organisation 2 has no name"):
            parsed(entry(), entry(name=7))
        with self.assertRaisesRegex(ConfigurationError, "organisation main, cluster 2, is not a"):
            parsed(entry(clusters=[{"name": "shop"}, {"name": "elsewhere"}]))

    def test_what_is_no_list_of_organisations_is_refused(self) -> None:
        many = [
            entry(name=f"o{place}", clusters=[{"name": name}])
            for place, name in enumerate(["a", "b", "c", "d", "e", "f"][: MAX_ORGANISATIONS + 1])
        ]
        deep = "[" * 200_000
        for raw in ("{not json", "{}", "[]", '"text"', "[1]", json.dumps(many), deep):
            with self.subTest(raw=raw[:12]), self.assertRaises(ConfigurationError) as raised:
                parse_organisations(raw, tuple("abcdef"))
            self.assertIn("DATADOG_ORGANISATIONS", str(raised.exception))
        self.assertEqual(len(parse_organisations(json.dumps(many[:-1]), tuple("abcdef"))), 5)

    def test_a_malformed_organisation_is_refused_by_what_is_wrong(self) -> None:
        for held, words in (
            (entry(name=...), "name"),
            (entry(name="Main"), "name"),
            (entry(name="a_b"), "name"),
            (entry(name=7), "name"),
            (entry(site=...), "site"),
            (entry(site="example.com"), "site"),
            (entry(site="https://datadoghq.eu"), "site"),
            (entry(site=["datadoghq.eu"]), "site"),
            (entry(token=...), "token"),
            (entry(token=" "), "token"),
            (entry(token="two words"), "token"),
            (entry(token="line\nbreak"), "token"),
            (entry(token="x" * (MAX_TOKEN_LENGTH + 1)), "token"),
            (entry(clusters=...), "clusters"),
            (entry(clusters=[]), "clusters"),
            (entry(clusters="shop"), "clusters"),
            (entry(clusters=["shop"]), "object"),
            (entry(clusters=[{"name": "shop", "namespace": "a"}]), "object"),
            (entry(clusters=[{"environment": "prod"}]), "KUBERNETES_CLUSTERS"),
            (entry(clusters=[{"name": "elsewhere"}]), "KUBERNETES_CLUSTERS"),
            (entry(clusters=[{"name": ["shop"]}]), "KUBERNETES_CLUSTERS"),
            (entry(clusters=[{"name": "shop"}, {"name": "shop"}]), "twice"),
            (entry(clusters=[{"name": "shop", "environment": "the test"}]), "environment"),
            (entry(clusters=[{"name": "shop", "environment": ""}]), "environment"),
            (entry(clusters=[{"name": "shop", "environment": "e" * 197}]), "environment"),
            (entry(clusters=[{"name": "shop", "environment": None}]), "environment"),
            (entry(applicationKey="k"), "key"),
        ):
            with self.subTest(held=str(held)[:120]):
                with self.assertRaises(ConfigurationError) as raised:
                    parsed(held)
                self.assertIn(words, str(raised.exception))

    def test_a_name_and_a_cluster_stand_once_in_the_list(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "twice"):
            parsed(entry(), entry(clusters=[{"name": "bank"}]))
        with self.assertRaisesRegex(ConfigurationError, "main and second both name.*shop"):
            parsed(entry(), entry(name="second"))

    def test_no_refusal_repeats_what_the_setting_held(self) -> None:
        secret = "Secret.Token-In-The-Wrong-Place"
        for raw in (
            json.dumps([entry(name=secret)]),
            json.dumps([entry(site=secret)]),
            json.dumps([entry(token=f"{secret} x")]),
            json.dumps([entry(clusters=[{"name": secret}])]),
            json.dumps([entry(clusters=[{"name": "shop", "environment": f"{secret} x"}])]),
            json.dumps([{secret: 1, **entry()}]),
            f'[{{"name": "main", "token": "{secret}"',
        ):
            with self.subTest(raw=raw[:30]), self.assertRaises(ConfigurationError) as raised:
                parse_organisations(raw, READ)
            self.assertNotIn(secret, str(raised.exception))
            self.assertTrue(raised.exception.__suppress_context__ or not raised.exception.__cause__)


class TestATagValue(unittest.TestCase):
    def test_a_value_is_in_lower_case_and_one_datadog_would_rewrite_is_none(self) -> None:
        for stated, held in (
            (" Payments-API ", "payments-api"),
            ("team/pay.v2:eu_1", "team/pay.v2:eu_1"),
            ("a_b_c", "a_b_c"),
            ("-web-", "-web-"),
            ("a" * 100, "a" * 100),
        ):
            with self.subTest(value=stated[:20]):
                self.assertEqual(tag_value(stated, 100), held)
        for value in (
            "",
            " ",
            "two words",
            "a" * 101,
            "_web",
            "web_",
            "_",
            "pay__ments",
            "caf\u00e9",
            "a&b",
            7,
            None,
        ):
            with self.subTest(value=str(value)[:20]):
                self.assertEqual(tag_value(value, 100), "")


if __name__ == "__main__":
    unittest.main()
