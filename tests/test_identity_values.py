"""The text every identity source cleans before a node carries it (ADR 0054):
each mail address replaced whole, however long, the limit kept after the
replacement, and each character read a bounded number of times."""

import time
import unittest
from typing import List
from unittest.mock import patch

from ardoq_sync.connectors import identity_values as values_of
from ardoq_sync.utils import dog_tag

LIMIT = values_of.MAX_TEXT_LENGTH
PLACEHOLDER = values_of.ADDRESS_REMOVED


class TestAnAddressOfAnyLength(unittest.TestCase):
    def test_a_local_part_or_a_domain_longer_than_the_standard_allows_is_replaced_whole(
        self,
    ) -> None:
        cases = (
            # A local part of 100: the first 36 characters were once kept.
            "L" * 100 + "@example.com",
            "jane.doe+" + "x" * 600 + "@corp.example.com",
            # A label of a domain longer than 63, and more than nine labels.
            "jane@" + "d" * 200 + ".example.com",
            "jane@" + ".".join("abcdefghijklm"),
            "L" * 5_000 + "@" + "d" * 5_000,
        )
        for address in cases:
            with self.subTest(length=len(address)):
                for text, cleaned in (
                    (address, PLACEHOLDER),
                    (f"owner {address} here", f"owner {PLACEHOLDER} here"),
                    (f"ends with {address}.", f"ends with {PLACEHOLDER}."),
                ):
                    self.assertEqual(values_of.address_free_text(text, 20_000), cleaned)
        # At the usual limits too, straight and through the bounded read.
        long_local = "k" * 200 + " " + "L" * 100 + "@example.com" + "z" * 300
        for cleaned in (
            values_of.address_free_text(long_local),
            values_of.address_free_text(values_of.text_of(long_local)),
        ):
            self.assertEqual(cleaned, "k" * 200 + " " + PLACEHOLDER)
        self.assertEqual(dog_tag.redact_addresses("L" * 100 + "@example.com"), PLACEHOLDER)

    def test_what_is_no_address_is_kept_as_it_was(self) -> None:
        for text in (
            "plain",
            "@",
            "a@",
            "@b",
            "user @ example.com",
            "arn:aws:iam::123456789012:role/app",
            "key=value; other",
        ):
            with self.subTest(text=text):
                self.assertEqual(values_of.address_free_text(text), text)
                self.assertEqual(values_of.cut(text), text)
        # Only the address goes: what stands beside it stays.
        self.assertEqual(
            values_of.address_free_text("arn:aws:iam::1:user/grace@example.com/x"),
            f"arn:aws:iam::1:user/{PLACEHOLDER}/x",
        )
        self.assertEqual(values_of.address_free_text("a@b c@d"), f"{PLACEHOLDER} {PLACEHOLDER}")
        self.assertEqual(values_of.address_free_text("a@b@c"), f"{PLACEHOLDER}@c")
        # Characters that hide in an address are removed before it is looked for.
        self.assertEqual(values_of.address_free_text("gra\u200bce@exa\u202emple.com"), PLACEHOLDER)


class TestTheLimitAfterTheReplacement(unittest.TestCase):
    def test_a_text_of_short_addresses_is_never_longer_than_the_limit(self) -> None:
        # The placeholder is longer than a short address: the text grows when
        # one is replaced, and once passed its limit by a few characters.
        for limit in (LIMIT, values_of.MAX_IDENTIFIER_LENGTH, 40, 9, 5, 1):
            for text in ("a@b " * 2_000, "x" * (limit - 2) + " a@b", "a@b," * limit, "a@b"):
                with self.subTest(limit=limit, text=text[:12]):
                    cleaned = values_of.address_free_text(text, limit)
                    self.assertLessEqual(len(cleaned), limit)
                    self.assertNotIn("@", cleaned)
                    for through in (values_of.cut(text, limit),):
                        self.assertLessEqual(len(through), limit)
        self.assertLessEqual(len(values_of.address_free_text("a@b " * 100)), LIMIT)

    def test_no_part_of_an_address_is_kept_wherever_the_limit_falls(self) -> None:
        addresses = (
            "first.last@example.com",
            "a@b.co",
            "x" * 64 + "@" + "d" * 63 + ".example.org",
            "L" * 300 + "@example.org",
            "p@a.b.c.d.e.f.g.h.i.j.k",
            "\u00e9l\u00e8ve@\u00e9cole.example",
        )
        for address in addresses:
            for lead in range(max(1, LIMIT - len(address) - 12), LIMIT + 3):
                before = "k" * lead + " "
                text = before + address + " tail" + "z" * 300
                whole = values_of.address_free_text(text, 10**6)
                self.assertEqual(whole, before + PLACEHOLDER + " tail" + "z" * 300)
                for cleaned in (
                    values_of.address_free_text(text),
                    values_of.address_free_text(values_of.text_of(text)),
                    values_of.address_free_text(values_of.cut(text)),
                ):
                    with self.subTest(address=address[:12], lead=lead):
                        self.assertLessEqual(len(cleaned), LIMIT)
                        # What is kept begins the text with every address replaced.
                        self.assertTrue(
                            whole.startswith(cleaned) or before.startswith(cleaned), cleaned[-30:]
                        )


class TestEachCharacterIsReadABoundedNumberOfTimes(unittest.TestCase):
    def test_a_long_text_costs_in_proportion_to_its_length(self) -> None:
        looked: List[int] = [0]
        of_local, of_domain = values_of._of_local, values_of._of_domain

        def local(character: str) -> bool:
            looked[0] += 1
            return of_local(character)

        def domain(character: str) -> bool:
            looked[0] += 1
            return of_domain(character)

        long_values = [
            "a" * 300_000,
            "c" * 290_000 + "@corp.example.com",
            "@" * 300_000,
            "a@" * 150_000,
            "@a" * 150_000,
            ("d" * 999 + "@") * 300,
            ("e" * 500 + "@ ") * 600,
            "f" * 150_000 + "@" + "g" * 150_000,
            "\u00e9" * 300_000,
        ]
        with (
            patch.object(values_of, "_of_local", local),
            patch.object(values_of, "_of_domain", domain),
        ):
            for value in long_values:
                for read in (values_of.address_free_text, values_of.cut):
                    looked[0] = 0
                    self.assertLessEqual(len(read(value)), LIMIT)
                    self.assertLessEqual(looked[0], 3 * len(value) + 3, value[:20])
        started = time.perf_counter()
        self.assertEqual(len(values_of.address_free_text("b" * 5_000_000)), LIMIT)
        self.assertEqual(values_of.address_free_text("b" * 5_000_000 + "@example.com"), PLACEHOLDER)
        self.assertLess(time.perf_counter() - started, 5.0)

    def test_the_spans_are_those_of_the_characters_given(self) -> None:
        text = "to a.b@c.d, e@f"
        self.assertEqual(list(dog_tag.address_spans(text)), [(3, 10), (12, 15)])
        letters = str.isalpha
        self.assertEqual(list(dog_tag.address_spans(text, letters, letters)), [(5, 8), (12, 15)])
        self.assertEqual(list(dog_tag.address_spans("no address")), [])
        self.assertEqual(list(dog_tag.address_spans("@@@ a@ @b")), [])


if __name__ == "__main__":
    unittest.main()
