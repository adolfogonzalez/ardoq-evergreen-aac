"""The count a list cut short ends with, one form for every source that
writes one and for the masking that keeps it (ADR 0061)."""

import unittest

from ardoq_sync.architecture import design_consistency as consistency
from ardoq_sync.connectors import azure_migrate_dependencies as dependencies
from ardoq_sync.connectors import azure_migrate_vmware as shaping
from ardoq_sync.connectors import lucidchart_design
from ardoq_sync.connectors.identity_values import MAX_LIST_LENGTH, bounded, is_cut
from ardoq_sync.utils.bounded_lists import (
    MAX_COUNT_DIGITS,
    ended,
    is_more,
    joined_within,
    left_out,
    more,
    without_more,
    words_within,
)


class TestTheCount(unittest.TestCase):
    def test_a_count_is_written_after_a_text_or_alone(self) -> None:
        self.assertEqual(more(3), "... and 3 more")
        self.assertEqual(ended("a, b", 3), "a, b ... and 3 more")
        self.assertEqual(ended("", 3), "... and 3 more")
        self.assertEqual(ended("a, b", 0), "a, b")

    def test_only_a_count_of_ascii_digits_within_the_bound_is_one(self) -> None:
        self.assertEqual(left_out(more(12)), 12)
        self.assertTrue(is_more(more(10**MAX_COUNT_DIGITS - 1)))
        for value in (
            more(10**MAX_COUNT_DIGITS),
            "... and  more",
            "... and \u0663 more",
            "... and -1 more",
            "... and 3 more.",
            "a ... and 3 more",
        ):
            with self.subTest(value=value):
                self.assertIsNone(left_out(value))
                self.assertFalse(is_more(value))

    def test_a_text_is_split_before_the_count_that_ends_it(self) -> None:
        self.assertEqual(without_more("a, b ... and 3 more"), ("a, b", " ... and 3 more"))
        self.assertEqual(without_more("a, b ... and 3 more  "), ("a, b", " ... and 3 more"))
        self.assertEqual(without_more("... and 3 more"), ("", "... and 3 more"))
        for text in ("a, b", "b... and 3 more", "a ... and 3 more, c", ""):
            with self.subTest(text=text):
                self.assertEqual(without_more(text), (text, ""))


class TestACutIsNeverInsideAValue(unittest.TestCase):
    def test_a_list_keeps_whole_entries_before_the_count_of_the_rest(self) -> None:
        hosts = ["a.example.com", "b.example.com", "c.example.com"]
        self.assertEqual(joined_within(hosts, 100), ", ".join(hosts))
        self.assertEqual(joined_within(hosts, 40), f"a.example.com {more(2)}")
        self.assertEqual(
            joined_within(hosts, 100, most=2), f"a.example.com, b.example.com {more(1)}"
        )
        self.assertEqual(joined_within(hosts, 20), more(3))
        self.assertEqual(joined_within(hosts, 100, "; ", most=0), more(3))
        self.assertEqual(joined_within([], 10), "")
        for limit in range(15, 60):
            with self.subTest(limit=limit):
                text = joined_within(hosts, limit)
                self.assertLessEqual(len(text), limit)
                listed, count = without_more(text)
                kept = listed.split(", ") if listed else []
                self.assertEqual(kept, hosts[: len(kept)])
                self.assertEqual(count.strip(), more(3 - len(kept)) if len(kept) < 3 else "")

    def test_a_text_is_cut_between_two_words_or_written_not_at_all(self) -> None:
        text = "calls db01.corp.example.com over TLS"
        self.assertEqual(words_within(text, len(text)), text)
        self.assertEqual(words_within(text, 30), "calls db01.corp.example.com")
        self.assertEqual(words_within(text, 27), "calls db01.corp.example.com")
        self.assertEqual(words_within(text, 26), "calls")
        self.assertEqual(words_within(text, 4), "")
        self.assertEqual(words_within("x" * 10, 5), "")


class TestEveryWriterWritesTheOneCount(unittest.TestCase):
    """The masking finds the count by its one form, so each source that cuts a
    list writes that form."""

    def test_an_identity_list(self) -> None:
        values = [f"group-{number:03d}" for number in range(MAX_LIST_LENGTH + 2)]
        listed = bounded(values)
        self.assertEqual(listed[-1], more(2))
        self.assertTrue(is_cut(listed))
        self.assertFalse(is_cut(listed[:-1]))

    def test_the_lists_of_azure_migrate(self) -> None:
        self.assertEqual(shaping._joined(["a", "b", "c"], 2), f"a, b {more(1)}")
        self.assertEqual(shaping._joined(["a"], 2, refused=2), f"a {more(2)}")
        self.assertEqual(shaping._joined([], 2, refused=1), more(1))
        self.assertEqual(dependencies._joined(["a", "b", "c"], 2, hidden=1), f"a, b {more(2)}")
        self.assertEqual(dependencies._values(f"a, b {more(2)}"), (["a", "b"], 4))
        self.assertEqual(dependencies._values(more(2)), ([], 2))
        self.assertEqual(
            dependencies._values("a, b ... and x more"), (["a", "b ... and x more"], 2)
        )

    def test_the_lists_of_the_design_workspace(self) -> None:
        many = [(f"target {n}", "x" * 300) for n in range(9)]
        listed, count = without_more(lucidchart_design.relationships_text(many))
        self.assertEqual(count.strip(), more(9 - len(listed.split("; "))))
        names = [f"Element {n}" for n in range(consistency.MAX_NAMES_LISTED + 2)]
        self.assertTrue(consistency._names(names).endswith(f" {more(2)}"))


if __name__ == "__main__":
    unittest.main()
