"""``ardoq_sync.utils.text``: one line, a bound, a cut between words, a clip,
and the four sets of control characters the readers use (ADR 0066).
"""

import logging
import unittest
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Pattern, Tuple, cast
from unittest.mock import MagicMock

from ardoq_sync.architecture import c4
from ardoq_sync.canonical import finops
from ardoq_sync.connectors import (
    active_placement,
    aws_iam_identity,
    azure_migrate_dependencies,
    azure_migrate_reader,
    azure_migrate_vmware,
    cloud_network,
    gcp_tags,
    identity_values,
    iriusrisk,
    lucidchart,
    lucidchart_design,
    servicenow_records,
    vmware_properties,
)
from ardoq_sync.data_architecture import stamps as data_stamps
from ardoq_sync.declared_sources import reader as declared_reader
from ardoq_sync.lucid_design_attributes import BINDING_RESOURCE_FIELD
from ardoq_sync.messaging import rules as messaging_rules
from ardoq_sync.security_findings import model as findings
from ardoq_sync.sync import cmdb_first
from ardoq_sync.utils.text import (
    ASCII_CONTROL_RUNS,
    ASCII_CONTROLS,
    DIRECTION_CONTROLS,
    LATIN_CONTROLS,
    LINE_CONTROLS,
    bounded,
    clipped,
    markup_as_words,
    one_line,
    words_within,
)

NOT_TEXT = (None, 7, 1.5, True, b"bytes", ["a"], {"a": 1})


def matched(pattern: Pattern[str]) -> str:
    """The characters below U+2100 that ``pattern`` matches alone, as ranges."""
    ranges: List[str] = []
    start: Optional[int] = None
    last: Optional[int] = None
    for code in range(0x2100):
        if pattern.fullmatch(chr(code)):
            if start is None:
                start = code
            last = code
        elif start is not None and last is not None:
            ranges.append(f"{start:04x}-{last:04x}")
            start = last = None
    return " ".join(ranges)


class TheControlSetsTest(unittest.TestCase):
    SETS: Dict[str, Pattern[str]] = {
        "ascii": ASCII_CONTROLS,
        "ascii runs": ASCII_CONTROL_RUNS,
        "latin": LATIN_CONTROLS,
        "line": LINE_CONTROLS,
        "direction": DIRECTION_CONTROLS,
    }

    def test_each_set_holds_what_its_readers_always_took_out(self) -> None:
        # Four sets, not one: a reader that changes its set changes what it writes.
        self.assertEqual(
            {name: matched(pattern) for name, pattern in self.SETS.items()},
            {
                "ascii": "0000-001f 007f-007f",
                "ascii runs": "0000-001f 007f-007f",
                "latin": "0000-001f 007f-009f",
                "line": "0000-001f 007f-009f 2028-2029",
                "direction": "0000-001f 007f-009f 2028-202e 2066-2069",
            },
        )

    def test_only_the_runs_take_several_at_once(self) -> None:
        self.assertEqual(ASCII_CONTROL_RUNS.sub(" ", "a\x00\x01\x7fb"), "a b")
        self.assertEqual(ASCII_CONTROLS.sub(" ", "a\x00\x01\x7fb"), "a   b")
        for name, pattern in self.SETS.items():
            with self.subTest(name=name):
                self.assertEqual(bool(pattern.fullmatch("\x00\x00")), name == "ascii runs")
                self.assertIsNone(pattern.search("plain text, caf\u00e9 \u65e5\u672c"))

    def test_a_space_is_no_control_character(self) -> None:
        for name, pattern in self.SETS.items():
            with self.subTest(name=name):
                self.assertIsNone(pattern.search(" \u00a0\u3000"))


class OneLineTest(unittest.TestCase):
    def test_a_space_stands_where_the_control_characters_were(self) -> None:
        self.assertEqual(one_line(" alpha\x00beta "), "alpha beta")
        self.assertEqual(one_line("one\ttwo\r\nthree\x7f"), "one two three")
        self.assertEqual(one_line("a  b"), "a  b")
        self.assertEqual(one_line("\x00\x01"), "")
        self.assertEqual(one_line(""), "")

    def test_the_set_is_the_caller_s(self) -> None:
        text = "a\x00\x00b\x85c\u2028d\u202ee"
        self.assertEqual(one_line(text), "a b\x85c\u2028d\u202ee")
        self.assertEqual(one_line(text, ASCII_CONTROLS), "a  b\x85c\u2028d\u202ee")
        self.assertEqual(one_line(text, LATIN_CONTROLS), "a  b c\u2028d\u202ee")
        self.assertEqual(one_line(text, LINE_CONTROLS), "a  b c d\u202ee")
        self.assertEqual(one_line(text, DIRECTION_CONTROLS), "a  b c d e")

    def test_the_space_around_it_goes_whatever_kind_it_is(self) -> None:
        self.assertEqual(one_line("\u00a0 padded\u3000"), "padded")

    def test_what_is_no_text_is_nothing(self) -> None:
        for value in NOT_TEXT:
            with self.subTest(value=value):
                self.assertEqual(one_line(value), "")


class BoundedTest(unittest.TestCase):
    def test_it_is_stripped_and_then_cut(self) -> None:
        self.assertEqual(bounded("  alpha beta  ", 20), "alpha beta")
        self.assertEqual(bounded("  alpha beta  ", 7), "alpha b")
        self.assertEqual(bounded("  alpha beta  ", 6), "alpha ")
        self.assertEqual(bounded("alpha", 5), "alpha")
        self.assertEqual(bounded("alpha", 0), "")
        self.assertEqual(bounded("   ", 5), "")

    def test_control_characters_stay(self) -> None:
        # ``bounded(one_line(value), limit)`` for a reader that wants them gone.
        self.assertEqual(bounded(" a\x00b ", 5), "a\x00b")
        self.assertEqual(bounded(one_line(" a\x00b "), 5), "a b")

    def test_what_is_no_text_is_nothing(self) -> None:
        for value in NOT_TEXT:
            with self.subTest(value=value):
                self.assertEqual(bounded(value, 10), "")


class WordsWithinTest(unittest.TestCase):
    def test_a_text_is_cut_between_two_words_or_written_not_at_all(self) -> None:
        text = "calls db01.corp.example.com over TLS"
        self.assertEqual(words_within(text, len(text)), text)
        self.assertEqual(words_within(text, 30), "calls db01.corp.example.com")
        self.assertEqual(words_within(text, 27), "calls db01.corp.example.com")
        self.assertEqual(words_within(text, 26), "calls")
        self.assertEqual(words_within(text, 5), "calls")
        self.assertEqual(words_within(text, 4), "")
        self.assertEqual(words_within("x" * 10, 5), "")
        self.assertEqual(words_within("x" * 10, 0), "")
        self.assertEqual(words_within("", 0), "")

    def test_several_spaces_before_the_cut_all_go(self) -> None:
        self.assertEqual(words_within("alpha   beta", 8), "alpha")
        self.assertEqual(words_within("alpha \t beta", 7), "alpha")

    def test_any_space_is_a_place_to_cut(self) -> None:
        self.assertEqual(words_within("alpha\u00a0beta gamma", 8), "alpha")
        self.assertEqual(words_within("alpha\u3000beta", 8), "alpha")
        self.assertEqual(words_within("alpha\nbeta", 8), "alpha")

    def test_a_reader_may_take_only_ascii_s_space_for_a_place_to_cut(self) -> None:
        def cut(text: str, limit: int) -> str:
            return words_within(text, limit, ascii_spaces_only=True)

        self.assertEqual(cut("alpha\u00a0beta gamma", 8), "")
        self.assertEqual(cut("alpha\u3000beta", 8), "")
        self.assertEqual(cut("alpha\nbeta", 8), "")
        self.assertEqual(cut("alpha\u00a0beta gamma", 12), "alpha\u00a0beta")
        self.assertEqual(cut("alpha beta\u00a0gamma", 12), "alpha")
        self.assertEqual(cut("alpha  beta", 8), "alpha")
        self.assertEqual(cut("alpha\u00a0beta", 20), "alpha\u00a0beta")

    def test_a_space_the_text_starts_with_is_no_place_to_cut(self) -> None:
        self.assertEqual(words_within(" alphabet", 4), "")


class ClippedTest(unittest.TestCase):
    def test_a_longer_text_ends_in_three_dots_within_the_limit(self) -> None:
        self.assertEqual(clipped("alphabet", 8), "alphabet")
        self.assertEqual(clipped("alphabets", 8), "alpha...")
        self.assertEqual(len(clipped("x" * 500, 255)), 255)
        self.assertEqual(clipped("x" * 500, 255), "x" * 252 + "...")
        self.assertEqual(clipped("", 8), "")
        # It may fall inside a word, and the space before the dots is kept.
        self.assertEqual(clipped("alpha beta gamma", 9), "alpha ...")


class MarkupAsWordsTest(unittest.TestCase):
    def test_tags_go_references_are_read_and_space_is_one(self) -> None:
        self.assertEqual(
            markup_as_words("<p>Orders &amp; <b>billing</b></p>\n\tAPI", 100, LINE_CONTROLS),
            "Orders & billing API",
        )
        self.assertEqual(markup_as_words("a<br/>b &lt;c&gt; d", 100, LINE_CONTROLS), "a b <c> d")
        self.assertEqual(markup_as_words("1 < 2 and 3 > 2", 100, LINE_CONTROLS), "1 < 2 and 3 > 2")

    def test_the_set_is_the_caller_s(self) -> None:
        text = "left\u202eright\u2028next"
        self.assertEqual(markup_as_words(text, 100, LINE_CONTROLS), "left\u202eright next")
        self.assertEqual(markup_as_words(text, 100, DIRECTION_CONTROLS), "left right next")

    def test_only_the_start_is_read_and_it_ends_between_two_words(self) -> None:
        self.assertEqual(markup_as_words("alpha beta gamma", 12, LINE_CONTROLS), "alpha beta")
        self.assertEqual(markup_as_words("alpha beta gamma", 10, LINE_CONTROLS), "alpha beta")
        self.assertEqual(markup_as_words("alphabetagamma", 5, LINE_CONTROLS), "")
        # A tag the cut falls in is no tag any more: what is left of it is kept as text.
        self.assertEqual(
            markup_as_words("alpha <b class='x'>beta</b>", 12, LINE_CONTROLS), "alpha <b"
        )

    def test_a_tag_is_one_of_at_most_256_characters_after_its_name(self) -> None:
        # The bound keeps a text of angle brackets from being read over and
        # over; a tag with a long attribute is still within it.
        longest = "<a" + "x" * 256 + ">"
        self.assertEqual(markup_as_words(f"see {longest}this</a>", 1000, LINE_CONTROLS), "see this")
        too_long = "<a" + "x" * 257 + ">"
        self.assertEqual(
            markup_as_words(f"see {too_long}this</a>", 1000, LINE_CONTROLS),
            f"see {too_long}this",
        )


def _of(properties: Dict[str, object]) -> SimpleNamespace:
    return SimpleNamespace(values=properties, missing=())


class EachReaderKeepsItsOwnBoundTest(unittest.TestCase):
    """The readers that take their text through this module, each with the
    limit and the handling of control characters it always had."""

    # (reader, its limit, whether it puts a space for a control character)
    READERS: Dict[str, Tuple[Callable[[object], object], int, bool]] = {
        "active placement": (active_placement._text, active_placement.MAX_TEXT, True),
        "Azure Migrate": (azure_migrate_vmware.text_of, azure_migrate_vmware.MAX_TEXT, True),
        "Azure Migrate, a process": (
            lambda value: azure_migrate_dependencies._clean(value, 80),
            80,
            True,
        ),
        "a GCP tag": (gcp_tags._text, gcp_tags.MAX_TEXT, False),
        "a cloud network": (cloud_network._text, cloud_network.MAX_TEXT, False),
        "a data stamp": (data_stamps._text, data_stamps.MAX_TEXT_LENGTH, False),
        "an ARN": (aws_iam_identity.arn_of, identity_values.MAX_IDENTIFIER_LENGTH, False),
        # Its name is cut between words now (ADR 0068); this is the reader of
        # what earlier releases named it.
        "a messaging resource's name as it was": (
            lambda value: messaging_rules.name_cut_inside_a_word(
                cast(Any, SimpleNamespace(name_path="name")), {"name": value}
            ),
            messaging_rules.MAX_TEXT_CHARS,
            False,
        ),
        "a vSphere property": (
            lambda value: vmware_properties._text(cast(Any, _of({"p": value})), "p") or "",
            vmware_properties.MAX_TEXT_LENGTH,
            False,
        ),
    }

    def test_a_text_is_stripped_and_cut_to_the_reader_s_limit(self) -> None:
        for name, (reader, limit, _) in self.READERS.items():
            with self.subTest(reader=name):
                self.assertEqual(reader("  " + "x" * (limit + 5) + "  "), "x" * limit)
                self.assertEqual(reader(" " + "x" * limit + " "), "x" * limit)
                self.assertEqual(reader("  a b  "), "a b")

    def test_a_control_character_is_a_space_only_where_it_always_was(self) -> None:
        for name, (reader, _, spaced) in self.READERS.items():
            with self.subTest(reader=name):
                self.assertEqual(reader("a\x00\x01b"), "a b" if spaced else "a\x00\x01b")

    def test_a_blank_text_is_nothing(self) -> None:
        for name, (reader, _, _) in self.READERS.items():
            with self.subTest(reader=name):
                self.assertEqual(reader("   "), "")
        self.assertIsNone(vmware_properties._text(cast(Any, _of({"p": "  "})), "p"))
        self.assertIsNone(vmware_properties._text(cast(Any, _of({"p": 7})), "p"))
        self.assertIsNone(vmware_properties._text(None, "p"))
        self.assertIsNone(declared_reader._field("  "))
        # A declared source's text is cut between two words (ADR 0067).
        self.assertEqual(declared_reader._field(["  b  ", "a" * 2000, 7, " "]), ["b"])

    def test_a_long_value_ends_in_three_dots_at_each_reader_s_limit(self) -> None:
        self.assertEqual(cmdb_first.MAX_VALUE_LENGTH, 80)
        self.assertEqual(cmdb_first._clip("v" * 80), "v" * 80)
        # A difference's value is cut between two words (ADR 0067).
        self.assertEqual(cmdb_first._clip("v" * 40 + " " + "w" * 40), "v" * 40 + "...")
        self.assertEqual(iriusrisk.MAX_NAME_LENGTH, 250)
        # A name is cut between two words now (ADR 0068); this is the reader
        # of what earlier releases named it.
        self.assertEqual(iriusrisk.name_cut_inside_a_word("n" * 250), "n" * 250)
        self.assertEqual(iriusrisk.name_cut_inside_a_word("n" * 251), "n" * 247 + "...")
        self.assertEqual(
            iriusrisk.name_cut_inside_a_word("threat", "web", "shop"), "threat (web, shop)"
        )

    def test_a_finding_s_words_lose_escapes_and_runs_of_space(self) -> None:
        self.assertEqual(
            findings.single_spaced_line(" \x1b[31mopen\x1b[0m  port\x85\t22\u00a0 "), "open port 22"
        )
        # Every caller passes a text; what is none is nothing, as for `one_line`.
        self.assertEqual(findings.single_spaced_line(cast(str, None)), "")

    def test_a_state_is_upper_case_words_joined_by_underscores(self) -> None:
        self.assertEqual(servicenow_records.upper_snake(" In  use "), "IN_USE")
        self.assertEqual(
            servicenow_records.upper_snake("end-of-life / retired"), "END_OF_LIFE_RETIRED"
        )
        self.assertEqual(servicenow_records.upper_snake(None), "")
        self.assertEqual(servicenow_records.upper_snake("s" * 100), "S" * 40)

    def test_a_shape_s_text_and_a_design_s_differ_by_their_set_alone(self) -> None:
        text = "<b>Orders</b>\u202e &amp; billing"
        self.assertEqual(lucidchart._one_line(text), "Orders \u202e & billing")
        self.assertEqual(lucidchart_design._one_line(text), "Orders & billing")
        self.assertEqual(
            (lucidchart.MAX_RAW_TEXT_LENGTH, lucidchart_design.MAX_RAW_LENGTH), (65536, 8192)
        )
        long = "word " * 20000
        self.assertEqual(len(lucidchart._one_line(long)), 65534)
        self.assertEqual(len(lucidchart_design._one_line(long)), 8189)


class TheReadersThatOnlyLookForAControlCharacterTest(unittest.TestCase):
    """A reader that refuses or removes a control character, each by its set."""

    def test_a_runtime_binding_s_id_holds_none_of_ascii_s(self) -> None:
        provider = c4.RUNTIME_PROVIDERS[0]
        level = "DeploymentNode"
        bound = c4.parse_runtime({"provider": provider, "resourceId": "vm-1"}, level, "x")
        self.assertEqual(bound.resource_id, "vm-1")
        for held in ("vm\x00-1", "vm\n-1", "vm\x7f-1"):
            with self.subTest(held=held), self.assertRaisesRegex(c4.C4Error, "printable"):
                c4.parse_runtime({"provider": provider, "resourceId": held}, level, "x")

    def test_a_cost_s_taxonomy_holds_none_of_latin_1_s(self) -> None:
        finops._taxonomy({"tbm_tower": "Compute", "tbm_sub_tower": "Servers"})
        for held in ("Com\x00pute", "Com\x7fpute", "Com\x85pute", "Com\x9fpute"):
            with self.subTest(held=held), self.assertRaises(finops._Rejected):
                finops._taxonomy({"tbm_tower": held})

    def test_a_design_s_resource_id_loses_the_marks_that_reorder_it(self) -> None:
        provider = c4.RUNTIME_PROVIDERS[0]
        data = {"provider": provider, "resource_id": "vm\u202e-\u2066 1\x00"}
        fields, _ = lucidchart_design.design_fields(data, "InfrastructureNode")
        self.assertEqual(fields[BINDING_RESOURCE_FIELD], "vm- 1")

    def test_the_name_an_old_release_cut_is_found_with_the_shape_s_set(self) -> None:
        self.assertEqual(
            lucidchart.name_cut_inside_a_word("a\x00b\u2028c\u202ed <i>e</i>", 9), "a b c\u202ed e"
        )
        self.assertEqual(lucidchart.name_cut_inside_a_word(7, 9), "")

    def test_a_vcenter_s_own_id_is_stripped_and_bounded(self) -> None:
        def answered(uuid: object) -> object:
            sessions = MagicMock()
            response = sessions.get.return_value.get.return_value
            response.status_code = 200
            response.json.return_value = {"about": {"instanceUuid": uuid}}
            return vmware_properties.read_instance_uuid(
                sessions, "https://vcenter.example.com", 5, logging.getLogger("test.text")
            )

        self.assertEqual(answered(" 5bd0-11ee "), "5bd0-11ee")
        self.assertEqual(answered("u" * 100), "u" * vmware_properties.MAX_TEXT_LENGTH)
        self.assertEqual(vmware_properties.MAX_TEXT_LENGTH, 64)
        for nothing in ("   ", "", None, 7):
            with self.subTest(nothing=nothing):
                self.assertIsNone(answered(nothing))

    def test_azure_migrate_takes_a_value_of_control_characters_for_unsaid(self) -> None:
        self.assertTrue(azure_migrate_reader.is_said(" x "))
        for unsaid in ("", "   ", "\x00", " \t\n ", None, 7):
            with self.subTest(unsaid=unsaid):
                self.assertFalse(azure_migrate_reader.is_said(unsaid))


if __name__ == "__main__":
    unittest.main()
