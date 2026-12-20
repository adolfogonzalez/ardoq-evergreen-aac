"""The dog-tag parser every connector stamps its nodes with (ADR 0022)."""

import re
import unittest
from typing import List
from unittest.mock import patch

from ardoq_sync.models import DOG_TAG_APM_KEYS, DOG_TAG_TRMP_KEYS
from ardoq_sync.utils import dog_tag
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_FIELDS,
    DOG_TAG_INVALID_FIELD,
    DOG_TAG_RAW_FIELD,
    MAX_DOG_TAG_TOKENS,
    MAX_TOKEN_LENGTH,
    dog_tag_values,
    normalize_dog_tag,
    normalize_tags,
    parse_dog_tag,
    read_dog_tag,
    stamp_dog_tag_fields,
    topic_dog_tags,
)

# The pattern the addresses were found with before, run over the whole value.
BEFORE = re.compile(r"[^\s@,;|<>]+@[^\s@,;|<>]+")


class TestNormalize(unittest.TestCase):
    def test_keys_are_upper_cased_and_need_five_digits(self) -> None:
        cases = {
            "APM12345": "APM12345",
            " apm12345 ": "APM12345",
            "trmp67890": "TRMP67890",
            "APM1234567": "APM1234567",
            "APM12": "",
            "APM-12345": "",
            "TRMP_bad": "",
            "TBD": "",
            "": "",
        }
        for token, expected in cases.items():
            with self.subTest(token=token):
                self.assertEqual(normalize_dog_tag(token), expected)

    def test_a_value_that_is_not_text_is_no_key(self) -> None:
        for value in (12345, None, True, ["APM12345"]):
            with self.subTest(value=value):
                self.assertEqual(normalize_dog_tag(value), "")


class TestParse(unittest.TestCase):
    def test_one_value_of_each_kind(self) -> None:
        tag = parse_dog_tag(["APM12345", "TRMP67890"])
        self.assertEqual((tag.apm, tag.trmp, tag.invalid), (("APM12345",), ("TRMP67890",), ()))

    def test_every_delimiter_splits_a_value(self) -> None:
        for raw in (
            "APM12345,TRMP67890",
            "apm12345__trmp67890",
            "APM12345;TRMP67890",
            "APM12345 | TRMP67890",
            "APM12345 TRMP67890",
        ):
            with self.subTest(raw=raw):
                tag = parse_dog_tag([raw])
                self.assertEqual((tag.apm, tag.trmp), (("APM12345",), ("TRMP67890",)))

    def test_lists_are_flattened_and_keys_sorted_without_repeats(self) -> None:
        tag = parse_dog_tag([["APM22222", "apm11111"], "APM22222"])
        self.assertEqual(tag.apm, ("APM11111", "APM22222"))

    def test_malformed_tokens_are_kept_for_data_quality(self) -> None:
        tag = parse_dog_tag(["APM12,APM-123, TRMP_bad;TBD|UNKNOWN"])
        self.assertEqual(tag.invalid, ("APM-123", "APM12", "TBD", "TRMP_bad", "UNKNOWN"))
        self.assertEqual((tag.apm, tag.trmp), ((), ()))
        self.assertTrue(tag.present)

    def test_a_tag_of_delimiters_alone_names_no_token(self) -> None:
        for nothing in ("", "   ", ",", " ; ", "__", "|", [",", ";"], None):
            with self.subTest(nothing=nothing):
                self.assertFalse(dog_tag.names_a_token({"dog-tag": nothing}))
        for something in ("APM12345", "tbd", ", tbd", ["", "x"]):
            with self.subTest(something=something):
                self.assertTrue(dog_tag.names_a_token({"dog-tag": something}))
        self.assertTrue(dog_tag.names_a_token({"dog-tag": ","}, {"dog-tag": "x"}))
        self.assertFalse(dog_tag.names_a_token({"env": "x"}, "text", None))

    def test_no_value_is_no_tag(self) -> None:
        self.assertFalse(parse_dog_tag([]).present)
        self.assertFalse(parse_dog_tag(["", "  ", None]).present)

    def test_tokens_and_their_lengths_are_bounded(self) -> None:
        tag = parse_dog_tag([",".join(f"bad{n}" for n in range(MAX_DOG_TAG_TOKENS * 2))])
        self.assertLessEqual(len(tag.invalid), MAX_DOG_TAG_TOKENS)
        long = parse_dog_tag(["x" * (MAX_TOKEN_LENGTH * 3)])
        self.assertLessEqual(max(len(token) for token in long.invalid), MAX_TOKEN_LENGTH)

    def test_control_characters_never_reach_a_field(self) -> None:
        tag = parse_dog_tag(["bad\x1btoken"])
        self.assertTrue(all(ord(ch) >= 0x21 for token in tag.invalid for ch in token))


class TestSources(unittest.TestCase):
    def test_every_key_spelling_is_read_without_regard_to_case(self) -> None:
        for key in (
            "dog-tag",
            "Dog-Tag",
            "dog_tag",
            "DOGTAG",
            "dog-tag-apm",
            "dog-tag-trmp",
            "u_dog_tag",
        ):
            with self.subTest(key=key):
                self.assertEqual(read_dog_tag({key: "APM12345"}).apm, ("APM12345",))

    def test_other_tags_are_ignored(self) -> None:
        self.assertFalse(read_dog_tag({"Owner": "APM12345", "env": "prod"}).present)

    def test_aws_key_value_lists_are_tags(self) -> None:
        tags = [{"Key": "dog-tag", "Value": "APM12345"}, {"Key": "Owner", "Value": "a@b.io"}]
        self.assertEqual(normalize_tags(tags), {"dog-tag": "APM12345", "Owner": "a@b.io"})
        self.assertEqual(dog_tag_values(tags), ["APM12345"])

    def test_several_sources_merge(self) -> None:
        tag = read_dog_tag({"dog-tag": "APM12345"}, {"dog_tag": "TRMP67890"}, None)
        self.assertEqual((tag.apm, tag.trmp), (("APM12345",), ("TRMP67890",)))

    def test_cmdb_reference_values_read_their_stored_value(self) -> None:
        tag = read_dog_tag({"u_dog_tag": {"value": "APM12345", "display_value": "Orders"}})
        self.assertEqual(tag.apm, ("APM12345",))

    def test_repository_topics_carry_the_tag_after_their_prefix(self) -> None:
        self.assertEqual(
            topic_dog_tags(["python", "dog-tag-apm12345", "Dog-Tag-trmp67890", 7]),
            ["apm12345", "trmp67890"],
        )


class TestStamp(unittest.TestCase):
    def test_fields_name_the_first_key_and_all_of_them(self) -> None:
        extra: dict[str, object] = {}
        stamp_dog_tag_fields(extra, {"dog-tag": "APM22222,APM11111,TRMP67890,TBD"})
        self.assertEqual(extra[DOG_TAG_APM_KEYS[0]], "APM11111")
        self.assertEqual(extra[DOG_TAG_APM_KEYS[1]], ["APM11111", "APM22222"])
        self.assertEqual(extra[DOG_TAG_TRMP_KEYS[0]], "TRMP67890")
        self.assertEqual(extra[DOG_TAG_INVALID_FIELD], ["TBD"])
        self.assertEqual(extra[DOG_TAG_RAW_FIELD], "APM22222,APM11111,TRMP67890,TBD")

    def test_a_valid_tag_carries_no_invalid_field_and_no_tag_no_field(self) -> None:
        valid: dict[str, object] = {}
        stamp_dog_tag_fields(valid, {"dog-tag": "APM12345"})
        self.assertNotIn(DOG_TAG_INVALID_FIELD, valid)
        untagged: dict[str, object] = {"keep": 1}
        stamp_dog_tag_fields(untagged, {"Owner": "x"})
        self.assertEqual(untagged, {"keep": 1})

    def test_a_tag_of_only_delimiters_is_invalid(self) -> None:
        # "," was a tag that named nothing and was not reported.
        self.assertEqual(parse_dog_tag([","]).invalid, (",",))
        self.assertEqual(parse_dog_tag([" ; "]).invalid, (";",))
        self.assertEqual(parse_dog_tag(["APM12345,"]).invalid, ())

    def test_stamping_from_the_nodes_own_fields_twice_gives_the_same_fields(self) -> None:
        # The stamped dog_tag_apm was read back as a tag, so the raw
        # field grew on every stamp.
        extra: dict[str, object] = {"dog_tag": "APM12345"}
        stamp_dog_tag_fields(extra, extra)
        first = dict(extra)
        stamp_dog_tag_fields(extra, extra)
        self.assertEqual(extra, first)
        self.assertEqual(extra[DOG_TAG_RAW_FIELD], "APM12345")

    def test_stamping_again_replaces_the_fields(self) -> None:
        extra: dict[str, object] = {}
        stamp_dog_tag_fields(extra, {"dog-tag": "APM12345,TBD"})
        stamp_dog_tag_fields(extra, {"dog-tag": "TRMP67890"})
        self.assertEqual(
            sorted(name for name in extra if name in DOG_TAG_FIELDS),
            sorted([*DOG_TAG_TRMP_KEYS, DOG_TAG_RAW_FIELD]),
        )

    def test_a_stamped_tag_is_written_to_its_fields(self) -> None:
        extra: dict[str, object] = {}
        tag = stamp_dog_tag_fields(extra, {"dog-tag": "APM12345,TRMP67890,bad"})
        self.assertEqual({name: extra[name] for name in tag.fields()}, dict(tag.fields()))
        self.assertEqual(tag.invalid, ("bad",))

    def test_a_mail_address_in_a_tag_is_not_kept(self) -> None:
        tag = parse_dog_tag(["APM12345 jane.doe@corp.example.com", "bob@corp;TBD"])
        self.assertEqual(tag.apm, ("APM12345",))
        self.assertEqual(tag.invalid, ("<address>", "TBD"))
        self.assertEqual(tag.raw, ("APM12345?<address>", "<address>;TBD"))
        fields = tag.fields()
        self.assertNotIn("jane", str(fields))
        self.assertNotIn("bob", str(fields))

    def test_the_whole_value_is_read_in_one_pass(self) -> None:
        # The pattern was quadratic in a run without an "@". Each character is now
        # looked at a bounded number of times, whatever the length. The looks are
        # counted, not timed, so a few thousand characters show it as well as
        # hundreds of thousands did, and the old pattern can still be asked what
        # it would have answered.
        looked: List[int] = [0]
        of_address = dog_tag._of_address

        def counted(character: str) -> bool:
            looked[0] += 1
            return of_address(character)

        def shapes(length: int) -> List[str]:
            return [
                "a" * length,
                ("b" * (length // 100) + " ") * 100,
                "c" * length + "@corp.example.com",
                "@" * length,
                "a@" * (length // 2),
                "@a" * (length // 2),
                ("d" * (length // 40 - 1) + "@") * 40,
                ("e" * (length // 80) + "@ ") * 80,
                "f" * (length // 2) + "@" + "g" * (length // 2),
            ]

        with patch.object(dog_tag, "_of_address", counted):
            for length in (4_000, 8_000):
                for value in shapes(length):
                    looked[0] = 0
                    redacted = dog_tag.redact_addresses(value)
                    self.assertLessEqual(looked[0], 3 * len(value) + 3, value[:20])
                    self.assertEqual(redacted, BEFORE.sub(dog_tag.ADDRESS_PLACEHOLDER, value))
            tag = parse_dog_tag(shapes(4_000)[:3])
        self.assertEqual(tag.raw[0], "a" * (MAX_TOKEN_LENGTH * 4))
        self.assertEqual(tag.raw[2], "<address>")

    def test_the_one_pass_bound_refuses_a_quadratic_reading(self) -> None:
        # What the old pattern did with a run that holds no "@": it read on from
        # every character of the run to the run's end. The bound the test above
        # holds the redaction to is one that reading breaks, so a return to it
        # fails there.
        def looks_of_the_old_pattern(text: str) -> int:
            looks = 0
            for start in range(len(text)):
                end = start
                while end < len(text) and dog_tag._of_address(text[end]):
                    looks += 1
                    end += 1
            return looks

        for length in (500, 1_000, 2_000):
            with self.subTest(length=length):
                run = "a" * length
                self.assertEqual(looks_of_the_old_pattern(run), length * (length + 1) // 2)
                self.assertGreater(looks_of_the_old_pattern(run), 3 * len(run) + 3)

    def test_an_address_of_any_length_is_replaced_whole_wherever_it_stands(self) -> None:
        raw_limit = MAX_TOKEN_LENGTH * 4
        for lead in range(raw_limit - 30, raw_limit + 1):
            text = "x" * lead + " jane.doe@corp.example.com " + "y" * 5_000
            with self.subTest(lead=lead):
                (raw,) = parse_dog_tag([text]).raw
                self.assertLessEqual(len(raw), raw_limit)
                for part in ("jane", "doe", "corp", "@"):
                    self.assertNotIn(part, raw)
        # An address longer than any the standard allows is still no part of the value.
        local = "jane.doe+" + "x" * 600
        tag = parse_dog_tag([f"APM12345 {local}@corp.example.com TRMP00001"])
        self.assertEqual(tag.raw, ("APM12345?<address>?TRMP00001",))
        self.assertEqual(
            (tag.apm, tag.trmp, tag.invalid), (("APM12345",), ("TRMP00001",), ("<address>",))
        )
        self.assertNotIn("jane", str(tag.fields()))
        # A key after a long address is still in the raw value.
        long_domain = "d" * 900
        (raw,) = parse_dog_tag([f"bob@{long_domain} APM12345"]).raw
        self.assertEqual(raw, "<address>?APM12345")

    def test_every_value_reads_as_the_pattern_read_it(self) -> None:
        def before(text: str, limit: int) -> str:
            replaced = BEFORE.sub(dog_tag.ADDRESS_PLACEHOLDER, text)
            return re.sub(r"[^\x21-\x7e]", "?", replaced[:limit])

        adversarial = [
            "",
            "@",
            "@@",
            "a@",
            "@b",
            "a@b",
            "a@b@c",
            "a@b@c@d",
            "a@@b",
            "a@b c@d",
            "a@b,c@d",
            "<a@b>",
            "a@b|c",
            " a@b ",
            "a@\tb",
            "a\u00a0@b",
            "a@\u2003b",
            "\u00e9@\u00e9",
            "a\x1c@b",
            "a\x85@b",
            "a@b\n",
            "x" * 700 + "@" + "y" * 700,
            "@" + "y" * 700,
            "x" * 700 + "@",
            ("ab@cd " * 300),
            ("ab@" * 300),
        ]
        for text in adversarial:
            with self.subTest(text=text[:24]):
                self.assertEqual(
                    dog_tag.redact_addresses(text), BEFORE.sub(dog_tag.ADDRESS_PLACEHOLDER, text)
                )
        # A fixed sequence of texts, of lengths well past each limit.
        alphabet = "ab@@ ,;|<>.\x01\u00e9\t\n\x1f\u00a0\u2028xyz0"
        state = 49
        for number in range(4_000):
            limit = (MAX_TOKEN_LENGTH, MAX_TOKEN_LENGTH * 4)[number % 2]
            letters: List[str] = []
            for _ in range(number * 7 % (limit * 5)):
                state = (state * 1103515245 + 12345) % 2**31
                letters.append(alphabet[(state >> 8) % len(alphabet)])
            text = "".join(letters)
            self.assertEqual(
                dog_tag.redact_addresses(text),
                BEFORE.sub(dog_tag.ADDRESS_PLACEHOLDER, text),
                repr(text),
            )
            self.assertEqual(dog_tag._shown(text, limit), before(text, limit), repr(text))
        # And many short ones, where every arrangement of a few characters turns up.
        for number in range(20_000):
            letters = []
            for _ in range(number % 13):
                state = (state * 1103515245 + 12345) % 2**31
                letters.append(alphabet[(state >> 8) % len(alphabet)])
            text = "".join(letters)
            self.assertEqual(
                dog_tag.redact_addresses(text),
                BEFORE.sub(dog_tag.ADDRESS_PLACEHOLDER, text),
                repr(text),
            )


if __name__ == "__main__":
    unittest.main()
