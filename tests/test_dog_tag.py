"""The dog-tag parser every connector stamps its nodes with (ADR 0022)."""

import unittest

from ardoq_sync.models import DOG_TAG_APM_KEYS, DOG_TAG_TRMP_KEYS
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


if __name__ == "__main__":
    unittest.main()
