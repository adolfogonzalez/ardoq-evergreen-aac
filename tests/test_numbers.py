"""Whole numbers read from outside text: ASCII digits only, of a bounded length."""

import asyncio
import io
import math
import random
import unittest
from decimal import Decimal
from fractions import Fraction
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch

import requests
from urllib3 import HTTPResponse

from ardoq_sync.api import acceptance
from ardoq_sync.api.core import querying
from ardoq_sync.api.problems import ApiProblem
from ardoq_sync.api.service import site_rotations
from ardoq_sync.architecture import (
    ardoq_blueprint,
    c4,
    pr_policy,
    repository,
    risk,
    scorecard,
    technology,
)
from ardoq_sync.canonical import data_quality, finops, identity_resolution, statements
from ardoq_sync.connectors import (
    active_placement,
    azure_migrate_dependencies,
    azure_migrate_vmware,
    gcp_identity,
    gcp_identity_facts,
    gcp_role_rules,
    kubernetes_openshift,
    network_exposure_azure,
    servicenow_business,
    servicenow_records,
    servicenow_vr,
    terraform_governance,
    vmware_properties,
)
from ardoq_sync.connectors.network_exposure_leaves import ALL_PORTS_SPAN
from ardoq_sync.data_architecture import rules
from ardoq_sync.masking import names, policy
from ardoq_sync.messaging import model as messaging_model
from ardoq_sync.messaging import rules as messaging_rules
from ardoq_sync.security_findings import model as findings_model
from ardoq_sync.sync import kubernetes_links, mapper, posture, rotation_posture
from ardoq_sync.utils import bounded_lists, security
from ardoq_sync.utils.numbers import (
    MAX_DIGITS,
    MAX_NUMBER_CHARS,
    ascii_digits_exceed,
    ascii_int,
    ascii_number,
    finite_float,
    is_ascii_digits,
    is_ascii_number,
    number_of,
    required_number,
)

# Each is a digit to ``str.isdigit``: a superscript two, which ``int`` refuses,
# and an Arabic-Indic and a fullwidth three, which ``int`` reads.
OTHER_DIGITS = ("\u00b2", "\u0663", "\uff13")
NOT_DIGITS = ("", " ", "abc", "-1", "+1", "1.0", "1 ", " 1", "1_000", "1e3", "0x1f", "\n1")


class IsAsciiDigitsTest(unittest.TestCase):
    def test_only_the_ten_ascii_digits_are_digits(self) -> None:
        for text in ("0", "7", "0123456789", "007", "9" * 5_000):
            with self.subTest(text=text[:12]):
                self.assertTrue(is_ascii_digits(text))

    def test_a_digit_of_another_script_is_not(self) -> None:
        for digit in OTHER_DIGITS:
            for text in (digit, f"1{digit}", f"{digit}1"):
                with self.subTest(text=text.encode("unicode_escape")):
                    self.assertTrue(text.isdigit())
                    self.assertFalse(is_ascii_digits(text))

    def test_anything_else_is_not(self) -> None:
        for text in NOT_DIGITS:
            with self.subTest(text=text):
                self.assertFalse(is_ascii_digits(text))


class AsciiIntTest(unittest.TestCase):
    def test_ascii_digits_are_read_as_int_reads_them(self) -> None:
        for text in ("0", "7", "42", "007", "65535", "0" * MAX_DIGITS, "9" * MAX_DIGITS):
            with self.subTest(text=text):
                self.assertEqual(ascii_int(text), int(text))

    def test_the_longest_number_fits_in_64_bits(self) -> None:
        self.assertEqual(MAX_DIGITS, 18)
        self.assertLess(int("9" * MAX_DIGITS), 2**63)

    def test_a_text_longer_than_the_bound_is_no_number(self) -> None:
        self.assertIsNone(ascii_int("1" * (MAX_DIGITS + 1)))
        # Longer than ``int`` itself reads, which raises on it.
        self.assertIsNone(ascii_int("9" * 5_000))

    def test_the_bound_is_the_caller_s_to_set(self) -> None:
        self.assertEqual(ascii_int("123", 3), 123)
        self.assertIsNone(ascii_int("1234", 3))
        self.assertEqual(ascii_int("1" * 19, 19), int("1" * 19))

    def test_a_digit_of_another_script_is_no_number(self) -> None:
        for digit in OTHER_DIGITS:
            for text in (digit, f"1{digit}", f"{digit}1"):
                with self.subTest(text=text.encode("unicode_escape")):
                    self.assertIsNone(ascii_int(text))

    def test_anything_else_is_no_number(self) -> None:
        for text in NOT_DIGITS:
            with self.subTest(text=text):
                self.assertIsNone(ascii_int(text))


class AsciiDigitsExceedTest(unittest.TestCase):
    def test_a_number_is_compared_with_the_limit(self) -> None:
        for text, limit, more in (
            ("0", 0, False),
            ("1", 0, True),
            ("2048", 2048, False),
            ("2049", 2048, True),
            ("9" * MAX_DIGITS, 10**MAX_DIGITS - 1, False),
            ("9" * MAX_DIGITS, 10**MAX_DIGITS - 2, True),
        ):
            with self.subTest(text=text, limit=limit):
                self.assertIs(ascii_digits_exceed(text, limit), more)

    def test_more_digits_than_a_number_is_read_from_is_more_than_any_limit(self) -> None:
        # The last is longer than ``int`` itself reads, which raises on it.
        for text in ("1" + "0" * MAX_DIGITS, "9" * 19, "9" * 5_000):
            with self.subTest(digits=len(text)):
                self.assertTrue(ascii_digits_exceed(text, 10**MAX_DIGITS - 1))

    def test_leading_zeros_count_for_nothing(self) -> None:
        self.assertFalse(ascii_digits_exceed("0002048", 2048))
        self.assertFalse(ascii_digits_exceed("0" * 30, 0))
        self.assertFalse(ascii_digits_exceed("0" * 5_000 + "2048", 2048))
        self.assertTrue(ascii_digits_exceed("0" * 30 + "2049", 2048))
        self.assertTrue(ascii_digits_exceed("0" * 5 + "9" * 19, 2048))

    def test_what_is_no_number_exceeds_nothing(self) -> None:
        for text in (*NOT_DIGITS, *OTHER_DIGITS, "9\u00b2", "\u0663" * 30):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertFalse(ascii_digits_exceed(text, 0))


# Every ordinary way to write a number: ``float`` reads each, and so does the
# reader. Each is also read with space about it.
ORDINARY_NUMBERS = (
    "0",
    "7",
    "007",
    "-7",
    "+7",
    "-0",
    "1.5",
    "-0.25",
    "+0.25",
    ".5",
    "5.",
    "-.5",
    "+.5",
    "0.0001",
    "1234.50",
    "86400",
    "1e3",
    "1E3",
    "1e+3",
    "1e-5",
    "8.4E4",
    "-2.5e2",
    "5.e1",
    ".5e1",
    "1e308",
    "18446744073709551615",
    "0.30000000000000004",
)
# What ``float`` or ``Decimal`` reads and no source means as a number.
NOT_A_NUMBER = ("nan", "NaN", "-nan", "sNaN", "nan123")
INFINITIES = ("inf", "-inf", "+inf", "Infinity", "-Infinity", "INF", "infinity")
UNDERSCORED = ("1_000", "1_0.5", "1e1_0", "1__0", "_1", "1_")
OTHER_SCRIPTS = (
    "\u0663",
    "1\u0663",
    "\u0661\u0662.\u0665",
    ".\u0665",
    "5.\u0665",
    "\uff11\uff12",
    "\u0967\u0968",
    "1e\u0663",
    "\u00b2",
)
# What neither reads.
NEVER_NUMBERS = (
    "",
    " ",
    "-",
    "+",
    ".",
    "--5",
    "+-5",
    "5-",
    "1.2.3",
    "e5",
    "1e",
    "1e+",
    "1ee5",
    "1e5e3",
    "1e5.0",
    "5 5",
    "1,000",
    "$5",
    "5%",
    "0x10",
    "abc",
)
# The four separators ``str.strip`` takes off and ``float`` does not.
SEPARATORS = ("\x1c", "\x1d", "\x1e", "\x1f")
SEPARATED = (
    "\x1c5",
    "12.50\x1f",
    "\x1e7\x1d",
    " \x1c5",
    "5\x1d ",
    *(f"{mark}5{mark}" for mark in SEPARATORS),
)
# Every character that is space to ``str.strip`` and every control character.
SPACE_AND_CONTROL = "".join(
    chr(point) for point in range(0x3001) if chr(point).isspace() or point < 0x20 or point == 0x7F
)
REFUSED = (*NOT_A_NUMBER, *INFINITIES, *UNDERSCORED, *OTHER_SCRIPTS, *NEVER_NUMBERS)


class AsciiNumberTest(unittest.TestCase):
    def test_every_ordinary_way_to_write_a_number_is_read_as_float_reads_it(self) -> None:
        for text in ORDINARY_NUMBERS:
            for spaced in (text, f" {text}", f"{text}\n", f"\t{text} ", f"\u00a0{text}\u2003"):
                with self.subTest(text=spaced.encode("unicode_escape")):
                    self.assertTrue(is_ascii_number(spaced))
                    self.assertEqual(ascii_number(spaced), float(spaced))

    def test_what_no_source_means_as_a_number_is_none(self) -> None:
        for text in REFUSED:
            for spaced in (text, f" {text} "):
                with self.subTest(text=spaced.encode("unicode_escape")):
                    self.assertFalse(is_ascii_number(spaced))
                    self.assertIsNone(ascii_number(spaced))

    def test_float_or_decimal_read_what_is_refused(self) -> None:
        # Each of these was a number to the conversion a place made itself.
        for text in (*NOT_A_NUMBER[:3], *INFINITIES, *UNDERSCORED[:2], *OTHER_SCRIPTS[:5]):
            with self.subTest(text=text.encode("unicode_escape")):
                float(text)
        for text in (*NOT_A_NUMBER, *INFINITIES[:5], *UNDERSCORED, *OTHER_SCRIPTS[:5]):
            with self.subTest(text=text.encode("unicode_escape")):
                Decimal(text)

    def test_the_space_about_a_number_is_the_space_float_takes(self) -> None:
        for text in (" 5\t", "\n5\r", "\x0b5\x0c", "\u00a05", "5\u2003", "\u30005\x85"):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertTrue(is_ascii_number(text))
                self.assertEqual(ascii_number(text), 5.0)
        # ``str.strip`` takes these four off and ``float`` raises on them.
        for text in SEPARATED:
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertRaises(ValueError, float, text)
                self.assertFalse(is_ascii_number(text))
                self.assertIsNone(ascii_number(text))
                # A place that strips the text itself hands a number.
                self.assertTrue(is_ascii_number(text.strip()))
                self.assertEqual(ascii_number(text.strip()), float(text.strip()))
        # A character ``float`` takes for nothing is no part of a number.
        for text in ("5\x00", "\x005", "5\x7f", "5 5", "5\x1c5", "\ud800", "5\udfff"):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertIsNone(ascii_number(text))

    def test_no_text_makes_either_reader_raise_and_the_two_agree(self) -> None:
        self.assertGreater(len(SPACE_AND_CONTROL), 50)
        for mark in (*SEPARATORS, "\x00", "\x0b", "\x85", "\u00a0", "\u2028", "\u3000"):
            self.assertIn(mark, SPACE_AND_CONTROL)
        letters = "0123456789" * 3 + "+-..eE" * 2 + "_naifNAIF\u0663\uff13" + SPACE_AND_CONTROL
        drawn = random.Random(66)  # noqa: S311
        numbers = 0
        for _ in range(40_000):
            length = drawn.randint(0, 9)
            text = "".join(
                drawn.choice(letters[:42] if drawn.random() < 0.8 else letters)
                for _ in range(length)
            )
            stated = is_ascii_number(text)
            number = ascii_number(text)
            if number is not None:
                numbers += 1
                self.assertTrue(stated, repr(text))
                self.assertTrue(math.isfinite(number), repr(text))
                self.assertEqual(number, float(text), repr(text))
            if stated:
                # What is a number in text is one to both conversions.
                self.assertEqual(float(text), float(Decimal(text.strip())), repr(text))
                self.assertTrue(text.strip().isascii(), repr(text))
                self.assertNotIn("_", text)
            else:
                self.assertIsNone(number, repr(text))
        self.assertGreater(numbers, 2_000)

    def test_a_text_is_bounded_without_the_space_about_it(self) -> None:
        self.assertEqual(MAX_NUMBER_CHARS, 64)
        longest = "9" * MAX_NUMBER_CHARS
        self.assertEqual(ascii_number(longest), float(longest))
        self.assertEqual(ascii_number(" " * 80 + longest + " " * 80), float(longest))
        for text in (longest + "9", "0." + "1" * 70, "0" * 70 + "5", "9" * 5_000):
            with self.subTest(length=len(text)):
                self.assertFalse(is_ascii_number(text))
                self.assertIsNone(ascii_number(text))
        self.assertEqual(ascii_number("12.5", 4), 12.5)
        self.assertIsNone(ascii_number("12.50", 4))

    def test_a_number_too_large_for_a_float_is_a_number_in_text_and_no_float(self) -> None:
        # ``float`` reads it as an infinity; ``Decimal`` holds it.
        for text in ("1e309", "-1e999", "1e99999"):
            with self.subTest(text=text):
                self.assertTrue(is_ascii_number(text))
                self.assertTrue(math.isinf(float(text)))
                self.assertIsNone(ascii_number(text))

    def test_a_float_is_finite_or_none(self) -> None:
        self.assertEqual(finite_float(3), 3.0)
        self.assertEqual(finite_float(-1.5), -1.5)
        self.assertEqual(finite_float(10**30), 1e30)
        for value in (float("nan"), float("inf"), float("-inf"), 10**400, -(10**400)):
            with self.subTest(value=repr(value)[:12]):
                self.assertIsNone(finite_float(value))


# Read as a number where each of these was asked for only ``.isascii()`` and
# ``.isdigit()``: nineteen digits, and more digits than ``int`` reads at all.
class StoreNumberTest(unittest.TestCase):
    """A value a store answered for a number column."""

    def test_text_is_read_as_a_number_in_text_is(self) -> None:
        for text in ORDINARY_NUMBERS:
            with self.subTest(text=text):
                self.assertEqual(number_of(text), float(text))
        for text in (*REFUSED, *SEPARATED, "9" * 65, "1e400"):
            with self.subTest(text=text[:20].encode("unicode_escape")):
                self.assertIsNone(number_of(text))

    def test_a_number_of_the_driver_is_finite_or_none(self) -> None:
        for value, expected in (
            (3, 3.0),
            (-2, -2.0),
            (0, 0.0),
            (4.5, 4.5),
            (10**70, 1e70),
            (Decimal("4.50"), 4.5),
            (Decimal("1E+3"), 1000.0),
            (Decimal("-0"), 0.0),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(number_of(value), expected)
        for held in (
            float("nan"),
            float("inf"),
            float("-inf"),
            10**400,
            Decimal("NaN"),
            Decimal("sNaN"),
            Decimal("Infinity"),
            Decimal("-Infinity"),
            Decimal("1E+400"),
        ):
            with self.subTest(held=repr(held)[:20]):
                self.assertIsNone(number_of(held))

    def test_anything_else_is_no_number(self) -> None:
        # ``float`` reads the first three as 1.0, 0.0 and 5.0; the text of the last is ``5``.
        for held in (True, False, b"5", bytearray(b"5"), None, [3], (3,), 3 + 0j, Fraction(5)):
            with self.subTest(held=repr(held)):
                self.assertIsNone(number_of(held))

    def test_a_scalar_type_of_a_driver_s_own_is_no_number_until_it_is_added(self) -> None:
        class Scalar:
            """As a numpy or pyarrow scalar answers: ``float`` reads it."""

            def __float__(self) -> float:
                return 4.5

            def __str__(self) -> str:
                return "4.5"

        self.assertEqual(float(Scalar()), 4.5)
        # Adding such a type to ``number_of`` is a decision, and changes this.
        self.assertIsNone(number_of(Scalar()))
        self.assertIsNone(data_quality._number(Scalar()))
        self.assertEqual(data_quality._count(Scalar()), 0)
        self.assertIsNone(rotation_posture._whole(Scalar()))
        self.assertRaises(ValueError, required_number, Scalar(), "a score")
        # A whole number no float holds raised at the score and the count.
        self.assertIsNone(data_quality._number(10**400))
        self.assertEqual(data_quality._count(10**400), 0)

    def test_a_number_that_has_to_be_there_is_read_or_raises(self) -> None:
        self.assertEqual(required_number("0.93", "a score"), 0.93)
        self.assertEqual(required_number(12, "hours"), 12.0)
        self.assertEqual(required_number(Decimal("1.5"), "hours"), 1.5)
        self.assertEqual(required_number(0, "hours"), 0.0)
        self.assertEqual(required_number(10**70, "hours"), 1e70)
        for held in ("nan", "inf", "1_0", "\u0663", "x", "", None, True, float("nan"), "secret-5"):
            with self.subTest(held=repr(held)):
                with self.assertRaises(ValueError) as refused:
                    required_number(held, "a score")
                self.assertEqual(str(refused.exception), "a score is not a finite number")


TOO_LONG = ("9" * 19, "0" * 19 + "7", "9" * 5_000)


class SitesTest(unittest.TestCase):
    """The places that read a number from a source's text. Each raised
    ``ValueError`` on a superscript digit, or took a digit of another script for
    one of an identifier, before it read through this module."""

    def test_a_port_range_is_ascii_digits(self) -> None:
        span = network_exposure_azure._span
        self.assertEqual(span("443"), (443, 443))
        self.assertEqual(span("80-90"), (80, 90))
        self.assertEqual(span("80-"), (80, 80))
        self.assertEqual(span("*"), ALL_PORTS_SPAN)
        for ports in ("\u00b2", "8\u00b2", "80-9\u00b2", "\u0663", "80-\u0663", "-80", "a-1"):
            with self.subTest(ports=ports.encode("unicode_escape")):
                self.assertIsNone(span(ports))
        self.assertIsNone(span("9" * 5_000))
        self.assertIsNone(span("80-" + "9" * 5_000))

    def test_a_version_is_ascii_digits(self) -> None:
        version_of = terraform_governance.version_of
        self.assertEqual(version_of("v1.02.3"), (1, 2, 3))
        self.assertEqual(version_of("1.2.3.4"), (1, 2, 3, 4))
        self.assertIsNone(version_of("1.2.3.4.5"))
        for text in ("1.\u00b2", "\u00b2", "1.\u0663.0", "1..2", "1.x", "1." + "9" * 5_000):
            with self.subTest(text=text[:12].encode("unicode_escape")):
                self.assertIsNone(version_of(text))

    def test_a_count_held_as_text_is_ascii_digits(self) -> None:
        self.assertEqual(posture._whole(" 12 "), 12)
        self.assertEqual(posture._whole(12), 12)
        for value in ("\u00b2", "1\u00b2", "\u0663", "", "-1", "9" * 5_000, None, True, 1.5):
            with self.subTest(value=repr(value)[:12]):
                self.assertEqual(posture._whole(value), 0)

    def test_a_registry_key_ends_in_ascii_digits(self) -> None:
        registry = {"AWS_Bucket_2": "x", "AWS_Queue_\u00b2": "x", "AWS_Topic_\u0663": "x"}
        self.assertEqual(list(scorecard._registered_types(registry)), [("AWS", "bucket")])

    def test_a_region_with_zones_ends_in_an_ascii_digit(self) -> None:
        self.assertTrue(rules._matches("us-east-1", "us-east-1a", True))
        self.assertFalse(rules._matches("eastus", "eastusa", True))
        self.assertFalse(rules._matches("east\u00b2", "east\u00b2a", True))
        self.assertFalse(rules._matches("east\u0663", "east\u0663a", True))


class BoundedSitesTest(unittest.TestCase):
    """The places that already asked for ASCII digits and converted with an
    ``int`` of their own. Each reads through this module now: the answer for
    one to eighteen ASCII digits is the one it gave, and a longer text, which
    four of them raised ``ValueError`` on, is no number."""

    def test_a_port_is_ordered_as_a_number_and_anything_else_as_a_name(self) -> None:
        order = azure_migrate_dependencies._order
        self.assertEqual(order("443"), (0, 443, ""))
        self.assertEqual(order("0080"), (0, 80, ""))
        self.assertEqual(order("9" * MAX_DIGITS), (0, int("9" * MAX_DIGITS), ""))
        for name in ("w3wp.exe", "", "\u00b2", "\u0663", *TOO_LONG):
            with self.subTest(name=name[:20].encode("unicode_escape")):
                self.assertEqual(order(name), (1, 0, name))
        self.assertEqual(
            sorted(["sshd", "9" * 5_000, "443", "80", "\u00b2"], key=order),
            ["80", "443", "9" * 5_000, "sshd", "\u00b2"],
        )

    def test_the_wait_an_export_asks_for_is_a_number_between_two_bounds(self) -> None:
        def waited(header: str) -> int:
            response = requests.Response()
            response.headers["Retry-After"] = header
            return azure_migrate_dependencies.DependencyExporter._retry_after(response)

        self.assertEqual(waited("7"), 7)
        self.assertEqual(waited("0"), azure_migrate_dependencies.MIN_POLL_SECONDS)
        self.assertEqual(waited("9" * MAX_DIGITS), azure_migrate_dependencies.MAX_POLL_SECONDS)
        for header in ("", "soon", "\u00b2", *TOO_LONG):
            with self.subTest(header=header[:20].encode("unicode_escape")):
                self.assertEqual(waited(header), azure_migrate_dependencies.DEFAULT_POLL_SECONDS)

    def test_a_port_kept_of_a_dependency_is_five_ascii_digits_at_most(self) -> None:
        numbers = azure_migrate_dependencies._numbers
        self.assertEqual(
            numbers("443, 0080, 65535, 123456, x, \u0663, 4\u00b2"), {"443", "0080", "65535"}
        )

    def test_a_model_s_reference_types_are_keyed_by_ascii_numbers(self) -> None:
        ids = mapper._reference_type_ids
        self.assertEqual(
            ids({"2": {"name": "Flow"}, "007": {"name": "Bond"}}), {"Flow": 2, "Bond": 7}
        )
        self.assertEqual(ids({"9" * MAX_DIGITS: {"name": "Flow"}}), {"Flow": int("9" * MAX_DIGITS)})
        self.assertEqual(
            ids([{"name": "Flow", "id": 3}, {"name": "Other", "type": 4}]), {"Flow": 3, "Other": 4}
        )
        # Ardoq writes the key in ASCII digits; what ``str.isdecimal`` and ``int``
        # also read (an Arabic-Indic three, fullwidth digits) names no type.
        for key in ("\u0663", "\uff11\uff12", "\u00b2", "x", "-1", "", *TOO_LONG):
            with self.subTest(key=key[:20].encode("unicode_escape")):
                self.assertEqual(ids({key: {"name": "Flow"}, "3": {"name": "Other"}}), {"Other": 3})

    def test_a_count_of_changed_rows_is_a_number_or_none(self) -> None:
        self.assertEqual(statements.affected_rows([["12"]]), 12)
        self.assertEqual(statements.affected_rows([[12]]), 12)
        self.assertEqual(statements.affected_rows([["9" * MAX_DIGITS]]), int("9" * MAX_DIGITS))
        for cell in ("", "1.0", "\u00b2", "\u0663", *TOO_LONG, None, True, 1.5):
            with self.subTest(cell=repr(cell)[:20]):
                self.assertIsNone(statements.affected_rows([[cell]]))

    def test_an_environment_label_ends_in_an_ascii_number(self) -> None:
        named = ardoq_blueprint.environment_named
        self.assertEqual(named("ENV-7"), ardoq_blueprint.environment_name(7))
        self.assertEqual(named("ENV-007"), ardoq_blueprint.environment_name(7))
        for label in ("ENV-", "ENV-x", "ENV-\u00b2", "ENV-\u0663", *(f"ENV-{n}" for n in TOO_LONG)):
            with self.subTest(label=label[:20].encode("unicode_escape")):
                self.assertEqual(named(label), label)

    def test_a_state_is_kept_under_an_ascii_number(self) -> None:
        state = policy.STATE_MASKED
        kept = {"2": state, "03": state}
        for key in ("\u00b2", "\u0663", "x", "", *TOO_LONG):
            with self.subTest(key=key[:20].encode("unicode_escape")):
                self.assertEqual(policy.recorded_states({**kept, key: state}), {2: state, 3: state})
                sent = {
                    policy.FLAT_SENT_STATE: {
                        name: {"state": state, "sources": ["cmdb"]} for name in ("2", key)
                    }
                }
                self.assertEqual(policy.recorded_flat_sent(sent, {2: state}), {2: {"cmdb"}})

    def test_a_count_of_entries_left_out_is_nine_ascii_digits_at_most(self) -> None:
        def left_out(digits: str) -> Optional[int]:
            return bounded_lists.left_out(
                bounded_lists.MORE_START + digits + bounded_lists.MORE_END
            )

        self.assertEqual(left_out("12"), 12)
        self.assertEqual(left_out("9" * bounded_lists.MAX_COUNT_DIGITS), 999_999_999)
        for digits in ("", "9" * (bounded_lists.MAX_COUNT_DIGITS + 1), "\u00b2", "\u0663", "1 "):
            with self.subTest(digits=digits.encode("unicode_escape")):
                self.assertIsNone(left_out(digits))

    def test_servicenow_s_whole_numbers_are_ascii_digits_within_their_bounds(self) -> None:
        sequence = servicenow_business.stage_sequence
        self.assertEqual(sequence({"order": "0012"}, "order"), 12)
        self.assertEqual(sequence({"order": "9999"}, "order"), 9999)
        self.assertEqual(servicenow_vr.risk_score({"risk_score": "100"}), 100)
        self.assertEqual(servicenow_vr.risk_score({"risk_score": "007"}), 7)
        self.assertEqual(
            servicenow_records.whole_number_of({"a": "x", "b": "9" * 15}, ["a", "b"]), int("9" * 15)
        )
        for text in ("10000", "00012", "\u00b2", "\u0663", "-1", "1.0"):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertIsNone(sequence({"order": text}, "order"))
        for text in ("101", "0100", "\u00b2", "\u0663"):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertIsNone(servicenow_vr.risk_score({"risk_score": text}))
        for text in ("9" * 16, "\u00b2", "\u0663"):
            with self.subTest(text=text.encode("unicode_escape")):
                self.assertIsNone(servicenow_records.whole_number_of({"a": text}, ["a"]))

    def test_a_vmware_version_and_build_are_ascii_digits_within_their_bounds(self) -> None:
        version, build = vmware_properties._version_key, vmware_properties._build_key
        self.assertEqual(version("8.0.3"), (8, 0, 3))
        self.assertEqual(version("08.999999"), (8, 999999))
        for text in ("", "8..3", "8.1234567", "8.\u00b2", "\u0663.0", "8.x", None, 8):
            with self.subTest(text=repr(text)):
                self.assertIsNone(version(text))
        self.assertEqual(build("24022510"), 24022510)
        self.assertEqual(build("9" * vmware_properties.MAX_BUILD_DIGITS), int("9" * 12))
        for text in (
            "",
            "9" * (vmware_properties.MAX_BUILD_DIGITS + 1),
            "\u00b2",
            "\u0663",
            5,
            None,
        ):
            with self.subTest(text=repr(text)):
                self.assertIsNone(build(text))

    def test_an_ascii_digit_beside_a_letter_of_another_script_is_a_word_of_its_own(self) -> None:
        # U+4E2D is a Han letter; the superscript two beside it is no digit.
        self.assertEqual(names.word_spans("\u4e2d42a7\u4e2d"), [(0, 1), (1, 5), (5, 6)])
        self.assertEqual(names.word_spans("\u4e2d42 \u4e2d"), [(0, 1), (1, 3), (4, 5)])

    def test_a_limit_is_a_number_within_its_two_bounds(self) -> None:
        bounded = querying._parse_bounded
        self.assertEqual(bounded("limit", None, 1, 100, 50), 50)
        for raw, number in (("1", 1), ("100", 100), ("007", 7)):
            with self.subTest(raw=raw):
                self.assertEqual(bounded("limit", raw, 1, 100, 50), number)
        for raw in ("0", "101", " 5", "5 ", "+5", "", "\u0663", *TOO_LONG):
            with self.subTest(raw=raw[:20].encode("unicode_escape")):
                with self.assertRaises(ApiProblem):
                    bounded("limit", raw, 1, 100, 50)

    def test_a_number_without_the_label_s_prefix_is_a_name(self) -> None:
        named = ardoq_blueprint.environment_named
        for value in ("7", "007", "4", "env-7"):
            with self.subTest(value=value):
                self.assertEqual(named(value), value)
        self.assertEqual(named("PROD"), ardoq_blueprint.environment_name(4))

    def test_a_count_of_changed_rows_with_space_about_it_is_none(self) -> None:
        for cell in (" 12", "12 ", "12\n", "\t12"):
            with self.subTest(cell=repr(cell)):
                self.assertIsNone(statements.affected_rows([[cell]]))

    def test_the_environment_of_priority_nought_keeps_its_state(self) -> None:
        state = policy.STATE_MASKED
        self.assertEqual(policy.recorded_states({"0": state, "1": state}), {0: state, 1: state})
        sent = {
            policy.FLAT_SENT_STATE: {
                "0": {"state": state, "sources": ["cmdb"]},
                "1": {"state": state, "sources": ["other"]},
            }
        }
        self.assertEqual(
            policy.recorded_flat_sent(sent, {0: state, 1: state}), {0: {"cmdb"}, 1: {"other"}}
        )

    def test_a_cluster_s_versions_are_ordered_by_ascii_numbers(self) -> None:
        rank = kubernetes_openshift._version_rank
        self.assertEqual(rank("4.14.3"), ((4, 14, 3), 1, "4.14.3"))
        self.assertEqual(rank("4.14.3-rc.1"), ((4, 14, 3), 0, "4.14.3-rc.1"))
        self.assertEqual(rank("1.2.3.4"), ((1, 2, 3), 1, "1.2.3.4"))
        # A candidate's own number is no part of the version's.
        self.assertEqual(rank("4.14-rc.2"), ((4, 14), 0, "4.14-rc.2"))
        longest = "4." + "9" * MAX_DIGITS
        self.assertEqual(rank(longest), ((4, int("9" * MAX_DIGITS)), 1, longest))
        # A number longer than one is read from, the last longer than ``int``
        # reads at all, which raised here: the version has no numbers.
        for version in ("4." + "9" * 19, "4.1." + "9" * 19, "4." + "9" * 5_000):
            with self.subTest(digits=len(version)):
                self.assertEqual(rank(version), ((), 1, version))
        # A digit of another script, which ``\d`` matched and ``int`` read as
        # a three, is part of no number.
        self.assertEqual(rank("4.\u0663.1"), ((4, 1), 1, "4.\u0663.1"))
        self.assertEqual(rank("4.1\u00b2"), ((4, 1), 1, "4.1\u00b2"))
        self.assertEqual(
            sorted(["4.14.3", "4." + "9" * 19, "4.9.0", "4.14.3-rc.1"], key=rank),
            ["4." + "9" * 19, "4.9.0", "4.14.3-rc.1", "4.14.3"],
        )


def _answering(rows: List[Dict[str, Any]]) -> Any:
    async def fetch(query: object) -> List[Dict[str, Any]]:
        return rows

    return fetch


def _answering_statement(wanted: str, rows: List[List[Any]]) -> Any:
    def paged(statement: str, *rest: object) -> List[List[Any]]:
        return rows if statement is wanted else []

    return paged


class NumberSitesTest(unittest.TestCase):
    """The places that read a number with a fraction from a source's text.
    Each read it with ``float`` or ``Decimal`` and reads every ordinary form as
    it did; what those two also read (``nan``, an infinity, an underscore, the
    digits of another script) and a text past the bound is no number."""

    NO_NUMBER = (*NOT_A_NUMBER, *INFINITIES, *UNDERSCORED, *OTHER_SCRIPTS, "9" * 65)

    def test_a_duration_is_a_number_of_seconds_or_days(self) -> None:
        hours = messaging_rules._hours
        self.assertEqual(hours("86400s", "seconds"), 24.0)
        self.assertEqual(hours("5400.5s", "seconds"), 1.5)
        self.assertEqual(hours("7", "days"), 168.0)
        self.assertEqual(hours(3600, "seconds"), 1.0)
        self.assertEqual(hours(0.5, "days"), 12.0)
        self.assertEqual(hours("0", "seconds"), 0.0)
        for text, expected in (
            ("+3600", 1.0),
            (" 3600 ", 1.0),
            ("3.6e3", 1.0),
            ("3600.", 1.0),
            (".5", 0.0),
            ("3600\n", 1.0),
        ):
            with self.subTest(text=repr(text)):
                self.assertEqual(hours(text, "seconds"), expected)
                self.assertEqual(hours(f"{text.rstrip()}s", "seconds"), expected)
        # One ``s`` is the unit; a second is no part of a number.
        self.assertIsNone(hours("5ss", "seconds"))
        for text in (*self.NO_NUMBER, "-5", "1e400", "abc", ""):
            for value in (text, f"{text}s"):
                with self.subTest(value=value[:20].encode("unicode_escape")):
                    self.assertIsNone(hours(value, "seconds"))
        # A JSON document may hold each of these; the last raised OverflowError.
        for held in (float("nan"), float("inf"), -1, 10**400, True, None, [3600]):
            with self.subTest(held=repr(held)[:12]):
                self.assertIsNone(hours(held, "seconds"))
                self.assertIsNone(hours(held, "days"))

    def test_a_number_field_holds_a_finite_number(self) -> None:
        name = messaging_model.NUMBER_FIELDS[0]
        typed = messaging_rules._typed
        self.assertEqual(typed(name, "12"), 12)
        self.assertEqual(typed(name, "1.5"), 1.5)
        self.assertEqual(typed(name, 7), 7)
        self.assertEqual(typed(name, 10**30), 10**30)
        self.assertEqual(typed(name, "18446744073709551615"), 18446744073709551616)
        for text, expected in ((" 12 ", 12), ("+12", 12), ("1.2e1", 12), ("12.", 12), (".5", 0.5)):
            with self.subTest(text=repr(text)):
                self.assertEqual(typed(name, text), expected)
        for text in (*self.NO_NUMBER, "1e400", "abc"):
            with self.subTest(text=text[:20].encode("unicode_escape")):
                self.assertIsNone(typed(name, text))
        for value in (float("nan"), float("inf"), float("-inf"), 10**400, True):
            with self.subTest(value=repr(value)[:12]):
                self.assertIsNone(typed(name, value))

    def test_a_coverage_is_a_percentage_in_any_ordinary_form(self) -> None:
        def coverage(value: object) -> Optional[float]:
            return finops._coverage({finops.COVERAGE_FIELD: value})

        for value, expected in (
            ("99.5", 99.5),
            (" 100 ", 100.0),
            ("+5", 5.0),
            (".5", 0.5),
            ("5.", 5.0),
            ("1e1", 10.0),
            ("1e-5", 1e-05),
            (0, 0.0),
            (1e-05, 1e-05),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(coverage(value), expected)
        self.assertIsNone(coverage(None))
        for value in (*self.NO_NUMBER, "abc", "1,000", "5%", float("nan"), float("inf")):
            with self.subTest(value=repr(value)[:20]):
                with self.assertRaises(finops._Rejected) as refused:
                    coverage(value)
                self.assertEqual(
                    (refused.exception.reason, refused.exception.detail),
                    (finops.INVALID_COVERAGE, "not a number"),
                )
        for value in ("101", "-1", "1e3", "1e400", 101, -0.5):
            with self.subTest(value=repr(value)):
                with self.assertRaises(finops._Rejected) as refused:
                    coverage(value)
                self.assertEqual(refused.exception.detail, "not a percentage from 0 to 100")

    def test_an_amount_is_a_number_in_any_ordinary_form(self) -> None:
        def amount(value: object) -> Optional[str]:
            return finops._amount({"actual_cost": value}, "actual_cost")

        for value, expected in (
            ("1234.5", "1234.5000"),
            ("-0.00005", "-0.0000"),
            ("1.5E3", "1500.0000"),
            ("+5", "5.0000"),
            (".5", "0.5000"),
            ("5.", "5.0000"),
            (" 12 ", "12.0000"),
            (1e-05, "0.0000"),
            (12, "12.0000"),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(amount(value), expected)
        for value in (*self.NO_NUMBER, "abc", "1,000", "$5", float("nan"), float("inf")):
            with self.subTest(value=repr(value)[:20]):
                with self.assertRaises(finops._Rejected) as refused:
                    amount(value)
                self.assertEqual(
                    (refused.exception.reason, refused.exception.detail),
                    (finops.INVALID_AMOUNT, "actual_cost is not a number"),
                )
        for value in ("1e15", 1e15, "-1e15", "9" * 16):
            with self.subTest(value=repr(value)):
                with self.assertRaises(finops._Rejected) as refused:
                    amount(value)
                self.assertIn("finite amount", refused.exception.detail)

    def test_a_servicenow_amount_is_a_number_in_any_ordinary_form(self) -> None:
        amount = servicenow_records._amount
        for text, expected in (
            (" 84000.00 ", "84000.00"),
            ("8.4E4", "8.4E+4"),
            ("-5", "-5"),
            ("+5", "5"),
            (".5", "0.5"),
            ("5.", "5"),
        ):
            with self.subTest(text=repr(text)):
                self.assertEqual(str(amount(text)), expected)
        for held in (None, "", " ", "8 4", "1,000", "$5", *self.NO_NUMBER, "1e15", "1e999"):
            with self.subTest(held=repr(held)[:20]):
                self.assertIsNone(amount(held))
        self.assertIsNone(servicenow_records.amount_of({"cost": "\u0663"}, ("cost",)))
        self.assertEqual(str(servicenow_records.amount_of({"cost": "3"}, ("cost",))), "3.0000")

    def test_a_scorecard_s_number_is_finite(self) -> None:
        number = scorecard._number
        for value, expected in (
            (" 12.5 ", 12.5),
            ("-3", -3.0),
            ("+3", 3.0),
            (".5", 0.5),
            ("3.", 3.0),
            ("1e3", 1000.0),
            (7, 7.0),
            (10**30, 1e30),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(number(value), expected)
        for held in (
            *self.NO_NUMBER,
            "1e400",
            "abc",
            float("nan"),
            float("inf"),
            10**400,
            True,
            None,
            [1],
        ):
            with self.subTest(held=repr(held)[:20]):
                self.assertIsNone(number(held))

    def test_a_scorecard_rule_states_a_finite_number(self) -> None:
        def condition(value: object) -> object:
            return scorecard._condition({"condition": {scorecard.AT_LEAST: value}}, "rule")

        self.assertEqual(condition(5), (scorecard.AT_LEAST, 5))
        # The first two loaded; the last raised OverflowError.
        for value in (float("nan"), float("inf"), 10**400):
            with self.subTest(value=repr(value)[:12]):
                with self.assertRaises(scorecard.ScorecardRuleError):
                    condition(value)

    def test_a_size_azure_migrate_reports_is_finite_and_not_negative(self) -> None:
        number = azure_migrate_vmware._number
        self.assertEqual(number(5), 5.0)
        self.assertEqual(number(0), 0.0)
        self.assertEqual(number(1.5), 1.5)
        for value in (-1, -0.5, float("nan"), float("inf"), 10**400, True, "5", None):
            with self.subTest(value=repr(value)[:12]):
                self.assertIsNone(number(value))

    def test_the_wait_the_api_asks_of_its_acceptance_check_is_a_finite_number(self) -> None:
        def waited(headers: Dict[str, str]) -> float:
            return acceptance.AcceptanceCheck._poll_seconds(MagicMock(headers=headers))

        low, high = acceptance.MIN_POLL_SECONDS, acceptance.MAX_POLL_SECONDS
        self.assertEqual(waited({}), low)
        for header, expected in (
            ("30", 30.0),
            ("7.5", 7.5),
            (" 30 ", 30.0),
            ("+30", 30.0),
            ("3e1", 30.0),
            ("900", high),
            ("1e3", high),
            ("-900", low),
        ):
            with self.subTest(header=header):
                self.assertEqual(waited({"Retry-After": header}), expected)
        # ``nan`` was waited for as it was, which ``time.sleep`` raises on.
        for header in (*self.NO_NUMBER, "1e400", "soon", "++30"):
            with self.subTest(header=header[:20].encode("unicode_escape")):
                self.assertEqual(waited({"Retry-After": header}), low)

    def test_a_number_with_a_separator_about_it_is_read_as_it_always_was(self) -> None:
        name = messaging_model.NUMBER_FIELDS[0]
        low = acceptance.MIN_POLL_SECONDS
        for text in SEPARATED:
            with self.subTest(text=text.encode("unicode_escape")):
                # ``float`` read the text as it came, and raised: no number.
                self.assertIsNone(messaging_rules._hours(text, "seconds"))
                self.assertIsNone(messaging_rules._hours(text, "days"))
                self.assertIsNone(messaging_rules._hours(f"{text}s", "seconds"))
                self.assertIsNone(messaging_rules._typed(name, text))
                self.assertIsNone(rotation_posture._whole(text))
                self.assertIsNone(data_quality._number(text))
                self.assertEqual(data_quality._count(text), 0)
                wait = acceptance.AcceptanceCheck._poll_seconds(
                    MagicMock(headers={"Retry-After": text})
                )
                self.assertEqual(wait, low)
                # ``str.strip`` took the separator off first: the number.
                stated = float(text.strip())
                self.assertEqual(scorecard._number(text), stated)
                self.assertEqual(finops._coverage({finops.COVERAGE_FIELD: text}), stated)
                self.assertEqual(
                    Decimal(finops._amount({"actual_cost": text}, "actual_cost") or "x"),
                    Decimal(text.strip()),
                )
                self.assertEqual(servicenow_records._amount(text), Decimal(text.strip()))

    def test_a_score_of_the_data_quality_views_is_a_finite_number_or_none(self) -> None:
        number, count = data_quality._number, data_quality._count
        for value, expected in (
            ("87.46", 87.5),
            (" 87.46 ", 87.5),
            ("+3", 3.0),
            ("1e2", 100.0),
            (87.46, 87.5),
            (3, 3.0),
            (Decimal("87.46"), 87.5),
            (10**70, 1e70),
            ("0", 0.0),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(number(value), expected)
        self.assertEqual(count("12"), 12)
        self.assertEqual(count(12), 12)
        self.assertEqual(count("12.0"), 12)
        # ``int`` raised on the first two of the numbers.
        for held in (
            float("nan"),
            float("inf"),
            Decimal("NaN"),
            *self.NO_NUMBER,
            "",
            None,
            "n/a",
            True,
            b"5",
        ):
            with self.subTest(held=repr(held)[:20]):
                self.assertIsNone(number(held))
                self.assertEqual(count(held), 0)

    def test_a_candidate_s_score_is_a_finite_number_or_the_run_fails(self) -> None:
        def scored(score: object) -> object:
            resolver = MagicMock()
            resolver._paged.side_effect = _answering_statement(
                identity_resolution.CANDIDATE_PAGE, [["a", "b", "rule", score]]
            )
            read = identity_resolution.IdentityResolver._read(resolver, MagicMock(), "run")
            return read[0][0].score

        # A statement's JSON result gives the score as text.
        for score in ("0.93", " 0.93 ", "9.3e-1", 0.93, Decimal("0.93")):
            with self.subTest(score=repr(score)):
                self.assertEqual(scored(score), 0.93)
        # ``float`` read the first four, and the candidates were clustered by them.
        for held in ("nan", "inf", "0_9", "\u0660.9", float("inf"), "high", "", None):
            with self.subTest(held=repr(held)):
                with self.assertRaises(ValueError) as refused:
                    scored(held)
                self.assertEqual(
                    str(refused.exception), "a candidate's score is not a finite number"
                )

    def test_hours_the_api_serves_are_finite_numbers_or_left_out(self) -> None:
        name = site_rotations.HOURS_FIELDS[0]

        def served(value: object) -> object:
            rows = MagicMock()
            rows.fetch = _answering([{"id": "a", name: value}])
            found = asyncio.run(site_rotations.WithHours(rows).fetch(MagicMock()))
            return found[0].get(name, "left out")

        for value, expected in (
            ("4.5", 4.5),
            (" 4.5 ", 4.5),
            ("+4", 4.0),
            ("4.5e0", 4.5),
            (4.5, 4.5),
            (4, 4.0),
            (Decimal("4.50"), 4.5),
            (10**70, 1e70),
            ("0", 0.0),
        ):
            with self.subTest(value=repr(value)):
                self.assertEqual(served(value), expected)
                self.assertIs(type(served(value)), float)
        # A JSON answer cannot hold ``NaN`` or an infinity, which were served.
        for held in (
            *self.NO_NUMBER,
            *SEPARATED,
            "n/a",
            "",
            None,
            float("nan"),
            float("inf"),
            Decimal("Infinity"),
            True,
            b"4",
        ):
            with self.subTest(held=repr(held)[:20]):
                self.assertEqual(served(held), "left out")

    def test_days_since_a_rotation_are_a_whole_number_or_none(self) -> None:
        whole = rotation_posture._whole
        self.assertEqual(whole("3"), 3)
        self.assertEqual(whole("3.0"), 3)
        self.assertEqual(whole(3.7), 3)
        self.assertEqual(whole(" 3 "), 3)
        self.assertEqual(whole(3), 3)
        self.assertEqual(whole(Decimal("3.9")), 3)
        self.assertEqual(whole("-3.7"), -3)
        self.assertEqual(whole(10**70), int(1e70))
        for held in (*self.NO_NUMBER, True, b"3", Decimal("Infinity")):
            with self.subTest(held=repr(held)[:20]):
                self.assertIsNone(whole(held))
        # ``int`` raises OverflowError on an infinity, which reached the caller.
        for value in ("inf", "-inf", "Infinity", "1e400", float("inf"), "nan", "x", None):
            with self.subTest(value=repr(value)):
                self.assertIsNone(whole(value))


# Each pattern with a text it finds a number in. ``\\d`` in a pattern over
# text matches the digits of every script; these match the ASCII ten.
DIGIT_PATTERNS = (
    (c4._ISO_DATE_PATTERN, "2026-01-31"),
    (pr_policy._RISK_REFERENCE_PATTERN, "RISK-12"),
    (repository._DECISION_FILE_PATTERN, "0001-a-decision.md"),
    (risk._RISK_ID_PATTERN, "RISK-12"),
    (risk._ISO_DATE_PATTERN, "2026-01-31"),
    (technology._CVE_PATTERN, "CVE-2026-12345"),
    (active_placement._GCP_ZONE, "europe-west1-b"),
    (azure_migrate_vmware._DAY, "2026-01-31T00:00:00Z"),
    (gcp_identity._FOLDER, "folders/123"),
    (gcp_identity._ORGANISATION, "organizations/123"),
    (gcp_identity_facts._DEFAULT_COMPUTE, "123-compute@developer.gserviceaccount.com"),
    (gcp_identity_facts._PROJECT_NUMBER, "projects/123"),
    (gcp_identity_facts._AGENT_NAME, "service-123"),
    (gcp_role_rules._VERSION_WORD, "v1beta"),
    (kubernetes_openshift._WEIGHT, "worker (50%)"),
    (kubernetes_openshift._NUMBER, "4"),
    (findings_model._DATE, "2026-01-31"),
    (kubernetes_links._GCP_ZONE, "europe-west1-b"),
    (security._DATE_DDMMYYYY, "31-01-2026"),
)


class DigitPatternsTest(unittest.TestCase):
    def test_each_pattern_finds_ascii_digits_and_no_digit_of_another_script(self) -> None:
        other = str.maketrans("0123456789", "".join(chr(0x0660 + n) for n in range(10)))
        for pattern, text in DIGIT_PATTERNS:
            with self.subTest(pattern=pattern.pattern):
                self.assertIsNotNone(pattern.search(text))
                self.assertIsNone(pattern.search(text.translate(other)))

    def test_a_tier_s_number_ends_at_a_digit_of_any_script(self) -> None:
        # The pattern keeps ``\\d`` in its lookahead, as it always had.
        terms = ((mapper._HIGH_RISK_TERMS, "tier 1"), (mapper._MEDIUM_RISK_TERMS, "tier 2"))
        for pattern, tier in terms:
            with self.subTest(tier=tier):
                self.assertIsNotNone(pattern.search(tier))
                self.assertIsNotNone(pattern.search(f"{tier} (mission critical)"))
                self.assertIsNone(pattern.search(f"{tier}0"))
                self.assertIsNone(pattern.search(f"{tier}\u0663"))


class _CountedBody(io.BytesIO):
    """A body that counts the reads asked of it."""

    asked = 0

    def read(self, size: Optional[int] = -1, /) -> bytes:
        self.asked += 1
        return super().read(size)

    def read1(self, size: Optional[int] = -1, /) -> bytes:
        self.asked += 1
        return super().read1(size)

    def readinto(self, buffer: Any, /) -> int:
        self.asked += 1
        return super().readinto(buffer)


class ResponseLengthTest(unittest.TestCase):
    """The bounded session every source reads through, and the wait a throttled
    request is sent again after."""

    def answered(self, declared: str, body: bytes, bound: int) -> Any:
        session = security.BoundedSession(bound)
        response = requests.Response()
        response.status_code = 200
        self.stream = _CountedBody(body)
        response.raw = HTTPResponse(body=self.stream, preload_content=False)
        response.headers["Content-Length"] = declared
        with patch("requests.Session.send", return_value=response):
            return session.send(MagicMock(), allow_redirects=False)

    def test_a_declared_length_past_the_bound_is_refused_before_the_body_is_read(self) -> None:
        # The last three have more digits than a number is read from, and the
        # last more than ``int`` reads at all: it raised ``ValueError`` here.
        for declared in ("9", "0009", "9" * MAX_DIGITS, "9" * 19, "0" * 30 + "9", "9" * 5_000):
            with self.subTest(digits=len(declared)):
                with self.assertRaises(security.ResponseTooLarge):
                    self.answered(declared, b"123456789", 8)
                self.assertEqual(self.stream.asked, 0)

    def test_a_declared_length_within_the_bound_is_read(self) -> None:
        for declared in ("5", "8", "0005", "0" * 30 + "5", "0" * 5_000):
            with self.subTest(digits=len(declared)):
                self.assertEqual(self.answered(declared, b"12345", 8).content, b"12345")

    def test_a_length_that_is_no_number_declares_nothing(self) -> None:
        for declared in ("", "abc", "\u00b2", "\u0663", "9\u00b2"):
            with self.subTest(declared=declared.encode("unicode_escape")):
                self.assertEqual(self.answered(declared, b"12345", 8).content, b"12345")
                with self.assertRaises(security.ResponseTooLarge):
                    self.answered(declared, b"123456789", 8)

    def waits(self, header: str) -> List[float]:
        slept: List[float] = []
        answers = [
            MagicMock(status_code=503, headers={"Retry-After": header}),
            MagicMock(status_code=200),
        ]
        security.send_repeated(lambda: answers.pop(0), sleep=slept.append)
        return slept

    def test_a_retry_after_is_a_number_of_seconds_up_to_the_cap(self) -> None:
        self.assertEqual(self.waits("7"), [7.0])
        self.assertEqual(self.waits("0"), [0.0])
        self.assertEqual(self.waits("9" * MAX_DIGITS), [security.RETRY_AFTER_MAX_SECONDS])
        for header in ("", "soon", "1.5", "\u00b2", "\u0663", *TOO_LONG):
            with self.subTest(header=header[:20].encode("unicode_escape")):
                self.assertEqual(self.waits(header), [security.DEFAULT_BACKOFF_FACTOR])


if __name__ == "__main__":
    unittest.main()
