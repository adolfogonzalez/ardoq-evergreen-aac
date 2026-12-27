"""Pseudonyms (ADR 0061): stable under one key, different under another, of the
shape their value has, and never the value."""

import hashlib
import hmac
import math
import re
import time
import unittest
from typing import Any, List, Tuple
from unittest.mock import patch

from ardoq_sync.masking.classification import name_values
from ardoq_sync.masking.names import PLACEHOLDERS
from ardoq_sync.masking.pseudonyms import (
    EMAIL_DOMAIN,
    KIND_COST,
    KINDS,
    NAME_PREFIX,
    Pseudonymizer,
    checked_key,
    split_values,
    to_the_cent,
)
from ardoq_sync.utils.bounded_lists import more
from ardoq_sync.utils.exceptions import ConfigurationError

KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
KEY = bytes.fromhex(KEY_HEX)
OTHER = bytes.fromhex("ff" * 32)
SUBSCRIPTION = "0f8fad5b-d9cb-469f-a165-70867728950e"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
EMAIL = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")


class KeyTest(unittest.TestCase):
    def test_a_key_is_sixty_four_hexadecimal_digits(self) -> None:
        self.assertEqual(checked_key(f" {KEY_HEX.upper()} ", "K"), KEY)

    def test_any_other_key_is_refused_without_being_shown(self) -> None:
        for value in ("", "abc", KEY_HEX[:-1], KEY_HEX + "0", "z" * 64, None, 12):
            with self.subTest(value=value):
                with self.assertRaises(ConfigurationError) as raised:
                    checked_key(value, "ARDOQ_MASKING_KEY")
                self.assertIn("ARDOQ_MASKING_KEY", str(raised.exception))
                if value:
                    self.assertNotIn(str(value), str(raised.exception))

    def test_a_pseudonymizer_never_shows_its_key(self) -> None:
        shown = repr(Pseudonymizer(KEY))
        self.assertNotIn(KEY_HEX, shown)
        self.assertNotIn(str(KEY), shown)
        with self.assertRaises(ConfigurationError):
            Pseudonymizer(b"short")


class PseudonymTest(unittest.TestCase):
    def setUp(self) -> None:
        self.masker = Pseudonymizer(KEY)

    def test_the_digest_is_hmac_sha256_of_kind_and_value(self) -> None:
        expected = hmac.new(KEY, b"name:vm-prod-01", hashlib.sha256).hexdigest()
        self.assertEqual(self.masker.digest("name", "vm-prod-01"), expected)

    def test_the_same_value_gives_the_same_pseudonym_under_one_key(self) -> None:
        values: List[Tuple[str, Any]] = [
            ("name", "vm-prod-01"),
            ("email", "john.smith@corp.example"),
            # A UUID shows its last four under any key (below).
            ("id", "TAGFAKE77"),
            ("ip", "10.1.2.3"),
            ("cost", 1234.5),
            ("text", "owner bob@corp.example on 10.1.2.3"),
            ("name_list", "a, b; c"),
            ("unclassified", "anything"),
        ]
        again = Pseudonymizer(KEY)
        other = Pseudonymizer(OTHER)
        for kind, value in values:
            with self.subTest(kind=kind):
                masked = self.masker.value(kind, value)
                self.assertNotEqual(masked, value)
                self.assertEqual(masked, again.value(kind, value))
                self.assertNotEqual(masked, other.value(kind, value))

    def test_every_kind_is_handled(self) -> None:
        for kind in sorted(KINDS):
            with self.subTest(kind=kind):
                self.assertIsInstance(self.masker.value(kind, "some value"), str)

    def test_what_holds_nothing_stays(self) -> None:
        for kind in sorted(KINDS):
            for value in (None, "", True, False):
                with self.subTest(kind=kind, value=value):
                    self.assertEqual(self.masker.value(kind, value), value)

    def test_a_word_for_no_value_stays_alone_or_in_a_list(self) -> None:
        for kind in sorted(KINDS):
            for word in (*sorted(PLACEHOLDERS), "NOT REPORTED", "none"):
                with self.subTest(kind=kind, word=word):
                    self.assertEqual(self.masker.value(kind, word), word)
        self.assertEqual(
            self.masker.value("name_list", "alice; None, Not reported"),
            f"{self.masker.name('alice')}, None, Not reported",
        )
        self.assertNotEqual(self.masker.value("name", "Unknown Server"), "Unknown Server")
        # Only the word whole is one, with its letters A to Z in any case: a
        # space or a line break around it, or a letter beyond ASCII that a
        # fold of Unicode would make one of them, makes it a value.
        for kind in ("name", "id", "email"):
            for value in (" None", "None\n", "Not appl\u0130cable", "Un\u212anown"):
                with self.subTest(kind=kind, value=value):
                    self.assertNotEqual(self.masker.value(kind, value), value)

    def test_plain_values_stay(self) -> None:
        for value in ("eastus", 3, 2.5, ["a"], {"a": "b"}):
            self.assertEqual(self.masker.value("plain", value), value)

    def test_a_name_is_a_prefix_and_twelve_digits(self) -> None:
        masked = self.masker.name("vm-prod-01")
        self.assertRegex(masked, rf"^{NAME_PREFIX}[0-9a-f]{{12}}$")
        self.assertNotEqual(masked, self.masker.name("VM-PROD-01"))

    def test_a_mail_address_stays_a_mail_address_whatever_its_case(self) -> None:
        masked = self.masker.email("John.Smith@Corp.Example")
        self.assertRegex(masked, EMAIL)
        self.assertTrue(masked.endswith(f"@{EMAIL_DOMAIN}"))
        self.assertEqual(masked, self.masker.email("john.smith@corp.example"))

    def test_an_identifier_keeps_its_shape(self) -> None:
        masked = self.masker.identifier(SUBSCRIPTION)
        self.assertRegex(masked, UUID)
        self.assertEqual(masked, self.masker.identifier(SUBSCRIPTION.upper()))
        self.assertRegex(self.masker.identifier("123456789012"), r"^[0-9]{12}$")
        self.assertNotEqual(self.masker.identifier("123456789012"), "123456789012")
        self.assertRegex(self.masker.identifier("my-project"), rf"^{NAME_PREFIX}[0-9a-f]{{12}}$")

    def test_an_identifier_a_reader_is_shown_keeps_its_last_four_characters(self) -> None:
        # A field's UUID or AWS account shows its last four, as text does; the
        # keyed pseudonym above is for what tells components apart.
        for value, shown in (
            (SUBSCRIPTION, "********-****-****-****-********950e"),
            (SUBSCRIPTION.upper(), "********-****-****-****-********950E"),
            (SUBSCRIPTION.replace("-", ""), "*" * 28 + "950e"),
            ("123456789012", "********9012"),
            ("1234-5678-9012", "****-****-9012"),
        ):
            with self.subTest(value=value):
                self.assertEqual(self.masker.shown_identifier(value), shown)
                self.assertEqual(self.masker.value("id", value), shown)
                self.assertEqual(
                    self.masker.value("id_list", f"{value}; {value}"), f"{shown}, {shown}"
                )
        # Anything else is its keyed pseudonym, and a number another number.
        self.assertEqual(self.masker.value("id", "TAGFAKE77"), self.masker.identifier("TAGFAKE77"))
        self.assertEqual(
            self.masker.value("id", "12345678901"), self.masker.identifier("12345678901")
        )
        self.assertIsInstance(self.masker.value("id", 123456789012), int)
        # A project's number of that shape is shown in part too, wherever
        # text writes it; a view replaces the project whole.
        for number, part in (
            ("123456789012", "********9012"),
            ("1234-5678-9012", "****-****-9012"),
        ):
            with self.subTest(project=number):
                for text in (f"project: {number}.5 in use", f"projects/{number}/zones/z1"):
                    self.assertEqual(self.masker.text(text), text.replace(number, part))
                identity = self.masker.text(f"projects/{number}/zones/z1", identity=True)
                self.assertEqual(identity, f"projects/{self.masker.identifier(number)}/zones/z1")

    def test_an_address_keeps_its_family_and_prefix_length(self) -> None:
        self.assertRegex(self.masker.address("52.1.2.3"), r"^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
        self.assertRegex(self.masker.address("52.1.2.0/24"), r"^10\.\d+\.\d+\.\d+/24$")
        self.assertRegex(
            self.masker.address("2001:db8::1/64"), r"^fd00:[0-9a-f:]+::[0-9a-f]{4}/64$"
        )

    def test_the_unspecified_addresses_stay(self) -> None:
        for value in ("0.0.0.0", "0.0.0.0/0", "::", "::/0"):  # noqa: S104
            self.assertEqual(self.masker.address(value), value)
            self.assertEqual(self.masker.value("ip_list", f"{value}, {value}"), f"{value}, {value}")

    def test_what_is_no_address_has_the_addresses_in_it_replaced(self) -> None:
        masked = self.masker.address("gateway at 52.1.2.3")
        self.assertTrue(masked.startswith("gateway at 10."))

    def test_a_cost_keeps_order_sign_zero_and_ratio(self) -> None:
        figures = [0, 10, 250.5, 1000, -40.25]
        masked = [self.masker.cost(figure) for figure in figures]
        self.assertEqual(masked[0], 0)
        self.assertLess(masked[4], 0)
        self.assertEqual(sorted(masked), [masked[4], masked[0], masked[1], masked[2], masked[3]])
        self.assertAlmostEqual(self.masker.cost(1000.0) / self.masker.cost(250.0), 4, places=2)
        self.assertIsInstance(masked[1], int)
        self.assertTrue(0.5 <= self.masker.cost_factor < 2.0)
        self.assertNotEqual(self.masker.cost_factor, Pseudonymizer(OTHER).cost_factor)

    def test_a_half_cent_is_rounded_as_a_sql_warehouse_rounds_it(self) -> None:
        # The answers of round(CAST(v AS DOUBLE), 2) on a SQL warehouse, 2026-12-27.
        for value, expected in (
            (1.005, 1.01),
            (2.675, 2.68),
            (-2.675, -2.68),
            (0.285, 0.29),
            (0.125, 0.13),
            (0.375, 0.38),
            # A figure keeps its cents up to a million billion, and no further.
            (1234567890.005, 1234567890.01),
        ):
            with self.subTest(value=value):
                self.assertEqual(to_the_cent(value), expected)
        for value in (1e15, 1.5e300, float("inf"), float("-inf")):
            self.assertEqual(to_the_cent(value), value)
        self.assertTrue(math.isnan(to_the_cent(float("nan"))))
        masks = Pseudonymizer(KEY)
        with patch.object(masks, "_cost_factor", 1.0):
            self.assertEqual(masks.cost(1.005), 1.01)
            self.assertEqual(masks.cost(3), 3)
            self.assertEqual(masks.value(KIND_COST, "1.005"), "1.01")

    def test_a_cost_held_as_text_stays_a_figure(self) -> None:
        self.assertRegex(self.masker.value("cost", "1234.50"), r"^\d+\.\d{2}$")
        self.assertNotEqual(self.masker.value("cost", "1234.50"), "1234.50")
        figure = self.masker.value("cost", "1234.50")
        # Every ordinary way to write the figure stays one, as it always was.
        for value in (" 1234.50 ", "+1234.50", "1234.5", "1.2345e3", "1234.50\n"):
            with self.subTest(value=repr(value)):
                self.assertEqual(self.masker.value("cost", value), figure)
        for value in (".5", "5.", "1e3", "-0.5"):
            with self.subTest(value=value):
                self.assertRegex(self.masker.value("cost", value), r"^-?[0-9]+\.[0-9]{2}$")
        self.assertTrue(self.masker.value("cost", "-1234.50").startswith("-"))
        # A figure of any length up to the bound of a number in text stays one.
        self.assertEqual(self.masker.value("cost", "1234.5000000000000000"), figure)
        self.assertEqual(self.masker.value("cost", "0" * 57 + "1234.50"), figure)
        for value in ("12345678.123456789012", "0." + "5" * 62, "7" * 64, " " + "7" * 64 + " "):
            with self.subTest(length=len(value)):
                self.assertRegex(self.masker.value("cost", value), r"^[0-9]+\.[0-9]{2}$")
        for value in ("0" * 58 + "1234.50", "7" * 65, "0." + "5" * 63):
            with self.subTest(length=len(value)):
                self.assertTrue(self.masker.value("cost", value).startswith(NAME_PREFIX))
        # What ``float`` also reads and is no figure is masked as a name is.
        for value in (
            "about a thousand",
            "nan",
            "inf",
            "-inf",
            "1e400",
            "1_234",
            "+-5",
            "\u0661\u0662\u0663",
            "\uff11\uff12",
            "9" * 65,
            # ``float`` raises on a separator about a number: a name.
            "\x1c5",
            "12.50\x1f",
            "\x1e7\x1d",
            "\x1d5\x1d",
        ):
            with self.subTest(value=value.encode("unicode_escape")):
                self.assertTrue(self.masker.value("cost", value).startswith(NAME_PREFIX))

    def test_free_text_keeps_its_words_and_loses_what_identifies(self) -> None:
        text = (
            f"VM in /subscriptions/{SUBSCRIPTION.upper()}/resourceGroups/rg owned by "
            "Bob.Jones@corp.example at 52.1.2.3 and 2001:db8::1, role "
            "arn:aws:iam::123456789012:role/reader, projects/acme-prod-1/zones/a, "
            "ocid1.tenancy.oc1..aaaabbbbcccc, at 10:20:30 on version 1.2.3"
        )
        masked = self.masker.text(text)
        for secret in (
            SUBSCRIPTION.upper(),
            "Bob.Jones",
            "corp.example",
            "52.1.2.3",
            "2001:db8::1",
            "123456789012",
            "acme-prod-1",
            "aaaabbbbcccc",
        ):
            self.assertNotIn(secret, masked)
        for kept in ("VM in /subscriptions/", "/resourceGroups/masked-", ":role/masked-"):
            self.assertIn(kept, masked)
        self.assertIn(" owned by u-", masked)
        self.assertIn("at 10:20:30 on version 1.2.3", masked)
        self.assertIn("ocid1.tenancy.oc1..", masked)
        self.assertIn("/subscriptions/********-****-****-****-********950E/", masked)
        self.assertIn(":********9012:role/", masked)
        self.assertIn(self.masker.email("bob.jones@corp.example"), masked)

    def test_a_resource_identifier_in_text_keeps_its_shape_and_loses_its_names(self) -> None:
        # The names of the group and the machine stood in an identifier whose
        # subscription was replaced; an account number outside an ARN stood
        # too. Of an ARN, its account and the name of an identity go; the name
        # of any other resource is read as it was written.
        name = self.masker.name
        arm = (
            f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-payments-prod/providers/"
            "Microsoft.Compute/virtualMachines/vm-pay-01"
        )
        self.assertEqual(
            self.masker.text(f"Owner on {arm}, twice"),
            "Owner on /subscriptions/********-****-****-****-********950e/resourceGroups/"
            f"{name('rg-payments-prod')}/providers/Microsoft.Compute/virtualMachines/"
            f"{name('vm-pay-01')}, twice",
        )
        # In a component's name, the subscription's keyed pseudonym.
        self.assertEqual(
            self.masker.text(f"Owner on {arm}, twice", identity=True),
            f"Owner on /subscriptions/{self.masker.identifier(SUBSCRIPTION)}/resourceGroups/"
            f"{name('rg-payments-prod')}/providers/Microsoft.Compute/virtualMachines/"
            f"{name('vm-pay-01')}, twice",
        )
        # A link carries the identifier with its slashes encoded, and the
        # pseudonyms stand between the separators it was written with.
        encoded = arm.replace("/", "%2F").replace("%2FresourceGroups", "%2fresourceGroups")
        self.assertEqual(
            self.masker.text(f"id={encoded} opened"),
            "id=%2Fsubscriptions%2F********-****-****-****-********950e%2fresourceGroups%2F"
            f"{name('rg-payments-prod')}%2Fproviders%2FMicrosoft.Compute%2FvirtualMachines%2F"
            f"{name('vm-pay-01')} opened",
        )
        account = "********9012"
        self.assertEqual(
            self.masker.text("arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc and"),
            f"arn:aws:ec2:eu-west-1:{account}:instance/i-0abc and",
        )
        self.assertEqual(
            self.masker.text("arn:aws:sqs:eu-west-1:123456789012:orders"),
            f"arn:aws:sqs:eu-west-1:{account}:orders",
        )
        self.assertEqual(self.masker.text("arn:aws:s3:::my-bucket"), "arn:aws:s3:::my-bucket")
        self.assertEqual(
            self.masker.text("arn:aws:iam::123456789012:user/ops/jo.fake"),
            f"arn:aws:iam::{account}:user/{name('ops/jo.fake')}",
        )
        # A policy AWS publishes names no account and stays.
        public = "arn:aws:iam::aws:policy/ReadOnlyAccess"
        self.assertEqual(self.masker.text(public), public)
        project = self.masker.identifier("pay-prod-123456")
        self.assertEqual(
            self.masker.text("roles/editor on project pay-prod-123456"),
            f"roles/editor on project {project}",
        )
        self.assertEqual(
            self.masker.text(
                "//compute.googleapis.com/projects/pay-prod-123456/zones/eu-a/instances/vm-1"
            ),
            f"//compute.googleapis.com/projects/{project}/zones/eu-a/instances/{name('vm-1')}",
        )
        self.assertEqual(self.masker.text("123456789012-compute"), f"{account}-compute")
        # A figure with twelve digits before its point is no account, nor is
        # what stands inside a longer run of digits or a version.
        for kept in ("202611010000.5", "1234567890123", "v1.123456789012"):
            self.assertEqual(self.masker.text(kept), kept)

    def test_an_address_inside_json_leaves_the_json_whole(self) -> None:
        masked = self.masker.text('{"owner":"bob@corp.example","n":1}')
        self.assertTrue(masked.startswith('{"owner":"u-'))
        self.assertTrue(masked.endswith(f'@{EMAIL_DOMAIN}","n":1}}'))

    def test_a_mail_address_a_url_encodes_is_given_its_pseudonym_encoded_the_same(self) -> None:
        masked = self.masker.text("?login_hint=jane.doe%40corp.example&prompt=login")
        encoded = self.masker.email("jane.doe@corp.example").replace("@", "%40")
        self.assertEqual(masked, f"?login_hint={encoded}&prompt=login")

    def test_a_version_alone_is_no_value_found_by_its_shape(self) -> None:
        # A value a field holds whole, which a tree's names are searched for.
        for kept in ("v10.20.30.40", "version 10.0.0.1", "Oracle 19.21.0.0"):
            self.assertFalse(self.masker.found_by_shape(kept), kept)
        for value in ("10.0.0.1", "jo@corp.example", "210987654321"):
            self.assertTrue(self.masker.found_by_shape(value), value)

    def test_a_long_text_without_anything_to_replace_is_read_once(self) -> None:
        text = "a" * 200_000 + " " + "1." * 50_000
        self.assertEqual(self.masker.text(text), text)

    def test_a_host_named_in_text_is_replaced_and_a_public_name_stays(self) -> None:
        name = self.masker.name
        for host in (
            "sqlprod-07.corp.example.com",
            "web01.corp",
            "DB-1.Internal",
            "nas.home.lan",
            "api.payments.example.co.uk",
        ):
            with self.subTest(host=host):
                self.assertEqual(
                    self.masker.text(f"Runs on {host}, port 1433."),
                    f"Runs on {name(host)}, port 1433.",
                )
        for kept in (
            "see github.com and example.org",
            "table main.sales.orders in file notes.txt at version 1.2.3",
            "//compute.googleapis.com/ and topology.kubernetes.io/zone",
            "Microsoft.Compute/virtualMachines",
            "one word host sqlprod07",
        ):
            with self.subTest(kept=kept):
                self.assertEqual(self.masker.text(kept), kept)
        # The mail address is replaced whole, as an address, not as a host.
        masked = self.masker.text("ask ada@mail.corp.example.com")
        self.assertEqual(masked, f"ask {self.masker.email('ada@mail.corp.example.com')}")

    def test_a_long_run_of_labels_is_read_in_bounded_time(self) -> None:
        started = time.monotonic()
        for text in ("a." * 50_000, "a-" * 100_000, "x" * 200_000 + ".corp" * 2):
            self.masker.text(text)
        self.assertLess(time.monotonic() - started, 10.0)

    def test_a_list_kind_replaces_each_value(self) -> None:
        masked = self.masker.value("name_list", "alice; bob,carol")
        self.assertEqual(
            masked, ", ".join(self.masker.name(name) for name in ("alice", "bob", "carol"))
        )
        self.assertEqual(split_values(" a ;b , c "), ("a", "b", "c"))

    def test_lists_and_mappings_are_masked_value_by_value(self) -> None:
        self.assertEqual(
            self.masker.value("name", ["alice", {"lead": "bob"}, 3, None]),
            [
                self.masker.name("alice"),
                {"lead": self.masker.name("bob")},
                self.masker.number(3),
                None,
            ],
        )

    def test_numbers(self) -> None:
        self.assertEqual(self.masker.value("cost", 100), self.masker.cost(100))
        masked = self.masker.value("id", 123456789012)
        self.assertIsInstance(masked, int)
        self.assertNotEqual(masked, 123456789012)

    def test_a_number_under_any_other_sensitive_kind_is_replaced_and_not_scaled(self) -> None:
        # Scaled by the one factor of the key, a figure is given away by any
        # cost known both ways; a name, a text or a mail address held as a
        # number was not touched at all.
        factor = self.masker.cost_factor
        for kind in ("name", "name_list", "text", "email", "ip", "id", "unclassified"):
            with self.subTest(kind=kind):
                masked = self.masker.value(kind, 123456789012)
                self.assertIsInstance(masked, int)
                self.assertNotEqual(masked, 123456789012)
                self.assertNotEqual(masked, int(round(123456789012 * factor)))
                self.assertEqual(len(str(masked).zfill(12)), 12)
                self.assertEqual(masked, self.masker.value(kind, 123456789012))
        self.assertEqual(self.masker.value("plain", 123456789012), 123456789012)

    def test_a_replaced_number_keeps_its_sign_its_type_and_nothing_else(self) -> None:
        self.assertLess(self.masker.number(-987654), 0)
        self.assertIsInstance(self.masker.number(1234.5), float)
        self.assertNotEqual(self.masker.number(1234.5), round(1234.5 * self.masker.cost_factor, 2))
        self.assertLess(self.masker.number(1234.5), 10000)
        self.assertEqual(self.masker.number(0), 0)
        nan = self.masker.number(float("nan"))
        self.assertNotEqual(nan, nan)
        self.assertEqual(self.masker.number(float("inf")), float("inf"))
        other = Pseudonymizer(bytes.fromhex("22" * 32))
        self.assertNotEqual(self.masker.number(123456789012), other.number(123456789012))

    def test_a_mac_address_is_no_value_to_mask_and_stays(self) -> None:
        # A MAC address names a card, not a person, an account or a host.
        mac = "00:1A:2B:3C:4D:5E"
        self.assertEqual(self.masker.address(mac), mac)
        self.assertEqual(self.masker.text(f"nic {mac} of the host"), f"nic {mac} of the host")
        self.assertEqual(self.masker.text("nic-00-1a-2b-3c-4d-5e"), "nic-00-1a-2b-3c-4d-5e")
        # A time of day is no address either.
        self.assertEqual(self.masker.text("at 10:15:30 today"), "at 10:15:30 today")

    def test_any_other_value_is_masked_as_a_name(self) -> None:
        self.assertTrue(self.masker.value("name", (1, 2).__class__).startswith(NAME_PREFIX))


class UrlTest(unittest.TestCase):
    """A URL, such as a web site's binding, loses its host and keeps how the
    site is reached."""

    def setUp(self) -> None:
        self.masker = Pseudonymizer(KEY)

    def test_a_host_of_one_label_is_masked_as_a_name(self) -> None:
        # Free text keeps a host of one label: it has no shape to find it by.
        self.assertEqual(self.masker.text("https://shop:8080"), "https://shop:8080")
        self.assertEqual(
            self.masker.value("url", "https://shop:8080"),
            f"https://{self.masker.name('shop')}:8080",
        )
        self.assertEqual(
            self.masker.value("url", "http://intranet.corp.example.com"),
            f"http://{self.masker.name('intranet.corp.example.com')}",
        )

    def test_a_host_that_is_an_address_is_masked_as_an_address(self) -> None:
        self.assertEqual(
            self.masker.value("url", "http://203.0.113.7:80"),
            f"http://{self.masker.address('203.0.113.7')}:80",
        )
        self.assertEqual(
            self.masker.value("url", "https://[2001:db8::5]:443"),
            f"https://[{self.masker.address('2001:db8::5')}]:443",
        )

    def test_what_names_no_machine_stays(self) -> None:
        for value in ("http://*:80", "https://:443", "http://Unknown:80", "http://0.0.0.0:80"):
            with self.subTest(value=value):
                self.assertEqual(self.masker.value("url", value), value)

    def test_a_user_a_port_that_is_no_number_and_a_path_lose_what_they_name(self) -> None:
        masked = self.masker.value("url", "https://alice:secret@shop:x1/to?mail=bob@corp.example")
        self.assertEqual(
            masked,
            f"https://{self.masker.name('alice:secret')}@{self.masker.name('shop')}:"
            f"{self.masker.name('x1')}/to?mail={self.masker.email('bob@corp.example')}",
        )
        for value in ("alice", "secret", "shop", "x1", "bob@"):
            with self.subTest(value=value):
                self.assertNotIn(value, masked)

    def test_text_that_is_no_url_is_masked_as_free_text(self) -> None:
        self.assertEqual(
            self.masker.value("url", "shop at 10.1.2.3"), self.masker.text("shop at 10.1.2.3")
        )

    def test_a_list_of_bindings_is_masked_binding_by_binding(self) -> None:
        self.assertEqual(
            self.masker.value("url_list", "https://shop:443, http://*:80; http://10.0.0.5:80"),
            ", ".join(
                (
                    f"https://{self.masker.name('shop')}:443",
                    "http://*:80",
                    f"http://{self.masker.address('10.0.0.5')}:80",
                )
            ),
        )


class CountedListTest(unittest.TestCase):
    """A list cut short ends with a count of what it left out
    (``bounded_lists``): after its last entry in a text, or as the last
    element of an array. The count is no entry: every list kind masks the
    entries before it, the last one whole, and keeps the count."""

    ENTRIES = {
        "name_list": ("alice", "shop10"),
        "email_list": ("alice@corp.example", "bob@corp.example"),
        "id_list": ("123456789012", "0a1b2c3d-1111-2222-3333-444455556666"),
        "ip_list": ("10.1.2.3", "203.0.113.9"),
        "url_list": ("https://shop09:443", "https://shop10:443"),
    }

    def setUp(self) -> None:
        self.masker = Pseudonymizer(KEY)

    def masked(self, kind: str, entries: Tuple[str, ...]) -> List[str]:
        single = kind.removesuffix("_list")
        return [self.masker.value(single, entry) for entry in entries]

    def test_every_list_kind_masks_its_last_entry_whole_and_keeps_the_count(self) -> None:
        self.assertEqual(set(self.ENTRIES), {kind for kind in KINDS if kind.endswith("_list")})
        for kind, entries in self.ENTRIES.items():
            with self.subTest(kind=kind):
                masked = self.masker.value(kind, f"{', '.join(entries)} {more(3)}")
                self.assertEqual(masked, f"{', '.join(self.masked(kind, entries))} {more(3)}")
                for entry in entries:
                    self.assertNotIn(entry, masked)

    def test_a_count_that_ends_an_array_is_kept_for_every_kind(self) -> None:
        for kind, entries in self.ENTRIES.items():
            with self.subTest(kind=kind):
                self.assertEqual(
                    self.masker.value(kind, [*entries, more(5)]),
                    [*self.masked(kind, entries), more(5)],
                )
        for kind in KINDS:
            with self.subTest(kind=kind):
                self.assertEqual(self.masker.value(kind, more(5)), more(5))

    def test_what_is_no_count_is_masked_as_an_entry(self) -> None:
        for value in (
            "shop10...and 2 more",
            "shop10 ... and 1234567890 more",
            "shop10 ... and x more",
        ):
            with self.subTest(value=value):
                self.assertEqual(self.masker.value("name_list", value), self.masker.name(value))

    def test_a_count_is_no_name_a_tree_holds(self) -> None:
        self.assertEqual(split_values(f"alice, bob {more(3)}"), ("alice", "bob"))
        self.assertEqual(split_values(more(3)), ())
        self.assertEqual(split_values(""), ("",))
        self.assertEqual(name_values(["alice", "bob", more(3)], self.masker), ["alice", "bob"])


if __name__ == "__main__":
    unittest.main()
