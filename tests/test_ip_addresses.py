"""The one writing of an IP address that everything joining on an address uses."""

import unittest

from ardoq_sync.utils.ip_addresses import MAX_ADDRESS_LENGTH, canonical_ip


class TestOneWritingForAnAddress(unittest.TestCase):
    def test_an_ipv4_address_loses_its_padding_and_nothing_else(self) -> None:
        for written, canonical in (
            ("10.1.1.1", "10.1.1.1"),
            ("010.001.001.001", "10.1.1.1"),
            ("10.01.1.001", "10.1.1.1"),
            ("0.0.0.1", "0.0.0.1"),
            ("000.000.000.001", "0.0.0.1"),
            ("00.10.0.0", "0.10.0.0"),
            ("10.0.0.10", "10.0.0.10"),
            ("100.100.100.100", "100.100.100.100"),
            ("010.100.020.200", "10.100.20.200"),
            ("255.255.255.255", "255.255.255.255"),
            ("  10.1.1.1\t", "10.1.1.1"),
        ):
            with self.subTest(written=written):
                self.assertEqual(canonical_ip(written), canonical)

    def test_an_ipv6_address_is_compressed_and_in_lower_case(self) -> None:
        for written in (
            "2001:db8::1",
            "2001:DB8::1",
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:DB8:0:0:0:0:0:1",
            " 2001:db8::1 ",
        ):
            with self.subTest(written=written):
                self.assertEqual(canonical_ip(written), "2001:db8::1")
        self.assertEqual(canonical_ip("::1"), "::1")
        self.assertEqual(canonical_ip("FE80::A"), "fe80::a")

    def test_a_zone_is_kept_in_lower_case(self) -> None:
        # The views compare an address in lower case, so its zone is written so.
        self.assertEqual(canonical_ip("FE80::1%Eth0"), "fe80::1%eth0")
        self.assertEqual(canonical_ip("fe80:0:0:0:0:0:0:1%12"), "fe80::1%12")
        self.assertEqual(canonical_ip("fe80::1%"), "")

    def test_an_address_that_maps_an_ipv4_one_is_written_dotted(self) -> None:
        # The standard library prints it one way before Python 3.13 and
        # another from it; the text here is built, and is the same on each.
        for written in ("::ffff:10.1.1.1", "::FFFF:A01:101", "0:0:0:0:0:ffff:0a01:0101"):
            with self.subTest(written=written):
                self.assertEqual(canonical_ip(written), "::ffff:10.1.1.1")
        self.assertEqual(canonical_ip("::ffff:0:0"), "::ffff:0.0.0.0")
        self.assertEqual(canonical_ip("::FFFF:A01:101%Eth0"), "::ffff:10.1.1.1%eth0")
        # One group off the prefix and it maps nothing.
        self.assertEqual(canonical_ip("::fffe:a01:101"), "::fffe:a01:101")
        self.assertEqual(canonical_ip("::1:ffff:a01:101"), "::1:ffff:a01:101")

    def test_the_longest_run_of_zeros_is_the_one_left_out(self) -> None:
        for written, canonical in (
            ("0:0:0:0:0:0:0:0", "::"),
            ("0:0:0:0:0:0:0:1", "::1"),
            ("1:0:0:0:0:0:0:0", "1::"),
            ("1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"),
            # One zero group is written, never left out.
            ("1:0:3:4:5:6:7:8", "1:0:3:4:5:6:7:8"),
            ("1:2:3:4:5:6:7:0", "1:2:3:4:5:6:7:0"),
            ("0:2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"),
            ("1:2:3:4:5:6:0:0", "1:2:3:4:5:6::"),
            ("0:0:3:4:5:6:7:8", "::3:4:5:6:7:8"),
            # The longer run, and of two that are equal the first.
            ("2001:db8:0:1:0:0:0:1", "2001:db8:0:1::1"),
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),
            ("1:0:0:0:2:0:0:3", "1::2:0:0:3"),
            ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
            ("1:0:0:2:3:0:0:0", "1:0:0:2:3::"),
            ("00AB:0:0:0:0:0:0:0CD", "ab::cd"),
        ):
            with self.subTest(written=written):
                self.assertEqual(canonical_ip(written), canonical)
                self.assertEqual(canonical_ip(canonical), canonical)

    def test_what_is_not_one_address_is_nothing(self) -> None:
        for written in (
            "",
            "   ",
            "web-01",
            "10.1.1",
            "10.1.1.1.1",
            "10.1.1.256",
            "0256.1.1.1",
            "10.1.1.1, 10.1.1.2",
            "10.1.1.1;10.1.1.2",
            "10.1.1.1/24",
            "10.1.1.1:443",
            "10.1.1.-1",
            "1e1.1.1.1",
            "\u0661\u0660.1.1.1",
            "2001:db8::g",
            "0000001.1.1.1",
            None,
            7,
            167837953,
            ["10.1.1.1"],
            b"10.1.1.1",
        ):
            with self.subTest(written=written):
                self.assertEqual(canonical_ip(written), "")

    def test_a_text_longer_than_an_address_is_not_read(self) -> None:
        self.assertEqual(MAX_ADDRESS_LENGTH, 64)
        self.assertEqual(canonical_ip(" " * 40 + "10.1.1.1" + " " * 40), "10.1.1.1")
        self.assertEqual(canonical_ip("1" * (MAX_ADDRESS_LENGTH + 1)), "")
        # At the bound the text is still read: here it is a zone of 54 characters.
        zoned = "fe80::1%" + "z" * (MAX_ADDRESS_LENGTH - len("fe80::1%"))
        self.assertEqual(canonical_ip(zoned), zoned)
        self.assertEqual(canonical_ip(zoned + "z"), "")


if __name__ == "__main__":
    unittest.main()
