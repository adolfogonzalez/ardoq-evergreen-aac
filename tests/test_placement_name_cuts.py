"""A hosting unit that is a name alone is cut between two words, in the engine
and in SQL alike, and a site and a unit the placement ledger keys its rows by
are left as they are cut (ADR 0068, ADR 0033)."""

import json
import re
import sys
import time
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Pattern

from _fakewarehouse import eval_cleansed_sql
from _name_cut_scenarios import RenamedInPlace
from test_cut_name_rename import across, parts_in, text_held, words
from test_masked_client import DEV, MASKING_ON, PROD, WS

from ardoq_sync.canonical import site_rotation_extraction as extraction
from ardoq_sync.canonical import site_rotation_moves as moves
from ardoq_sync.canonical import site_rotation_views as rotation
from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.canonical.layout import SOURCE_TABLE_TOKENS
from ardoq_sync.canonical.survivorship import attribute_extraction, survived_extraction
from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement as placement
from ardoq_sync.csdm import ACTIVE
from ardoq_sync.default_registries import HOSTING_SITE, HOSTING_UNIT
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.text import words_within

LIMIT = placement.MAX_TEXT
HOST = "web01.corp.example.com"
LONG = across(HOST, 7, LIMIT)
CUT = LONG[:LIMIT]
WHOLE_WORDS = words_within(LONG, LIMIT)
# Letters outside ASCII, a no-break space and an ideographic space.
E_ACUTE, NO_BREAK, IDEOGRAPHIC = "\u00e9", "\u00a0", "\u3000"

# What ends a line to one regular expression engine or another.
LINE_ENDS = ("\n", "\r", "\r\n", "\x85", "\u2028", "\u2029")

# A unit longer than the limit in each way a text can be, each one line as a
# connector writes it: no control character and no space around it.
LONGER: Mapping[str, str] = {
    "a host name across the limit": LONG,
    "the limit on a space": words(LIMIT - 2) + "bb tail",
    "a space just past the limit": "x" * LIMIT + " tail",
    "several spaces before the limit": "a" * (LIMIT - 6) + "    bbbbbbbbbbbb",
    "one character too long": "a" * (LIMIT - 6) + " " + "b" * 6,
    "one word one character too long": "x" * (LIMIT + 1),
    "one word too long": "x" * (LIMIT + 30),
    "one word too long, then others": "x" * (LIMIT + 1) + " and more",
    "a first word of one letter": "a " + "b" * (LIMIT + 40),
    "letters outside ASCII": f"{E_ACUTE}t{E_ACUTE} " * 90,
    "a no-break space before the limit": "a" * 200 + NO_BREAK + "b" * 100,
    "an ideographic space among others": "a" * 200 + f"{IDEOGRAPHIC} {NO_BREAK}" + "b" * 100,
    "a letter outside the basic plane": "\U00010348 " * 140,
}
WITHIN: Mapping[str, str] = {
    "short": "Rack 12",
    "with several spaces": "Rack  12   row 4",
    "letters outside ASCII": f"Salle {E_ACUTE}t{E_ACUTE}{NO_BREAK}4",
    "of the limit exactly": words(LIMIT - 2) + "bb",
    "one word of the limit": "x" * LIMIT,
}
# The sources whose unit is a name alone, each with how its connector's reader
# places a record whose unit is ``unit``.
NAMED_UNITS: Mapping[str, Callable[[str], Dict[str, str]]] = {
    "IBM_ACE": lambda unit: placement.ace("running", "ace.example.com", unit),
    "Ansible": lambda unit: placement.ansible({"enabled": True}, {"site": "DC1"}, unit, None),
    "ServiceNow": lambda unit: placement.servicenow("1", "", (), "DC1", unit),
    "Kubernetes": lambda unit: placement.site_and_unit("eastus", unit),
}
# The sources the ledger reads a zone or a host from, the same way.
KEYED_UNITS: Mapping[str, Callable[[str], Dict[str, str]]] = {
    "AWS": lambda unit: placement.aws({"AvailabilityZone": unit}, "eu-west-1"),
    "Azure": lambda unit: placement.azure(
        {"location": "", placement.LEAVES: {"availabilityZone": unit}}
    ),
    "GCP": lambda unit: placement.gcp({"location": "europe", placement.LEAVES: {"zone": unit}}),
    "OCI": lambda unit: placement.oci({"availability_domain": unit}, "eu-frankfurt-1"),
    "VMware": lambda unit: placement.vmware(ACTIVE, "DC1", unit),
}


def as_before(text: str) -> str:
    """What every release cut a site or a unit to: its first characters, a space
    the limit fell on among them."""
    return text.strip()[:LIMIT]


def in_sql(expression: str, text: Optional[str], top_level: bool = False) -> Any:
    """``expression`` over a cleansed row that holds ``text`` as its unit."""
    held = {HOSTING_UNIT: text, HOSTING_SITE: text}
    document: Dict[str, Any] = {} if text is None else held if top_level else {"extra_fields": held}
    return eval_cleansed_sql(expression, [{"attributes_json": json.dumps(document)}])[0]


def unit_in_sql(source: str, text: Optional[str]) -> Any:
    return in_sql(survived_extraction(SOURCE_TABLE_TOKENS[source], HOSTING_UNIT), text)


class TestAUnitThatIsANameAlone(unittest.TestCase):
    def test_a_unit_within_the_limit_is_as_it_always_was(self) -> None:
        for case, unit in WITHIN.items():
            with self.subTest(case=case):
                self.assertEqual(placement.unit_named(unit), unit)
                self.assertEqual(placement.unit_named(unit), placement.named(unit))

    def test_a_longer_unit_ends_between_two_words(self) -> None:
        self.assertEqual(placement.unit_named(LONG), WHOLE_WORDS)
        self.assertEqual(WHOLE_WORDS, words(LIMIT - 7).rstrip())
        self.assertEqual(parts_in(HOST, placement.unit_named(LONG)), [])
        # The cut every release made kept the start of the host name.
        self.assertNotEqual(parts_in(HOST, placement.named(LONG)), [])
        self.assertEqual(placement.named(LONG), CUT)

    def test_a_limit_that_falls_on_a_space_keeps_the_words_and_not_the_space(self) -> None:
        unit = LONGER["the limit on a space"]
        self.assertEqual(placement.unit_named(unit), unit[:LIMIT])
        unit = LONGER["a space just past the limit"]
        self.assertEqual(placement.unit_named(unit), "x" * LIMIT)
        # A space that the cut at the limit left at the end is gone.
        unit = "a" * (LIMIT - 1) + " b"
        self.assertEqual(placement.named(unit), "a" * (LIMIT - 1) + " ")
        self.assertEqual(placement.unit_named(unit), "a" * (LIMIT - 1))
        unit = LONGER["several spaces before the limit"]
        self.assertEqual(placement.unit_named(unit), "a" * (LIMIT - 6))

    def test_one_word_longer_than_the_limit_is_cut_at_it_as_before(self) -> None:
        for case in (
            "one word one character too long",
            "one word too long",
            "one word too long, then others",
        ):
            with self.subTest(case=case):
                self.assertEqual(placement.unit_named(LONGER[case]), "x" * LIMIT)
        self.assertEqual(placement.unit_named(LONGER["one character too long"]), "a" * (LIMIT - 6))
        self.assertEqual(placement.unit_named(LONGER["a first word of one letter"]), "a")

    def test_any_space_is_a_place_to_cut_and_a_letter_outside_ascii_is_none(self) -> None:
        self.assertEqual(
            placement.unit_named(LONGER["a no-break space before the limit"]), "a" * 200
        )
        self.assertEqual(
            placement.unit_named(LONGER["an ideographic space among others"]), "a" * 200
        )
        accented = placement.unit_named(LONGER["letters outside ASCII"])
        self.assertEqual(accented, (f"{E_ACUTE}t{E_ACUTE} " * 64).rstrip())
        self.assertEqual(len(accented), LIMIT - 1)
        outside = placement.unit_named(LONGER["a letter outside the basic plane"])
        self.assertEqual(outside, ("\U00010348 " * 128).rstrip())

    def test_a_unit_is_one_line_and_an_address_is_no_unit(self) -> None:
        self.assertEqual(placement.unit_named("  Rack\t12\n"), "Rack 12")
        self.assertEqual(placement.unit_named(f"a\x00b {'z' * 400}"), "a b")
        for address in ("10.1.2.3", "::1", "[fd00::2]"):
            with self.subTest(address=address):
                self.assertEqual(placement.unit_named(address), "")
        for nothing in (None, 7, ["Rack"], "", "   "):
            self.assertEqual(placement.unit_named(nothing), "")

    def test_a_longer_text_that_starts_with_an_address_is_a_unit_still(self) -> None:
        # Its whole words are an address alone, which names nothing: it is cut
        # at the limit as it always was, and is not left out for its first word.
        for address in ("10.0.0.1", "[::1]", "fd00::2"):
            text = f"{address} {'x' * 300}"
            with self.subTest(address=address):
                self.assertEqual(placement.named(text), text[:LIMIT])
                self.assertEqual(placement.unit_named(text), text[:LIMIT])
                placed = placement.servicenow("1", "", (), "DC1", text)
                self.assertEqual(placed[HOSTING_UNIT], text[:LIMIT])
                self.assertEqual(
                    placement.site_and_unit("eastus", text)[HOSTING_UNIT], text[:LIMIT]
                )
                self.assertEqual(placement.ace("running", "h", text)[HOSTING_UNIT], text[:LIMIT])
                # Nothing but spaces after it within the limit: an address still.
                self.assertEqual(placement.unit_named(f"{address}{' ' * 300}x"), "")
                on_a_space = f"{address} {'x' * (LIMIT - len(address) - 2)}  tail"
                self.assertEqual(placement.unit_named(on_a_space), on_a_space[: LIMIT - 1])
                self.assertEqual(placement.unit_named(f"{address} rack 4"), f"{address} rack 4")
                self.assertEqual(placement.unit_named(f"  {address}\n"), "")


class TestEachSource(unittest.TestCase):
    def test_the_two_tables_name_every_source_that_places_a_workload(self) -> None:
        self.assertEqual(set(NAMED_UNITS) | set(KEYED_UNITS), set(rotation.PLACEMENT_SOURCES))
        self.assertEqual(set(KEYED_UNITS), set(extraction.KEYED_UNIT_SOURCES))

    def test_the_keyed_sources_are_those_the_ledger_reads_a_zone_or_a_host_from(self) -> None:
        self.assertEqual(
            extraction.KEYED_UNIT_SOURCES, (*rotation.REGION_SOURCES, rotation.HOST_SOURCE)
        )
        zone = moves._NOW["zone_id"]  # pyright: ignore[reportPrivateUsage]
        self.assertIn(f"IN ({sql_list(rotation.REGION_SOURCES)}) THEN w.{HOSTING_UNIT}", zone)
        # Every source the three columns name, and no other, keeps its cut.
        quoted: set[str] = set()
        for column in ("zone_id", "esxi_host_id", "esxi_host_name"):
            read = moves._NOW[column]  # pyright: ignore[reportPrivateUsage]
            quoted |= set(re.findall(r"'([A-Za-z_]+)'", read))
        self.assertEqual(quoted - {HOSTING_UNIT}, set(extraction.KEYED_UNIT_SOURCES))

    def test_a_unit_that_is_a_name_alone_is_cut_between_two_words(self) -> None:
        for source, placed in NAMED_UNITS.items():
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    self.assertEqual(placed(unit)[HOSTING_UNIT], placement.unit_named(unit))
            with self.subTest(source=source):
                self.assertEqual(placed(LONG)[HOSTING_UNIT], WHOLE_WORDS)
                self.assertNotIn(HOSTING_UNIT, placed("10.1.2.3"))

    def test_a_unit_the_ledger_keys_by_keeps_its_cut(self) -> None:
        # A zone, and a cluster and host, are compared between two runs and
        # hashed into the IDs of the ledger's rows: cut otherwise, the same
        # place would be told as a move.
        for source, placed in KEYED_UNITS.items():
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    found = placed(unit)[HOSTING_UNIT]
                    if source == "Azure":
                        # The zone is cut, a hyphen written before it and the two cut again.
                        self.assertEqual(found, f"-{as_before(unit)}"[:LIMIT])
                    elif source in ("AWS", "GCP"):
                        # Read as a text and then as a name: cut twice, so a space
                        # the limit fell on is gone.
                        self.assertEqual(found, as_before(as_before(unit)))
                    else:
                        self.assertEqual(found, as_before(unit))
                    self.assertEqual(found.removeprefix("-"), unit[: len(found.removeprefix("-"))])

    def test_a_site_keeps_its_cut_in_every_source(self) -> None:
        # The site is the ledger's ``site_id`` whatever source read it.
        sites: Mapping[str, Callable[[str], Dict[str, str]]] = {
            "IBM_ACE": lambda site: placement.ace("running", site, "IS01"),
            "Ansible": lambda site: placement.ansible({"enabled": True}, {"site": site}, "h", None),
            "Ansible, a datacenter": lambda site: placement.ansible(
                {"enabled": True}, {"datacenter": site}, "h", None
            ),
            "ServiceNow": lambda site: placement.servicenow("1", "", (), site, "R1"),
            "Kubernetes": lambda site: placement.site_and_unit(site, "aks-prod"),
            "AWS": lambda site: placement.aws({}, site),
            "OCI": lambda site: placement.oci({}, site),
            "VMware": lambda site: placement.vmware(ACTIVE, site, "esx01 (host-1)"),
        }
        for source, placed in sites.items():
            for case, site in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    self.assertEqual(placed(site)[HOSTING_SITE], as_before(site))

    def test_an_ansible_host_with_a_serial_number_is_cut_as_one_unit(self) -> None:
        def unit(fqdn: str, serial: str) -> str:
            return placement.ansible({"enabled": True}, {}, fqdn, serial)[HOSTING_UNIT]

        self.assertEqual(unit("web01.example.com", "SN123"), "web01.example.com (SN123)")
        # A host name that fills the limit is not followed by a part of the serial.
        name = "h" * (LIMIT - 3)
        self.assertEqual(unit(name, "SN123"), name)
        self.assertEqual(as_before(f"{name} (SN123)"), f"{name} (S")
        self.assertEqual(unit("h" * (LIMIT + 9), "SN123"), "h" * LIMIT)
        self.assertEqual(unit("web01", "S" * LIMIT), "web01")
        # A serial number is written whole or not at all.
        fits = "h" * (LIMIT - 8)
        self.assertEqual(unit(fits, "SN123"), f"{fits} (SN123)")
        self.assertEqual(len(unit(fits, "SN123")), LIMIT)
        self.assertEqual(unit(f"h{fits}", "SN123"), f"h{fits}")
        spaced = f"rack a {'h' * (LIMIT - 12)}"
        self.assertEqual(unit(spaced, "SN 123 456"), spaced)
        self.assertEqual(unit("web01", f"SN 1 {'2' * 300}"), "web01")
        addressed = placement.ansible({"enabled": True}, {}, "10.1.2.3", "SN123")
        self.assertNotIn(HOSTING_UNIT, addressed)


class TestTheCutInSql(unittest.TestCase):
    """What survivorship reads of a cleansed record is what the connector
    wrote, to the character, for a text it never cut too."""

    def test_the_class_of_spaces_is_python_s_own(self) -> None:
        spaces = {number for number in range(sys.maxunicode + 1) if chr(number).isspace()}
        named: set[int] = set()
        for low, high in re.findall(
            r"\\x\{([0-9a-f]+)\}(?:-\\x\{([0-9a-f]+)\})?", extraction.SPACE_CLASS
        ):
            named |= set(range(int(low, 16), int(high or low, 16) + 1))
        self.assertEqual(named, spaces)
        self.assertTrue(extraction.SPACE_CLASS.isascii())
        rest = re.sub(r"\\x\{[0-9a-f]+\}", "", extraction.SPACE_CLASS)
        self.assertEqual(set(rest), {"-"})

    def test_a_text_of_spaces_alone_is_given_up_in_one_pass(self) -> None:
        # The warehouse's engine backtracks, as Python's does and DuckDB's does
        # not: a pattern that tries every split of a run of spaces takes the
        # square of its length. Read by Python's engine, each pattern is done
        # with a hundred thousand spaces at once.
        def as_python(pattern: str) -> Pattern[str]:
            return re.compile(
                re.sub(r"\\x\{([0-9a-f]+)\}", lambda m: f"\\U{int(m[1], 16):08x}", pattern)
            )

        stripped = as_python(extraction._STRIPPED)  # pyright: ignore[reportPrivateUsage]
        words = as_python(extraction._WHOLE_WORDS)  # pyright: ignore[reportPrivateUsage]
        for space in (" ", NO_BREAK, IDEOGRAPHIC, "\n"):
            for text in (space * 100_000, space * 100_000 + "x", "x" + space * 100_000):
                with self.subTest(space=repr(space), ends=repr(text[0] + text[-1])):
                    started = time.monotonic()
                    found = stripped.match(text)
                    self.assertEqual(found[1] if found else "", text.strip())
                    self.assertLess(time.monotonic() - started, 5)
        for case, unit in {**WITHIN, **LONGER}.items():
            with self.subTest(case=case):
                found = stripped.match(f"{NO_BREAK} {unit}\t{IDEOGRAPHIC}")
                self.assertEqual(found[1] if found else "", unit.strip())
                cut = words.match(unit[: LIMIT + 1]) if len(unit) > LIMIT else None
                self.assertEqual(cut[1] if cut else "", words_within(unit, LIMIT) if cut else "")
        # No repetition of a group, and no two repetitions side by side that
        # could each take the same character.
        space, other = f"[{extraction.SPACE_CLASS}]", f"[^{extraction.SPACE_CLASS}]"
        self.assertEqual(
            extraction._STRIPPED,  # pyright: ignore[reportPrivateUsage]
            f"(?s)^{space}*({other}(?:.*{other})?)",
        )
        for pattern in (stripped.pattern, words.pattern):
            self.assertIsNone(re.search(r"\)[*+{]", pattern))
        # The pattern that cuts reads no more than the limit and one character.
        statement = extraction.words_within_sql("t")
        self.assertEqual(statement.count("regexp_extract("), 5)
        self.assertEqual(statement.count("regexp_extract(substr(regexp_extract(t, "), 1)
        self.assertIn(f"), 1), 1, {LIMIT + 1}), ", statement)

    def test_the_statement_is_done_with_a_long_text_of_spaces_at_once(self) -> None:
        untrimmed = extraction.words_within_sql(
            f"get_json_object(attributes_json, '$.{HOSTING_UNIT}')"
        )
        started = time.monotonic()
        self.assertIsNone(in_sql(untrimmed, NO_BREAK * 100_000, top_level=True))
        self.assertEqual(in_sql(untrimmed, NO_BREAK * 100_000 + "x", top_level=True), "x")
        self.assertLess(time.monotonic() - started, 30)

    def test_the_limit_is_the_connectors_own(self) -> None:
        self.assertEqual(rotation.MAX_TEXT_LENGTH, placement.MAX_TEXT)

    def test_which_sources_cut_a_unit_how(self) -> None:
        def field(name: str) -> str:
            return f"<{name}>"

        between_words = extraction.words_within_sql(field(HOSTING_UNIT))
        at_the_limit = extraction.cut_at_the_limit_sql(field(HOSTING_UNIT))
        self.assertEqual(at_the_limit, f"substr(<{HOSTING_UNIT}>, 1, {LIMIT})")
        self.assertNotEqual(between_words, at_the_limit)
        general = extraction.extractions(field)
        self.assertEqual(general[HOSTING_UNIT], between_words)
        self.assertEqual(
            general[HOSTING_SITE], extraction.cut_at_the_limit_sql(field(HOSTING_SITE))
        )
        own = extraction.source_extractions(field)
        self.assertEqual(
            {token for token, name in own if name == HOSTING_UNIT},
            {SOURCE_TABLE_TOKENS[source] for source in extraction.KEYED_UNIT_SOURCES}
            | {rotation.ARCHITECTURE_SOURCE_TABLE},
        )
        for source in extraction.KEYED_UNIT_SOURCES:
            self.assertEqual(own[SOURCE_TABLE_TOKENS[source], HOSTING_UNIT], at_the_limit)
        self.assertEqual(
            {name for token, name in own if token != rotation.ARCHITECTURE_SOURCE_TABLE},
            {HOSTING_UNIT},
        )

    def test_survivorship_and_data_quality_read_one_cut(self) -> None:
        for token in SOURCE_TABLE_TOKENS.values():
            for name in (HOSTING_SITE, HOSTING_UNIT):
                with self.subTest(token=token, name=name):
                    self.assertEqual(
                        attribute_extraction(token, name), survived_extraction(token, name)
                    )

    def test_a_unit_is_read_as_its_connector_wrote_it(self) -> None:
        for source, placed in NAMED_UNITS.items():
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    written = placed(unit)[HOSTING_UNIT]
                    self.assertEqual(unit_in_sql(source, written), written)

    def test_a_keyed_unit_is_read_as_before_without_the_space_the_limit_fell_on(self) -> None:
        # As in every release: the connector's cut at the limit may end in a
        # space, and the statement reads a text without the spaces around it.
        ended_in_a_space = 0
        for source, placed in KEYED_UNITS.items():
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    written = placed(unit)[HOSTING_UNIT]
                    self.assertEqual(unit_in_sql(source, written), written.rstrip(" "))
                    ended_in_a_space += written != written.rstrip(" ")
        self.assertGreater(ended_in_a_space, 0)

    def test_a_unit_no_connector_cut_is_cut_as_the_connector_would(self) -> None:
        # A record that reached the cleansed layer by another way than its
        # connector's reader: the statement cuts it to the same characters.
        for source in NAMED_UNITS:
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    self.assertEqual(unit_in_sql(source, unit), placement.unit_named(unit))
        self.assertEqual(unit_in_sql("Ansible", LONG), WHOLE_WORDS)
        self.assertEqual(parts_in(HOST, unit_in_sql("Ansible", LONG)), [])
        for source in ("AWS", "OCI", "VMware"):
            for case, unit in {**WITHIN, **LONGER}.items():
                with self.subTest(source=source, case=case):
                    self.assertEqual(unit_in_sql(source, unit), as_before(unit.strip(" ")))

    def test_spaces_around_a_unit_and_a_unit_at_the_top_level_are_read_the_same(self) -> None:
        expression = survived_extraction("servicenow", HOSTING_UNIT)
        for case, unit in LONGER.items():
            with self.subTest(case=case):
                expected = placement.unit_named(unit)
                self.assertEqual(in_sql(expression, f"   {unit}  "), expected)
                self.assertEqual(in_sql(expression, unit, top_level=True), expected)
        self.assertIsNone(in_sql(expression, None))
        self.assertIsNone(in_sql(expression, "   "))

    def test_the_statement_strips_what_the_connector_strips_without_a_trim(self) -> None:
        # A warehouse's ``trim`` takes the space character alone, so the cut is
        # held to the connector's over a text nothing trimmed before it.
        untrimmed = extraction.words_within_sql(
            f"get_json_object(attributes_json, '$.{HOSTING_UNIT}')"
        )
        ends = (" ", NO_BREAK, IDEOGRAPHIC, "\u2003", "\t", "\n", f"{NO_BREAK} {IDEOGRAPHIC}")
        for case, unit in {**WITHIN, **LONGER}.items():
            for end in ends:
                for text in (f"{end}{unit}{end[::-1]}", f"{end}{unit}", f"{unit}{end}"):
                    with self.subTest(case=case, end=repr(end), text=repr(text[:4])):
                        expected = placement.unit_named(text)
                        self.assertEqual(expected, placement.unit_named(unit))
                        self.assertEqual(in_sql(untrimmed, text, top_level=True), expected)
        for nothing in (" ", NO_BREAK, f"{IDEOGRAPHIC}{NO_BREAK}", " \u2003\t", ""):
            with self.subTest(nothing=repr(nothing)):
                self.assertEqual(placement.unit_named(nothing), "")
                self.assertIsNone(in_sql(untrimmed, nothing, top_level=True))
        self.assertIsNone(in_sql(untrimmed, None))

    def test_a_control_character_is_a_place_to_cut_as_it_is_to_the_helper(self) -> None:
        # The connector writes one line, so no record of its own holds one; a
        # text that does is still cut where ``words_within`` cuts it.
        expression = survived_extraction("ansible", HOSTING_UNIT)
        for space in ("\t", "\n", "\r", "\x0b", "\x0c", "\x1c", "\x1f", "\x85", "\u2028"):
            unit = "a" * 200 + space + "b" * 100
            with self.subTest(space=repr(space)):
                self.assertEqual(words_within(unit, LIMIT), "a" * 200)
                self.assertEqual(in_sql(expression, unit), "a" * 200)
        # The end of a line before the last space is a character like another:
        # the words after it are kept.
        for end in LINE_ENDS:
            unit = "a" * 100 + end + "b" * 100 + " " + "c" * 100
            with self.subTest(end=repr(end)):
                kept = unit[: unit.index(" ")]
                self.assertEqual(words_within(unit, LIMIT), kept)
                self.assertEqual(in_sql(expression, unit), kept)
        for no_space in ("\u200b", "\u00ad", "_", "-", "/"):
            unit = "a" * 200 + no_space + "b" * 100
            with self.subTest(no_space=repr(no_space)):
                self.assertEqual(in_sql(expression, unit), unit[:LIMIT])
                self.assertEqual(placement.unit_named(unit), unit[:LIMIT])

    def test_a_site_is_cut_at_the_limit_for_every_source(self) -> None:
        for token in ("ansible", "servicenow", "aws", "vmware", "kubernetes", "ibm_ace"):
            expression = survived_extraction(token, HOSTING_SITE)
            for case, site in {**WITHIN, **LONGER}.items():
                with self.subTest(token=token, case=case):
                    self.assertEqual(in_sql(expression, site), as_before(site))

    def test_a_declared_element_supplies_no_unit(self) -> None:
        expression = survived_extraction(rotation.ARCHITECTURE_SOURCE_TABLE, HOSTING_UNIT)
        self.assertIsNone(in_sql(expression, LONG))


class TestTheFieldIsUpdatedInPlace(RenamedInPlace):
    """A machine whose unit an earlier release cut inside a word keeps its
    component: the field is updated where it stands, nothing is renamed or
    deleted, in every kind of environment."""

    def node(self, unit: str) -> ResourceNode:
        return ResourceNode(
            id="ansible-host-7",
            name="web01",
            depth=0,
            source="Ansible",
            resource_type="AnsibleHost",
            extra_fields={HOSTING_UNIT: unit},
        )

    def held(self, priority: int) -> str:  # type: ignore[override]
        return text_held(self.servers[priority].components_in(WS))

    def updated(self, flags: Any, priorities: List[int]) -> None:
        Config.ATTRIBUTE_REGISTRY = {**Config.ATTRIBUTE_REGISTRY, HOSTING_UNIT: "Hosting_Unit"}
        self.deploy(*priorities)
        marks = self.run_once(flags, [self.node(CUT)], {}, source="Ansible")
        before = {priority: self.ids(priority) for priority in priorities}
        self.run_once(flags, [self.node(WHOLE_WORDS)], marks, days=1, source="Ansible")
        for priority in priorities:
            with self.subTest(environment=priority):
                self.assertEqual(self.ids(priority), before[priority])
                self.assertEqual(self.deletes(priority), [])
                if priority == PROD or not flags:
                    self.assertIn(WHOLE_WORDS, self.held(priority))
                    self.assertNotIn(CUT, self.held(priority))
                else:
                    self.assertEqual(parts_in(HOST, self.held(priority)), [])

    def test_where_names_are_real(self) -> None:
        self.updated(None, [PROD])

    def test_in_a_masked_primary(self) -> None:
        self.updated(MASKING_ON, [DEV])

    def test_in_a_masked_secondary(self) -> None:
        self.updated(MASKING_ON, [PROD, DEV])


if __name__ == "__main__":
    unittest.main()
