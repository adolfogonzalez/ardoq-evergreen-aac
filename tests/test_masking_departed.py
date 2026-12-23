"""The names a masked tree had, and what becomes of one that leaves (ADR
0061): the record a run keeps of them, the one rule a run of text is taken
for such a name by, what the record costs, and when a part of it is dropped.

Every name, address and identifier here is a made-up one.
"""

import copy
import dataclasses
import datetime
import json
import threading
import unicodedata
import unittest
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple
from unittest.mock import MagicMock, patch

from _testsupport import FakeFlags, as_mock, make_node
from test_manager import TreeStub, bare_manager
from test_masked_client import (
    DEPARTED_STATE_KEY,
    DEV,
    KEY,
    MASKING_ON,
    QA,
    UNMASK_DEV,
    WS,
    Deployment,
)
from test_masked_runs import ACE

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.config import Config
from ardoq_sync.masking import departed
from ardoq_sync.masking.departed import (
    DIGEST_DIGITS,
    DIGEST_KIND,
    KEY_FIELD,
    REASON_UNREADABLE,
    REASON_UNSAVED,
    DepartedNames,
    Entry,
    MaskingRecordError,
    digest_of,
    name_key,
    names_in,
    with_earlier,
)
from ardoq_sync.masking.names import MAX_NAME_WORDS
from ardoq_sync.masking.policy import key_fingerprint
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync import masked_departed
from ardoq_sync.sync.client import ArdoqClient
from ardoq_sync.sync.masked_client import MaskedEnvironmentClient
from ardoq_sync.utils.exceptions import APIError, IntegrationError
from ardoq_sync.utils.flag_keys import FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV

MASKER = Pseudonymizer(bytes.fromhex(KEY))
OTHER_KEY = Pseudonymizer(bytes.fromhex("22" * 32))
SERVER = "edgefake01"
DAY = datetime.date(2026, 12, 20)
PRINT = key_fingerprint(MASKER)
LOGGER = "ardoq_sync.masking.departed.DepartedNames"


def after(days: int) -> datetime.date:
    return DAY + datetime.timedelta(days=days)


def entry(name: str) -> Dict[str, Entry]:
    key = name_key(MASKER, name)
    assert key is not None
    return {key[0]: (MASKER.name(name), key[1])}


def first_line(component: Mapping[str, Any]) -> str:
    return str(component.get("description") or "").split("\n")[0]


class Digests:
    """Counts, by kind, the digests taken while it is entered."""

    def __init__(self) -> None:
        self.by_kind: Dict[str, int] = {}
        real = Pseudonymizer.digest

        def counted(masker: Pseudonymizer, kind: str, value: str) -> str:
            self.by_kind[kind] = self.by_kind.get(kind, 0) + 1
            return real(masker, kind, value)

        self._patch = patch.object(Pseudonymizer, "digest", counted)

    @property
    def of_names(self) -> int:
        return self.by_kind.get(DIGEST_KIND, 0)

    def __enter__(self) -> "Digests":
        self._patch.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._patch.stop()


class TestWhatANameIsOnRecordUnder(unittest.TestCase):
    def test_a_digest_under_the_key_of_the_name_as_it_is_compared(self) -> None:
        digest = digest_of(MASKER, "EdgeFake01")
        self.assertEqual(digest, MASKER.digest(DIGEST_KIND, SERVER)[:DIGEST_DIGITS])
        self.assertEqual(len(digest), 24)
        self.assertNotEqual(digest, digest_of(OTHER_KEY, SERVER))
        self.assertNotEqual(digest, digest_of(MASKER, "edgefake02"))

    def test_the_form_it_is_a_digest_of_is_the_one_a_record_was_written_with(self) -> None:
        for written in ("J\u030cfake", "\u01f0FAKE"):
            self.assertEqual(
                digest_of(MASKER, written),
                MASKER.digest(DIGEST_KIND, "\u01f0fake")[:DIGEST_DIGITS],
            )

    def test_it_is_no_pseudonym_and_shares_no_digits_with_one(self) -> None:
        digest = digest_of(MASKER, SERVER)
        for shown in (MASKER.name(SERVER), MASKER.identifier(SERVER), MASKER.text(SERVER)):
            self.assertNotIn(digest[:12], shown)
        self.assertNotEqual(DIGEST_KIND, "name")

    def test_however_the_name_is_written_it_is_the_same_digest(self) -> None:
        composed = unicodedata.normalize("NFC", "caf\u00e9fake")
        same = (
            (SERVER, "EDGEFAKE01"),
            (composed, unicodedata.normalize("NFD", composed)),
            (composed, unicodedata.normalize("NFD", composed.upper())),
            ("stra\u00dfefake", "STRASSEFAKE"),
            (SERVER, "\uff45\uff44\uff47\uff45\uff46\uff41\uff4b\uff45\uff10\uff11"),
            ("istanbulfake", "\u0130STANBULFAKE"),
        )
        for name, written in same:
            with self.subTest(written=ascii(written)):
                self.assertEqual(digest_of(MASKER, name), digest_of(MASKER, written))

    def test_the_key_of_a_name_is_of_what_its_words_hold(self) -> None:
        self.assertEqual(name_key(MASKER, f"({SERVER})"), (digest_of(MASKER, SERVER), 1))
        self.assertEqual(name_key(MASKER, '"Fake Srv 2"'), (digest_of(MASKER, "fake srv 2"), 3))
        self.assertIsNone(name_key(MASKER, "--"))
        self.assertIsNone(name_key(MASKER, ""))

    def test_a_name_of_more_words_than_a_text_is_read_for_has_none(self) -> None:
        longest = " ".join(f"w{number}" for number in range(MAX_NAME_WORDS))
        self.assertEqual(MAX_NAME_WORDS, 24)
        self.assertEqual(name_key(MASKER, longest), (digest_of(MASKER, longest), MAX_NAME_WORDS))
        self.assertIsNone(name_key(MASKER, f"{longest} more"))


class TestARunOfTextThatIsANameThatLeft(unittest.TestCase):
    def found(self, text: str, *names: str) -> Dict[str, str]:
        left: Dict[str, Entry] = {}
        for name in names:
            left.update(entry(name))
        return names_in([text], left, MASKER)[0]

    def test_only_a_run_whose_digest_is_on_record_is_one(self) -> None:
        self.assertEqual(
            self.found(f"Talks to {SERVER} nightly", SERVER), {SERVER: MASKER.name(SERVER)}
        )
        self.assertEqual(self.found("Talks to nobody nightly", SERVER), {})
        self.assertEqual(self.found("Talks to edgefake02 nightly", SERVER), {})
        # Under another key the same run is no name.
        self.assertEqual(names_in([f"to {SERVER}"], entry(SERVER), OTHER_KEY), ({}, set()))

    def test_it_is_found_however_it_is_written_and_as_the_text_writes_it(self) -> None:
        shown = MASKER.name(SERVER)
        self.assertEqual(
            self.found("EDGEFAKE01, EdgeFake01 and edgefake01", SERVER),
            {"EDGEFAKE01": shown, "EdgeFake01": shown, SERVER: shown},
        )
        street = "stra\u00dfefake"
        self.assertEqual(self.found("on STRASSEFAKE", street), {"STRASSEFAKE": MASKER.name(street)})
        composed = unicodedata.normalize("NFC", "caf\u00e9fake")
        apart = unicodedata.normalize("NFD", composed)
        self.assertEqual(self.found(f"at {apart}", composed), {apart: MASKER.name(composed)})
        self.assertEqual(self.found(f"at {composed}", apart), {composed: MASKER.name(apart)})

    def test_a_word_for_no_value_on_record_is_no_name(self) -> None:
        # A record written while a source's word for having no value was
        # gathered as a name holds its digest; the word is still the source's,
        # in text, however it is capitalised.
        for word in ("None", "Not reported", "Unknown"):
            with self.subTest(word=word):
                text = f"Owner: {word.lower()} recorded; {word}; {word.upper()}"
                self.assertEqual(self.found(text, word, SERVER), {})
        self.assertEqual(
            self.found(f"None but {SERVER}", "None", SERVER), {SERVER: MASKER.name(SERVER)}
        )

    def test_a_name_of_several_words_is_a_run_of_as_many(self) -> None:
        name = "Fake Srv 2"
        self.assertEqual(
            self.found("Ask fake srv 2 or FAKE SRV 2, not fake-srv-2, today", name, SERVER),
            {"fake srv 2": MASKER.name(name), "FAKE SRV 2": MASKER.name(name)},
        )
        self.assertEqual(self.found("Ask fake srv today", name), {})

    def test_a_digest_on_record_for_another_number_of_words_is_no_name(self) -> None:
        left: Dict[str, Entry] = {
            digest_of(MASKER, SERVER): ("masked-000000000001", 2),
            digest_of(MASKER, "two words"): ("masked-000000000002", 1),
        }
        self.assertEqual(names_in([f"on {SERVER} in two words"], left, MASKER), ({}, set()))

    def test_the_digests_found_are_told(self) -> None:
        left = {**entry(SERVER), **entry("otherfake")}
        found, named = names_in(["nothing", f"on {SERVER}"], left, MASKER)
        self.assertEqual((found, named), ({SERVER: MASKER.name(SERVER)}, set(entry(SERVER))))

    def test_the_name_of_a_vendor_is_the_products_again(self) -> None:
        self.assertEqual(self.found("Runs on Snowflake and snowflake", "Snowflake"), {})

    def test_each_run_is_digested_once_for_each_number_of_words_on_record(self) -> None:
        words = 400
        text = " ".join(f"w{number:03d}" for number in range(words))
        one = {**entry("w001"), **entry("absentfake")}
        with Digests() as digests:
            found, _ = names_in([text, text], one, MASKER)
        self.assertEqual(sorted(found), ["w001"])
        self.assertEqual(digests.of_names, 2 * words - 1)
        three = {**one, **entry("w007 w008 w009"), **entry("a b c")}
        with Digests() as digests:
            names_in([text], three, MASKER)
        self.assertEqual(digests.of_names, words + words - 2)
        with Digests() as digests:
            self.assertEqual(names_in([text], {}, MASKER), ({}, set()))
        self.assertEqual(digests.by_kind, {})

    def test_many_names_leaving_one_text_cost_one_digest_for_each_word(self) -> None:
        for count in (100, 200):
            with self.subTest(count=count):
                names = [f"hostfake{number:03d}" for number in range(count)]
                left: Dict[str, Entry] = {}
                for name in names:
                    left.update(entry(name))
                with Digests() as digests:
                    found, named = names_in([" and ".join(names)], left, MASKER)
                self.assertEqual((len(found), len(named)), (count, count))
                self.assertEqual(digests.of_names, 2 * count - 1)


def _updates(record: DepartedNames) -> None:
    record.update(WS, {ACE: entry(SERVER)})


def _notes(record: DepartedNames) -> None:
    record.note(WS, ACE, "9" * 24, ("masked-000000000009", 1))


class TestTheRecord(unittest.TestCase):
    WRITES: Tuple[Callable[[DepartedNames], None], ...] = (_updates, _notes)

    def record(self, previous: object = None, day: int = 0) -> DepartedNames:
        return DepartedNames(previous, PRINT, after(day))

    def names(self, kept: Mapping[str, Any], source: str = ACE) -> Dict[str, Any]:
        names: Dict[str, Any] = kept[WS][source]["names"]
        return names

    def test_a_name_the_tree_no_longer_holds_has_left(self) -> None:
        record = self.record()
        both = {**entry(SERVER), **entry("ACEFAKE01")}
        self.assertEqual(record.update(WS, {ACE: both}), {})
        self.assertEqual(record.update(WS, {ACE: entry("ACEFAKE01")}), entry(SERVER))
        # Another source's tree says nothing of it, in whatever workspace.
        self.assertEqual(record.update(WS, {"AWS": {}}), {})
        self.assertEqual(record.update("ws2", {"AWS": {}}), {})
        # A source of the tree that masks no name still has its names leave.
        self.assertEqual(record.update(WS, {ACE: {}}), both)

    def test_what_is_kept_is_digests_pseudonyms_and_counts(self) -> None:
        record = self.record()
        record.update(WS, {ACE: {**entry(SERVER), **entry("Fake Srv 2")}})
        kept = record.record()
        self.assertEqual(
            kept,
            {
                WS: {
                    ACE: {
                        KEY_FIELD: PRINT,
                        "names": {
                            digest_of(MASKER, SERVER): f"{MASKER.name(SERVER)} 1",
                            digest_of(MASKER, "fake srv 2"): f"{MASKER.name('Fake Srv 2')} 3",
                        },
                    }
                }
            },
        )
        written = json.dumps(kept).casefold()
        for real in (SERVER, "fake srv", KEY):
            self.assertNotIn(real, written)
        self.assertEqual(self.record(json.loads(json.dumps(kept))).record(), kept)

    def test_a_name_that_left_and_no_text_names_is_dated_by_a_whole_run_and_kept(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        digest = digest_of(MASKER, SERVER)
        undated = f"{MASKER.name(SERVER)} 1"
        kept = record.record(True)
        self.assertEqual(self.names(kept)[digest], undated)
        for day in (1, 3, 400):
            record = self.record(kept, day)
            left = record.update(WS, {ACE: {}})
            record.named([ACE], left, set())
            if day == 1:
                # A run that was not whole dates nothing.
                self.assertEqual(self.names(record.record())[digest], undated)
            kept = record.record(True)
            # Dated the first whole run it went unnamed, and never dropped
            # for its age.
            self.assertEqual(self.names(kept)[digest], f"{undated} {after(1).isoformat()}")

    def test_only_a_part_the_run_pushed_has_its_names_dated(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        record.update("ws2", {"AWS": entry("otherfake")})
        kept = record.record(True)
        later = self.record(kept, 1)
        later.update(WS, {ACE: {}})
        kept = later.record(True)
        self.assertEqual(self.names(kept)[digest_of(MASKER, SERVER)].count(" "), 2)
        self.assertEqual(kept["ws2"]["AWS"]["names"], entry_written("otherfake"))

    def test_a_name_a_text_names_again_is_no_longer_dated(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        record = self.record(record.record(), 1)
        record.update(WS, {ACE: {}})
        digest = digest_of(MASKER, SERVER)
        kept = record.record(True)
        self.assertEqual(self.names(kept)[digest].count(" "), 2)
        later = self.record(kept, 5)
        left = later.update(WS, {ACE: {}})
        later.named([ACE], left, {digest})
        # At once, whatever the run comes to.
        self.assertEqual(self.names(later.record())[digest], f"{MASKER.name(SERVER)} 1")
        self.assertEqual(self.names(later.record(True))[digest], f"{MASKER.name(SERVER)} 1")
        # And one the tree holds again is a name of the tree, undated.
        again = self.record(kept, 6)
        again.update(WS, {ACE: entry(SERVER)})
        self.assertEqual(self.names(again.record())[digest], f"{MASKER.name(SERVER)} 1")
        self.assertEqual(self.names(again.record(True))[digest], f"{MASKER.name(SERVER)} 1")

    def test_a_name_named_in_one_push_of_a_run_is_not_dated_by_a_later_one(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        later = self.record(record.record(), 1)
        left = later.update(WS, {ACE: {}})
        later.named([ACE], left, set(left))
        # The tree is worked out again, as it is for each environment.
        later.update(WS, {ACE: {}})
        later.named([ACE], left, set())
        self.assertEqual(self.names(later.record(True)), mock_names())

    def test_each_source_of_a_tree_is_told_what_its_text_names(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry("ACEFAKE01"), "AWS": entry(SERVER)})
        later = self.record(record.record(), 1)
        left = later.update(WS, {ACE: {}, "AWS": {}})
        self.assertEqual(sorted(left), sorted({**entry(SERVER), **entry("ACEFAKE01")}))
        later.named([ACE, "AWS"], left, set(left))
        kept = later.record(True)
        self.assertEqual(kept[WS]["AWS"]["names"], mock_names())
        self.assertEqual(kept[WS][ACE]["names"], entry_written("ACEFAKE01"))

    def test_a_digest_that_is_not_one_that_left_is_not_taken_for_named(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        later = self.record(record.record(), 1)
        left = later.update(WS, {ACE: {}})
        later.named([ACE], {}, set(left))
        self.assertEqual(self.names(later.record(True))[digest_of(MASKER, SERVER)].count(" "), 2)

    def test_a_name_noted_is_on_record_and_one_there_already_is_left(self) -> None:
        record = self.record()
        digest = digest_of(MASKER, SERVER)
        record.note(WS, ACE, digest, (MASKER.name(SERVER), 1))
        record.note(WS, ACE, digest, ("masked-000000000009", 1))
        # Under the key, so the run after reads it.
        kept = record.record()
        self.assertEqual(kept[WS], {ACE: {KEY_FIELD: PRINT, "names": mock_names()}})
        self.assertEqual(self.record(kept, 1).update(WS, {ACE: {}}), entry(SERVER))
        self.assertEqual(record.entries(), 1)

    def test_a_part_written_with_another_key_is_no_record(self) -> None:
        record = self.record()
        record.update(WS, {ACE: entry(SERVER)})
        kept = record.record()
        other = DepartedNames(kept, key_fingerprint(OTHER_KEY), DAY)
        self.assertEqual(other.record(), {})
        # It is a record all the same: the tree is pushed, and a new one starts.
        self.assertEqual(other.update(WS, {ACE: {}}), {})
        self.assertEqual(DepartedNames(kept, PRINT, DAY).record(), kept)
        # With no key to hold it against, no part is under another one.
        self.assertEqual(DepartedNames(kept, day=DAY).record(), kept)

    def test_what_is_not_wholly_a_record_refuses_every_tree(self) -> None:
        digest = digest_of(MASKER, SERVER)
        good = "masked-000000000001 1"
        part: Dict[str, Any] = {KEY_FIELD: PRINT, "names": {digest: good}}
        bad_names: Dict[str, Any] = {
            "a" * 23: good,
            "A" * 24: good,
            "b" * 24: "has space 1",
            "c" * 24: "masked-000000000001 0",
            "d" * 24: f"masked-000000000001 {MAX_NAME_WORDS + 1}",
            "e" * 24: "masked-000000000001 one",
            "f" * 24: "masked-000000000001 1 yesterday",
            "0" * 24: "masked-000000000001",
            "1" * 24: ["masked-000000000001", 1],
            "3" * 24: "masked-000000000001 01",
            "4" * 24: "masked-000000000001 1 2026-12-01 x",
            "5" * 24: f"{'m' * 129} 1",
        }
        shapes: Dict[str, object] = {
            "a list": [],
            "a string": "x",
            "no workspace name": {"": {ACE: part}},
            "a workspace that is a list": {WS: [part]},
            "no source name": {WS: {"": part}},
            "a part that is a string": {WS: {ACE: "x"}},
            "a part without its key": {WS: {ACE: {"names": {digest: good}}}},
            "a key that is no string": {WS: {ACE: {**part, KEY_FIELD: 7}}},
            "an empty key": {WS: {ACE: {**part, KEY_FIELD: ""}}},
            "names as a list": {WS: {ACE: {**part, "names": [digest]}}},
            "names as a string": {WS: {ACE: {**part, "names": "x"}}},
            "a part without its names": {WS: {ACE: {KEY_FIELD: PRINT}}},
            "a field no part has": {WS: {ACE: {**part, "absent": "2026-12-01"}}},
            "a good part beside a bad one": {WS: {ACE: part, "AWS": {}}},
            # Under another key too: what it is cannot be told from its key.
            "a bad part under another key": {WS: {ACE: {KEY_FIELD: "other", "names": "x"}}},
            **{
                f"the name {name[:2]}": {WS: {ACE: {KEY_FIELD: PRINT, "names": {name: value}}}}
                for name, value in bad_names.items()
            },
        }
        for label, previous in shapes.items():
            with self.subTest(label):
                record = DepartedNames(None, PRINT, DAY)
                self.assertFalse(record.load(previous, PRINT, DAY))
                self.assertEqual((record.record(), record.entries()), ({}, 0))
                for write in self.WRITES:
                    with self.assertRaises(MaskingRecordError) as refused:
                        write(record)
                    self.assertEqual(refused.exception.reason, REASON_UNREADABLE)
        dated = {WS: {ACE: {KEY_FIELD: PRINT, "names": {digest: f"{good} 2026-12-01"}}}}
        for label, previous in (("none", None), ("empty", {}), ("whole", {WS: {ACE: part}})):
            with self.subTest(label):
                record = DepartedNames(None, PRINT, DAY)
                self.assertTrue(record.load(previous, PRINT, DAY))
                record.update(WS, {ACE: {}})
        self.assertEqual(DepartedNames(dated, PRINT, DAY).record(), dated)
        # A part with no name is no part, and is not written again.
        self.assertEqual(
            DepartedNames({WS: {ACE: {KEY_FIELD: PRINT, "names": {}}}}, PRINT, DAY).record(), {}
        )

    def test_one_that_was_never_read_refuses_every_tree(self) -> None:
        record = DepartedNames(fingerprint=PRINT, loaded=False)
        for write in self.WRITES:
            with self.assertRaises(MaskingRecordError) as refused:
                write(record)
            self.assertEqual(refused.exception.reason, REASON_UNREADABLE)
            self.assertIn("was not read", str(refused.exception))
        self.assertEqual(record.record(), {})
        self.assertTrue(record.load(None, PRINT, DAY))
        self.assertEqual(record.update(WS, {ACE: entry(SERVER)}), {})

    def test_a_load_starts_the_run_over(self) -> None:
        first: List[Dict[str, Any]] = []
        second: List[Dict[str, Any]] = []
        record = DepartedNames(None, PRINT, DAY)
        record.load(None, PRINT, DAY, first.append)
        record.update(WS, {ACE: entry(SERVER)})
        kept = record.record()
        # What was not written is not the next run's to write, and what the
        # run before pushed says nothing of what this one holds.
        record.load(kept, PRINT, after(1), second.append)
        record.save()
        self.assertEqual((first, second), ([], []))
        self.assertEqual(record.record(True), kept)


class TestSavingTheRecord(unittest.TestCase):
    def test_a_save_that_fails_is_tried_again_whatever_kept_it(self) -> None:
        for error in (OSError("disk"), IntegrationError("x"), MemoryError(), RuntimeError("x")):
            with self.subTest(type(error).__name__):
                calls: List[Dict[str, Any]] = []

                def saver(
                    written: Dict[str, Any],
                    error: Exception = error,
                    calls: List[Dict[str, Any]] = calls,
                ) -> None:
                    calls.append(written)
                    if len(calls) < 3:
                        raise error

                record = DepartedNames(None, PRINT, DAY)
                record.load(None, PRINT, DAY, saver)
                record.update(WS, {ACE: entry(SERVER)})
                for _ in range(2):
                    with self.assertRaises(MaskingRecordError) as refused:
                        record.save()
                    self.assertEqual(refused.exception.reason, REASON_UNSAVED)
                    self.assertIn(type(error).__name__, str(refused.exception))
                    self.assertIs(refused.exception.__cause__, error)
                    # The push that follows writes the same names down again.
                    record.update(WS, {ACE: entry(SERVER)})
                record.save()
                record.save()
                self.assertEqual(len(calls), 3)

    def test_a_run_that_is_stopped_is_stopped_and_writes_again(self) -> None:
        calls: List[Dict[str, Any]] = []

        def saver(written: Dict[str, Any]) -> None:
            calls.append(written)
            if len(calls) == 1:
                raise KeyboardInterrupt

        record = DepartedNames(None, PRINT, DAY)
        record.load(None, PRINT, DAY, saver)
        record.update(WS, {ACE: entry(SERVER)})
        with self.assertRaises(KeyboardInterrupt):
            record.save()
        record.save()
        self.assertEqual(len(calls), 2)

    def test_what_a_whole_run_dates_is_written_and_only_that(self) -> None:
        saved: List[Dict[str, Any]] = []
        record = DepartedNames(None, PRINT, DAY)
        record.load(None, PRINT, DAY, saved.append)
        record.update(WS, {ACE: entry(SERVER)})
        record.save()
        record.record(True)
        record.save()
        self.assertEqual(len(saved), 1)
        later = DepartedNames(None, PRINT, DAY)
        later.load(saved[0], PRINT, after(1), saved.append)
        later.update(WS, {ACE: {}})
        later.save()
        self.assertEqual(len(saved), 1)
        later.record(True)
        later.save()
        self.assertEqual(saved[1][WS][ACE]["names"][digest_of(MASKER, SERVER)].count(" "), 2)
        later.record(True)
        later.save()
        self.assertEqual(len(saved), 2)


class TestTheRecordAnEarlierVersionKept(unittest.TestCase):
    def test_what_only_it_holds_is_added(self) -> None:
        mine = {WS: {ACE: {KEY_FIELD: PRINT, "names": {"a" * 24: "masked-00000000000a 1"}}}}
        earlier = {
            WS: {
                ACE: {
                    KEY_FIELD: PRINT,
                    "absent": "2026-12-01",
                    "names": {
                        "a" * 24: "masked-00000000000a 1 2026-12-01",
                        "b" * 24: "masked-00000000000b 2",
                    },
                },
                "AWS": {KEY_FIELD: PRINT, "names": {"c" * 24: "masked-00000000000c 1"}},
            },
            "ws2": {ACE: {KEY_FIELD: "other", "names": {"d" * 24: "masked-00000000000d 1"}}},
        }
        self.assertEqual(
            with_earlier(mine, earlier),
            {
                WS: {
                    ACE: {
                        KEY_FIELD: PRINT,
                        "names": {
                            "a" * 24: "masked-00000000000a 1",
                            "b" * 24: "masked-00000000000b 2",
                        },
                    },
                    "AWS": earlier[WS]["AWS"],
                },
                "ws2": earlier["ws2"],
            },
        )
        self.assertEqual(with_earlier({}, None), {})
        self.assertEqual(with_earlier(mine, {}), mine)
        # A part the two wrote with different keys is the record's.
        other = {WS: {ACE: {KEY_FIELD: "other", "names": {"e" * 24: "masked-00000000000e 1"}}}}
        self.assertEqual(with_earlier(mine, other), mine)

    def test_what_is_not_wholly_a_record_is_refused(self) -> None:
        good = {WS: {ACE: {KEY_FIELD: PRINT, "names": {"a" * 24: "masked-00000000000a 1"}}}}
        pairs: Tuple[Tuple[object, object], ...] = (
            (good, "x"),
            (good, {WS: "x"}),
            (good, {WS: {ACE: "x"}}),
            (good, {WS: {ACE: {"names": {}}}}),
            ({WS: {ACE: {}}}, good),
            ([], good),
        )
        for record, earlier in pairs:
            with self.subTest(record=record, earlier=earlier):
                with self.assertRaises(MaskingRecordError) as refused:
                    with_earlier(record, earlier)
                self.assertEqual(refused.exception.reason, REASON_UNREADABLE)


def entry_written(name: str) -> Dict[str, str]:
    return {digest: f"{shown} {words}" for digest, (shown, words) in entry(name).items()}


def mock_names() -> Dict[str, str]:
    return entry_written(SERVER)


class TestNothingGoesByItsAge(unittest.TestCase):
    def test_a_source_no_run_pushes_keeps_its_part(self) -> None:
        record = DepartedNames(None, PRINT, DAY)
        record.update(WS, {ACE: entry(SERVER)})
        kept = record.record(True)
        for day in (1, 31, 32, 400):
            record = DepartedNames(kept, PRINT, after(day))
            record.update("ws2", {"AWS": entry("otherfake")})
            kept = record.record(True)
        # As it was: not dated, for no run that pushed its source missed it.
        self.assertEqual(kept[WS][ACE], {KEY_FIELD: PRINT, "names": mock_names()})
        self.assertEqual(DepartedNames(kept, PRINT, after(401)).entries(), 2)
        self.assertEqual(
            DepartedNames(kept, PRINT, after(401)).update(WS, {ACE: {}}), entry(SERVER)
        )


class TestASourceInSeveralWorkspaces(unittest.TestCase):
    def left(self) -> DepartedNames:
        """The server left the source in one workspace the day before."""
        record = DepartedNames(None, PRINT, DAY)
        record.update(WS, {ACE: {**entry(SERVER), **entry("keepfake01")}})
        record = DepartedNames(record.record(True), PRINT, after(1))
        self.assertEqual(record.update(WS, {ACE: entry("keepfake01")}), entry(SERVER))
        return DepartedNames(record.record(), PRINT, after(2))

    def test_a_name_that_left_is_known_to_the_source_wherever_it_is_pushed(self) -> None:
        record = self.left()
        # To a workspace the source is pushed to for the first time.
        left = record.update("ws2", {ACE: entry("keepfake01")})
        self.assertEqual(left, entry(SERVER))
        self.assertEqual(names_in([f"Talks to {SERVER}"], left, MASKER)[0], mock_shown())
        # Nothing is copied: the name is on record once.
        self.assertEqual(record.entries(), 3)
        self.assertEqual(record.record()["ws2"][ACE]["names"], entry_written("keepfake01"))
        # And to one where the source has names of its own already.
        record.update("ws3", {ACE: entry("thirdfake")})
        self.assertEqual(
            record.update("ws3", {ACE: entry("thirdfake")}),
            {**entry(SERVER), **entry("keepfake01")},
        )

    def test_a_name_another_tree_of_the_source_holds_is_read_for_too(self) -> None:
        record = self.left()
        left = record.update("ws2", {ACE: entry("otherfake")})
        self.assertEqual(left, {**entry(SERVER), **entry("keepfake01")})

    def test_no_other_source_is_read_for_it(self) -> None:
        record = self.left()
        self.assertEqual(record.update("ws2", {"AWS": {}}), {})
        self.assertEqual(record.update(WS, {"AWS": entry("otherfake")}), {})

    def test_a_name_another_source_of_the_tree_holds_has_not_left(self) -> None:
        record = self.left()
        # The server is back, under another source of the same tree.
        left = record.update(WS, {ACE: entry("keepfake01"), "AWS": entry(SERVER)})
        self.assertEqual(left, {})
        kept = record.record(True)
        self.assertEqual(kept[WS][ACE]["names"][digest_of(MASKER, SERVER)].count(" "), 1)

    def test_a_name_noted_for_the_source_in_one_workspace_is_noted(self) -> None:
        record = self.left()
        record.note("ws2", ACE, digest_of(MASKER, SERVER), ("masked-000000000009", 1))
        self.assertEqual((record.entries(), sorted(record.record())), (2, [WS]))
        record.note("ws2", "AWS", digest_of(MASKER, SERVER), (MASKER.name(SERVER), 1))
        self.assertEqual(record.record()["ws2"], {"AWS": {KEY_FIELD: PRINT, "names": mock_names()}})

    def test_what_a_run_dates_is_what_no_tree_of_the_source_holds(self) -> None:
        record = DepartedNames(None, PRINT, DAY)
        # Two trees of one source go to one workspace, and a third elsewhere.
        record.update(WS, {ACE: {**entry("afake1"), **entry("afake2")}})
        record.update(WS, {ACE: {**entry("bfake1"), **entry(SERVER)}})
        record.update("ws2", {ACE: {**entry("afake1"), **entry("cfake1")}})
        kept = record.record(True)
        self.assertEqual(
            [value.count(" ") for parts in kept.values() for value in parts[ACE]["names"].values()],
            [1] * 6,
        )
        later = DepartedNames(kept, PRINT, after(1))
        later.update(WS, {ACE: entry("afake2")})
        left = later.update("ws2", {ACE: entry("cfake1")})
        # A text of the tree pushed to the second workspace names one of them.
        later.named([ACE], left, set(entry("bfake1")))
        kept = later.record(True)
        dated = {
            (workspace, name)
            for workspace in (WS, "ws2")
            for name in ("afake1", "afake2", "bfake1", "cfake1", SERVER)
            for digest in entry(name)
            if kept[workspace][ACE]["names"].get(digest, "").count(" ") == 2
        }
        # Whichever workspace it is on record in.
        self.assertEqual(dated, {(WS, "afake1"), ("ws2", "afake1"), (WS, SERVER)})

    def test_a_name_a_text_names_is_undated_in_every_workspace(self) -> None:
        digest = digest_of(MASKER, SERVER)
        dated = f"{MASKER.name(SERVER)} 1 2026-12-01"
        kept = {
            WS: {ACE: {KEY_FIELD: PRINT, "names": {digest: dated}}},
            "ws2": {ACE: {KEY_FIELD: PRINT, "names": {digest: dated}}},
            "ws3": {"AWS": {KEY_FIELD: PRINT, "names": {digest: dated}}},
        }
        record = DepartedNames(kept, PRINT, after(1))
        left = record.update("ws4", {ACE: entry("keepfake01")})
        record.named([ACE], left, {digest})
        after_it = record.record()
        self.assertEqual(after_it[WS][ACE]["names"], mock_names())
        self.assertEqual(after_it["ws2"][ACE]["names"], mock_names())
        self.assertEqual(after_it["ws3"]["AWS"]["names"], {digest: dated})

    def test_a_name_a_tree_of_the_source_holds_again_is_undated_in_every_workspace(self) -> None:
        digest = digest_of(MASKER, SERVER)
        dated = f"{MASKER.name(SERVER)} 1 2026-12-01"
        kept = {"ws2": {ACE: {KEY_FIELD: PRINT, "names": {digest: dated}}}}
        record = DepartedNames(kept, PRINT, after(1))
        # Pushed to another workspace, the source's tree holds it again.
        record.update(WS, {ACE: entry(SERVER)})
        self.assertEqual(record.record()["ws2"][ACE]["names"], {digest: dated})
        # A whole run undates it where it was dated.
        after_it = record.record(True)
        self.assertEqual(after_it["ws2"][ACE]["names"], mock_names())
        self.assertEqual(after_it[WS][ACE]["names"], mock_names())

    def test_a_tree_read_again_beside_other_names_on_record_is_read_again(self) -> None:
        record = DepartedNames(None, PRINT, DAY)
        log = MagicMock()
        left = masked_departed.LeftNames(record, MASKER, "DEV", log, MagicMock())
        texts = ["Fails over to oldfake03 and to newfake05"]
        one = entry("oldfake03")
        both = {**one, **entry("newfake05")}
        shown = {name: MASKER.name(name) for name in ("oldfake03", "newfake05")}
        self.assertEqual(left.in_text(WS, {ACE}, texts, one), {"oldfake03": shown["oldfake03"]})
        # The same text again, beside a name more on record.
        self.assertEqual(left.in_text(WS, {ACE}, texts, both), shown)
        self.assertEqual(left.in_text(WS, {ACE}, texts, one), {"oldfake03": shown["oldfake03"]})


def mock_shown() -> Dict[str, str]:
    return {SERVER: MASKER.name(SERVER)}


def dated_names() -> Dict[str, str]:
    return {
        "a" * 24: "masked-00000000000a 1",
        "b" * 24: "masked-00000000000b 1 2026-12-10",
        "c" * 24: "masked-00000000000c 1 2026-12-01",
        "d" * 24: "masked-00000000000d 1 2026-12-15",
        "e" * 24: "masked-00000000000e 1",
    }


class TestTheMostNamesOnRecord(unittest.TestCase):
    """A full record drops only names that left and that no text names, the
    longest dated first, and refuses the tree where those are too few."""

    def full(self, names: Optional[Mapping[str, str]] = None) -> DepartedNames:
        held = dict(names if names is not None else dated_names())
        return DepartedNames({WS: {ACE: {KEY_FIELD: PRINT, "names": held}}}, PRINT, DAY)

    def kept(self, record: DepartedNames) -> List[str]:
        return sorted(record.record()[WS][ACE]["names"])

    def test_reading_a_record_drops_nothing_however_full(self) -> None:
        with patch.object(departed, "MAX_ENTRIES", 1), self.assertNoLogs(LOGGER):
            record = self.full()
            self.assertEqual(self.kept(record), sorted(dated_names()))
            # Nor does a tree whose names are all on record.
            record.update(WS, {ACE: {"a" * 24: ("masked-00000000000a", 1)}})
            self.assertEqual(record.entries(), 5)

    def test_the_dated_go_the_longest_dated_first(self) -> None:
        new = {digest * 24: (f"masked-00000000001{digest}", 1) for digest in "fg"}
        with patch.object(departed, "MAX_ENTRIES", 5), self.assertLogs(LOGGER, "WARNING") as logs:
            record = self.full()
            record.update(WS, {ACE: {"f" * 24: new["f" * 24]}})
            self.assertEqual(self.kept(record), sorted("abdef"[i] * 24 for i in range(5)))
            record.update(WS, {ACE: new})
            self.assertEqual(self.kept(record), sorted("adefg"[i] * 24 for i in range(5)))
        self.assertEqual(len(logs.output), 2)
        self.assertIn(
            "1 names that left their tree and that no text names were dropped", logs.output[0]
        )
        self.assertEqual(record.entries(), 5)

    def test_the_order_is_by_date_and_not_by_digest(self) -> None:
        names = {
            "1" * 24: "masked-000000000001 1 2026-12-19",
            "2" * 24: "masked-000000000002 1 2026-12-03",
            "3" * 24: "masked-000000000003 1 2026-12-11",
        }
        with patch.object(departed, "MAX_ENTRIES", 3), self.assertLogs(LOGGER, "WARNING"):
            record = self.full(names)
            record.update("ws2", {"AWS": {"f" * 24: ("masked-00000000000f", 1)}})
            self.assertEqual(self.kept(record), ["1" * 24, "3" * 24])
            record.update("ws2", {"AWS": {"e" * 24: ("masked-00000000000e", 1)}})
            self.assertEqual(self.kept(record), ["1" * 24])

    def test_a_name_the_tree_holds_or_a_text_names_is_never_dropped(self) -> None:
        with patch.object(departed, "MAX_ENTRIES", 5):
            record = self.full()
            more = {digest * 24: (f"masked-00000000001{digest}", 1) for digest in "fghi"}
            with self.assertNoLogs(LOGGER), self.assertRaises(MaskingRecordError) as refused:
                record.update(WS, {ACE: more})
            self.assertEqual(refused.exception.reason, departed.REASON_FULL)
            self.assertIsInstance(refused.exception, APIError)
            # Nothing was written down, and nothing dropped: all or none.
            self.assertEqual(self.kept(record), sorted(dated_names()))
            self.assertEqual(record.entries(), 5)
            # Counts, and no name.
            self.assertRegex(str(refused.exception), "holds 5 names of the 5 .* 4 more .* only 3 ")
            # The undated are the ones a tree holds or a text names.
            three = {digest * 24: more[digest * 24] for digest in "fgh"}
            with self.assertLogs(LOGGER, "WARNING"):
                record.update(WS, {ACE: three})
            self.assertEqual(self.kept(record), sorted("aefgh"[i] * 24 for i in range(5)))

    def test_a_dated_name_the_tree_holds_again_is_not_dropped_to_make_room(self) -> None:
        with patch.object(departed, "MAX_ENTRIES", 5):
            record = self.full()
            back = {"c" * 24: ("masked-00000000000c", 1), "f" * 24: ("masked-00000000000f", 1)}
            with self.assertLogs(LOGGER, "WARNING"):
                record.update(WS, {ACE: back})
            self.assertEqual(self.kept(record), sorted("acdef"[i] * 24 for i in range(5)))
            self.assertEqual(record.record()[WS][ACE]["names"]["c" * 24], "masked-00000000000c 1")

    def test_a_dated_name_the_text_of_the_tree_names_is_not_dropped(self) -> None:
        asked: List[List[str]] = []

        def named_in(candidates: Mapping[str, Tuple[str, int]]) -> List[str]:
            asked.append(sorted(candidates))
            return ["c" * 24]

        with patch.object(departed, "MAX_ENTRIES", 5), self.assertLogs(LOGGER, "WARNING"):
            record = self.full()
            # Asked only where room is to be made.
            record.update(WS, {ACE: {"a" * 24: ("masked-00000000000a", 1)}}, named_in)
            self.assertEqual(asked, [])
            record.update(WS, {ACE: {"f" * 24: ("masked-00000000000f", 1)}}, named_in)
            self.assertEqual(asked, [sorted(digest * 24 for digest in "bcd")])
            # The longest dated is spared; the next goes.
            self.assertEqual(self.kept(record), sorted("acdef"[i] * 24 for i in range(5)))
            record.note(WS, ACE, "g" * 24, ("masked-00000000000g", 1), named_in)
            self.assertEqual(self.kept(record), sorted("acefg"[i] * 24 for i in range(5)))
            with self.assertRaises(MaskingRecordError) as refused:
                record.note(WS, ACE, "h" * 24, ("masked-00000000000h", 1), named_in)
        self.assertEqual(refused.exception.reason, departed.REASON_FULL)
        self.assertEqual(record.entries(), 5)

    def test_a_name_noted_is_refused_too(self) -> None:
        with patch.object(departed, "MAX_ENTRIES", 2):
            record = self.full(
                {"a" * 24: "masked-00000000000a 1", "e" * 24: "masked-00000000000e 1"}
            )
            record.note(WS, ACE, "a" * 24, ("masked-00000000000a", 1))
            with self.assertRaises(MaskingRecordError):
                record.note(WS, ACE, "f" * 24, ("masked-00000000000f", 1))
            self.assertEqual(record.entries(), 2)

    def test_a_dated_name_a_tree_of_its_source_holds_elsewhere_is_not_dropped(self) -> None:
        with patch.object(departed, "MAX_ENTRIES", 5):
            record = self.full()
            back = {"c" * 24: ("masked-00000000000c", 1), "f" * 24: ("masked-00000000000f", 1)}
            # Held again by the tree the source brings to another workspace.
            with self.assertLogs(LOGGER, "WARNING"):
                record.update("ws2", {ACE: back})
            self.assertEqual(self.kept(record), sorted("ace"[i] * 24 for i in range(3)))
            self.assertEqual(sorted(record.record()["ws2"][ACE]["names"]), sorted(back))
            # And by a tree this run pushed before, whatever is pushed now.
            more = {"AWS": {"9" * 24: ("masked-000000000009", 1)}}
            with self.assertRaises(MaskingRecordError):
                record.update("ws3", more)
            self.assertEqual(record.record()[WS][ACE]["names"]["c" * 24].count(" "), 2)
            self.assertEqual(record.entries(), 5)

    def test_the_bound_is_by_names_and_fits_the_file_of_the_record(self) -> None:
        self.assertEqual(departed.MAX_ENTRIES, 1_000_000)
        record = DepartedNames(None, PRINT, DAY)
        record.update(WS, {ACE: entry(SERVER)})
        one = len(json.dumps(record.record()[WS][ACE]["names"], separators=(",", ":"))) - 2
        self.assertEqual(one, 50)


class TestARecordThatCannotBeRead(unittest.TestCase):
    def test_no_tree_is_pushed_masked_until_it_can_be(self) -> None:
        record = DepartedNames(None, PRINT, DAY)
        record.load(None, PRINT, DAY, unreadable=True)
        for refused in (
            lambda: record.update(WS, {ACE: entry(SERVER)}),
            lambda: record.note(WS, ACE, "a" * 24, ("masked-00000000000a", 1)),
        ):
            with self.assertRaises(MaskingRecordError) as error:
                refused()
            self.assertEqual(error.exception.reason, departed.REASON_UNREADABLE)
        self.assertEqual(record.record(), {})
        record.load(None, PRINT, DAY)
        self.assertEqual(record.update(WS, {ACE: entry(SERVER)}), {})


class TestTheRecordWrittenAhead(unittest.TestCase):
    def setUp(self) -> None:
        self.saved: List[Dict[str, Any]] = []
        self.record = DepartedNames(None, PRINT, DAY)
        self.record.load(None, PRINT, DAY, self.saved.append)

    def test_it_is_written_when_it_holds_what_the_store_does_not(self) -> None:
        self.record.save()
        self.assertEqual(self.saved, [])
        self.record.update(WS, {ACE: entry(SERVER)})
        self.record.save()
        self.assertEqual(self.saved, [{WS: {ACE: {KEY_FIELD: PRINT, "names": mock_names()}}}])
        # The same names again are in the store already.
        self.record.update(WS, {ACE: entry(SERVER)})
        self.record.save()
        self.assertEqual(len(self.saved), 1)
        self.record.note(WS, ACE, "a" * 24, ("masked-00000000000a", 1))
        self.record.save()
        self.record.note(WS, ACE, "a" * 24, ("masked-00000000000a", 1))
        self.record.save()
        self.assertEqual(len(self.saved), 2)

    def test_nothing_is_dated_or_dropped_by_writing_it_ahead(self) -> None:
        kept = {WS: {"Retired": {KEY_FIELD: PRINT, "names": mock_names()}}}
        self.record.load(kept, PRINT, after(400), self.saved.append)
        self.record.update(WS, {ACE: entry("otherfake")})
        self.record.save()
        self.assertEqual(self.saved[0][WS]["Retired"], kept[WS]["Retired"])

    def test_a_date_taken_off_and_a_name_dropped_for_room_are_written(self) -> None:
        names = {digest_of(MASKER, SERVER): f"{MASKER.name(SERVER)} 1 2026-12-01"}
        kept = {WS: {ACE: {KEY_FIELD: PRINT, "names": names}}}
        self.record.load(kept, PRINT, DAY, self.saved.append)
        left = self.record.update(WS, {ACE: {}})
        self.record.save()
        self.assertEqual(self.saved, [])
        self.record.named([ACE], left, set(left))
        self.record.save()
        self.assertEqual(self.saved[-1][WS][ACE]["names"], mock_names())
        self.record.load(kept, PRINT, DAY, self.saved.append)
        self.record.update(WS, {ACE: entry(SERVER)})
        self.record.save()
        self.assertEqual(len(self.saved), 2)
        self.record.load(kept, PRINT, DAY, self.saved.append)
        with patch.object(departed, "MAX_ENTRIES", 1), self.assertLogs(LOGGER, "WARNING"):
            self.record.update(WS, {ACE: entry("otherfake")})
        self.record.save()
        self.assertEqual(self.saved[-1][WS][ACE]["names"], entry_written("otherfake"))

    def test_one_that_cannot_be_written_refuses_the_tree_and_is_tried_again(self) -> None:
        for failure in (OSError("volume not writable"), IntegrationError("refused")):
            with self.subTest(failure=type(failure).__name__):
                failing = MagicMock(side_effect=failure)
                self.record.load(None, PRINT, DAY, failing)
                self.record.update(WS, {ACE: entry(SERVER)})
                for _ in range(2):
                    with self.assertRaises(MaskingRecordError) as refused:
                        self.record.save()
                    self.assertEqual(refused.exception.reason, departed.REASON_UNSAVED)
                    self.assertIs(refused.exception.__cause__, failure)
                    self.assertNotIn("volume", str(refused.exception))
                self.assertEqual(failing.call_count, 2)
                failing.side_effect = None
                self.record.save()
                self.record.save()
                self.assertEqual(failing.call_count, 3)

    def test_without_a_store_nothing_is_written(self) -> None:
        record = DepartedNames(None, PRINT, DAY)
        record.update(WS, {ACE: entry(SERVER)})
        record.save()
        self.assertEqual(record.record()[WS][ACE]["names"], mock_names())

    def test_a_push_waits_for_the_write_its_names_are_in(self) -> None:
        started, release = threading.Event(), threading.Event()
        order: List[str] = []

        def slow(_: Dict[str, Any]) -> None:
            order.append("write starts")
            started.set()
            release.wait(5)
            order.append("write ends")

        self.record.load(None, PRINT, DAY, slow)
        self.record.update(WS, {ACE: entry(SERVER)})
        first = threading.Thread(target=self.record.save)
        first.start()
        self.assertTrue(started.wait(5))

        def second() -> None:
            # The same tree, from the other masked environment.
            self.record.update(WS, {ACE: entry(SERVER)})
            self.record.save()
            order.append("second push goes on")

        other = threading.Thread(target=second)
        other.start()
        other.join(0.2)
        self.assertTrue(other.is_alive())
        release.set()
        first.join(5)
        other.join(5)
        self.assertEqual(order, ["write starts", "write ends", "second push goes on"])


def edge(present: bool, text: str = "", mentions: str = SERVER) -> List[ResourceNode]:
    nodes = [make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer")]
    if present:
        nodes.append(make_node("s2", SERVER, source=ACE, resource_type="ACEIntegrationServer"))
    nodes.append(
        make_node(
            "a1",
            f"orders for {mentions}",
            depth=1,
            source=ACE,
            parent_id="s1",
            resource_type="ACEApplication",
            description=text,
        )
    )
    nodes.extend(
        make_node(
            f"l{number}",
            f"ledger {number:02d}",
            depth=1,
            source=ACE,
            parent_id="s1",
            resource_type="ACEApplication",
        )
        for number in range(12)
    )
    return nodes


class Runs(Deployment):
    """Runs of one deployment that share a sync state."""

    def setUp(self) -> None:
        super().setUp()
        self.state: Dict[str, Any] = {}

    def go(
        self,
        flags: Optional[Mapping[str, bool]],
        nodes: List[ResourceNode],
        day: int,
        whole: bool = False,
    ) -> None:
        """One run; a ``whole`` one dates what left and no text names."""
        marks = self.state.setdefault("marks", {})
        self.state["marks"] = self.run_once(
            flags,
            nodes,
            marks,
            self.state,
            days=day,
            source=ACE,
            whole=whole,
        )

    def sent_since(self, start: int, priority: int = DEV) -> str:
        return json.dumps(self.servers[priority].batch_requests[start:])

    def on_record(self) -> Dict[str, Any]:
        names: Dict[str, Any] = self.state[DEPARTED_STATE_KEY][WS][ACE]["names"]
        return names


class TestANameThatLeftItsTree(Runs):
    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)

    def stays_masked(self, server: str, in_text: str, in_name: str) -> None:
        text = f"Talks to {in_text} nightly"
        gone = edge(False, text, in_name)
        here = [*gone, make_node("s2", server, source=ACE, resource_type="ACEIntegrationServer")]
        self.go(MASKING_ON, here, 0)
        shown = f"orders for {MASKER.name(server)}"
        described = f"Talks to {MASKER.name(server)} nightly"
        self.assertEqual(first_line(self.held(DEV)[shown]), described)
        app = self.held(DEV)[shown]["_id"]
        start = len(self.servers[DEV].batch_requests)
        for day in (1, 2):
            self.go(MASKING_ON, gone, day)
            self.assertEqual(first_line(self.held(DEV)[shown]), described)
            self.assertEqual(self.held(DEV)[shown]["_id"], app)
        self.assertNotIn(SERVER, self.sent_since(start).casefold())

    def test_it_stays_masked_where_text_names_it(self) -> None:
        self.stays_masked(SERVER, SERVER, SERVER)

    def test_written_with_other_capitals_it_stays_masked(self) -> None:
        self.stays_masked(SERVER, "EdgeFake01", "EDGEFAKE01")

    def test_named_by_no_text_as_its_component_wrote_it_it_stays_masked(self) -> None:
        self.stays_masked("EdgeFake01", "EDGEFAKE01", "edgefake01")

    def test_the_state_holds_its_digest_and_no_name(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.go(MASKING_ON, edge(True, text), 0)
        self.go(MASKING_ON, edge(False, text), 1)
        digest = digest_of(MASKER, SERVER)
        self.assertEqual(self.on_record()[digest], f"{MASKER.name(SERVER)} 1")
        self.assertEqual(
            self.on_record()[digest_of(MASKER, "ACEFAKE01")], f"{MASKER.name('ACEFAKE01')} 1"
        )
        self.assertEqual(self.state[DEPARTED_STATE_KEY][WS][ACE][KEY_FIELD], PRINT)
        written = json.dumps(self.state[DEPARTED_STATE_KEY]).casefold()
        for real in (SERVER, "acefake01", "orders", '"s2"', '"a1"'):
            self.assertNotIn(real, written)

    def test_what_stands_where_its_pseudonym_stood_is_not_taken_for_it(self) -> None:
        def hosts(number: int) -> List[ResourceNode]:
            name = f"webfake0{number}"
            return [
                *edge(False, f"Runs on {name} nightly", name),
                make_node("h", name, source=ACE, resource_type="ACEIntegrationServer"),
            ]

        for day, number in enumerate((1, 2, 3)):
            self.go(MASKING_ON, hosts(number), day)
            shown = MASKER.name(f"webfake0{number}")
            self.assertEqual(
                first_line(self.held(DEV)[f"orders for {shown}"]), f"Runs on {shown} nightly"
            )
        self.go(MASKING_ON, edge(True, f"Talks to {SERVER} nightly", "all"), 4)
        self.go(MASKING_ON, edge(False, "Talks to nobody nightly", "all"), 5)
        self.go(MASKING_ON, edge(False, "Talks to nobody nightly", "all"), 6)
        self.assertEqual(first_line(self.held(DEV)["orders for all"]), "Talks to nobody nightly")

    def test_one_that_left_while_the_environment_was_unmasked_is_masked_again(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.go(MASKING_ON, edge(True, text), 0)
        app = self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]["_id"]
        recorded = copy.deepcopy(self.state[DEPARTED_STATE_KEY])
        self.go(UNMASK_DEV, edge(True, text), 1)
        self.go(UNMASK_DEV, edge(False, text), 2)
        self.assertIn(f"orders for {SERVER}", self.held(DEV))
        # Nothing is written down while no environment is masked.
        self.assertEqual(self.state[DEPARTED_STATE_KEY], recorded)
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, edge(False, text), 3)
        held = self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]
        self.assertEqual(held["_id"], app)
        self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
        self.assertNotIn(SERVER, self.sent_since(start))
        # It stays once the component that left is deleted.
        self.go(MASKING_ON, edge(False, text), GC_STALE_DAYS_LIMIT + 4)
        self.go(MASKING_ON, edge(False, text), GC_STALE_DAYS_LIMIT + 5)
        self.assertNotIn(MASKER.name(SERVER), self.held(DEV))
        self.assertIn(f"orders for {MASKER.name(SERVER)}", self.held(DEV))
        self.assertNotIn(SERVER, self.sent_since(start))
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{MASKER.name(SERVER)} 1")

    def test_one_that_left_while_the_feature_was_off_is_masked_when_it_is_on(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.go(MASKING_ON, edge(True, text), 0)
        recorded = copy.deepcopy(self.state[DEPARTED_STATE_KEY])
        self.go(None, edge(True, text), 1)
        self.go(None, edge(False, text), 2)
        self.assertEqual(self.state[DEPARTED_STATE_KEY], recorded)
        self.go(None, edge(False, text), GC_STALE_DAYS_LIMIT + 3)
        self.go(None, edge(False, text), GC_STALE_DAYS_LIMIT + 4)
        self.assertNotIn(SERVER, self.held(DEV))
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, edge(False, text), GC_STALE_DAYS_LIMIT + 5)
        held = self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]
        self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
        self.assertNotIn(SERVER, self.sent_since(start))

    def test_one_no_text_names_is_dated_by_a_whole_run_and_never_dropped_for_its_age(
        self,
    ) -> None:
        self.go(MASKING_ON, edge(True, "", "all"), 0, whole=True)
        digest = digest_of(MASKER, SERVER)
        undated = f"{MASKER.name(SERVER)} 1"
        # A run that was not whole dates nothing.
        self.go(MASKING_ON, edge(False, "", "all"), 1)
        self.assertEqual(self.on_record()[digest], undated)
        self.go(MASKING_ON, edge(False, "", "all"), 2, whole=True)
        dated = f"{undated} {self.NOW.date() + datetime.timedelta(days=2)}"
        self.assertEqual(self.on_record()[digest], dated)
        self.go(MASKING_ON, edge(False, "", "all"), 400, whole=True)
        self.assertEqual(self.on_record()[digest], dated)
        # Named again a year on, it is masked, and no longer dated.
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, edge(False, f"Talks to {SERVER} nightly", "all"), 401, whole=True)
        self.assertNotIn(SERVER, self.sent_since(start))
        self.assertEqual(self.on_record()[digest], undated)
        self.assertEqual(self.on_record()[digest_of(MASKER, "ACEFAKE01")].count(" "), 1)

    def test_a_read_that_lacks_the_text_for_days_loses_nothing(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.go(MASKING_ON, edge(True, text), 0, whole=True)
        for day in (1, 5, 9):
            self.go(MASKING_ON, edge(False, "", "all")[:1] + edge(False)[2:], day)
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, edge(False, text), 10)
        self.assertNotIn(SERVER, self.sent_since(start))
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{MASKER.name(SERVER)} 1")

    def test_a_tree_with_no_node_changes_nothing(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.go(MASKING_ON, edge(True, text), 0)
        self.go(MASKING_ON, edge(False, text), 1)
        recorded = copy.deepcopy(self.state[DEPARTED_STATE_KEY])
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        multi.read_departed_names(recorded, self.NOW.date() + datetime.timedelta(days=40))
        multi.push_model_tree([], WS)
        self.assertEqual(multi.departed_names(True), recorded)

    def test_a_name_kept_as_it_is_that_left_is_no_name_to_look_for(self) -> None:
        def nodes(with_region: bool) -> List[ResourceNode]:
            tree = [
                make_node("sub", "Payments Fake", source="Azure", resource_type="Subscription"),
                make_node(
                    "vm",
                    "vm-fake-01",
                    depth=1,
                    source="Azure",
                    parent_id="sub",
                    resource_type="VirtualMachine",
                    description="Runs in westeurope",
                ),
            ]
            if with_region:
                tree.append(
                    make_node(
                        "r1",
                        "westeurope",
                        depth=1,
                        source="Azure",
                        parent_id="sub",
                        resource_type="Region",
                    )
                )
            return tree

        for flags in (None, MASKING_ON):
            with self.subTest(flags=flags):
                self.multi(flags).push_model_tree(nodes(True), WS)
                multi = self.multi(MASKING_ON)
                multi.push_model_tree(nodes(False), WS)
                described = [first_line(held) for held in self.held(DEV).values()]
                self.assertIn("Runs in westeurope", described)
                self.assertNotIn("westeurope", json.dumps(multi.departed_names()))

    def test_a_text_field_and_a_kept_name_are_read_for_it(self) -> None:
        Config.ATTRIBUTE_REGISTRY = {
            **Config.ATTRIBUTE_REGISTRY,
            "business_description": "Business_Description",
        }

        def nodes(present: bool) -> List[ResourceNode]:
            tree = edge(present, "", "EDGEFAKE01")
            tree[-1] = make_node(
                "l11",
                "ledger 11",
                depth=1,
                source=ACE,
                parent_id="s1",
                resource_type="ACEApplication",
                extra_fields={"business_description": ["Fed by Edgefake01", "daily"]},
            )
            return tree

        self.go(MASKING_ON, nodes(True), 0)
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, nodes(False), 1)
        self.go(MASKING_ON, nodes(False), 2)
        shown = MASKER.name(SERVER)
        self.assertIn(f"orders for {shown}", self.held(DEV))
        self.assertEqual(
            self.held(DEV)["ledger 11"]["customFields"]["Business_Description"],
            [f"Fed by {shown}", "daily"],
        )
        self.assertNotIn(SERVER, self.sent_since(start).casefold())
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{shown} 1")


class TestWhatLeftBeforeAnyRunWroteItDown(Runs):
    """A component an environment holds unmasked that the model no longer
    names: only the environment says it was a name."""

    TEXT = f"Talks to {SERVER} nightly"

    def unmasked_then_left(self) -> None:
        self.go(None, edge(True, self.TEXT), 0)
        self.go(None, edge(False, self.TEXT), 1)
        self.assertIn(SERVER, self.held(DEV))

    def test_it_is_masked_where_it_is_named(self) -> None:
        self.deploy(DEV)
        self.unmasked_then_left()
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, edge(False, self.TEXT), 2)
        held = self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]
        self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
        self.assertNotIn(SERVER, self.sent_since(start))
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{MASKER.name(SERVER)} 1")

    def test_it_is_masked_by_a_push_whose_read_ahead_failed(self) -> None:
        self.deploy(DEV)
        self.multi(None).push_model_tree(edge(True, self.TEXT), WS)
        start = len(self.servers[DEV].batch_requests)
        with patch.object(MaskedEnvironmentClient, "read_ahead", side_effect=RuntimeError("no")):
            self.multi(MASKING_ON).push_model_tree(edge(False, self.TEXT), WS)
        held = self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]
        self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
        self.assertNotIn(SERVER, self.sent_since(start))

    def test_every_masked_environment_masks_what_one_of_them_holds(self) -> None:
        self.deploy(DEV)
        self.unmasked_then_left()
        # QA never held the component: only DEV says the name was one.
        self.deploy(QA, DEV)
        starts = {env: len(self.servers[env].batch_requests) for env in (QA, DEV)}
        self.go(MASKING_ON, edge(False, self.TEXT), 2)
        for env in (QA, DEV):
            with self.subTest(env=env):
                held = self.held(env)[f"orders for {MASKER.name(SERVER)}"]
                self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
                self.assertNotIn(SERVER, self.sent_since(starts[env], env))

    def test_an_unmasked_environment_writes_down_its_tree_and_notes_nothing(self) -> None:
        self.deploy(DEV)
        self.unmasked_then_left()
        self.go(UNMASK_DEV, edge(False, self.TEXT), 2)
        self.assertEqual(
            self.state[DEPARTED_STATE_KEY],
            {WS: {ACE: {KEY_FIELD: PRINT, "names": entry_written("ACEFAKE01")}}},
        )

    def test_its_own_text_loses_its_name_and_the_names_that_left_with_it(self) -> None:
        def nodes(present: bool) -> List[ResourceNode]:
            tree = edge(present, "", "all")
            if present:
                tree.append(
                    make_node(
                        "g",
                        "gonefake07",
                        depth=1,
                        source=ACE,
                        parent_id="s1",
                        resource_type="ACEIntegrationServer",
                        description=f"GONEFAKE07 stands beside {SERVER.upper()} and ACEFAKE01",
                    )
                )
                # Its name is a product's word, which is looked for in no
                # text but its own.
                tree.append(
                    make_node(
                        "p",
                        "Snowflake",
                        depth=1,
                        source=ACE,
                        parent_id="s1",
                        resource_type="ACEIntegrationServer",
                        description="Snowflake holds the ledgers",
                    )
                )
            return tree

        self.deploy(DEV)
        self.go(None, nodes(True), 0)
        self.go(None, nodes(False), 1)
        start = len(self.servers[DEV].batch_requests)
        self.go(MASKING_ON, nodes(False), 2)
        held = self.held(DEV)[MASKER.name("gonefake07")]
        self.assertEqual(
            first_line(held),
            f"{MASKER.name('gonefake07')} stands beside {MASKER.name(SERVER)} and "
            f"{MASKER.name('ACEFAKE01')}",
        )
        self.assertEqual(
            first_line(self.held(DEV)[MASKER.name("Snowflake")]),
            f"{MASKER.name('Snowflake')} holds the ledgers",
        )
        sent = self.sent_since(start).casefold()
        for real in (SERVER, "gonefake07", "snowflake"):
            self.assertNotIn(real, sent)


class TestARecordSharedByTheMaskedEnvironments(Runs):
    def test_an_environment_added_later_masks_what_left_before_it(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.deploy(DEV)
        self.go(MASKING_ON, edge(True, text), 0)
        self.go(MASKING_ON, edge(False, text), 1)
        self.deploy(QA, DEV)
        self.go(MASKING_ON, edge(False, text), 2)
        self.go(MASKING_ON, edge(False, text), 3)
        self.assertNotIn(SERVER, self.sent(QA))
        held = self.held(QA)[f"orders for {MASKER.name(SERVER)}"]
        self.assertEqual(first_line(held), f"Talks to {MASKER.name(SERVER)} nightly")
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{MASKER.name(SERVER)} 1")

    def test_one_of_them_unmasked_leaves_the_other_its_record(self) -> None:
        text = f"Talks to {SERVER} nightly"
        self.deploy(QA, DEV)
        self.go(MASKING_ON, edge(True, text), 0)
        start = len(self.servers[QA].batch_requests)
        self.go(UNMASK_DEV, edge(False, text), 1)
        self.go(UNMASK_DEV, edge(False, text), 2)
        self.assertNotIn(SERVER, self.sent_since(start, QA))
        self.assertEqual(first_line(self.held(DEV)[f"orders for {SERVER}"]), text)
        self.assertEqual(self.on_record()[digest_of(MASKER, SERVER)], f"{MASKER.name(SERVER)} 1")


def talkers(with_server: bool, count: int, words: int, kept: int = 0) -> List[ResourceNode]:
    """A tree whose every application names ``SERVER`` at the end of a
    description of ``words`` words, the first ``kept`` of them under a name
    of more characters than Ardoq takes."""
    nodes = [make_node("s1", "ACEFAKE01", source=ACE, resource_type="ACEIntegrationServer")]
    if with_server:
        nodes.append(make_node("s2", SERVER, source=ACE, resource_type="ACEIntegrationServer"))
    for number in range(count):
        text = " ".join(f"w{number:03d}x{word:03d}" for word in range(words))
        long_name = " ".join(f"part{number:03d}n{word:02d}" for word in range(30))
        nodes.append(
            make_node(
                f"a{number}",
                long_name if number < kept else f"job {number}",
                depth=1,
                source=ACE,
                parent_id="s1",
                resource_type="ACEApplication",
                description=f"{text} on {SERVER}.",
            )
        )
    return nodes


class TestWhatTheRecordCosts(Runs):
    COUNT = 30

    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)

    def pushed(self, nodes: List[ResourceNode], day: int) -> Digests:
        with Digests() as digests:
            self.go(MASKING_ON, nodes, day)
        return digests

    def test_a_tree_nothing_left_digests_its_names_and_no_word_of_its_text(self) -> None:
        self.pushed(talkers(True, self.COUNT, 10), 0)
        with patch.object(masked_departed, "names_in", wraps=names_in) as read:
            few = self.pushed(talkers(True, self.COUNT, 10), 1)
            many = self.pushed(talkers(True, self.COUNT, 300), 2)
        read.assert_not_called()
        self.assertEqual(few.of_names, many.of_names)
        # One for each name the tree masks, each time its names are worked out.
        self.assertEqual(few.of_names % 2, 0)
        self.assertLessEqual(few.of_names, 2 * 4)

    def test_names_too_long_to_keep_cost_nothing_while_nothing_left(self) -> None:
        self.assertGreater(len(talkers(True, 1, 1, kept=1)[-1].name), 250)
        self.pushed(talkers(True, self.COUNT, 10, kept=self.COUNT), 0)
        with patch.object(masked_departed, "names_in", wraps=names_in) as read:
            long = self.pushed(talkers(True, self.COUNT, 10, kept=self.COUNT), 1)
        read.assert_not_called()
        short = self.pushed(talkers(True, self.COUNT, 10), 2)
        self.assertLessEqual(long.of_names, short.of_names + 2 * self.COUNT)

    def test_a_name_that_left_costs_one_digest_for_each_word_of_the_text_once(self) -> None:
        words = 50
        self.pushed(talkers(True, self.COUNT, words), 0)
        before = self.pushed(talkers(True, self.COUNT, words), 1)
        start = len(self.servers[DEV].batch_requests)
        with patch.object(masked_departed, "names_in", wraps=names_in) as read:
            left = self.pushed(talkers(False, self.COUNT, words), 2)
        self.assertEqual(read.call_count, 1)
        # Each word of each description, its two for the name of the node
        # ("job 7") and "on <name>" at its end; and no more however often
        # the names of the tree are worked out.
        in_text = self.COUNT * (words + 2 + 2)
        self.assertLessEqual(left.of_names - before.of_names, in_text)
        self.assertGreater(left.of_names - before.of_names, self.COUNT * words)
        self.assertNotIn(SERVER, self.sent_since(start))

    def test_what_was_found_is_kept_for_the_push_and_not_what_was_not(self) -> None:
        nodes = talkers(False, 3, 20)
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        multi.read_departed_names({WS: {ACE: {KEY_FIELD: PRINT, "names": mock_names()}}})
        boundary = multi._boundary(DEV)  # pyright: ignore[reportPrivateUsage]
        assert boundary is not None
        components = boundary.fetch_components(WS)
        left_names = boundary._left_names  # pyright: ignore[reportPrivateUsage]
        with patch.object(masked_departed, "names_in", wraps=names_in) as read:
            boundary._tree(nodes, WS, components)  # pyright: ignore[reportPrivateUsage]
            boundary._tree(nodes, WS, components)  # pyright: ignore[reportPrivateUsage]
            self.assertEqual(read.call_count, 1)
            found = left_names._found[WS]  # pyright: ignore[reportPrivateUsage]
            self.assertEqual(found[1:], ({SERVER: MASKER.name(SERVER)}, set(mock_names())))
            # Another text is read again.
            boundary._tree(talkers(False, 3, 21), WS, components)  # pyright: ignore[reportPrivateUsage]
            self.assertEqual(read.call_count, 2)
        # And nothing of it is kept once the tree is pushed.
        boundary.push_qualified_tree(nodes, WS)
        self.assertEqual(left_names._found, {})  # pyright: ignore[reportPrivateUsage]

    def test_neither_a_noted_name_nor_an_unmasked_push_makes_room_with_a_named_one(self) -> None:
        gone = "oldfake03"
        # Dated first, so that it would go first; the text of the tree names it.
        dated = {
            digest_of(MASKER, gone): f"{MASKER.name(gone)} 1 2026-12-01",
            "a" * 24: "masked-00000000000a 1 2026-12-02",
        }

        def texts() -> List[str]:
            return [f"Fails over to {gone}"]

        def kept(write: Callable[[Any], None]) -> List[str]:
            multi = self.multi(MASKING_ON)
            multi.masking_states(None)
            multi.read_departed_names({WS: {ACE: {KEY_FIELD: PRINT, "names": dict(dated)}}})
            boundary = multi._boundary(DEV)  # pyright: ignore[reportPrivateUsage]
            assert boundary is not None
            with patch.object(departed, "MAX_ENTRIES", 2), self.assertLogs(LOGGER, "WARNING"):
                write(boundary._left_names)  # pyright: ignore[reportPrivateUsage]
            return sorted(multi.departed_names()[WS][ACE]["names"])

        noted = kept(lambda left: left.note(WS, ACE, "vmfake09", MASKER.name("vmfake09"), texts))
        self.assertIn(digest_of(MASKER, gone), noted)
        self.assertNotIn("a" * 24, noted)
        shown = {ACE: {"newfake02": MASKER.name("newfake02")}}
        unmasked = kept(lambda left: left.keep(WS, {ACE}, shown, texts))
        self.assertIn(digest_of(MASKER, gone), unmasked)
        self.assertNotIn("a" * 24, unmasked)

    def test_a_name_shown_as_it_is_is_never_written_down(self) -> None:
        multi = self.multi(MASKING_ON)
        multi.masking_states(None)
        multi.read_departed_names(None)
        boundary = multi._boundary(DEV)  # pyright: ignore[reportPrivateUsage]
        assert boundary is not None
        shown = {ACE: {"plainfake": "plainfake", SERVER: MASKER.name(SERVER)}}
        noted: List[int] = []
        left_names = boundary._left_names  # pyright: ignore[reportPrivateUsage]
        left = left_names.write_down(WS, {ACE, "AWS"}, shown, lambda: noted.append(1))
        self.assertEqual((left, noted), ({}, [1]))
        # Every source of the tree has its part looked at, with or without a name.
        self.assertEqual(left_names.write_down(WS, {"AWS"}, {}, lambda: None), {})
        self.assertEqual(left_names.write_down(WS, {ACE}, {}, lambda: None), entry(SERVER))
        record = multi.departed_names()
        self.assertEqual(record[WS][ACE]["names"], mock_names())
        self.assertNotIn("plainfake", json.dumps(record))


class TestTheReadHandedToAPush(Runs):
    def setUp(self) -> None:
        super().setUp()
        self.deploy(DEV)
        self.reads: List[str] = []
        real = ArdoqClient.fetch_components

        def counted(client: ArdoqClient, workspace_id: str, *args: Any, **kwargs: Any) -> Any:
            self.reads.append(workspace_id)
            return real(client, workspace_id, *args, **kwargs)

        patcher = patch.object(ArdoqClient, "fetch_components", counted)
        patcher.start()
        self.addCleanup(patcher.stop)

    def boundary(self, flags: Mapping[str, bool] = MASKING_ON) -> MaskedEnvironmentClient:
        boundary = self.multi(flags)._boundary(DEV)  # pyright: ignore[reportPrivateUsage]
        assert boundary is not None
        return boundary

    def handed(self, boundary: MaskedEnvironmentClient) -> Dict[str, Any]:
        return boundary._read_ahead  # pyright: ignore[reportPrivateUsage]

    def test_one_push_reads_its_workspace_once(self) -> None:
        for flags in (MASKING_ON, UNMASK_DEV):
            with self.subTest(flags=flags):
                self.reads.clear()
                self.multi(flags).push_model_tree(edge(True), WS)
                self.assertEqual(self.reads, [WS])

    def test_the_read_is_for_one_push_and_no_other(self) -> None:
        boundary = self.boundary()
        boundary.read_ahead(WS, edge(True))
        self.assertEqual(list(self.handed(boundary)), [WS])
        boundary.push_qualified_tree(edge(True), WS)
        self.assertEqual(self.handed(boundary), {})
        boundary.push_qualified_tree(edge(True), WS)
        self.assertEqual(self.reads, [WS, WS])

    def test_a_push_of_no_node_leaves_none_behind(self) -> None:
        boundary = self.boundary()
        boundary.read_ahead(WS, edge(True))
        boundary.push_qualified_tree([], WS)
        self.assertEqual(self.handed(boundary), {})
        boundary.read_ahead(WS, [])
        self.assertEqual((self.handed(boundary), self.reads), ({}, [WS]))

    def test_a_read_that_fails_leaves_no_older_one(self) -> None:
        boundary = self.boundary()
        boundary.read_ahead(WS, edge(True))
        with (
            patch.object(ArdoqClient, "fetch_components", side_effect=RuntimeError("no")),
            self.assertRaises(RuntimeError),
        ):
            boundary.read_ahead(WS, edge(True))
        self.assertEqual(self.handed(boundary), {})
        self.reads.clear()
        boundary.push_qualified_tree(edge(True), WS)
        self.assertEqual(self.reads, [WS])

    def test_an_environment_that_drifted_is_not_read_ahead(self) -> None:
        multi = self.multi(MASKING_ON)
        statuses = multi._statuses  # pyright: ignore[reportPrivateUsage]
        steady = statuses[DEV]
        statuses[DEV] = dataclasses.replace(steady, drifted=True)
        multi._read_ahead(edge(True), WS)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(self.reads, [])
        statuses[DEV] = steady
        multi._read_ahead(edge(True), WS)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(self.reads, [WS])

    def test_an_unmasked_environment_is_not_read_ahead(self) -> None:
        boundary = self.boundary(UNMASK_DEV)
        boundary.read_ahead(WS, edge(True))
        self.assertEqual((self.handed(boundary), self.reads), ({}, []))


def other() -> List[ResourceNode]:
    return [make_node("o1", "otherfake", source="AWS", resource_type="Account")]


class TestTheRecordThroughWholeRuns(Runs):
    """Runs of the sync manager: a read that comes back empty is no reason
    to forget what its source's names were."""

    TEXT = f"Talks to {SERVER} nightly"

    def setUp(self) -> None:
        super().setUp()
        self.withheld: Set[str] = set()
        self.others = other()
        self.deploy(DEV)
        self.servers[DEV].workspaces["ws2"] = {"_id": "ws2", "name": "w2", "componentModel": "m"}

    def run_sync(self, flags: Mapping[str, bool], nodes: List[ResourceNode]) -> str:
        connectors = [
            TreeStub(nodes, name=ACE, workspace=WS),
            TreeStub(self.others, name="AWS", workspace="ws2"),
        ]
        mgr = bare_manager(connectors, FakeFlags(**flags))
        mgr.state.ardoq = self.multi(flags)
        names: Dict[str, Any] = self.state.pop(DEPARTED_STATE_KEY, {})
        as_mock(mgr.state.store.load_state).return_value = copy.deepcopy(self.state)
        as_mock(mgr.state.store.load_masking_names).return_value = copy.deepcopy(names)

        def save(record: Dict[str, Any]) -> None:
            names.clear()
            names.update(json.loads(json.dumps(record)))

        as_mock(mgr.state.store.save_masking_names).side_effect = save
        start = len(self.servers[DEV].batch_requests)
        mgr.run()
        saved: Dict[str, Any] = as_mock(mgr.state.store.save_state).call_args.args[0]
        # The record is in its own store, never in the sync state.
        self.assertNotIn(DEPARTED_STATE_KEY, saved)
        self.state = {**saved, DEPARTED_STATE_KEY: names}
        self.withheld = set(mgr.state.withheld_this_run)
        return self.sent_since(start)

    def test_an_empty_read_of_a_source_keeps_its_names_on_record(self) -> None:
        self.run_sync(MASKING_ON, edge(True, self.TEXT))
        self.run_sync(MASKING_ON, edge(False, self.TEXT))
        digest = digest_of(MASKER, SERVER)
        self.assertEqual(self.on_record()[digest], f"{MASKER.name(SERVER)} 1")
        self.run_sync(MASKING_ON, [])
        self.assertEqual(self.on_record()[digest], f"{MASKER.name(SERVER)} 1")
        self.run_sync(UNMASK_DEV, edge(False, self.TEXT))
        self.assertIn(SERVER, first_line(self.held(DEV)[f"orders for {SERVER}"]))
        sent = self.run_sync(MASKING_ON, edge(False, self.TEXT))
        self.assertNotIn(SERVER, sent)
        self.assertEqual(
            first_line(self.held(DEV)[f"orders for {MASKER.name(SERVER)}"]),
            f"Talks to {MASKER.name(SERVER)} nightly",
        )

    def test_a_run_that_withheld_a_source_dates_no_part(self) -> None:
        retired = {KEY_FIELD: PRINT, "names": {"a" * 24: "masked-000000000001 1"}}
        self.run_sync(MASKING_ON, edge(True, self.TEXT))
        self.state[DEPARTED_STATE_KEY][WS]["Retired"] = copy.deepcopy(retired)
        # Nearly every node gone at once: the tree is withheld, not pushed.
        self.run_sync(MASKING_ON, edge(True, self.TEXT)[:1])
        self.assertEqual(self.withheld, {ACE})
        self.assertEqual(self.state[DEPARTED_STATE_KEY][WS]["Retired"], retired)
        self.assertIn(digest_of(MASKER, SERVER), self.on_record())

    def test_a_run_that_held_back_a_source_no_breaker_stopped_dates_nothing(self) -> None:
        # The source comes back empty while it still owns components, so it
        # is held back without a breaker having tripped; its text was not read
        # and may still name an account another source no longer holds.
        accounts = [
            make_node(f"o{n}", f"otherfake{n}", source="AWS", resource_type="Account")
            for n in range(10)
        ]
        self.others = accounts
        self.run_sync(MASKING_ON, edge(True, self.TEXT))
        undated = f"{MASKER.name('otherfake0')} 1"
        digest = digest_of(MASKER, "otherfake0")
        self.others = accounts[1:]
        self.run_sync(MASKING_ON, [])
        self.assertEqual(self.withheld, {ACE})
        names: Dict[str, str] = self.state[DEPARTED_STATE_KEY]["ws2"]["AWS"]["names"]
        self.assertEqual(names[digest], undated)
        # The next whole run is the one that dates it.
        self.run_sync(MASKING_ON, edge(True, self.TEXT))
        self.assertEqual(self.withheld, set())
        names = self.state[DEPARTED_STATE_KEY]["ws2"]["AWS"]["names"]
        self.assertTrue(names[digest].startswith(f"{undated} "), names[digest])

    def test_a_whole_run_leaves_the_part_of_a_source_it_did_not_push_as_it_is(self) -> None:
        retired = {"Retired": {KEY_FIELD: PRINT, "names": {"a" * 24: "masked-000000000001 1"}}}
        self.state = {DEPARTED_STATE_KEY: {WS: copy.deepcopy(retired)}}
        self.run_sync(MASKING_ON, edge(True, self.TEXT))
        self.assertEqual(self.withheld, set())
        self.assertEqual(self.state[DEPARTED_STATE_KEY][WS]["Retired"], retired["Retired"])


class TestKeepingTheRecordAtTheEndOfARun(unittest.TestCase):
    def test_the_client_is_told_whether_the_run_was_whole(self) -> None:
        for whole_run in (True, False):
            mgr = bare_manager()
            mgr._keep_departed_names(whole_run)  # pyright: ignore[reportPrivateUsage]
            as_mock(mgr.state.ardoq.keep_departed_names).assert_called_once_with(whole_run)
            # It is the client that has the record written, through its saver.
            as_mock(mgr.state.store.save_masking_names).assert_not_called()
            as_mock(mgr.state.store.load_masking_names).assert_not_called()

    def test_a_record_that_cannot_be_kept_at_the_end_of_a_run_is_logged(self) -> None:
        mgr = bare_manager()
        as_mock(mgr.state.ardoq.keep_departed_names).side_effect = MaskingRecordError(
            REASON_UNSAVED, "could not be written (seeded)"
        )
        with self.assertLogs("test.SyncManager", "ERROR") as logs:
            mgr._keep_departed_names(True)  # pyright: ignore[reportPrivateUsage]
        self.assertIn("Could not keep the record of the names", logs.output[0])


class TestWhichRunsOfADeploymentDateWhatLeft(Runs):
    def kept(self, flags: Mapping[str, bool], full_run: bool, push: bool = True) -> List[int]:
        """How many times the record was written, and whether the name that
        left is dated."""
        self.deploy(DEV)
        saved: List[Dict[str, Any]] = []
        multi = self.multi(flags)
        multi.masking_states(None)
        left = {WS: {ACE: {KEY_FIELD: PRINT, "names": mock_names()}}}
        multi.read_departed_names(left, self.NOW.date(), saved.append)
        if push:
            multi.push_model_tree(edge(False, "", "all"), WS)
        multi.keep_departed_names(full_run)
        name: str = multi.departed_names()[WS][ACE]["names"][digest_of(MASKER, SERVER)]
        return [len(saved), name.count(" ") - 1]

    def test_a_whole_run_of_a_masked_environment_dates_it(self) -> None:
        # The push wrote the names of the tree down, and the end of the run the date.
        self.assertEqual(self.kept(MASKING_ON, True), [2, 1])

    def test_a_run_that_was_not_whole_does_not(self) -> None:
        self.assertEqual(self.kept(MASKING_ON, False), [1, 0])

    def test_a_run_with_no_masked_environment_does_not(self) -> None:
        self.assertEqual(self.kept(UNMASK_DEV, True), [1, 0])

    def test_a_run_that_reached_no_masked_environment_does_not(self) -> None:
        self.assertEqual(self.kept(MASKING_ON, True, push=False), [0, 0])

    def test_with_the_feature_off_nothing_is_kept(self) -> None:
        self.deploy(DEV)
        for flags in (None, {FF_FEATURE_ENVIRONMENT_MASKING_UNMASK_DEV: True}):
            multi = self.multi(flags)
            self.assertTrue(multi.may_mask)
            self.assertFalse(multi.keeps_departed_names)
            store = MagicMock()
            state: Dict[str, Any] = {DEPARTED_STATE_KEY: {}}
            multi.open_departed_names(store, state)
            multi.push_model_tree(edge(True), WS)
            multi.keep_departed_names(True)
            self.assertEqual(store.mock_calls, [])
            self.assertEqual(state, {DEPARTED_STATE_KEY: {}})
            self.assertEqual(multi.departed_names(), {})
        # Without a key nothing may be masked or renamed back, and nothing is
        # read for it.
        Config.ARDOQ_MASKING_KEY = None
        self.assertFalse(self.multi(None).may_mask)


class TestTheRecordAfterAnEnrichment(unittest.TestCase):
    def test_an_enrichment_keeps_the_record_and_drops_no_part(self) -> None:
        mgr = bare_manager()
        mgr.state.intel_enricher = MagicMock(providers=["GTI"])
        as_mock(mgr.state.ardoq.drifted_environments).return_value = []
        with (
            patch.object(mgr.trees, "push_model_trees"),
            patch.object(mgr.handoff, "publish_canonical"),
        ):
            mgr.enrich_model_trees()
        saved = as_mock(mgr.state.store.save_state).call_args.args[0]
        self.assertNotIn(DEPARTED_STATE_KEY, saved)
        opened = as_mock(mgr.state.ardoq.open_departed_names).call_args.args
        self.assertIs(opened[0], mgr.state.store)
        self.assertEqual(opened[2], mgr.state.run_id)
        # It is not a whole run: nothing is dated.
        as_mock(mgr.state.ardoq.keep_departed_names).assert_called_once_with(False)


if __name__ == "__main__":
    unittest.main()
