"""An evidence envelope in a masked deployment (ADR 0061): its content is masked
before it is published and its digest taken over the masked form, so the API
and the MCP server, which hold no key, still find it valid."""

import json
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Tuple

from test_read_model import EVIDENCE_ID, NOW, VOLUME, FakeStore, FakeWarehouse

from ardoq_sync.api.service.data import as_published, decode_envelope
from ardoq_sync.api.service.records import _digest_valid  # pyright: ignore[reportPrivateUsage]
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.documents import (
    RULES_PATTERN,
    masked_document,
    masked_form_rules,
    unnamed_keys,
)
from ardoq_sync.masking.pseudonyms import KIND_PLAIN, Pseudonymizer
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.read_surface import TABLE_EVIDENCE, UNMASKABLE_EVIDENCE
from ardoq_sync.store.evidence import EvidenceError, build_envelope, verify_envelope, with_content
from ardoq_sync.store.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.store.read_model_tables import (
    EVIDENCE_COLUMNS,
    MASKED_RULES_COLUMN,
    served_columns,
    table_columns,
)
from ardoq_sync.sync.read_model import (
    _BACKFILL_MERGE,
    _BACKFILL_PENDING,
    _BACKFILL_READ,
    MASKED_EVIDENCE_BACKFILL,
    MASKED_EVIDENCE_BACKFILL_CHARACTERS,
    ReadModelPublisher,
    _view,
)
from ardoq_sync.utils.exceptions import ConfigurationError, ValidationError
from ardoq_sync.utils.logging import AUDIT_LOG_NAME

KEY = "11" * 32
SIGNING_KEY = "k" * 32
MASKER = Pseudonymizer(bytes.fromhex(KEY))
MASKING = ViewMasking("masking-scope", "masking-key", "ardoq-sync unmasked")
OWNER = "Ada Lovelace"
ADDRESS = "ada.lovelace@example.com"
CATEGORY = "ardoq_readiness"
CONTENT: Dict[str, Any] = {
    "technologyOwner": OWNER,
    "region": "eu-west-1",
    "checks": [
        {
            "environment": "DEV",
            "kind": "field",
            "name": "vm-prod-01",
            "status": "pass",
            "required": True,
            "message": f"Ask {ADDRESS} about 10.1.2.3",
            "use_cases": ["inventory"],
        }
    ],
    "count": 3,
    "notes": None,
    ADDRESS: {"owner_email": ADDRESS},
}
PATH = f"{VOLUME}/evidence/{CATEGORY}/{EVIDENCE_ID}.json"


def envelope(signed: bool = True) -> Dict[str, Any]:
    return build_envelope(
        CATEGORY,
        "ArdoqReadiness",
        json.loads(json.dumps(CONTENT)),
        datetime(2026, 11, 2, 11, tzinfo=timezone.utc),
        SIGNING_KEY if signed else None,
    )


def masked(value: Any) -> Any:
    return masked_document(value, MASKER, load_classification())


class TestMaskedDocument(unittest.TestCase):
    def test_each_value_is_masked_by_the_key_it_is_under(self) -> None:
        document = masked(CONTENT)
        check = document["checks"][0]
        # A key in camel case is read as the attribute or column of its snake case.
        self.assertEqual(document["technologyOwner"], MASKER.name(OWNER))
        self.assertEqual(check["name"], MASKER.name("vm-prod-01"))
        # A key nobody listed may be a value: it is masked with what it holds.
        self.assertEqual(document[MASKER.name(ADDRESS)], {"owner_email": MASKER.email(ADDRESS)})
        # What is not sensitive is what it was, whatever its type.
        self.assertEqual((document["region"], document["count"]), ("eu-west-1", 3))
        self.assertIsNone(document[MASKER.name("notes")])
        self.assertEqual(
            (check["environment"], check["kind"], check["status"], check["required"]),
            ("DEV", "field", "pass", True),
        )
        self.assertEqual(check["use_cases"], ["inventory"])

    def test_free_text_loses_its_addresses(self) -> None:
        message = masked(CONTENT)["checks"][0]["message"]
        self.assertEqual(message, f"Ask {MASKER.email(ADDRESS)} about {MASKER.address('10.1.2.3')}")

    def test_what_is_under_a_key_nobody_listed_is_masked_whatever_it_is(self) -> None:
        held = [f"mail {ADDRESS}", 1234, True, None, ["10.1.2.3"], 99.5]
        document = masked({"neverSeenBefore": held, "monthlySpend": 1234.5, "hosts": ["web01"]})
        self.assertEqual(
            document,
            {
                MASKER.name("neverSeenBefore"): [
                    MASKER.name(f"mail {ADDRESS}"),
                    MASKER.number(1234),
                    True,
                    None,
                    [MASKER.name("10.1.2.3")],
                    MASKER.number(99.5),
                ],
                MASKER.name("monthlySpend"): MASKER.number(1234.5),
                MASKER.name("hosts"): [MASKER.name("web01")],
            },
        )
        text = json.dumps(document)
        for real in (ADDRESS, "1234", "10.1.2.3", "web01", "neverSeenBefore", "monthlySpend"):
            self.assertNotIn(real, text)

    def test_an_object_under_a_key_nobody_listed_is_masked_by_its_own_keys(self) -> None:
        document = masked({"wrapper": {"status": "pass", "technologyOwner": OWNER, "tenant": "t"}})
        self.assertEqual(
            document[MASKER.name("wrapper")],
            {
                "status": "pass",
                "technologyOwner": MASKER.name(OWNER),
                MASKER.name("tenant"): MASKER.name("t"),
            },
        )

    def test_a_key_kept_whole_keeps_its_counts_by_code(self) -> None:
        held = {"summary": {"missing": 2, "found twice": 1}, "missing": {"owner_email": 4}}
        self.assertEqual(masked(held), held)
        self.assertIsNot(masked(held)["summary"], held["summary"])

    def test_the_keys_nobody_listed_are_found_before_they_are_published(self) -> None:
        held = {"checks": [{"status": "pass", "rack": "r1"}], "tenant": {"owner_email": ADDRESS}}
        self.assertEqual(unnamed_keys(held, load_classification()), ["rack", "tenant"])
        self.assertEqual(unnamed_keys({"summary": {"anything": 1}}, load_classification()), [])

    def test_no_real_value_is_left_and_the_document_given_is_not_changed(self) -> None:
        before = json.dumps(CONTENT, sort_keys=True)
        text = json.dumps(masked(CONTENT))
        for real in (OWNER, ADDRESS, "vm-prod-01", "10.1.2.3"):
            self.assertNotIn(real, text)
        self.assertEqual(json.dumps(CONTENT, sort_keys=True), before)
        document = masked(CONTENT)
        document["checks"][0]["use_cases"].append("changed")
        self.assertEqual(CONTENT["checks"][0]["use_cases"], ["inventory"])

    def test_the_same_document_is_masked_the_same_way_every_time(self) -> None:
        self.assertEqual(masked(CONTENT), masked(CONTENT))
        other = masked_document(
            CONTENT, Pseudonymizer(bytes.fromhex("22" * 32)), load_classification()
        )
        self.assertNotEqual(masked(CONTENT), other)


class TestWithContent(unittest.TestCase):
    def test_the_digest_is_of_the_content_the_envelope_now_holds(self) -> None:
        real = envelope()
        changed = with_content(real, masked(real["content"]))
        self.assertEqual(verify_envelope(changed, expected_category=CATEGORY), changed["content"])
        self.assertNotEqual(changed["sha256"], real["sha256"])
        for kept in ("schema", "category", "source", "createdAt"):
            self.assertEqual(changed[kept], real[kept])
        # The key signed the content that was replaced: no signature is carried.
        self.assertIsNone(changed["hmacSha256"])
        self.assertIsNotNone(real["hmacSha256"])
        with self.assertRaises(EvidenceError):
            verify_envelope({**changed, "content": real["content"]})


class RecordingStore(FakeStore):
    """Keeps every batch written, by the run it was written for."""

    def __init__(self) -> None:
        super().__init__()
        self.batches: List[Tuple[str, List[Dict[str, Any]]]] = []

    def write_publish_batch(
        self, run_id: str, source_name: str, rows: Iterable[Dict[str, Any]]
    ) -> str:
        kept = list(rows)
        self.batches.append((run_id, kept))
        return super().write_publish_batch(run_id, source_name, kept)


class Published(unittest.TestCase):
    def setUp(self) -> None:
        self.warehouse = FakeWarehouse()
        self.store = RecordingStore()

    def publisher(self, masking: bool = True) -> ReadModelPublisher:
        publisher = ReadModelPublisher(
            self.warehouse,
            self.store,
            "arch.inventory",
            clock=lambda: NOW,
            signing_keys=[SIGNING_KEY],
            masking=MASKING if masking else None,
            pseudonymizer=MASKER if masking else None,
        )
        return publisher

    def published(self, text: str, masking: bool = True) -> Dict[str, Any]:
        self.warehouse.answers["SELECT is_account_group_member("] = [["true"]]
        # The view shows every column of the table but the rules of a masked form.
        self.warehouse.answers["DESCRIBE QUERY"] = [
            [name, kind.lower(), None]
            for name, kind in table_columns(TABLE_EVIDENCE, masking)
            if name != MASKED_RULES_COLUMN
        ]
        self.store.evidence = {PATH: text}
        self.assertEqual(self.publisher(masking).publish_evidence(), 1)
        return self.store.written[TABLE_EVIDENCE][0]


class TestPublishedEvidence(Published):
    def test_an_envelope_is_published_with_its_masked_form_beside_it(self) -> None:
        text = json.dumps(envelope(), indent=2, sort_keys=True)
        row = self.published(text)
        self.assertEqual(row["content"], text)
        self.assertEqual(row["sha256"], envelope()["sha256"])
        masked_envelope = json.loads(row["masked_content"])
        self.assertEqual(row["masked_sha256"], masked_envelope["sha256"])
        self.assertEqual(masked_envelope["content"], masked(CONTENT))
        for real in (OWNER, ADDRESS, "vm-prod-01", "10.1.2.3"):
            self.assertNotIn(real, row["masked_content"])
        self.assertTrue(row["masked_content"].isascii())
        # Whether the real envelope's signature verified is said beside it.
        self.assertIs(row["signed"], True)
        self.assertIs(self.published(json.dumps(envelope(signed=False)))["signed"], False)

    def test_the_api_finds_the_masked_form_valid_and_reads_it_as_any_envelope(self) -> None:
        row = self.published(json.dumps(envelope()))
        # What a masked reader is served for content and sha256.
        content, digest = row["masked_content"], row["masked_sha256"]
        self.assertTrue(_digest_valid(content, CATEGORY, digest))
        self.assertFalse(_digest_valid(content, "threat_intel", digest))
        self.assertFalse(_digest_valid(content, CATEGORY, row["sha256"]))
        decoded = decode_envelope(content, CATEGORY)
        assert decoded is not None
        self.assertEqual(decoded["content"]["checks"][0]["status"], "pass")
        served = as_published(decoded, row["signed"])
        assert served is not None
        self.assertIn("hmacSha256", served)
        self.assertIsNone(served["hmacSha256"])

    def test_without_masking_nothing_is_prepared(self) -> None:
        # As before there was any masking: no column of the table or of its
        # view, no key of a row and no read of earlier envelopes.
        row = self.published(json.dumps(envelope()), masking=False)
        self.assertEqual(sorted(row), sorted(name for name, _ in EVIDENCE_COLUMNS))
        text = "\n".join(statement for statement, _ in self.warehouse.statements)
        self.assertNotIn("masked_", text)
        self.assertNotIn("masked_content", dict(EVIDENCE_COLUMNS))
        self.assertNotIn("masked_content", [n for n, _ in table_columns(TABLE_EVIDENCE)])

    def test_a_masked_read_model_holds_three_columns_before_the_time_of_publication(self) -> None:
        names = [name for name, _ in table_columns(TABLE_EVIDENCE, True)]
        self.assertEqual(
            names[-4:], ["masked_sha256", "masked_content", MASKED_RULES_COLUMN, "published_at"]
        )
        row = self.published(json.dumps(envelope()))
        created = next(
            statement
            for statement, _ in self.warehouse.statements
            if statement.startswith("CREATE TABLE") and "masked_content STRING" in statement
        )
        self.assertIn("masked_sha256 STRING", created)
        self.assertIn(f"{MASKED_RULES_COLUMN} STRING", created)
        # Each envelope is published with the rules its masked form was made with.
        self.assertEqual(row[MASKED_RULES_COLUMN], masked_form_rules(MASKER, load_classification()))

    def test_the_view_serves_a_masked_form_only_of_the_publisher_s_rules(self) -> None:
        # A form made under other rules may hold what those left unmasked
        # (ADR 0070): the view serves it to nobody, and never shows the rules.
        rules = masked_form_rules(MASKER, load_classification())
        self.published(json.dumps(envelope()))
        created = next(
            statement
            for statement, _ in self.warehouse.statements
            if "VIEW" in statement and "masked_content" in statement and "CASE WHEN" in statement
        )
        for column in ("masked_sha256", "masked_content"):
            self.assertIn(
                f"CASE WHEN {MASKED_RULES_COLUMN} = '{rules}' THEN {column} END AS {column}",
                created,
            )
        self.assertNotIn(MASKED_RULES_COLUMN, served_columns(TABLE_EVIDENCE, True))
        self.assertEqual(served_columns(TABLE_EVIDENCE), served_columns(TABLE_EVIDENCE, True)[:-2])
        body = _view(TABLE_EVIDENCE, "`c`.`s`.`evidence`", masked=True, rules=rules)
        self.assertEqual(body.count(f"{MASKED_RULES_COLUMN} = '{rules}'"), 2)
        # With no rules given the form of no envelope is served.
        self.assertEqual(
            _view(TABLE_EVIDENCE, "`c`.`s`.`evidence`", masked=True).count(
                f"{MASKED_RULES_COLUMN} = ''"
            ),
            2,
        )
        self.assertNotIn("CASE", _view(TABLE_EVIDENCE, "`c`.`s`.`evidence`"))
        for refused in ("x' OR '1'='1", "ABCDEF" * 6, "0" * 31):
            with self.subTest(rules=refused), self.assertRaises(ValidationError):
                _view(TABLE_EVIDENCE, "`c`.`s`.`evidence`", masked=True, rules=refused)

    def test_the_rules_change_with_what_masks_an_envelope_and_with_nothing_else(self) -> None:
        known = load_classification()
        rules = masked_form_rules(MASKER, known)
        self.assertIsNotNone(RULES_PATTERN.fullmatch(rules))
        self.assertEqual(masked_form_rules(Pseudonymizer(bytes.fromhex(KEY)), known), rules)
        changed = {
            "a view column": replace(
                known, view_columns={**known.view_columns, "app_enterprise_entity_id": KIND_PLAIN}
            ),
            "an attribute": replace(
                known, attributes={**known.attributes, "entra_directory_roles": KIND_PLAIN}
            ),
            "an envelope key": replace(known, envelope_keys={**known.envelope_keys, "new": "name"}),
            "a key kept whole": replace(known, envelope_whole=known.envelope_whole | {"new"}),
        }
        for what, other in changed.items():
            with self.subTest(changed=what):
                self.assertNotEqual(masked_form_rules(MASKER, other), rules)
        self.assertNotEqual(
            masked_form_rules(Pseudonymizer(bytes.fromhex("22" * 32)), known), rules
        )
        self.assertNotEqual(
            masked_form_rules(Pseudonymizer(bytes.fromhex(KEY), ("corp.example",)), known), rules
        )
        # What masks no envelope leaves them as they are.
        other = replace(known, mapper_fields={**known.mapper_fields, "New_Field": "name"})
        self.assertEqual(masked_form_rules(MASKER, other), rules)
        self.assertNotIn(KEY, rules)

    def test_a_masked_read_model_needs_the_deployments_key(self) -> None:
        with self.assertRaisesRegex(ConfigurationError, "masking key"):
            ReadModelPublisher(self.warehouse, self.store, "arch.inventory", masking=MASKING)

    def test_the_views_over_the_evidence_have_their_masked_rows_written_again(self) -> None:
        self.published(json.dumps(envelope()))
        written = [
            statement
            for statement, _ in self.warehouse.statements
            if statement.startswith("CREATE OR REPLACE TABLE")
        ]
        merge = next(
            index
            for index, (statement, _) in enumerate(self.warehouse.statements)
            if statement.startswith("MERGE INTO")
        )
        after = [
            statement
            for statement, _ in self.warehouse.statements[merge:]
            if statement.startswith("CREATE OR REPLACE TABLE")
        ]
        names = {statement.split("`")[5] for statement in after}
        self.assertIn("v_evidence__masked", names)
        self.assertTrue({f"{view.name}__masked" for view in EVIDENCE_VIEWS} <= names | {""})
        self.assertGreaterEqual(len(written), len(after))
        # The evidence view serves the prepared form to a masked reader.
        evidence = next(s for s in after if "`v_evidence__masked`" in s)
        self.assertIn("`masked_content` AS `content`", evidence)
        self.assertIn("`masked_sha256` AS `sha256`", evidence)


class TestEarlierEvidence(Published):
    def backfill(self, rows: List[List[Any]]) -> List[Dict[str, Any]]:
        self.warehouse.answers["SELECT e.evidence_id, e.content FROM (SELECT"] = rows
        self.published(json.dumps(envelope()))
        for run_id, batch in self.store.batches:
            if run_id.startswith("read-model-masked-"):
                return batch
        return []

    def test_envelopes_published_before_the_masking_are_given_their_masked_form(self) -> None:
        earlier = json.dumps(envelope(signed=False))
        with (
            self.assertLogs(AUDIT_LOG_NAME, level="INFO") as audit,
            self.assertLogs("ardoq_sync.sync.read_model", level="WARNING") as warned,
        ):
            rows = self.backfill([["older", earlier], ["broken", "{"], ["tampered", "{}"]])
        # The warning says what is true of any of them, whenever it was published.
        self.assertEqual(
            [record.getMessage() for record in warned.records],
            [
                "2 envelope(s) could not be read or verified to be masked under the "
                "current rules; a masked reader is served none of their content."
            ],
        )
        self.assertEqual([row["evidence_id"] for row in rows], ["older", "broken", "tampered"])
        # What cannot be read is marked with nothing to serve, so that it is
        # not read again each time while older envelopes wait behind it.
        rules = masked_form_rules(MASKER, load_classification())
        for row in rows[1:]:
            self.assertEqual(
                (row["masked_sha256"], row["masked_content"]), (UNMASKABLE_EVIDENCE, None)
            )
        # Each carries the rules it was masked, or tried, under: an envelope
        # is read again only when they are no longer the publisher's.
        self.assertEqual({row[MASKED_RULES_COLUMN] for row in rows}, {rules})
        stale = f"({MASKED_RULES_COLUMN} IS NULL OR {MASKED_RULES_COLUMN} <> :rules)"
        # The newest first, as many as the publication may and as much as it
        # may hold; the newest of all whatever its size. The ranking reads the
        # IDs, the dates and the lengths, never the text, which is joined for
        # the chosen envelopes alone.
        newest = "ORDER BY created_at DESC, evidence_id DESC"
        self.assertEqual(
            _BACKFILL_READ,
            "SELECT e.evidence_id, e.content FROM (SELECT evidence_id, place FROM ("  # noqa: S608
            f"SELECT evidence_id, row_number() OVER ({newest}) AS place, "
            f"sum(size) OVER ({newest} "
            "ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) AS held FROM ("
            "SELECT evidence_id, created_at, length(content) AS size "
            f"FROM IDENTIFIER(:table) WHERE {stale}) waiting) ranked "
            "WHERE place = 1 OR (place <= CAST(:most AS BIGINT) "
            "AND held <= CAST(:characters AS BIGINT))) chosen "
            "JOIN IDENTIFIER(:table) e ON e.evidence_id = chosen.evidence_id "
            "ORDER BY chosen.place",
        )
        self.assertEqual(_BACKFILL_READ.count("content"), 2)
        self.assertTrue(_BACKFILL_PENDING.startswith("SELECT count(1) FROM IDENTIFIER(:table) "))
        self.assertTrue(_BACKFILL_PENDING.endswith(f"WHERE {stale}"))
        self.assertIn(
            f"AND (t.{MASKED_RULES_COLUMN} IS NULL OR "
            f"t.{MASKED_RULES_COLUMN} <> s.{MASKED_RULES_COLUMN}) ",
            _BACKFILL_MERGE,
        )
        self.assertIn(f"{MASKED_RULES_COLUMN} = s.{MASKED_RULES_COLUMN}", _BACKFILL_MERGE)
        reads = [p for s, p in self.warehouse.statements if s == _BACKFILL_READ]
        self.assertEqual([p["rules"] for p in reads], [rules])
        self.assertTrue(
            _digest_valid(rows[0]["masked_content"], CATEGORY, rows[0]["masked_sha256"])
        )
        self.assertNotIn(OWNER, rows[0]["masked_content"])
        events = [json.loads(record.getMessage()) for record in audit.records]
        self.assertIn(
            ("read_model.evidence.masked", "1"),
            [(event["event"], event.get("rows")) for event in events],
        )
        self.assertIn(
            ("read_model.evidence.unmaskable", "2"),
            [(event["event"], event.get("rows")) for event in events],
        )
        merges = [
            (statement, parameters)
            for statement, parameters in self.warehouse.statements
            if statement == _BACKFILL_MERGE
        ]
        self.assertEqual(len(merges), 1)
        self.assertIn("/read-model-masked-", merges[0][1]["path"])
        self.assertTrue(any(run.startswith("read-model-masked-") for run in self.store.removed))

    def test_a_publication_masks_a_bounded_number_and_none_when_none_is_left(self) -> None:
        reads = [
            s for s, _ in self.warehouse.statements if s.startswith("SELECT e.evidence_id, e.c")
        ]
        self.assertEqual(reads, [])
        self.assertEqual(self.backfill([]), [])
        reads = [
            s for s, _ in self.warehouse.statements if s.startswith("SELECT e.evidence_id, e.c")
        ]
        self.assertEqual(reads, [_BACKFILL_READ])
        # Two thousand envelopes and six mebibytes of them at most: what one
        # inline result of the warehouse holds with room to spare (ADR 0070).
        self.assertEqual(MASKED_EVIDENCE_BACKFILL, 2000)
        self.assertEqual(MASKED_EVIDENCE_BACKFILL_CHARACTERS, 6291456)
        bounds = [p for s, p in self.warehouse.statements if s == _BACKFILL_READ]
        self.assertEqual((bounds[0]["most"], bounds[0]["characters"]), ("2000", "6291456"))
        # None was stale: none was made, and none is counted.
        self.assertEqual([s for s, _ in self.warehouse.statements if s == _BACKFILL_PENDING], [])

    def test_a_publication_that_masks_some_says_how_many_still_wait(self) -> None:
        earlier = json.dumps(envelope(signed=False))
        self.warehouse.answers[_BACKFILL_PENDING] = [["40"]]
        with self.assertLogs(AUDIT_LOG_NAME, level="INFO") as audit:
            rows = self.backfill([[f"older-{n}", earlier] for n in range(3)])
        self.assertEqual(len(rows), 3)
        events = [json.loads(record.getMessage()) for record in audit.records]
        self.assertIn(
            ("read_model.evidence.masking_pending", "40"),
            [(event["event"], event.get("rows")) for event in events],
        )
        counted = [p for s, p in self.warehouse.statements if s == _BACKFILL_PENDING]
        self.assertEqual(len(counted), 1)
        self.assertEqual(sorted(counted[0]), ["rules", "table"])

    def test_no_wait_is_said_when_none_is_left_after_a_publication(self) -> None:
        earlier = json.dumps(envelope(signed=False))
        self.warehouse.answers[_BACKFILL_PENDING] = [["0"]]
        with self.assertLogs(AUDIT_LOG_NAME, level="INFO") as audit:
            self.backfill([[f"older-{n}", earlier] for n in range(3)])
        events = [json.loads(record.getMessage())["event"] for record in audit.records]
        self.assertNotIn("read_model.evidence.masking_pending", events)

    def test_an_unmasked_read_model_reads_no_earlier_evidence(self) -> None:
        self.published(json.dumps(envelope()), masking=False)
        self.assertEqual(
            [s for s, _ in self.warehouse.statements if s.startswith("SELECT e.evidence_id, e.c")],
            [],
        )


if __name__ == "__main__":
    unittest.main()
