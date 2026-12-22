"""An evidence envelope in a masked deployment (ADR 0061): its content is masked
before it is published and its digest taken over the masked form, so the API
and the MCP server, which hold no key, still find it valid."""

import json
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Tuple

from test_read_model import EVIDENCE_ID, NOW, VOLUME, FakeStore, FakeWarehouse

from ardoq_sync.api.service.data import as_published, decode_envelope
from ardoq_sync.api.service.records import _digest_valid  # pyright: ignore[reportPrivateUsage]
from ardoq_sync.masking.classification import load_classification
from ardoq_sync.masking.documents import masked_document, unnamed_keys
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.store.evidence import EvidenceError, build_envelope, verify_envelope, with_content
from ardoq_sync.sync.evidence_views import EVIDENCE_VIEWS
from ardoq_sync.sync.read_model import (
    _BACKFILL_MERGE,  # pyright: ignore[reportPrivateUsage]
    _BACKFILL_READ,  # pyright: ignore[reportPrivateUsage]
    EVIDENCE_COLUMNS,
    MASKED_EVIDENCE_BACKFILL,
    TABLE_EVIDENCE,
    UNMASKABLE_EVIDENCE,
    ReadModelPublisher,
    table_columns,
)
from ardoq_sync.utils.exceptions import ConfigurationError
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
        self.warehouse.answers["DESCRIBE QUERY"] = [
            [name, kind.lower(), None] for name, kind in table_columns(TABLE_EVIDENCE, masking)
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

    def test_a_masked_read_model_holds_the_two_columns_before_the_time_of_publication(self) -> None:
        names = [name for name, _ in table_columns(TABLE_EVIDENCE, True)]
        self.assertEqual(names[-3:], ["masked_sha256", "masked_content", "published_at"])
        self.published(json.dumps(envelope()))
        created = next(
            statement
            for statement, _ in self.warehouse.statements
            if statement.startswith("CREATE TABLE") and "masked_content STRING" in statement
        )
        self.assertIn("masked_sha256 STRING", created)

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
        self.warehouse.answers["SELECT evidence_id, content FROM IDENTIFIER(:table)"] = rows
        self.published(json.dumps(envelope()))
        for run_id, batch in self.store.batches:
            if run_id.startswith("read-model-masked-"):
                return batch
        return []

    def test_envelopes_published_before_the_masking_are_given_their_masked_form(self) -> None:
        earlier = json.dumps(envelope(signed=False))
        with self.assertLogs(AUDIT_LOG_NAME, level="INFO") as audit:
            rows = self.backfill([["older", earlier], ["broken", "{"], ["tampered", "{}"]])
        self.assertEqual([row["evidence_id"] for row in rows], ["older", "broken", "tampered"])
        # What cannot be read is marked with nothing to serve, so that it is
        # not read again each time while older envelopes wait behind it.
        for row in rows[1:]:
            self.assertEqual(
                (row["masked_sha256"], row["masked_content"]), (UNMASKABLE_EVIDENCE, None)
            )
        self.assertIn("masked_sha256 IS NULL", _BACKFILL_READ)
        self.assertIn("t.masked_sha256 IS NULL", _BACKFILL_MERGE)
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
            if "t.masked_content IS NULL" in statement
        ]
        self.assertEqual(len(merges), 1)
        self.assertIn("/read-model-masked-", merges[0][1]["path"])
        self.assertTrue(any(run.startswith("read-model-masked-") for run in self.store.removed))

    def test_a_publication_masks_a_bounded_number_and_none_when_none_is_left(self) -> None:
        reads = [s for s, _ in self.warehouse.statements if s.startswith("SELECT evidence_id, c")]
        self.assertEqual(reads, [])
        self.assertEqual(self.backfill([]), [])
        reads = [s for s, _ in self.warehouse.statements if s.startswith("SELECT evidence_id, c")]
        self.assertEqual(len(reads), 1)
        self.assertTrue(reads[0].endswith(f"LIMIT {MASKED_EVIDENCE_BACKFILL}"))
        self.assertIn("masked_content IS NULL", reads[0])

    def test_an_unmasked_read_model_reads_no_earlier_evidence(self) -> None:
        self.published(json.dumps(envelope()), masking=False)
        self.assertEqual(
            [s for s, _ in self.warehouse.statements if s.startswith("SELECT evidence_id, c")], []
        )


if __name__ == "__main__":
    unittest.main()
