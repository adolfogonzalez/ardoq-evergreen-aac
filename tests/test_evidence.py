import hashlib
import json
import os
import shutil
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, Tuple
from unittest.mock import patch

from ardoq_sync.setting_parsers import signing_key
from ardoq_sync.store.databricks import DatabricksStore
from ardoq_sync.store.evidence import (
    EVIDENCE_SCHEMA,
    LEGACY_EVIDENCE_SCHEMA,
    EvidenceError,
    build_envelope,
    verify_envelope,
)
from ardoq_sync.utils.exceptions import ConfigurationError, IntegrationError

CREATED = datetime(2026, 10, 5, 12, 0, tzinfo=timezone.utc)
CONTENT = {"objects": [{"key": "GTI:x"}], "errors": []}


class TestEnvelope(unittest.TestCase):
    def test_round_trip_with_and_without_a_key(self):
        signed = build_envelope("threat_intel", "src", CONTENT, CREATED, signing_key="k")
        self.assertEqual(signed["schema"], EVIDENCE_SCHEMA)
        self.assertEqual(verify_envelope(signed, signing_key="k"), CONTENT)

        unsigned = build_envelope("threat_intel", "src", CONTENT, CREATED)
        self.assertIsNone(unsigned["hmacSha256"])
        self.assertEqual(verify_envelope(unsigned), CONTENT)

    def test_digest_is_independent_of_key_order(self):
        reordered = {"errors": [], "objects": [{"key": "GTI:x"}]}
        self.assertEqual(
            build_envelope("c", "s", CONTENT, CREATED)["sha256"],
            build_envelope("c", "s", reordered, CREATED)["sha256"],
        )

    def test_tampered_content_fails(self):
        envelope = build_envelope("c", "s", CONTENT, CREATED, signing_key="k")
        envelope["content"]["errors"].append("hidden")
        with self.assertRaisesRegex(EvidenceError, "digest"):
            verify_envelope(envelope)

    def test_recomputed_digest_without_the_key_fails_signature_check(self):
        envelope = build_envelope("c", "s", CONTENT, CREATED, signing_key="k")
        forged = build_envelope("c", "s", {"objects": []}, CREATED)
        forged["hmacSha256"] = envelope["hmacSha256"]
        with self.assertRaisesRegex(EvidenceError, "signature"):
            verify_envelope(forged, signing_key="k")
        unsigned = build_envelope("c", "s", CONTENT, CREATED)
        with self.assertRaisesRegex(EvidenceError, "signature"):
            verify_envelope(unsigned, signing_key="k")

    def test_malformed_envelopes_fail(self) -> None:
        malformed: Tuple[Any, ...] = (
            [],
            {"schema": EVIDENCE_SCHEMA},
            dict(build_envelope("c", "s", CONTENT, CREATED), schema="other/v9"),
        )
        for bad in malformed:
            with self.subTest(bad=str(bad)[:40]):
                with self.assertRaises(EvidenceError):
                    verify_envelope(bad)


class TestStoreWriteEvidence(unittest.TestCase):
    def setUp(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.base = temp_dir.name
        self.store = DatabricksStore(self.base, os.path.join(self.base, "state.json"))

    def test_writes_a_read_only_verifiable_file_under_the_base(self):
        path = self.store.write_evidence("threat_intel", "src", CONTENT, signing_key="k")

        self.assertTrue(path.startswith(os.path.realpath(self.base) + os.sep))
        self.assertIn(os.path.join("evidence", "threat_intel"), path)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o400)
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(verify_envelope(json.load(handle), signing_key="k"), CONTENT)

    def test_the_file_is_compact_and_still_verifies(self) -> None:
        # Indented, an envelope took about twice the bytes and reached the size
        # past which it is not published that much sooner.
        content = {"findings": [{"id": n, "note": "x y"} for n in range(50)]}
        path = self.store.write_evidence("drift", "src", content, signing_key="k")
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        self.assertNotIn("\n", text)
        self.assertNotIn(", ", text)
        self.assertNotIn('": ', text)
        self.assertEqual(text, json.dumps(json.loads(text), separators=(",", ":"), sort_keys=True))
        self.assertEqual(verify_envelope(json.loads(text), signing_key="k"), content)

    def test_evidence_and_state_resets_are_audited(self):
        with self.assertLogs("ardoq_sync.audit", "INFO") as logs:
            self.store.write_evidence("threat_intel", "src", CONTENT, signing_key="k")
            self.store.reset_state()
        events = [json.loads(r.getMessage()) for r in logs.records]
        self.assertEqual([e["event"] for e in events], ["evidence.written", "state.reset"])
        self.assertEqual(events[0]["signed"], "True")

    def test_storage_without_posix_permissions_still_accepts_writes(self):
        with patch("ardoq_sync.store.volume_folder.os.chmod", side_effect=PermissionError("EPERM")):
            path = self.store.write_evidence("threat_intel", "src", CONTENT)
            self.store.save_state({"k": "v"})
            self.store.save_catalog_stream([{"id": 1}], "src")
        with open(path, encoding="utf-8") as handle:
            self.assertEqual(verify_envelope(json.load(handle)), CONTENT)
        self.assertEqual(self.store.load_state(), {"k": "v"})

    def test_never_overwrites_existing_evidence(self):
        with patch("ardoq_sync.store.kept_files.os.open", side_effect=FileExistsError):
            with self.assertRaisesRegex(IntegrationError, "refusing to overwrite"):
                self.store.write_evidence("threat_intel", "src", CONTENT)

    def test_category_cannot_escape_the_evidence_directory(self):
        path = self.store.write_evidence("../../etc", "src", CONTENT)
        self.assertTrue(path.startswith(os.path.realpath(self.base) + os.sep))

    def test_partial_file_is_removed_when_the_write_fails(self):
        with patch("ardoq_sync.store.kept_files.json.dump", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(IntegrationError, "Storage Error"):
                self.store.write_evidence("threat_intel", "src", CONTENT)
        evidence_dir = os.path.join(self.base, "evidence", "threat_intel")
        self.assertEqual(os.listdir(evidence_dir), [])


class TestEnvelopeMetadataIsAuthenticated(unittest.TestCase):
    """The digest and signature covered the content only, so a
    signed envelope of another category, or an old one, passed as a fresh snapshot."""

    KEY = "k" * 32

    def signed(self, category: str = "data_quality") -> Dict[str, Any]:
        return build_envelope(category, "sync", CONTENT, CREATED, signing_key=self.KEY)

    def test_a_relabelled_envelope_fails_with_and_without_the_key(self):
        forged = {**self.signed(), "category": "threat_intel"}
        for key in (self.KEY, None):
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                verify_envelope(forged, signing_key=key)

    def test_a_redated_or_resourced_envelope_fails(self):
        for name, value in (("createdAt", "2099-01-01T00:00:00+00:00"), ("source", "other")):
            with self.subTest(field=name), self.assertRaises(EvidenceError):
                verify_envelope({**self.signed(), name: value}, signing_key=self.KEY)

    def test_the_expected_category_is_enforced(self):
        self.assertEqual(
            verify_envelope(self.signed("threat_intel"), self.KEY, "threat_intel"), CONTENT
        )
        with self.assertRaisesRegex(EvidenceError, "expected category"):
            verify_envelope(self.signed("data_quality"), self.KEY, "threat_intel")

    def test_a_version_1_envelope_verifies_but_cannot_prove_its_category(self):
        payload = json.dumps(CONTENT, sort_keys=True, separators=(",", ":")).encode("ascii")
        legacy = {
            "schema": LEGACY_EVIDENCE_SCHEMA,
            "category": "threat_intel",
            "source": "sync",
            "createdAt": CREATED.isoformat(),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "hmacSha256": None,
            "content": CONTENT,
        }
        self.assertEqual(verify_envelope(legacy), CONTENT)
        with self.assertRaisesRegex(EvidenceError, "version 1"):
            verify_envelope(legacy, expected_category="threat_intel")

    def test_an_empty_key_claims_no_signature(self):
        self.assertIsNone(build_envelope("x", "s", CONTENT, CREATED, signing_key="")["hmacSha256"])

    def test_signing_keys_are_unset_when_empty_and_refused_when_short(self):
        self.assertIsNone(signing_key("", "HMAC_SALT_KEY"))
        self.assertIsNone(signing_key(None, "HMAC_SALT_KEY"))
        self.assertEqual(signing_key(self.KEY, "HMAC_SALT_KEY"), self.KEY)
        with self.assertRaisesRegex(ConfigurationError, "at least 32"):
            signing_key("short", "HMAC_SALT_KEY")

    def test_the_audit_records_whether_evidence_was_really_signed(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, ignore_errors=True)
        store = DatabricksStore(base, os.path.join(base, "state.json"))
        with patch.object(store._kept, "_audit") as audit:
            store.write_evidence("threat_intel", "src", CONTENT, signing_key="")
        self.assertIs(audit.log.call_args.kwargs["signed"], False)
