"""Signed evidence envelopes.

``sha256`` covers the canonical JSON of the envelope's ``schema``, ``category``,
``source``, ``createdAt`` and ``content``; ``hmacSha256`` is the same payload keyed
with the service HMAC key, or null when no key is configured. Covering the
metadata stops a signed envelope of one category being passed off as another, or
an old one as new. Version 1 envelopes, written before, cover ``content`` only:
they still verify, but never where a caller needs their category.
"""

import hashlib
import hmac
import json
from datetime import datetime
from typing import Any, Dict, Optional

from ardoq_sync.utils.json_types import is_json_object

EVIDENCE_SCHEMA = "ardoq-sync.evidence/v2"
LEGACY_EVIDENCE_SCHEMA = "ardoq-sync.evidence/v1"
_SCHEMAS = (EVIDENCE_SCHEMA, LEGACY_EVIDENCE_SCHEMA)
_REQUIRED_KEYS = ("schema", "category", "createdAt", "sha256", "hmacSha256", "content")


class EvidenceError(ValueError):
    """Raised when an evidence envelope is malformed or fails verification."""


def canonical_json(content: Any) -> bytes:
    return json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def _hmac_hex(key: str, payload: bytes) -> str:
    return hmac.new(key.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def _signed_payload(envelope: Dict[str, Any]) -> bytes:
    """What the digest and signature cover: the metadata and content for version 2,
    the content alone for version 1."""
    if envelope["schema"] == LEGACY_EVIDENCE_SCHEMA:
        return canonical_json(envelope["content"])
    return canonical_json(
        {
            name: envelope.get(name)
            for name in ("schema", "category", "source", "createdAt", "content")
        }
    )


def build_envelope(
    category: str,
    source: str,
    content: Dict[str, Any],
    created_at: datetime,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    envelope: Dict[str, Any] = {
        "schema": EVIDENCE_SCHEMA,
        "category": category,
        "source": source,
        "createdAt": created_at.isoformat(),
        "content": content,
    }
    payload = _signed_payload(envelope)
    envelope["sha256"] = hashlib.sha256(payload).hexdigest()
    # An empty key signs nothing; treating it as a key would claim a signature.
    envelope["hmacSha256"] = _hmac_hex(signing_key, payload) if signing_key else None
    return envelope


def with_content(envelope: Dict[str, Any], content: Dict[str, Any]) -> Dict[str, Any]:
    """``envelope`` holding ``content`` instead of its own, as an envelope a
    reader can verify: its digest is of what it now holds. It carries no
    signature, because the key signed the content it replaced; whether that
    one verified is for whoever publishes this one to say beside it."""
    changed: Dict[str, Any] = {**envelope, "content": content}
    changed["sha256"] = hashlib.sha256(_signed_payload(changed)).hexdigest()
    changed["hmacSha256"] = None
    return changed


def verify_envelope(
    envelope: Any, signing_key: Optional[str] = None, expected_category: Optional[str] = None
) -> Dict[str, Any]:
    """
    Returns the envelope's content if its digest (and, given a key, its HMAC) match.

    A key must be supplied to check the signature; without one only the digest is
    checked, which detects corruption but not deliberate tampering. With
    ``expected_category`` the envelope must be of that category, and of version 2,
    whose digest covers the category; a version 1 envelope cannot prove it.
    """
    if not is_json_object(envelope) or any(key not in envelope for key in _REQUIRED_KEYS):
        raise EvidenceError("Evidence envelope is missing required keys.")
    if envelope["schema"] not in _SCHEMAS:
        raise EvidenceError("Unsupported evidence schema.")
    if expected_category is not None:
        if envelope["schema"] == LEGACY_EVIDENCE_SCHEMA:
            raise EvidenceError(
                "A version 1 envelope does not authenticate its category; use evidence "
                "written by a current sync."
            )
        if envelope["category"] != expected_category:
            raise EvidenceError("Evidence is not of the expected category.")
    content = envelope["content"]
    if not is_json_object(content):
        raise EvidenceError("Evidence content must be an object.")
    payload = _signed_payload(envelope)
    if not hmac.compare_digest(hashlib.sha256(payload).hexdigest(), str(envelope["sha256"])):
        raise EvidenceError("Evidence digest does not match its content.")
    if signing_key is not None:
        signature = envelope["hmacSha256"]
        if not isinstance(signature, str) or not hmac.compare_digest(
            _hmac_hex(signing_key, payload), signature
        ):
            raise EvidenceError("Evidence signature does not verify with the supplied key.")
    return content
