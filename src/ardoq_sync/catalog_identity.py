"""What a catalogue item is known by, the hash of its content, and how long
one that is no longer read is kept.

A flat source's items are kept in a catalogue between runs. The sync finds what
changed by comparing hashes, and the canonical model hashes its Bronze records
and ages its tombstones by the same rules, so that both call the same record
changed and the same record gone. The rules are here, in a module that imports
nothing of the package, for both to share.
"""

import hashlib
import json
from typing import Any, Dict

# A missing item is removed once it has been missing for this many days.
GC_STALE_DAYS_LIMIT = 7

# A catalog item's own identifiers, tried in order. Entrio items carry entrioID.
IDENTITY_KEYS = ("id", "Identifier", "identifier", "entrioID")

# Truncated to 64 bits of the digest: enough to detect content drift while
# keeping the in-memory index small for catalogs in the hundreds of thousands.
HASH_HEX_LENGTH = 16
# Where a stored item keeps the hash of its content.
CONTENT_HASH_FIELD = "_content_hash"
_HASH_EXCLUDED_KEYS = (*IDENTITY_KEYS, CONTENT_HASH_FIELD)


def catalog_content_hash(item: Dict[str, Any]) -> str:
    """Hashes an item's payload, excluding its identity keys, for change detection."""
    payload = {k: v for k, v in item.items() if k not in _HASH_EXCLUDED_KEYS}
    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:HASH_HEX_LENGTH]
