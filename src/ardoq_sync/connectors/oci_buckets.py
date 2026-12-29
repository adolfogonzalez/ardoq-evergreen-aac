"""The capabilities of Oracle Object Storage buckets (ADR 0090).

The search of all resources says of a bucket only the key it is encrypted with.
Its versioning, its public access, its tiering, its replication and its lifecycle
policy are in the bucket's own document, which takes one request for each bucket.
It is read only where the product reference library describes a bucket.

A group needs ``read buckets`` in the tenancy for it: to ``inspect`` them is to
list their names. A bucket whose document is not read carries no word on
capabilities, which is what "not looked for" means to whoever reads the record,
and never one that says a capability is not in use. Nothing here fails the source.

Why a bucket was not read decides what is made of it. One the service refuses, or
that is past the number read, is not looked for in this run nor in the next. One
that was not reached, or that the time ran out for, may be read in the next, so
the reader says so (``unread_for_now``) and the scorecards, which would show what
the bucket fails as corrected, wait for a run that reads it (ADR 0050).
"""

import logging
import time
from functools import partial
from typing import Any, Callable, Dict, List, Mapping, Sequence

from ardoq_sync.architecture.product_capabilities import CapabilityLibrary
from ardoq_sync.connectors.oci_details import can_tell, document_of, may_pass, was_refused
from ardoq_sync.utils.security import sanitize_for_log

SOURCE = "OCI"
BUCKET_TYPE = "Bucket"
MAX_BUCKETS = 2000
MAX_SECONDS = 300.0
# A group without the grant is refused every bucket, so the first few tell.
MAX_REFUSED_AT_FIRST = 5
# Returned only when it is asked for by name.
_ASKED_FOR = ["autoTiering"]

BOUND_NUMBER = "more than are read in a run"
BOUND_TIME = "the time for them ran out"
REFUSED_ALL = "every one asked for was refused"


class OciBuckets:
    """Reads the document of each bucket the search found. ``client`` is the SDK's
    Object Storage client."""

    def __init__(
        self,
        client: Any,
        library: CapabilityLibrary,
        log: logging.Logger,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = client
        self._library = library
        self._log = log
        self._clock = clock
        # Whether the last read left out a bucket that another run may read.
        self.unread_for_now = False

    @staticmethod
    def wanted(library: CapabilityLibrary) -> bool:
        """Whether the library describes a bucket, so that its document is read."""
        return library.defined(SOURCE, BUCKET_TYPE) is not None

    def read(self, records: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, List[str]]]:
        """The capability fields of each bucket among ``records``, by OCID."""
        self.unread_for_now = False
        # In one order in every run, so that a bound leaves the same ones out.
        buckets = sorted(
            (str(record["identifier"]), str(record["display_name"]))
            for record in records
            if str(record.get("resource_type") or "").lower() == BUCKET_TYPE.lower()
            and record.get("identifier")
            and record.get("display_name")
        )
        if not buckets or not self.wanted(self._library):
            return {}
        try:
            namespace = str(self._client.get_namespace().data)
        except Exception as error:
            self.unread_for_now = may_pass(error)
            self._say_unread(len(buckets), type(error).__name__, was_refused(error))
            return {}
        return self._read_each(namespace, buckets)

    def _read_each(
        self, namespace: str, buckets: Sequence[tuple[str, str]]
    ) -> Dict[str, Dict[str, List[str]]]:
        found: Dict[str, Dict[str, List[str]]] = {}
        reason = ""
        refused = 0
        end = self._clock() + MAX_SECONDS
        for ocid, name in buckets[:MAX_BUCKETS]:
            if self._clock() >= end:
                reason = BOUND_TIME
                self.unread_for_now = True
                break
            if not found and refused >= MAX_REFUSED_AT_FIRST:
                reason = REFUSED_ALL
                break
            try:
                bucket = self._client.get_bucket(namespace, name, fields=_ASKED_FOR).data
            except Exception as error:
                reason = type(error).__name__
                refused += was_refused(error)
                self.unread_for_now = self.unread_for_now or may_pass(error)
                continue
            if str(getattr(bucket, "id", None)) != ocid:
                # Another bucket than the one the search found.
                reason = "the bucket is not the one the search found"
                continue
            stated = self._library.stated(
                SOURCE, BUCKET_TYPE, document_of(bucket), told=partial(can_tell, bucket)
            )
            if not stated:
                reason = "its document holds none of the properties looked for"
                continue
            found[ocid] = stated
        else:
            if len(buckets) > MAX_BUCKETS:
                reason = BOUND_NUMBER
        if len(found) < len(buckets):
            self._say_unread(len(buckets) - len(found), reason, refused > 0)
        return found

    def _say_unread(self, count: int, reason: str, was_any_refused: bool) -> None:
        self._log.warning(
            "Product capabilities: %d OCI buckets were not read (%s)%s.",
            count,
            sanitize_for_log(reason),
            "; reading a bucket takes the policy statement 'read buckets in tenancy'"
            if was_any_refused
            else "",
        )
