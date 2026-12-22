"""Reads the streams and stream pools of Oracle Cloud's Streaming service from
its administration API (ADR 0062).

Resource Search lists a stream and says nothing of what is in it, and does not
list a stream pool at all. So each stream the search found is asked for by its
identifier, each compartment is asked for its stream pools, and each pool is
asked for by its identifier. Every request is a list or a get of the
administration API: none opens a cursor, reads a message or writes one, which
are requests of another API this module holds no client of.

Of a pool only what the estate needs is kept: whether it is private, whether a
key of the customer's encrypts it and whether it answers Kafka clients. The
key's identifier and the bootstrap servers are not kept.

A stream that cannot be read says its internals are not reported. A pool that
can be listed and not read says what the listing says of it and is
``Partly read``. A compartment whose pools cannot be listed names the kind as
unread, so that no pool is taken for deleted, and the run goes on.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from ardoq_sync.messaging.model import PARTLY_READ, READ_STATUS_FIELD
from ardoq_sync.messaging.rules import KindRule, MessagingRules
from ardoq_sync.utils.security import sanitize_for_log

SOURCE = "OCI"
# The key a record of the inventory keeps what its document says under.
MESSAGING_RECORD = "messaging"
STREAM_TYPE = "Stream"
POOL_TYPE = "StreamPool"
COMPARTMENT_TYPE = "Compartment"
# Bounds the requests of one run; what is past it says it was not read.
MAX_REQUESTS = 5000
MAX_PAGES = 100
MAX_POOLS = 5000
PAGE_SIZE = 50
# A pool on its way out is not part of the estate.
_GONE = frozenset({"DELETING", "DELETED"})
_CODE_CHARS = 80


@dataclass
class OciMessaging:
    """What one run read: the records of the stream pools, and the resource
    types a listing of which was refused or failed."""

    records: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    unread_types: Set[str] = field(default_factory=set[str])


def _code(error: BaseException) -> str:
    """The service's short code for a failure, never its message, which may
    name the caller and the tenancy."""
    code: object = getattr(error, "code", None)
    status: object = getattr(error, "status", None)
    if isinstance(code, str) and code:
        return f"{status} {code}"[:_CODE_CHARS] if isinstance(status, int) else code[:_CODE_CHARS]
    return type(error).__name__


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


class OciMessagingReader:
    """Asks the Streaming administration API what each stream and pool is."""

    def __init__(self, client: Any, rules: MessagingRules, log: logging.Logger) -> None:
        self._client = client
        self._rules = rules
        self._log = log
        self._requests = 0
        self._warned: Set[str] = set()
        self._result = OciMessaging()

    def read(self, resources: Sequence[Dict[str, Any]], tenancy: str) -> OciMessaging:
        """Says on each stream of ``resources`` what its document says, under
        ``MESSAGING_RECORD``, and returns the records of the stream pools of the
        tenancy and of every compartment ``resources`` names."""
        stream_rule = self._rules.kind(SOURCE, STREAM_TYPE)
        pool_rule = self._rules.kind(SOURCE, POOL_TYPE)
        if stream_rule is not None:
            for resource in resources:
                if resource.get("resource_type") == STREAM_TYPE:
                    self._read_stream(stream_rule, resource)
        if pool_rule is not None:
            self._read_pools(pool_rule, resources, tenancy)
        return self._result

    def _spent(self, what: str) -> bool:
        if self._requests < MAX_REQUESTS:
            self._requests += 1
            return False
        self._warn(
            "spent",
            "OCI messaging: more than %d requests; the rest is not read this run.",
            MAX_REQUESTS,
        )
        self._warn(what, "OCI messaging: the %s were not all read.", what)
        return True

    def _warn(self, key: str, message: str, *args: object) -> None:
        """One warning for each thing that went wrong, however many resources it
        went wrong for."""
        if key not in self._warned:
            self._warned.add(key)
            self._log.warning(message, *args)

    def _refused(self, what: str, error: BaseException) -> None:
        self._warn(
            what,
            "OCI messaging: the %s were not read: %s",
            sanitize_for_log(what),
            sanitize_for_log(_code(error)),
        )

    def _read_stream(self, rule: KindRule, resource: Dict[str, Any]) -> None:
        identifier = resource.get("identifier")
        if not isinstance(identifier, str) or not identifier or self._spent("streams"):
            return
        try:
            stream: Any = self._client.get_stream(identifier).data
        except Exception as e:
            self._refused("streams", e)
            return
        resource[MESSAGING_RECORD] = self._rules.facts(
            rule,
            {
                "id": identifier,
                "partitions": getattr(stream, "partitions", None),
                "retention_in_hours": getattr(stream, "retention_in_hours", None),
                "stream_pool_id": getattr(stream, "stream_pool_id", None),
            },
        )

    def _compartments(self, resources: Sequence[Dict[str, Any]], tenancy: str) -> List[str]:
        """The tenancy, each compartment the search listed and each a resource is in."""
        found: Dict[str, None] = {tenancy: None} if tenancy else {}
        for resource in resources:
            own = resource.get("identifier")
            if resource.get("resource_type") == COMPARTMENT_TYPE and isinstance(own, str) and own:
                found.setdefault(own)
            held = resource.get("compartment_id")
            if isinstance(held, str) and held:
                found.setdefault(held)
        return list(found)

    def _read_pools(
        self, rule: KindRule, resources: Sequence[Dict[str, Any]], tenancy: str
    ) -> None:
        seen: Set[str] = set()
        for compartment in self._compartments(resources, tenancy):
            listed = self._list_pools(compartment)
            if listed is None:
                self._result.unread_types.add(POOL_TYPE)
                continue
            for summary in listed:
                identifier = _text(getattr(summary, "id", None))
                state = _text(getattr(summary, "lifecycle_state", None)).upper()
                if not identifier and state not in _GONE:
                    # A pool the tree cannot name is not gone either.
                    self._warn(
                        "unnamed",
                        "OCI messaging: a stream pool was listed without its identifier; "
                        "the stream pools are not reported as read whole.",
                    )
                    self._result.unread_types.add(POOL_TYPE)
                    continue
                if not identifier or identifier in seen or state in _GONE:
                    continue
                if len(seen) >= MAX_POOLS:
                    self._warn("many", "OCI messaging: more than %d stream pools.", MAX_POOLS)
                    self._result.unread_types.add(POOL_TYPE)
                    return
                seen.add(identifier)
                self._result.records.append(self._pool_record(rule, identifier, summary))

    def _list_pools(self, compartment: str) -> Optional[List[Any]]:
        """The stream pools of one compartment, or None when the listing was
        refused, failed or is longer than is read."""
        pools: List[Any] = []
        page: Optional[str] = None
        for _ in range(MAX_PAGES):
            if self._spent("stream pools"):
                return None
            try:
                response: Any = (
                    self._client.list_stream_pools(
                        compartment_id=compartment, limit=PAGE_SIZE, page=page
                    )
                    if page
                    else self._client.list_stream_pools(compartment_id=compartment, limit=PAGE_SIZE)
                )
            except Exception as e:
                self._refused("stream pools", e)
                return None
            pools.extend(response.data or [])
            page = response.next_page if getattr(response, "has_next_page", False) else None
            if not page:
                return pools
        self._warn("pages", "OCI messaging: more than %d pages of stream pools.", MAX_PAGES)
        return None

    def _pool_record(self, rule: KindRule, identifier: str, summary: Any) -> Dict[str, Any]:
        """A stream pool as a record of the inventory: what its own document
        says, or what the listing says where the document is refused."""
        pool: Any = None
        if not self._spent("stream pools"):
            try:
                pool = self._client.get_stream_pool(identifier).data
            except Exception as e:
                self._refused("details of stream pools", e)
        document: Dict[str, Any] = {
            "id": identifier,
            "is_private": getattr(pool if pool is not None else summary, "is_private", None),
        }
        if pool is not None:
            key: object = getattr(getattr(pool, "custom_encryption_key", None), "kms_key_id", None)
            document["customer_key"] = bool(key)
            # Every pool answers Kafka clients through the settings it holds.
            document["kafka_compatible"] = getattr(pool, "kafka_settings", None) is not None
        facts = self._rules.facts(rule, document)
        if pool is None:
            facts[READ_STATUS_FIELD] = PARTLY_READ
        shown = pool if pool is not None else summary
        return {
            "identifier": identifier,
            "resource_type": POOL_TYPE,
            "display_name": _text(getattr(shown, "name", None)),
            "availability_domain": None,
            "compartment_id": _text(getattr(shown, "compartment_id", None)),
            "freeform_tags": getattr(shown, "freeform_tags", None),
            "defined_tags": getattr(shown, "defined_tags", None),
            MESSAGING_RECORD: facts,
        }
