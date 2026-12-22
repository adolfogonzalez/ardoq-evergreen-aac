"""Reads what is inside each Event Hubs and Service Bus namespace from Azure
Resource Manager (ADR 0062).

Resource Graph lists a namespace and nothing in it: an event hub, a consumer
group, a schema group, a queue, a topic and a subscription are listings under
the namespace. The reader asks for those listings, and for the names and rights
of the authorization rules, the geo-recovery pairing, the network rule set and the
application groups, with GET requests alone.
It never asks for a key: the request that returns one is a POST this module
does not make.

A listing the identity is refused, or one that fails, leaves what it would have
said unread: the resource above it says ``Partly read``, the kind is named as
unread so that nothing of it is taken for deleted, and the run goes on. So does
a row of a listing the tree cannot make a resource of.
"""

import logging
import re
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import quote

from ardoq_sync.connectors.entra_graph import PagedReader, SignInError
from ardoq_sync.messaging.model import (
    NOT_REPORTED,
    PARTLY_READ,
    READ,
    READ_STATUS_FIELD,
)
from ardoq_sync.messaging.rules import (
    PARENT_PATH,
    ROOT_PATH,
    KindRule,
    MessagingRules,
    summary_text,
    walk,
)
from ardoq_sync.models import MAX_QUALIFIED_NAME_LENGTH, with_digest
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.security import quote_path_segment, sanitize_for_log

SOURCE = "Azure"
# The key a record of the inventory keeps what its document says under.
MESSAGING_RECORD = "messaging"
# The parts of a namespace's own ID, as Resource Graph gives it, and what Azure
# allows in each (Microsoft Learn, "Naming rules and restrictions for Azure
# resources"). The ID becomes part of a request path, so one of another shape
# is passed over.
_ID_LABELS = ("subscriptions", "resourcegroups", "providers", "namespaces")
# A subscription's ID is a GUID.
_SUBSCRIPTION = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE | re.ASCII
)
_PROVIDERS = frozenset({"microsoft.eventhub", "microsoft.servicebus"})
# A listing as a name writes it, where it is not as the ID writes it. What
# follows ``subscriptions/`` is how an Azure subscription is written, which a
# masked environment never receives (ADR 0061): a topic's subscription named
# so would show a pseudonym there for its own name.
_SHOWN_COLLECTIONS = {"subscriptions": "subscription"}
# Global DNS names: a letter, then letters, digits and hyphens, 6 to 50 in all,
# ending with a letter or a digit.
_NAMESPACE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{4,48}[A-Za-z0-9]", re.ASCII)
# A resource group: 1 to 90 of underscores, hyphens, periods, parentheses and
# letters or digits of any script, not ending with a period.
MAX_GROUP_CHARS = 90
_GROUP_MARKS = frozenset("_-.()")
_GROUP_CATEGORIES = frozenset({"Lu", "Ll", "Lt", "Lm", "Lo", "Nd"})
# Where a namespace's document says its tier: some listings a tier lacks.
TIER_PATH = "sku.tier"
# Bounds the requests of one run: a namespace past it says it was not read.
MAX_REQUESTS = 5000
MAX_CHILDREN = 20_000
MAX_NAME_CHARS = 260


class _Row(Enum):
    """What became of one row of a listing."""

    KEPT = "kept"
    # A row the tree cannot make a resource of: no name, or none a path holds.
    PASSED_OVER = "passed over"
    # Past the run's bound: nothing more of the listing is kept.
    STOPPED = "stopped"


@dataclass
class AzureMessaging:
    """What one run read: the records of what the namespaces hold, and the
    resource types a listing of which was refused or failed."""

    records: List[Dict[str, Any]] = field(default_factory=list[Dict[str, Any]])
    unread_types: Set[str] = field(default_factory=set[str])


@dataclass(frozen=True)
class NamespaceId:
    """A messaging namespace's ID, taken apart: its subscription and provider as
    the ID gives them, and the ID as a request path, each segment
    percent-encoded, since a resource group may hold letters beyond ASCII."""

    subscription: str
    provider: str
    path: str


def _is_resource_group(name: str) -> bool:
    return (
        0 < len(name) <= MAX_GROUP_CHARS
        and not name.endswith(".")
        and all(c in _GROUP_MARKS or unicodedata.category(c) in _GROUP_CATEGORIES for c in name)
    )


def namespace_id(identifier: object) -> Optional[NamespaceId]:
    """``identifier`` taken apart where it is a namespace's ID of the shape Azure
    gives one, with parts Azure allows; None for anything else."""
    if not isinstance(identifier, str):
        return None
    parts = identifier.split("/")
    if len(parts) != 9 or parts[0] or tuple(p.lower() for p in parts[1::2]) != _ID_LABELS:
        return None
    subscription, group, provider, name = parts[2::2]
    if (
        provider.lower() not in _PROVIDERS
        or not _SUBSCRIPTION.fullmatch(subscription)
        or not _is_resource_group(group)
        or not _NAMESPACE_NAME.fullmatch(name)
    ):
        return None
    # A subscription's ID is a GUID, in any case: asked for in one.
    parts[2] = subscription.lower()
    path = "/".join(quote(part, safe="()") for part in parts)
    return NamespaceId(parts[2], provider, path)


@dataclass
class _Parent:
    """A resource whose listings are being read."""

    rule: KindRule
    identifier: str
    path: str
    root: str
    facts: Dict[str, Any]
    record: Mapping[str, Any]
    tier: str = ""


class AzureMessagingReader:
    """Lists what each messaging namespace of the inventory holds."""

    def __init__(self, reader: PagedReader, rules: MessagingRules, log: logging.Logger) -> None:
        self._reader = reader
        self._rules = rules
        self._log = log
        self._requests = 0
        self._stopped = False
        self._result = AzureMessaging()
        self._documents: Dict[Tuple[str, str, str], Optional[Dict[str, Dict[str, Any]]]] = {}

    def read(self, resources: Sequence[Dict[str, Any]]) -> AzureMessaging:
        """Says on each namespace of ``resources`` what its document says, under
        ``MESSAGING_RECORD``, and returns the records of what the namespaces hold."""
        for resource in resources:
            rule = self._rules.kind(SOURCE, resource.get("type"))
            if rule is None or not rule.api_version:
                continue
            identifier = resource.get("id")
            parsed = namespace_id(identifier)
            if not isinstance(identifier, str) or parsed is None:
                self._log.warning("An Azure messaging namespace has an ID of an unknown shape.")
                resource[MESSAGING_RECORD] = self._rules.facts(rule, None)
                # Nothing under it can be asked for, and nothing under it is gone.
                self._mark_children_unread(rule)
                continue
            document = self._namespace_document(rule, parsed, identifier)
            facts = self._rules.facts(
                rule, {**document, "id": identifier} if document is not None else None
            )
            resource[MESSAGING_RECORD] = facts
            tier = walk(document, TIER_PATH) if document is not None else None
            parent = _Parent(
                rule,
                identifier,
                parsed.path,
                identifier,
                facts,
                resource,
                tier if isinstance(tier, str) else "",
            )
            read_any = self._read_under(parent, rule.api_version)
            if document is None:
                facts[READ_STATUS_FIELD] = PARTLY_READ if read_any else NOT_REPORTED
        return self._result

    def _listing(self, path: str, api_version: str, what: str) -> Optional[List[Dict[str, Any]]]:
        """The rows of one listing, or None when it was refused, failed or the
        run's requests are spent."""
        if self._stopped:
            return None
        if self._requests >= MAX_REQUESTS:
            self._stopped = True
            self._log.warning(
                "Azure messaging: more than %d listings; the rest is not read this run.",
                MAX_REQUESTS,
            )
            return None
        self._requests += 1
        try:
            return self._reader.optional_listing(path, what, {"api-version": api_version})
        except SignInError:
            # The reader said why; without a token no later listing answers either.
            self._stopped = True
            return None
        except APIError as e:
            self._log.warning(
                "Azure messaging: the %s were not read: %s",
                sanitize_for_log(what),
                sanitize_for_log(e),
            )
            return None

    def _namespace_document(
        self, rule: KindRule, parsed: NamespaceId, identifier: str
    ) -> Optional[Dict[str, Any]]:
        """The namespace's own document, which holds the tier Resource Graph
        does not answer with here: one listing for each subscription and service."""
        subscription, provider = parsed.subscription, parsed.provider
        key = (subscription, provider.lower(), rule.api_version)
        if key not in self._documents:
            rows = self._listing(
                f"/subscriptions/{subscription}/providers/{provider}/namespaces",
                rule.api_version,
                f"{rule.service} namespaces",
            )
            self._documents[key] = (
                None
                if rows is None
                else {str(row["id"]).lower(): row for row in rows if isinstance(row.get("id"), str)}
            )
        documents = self._documents[key]
        return documents.get(identifier.lower()) if documents is not None else None

    def _read_under(self, parent: _Parent, api_version: str) -> bool:
        """Reads the listings under ``parent``: what it holds, and what is said on
        it as one text. Returns whether any listing answered."""
        answered = False
        whole = True
        for name, summary in parent.rule.summaries.items():
            if parent.tier in summary.not_in_tiers:
                continue
            rows = self._listing(
                f"{parent.path}/{summary.path}", api_version, f"{parent.rule.kind} {summary.path}"
            )
            if rows is None:
                whole = False
                continue
            answered = True
            text = summary_text(summary, rows)
            if text:
                parent.facts[name] = text
        for child in parent.rule.children:
            if parent.tier in child.not_in_tiers:
                # The tier has no such listing: there is nothing to read.
                continue
            collection = child.path
            child_type = f"{parent.rule.resource_type}/{collection}".lower()
            child_rule = self._rules.kind(SOURCE, child_type)
            if child_rule is None:
                continue
            rows = self._listing(
                f"{parent.path}/{collection}", api_version, f"{parent.rule.kind} {collection}"
            )
            if rows is None:
                whole = False
                self._mark_unread(child_rule)
                continue
            answered = True
            passed_over = 0
            for row in rows:
                kept = self._add_child(parent, child_rule, collection, row, api_version)
                if kept is _Row.STOPPED:
                    whole = False
                    break
                if kept is _Row.PASSED_OVER:
                    passed_over += 1
            if passed_over:
                # The listing holds a resource the tree lacks: neither it nor
                # what it holds is taken for gone.
                self._log.warning(
                    "Azure messaging: %d of the %s had no name a path can hold; the %s "
                    "are not reported as read whole.",
                    passed_over,
                    sanitize_for_log(f"{parent.rule.kind} {collection}"),
                    sanitize_for_log(collection),
                )
                whole = False
                self._mark_unread(child_rule)
        if not whole and parent.facts.get(READ_STATUS_FIELD) == READ:
            parent.facts[READ_STATUS_FIELD] = PARTLY_READ
        return answered

    def _mark_unread(self, rule: KindRule) -> None:
        """Names ``rule``'s type, and every type listed under it, as unread."""
        self._result.unread_types.add(rule.resource_type.lower())
        self._mark_children_unread(rule)

    def _mark_children_unread(self, rule: KindRule) -> None:
        """Names every type listed under ``rule``'s, and not its own, as unread."""
        for child in rule.children:
            below = self._rules.kind(SOURCE, f"{rule.resource_type}/{child.path}")
            if below is not None:
                self._mark_unread(below)

    def _add_child(
        self,
        parent: _Parent,
        rule: KindRule,
        collection: str,
        row: Mapping[str, Any],
        api_version: str,
    ) -> _Row:
        """Adds the record of one row of a listing, and says whether it did, the
        row could not be kept, or the run holds as many as it may."""
        name = row.get("name")
        if not isinstance(name, str) or not name or len(name) > MAX_NAME_CHARS:
            return _Row.PASSED_OVER
        if len(self._result.records) >= MAX_CHILDREN:
            if not self._stopped:
                self._stopped = True
                self._log.warning(
                    "Azure messaging: more than %d resources inside namespaces; the rest "
                    "is not read this run.",
                    MAX_CHILDREN,
                )
            self._mark_unread(rule)
            return _Row.STOPPED
        try:
            segment = quote_path_segment(name, "Azure messaging resource name")
        except APIError:
            return _Row.PASSED_OVER
        # Built here, so a node's ID never follows the case of a listing.
        identifier = f"{parent.identifier}/{collection}/{name}"
        facts = self._rules.facts(
            rule,
            {**row, "id": identifier, PARENT_PATH: parent.identifier, ROOT_PATH: parent.root},
        )
        # Named as its ID ends, with each listing it is in: a consumer group
        # called $Default is in every event hub, a schema group may be called
        # as an event hub is, and a queue a/b as the subscription b of topic a.
        # A topic's subscriptions are written ``subscription`` alone; a topic
        # whose own name holds that step may then share a name with another's
        # subscription, which the tree tells apart as any duplicate.
        listing = _SHOWN_COLLECTIONS.get(collection, collection)
        shown = f"{parent.record.get('name') or parent.identifier}/{listing}/{name}"
        if len(shown) > MAX_QUALIFIED_NAME_LENGTH:
            # Cut as the tree cuts any long name: by a digest of the ID, so the
            # same resource has the same name on every run.
            shown = with_digest(shown, identifier)
        record: Dict[str, Any] = {
            "id": identifier,
            "name": shown,
            "type": rule.resource_type.lower(),
            "location": parent.record.get("location"),
            "resourceGroup": parent.record.get("resourceGroup"),
            # A resource inside a namespace holds no tag of its own: it is its
            # namespace's, and so is the application the namespace is tagged with.
            "tags": parent.record.get("tags"),
            MESSAGING_RECORD: facts,
        }
        self._result.records.append(record)
        below = _Parent(
            rule, identifier, f"{parent.path}/{collection}/{segment}", parent.root, facts, record
        )
        if rule.children or rule.summaries:
            self._read_under(below, api_version)
        return _Row.KEPT


def listed_types(rules: MessagingRules) -> Set[str]:
    """Every type that is read as a listing under a namespace: what is unread
    when no listing can be asked for at all."""
    return {kind.resource_type.lower() for kind in rules.kinds(SOURCE) if not kind.api_version}
