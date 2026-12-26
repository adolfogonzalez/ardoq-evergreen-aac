"""A JSON document as a masked deployment publishes it (ADR 0061).

An evidence envelope is published whole, as text, and SQL cannot mask what is
inside it without breaking the digest its readers check. So the identity that
publishes masks its content here, before it is published, and the digest is
taken again over the masked form.

Each value is masked by the key it is under, as the published views mask the
column of that name and the Ardoq push the attribute of that name:
``technology_owner`` is a name wherever it stands. A key written in camel case
is read as its snake case. Three places are asked for the kind of a key, in
this order: the view columns, the attributes, and the keys only an envelope
holds (``envelope_keys`` in the classification).

**A key none of them names is masked, and so is what is under it.** Text
becomes a name's pseudonym, a number another number, and the key itself a
pseudonym, since a key nobody listed may be a value: a host an object is keyed
by. An object or a list of objects is masked by its own keys, whatever it is
under. Two kinds of key keep what they hold:

- a ``plain`` key keeps the text, number or list of them under it;
- a ``plain_whole`` key keeps everything under it, keys included: counts by a
  code, such as the number of records quarantined for each reason.

Free text under a ``text`` key keeps its words and loses the addresses and
identifiers in it. A host or a person named in such text is not found, as in
any free text.

A masked form is right for the rules it was made with. ``masked_form_rules``
names those rules in one short text, which the publisher keeps beside each
masked envelope: when the classification, the key, the public domains or the
way a kind is masked changes, the text changes, and an envelope masked under
another is masked again before it is served (ADR 0070).
"""

import json
import re
from typing import Any, List

from ardoq_sync.masking.classification import Classification
from ardoq_sync.masking.pseudonyms import KIND_UNCLASSIFIED, Pseudonymizer
from ardoq_sync.utils.json_types import is_json_array, is_json_object

# Raised when the engine masks a value of some kind in another way than it
# did, with the classification unchanged: every masked envelope is then masked
# again.
MASKED_FORM_VERSION = "1"
RULES_DIGITS = 32
RULES_PATTERN = re.compile(rf"[0-9a-f]{{{RULES_DIGITS}}}")
_RULES_KIND = "masked-form-rules"
_WORD_START = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def snake_case(key: str) -> str:
    """``key`` as the classification names it: ``matchedOn`` is ``matched_on``."""
    return _WORD_START.sub("_", key).lower()


def masked_form_rules(pseudonymizer: Pseudonymizer, classification: Classification) -> str:
    """The rules a masked form is made with, as 32 hexadecimal digits: what the
    classification says of every key an envelope may hold, the public domains
    free text keeps, the version of the masking itself, and the key, of which
    the digest shows nothing. Two publishers with one key and one
    classification give the same text."""
    held = json.dumps(
        [
            MASKED_FORM_VERSION,
            sorted(classification.view_columns.items()),
            sorted(classification.attributes.items()),
            sorted(classification.envelope_keys.items()),
            sorted(classification.envelope_whole),
            list(pseudonymizer.public_domains),
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return pseudonymizer.digest(_RULES_KIND, held)[:RULES_DIGITS]


def masked_document(
    value: Any, pseudonymizer: Pseudonymizer, classification: Classification
) -> Any:
    """``value``, decoded JSON, with what is sensitive in it replaced. Nothing
    of ``value`` is changed; the result shares no list or object with it."""
    return _masked(value, KIND_UNCLASSIFIED, pseudonymizer, classification)


def _masked(
    value: Any, kind: str, pseudonymizer: Pseudonymizer, classification: Classification
) -> Any:
    """``value`` as it is shown under a key of ``kind``."""
    if is_json_object(value):
        masked: dict[str, Any] = {}
        for key, item in value.items():
            column = snake_case(key)
            if classification.keeps_whole(column):
                masked[key] = _copied(item)
                continue
            found = classification.envelope_kind(column)
            shown = pseudonymizer.name(key) if found == KIND_UNCLASSIFIED else key
            masked[shown] = _masked(item, found, pseudonymizer, classification)
        return masked
    if is_json_array(value):
        return [_masked(item, kind, pseudonymizer, classification) for item in value]
    return pseudonymizer.value(kind, value)


def _copied(value: Any) -> Any:
    if is_json_object(value):
        return {key: _copied(item) for key, item in value.items()}
    if is_json_array(value):
        return [_copied(item) for item in value]
    return value


def unnamed_keys(value: Any, classification: Classification) -> List[str]:
    """The keys of ``value`` no part of the classification names, each once, in
    the order met: what a new envelope must add to it before it is published."""
    found: List[str] = []

    def walk(item: Any) -> None:
        if is_json_array(item):
            for part in item:
                walk(part)
        if not is_json_object(item):
            return
        for key, part in item.items():
            column = snake_case(key)
            if classification.keeps_whole(column):
                continue
            if classification.envelope_kind(column) == KIND_UNCLASSIFIED and key not in found:
                found.append(key)
            walk(part)

    walk(value)
    return found
