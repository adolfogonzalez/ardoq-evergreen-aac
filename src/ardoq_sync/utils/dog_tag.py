"""The proprietary "dog-tag": the business keys that tie a record to the Business
Application (``APMnnnnn``) and the Technology Product (``TRMPnnnnn``) it belongs to
(ADR 0022).

Every connector reads the tag from wherever its source keeps it (cloud tags and
labels, vSphere tags, AWX host variables, repository topics, CMDB fields) under
any of ``DOG_TAG_SOURCE_KEYS``, compared without regard to case. A value may hold
one key or several, delimited by commas, semicolons, pipes, spaces or the double
underscore GCP labels need, since a label value may not hold a comma.

A token that is not a well-formed key is kept as ``dog_tag_invalid`` rather than
dropped, so data quality reports it: a misspelt tag is a defect for its owner to
fix, not the absence of a tag. A mail address among a tag's text is not kept,
there or in the raw value: it is replaced by a placeholder, which still shows
that the tag held something that is no key.
"""

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from ardoq_sync.utils.bounded_lists import joined_within
from ardoq_sync.utils.json_types import is_json_array, is_mapping

# The dog-tag fields every connector stamps: the first key in sort order, then
# all of them. A record names its Business Application by APMnnnnn and its
# Technology Product by TRMPnnnnn (ADR 0022).
DOG_TAG_APM_KEYS = ("dog_tag_apm", "dog_tag_apm_all")
DOG_TAG_TRMP_KEYS = ("dog_tag_trmp", "dog_tag_trmp_all")
APM_PATTERN = re.compile(r"^APM[0-9]{5,}$")
TRMP_PATTERN = re.compile(r"^TRMP[0-9]{5,}$")
# Source keys a dog-tag is read from, lower-cased; ServiceNow names its custom
# field u_dog_tag.
DOG_TAG_SOURCE_KEYS = frozenset(
    {
        "dog-tag",
        "dog_tag",
        "dogtag",
        "dog-tag-apm",
        "dog-tag-trmp",
        "dog_tag_apm",
        "dog_tag_trmp",
        # As the generated Lucid packages name them in a shape's custom data.
        "dogtagapm",
        "dogtagtrmp",
        "u_dog_tag",
    }
)
# GitHub topics hold only lowercase letters, digits and hyphens, so a repository
# carries its tag as a topic such as "dog-tag-apm12345".
TOPIC_PREFIX = "dog-tag-"
_DELIMITERS = re.compile(r"__|[,;|\s]+")
# Bounds what one record can make the sync hold: tokens, and the length of each.
MAX_DOG_TAG_TOKENS = 32
MAX_TOKEN_LENGTH = 64
MAX_RAW_LENGTH = 256
_UNPRINTABLE = re.compile(r"[^\x21-\x7e]")
# A mail address among a tag's text names a person, and is no key: an ``@`` with
# a character of an address on each side, and every such character around it.
# These end one, as white space does.
_ADDRESS_ENDS = frozenset("@,;|<>")
ADDRESS_PLACEHOLDER = "<address>"

DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD = DOG_TAG_APM_KEYS
DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD = DOG_TAG_TRMP_KEYS
DOG_TAG_RAW_FIELD = "dog_tag_raw"
DOG_TAG_INVALID_FIELD = "dog_tag_invalid"
DOG_TAG_FIELDS: Tuple[str, ...] = (
    DOG_TAG_APM_FIELD,
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_RAW_FIELD,
    DOG_TAG_INVALID_FIELD,
)


@dataclass(frozen=True)
class DogTag:
    """The keys a record's dog-tag names, each kind sorted and without repeats, the
    tokens that are no key, and the raw values they were read from."""

    apm: Tuple[str, ...] = ()
    trmp: Tuple[str, ...] = ()
    invalid: Tuple[str, ...] = ()
    raw: Tuple[str, ...] = ()

    @property
    def present(self) -> bool:
        """Whether the record carries a dog-tag at all, well-formed or not."""
        return bool(self.raw)

    def fields(self) -> Dict[str, Any]:
        """The extra fields a record carrying this tag is stamped with; none when it
        carries no tag, so a missing tag stays missing."""
        if not self.present:
            return {}
        fields: Dict[str, Any] = {DOG_TAG_RAW_FIELD: joined_within(self.raw, MAX_RAW_LENGTH)}
        if self.apm:
            fields[DOG_TAG_APM_FIELD] = self.apm[0]
            fields[DOG_TAG_APM_ALL_FIELD] = list(self.apm)
        if self.trmp:
            fields[DOG_TAG_TRMP_FIELD] = self.trmp[0]
            fields[DOG_TAG_TRMP_ALL_FIELD] = list(self.trmp)
        if self.invalid:
            fields[DOG_TAG_INVALID_FIELD] = list(self.invalid)
        return fields


def normalize_dog_tag(token: object) -> str:
    """``token`` as a key, ``APMnnnnn`` or ``TRMPnnnnn`` in upper case, or "" when it
    is no well-formed key."""
    if not isinstance(token, str):
        return ""
    candidate = token.strip().upper()
    return candidate if APM_PATTERN.match(candidate) or TRMP_PATTERN.match(candidate) else ""


def _of_address(character: str) -> bool:
    return character not in _ADDRESS_ENDS and not character.isspace()


def address_spans(
    text: str,
    of_local: Optional[Callable[[str], bool]] = None,
    of_domain: Optional[Callable[[str], bool]] = None,
) -> Iterator[Tuple[int, int]]:
    """Where each mail address of ``text`` begins and ends, left to right: an
    ``@`` with a character ``of_local`` before it and one ``of_domain`` after
    it, and every such character around them, however many; without them, the
    characters a dog-tag's address is made of. The whole text is
    read in one pass: each ``@`` is looked up, and the characters beside it are
    walked once to the left, no further than the last address, and once to the
    right. A pattern tries every start of a long run without an ``@`` again,
    which is quadratic, and one that bounds its runs leaves the rest of a longer
    run in place."""
    local = of_local or _of_address
    domain = of_domain or _of_address
    size = len(text)
    kept = 0
    position = text.find("@")
    while position != -1:
        if (
            position > kept
            and position + 1 < size
            and local(text[position - 1])
            and domain(text[position + 1])
        ):
            start = position - 1
            while start > kept and local(text[start - 1]):
                start -= 1
            end = position + 2
            while end < size and domain(text[end]):
                end += 1
            yield start, end
            kept = end
            position = text.find("@", end)
        else:
            position = text.find("@", position + 1)


def redact_addresses(text: str) -> str:
    """``text`` with each mail address replaced by the placeholder: what the
    pattern ``[^\\s@,;|<>]+@[^\\s@,;|<>]+`` matches, left to right, whatever the
    length of the text or of an address in it (``address_spans``)."""
    if "@" not in text:
        return text
    parts: List[str] = []
    kept = 0
    for start, end in address_spans(text):
        parts.append(text[kept:start])
        parts.append(ADDRESS_PLACEHOLDER)
        kept = end
    parts.append(text[kept:])
    return "".join(parts)


def _shown(text: str, limit: int) -> str:
    """``text`` as a field keeps it: no address, nothing unprintable, bounded.
    The addresses are replaced in the whole text before it is cut, so a cut
    never leaves part of one."""
    return _UNPRINTABLE.sub("?", redact_addresses(text)[:limit])


def _text(value: object) -> str:
    """A scalar tag value as text; a CMDB reference field as its stored value."""
    if is_mapping(value):
        value = value.get("value", value.get("display_value"))
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (str, int, float)):
        return str(value).strip()
    return ""


def _flatten(values: Iterable[object]) -> List[str]:
    texts: List[str] = []
    for value in values:
        items: Iterable[object] = value if is_json_array(value) else (value,)
        texts.extend(text for item in items if (text := _text(item)))
    return texts


def parse_dog_tag(values: Iterable[object]) -> DogTag:
    """The dog-tag the raw tag ``values`` hold; each may be one key, several
    delimited, or a list of either."""
    raw = _flatten(values)[:MAX_DOG_TAG_TOKENS]
    apm: set[str] = set()
    trmp: set[str] = set()
    invalid: set[str] = set()
    for text in raw:
        tokens = [token for token in _DELIMITERS.split(text)[:MAX_DOG_TAG_TOKENS] if token]
        if not tokens:
            # Only delimiters, such as ",": a tag was set, and it names nothing.
            invalid.add(_shown(text, MAX_TOKEN_LENGTH))
        for token in tokens:
            key = normalize_dog_tag(token)
            if key.startswith("APM"):
                apm.add(key)
            elif key:
                trmp.add(key)
            else:
                invalid.add(_shown(token, MAX_TOKEN_LENGTH))
    printable = tuple(_shown(text, MAX_TOKEN_LENGTH * 4) for text in raw)
    return DogTag(tuple(sorted(apm)), tuple(sorted(trmp)), tuple(sorted(invalid)), printable)


def dog_tag_values(source: object) -> List[object]:
    """The values ``source`` holds under a dog-tag key: a mapping of tags or labels,
    or a list of ``{"Key": ..., "Value": ...}`` pairs as AWS returns tags."""
    if is_mapping(source):
        return [
            value
            for key, value in sorted(source.items(), key=lambda item: str(item[0]))
            if str(key).strip().lower() in DOG_TAG_SOURCE_KEYS
        ]
    if is_json_array(source):
        return dog_tag_values(normalize_tags(source))
    return []


def normalize_tags(tags: object) -> Dict[str, str]:
    """Tags as one mapping of text to text, from a mapping or from a list of
    ``{"Key": ..., "Value": ...}`` pairs; anything else is no tags."""
    if is_mapping(tags):
        return {str(key): _text(value) for key, value in tags.items()}
    normalized: Dict[str, str] = {}
    if is_json_array(tags):
        for tag in tags:
            if is_mapping(tag) and isinstance(tag.get("Key"), str):
                normalized[str(tag["Key"])] = _text(tag.get("Value"))
    return normalized


def topic_dog_tags(topics: Iterable[object]) -> List[str]:
    """The dog-tag values repository topics carry, such as ``dog-tag-apm12345``."""
    return [
        topic[len(TOPIC_PREFIX) :]
        for topic in topics
        if isinstance(topic, str) and topic.lower().startswith(TOPIC_PREFIX)
    ]


def names_a_token(*sources: object) -> bool:
    """Whether the dog-tag of ``sources`` holds anything but delimiters: a key,
    or a token that is none. A tag of delimiters alone, such as ``","``, was
    set and names nothing."""
    values: List[object] = []
    for source in sources:
        values.extend(dog_tag_values(source))
    return any(
        token
        for text in _flatten(values)[:MAX_DOG_TAG_TOKENS]
        for token in _DELIMITERS.split(text)[:MAX_DOG_TAG_TOKENS]
    )


def read_dog_tag(*sources: object) -> DogTag:
    """The dog-tag across every mapping or tag list in ``sources``."""
    values: List[object] = []
    for source in sources:
        values.extend(dog_tag_values(source))
    return parse_dog_tag(values)


def stamp_dog_tag_fields(extra_fields: Dict[str, Any], *sources: object) -> DogTag:
    """Replaces the dog-tag fields of ``extra_fields`` with what ``sources`` carry, so
    stamping a node twice gives the same fields; returns the tag."""
    # A node's own fields as a source: the stamped fields are not tags it was given.
    own = {key: value for key, value in extra_fields.items() if key not in DOG_TAG_FIELDS}
    tag = read_dog_tag(*(own if source is extra_fields else source for source in sources))
    stamp_tag(extra_fields, tag)
    return tag


def stamp_tag(extra_fields: Dict[str, Any], tag: DogTag) -> None:
    """Replaces the dog-tag fields of ``extra_fields`` with those of ``tag``."""
    for name in DOG_TAG_FIELDS:
        extra_fields.pop(name, None)
    extra_fields.update(tag.fields())
