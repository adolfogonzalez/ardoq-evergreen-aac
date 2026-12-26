"""How a vendor and product name pair is folded and keyed (ADR 0059).

Two spellings that differ only in case or spacing are one pair. The key of a
pair is an opaque ID: it is what is sent to Entrio as the row's own ID, and it
says nothing of the record the name came from.
"""

import hashlib
from typing import Dict, Iterable, NamedTuple, Set, Tuple

from ardoq_sync.utils.text import words_within

MAX_NAME_LENGTH = 256

KIND_VENDOR = "vendor"
KIND_PRODUCT = "product"
KIND_APPLICATION = "application"
# A software title as discovery found it installed: a publisher and a product
# name that Software Asset Management may not have normalised.
KIND_DISCOVERY = "discovery"
NAME_KINDS = (KIND_VENDOR, KIND_PRODUCT, KIND_APPLICATION, KIND_DISCOVERY)
# The kinds a record of the estate carries; a vendor is only ever a name.
RECORD_KINDS = (KIND_APPLICATION, KIND_PRODUCT, KIND_DISCOVERY)

# What a ServiceNow record is given of its own names, before any answer.
NAME_KIND = "name_kind"
SOURCE_VENDOR = "source_vendor_name"
SOURCE_PRODUCT = "source_product_name"
SOURCE_VERSION = "source_product_version"
APPLICATION_SOURCING = "application_sourcing"
# What a discovered software title is given of the discovery models it stands
# for: how many, of how many versions, how far Software Asset Management got
# with their names, and the names it gave.
DISCOVERY_MODELS = "discovery_model_count"
DISCOVERY_VERSIONS = "discovery_version_count"
SAM_NORMALISATION = "sam_normalisation"
SAM_PUBLISHER = "sam_publisher_name"
SAM_PRODUCT = "sam_product_name"
SAM_NORMALISED = "Normalised"
SAM_PARTLY = "Partly normalised"
SAM_NOT_NORMALISED = "Not normalised"
SAM_NORMALISATIONS = (SAM_NORMALISED, SAM_PARTLY, SAM_NOT_NORMALISED)
DISCOVERY_FIELDS = (
    DISCOVERY_MODELS,
    DISCOVERY_VERSIONS,
    SAM_NORMALISATION,
    SAM_PUBLISHER,
    SAM_PRODUCT,
)
# An application the organisation built itself, and a value nothing was read for.
IN_HOUSE = "In-House"
NOT_REPORTED = "Not reported"
KEY_LENGTH = 32
_SEPARATOR = "\x1f"


def clean(name: object) -> str:
    """``name`` as text: trimmed, inner white space collapsed, bounded."""
    if not isinstance(name, str):
        return ""
    return " ".join(name.split())[:MAX_NAME_LENGTH]


def as_held(name: object) -> str:
    """``name`` as ServiceNow holds it, on one line: trimmed and its inner
    white space collapsed, not bounded. The reader it came from bounds it."""
    return " ".join(name.split()) if isinstance(name, str) else ""


def sent_name(name: object) -> str:
    """A name ServiceNow holds as it is sent to be cleansed, shown and keyed:
    on one line, and one longer than the bound ends between two words, never
    inside one (ADR 0068). A single word longer than the bound is cut at it,
    as it always was: a name is never empty for its length."""
    line = as_held(name)
    return words_within(line, MAX_NAME_LENGTH) or line[:MAX_NAME_LENGTH]


def names_before(vendor: object, product: object) -> Tuple[str, str]:
    """What releases before ADR 0068 sent for the same two names, cut at the
    bound whatever stood there, where either differs from what is sent now;
    two empty texts where neither does. Only to find again what was kept or
    answered under those names: an answer, an override, Entrio's own row and a
    component. Nothing is sent or shown under them."""
    before = (clean(vendor), clean(product))
    # As a key reads them: cleaned again, which takes a space the cut ended in.
    if (clean(before[0]), clean(before[1])) == (sent_name(vendor), sent_name(product)):
        return ("", "")
    return before


def keys_of_several_names(named: Iterable[Tuple[str, object, object]]) -> Set[str]:
    """The keys more than one name stands behind, of the records ``named`` by
    kind, vendor and product as ServiceNow holds them: a pair's key where two
    records share it and their names, whole and on one line, differ in more
    than case, and a vendor's key likewise. Such names are one text once they
    are cut at the bound, so what is known of that text is known of neither
    (ADR 0068). A name is compared as far as its reader kept it."""
    held: Dict[str, Set[Tuple[str, str]]] = {}
    for kind, vendor, product in named:
        whole = (as_held(vendor).casefold(), as_held(product).casefold())
        held.setdefault(name_key(kind, sent_name(vendor), sent_name(product)), set()).add(whole)
        held.setdefault(name_key(KIND_VENDOR, sent_name(vendor), ""), set()).add((whole[0], ""))
    return {key for key, names in held.items() if len(names) > 1}


def keys_as_sent(named: Iterable[Tuple[str, object, object]]) -> Set[str]:
    """The keys of the records ``named`` by kind, vendor and product, and of
    their vendors, as the names are sent now."""
    keys: Set[str] = set()
    for kind, vendor, product in named:
        keys.add(name_key(kind, sent_name(vendor), sent_name(product)))
        keys.add(name_key(KIND_VENDOR, sent_name(vendor), ""))
    return keys


def override_keys_of_several_names(named: Iterable[Tuple[str, object, object]]) -> Set[str]:
    """The keys an override may be written under that more than one name
    stands behind, of the records ``named`` as for ``keys_of_several_names``:
    a record's key and its vendor's, as the names are sent now and as a
    release before ADR 0068 made them, where that is another. An override
    under any other key of a record names that record's name, or its
    vendor's, and no other's."""
    held: Dict[str, Set[Tuple[str, str]]] = {}
    for kind, vendor, product in named:
        whole = (as_held(vendor).casefold(), as_held(product).casefold())
        before = names_before(vendor, product)
        for names in ((sent_name(vendor), sent_name(product)), before):
            if any(names):
                held.setdefault(name_key(kind, *names), set()).add(whole)
            if names[0]:
                held.setdefault(name_key(KIND_VENDOR, names[0], ""), set()).add((whole[0], ""))
    return {key for key, names in held.items() if len(names) > 1}


def fold(name: object) -> str:
    """``name`` as it is compared: cleaned and case-folded."""
    return clean(name).casefold()


class NamePair(NamedTuple):
    """A vendor name and a product name as a source gave them, and their kind."""

    kind: str
    vendor: str
    product: str

    @property
    def key(self) -> str:
        return name_key(self.kind, self.vendor, self.product)


def name_key(kind: str, vendor: object, product: object) -> str:
    """The opaque ID of a pair: the first 32 hexadecimal characters of the SHA-256
    of its kind and its two folded names."""
    text = _SEPARATOR.join((kind, fold(vendor), fold(product)))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:KEY_LENGTH]


def pair_of(kind: str, vendor: object, product: object) -> NamePair:
    return NamePair(kind, clean(vendor), clean(product))
