"""How a vendor and product name pair is folded and keyed (ADR 0059).

Two spellings that differ only in case or spacing are one pair. The key of a
pair is an opaque ID: it is what is sent to Entrio as the row's own ID, and it
says nothing of the record the name came from.
"""

import hashlib
from typing import NamedTuple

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
