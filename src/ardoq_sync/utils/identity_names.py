"""The name an identity source gives the component of a person (ADR 0056).

Every identity source shows a person's component under the name its cloud
shows: for a sign-in name that is a mail address, what stands before the ``@``,
and never the address, its domain or any other field of the profile. An estate
that must hold no person's name switches ``feature.identity_hide_names.enabled``
on, and every identity source then names the component by its kind and the
start of a digest of its identifier instead, which names nobody and is the same
on every run.

A person's component is found again by a key, not by its name: the component's
description carries a digest of the cloud's own identifier of the person
(``keyed_description``), which names nobody and never changes. The identifier
must itself name nobody (an OCID, IAM's unique ID): a digest of a sign-in name
or an address can be tried against a list of them, so one that is or holds an
address is refused (``PersonalIdentifierError``). When the name
changes, because the flag was switched, or the person was renamed in the
cloud, the sync renames that same component in place (``sync/identity_rename.py``),
so nothing is deleted, no deletion breaker is tripped and the old name is
neither kept nor logged.
"""

import hashlib
import re
from typing import Any, Optional

from ardoq_sync.utils.feature_flags import FF_FEATURE_IDENTITY_HIDE_NAMES

MAX_NAME_LENGTH = 256
# How much of a key a label keeps: 48 bits, so two of 50,000 people share a
# label about once in 225,000 estates. Two nodes that do are told apart by the
# tree's own rule for a shared name (``models.qualify_duplicate_names``):
# ``<label> (<parent's name>)``, and where that is still shared
# ``<label> (<parent's name>) [<digest of the node's ID>]``.
LABEL_TAIL = 12
# On the root node of a tree whose source was read with names hidden; a field of
# no Ardoq name, so it is not pushed.
NAMES_HIDDEN_FIELD = "identity_names_hidden"
# On the same node: the resource types of the source's nodes that are people.
# Only a component of one of them is ever given a label in a person's absence.
PERSON_TYPES_FIELD = "identity_person_types"
# On a root node that may be a component its source already holds under
# another name, as the resource type this names, where the reading that would
# say so was not made this run. A field of no Ardoq name, so it is not pushed.
MAY_BE_TYPE_FIELD = "identity_may_be_type"


class PersonalIdentifierError(ValueError):
    """An identifier offered as a person's key is, or holds, an address."""


def local_part(name: str) -> str:
    """``name`` without the domain of a mail address: what stands before the
    ``@``, or the whole of a name that has none; bounded, and with nothing in it
    that is not printed."""
    kept = name.strip().split("@", 1)[0].strip()[:MAX_NAME_LENGTH]
    return "".join(character if character.isprintable() else "?" for character in kept)


def stable_label(kind: str, identifier: str) -> str:
    """A name for a ``kind`` of identity that names nobody: the kind and the
    start of the key of ``identifier``. It is what ``label_of`` reads off a
    component's description, so a component can be given it without the cloud's
    record of the person."""
    return f"{kind} {identity_key(identifier)[:LABEL_TAIL]}" if identifier else kind


def names_hidden(flags: Any) -> bool:
    """Whether the estate has asked for no person's name on a component."""
    return flags is not None and bool(
        flags.is_enabled(FF_FEATURE_IDENTITY_HIDE_NAMES, default=False)
    )


def person_name(flags: Any, kind: str, name: str, identifier: str) -> str:
    """The name of a person's component: the name the cloud shows, without a
    mail domain, or the stable label when names are hidden or there is none."""
    shown = "" if names_hidden(flags) else local_part(name)
    return shown or stable_label(kind, identifier)


# The line of a component's description that carries its key.
KEY_LABEL = "Identity key"
KEY_HEX = 20
_KEY_LINE = re.compile(rf"(?:^|\n){KEY_LABEL}: ([0-9a-f]{{{KEY_HEX}}})(?=\n|$)")
_KEY_ONLY = re.compile(rf"[0-9a-f]{{{KEY_HEX}}}")


def identity_key(identifier: str) -> str:
    """A key for the person the cloud knows by ``identifier``: a digest of it,
    which names nobody, is the same on every run and differs between people.

    Raises PersonalIdentifierError for an identifier that is or holds an address:
    the cloud's own identifier of a person holds none, and a digest of an
    address is no secret to whoever has a list of addresses."""
    if "@" in identifier:
        raise PersonalIdentifierError(
            "A person is keyed by the cloud's identifier, never by an address."
        )
    return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:KEY_HEX]


def keyed_description(description: str, identifier: str) -> str:
    """``description`` with the line that carries the key of ``identifier``; an
    identity with no identifier is given none and is found by its name."""
    if not identifier:
        return description
    return f"{description}\n{KEY_LABEL}: {identity_key(identifier)}"


def with_key(description: str, key: str) -> str:
    """``description`` with the line of ``key``, a key already made: one a
    component carries, given back to the node that may be it. Anything that is
    not shaped as a key is no key, and the description is left as it is."""
    if not _KEY_ONLY.fullmatch(key):
        return description
    return f"{description}\n{KEY_LABEL}: {key}"


def description_key(description: object) -> Optional[str]:
    """The key a description carries, or None. A description that carries two
    carries none: it is not one the sync wrote."""
    found = _KEY_LINE.findall(description) if isinstance(description, str) else []
    return found[0] if len(found) == 1 else None


def label_of(description: object) -> Optional[str]:
    """The stable label of the component with this description: its first line,
    which is its kind, and the start of its key. None when the description is not
    shaped as ``keyed_description`` writes it, the kind and then the key: a key
    line added elsewhere by hand gives no label."""
    key = description_key(description)
    if key is None or not isinstance(description, str):
        return None
    lines = description.split("\n", 2)
    kind = lines[0].strip()
    if not kind or len(lines) < 2 or lines[1] != f"{KEY_LABEL}: {key}":
        return None
    return f"{kind} {key[:LABEL_TAIL]}"
