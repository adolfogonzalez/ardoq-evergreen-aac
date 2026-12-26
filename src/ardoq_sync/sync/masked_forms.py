"""The forms a name takes in a development or test Ardoq environment that is
masked (ADR 0061), each worked out from the name and the deployment's key
alone, so it is the same in every run and in every masked environment:

- a name masked whole is its pseudonym, or, where another name of its tree
  has that pseudonym, a longer one of its own;
- a name kept, as it is or as text, holds the pseudonyms of the names of its
  tree inside it, and the digest of a node's ID it may end with is taken
  under the key; where two such names read alike, each is told apart by a
  qualifier;
- a masked component whose name is kept carries, in its description, a mark
  of the name it stands for, and a masked flat catalogue component a mark of
  its own kind.

The mark, the qualifier and the longer form are each a keyed digest of a kind
of its own, so none of them shares digits with a pseudonym. What is sent to
an environment, and when, is ``sync.masked_client``'s; this module says only
what a name is shown as there.
"""

import re
from typing import Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.masking.names import NamesInText, Shaped, is_placeholder, is_public_word
from ardoq_sync.masking.pseudonyms import (
    KIND_PLAIN,
    KIND_TEXT,
    NAME_DIGITS,
    NAME_PREFIX,
    Pseudonymizer,
)
from ardoq_sync.models import MAX_QUALIFIED_NAME_LENGTH, NAME_DIGEST_HEX, ResourceNode
from ardoq_sync.sync.calm_identity import Component

# The longer form of a pseudonym another name of the tree shares.
QUALIFIED_DIGITS = NAME_DIGITS * 2
PSEUDONYM = re.compile(
    rf"^{re.escape(NAME_PREFIX)}(?:[0-9a-f]{{{QUALIFIED_DIGITS}}}|[0-9a-f]{{{NAME_DIGITS}}})$"
)
# The mark a masked component whose name is kept as text ends its description
# with, above its provenance line.
TREE_MARK_LABEL = "Masking mark: "
TREE_MARK = re.compile(
    rf"(?:^|\n){TREE_MARK_LABEL}({re.escape(NAME_PREFIX)}[0-9a-f]{{{QUALIFIED_DIGITS}}})(?=\n|$)"
)
# What a kept name two names of a tree share is told apart by.
TEXT_QUALIFIER_DIGITS = 8
# The kinds of name that are kept, as they are or as text, and so may hold
# another name of their tree.
KEPT = (KIND_PLAIN, KIND_TEXT)
# What a masked environment shows beside a name, each a keyed digest of a
# kind of its own: none shares a prefix with the name's pseudonym or with
# another, so the mark or the qualifier a kept name carries gives no
# pseudonym away. The longer form of a pseudonym is a digest of its own too.
_TREE_MARK_KIND = "mark"
_FLAT_MARK_KIND = "flatmark"
_LONGER_KIND = "longer"
_QUALIFIER_KIND = "qualifier"
# The mark a masked flat catalogue component ends its description with.
FLAT_MARK = re.compile(rf" \(({re.escape(NAME_PREFIX)}[0-9a-f]{{{QUALIFIED_DIGITS}}})\)$")
NO_NAMES = NamesInText({})
# What ``models.with_digest`` ends a name it tells apart from a namesake
# with: a digest of the node's ID under no key, which a guessed ID could be
# tested against.
_ID_DIGEST = re.compile(rf" \[([0-9a-f]{{{NAME_DIGEST_HEX}}})\]$")
_ID_DIGEST_KIND = "node"
# The most texts whose shapes are kept while one tree is pushed.
_MAX_SHAPES = 50_000


def tree_mark(description: object) -> Optional[str]:
    """The mark a masked model-tree component carries, or None."""
    found = TREE_MARK.findall(description) if isinstance(description, str) else []
    return str(found[-1]) if found else None


def with_tree_mark(description: object, mark: Optional[str]) -> Optional[str]:
    """``description`` with the mark it carries replaced by ``mark``, and
    nothing else of it changed; None where it carries none, or that one
    already, or there is no mark to give it."""
    if not isinstance(description, str) or mark is None:
        return None
    found = list(TREE_MARK.finditer(description))
    if not found or found[-1].group(1) == mark:
        return None
    return f"{description[: found[-1].start(1)]}{mark}{description[found[-1].end(1) :]}"


def by_mark(components: Sequence[Component]) -> Dict[str, List[Component]]:
    marked: Dict[str, List[Component]] = {}
    for component in components:
        mark = tree_mark(component.get("description"))
        if mark is not None and isinstance(component.get("name"), str):
            marked.setdefault(mark, []).append(component)
    return marked


# A name the tree does not mask, or one a connector wrote with a bracketed
# part, is looked for in text without that part only where what is left is
# this long and is no vendor's word: it is not the name of a component.
_MIN_NAME_LENGTH = 3


def looked_for(base: str) -> bool:
    """Whether a part of a name that is not itself a component's name is
    looked for in text: not a vendor's word, nor a source's for no value."""
    return len(base) >= _MIN_NAME_LENGTH and not (is_public_word(base) or is_placeholder(base))


def own_names(node: ResourceNode, by_id: Mapping[str, ResourceNode]) -> List[str]:
    """The names ``node`` had before the sync told it apart from a namesake:
    without the digest of its ID, then without its parent's name in brackets
    (``models.qualify_duplicate_names``). Each is the name its source gave
    a component, however short, and whatever word it is."""
    found: List[str] = []
    name = node.name
    digest = _ID_DIGEST.search(name)
    if digest is not None and digest.start() > 0:
        name = name[: digest.start()]
        found.append(name)
    parent = by_id.get(node.parent_id) if node.parent_id else None
    suffix = f" ({parent.name})" if parent is not None else None
    if suffix is not None and name.endswith(suffix) and len(name) > len(suffix):
        found.append(name[: -len(suffix)])
    return found


class NameForms:
    """What a name is shown as in a masked environment, under the
    deployment's key (``Pseudonymizer``). The shapes found in the texts of
    the tree being pushed are kept until ``forget_shapes``."""

    def __init__(self, pseudonymizer: Pseudonymizer) -> None:
        self._pseudonyms = pseudonymizer
        # Text -> what it holds that has a shape, while one tree is pushed.
        self._shapes: Dict[Tuple[str, FrozenSet[str], bool], Shaped] = {}

    def forget_shapes(self) -> None:
        """Drops the shapes found while one tree was pushed."""
        self._shapes.clear()

    def masked_name(
        self, kind: str, name: str, within: NamesInText = NO_NAMES, identity: bool = True
    ) -> str:
        """``name`` as its kind shows it. A name that is kept, as it is or as
        text, first has the names of its tree that are pseudonyms replaced
        inside it (``within``), and the digest of a node's ID it may end with
        taken under the key: it would otherwise carry the real name of a
        masked component (a namespace its cluster's, a duplicate its
        parent's), or what a guessed identifier could be tested against. An
        identifier in it keeps its keyed pseudonym, which tells the component
        apart, unless the name is shown in text (not ``identity``)."""
        if kind in KEPT:
            shown = self._keyed(self.text(name, within, identity))
            if kind == KIND_PLAIN or len(shown) <= MAX_QUALIFIED_NAME_LENGTH:
                return shown
            # A pseudonym is longer than most names it stands for.
        return self._pseudonyms.name(name)

    def text(self, text: str, names: NamesInText, identity: bool = False) -> str:
        """Free text as a masked environment holds it: each mail address,
        address and identifier replaced by its pseudonym, and each name of
        its tree. What has a shape is found first, in the text as it is, and
        is replaced whole: a name of the tree inside it is no name there
        (``NamesInText.replaced``). A UUID or an AWS account shows its last
        four characters, but where the text is a component's name
        (``identity``), which tells the component apart, it is its keyed
        pseudonym: two accounts may end alike."""
        return names.replaced(text, self._shaped(text, names.domains, identity))

    def _shaped(self, text: str, domains: FrozenSet[str], identity: bool) -> Shaped:
        found = self._shapes.get((text, domains, identity))
        if found is None:
            if len(self._shapes) >= _MAX_SHAPES:
                self._shapes.clear()
            shaped = self._pseudonyms.shaped(text, domains, identity)
            found = self._shapes[(text, domains, identity)] = shaped
        return found

    def _keyed(self, name: str) -> str:
        """``name`` with the digest of a node's ID that ``models.with_digest``
        ends it with replaced by a digest of it under the deployment's key:
        the same for the same node, and nothing a reader can test a guess
        against."""
        found = _ID_DIGEST.search(name)
        if found is None:
            return name
        digest = self._pseudonyms.digest(_ID_DIGEST_KIND, found.group(1))
        return f"{name[: found.start(1)]}{digest[:NAME_DIGEST_HEX]}]"

    def longer(self, name: str) -> str:
        """The longer pseudonym of a name masked whole whose pseudonym another
        name of its tree has."""
        digest = self._pseudonyms.digest(_LONGER_KIND, name)
        return f"{NAME_PREFIX}{digest[:QUALIFIED_DIGITS]}"

    def qualified_name(
        self, kind: str, name: str, within: NamesInText = NO_NAMES, identity: bool = True
    ) -> str:
        """The form ``name`` is pushed under where another name of its tree has
        its pseudonym: worked out from the name alone, as the pseudonym is. A
        name kept as it is keeps it where it holds no other name."""
        if kind not in KEPT:
            return self.longer(name)
        shown = self.masked_name(kind, name, within, identity)
        if kind == KIND_PLAIN and shown == name:
            return name
        digest = self._pseudonyms.digest(_QUALIFIER_KIND, name)
        return f"{shown} ~{digest[:TEXT_QUALIFIER_DIGITS]}"

    def mark(self, name: str, kind: str = _TREE_MARK_KIND) -> str:
        """What a masked component says of the name it stands for, in its
        description: enough of a digest under the deployment's key to tell two
        names apart, and nothing a reader can turn back into the name or
        match with a pseudonym. A model-tree component and a flat catalogue
        one each carry a mark of their own kind."""
        digest = self._pseudonyms.digest(kind, name)
        return f"{NAME_PREFIX}{digest[:QUALIFIED_DIGITS]}"

    def flat_mark(self, name: str) -> str:
        return self.mark(name, _FLAT_MARK_KIND)

    def in_text(self, names: Mapping[str, str]) -> Dict[str, str]:
        """The names of ``names`` that text shows by their pseudonym: a UUID
        or an AWS account that is a component's name is shown in text as any
        other is, by its last four characters, and keeps its pseudonym in the
        names it tells apart."""
        pseudonyms = self._pseudonyms
        return {name: shown for name, shown in names.items() if not pseudonyms.shown_in_part(name)}
