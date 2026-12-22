"""The one place where what goes to a development or test Ardoq environment is
masked (ADR 0061).

The sync builds one model and fans it out to every environment. Each
environment that is neither UAT nor production is pushed through a
``MaskedEnvironmentClient``, which stands in front of that environment's
``ArdoqClient`` and turns what the model says into what the environment may
hold, just before it is sent:

- a component's name, by the kind its source and resource type have in the
  classification: a pseudonym, the name itself, or the name with the
  addresses in it replaced and with every name of its tree that is a
  pseudonym replaced by that pseudonym: a namespace named
  ``<cluster>/<namespace>`` and a duplicate told apart as
  ``<name> (<parent>)`` name the cluster and the parent by their pseudonyms;
- its description, with the addresses and identifiers in it replaced, and
  with every name of its tree that is itself masked replaced by the pseudonym
  that component is given: a connector that describes a machine as
  ``VMware host: <name>`` describes it by its pseudonym;
- each field, by the kind of the attribute the registry maps to it; a field
  nothing classifies is masked, and free text loses the tree's names as a
  description does;
- the identifiers a batch names its own components by, which are cloud resource
  IDs, by a digest.

Nothing is unmasked: a pseudonym cannot be turned back. Every name that comes
in is the model's, and the client matches it with what the environment holds
after turning it the same way. A list of bare names (the orphans to delete, the
components to mark) does not say what kind each is, so every form a name can be
stored under is looked for; a pseudonym is not something another component is
named by chance.

**Reading.** A run compares the names of its model with the names the
authoritative environment holds. Where that environment is masked, the client
says which component is which node's (``held_as_modelled``): it works out the
pseudonym of each name the run can push a node under and gives the component
that holds it the node's name, and the name it is held under beside it.
Nothing is stored for this; the run's own model and the key are enough. A
component the model no longer names keeps the name it is held under, and is
marked, spared or deleted under that name, which every masked environment of
the deployment shares; once the model names it again, a mark made under that
name is cleared with it.

**Switching.** DEV and QA each have a switch that sends real values. A tree is
upserted by name, so pushing it under the other names would leave every
component twice. Before each push, a component of the node's source that
holds the node's name in the other form, masked or real, is therefore renamed
in place by its ``_id``, in atomic batches, and keeps its identity, its
references and whatever people added to it; the upsert that follows rewrites
its fields. Where both forms exist already, the push updates the right one and
the other, once it holds no component, is deleted. This runs in both
directions and on every push, so a switch that a failed run left half done is
finished by the next. A component of the tree's sources that the model no
longer names (one in its grace period, or of a kind the source could not list)
is renamed to its pseudonym too when the environment is masked, by the source
and type its provenance line gives: a name its kind keeps is masked whole,
because the names inside it may be of components that left the tree with it.
Unmasked, it keeps its pseudonym until the model names it again or it is
deleted, because nothing can turn it back.

**Two names, one pseudonym.** A pseudonym is twelve digits of a digest, and
free text that differs only in an address can come out alike, so two names of
one tree may be given one. Ardoq finds a component by its name: the two would
be written to one component. Where the names of a tree collide, each of them
is pushed under a longer form instead, worked out from the name alone, so it
is the same every run and in every masked environment; the collision is
logged and audited by its count. A flat catalogue push holds only the items
that changed, so its names cannot be compared with each other: each masked
component of one carries, in its description, a mark of the name it stands
for, and a name whose pseudonym is held by a component of another name is
pushed under the longer form, in that run and in every later one.

**A name that depends on its tree.** A name kept as text is shown with the
pseudonyms of the other names of its tree inside it, so the form it is held
under changes when a component is added whose name it contains. It cannot
then be found by working its form out again. Each such component therefore
ends its description, above the provenance line, with a mark: a digest of
its real name under the deployment's key, which says whose component it is
and cannot be turned back. A component is found by its mark where its name
is no longer the one the run works out, and renamed in place.

**A name that left the tree.** Every name a tree masks is written down in a
file of its own beside the sync state, before anything of the run is sent, as
a digest under the deployment's key, with its pseudonym
(``masking.departed``). A record that cannot be read, held or saved withholds
the masked push. A name on record that the tree no longer holds has
left it, and a run of words of the tree's names and text whose digest is
that name's is replaced by its pseudonym: the component that named it is
never sent the real name while the environment is masked. The record is the
deployment's, so an environment masked again after it was unmasked, or added
after the name left, is sent the pseudonym too, and nothing is read from an
environment to decide it. A component whose mark was removed by hand is not
found, and is pushed again as a new one under what the run works out. The
mark, the qualifier of two names that read alike, the longer pseudonym and
the mark of a flat catalogue item are each a keyed digest of a kind of its
own, so none of them shares digits with a pseudonym.

Nothing here logs a name or a value, masked or not: only counts.
"""

import dataclasses
import logging
import re
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.masking.classification import Classification, load_classification
from ardoq_sync.masking.departed import DepartedNames, Entry
from ardoq_sync.masking.names import (
    NamesInText,
    Shaped,
    base_names,
    estate_domains,
    is_public_word,
)
from ardoq_sync.masking.policy import EnvironmentMasking
from ardoq_sync.masking.pseudonyms import (
    KIND_ID,
    KIND_NAME,
    KIND_PLAIN,
    KIND_TEXT,
    KIND_UNCLASSIFIED,
    LIST_SUFFIX,
    NAME_DIGITS,
    NAME_PREFIX,
    Pseudonymizer,
    split_values,
)
from ardoq_sync.models import (
    MAX_QUALIFIED_NAME_LENGTH,
    NAME_DIGEST_HEX,
    ResourceNode,
    source_qualified_names,
)
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.calm_identity import Rename, RenamePlan, holders_by_name, settle
from ardoq_sync.sync.client import HELD_NAME, ArdoqClient, node_owner, owner_of, provenance_of
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkReconciliation, LinkTarget
from ardoq_sync.sync.masked_departed import LeftNames, strings_of
from ardoq_sync.sync.tree_references import TreeReferences
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

# What a flat catalogue upsert writes as its description (sync/catalog_ops.py).
FLAT_PREFIX = "Synced from "
_FLAT_TYPE = ". Type:"
BATCH_ID_PREFIX = "m-"
_BATCH_ID_KIND = "batch"
# The longer form of a pseudonym another name of the tree shares.
QUALIFIED_DIGITS = NAME_DIGITS * 2
_PSEUDONYM = re.compile(
    rf"^{re.escape(NAME_PREFIX)}(?:[0-9a-f]{{{QUALIFIED_DIGITS}}}|[0-9a-f]{{{NAME_DIGITS}}})$"
)
# The mark a masked component whose name is kept as text ends its description
# with, above its provenance line.
TREE_MARK_LABEL = "Masking mark: "
TREE_MARK = re.compile(
    rf"(?:^|\n){TREE_MARK_LABEL}({re.escape(NAME_PREFIX)}[0-9a-f]{{{QUALIFIED_DIGITS}}})(?=\n|$)"
)
# The provenance line the mapper ends a model-tree component's description with.
PROVENANCE_LINE = re.compile(r"(?:^|\n)Source: [^|\n]+? \| Type:[^\n]*")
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
_FLAT_MARK = re.compile(rf" \(({re.escape(NAME_PREFIX)}[0-9a-f]{{{QUALIFIED_DIGITS}}})\)$")
_NO_NAMES = NamesInText({})
# What ``models.with_digest`` ends a name it tells apart from a namesake
# with: a digest of the node's ID under no key, which a guessed ID could be
# tested against.
_ID_DIGEST = re.compile(rf" \[([0-9a-f]{{{NAME_DIGEST_HEX}}})\]$")
_ID_DIGEST_KIND = "node"
# The most texts whose shapes are kept while one tree is pushed.
_MAX_SHAPES = 50_000

Component = Dict[str, Any]
# Whether a component is the sync's own to rename or delete for one name.
Owns = Callable[[Component], bool]


@dataclasses.dataclass(frozen=True)
class _Form:
    """One name as this environment is to hold it now, the other form it may
    still be held under, and who owns the component of that name."""

    desired: str
    other: str
    owns: Owns
    # The mark a component of this name carries when it was pushed masked
    # under a name that depends on its tree; None for a name that does not.
    mark: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class _Tree:
    """What a push knows of the tree it sends: the names that are pseudonyms,
    which are replaced inside the names kept as text, and every masked name,
    which is replaced inside descriptions and text fields."""

    within_names: NamesInText
    within_text: NamesInText
    # The names on record that the tree no longer holds (``DepartedNames``).
    departed: Mapping[str, Entry] = dataclasses.field(default_factory=lambda: dict[str, Entry]())


def tree_mark(description: object) -> Optional[str]:
    """The mark a masked model-tree component carries, or None."""
    found = TREE_MARK.findall(description) if isinstance(description, str) else []
    return str(found[-1]) if found else None


def by_mark(components: Sequence[Component]) -> Dict[str, List[Component]]:
    marked: Dict[str, List[Component]] = {}
    for component in components:
        mark = tree_mark(component.get("description"))
        if mark is not None and isinstance(component.get("name"), str):
            marked.setdefault(mark, []).append(component)
    return marked


_NO_TREE = _Tree(_NO_NAMES, _NO_NAMES)


def _flat_source(description: object) -> Optional[str]:
    """The source a flat catalogue component was upserted by, or None."""
    if not isinstance(description, str) or not description.startswith(FLAT_PREFIX):
        return None
    source, found, _ = description[len(FLAT_PREFIX) :].partition(_FLAT_TYPE)
    return source if found and source else None


# The kinds of field whose values are names free text may repeat, each with
# the kind one value of it has.
_NAME_KINDS: Mapping[str, str] = {
    KIND_NAME: KIND_NAME,
    f"{KIND_NAME}{LIST_SUFFIX}": KIND_NAME,
    KIND_ID: KIND_ID,
    f"{KIND_ID}{LIST_SUFFIX}": KIND_ID,
}
# A name the tree does not mask, or one a connector wrote with a bracketed
# part, is looked for in text without that part only where what is left is
# this long and is no vendor's word: it is not the name of a component.
_MIN_NAME_LENGTH = 3


def _name_values(value: Any, pseudonyms: Pseudonymizer) -> List[str]:
    """The names one field holds: its text, split where it lists several. A
    value of any length is one: it is masked in its field, so it is masked
    wherever its tree's text repeats it. A value the scrub of free text finds
    by its shape is not: replaced there by it too, it would be shown under
    two pseudonyms, one of them the other's."""
    if isinstance(value, str):
        return [part for part in split_values(value) if not pseudonyms.found_by_shape(part)]
    if is_json_array(value):
        return [name for item in value for name in _name_values(item, pseudonyms)]
    return []


def _looked_for(base: str) -> bool:
    """Whether a part of a name that is not itself a component's name is
    looked for in text."""
    return len(base) >= _MIN_NAME_LENGTH and not is_public_word(base)


def _own_names(node: ResourceNode, by_id: Mapping[str, ResourceNode]) -> List[str]:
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


def _matched_name(operation: Mapping[str, Any]) -> Optional[str]:
    """The name a component operation finds its component by, or None for one
    that names it by ``_id`` and for a reference."""
    if operation.get("type") != "component":
        return None
    match: object = operation.get("match")
    where: object = match.get("where") if is_json_object(match) else None
    name: object = where.get("name") if is_json_object(where) else None
    return name if isinstance(name, str) and name else None


class MaskedEnvironmentClient:
    """One Ardoq environment that is neither UAT nor production, as the fan-out
    pushes to it: masked, or for as long as its switch is on, unmasked."""

    def __init__(
        self,
        client: ArdoqClient,
        masking: EnvironmentMasking,
        label: str,
        classification: Optional[Classification] = None,
        departed: Optional[DepartedNames] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.MaskedEnvironmentClient")
        self._audit = AuditLogger("MaskedEnvironmentClient")
        self._client = client
        self._masking = masking
        self._label = label
        self._classification = classification or load_classification()
        # The record of the names of the trees, shared by the environments
        # of the deployment that may be masked.
        self._left_names = LeftNames(
            departed if departed is not None else DepartedNames(),
            masking.pseudonymizer,
            label,
            self._log,
            self._audit,
        )
        self._field_kinds: Optional[Tuple[Mapping[str, str], Dict[str, str]]] = None
        # Workspace -> pseudonym -> the name the run's model gives its component.
        self._modelled: Dict[str, Dict[str, str]] = {}
        # Workspace -> the names of its trees that share a pseudonym with another.
        self._colliding: Dict[str, Set[str]] = {}
        # Workspace -> name -> the name this run pushed its node under.
        self._pushed: Dict[str, Dict[str, str]] = {}
        # Workspace -> what ``read_ahead`` read of it, for the one push that
        # follows.
        self._read_ahead: Dict[str, List[Component]] = {}
        # Text -> what it holds that has a shape, while one tree is pushed.
        self._shapes: Dict[Tuple[str, FrozenSet[str], bool], Shaped] = {}

    @property
    def masked(self) -> bool:
        return self._masking.masked

    @property
    def host(self) -> str:
        return self._client.host

    def close(self) -> None:
        self._client.close()

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        """The environment's components as it holds them: nothing is unmasked."""
        return self._client.fetch_components(workspace_id)

    # --- Reading -------------------------------------------------------------

    def _kind(self, node: ResourceNode) -> str:
        return self._classification.name_kind(node.source, node.resource_type)

    def _model_names(
        self, workspace_id: str, nodes: Sequence[ResourceNode], tree: _Tree
    ) -> Dict[str, str]:
        """Pseudonym -> name, for every name the run can push one of ``nodes``
        under: its own, and the two it takes when a component that is not its
        source's holds that one."""
        names: Dict[str, str] = {}
        colliding = self._colliding.get(workspace_id, set())
        for node in nodes:
            kind = self._kind(node)
            for name in (node.name, *source_qualified_names(node)):
                masked = (
                    self._qualified_name(kind, name, tree.within_names)
                    if node.name in colliding
                    else self._masked_name(kind, name, tree.within_names)
                )
                if masked != name:
                    names.setdefault(masked, name)
        return names

    def _model_marks(self, nodes: Sequence[ResourceNode]) -> Dict[str, str]:
        """Mark -> name, for every name the run can push a node whose name is
        kept under: such a component is found by its mark whatever it is held
        as."""
        marks: Dict[str, str] = {}
        for node in nodes:
            if self._kind(node) in KEPT:
                for name in (node.name, *source_qualified_names(node)):
                    marks.setdefault(self._mark(name), name)
        return marks

    def _collisions(
        self, workspace_id: str, nodes: Sequence[ResourceNode], within: NamesInText
    ) -> Set[str]:
        """The names of ``nodes`` that share their pseudonym with another name
        of them, kept for the workspace; logged and audited by their count."""
        by_masked: Dict[str, Set[str]] = {}
        for node in nodes:
            masked = self._masked_name(self._kind(node), node.name, within)
            if masked != node.name:
                by_masked.setdefault(masked, set()).add(node.name)
        found = {name for names in by_masked.values() if len(names) > 1 for name in names}
        known = self._colliding.setdefault(workspace_id, set())
        if found - known:
            self._log.warning(
                "Workspace '%s' in %s: %d name(s) share a pseudonym with another name of "
                "their tree and are pushed under a longer one.",
                sanitize_for_log(workspace_id, 64),
                self._label,
                len(found),
            )
            self._audit.log(
                "ardoq.masking.qualified",
                environment=self._label,
                workspace_id=workspace_id,
                count=len(found),
            )
        known.update(found)
        return known

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]:
        """The environment's components, each one that holds the pseudonym of a
        name of ``nodes``, or carries its mark, under that name, and with the
        name it is held under as ``HELD_NAME``: what a run compares its model
        with. An orphan mark made under that name is the component's. The
        rest keep the name they are held under. It reads the same whether the
        environment is masked now or is being renamed back."""
        components = self._client.fetch_components(workspace_id)
        tree = self._tree(nodes, workspace_id, components)
        names = self._model_names(workspace_id, nodes, tree)
        marks = self._model_marks(nodes)
        if marks:
            for component in components:
                held = component.get("name")
                if not isinstance(held, str) or held in names:
                    continue
                modelled = marks.get(tree_mark(component.get("description")) or "")
                if modelled is not None and modelled != held:
                    names[held] = modelled
        self._modelled[workspace_id] = names
        if not names:
            return components
        return [
            {**component, "name": names[component["name"]], HELD_NAME: component["name"]}
            if isinstance(component.get("name"), str) and component["name"] in names
            else component
            for component in components
        ]

    def read_ahead(self, workspace_id: str, nodes: Sequence[ResourceNode]) -> None:
        """Reads the workspace before any environment is pushed ``nodes``, and
        puts on record the names of the components this masked environment
        holds unmasked and the model no longer names, so that every masked
        environment of the deployment masks them (``DepartedNames``): they
        left before any run could write them down, and only an environment
        says they were names. The read is kept for the push of the same tree
        that follows, and for no other: one left from before is dropped
        first. Nothing while the environment is unmasked."""
        self._read_ahead.pop(workspace_id, None)
        if self.masked and nodes:
            components = self._client.fetch_components(workspace_id)
            self._note_unmasked(nodes, components, workspace_id)
            # Nothing is pushed to this environment between this read and the
            # push of the same tree, which is spared a read of its own.
            self._read_ahead[workspace_id] = components

    # --- Names ---------------------------------------------------------------

    def _masked_name(
        self, kind: str, name: str, within: NamesInText = _NO_NAMES, identity: bool = True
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
            shown = self._keyed(self._text(name, within, identity))
            if kind == KIND_PLAIN or len(shown) <= MAX_QUALIFIED_NAME_LENGTH:
                return shown
            # A pseudonym is longer than most names it stands for.
        return self._masking.pseudonymizer.name(name)

    def _text(self, text: str, names: NamesInText, identity: bool = False) -> str:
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
            shaped = self._masking.pseudonymizer.shaped(text, domains, identity)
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
        digest = self._masking.pseudonymizer.digest(_ID_DIGEST_KIND, found.group(1))
        return f"{name[: found.start(1)]}{digest[:NAME_DIGEST_HEX]}]"

    def _longer(self, name: str) -> str:
        """The longer pseudonym of a name masked whole whose pseudonym another
        name of its tree has."""
        digest = self._masking.pseudonymizer.digest(_LONGER_KIND, name)
        return f"{NAME_PREFIX}{digest[:QUALIFIED_DIGITS]}"

    def _qualified_name(
        self, kind: str, name: str, within: NamesInText = _NO_NAMES, identity: bool = True
    ) -> str:
        """The form ``name`` is pushed under where another name of its tree has
        its pseudonym: worked out from the name alone, as the pseudonym is. A
        name kept as it is keeps it where it holds no other name."""
        if kind not in KEPT:
            return self._longer(name)
        shown = self._masked_name(kind, name, within, identity)
        if kind == KIND_PLAIN and shown == name:
            return name
        digest = self._masking.pseudonymizer.digest(_QUALIFIER_KIND, name)
        return f"{shown} ~{digest[:TEXT_QUALIFIER_DIGITS]}"

    def _node_name(
        self, node: ResourceNode, workspace_id: str, within: NamesInText, identity: bool = True
    ) -> str:
        kind = self._kind(node)
        if node.name in self._colliding.get(workspace_id, ()):
            return self._qualified_name(kind, node.name, within, identity)
        return self._masked_name(kind, node.name, within, identity)

    def _mark(self, name: str, kind: str = _TREE_MARK_KIND) -> str:
        """What a masked component says of the name it stands for, in its
        description: enough of a digest under the deployment's key to tell two
        names apart, and nothing a reader can turn back into the name or
        match with a pseudonym. A model-tree component and a flat catalogue
        one each carry a mark of their own kind."""
        digest = self._masking.pseudonymizer.digest(kind, name)
        return f"{NAME_PREFIX}{digest[:QUALIFIED_DIGITS]}"

    def _flat_mark(self, name: str) -> str:
        return self._mark(name, _FLAT_MARK_KIND)

    def _tree(
        self,
        nodes: Sequence[ResourceNode],
        workspace_id: str,
        components: Optional[Sequence[Component]] = None,
    ) -> _Tree:
        """The names of ``nodes`` and what each is shown as. First the names
        that are pseudonyms: those of the nodes whose names are masked whole
        and what each was before the sync told it apart from a namesake, of
        any length and whatever word they are, and the names their fields
        hold (a group a field lists by name is named by other text too). They
        are replaced inside the names kept as text. Then every masked name,
        which is replaced inside descriptions and text fields.

        Where ``components`` are given the whole tree is being compared or
        pushed, and a masked environment adds the names that left it: the
        names of the tree are written down (``LeftNames``), and each run of
        words of the tree's kept names and descriptions whose digest is that
        of a name on record the tree no longer holds is a name too. The text
        of its fields is read where it is sent (``_with_left``). An
        environment unmasked by its switch has the names written down too,
        and reads nothing for them."""
        pseudonyms = self._masking.pseudonymizer
        names: Dict[str, str] = {}
        by_source: Dict[str, Dict[str, str]] = {}
        for node in nodes:
            for attribute, value in node.extra_fields.items():
                single = _NAME_KINDS.get(self._classification.attribute_kind(attribute))
                if single is None:
                    continue
                for held in _name_values(value, pseudonyms):
                    shown_as = names.setdefault(held, str(pseudonyms.value(single, held)))
                    by_source.setdefault(node.source, {})[held] = shown_as
        whole = [node for node in nodes if self._kind(node) not in KEPT]
        self._collisions(workspace_id, whole, _NO_NAMES)
        by_id = {node.id: node for node in nodes}
        for node in whole:
            mine = by_source.setdefault(node.source, {})
            mine[node.name] = names[node.name] = self._node_name(node, workspace_id, _NO_NAMES)
            own = _own_names(node, by_id)
            for base in own:
                mine[base] = names.setdefault(base, pseudonyms.name(base))
            for base in base_names(node.name):
                if base not in own and _looked_for(base):
                    mine[base] = names.setdefault(base, pseudonyms.name(base))
        departed: Dict[str, Entry] = {}
        sources = {node.source for node in nodes}
        if components is not None and self.masked and nodes:
            seen = components
            departed = self._left_names.write_down(
                workspace_id,
                sources,
                by_source,
                lambda: self._note_unmasked(nodes, seen, workspace_id),
                lambda: self._room_texts(nodes),
            )
            texts = [text for node in nodes for text in self._texts(node)]
            found = self._left_names.in_text(workspace_id, sources, texts, departed)
            for name, masked in found.items():
                names.setdefault(name, masked)
        elif components is not None and nodes and not self._masking.reverting:
            self._left_names.keep(workspace_id, sources, by_source, lambda: self._room_texts(nodes))
        domains = estate_domains(names)
        within = NamesInText(names, domains)
        self._collisions(workspace_id, nodes, within)
        # Text shows a kept name as it shows any text: an identifier in it by
        # its last four characters, not by the pseudonym that tells the
        # component apart.
        in_text = NamesInText(self._in_text(names), domains)
        shown = dict(names)
        for node in nodes:
            kind = self._kind(node)
            if kind not in KEPT:
                continue
            masked = self._node_name(node, workspace_id, in_text, identity=False)
            if masked == node.name:
                continue
            shown[node.name] = masked
            for base in base_names(node.name):
                shown.setdefault(base, self._masked_name(kind, base, in_text, identity=False))
        return _Tree(within, NamesInText(self._in_text(shown), domains), departed)

    def _note_unmasked(
        self, nodes: Sequence[ResourceNode], components: Sequence[Component], workspace_id: str
    ) -> None:
        """Puts on record the names of the components of the tree's sources
        that the model no longer names and that were pushed unmasked, where
        their kind is masked: a name that is kept, a region's, is no name to
        hide."""
        for component, kind, masked in self._unmasked_orphans(nodes, components, ()):
            provenance = provenance_of(component.get("description"))
            if kind not in KEPT and provenance is not None:
                self._left_names.note(
                    workspace_id,
                    provenance[0],
                    str(component["name"]),
                    masked,
                    lambda: self._room_texts(nodes),
                )

    def _texts(self, node: ResourceNode) -> List[str]:
        """What of ``node`` a masked environment shows as text with the names
        of its tree in it, before its fields are mapped: its name where it is
        kept, and its description."""
        texts = [node.name] if self._kind(node) in KEPT else []
        if node.description:
            texts.append(node.description)
        return texts

    @staticmethod
    def _room_texts(nodes: Sequence[ResourceNode]) -> List[str]:
        """Every text the nodes of the tree hold, in any attribute and at any
        depth: what the mapper makes the fields that are sent from. Read only
        where the record is full, so that no name the push would mask is
        dropped to make room for it."""
        return [
            text
            for node in nodes
            for attribute in dataclasses.fields(node)
            for text in strings_of(getattr(node, attribute.name))
        ]

    def _in_text(self, names: Mapping[str, str]) -> Dict[str, str]:
        """The names of ``names`` that text shows by their pseudonym: a UUID
        or an AWS account that is a component's name is shown in text as any
        other is, by its last four characters, and keeps its pseudonym in the
        names it tells apart."""
        pseudonyms = self._masking.pseudonymizer
        return {name: shown for name, shown in names.items() if not pseudonyms.shown_in_part(name)}

    def _with_left(
        self,
        operations: Sequence[Mapping[str, Any]],
        nodes: Sequence[ResourceNode],
        tree: _Tree,
    ) -> NamesInText:
        """The names replaced in the text fields of ``operations``: those of
        the tree, and the names that left it which those fields still hold.
        The fields are read as they are about to be sent, whatever the mapper
        made them from, so none it sends is left unread."""
        if not tree.departed:
            return tree.within_text
        kinds = self._kinds()
        texts: List[str] = []
        for operation in operations:
            data: object = operation.get("data")
            fields: object = data.get("customFields") if is_json_object(data) else None
            for name, value in fields.items() if is_json_object(fields) else ():
                if kinds.get(name, KIND_UNCLASSIFIED) == KIND_TEXT:
                    texts.extend(strings_of(value))
        found = self._left_names.in_fields({node.source for node in nodes}, texts, tree.departed)
        return tree.within_text.and_names(self._in_text(found)) if found else tree.within_text

    def _marked(self, description: str, node: ResourceNode) -> str:
        """``description`` ending with the mark of ``node``'s name, where the
        name is kept, as it is or as text."""
        if self._kind(node) not in KEPT:
            return description
        mark = f"{TREE_MARK_LABEL}{self._mark(node.name)}"
        return f"{description}\n\n{mark}" if description else mark

    def _shown(self, node: ResourceNode, workspace_id: str, tree: _Tree) -> ResourceNode:
        """``node`` as this environment holds it now, among the nodes ``tree``
        was read from; a copy when it differs."""
        if not self.masked:
            return node
        text = self._text(node.description, tree.within_text)
        return dataclasses.replace(
            node,
            name=self._node_name(node, workspace_id, tree.within_names),
            description=self._marked(text, node),
        )

    def _shown_alone(
        self,
        node: ResourceNode,
        workspace_id: str,
        marked: Callable[[], Mapping[str, Sequence[Component]]],
    ) -> ResourceNode:
        """``node`` as this environment holds it now, where its tree is not at
        hand (a link names two nodes of two workspaces): under the name this
        run pushed it as, or the one the component that carries its mark is
        held under, or the one it has by itself."""
        if not self.masked:
            return node
        tree = self._tree([node], workspace_id)
        shown = self._shown(node, workspace_id, tree)
        name = self._pushed.get(workspace_id, {}).get(node.name)
        if name is None and self._kind(node) in KEPT:
            owner = node_owner(node.source, node.resource_type)
            held = [
                component["name"]
                for component in marked().get(self._mark(node.name), ())
                if owner_of(component.get("description")) == owner
            ]
            name = held[0] if len(held) == 1 else None
        return shown if name is None else dataclasses.replace(shown, name=name)

    def stored_names(self, names: Sequence[str], workspace_id: Optional[str] = None) -> List[str]:
        """Every name a component the model calls one of ``names`` can be held
        under here: the name, both masked forms of it, the longer form of
        each, which it has where another name shares its pseudonym, and, in
        ``workspace_id``, the name this run pushed it as and the name of each
        component that carries its mark."""
        return sorted(set[str]().union(*self.stored_forms(names, workspace_id).values()))

    def stored_forms(
        self, names: Sequence[str], workspace_id: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        """By each of ``names``, the names ``stored_names`` gives for it alone."""
        pseudonyms = self._masking.pseudonymizer
        forms: Dict[str, Set[str]] = {}
        for name in names:
            held = forms.setdefault(name, set())
            held.update((name, pseudonyms.text(name, identity=True), pseudonyms.name(name)))
            held.update(self._masked_name(kind, name) for kind in KEPT)
            held.update(self._qualified_name(kind, name) for kind in (KIND_NAME, *KEPT))
        if workspace_id is not None and names:
            pushed = self._pushed.get(workspace_id, {})
            marked = by_mark(self._client.fetch_components(workspace_id))
            for name in names:
                forms[name].update([pushed[name]] if name in pushed else [])
                forms[name].update(c["name"] for c in marked.get(self._mark(name), ()))
        return forms

    # --- Switching -----------------------------------------------------------

    def _node_forms(
        self, nodes: Sequence[ResourceNode], workspace_id: str, tree: _Tree
    ) -> List[_Form]:
        forms: List[_Form] = []
        for node in nodes:
            kind = self._kind(node)
            masked = self._node_name(node, workspace_id, tree.within_names)
            mark = self._mark(node.name) if kind in KEPT else None
            if masked == node.name and mark is None:
                continue
            owner = node_owner(node.source, node.resource_type)

            def owns(component: Component, owner: str = owner) -> bool:
                return owner_of(component.get("description")) == owner

            if self.masked:
                forms.append(_Form(masked, node.name, owns, mark))
                continue
            # Renamed back from whichever form it was pushed under.
            held = {
                masked,
                self._masked_name(kind, node.name, tree.within_names),
                self._masked_name(kind, node.name),
                self._qualified_name(kind, node.name),
            }
            forms.extend(_Form(node.name, other, owns, mark) for other in sorted(held))
        return forms

    def _masked_whole(self, component: Component, masked: str, tree: _Tree) -> Dict[str, Any]:
        """What makes a component the model no longer names, left as it was
        pushed unmasked, a masked one: its description without what
        identifies, its name's mark, and the fields the registry maps, each by
        its kind. A field somebody added is not the sync's and is left."""
        name = str(component["name"])
        description = component.get("description")
        text = description if isinstance(description, str) else ""
        lines = list(PROVENANCE_LINE.finditer(text))
        last = lines[-1] if lines else None
        body = text[: last.start()].rstrip("\n") if last is not None else text
        tail = text[last.start() :].lstrip("\n") if last is not None else ""
        kinds = self._kinds()
        custom: object = component.get("customFields")
        held = (
            {key: value for key, value in custom.items() if key in kinds}
            if is_json_object(custom)
            else {}
        )
        # Its own name first, then the names of the tree, then the names that
        # left which only its own text still holds.
        first = {name: masked}
        if tree.departed:
            texts = [body, *(text for value in held.values() for text in strings_of(value))]
            for run, shown_as in self._left_names.runs_in(texts, tree.departed).items():
                first.setdefault(run, shown_as)
        within = tree.within_text.with_names(self._in_text(first))
        shown = self._text(body, within)
        mark = f"{TREE_MARK_LABEL}{self._mark(name)}"
        data: Dict[str, Any] = {
            "description": "\n\n".join(part for part in (shown, mark, tail) if part)
        }
        if held:
            changed = self._masked_fields(held, within)
            fields = {key: value for key, value in changed.items() if value != held[key]}
            if fields:
                data["customFields"] = fields
        return {
            "op": "update",
            "type": "component",
            "match": {"type": "component", "where": {"_id": str(component["_id"])}},
            "data": data,
        }

    def _left_unmasked(
        self,
        nodes: Sequence[ResourceNode],
        components: Sequence[Component],
        workspace_id: str,
        tree: _Tree,
    ) -> Tuple[List[Rename], List[Dict[str, Any]]]:
        """What masks the components of the tree's sources the model no longer
        names and that were pushed unmasked: the rename of each to its masked
        name, by the source and type of its provenance line, and the update
        that masks its description and fields. A component whose name is a
        pseudonym, or that carries a mark, was pushed masked. A name its kind
        keeps is masked whole: the names it may hold are of components that
        left the tree with it, which the run cannot find inside it. None
        while the environment is unmasked."""
        shown = [self._node_name(node, workspace_id, tree.within_names) for node in nodes]
        renames: List[Rename] = []
        updates: List[Dict[str, Any]] = []
        for component, _, masked in self._unmasked_orphans(nodes, components, shown):
            name = str(component["name"])
            if masked != name:
                renames.append(Rename(str(component["_id"]), name, masked, personal=True))
            updates.append(self._masked_whole(component, masked, tree))
        return renames, updates

    def _unmasked_orphans(
        self,
        nodes: Sequence[ResourceNode],
        components: Sequence[Component],
        shown: Sequence[str],
    ) -> List[Tuple[Component, str, str]]:
        """The components of the tree's sources that the model no longer
        names and that were pushed unmasked, each with the kind of its name
        and the pseudonym it is renamed to. ``shown`` are the names the
        nodes are pushed under. None while the environment is unmasked."""
        if not self.masked:
            return []
        holders = holders_by_name(components)
        owners = {node_owner(node.source, node.resource_type) for node in nodes}
        named = {node.name for node in nodes} | set(shown)
        marks = {self._mark(node.name) for node in nodes}
        found: List[Tuple[Component, str, str]] = []
        for component in components:
            name, component_id = component.get("name"), component.get("_id")
            description = component.get("description")
            provenance = provenance_of(description)
            if not isinstance(name, str) or not component_id or name in named:
                continue
            if provenance is None or node_owner(*provenance) not in owners:
                continue
            kind = self._classification.name_kind(*provenance)
            held = tree_mark(description)
            if held is not None or (kind not in KEPT and _PSEUDONYM.fullmatch(name)):
                continue
            if self._mark(name) in marks:
                continue
            masked = self._masking.pseudonymizer.name(name)
            if holders.get(masked) and kind in KEPT:
                masked = self._longer(name)
            if holders.get(masked):
                continue
            found.append((component, kind, masked))
        return found

    @staticmethod
    def _held(
        form: _Form,
        holders: Mapping[str, Sequence[Component]],
        marked: Mapping[str, Sequence[Component]],
    ) -> List[Component]:
        """The components of ``form``'s owner held under its other name, or,
        where none is, carrying its mark under another name than the desired."""
        held: List[Component] = []
        if form.other != form.desired:
            held = [c for c in holders.get(form.other, ()) if c.get("_id") and form.owns(c)]
        if not held and form.mark is not None:
            held = [
                c
                for c in marked.get(form.mark, ())
                if c.get("_id") and c.get("name") != form.desired and form.owns(c)
            ]
        return held

    def _converge(
        self,
        workspace_id: str,
        forms: Sequence[_Form],
        nodes: Sequence[ResourceNode] = (),
        tree: _Tree = _NO_TREE,
        read: Optional[Sequence[Component]] = None,
    ) -> List[_Form]:
        """Renames in place each component held under the other form of its name,
        or under any other name with its mark, and masks each one of ``nodes``'
        sources left as it was pushed unmasked in a masked environment; returns
        the forms held under both, for the push to settle."""
        if not forms and not (nodes and self.masked):
            return []
        components = read if read is not None else self._client.fetch_components(workspace_id)
        holders = holders_by_name(components)
        marked = by_mark(components)
        renames, updates = self._left_unmasked(nodes, components, workspace_id, tree)
        twins: List[_Form] = []
        seen: Set[Tuple[str, Optional[str]]] = set()
        renamed: Set[str] = set()
        for form in forms:
            if (form.other, form.mark) in seen:
                continue
            seen.add((form.other, form.mark))
            held = self._held(form, holders, marked)
            if len(held) != 1 or str(held[0]["_id"]) in renamed:
                continue
            if holders.get(form.desired):
                twins.append(form)
                continue
            renamed.add(str(held[0]["_id"]))
            renames.append(
                Rename(str(held[0]["_id"]), str(held[0]["name"]), form.desired, personal=True)
            )
        renames = settle(renames, holders)
        if renames:
            for batch in RenamePlan(renames=renames).operation_batches():
                self._client.push_batch(batch, workspace_id=workspace_id, atomic=True)
            self._log.info(
                "Workspace '%s' in %s: renamed %d component(s) in place to their %s names.",
                sanitize_for_log(workspace_id, 64),
                self._label,
                len(renames),
                self._masking.state,
            )
            self._audit.log(
                "ardoq.masking.renamed",
                environment=self._label,
                workspace_id=workspace_id,
                state=self._masking.state,
                count=len(renames),
            )
        if updates:
            self._client.push_batch(updates, workspace_id=workspace_id)
            self._log.info(
                "Workspace '%s' in %s: masked %d component(s) the model no longer names.",
                sanitize_for_log(workspace_id, 64),
                self._label,
                len(updates),
            )
        return twins

    def _remove_twins(self, workspace_id: str, twins: Sequence[_Form]) -> None:
        """Deletes the component left under the other form of a name once the
        push has updated the right one, where it holds no component."""
        components = self._client.fetch_components(workspace_id)
        holders = holders_by_name(components)
        marked = by_mark(components)
        parents = {str(c.get("parent")) for c in components if c.get("parent")}
        operations: List[Dict[str, Any]] = []
        for form in twins:
            held = self._held(form, holders, marked)
            if len(held) != 1 or not holders.get(form.desired):
                continue
            component_id = str(held[0]["_id"])
            if component_id in parents:
                continue
            operations.append(
                {
                    "op": "delete",
                    "type": "component",
                    "match": {"type": "component", "where": {"_id": component_id}},
                }
            )
        if operations:
            self._client.push_batch(operations, workspace_id, deletion_reason="orphan")
            self._log.info(
                "Workspace '%s' in %s: deleted %d component(s) held under both forms of "
                "their name.",
                sanitize_for_log(workspace_id, 64),
                self._label,
                len(operations),
            )

    # --- Operations ----------------------------------------------------------

    def _kinds(self) -> Dict[str, str]:
        """The kind of each Ardoq field, for the registry in force."""
        registry = self._client.settings.attribute_registry
        if self._field_kinds is None or self._field_kinds[0] is not registry:
            self._field_kinds = (registry, self._classification.field_kinds(registry))
        return self._field_kinds[1]

    def _masked_fields(
        self, fields: Mapping[str, Any], names: NamesInText = _NO_NAMES
    ) -> Dict[str, Any]:
        """Each field by its kind; free text first loses the names of its tree."""
        kinds = self._kinds()
        pseudonyms = self._masking.pseudonymizer
        masked: Dict[str, Any] = {}
        for name, value in fields.items():
            kind = kinds.get(name, KIND_UNCLASSIFIED)
            if kind == KIND_TEXT:
                masked[name] = self._text_value(value, names)
            else:
                masked[name] = pseudonyms.value(kind, value)
        return masked

    def _text_value(self, value: Any, names: NamesInText) -> Any:
        """Free text, or a list or a mapping of it, as a masked environment
        holds it; a mapping keeps its keys."""
        if isinstance(value, str):
            return self._text(value, names)
        if is_json_array(value):
            return [self._text_value(item, names) for item in value]
        if is_json_object(value):
            return {key: self._text_value(item, names) for key, item in value.items()}
        return self._masking.pseudonymizer.value(KIND_TEXT, value)

    def _batch_id(self, value: Any) -> Any:
        if not isinstance(value, str) or not value:
            return value
        digest = self._masking.pseudonymizer.digest(_BATCH_ID_KIND, value)
        return f"{BATCH_ID_PREFIX}{digest[:32]}"

    def _masked_tree_operation(
        self, operation: Dict[str, Any], names: NamesInText = _NO_NAMES
    ) -> Dict[str, Any]:
        """One operation of a tree with its fields masked and every identifier of
        the batch, which is a node's ID, replaced by a digest. The names and
        descriptions were masked on the nodes."""
        masked = dict(operation)
        if "batchId" in masked:
            masked["batchId"] = self._batch_id(masked["batchId"])
        data: object = operation.get("data")
        if is_json_object(data):
            changed = dict(data)
            ends = ("source", "target") if operation.get("type") == "reference" else ("parent",)
            for end in ends:
                if end in changed:
                    changed[end] = self._batch_id(changed[end])
            fields: object = changed.get("customFields")
            if is_json_object(fields):
                changed["customFields"] = self._masked_fields(fields, names)
            masked["data"] = changed
        match: object = operation.get("match")
        where: object = match.get("where") if is_json_object(match) else None
        if operation.get("type") == "reference" and is_json_object(match) and is_json_object(where):
            masked["match"] = {
                **match,
                "where": {
                    key: self._batch_id(value) if key in ("source", "target") else value
                    for key, value in where.items()
                },
            }
        return masked

    def push_qualified_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None:
        """``ArdoqClient.push_qualified_tree`` for this environment: the nodes as
        it holds them now, after the components still under the other form of
        their name were renamed. ``nodes`` is read and never changed."""
        components = self._read_ahead.pop(workspace_id, None)
        if not nodes:
            return
        if components is None:
            components = self._client.fetch_components(workspace_id)
        tree = self._tree(nodes, workspace_id, components)
        twins = self._converge(
            workspace_id, self._node_forms(nodes, workspace_id, tree), nodes, tree, components
        )
        shown = [self._shown(node, workspace_id, tree) for node in nodes]
        if self.masked:
            self._pushed.setdefault(workspace_id, {}).update(
                (node.name, held.name) for node, held in zip(nodes, shown, strict=True)
            )
        operations = self._client.tree_operations(shown, workspace_id)
        if self.masked:
            within = self._with_left(operations, nodes, tree)
            operations = [self._masked_tree_operation(op, within) for op in operations]
        self._shapes.clear()
        self._left_names.forget(workspace_id)
        if operations:
            self._client.push_batch(operations, workspace_id=workspace_id)
        if twins:
            self._remove_twins(workspace_id, twins)

    def _operation_workspace(
        self, operation: Mapping[str, Any], workspace_id: Optional[str]
    ) -> Optional[str]:
        for part in ("data", "match"):
            holder: object = operation.get(part)
            if part == "match" and is_json_object(holder):
                holder = holder.get("where")
            workspace: object = holder.get("rootWorkspace") if is_json_object(holder) else None
            if isinstance(workspace, str) and workspace:
                return workspace
        return workspace_id

    def _flat_kind(self, source: Optional[str]) -> str:
        if source is None:
            return self._classification.name_default
        return self._classification.name_kind(source, "")

    def _flat_held(self, workspace: str) -> Dict[str, Optional[str]]:
        """The flat catalogue components of a workspace: name -> the mark its
        description carries, None for one that carries none."""
        held: Dict[str, Optional[str]] = {}
        for component in self._client.fetch_components(workspace):
            name, description = component.get("name"), component.get("description")
            if (
                isinstance(name, str)
                and isinstance(description, str)
                and description.startswith(FLAT_PREFIX)
            ):
                found = _FLAT_MARK.search(description)
                held[name] = found.group(1) if found else None
        return held

    def _flat_forms(
        self, name: str, source: Optional[str], held: Dict[str, Optional[str]]
    ) -> Tuple[List[_Form], bool]:
        """The name a flat catalogue item is held under here, first, with each
        other form a component of it may still be held under; and whether it
        was given the longer form because another name holds its pseudonym.

        A flat push holds only the items that changed, so the names of a
        catalogue cannot be compared with each other as a tree's are. The
        environment is asked instead: the component that holds the pseudonym
        says, by its mark, whether it stands for this name. The first name to
        take a pseudonym keeps it; a later one is pushed under the longer
        form, in this run and in every later one. ``held`` is told what this
        item takes, so two names of one push are told apart the same way."""
        kind = self._flat_kind(source)
        short = self._masked_name(kind, name)
        prefix = f"{FLAT_PREFIX}{source}{_FLAT_TYPE}" if source is not None else FLAT_PREFIX

        def owns(component: Component) -> bool:
            description = component.get("description")
            return isinstance(description, str) and description.startswith(prefix)

        if short == name:
            return [_Form(name, name, owns)], False
        mark, long = self._flat_mark(name), self._qualified_name(kind, name)
        anothers = held.get(short) not in (None, mark)
        if not self.masked:
            # Renamed back from whichever form it was pushed under, the shorter
            # one only where it is not another name's.
            forms = [_Form(name, long, owns)]
            return (forms if anothers else [_Form(name, short, owns), *forms]), False
        if anothers or long in held:
            held[long] = mark
            return [_Form(long, name, owns)], True
        held[short] = mark
        return [_Form(short, name, owns)], False

    def _flat_deletes(
        self, names_by_workspace: Mapping[str, Sequence[str]]
    ) -> List[Dict[str, Any]]:
        """Deletes, by ``_id``, of the flat catalogue components held under any
        form of the names: a delete by name would have to guess the form. A
        component whose mark says it stands for another name is left alone: it
        holds a pseudonym one of the names shares."""
        operations: List[Dict[str, Any]] = []
        for workspace, names in names_by_workspace.items():
            wanted: Dict[str, Set[str]] = {}
            for name in names:
                for form in self.stored_names([name]):
                    wanted.setdefault(form, set()).add(self._flat_mark(name))
            for component in self._client.fetch_components(workspace):
                description = component.get("description")
                if not (
                    component.get("_id")
                    and component.get("name") in wanted
                    and isinstance(description, str)
                    and description.startswith(FLAT_PREFIX)
                ):
                    continue
                mark = _FLAT_MARK.search(description)
                if mark is not None and mark.group(1) not in wanted[component["name"]]:
                    continue
                operations.append(
                    {
                        "op": "delete",
                        "type": "component",
                        "match": {
                            "type": "component",
                            "where": {"_id": str(component["_id"])},
                        },
                    }
                )
        return operations

    def push_batch(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str] = None,
        deletion_reason: str = "sync",
        trigger: str = "automatic",
        atomic: bool = False,
    ) -> None:
        """``ArdoqClient.push_batch`` for operations built from the model: the
        flat catalogue upserts and deletes of a source that builds no tree. A
        component found by name is found by the name this environment holds it
        under; an operation that names its component by ``_id`` is this
        environment's own and goes as it is. A delete by name whose workspace
        is not known is left out, and counted: its real name is never sent."""
        shown: List[Dict[str, Any]] = []
        forms: Dict[str, List[_Form]] = {}
        deletes: Dict[str, List[str]] = {}
        held: Dict[str, Dict[str, Optional[str]]] = {}
        qualified: Dict[str, int] = {}
        dropped = 0
        for operation in operations:
            name = _matched_name(operation)
            if name is None:
                shown.append(operation)
                continue
            workspace = self._operation_workspace(operation, workspace_id)
            if operation.get("op") == "delete":
                if workspace is None:
                    dropped += 1
                else:
                    deletes.setdefault(workspace, []).append(name)
                continue
            data: object = operation.get("data")
            fields: Dict[str, Any] = dict(data) if is_json_object(data) else {}
            source = _flat_source(fields.get("description"))
            place = workspace or ""
            # Read once, and only for a name this environment holds otherwise.
            if place not in held and self._masked_name(self._flat_kind(source), name) != name:
                held[place] = self._flat_held(place) if workspace else {}
            found, longer = self._flat_forms(name, source, held.get(place, {}))
            desired = found[0].desired
            if workspace is not None:
                forms.setdefault(workspace, []).extend(f for f in found if f.other != f.desired)
            qualified[place] = qualified.get(place, 0) + longer
            fields["name"] = desired
            if self.masked and isinstance(fields.get("description"), str):
                fields["description"] = self._masking.pseudonymizer.text(fields["description"])
                if desired != name:
                    fields["description"] += f" ({self._flat_mark(name)})"
            custom: object = fields.get("customFields")
            if self.masked and is_json_object(custom):
                fields["customFields"] = self._masked_fields(custom)
            match: Dict[str, Any] = dict(operation["match"])
            match["where"] = {**match["where"], "name": desired}
            shown.append({**operation, "match": match, "data": fields})
        if dropped:
            self._log.warning(
                "%s: %d delete(s) by name named no workspace and were not sent.",
                self._label,
                dropped,
            )
        for place, count in qualified.items():
            if count:
                self._log.warning(
                    "Workspace '%s' in %s: %d name(s) of a flat catalogue share a pseudonym "
                    "with another name and are pushed under a longer one.",
                    sanitize_for_log(place, 64),
                    self._label,
                    count,
                )
                self._audit.log(
                    "ardoq.masking.qualified",
                    environment=self._label,
                    workspace_id=place,
                    count=count,
                )
        twins = {workspace: self._converge(workspace, kept) for workspace, kept in forms.items()}
        shown.extend(self._flat_deletes(deletes))
        if shown:
            self._client.push_batch(shown, workspace_id, deletion_reason, trigger, atomic)
        for workspace, left in twins.items():
            if left:
                self._remove_twins(workspace, left)

    def push_flat_catalogue(
        self,
        operations: Sequence[Dict[str, Any]],
        in_grace: Sequence[Dict[str, Any]],
        workspace_id: str,
    ) -> None:
        """Pushes the whole flat catalogue of a source after this environment's
        masking changed: ``operations``, its active items, and of ``in_grace``,
        the items the source no longer reads and still keeps, those this
        environment holds under any form of their name. One it never held is
        not made here: it would be deleted when its grace ends."""
        held: List[Dict[str, Any]] = []
        if in_grace:
            names = {
                component.get("name")
                for component in self._client.fetch_components(workspace_id)
                if _flat_source(component.get("description")) is not None
            }
            for operation in in_grace:
                name = _matched_name(operation)
                if name is not None and names.intersection(self.stored_names([name])):
                    held.append(operation)
        self.push_batch([*operations, *held], workspace_id=workspace_id)

    # --- The rest of what the fan-out calls ------------------------------------

    def delete_owned_components(
        self, workspace_id: str, names: Sequence[str], sources: Sequence[str]
    ) -> None:
        self._client.delete_owned_components(
            workspace_id, self.stored_names(names, workspace_id), sources
        )

    def mark_unread_components(
        self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
    ) -> int:
        return self._client.mark_unread_components(
            workspace_id, self.stored_names(names, workspace_id), source, lines
        )

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> List[Rename]:
        """The renames by key, for the nodes as this environment holds them,
        each returned under the names the model gives where it gives one.
        ``components`` are not used: they carry the model's names, and this
        environment reads its own."""
        del components
        held = self._client.fetch_components(workspace_id) if self.masked else None
        tree = self._tree(nodes, workspace_id, held)
        renames = self._client.rename_calm_components(
            workspace_id, [self._shown(node, workspace_id, tree) for node in nodes], None
        )
        names = self._modelled.get(workspace_id)
        if names is None:
            names = self._model_names(workspace_id, nodes, tree)
        return [
            dataclasses.replace(
                rename,
                old_name=names.get(rename.old_name, rename.old_name),
                new_name=names.get(rename.new_name, rename.new_name),
            )
            for rename in renames
        ]

    def reconcile_tree_references(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        source: str,
        reference_types: Sequence[ReferenceType],
        limit: int,
        day: str,
    ) -> TreeReferences:
        """``ArdoqClient.reconcile_tree_references`` for the nodes as this
        environment holds them, so that they match its components."""
        held = self._client.fetch_components(workspace_id) if self.masked else None
        tree = self._tree(nodes, workspace_id, held)
        shown = [self._shown(node, workspace_id, tree) for node in nodes]
        return self._client.reconcile_tree_references(
            workspace_id, shown, source, reference_types, limit, day
        )

    def _shown_links(
        self, links: Sequence[CrossWorkspaceLink], source_workspace: str, target_workspace: str
    ) -> List[CrossWorkspaceLink]:
        if not self.masked:
            return list(links)
        read: Dict[str, Dict[str, List[Component]]] = {}

        def marked(workspace: str) -> Callable[[], Mapping[str, Sequence[Component]]]:
            def held() -> Mapping[str, Sequence[Component]]:
                if workspace not in read:
                    read[workspace] = by_mark(self._client.fetch_components(workspace))
                return read[workspace]

            return held

        return [
            CrossWorkspaceLink(
                self._shown_alone(link.source, source_workspace, marked(source_workspace)),
                self._shown_alone(link.target, target_workspace, marked(target_workspace)),
            )
            for link in links
        ]

    def reconcile_cross_workspace_links(
        self,
        links: List[CrossWorkspaceLink],
        source_workspace: str,
        target_workspace: str,
        reference_type: int,
        target_template: Optional[ResourceNode],
        description: str = "Implemented by repository",
        known_unresolved: Sequence[str] = (),
        target_owners: Optional[Sequence[str]] = None,
    ) -> LinkReconciliation:
        return self._client.reconcile_cross_workspace_links(
            self._shown_links(links, source_workspace, target_workspace),
            source_workspace,
            target_workspace,
            reference_type,
            target_template,
            description=description,
            known_unresolved=self._unnamed(known_unresolved),
            target_owners=target_owners,
        )

    def _unnamed(self, unresolved: Sequence[str]) -> Sequence[str]:
        """Declarations that became no link, as this environment may hold them:
        they carry names, and are logged where the links are reconciled."""
        if not self.masked:
            return unresolved
        return [self._masking.pseudonymizer.name(text) for text in unresolved]

    def reconcile_link_targets(
        self, source_workspace: str, targets: Sequence[LinkTarget]
    ) -> List[List[LinkReconciliation]]:
        shown: List[LinkTarget] = [
            (
                workspace,
                [
                    dataclasses.replace(
                        link_set,
                        links=self._shown_links(link_set.links, source_workspace, workspace),
                        known_unresolved=self._unnamed(link_set.known_unresolved),
                    )
                    for link_set in sets
                ],
            )
            for workspace, sets in targets
        ]
        return self._client.reconcile_link_targets(source_workspace, shown)
