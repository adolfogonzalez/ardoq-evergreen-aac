"""Keeps a component whose name an earlier release cut inside a word: a
Lucidchart shape, page or document (ADR 0026, the note of 2026-12-22), a
ServiceNow record, a cloud's security finding, an AWS or Azure messaging
resource, an IriusRisk project, component, threat or countermeasure, an
identity of AWS IAM, Entra ID or OCI, an Ansible inventory's group, and the
title of discovered software and the vendor ServiceNow's records name, whose
node IDs are made of the name (ADR 0068 and its notes), and a name told apart
from a namesake by a digest (ADR 0069).
Nothing here names a source: a connector states its former names and this
module does the rest. The same rename keeps a component whose name changed
because a namesake came or went (``sync/pushed_names.py``, ADR 0069).

Those releases cut a name at its limit, whatever stood there, which could
leave a part of a host, an address or an identifier that masking finds only
whole (ADR 0061). The connector now cuts between two words. The tree is upserted by
``(rootWorkspace, name)``, so a node pushed under its new name would make a
new component and leave the old one, its references and the fields set by
hand on it, to age out as an orphan.

The connector says, by node ID, the name such a release gave a node where it
differs from the one it gives it now (``ReadReport.former_names``). The aligner
qualifies a copy of the tree under those names as a push qualifies it
(``former_pushed_names``), so the name each node was pushed under is known
whole, the names that changed only because a namesake's did among them, and
hands the rename copies of the nodes that carry it (``FORMER_NAME_FIELD``).
Each environment then renames, by its own ``_id``, the one component of the
node's source that holds the former name, when exactly one does, no node of
the tree is pushed under that name, no other node was pushed under it, and no
component holds the new name once the plan is made (``calm_identity.settle``).
A masked environment (ADR 0061) is handed each name as a push masks it, and
takes each component of the source that carries the masking mark of the
former name as holding it too, whatever name it is held under, but a name a
node is pushed under now (``under_former_names``).

A person's component is renamed by the key in its description (ADR 0056)
before this plan runs; the person states a former name all the same, so that
the names its namesakes were pushed under are known, and the plan passes over
each component a plan by key renamed (``moved``); where this plan is made
before those renames are sent, in the environment a run reads beside a
primary that is another, they are worked out for it with nothing sent
(``ArdoqClient.begin_name_renames``). A node that is still under
no component after the renames is looked for once more, under its former name
as its connector stated it (``with_stated_former_names``): a kind carried
from its last read was pushed under that name, without what told it apart
from namesakes that were renamed.

In every other case nothing is renamed and the component under the former
name is left as it is for the run: neither marked as an orphan nor counted by
the deletion breaker, and a mark it holds keeps its day
(``kept_former_names``). One warning and one audit event say how many, never a
name. A second run finds no component under a former name and renames
nothing; a rename that fails leaves the tree unpushed for the run, and the
next run plans what is left of it again.

The environment a run reads decides what the aligner does. Where it renamed a
component that another environment did not, by a failure there or for want
of the component, the former name is marked as ADR 0029's rename marks one
(``marked_where_not_renamed``): whatever that environment still holds under
it ages out as an orphan, after the days of grace, unless its own rename
reaches it first.

The former names come from ``connectors.lucidchart.name_cut_inside_a_word``
and ``connectors.servicenow_records.name_cut_inside_a_word``, each kept for
this alone (ADR 0026 and ADR 0068 say when they go), and from
``models.digest_cut_inside_a_word``, the digest those releases told two
namesakes apart by (ADR 0069).

**Two nodes that pass a name on.** A former name a node is pushed under now
is that node's, and its component is left alone, unless that node itself
comes from another name, or is one the record of the last push has not seen
(``ARRIVED_FIELD``): the name is then handed on, and the components are
renamed in one atomic request, the one that leaves the name first
(``calm_identity.settle``). Two nodes that exchange their names are renamed
so too: two updates by ``_id`` in one request, as a renamed CALM element's
are (ADR 0029), with no step through a third name. That rests on Ardoq
judging such a request by what it leaves, where no two components share a
name, and not update by update; no live tenant was asked (ADR 0069).

**Where a namesake's coming or going renames.** In the environment a run
reads and in the primary alone (ADR 0069): a run cannot go on without
either, so neither is ever a run behind the record of the last push. Every
other environment is handed the nodes without the name that record gives
(``without_namesake_names``): it is pushed by name, and the rename the
environment the run reads made is marked there and ages out
(``marked_where_not_renamed``). A name an earlier release cut inside a word
is renamed from in every environment, as above.

**The journal.** A name cannot say whether an exchange was made: after it,
each component stands under the name the other had. So a rename that may
have to be told from a name again is written down first, by the ``_id`` of
the component and the ID of its node (``RenameJournal``), in the sync state
and before the request is sent. A run that finds such an entry asks each of
the two environments what the component holds, and makes the record of the
last push say that (``settle_renames_begun``); a component is never looked
for by a name there. Where the two are two, the primary is renamed first
and the one the run reads last: a rename the first made and the second did
not is made by the next run, from what was written down.
"""

import collections
import dataclasses
import hashlib
import itertools
import logging
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.models import ResourceNode, digest_cut_inside_a_word, qualify_duplicate_names
from ardoq_sync.sync.calm_identity import (
    Component,
    Rename,
    RenamePlan,
    RenameTarget,
    holders_by_name,
    settle,
)
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    # Not at run time: the read model's readers load this module without the engine.
    from ardoq_sync.connectors.base import SourceConnector

# On a copy of a node handed to the rename alone: the name it was pushed under
# before names were cut between words. No Ardoq field has this name, and the
# tree that is pushed, kept in Bronze and handed on never carries it.
FORMER_NAME_FIELD = "name_before_word_cuts"
# The same, for the name the last push told the node apart from a namesake by,
# or pushed it under before it had one (``sync/pushed_names.py``).
LAST_PUSHED_NAME_FIELD = "name_at_last_push"
_FORMER_NAME_FIELDS = (FORMER_NAME_FIELD, LAST_PUSHED_NAME_FIELD)
# On such a copy: the record of the last push has not seen this node, so a
# name it is pushed under was another node's until now.
ARRIVED_FIELD = "arrived_since_last_push"

# The source a component's description names, or None for one made by hand.
OwnerOf = Callable[[Any], Optional[str]]
# The description a component takes with its node's name, or None to leave
# it as it is: a masked environment's mark of the name (ADR 0061).
Remark = Callable[[Component, ResourceNode], Optional[str]]


# How many groups of components under one former name are named in the log,
# and how many of a group.
MAX_LOGGED_TWINS = 10


class RenameJournal(Protocol):
    """Where a run writes down the renames it is about to make in the
    environment it reads and in the primary, and says what an earlier run
    that was stopped left of its own. An environment is named by its place
    (``ArdoqClient.place``). No other environment is written down here:
    none is renamed because a namesake came or went."""

    def asked(self, environment: str) -> Collection[str]:
        """The ``_id`` of each component a rename was written down for in
        ``environment`` and not vouched for since."""
        ...

    def found(self, environment: str, held: Mapping[str, Tuple[Optional[str], str]]) -> int:
        """Takes what ``environment`` holds of the components ``asked``
        names: by ``_id``, the source of each that is there and the name it
        is held under. How many of the renames written down for it are let
        go: the component is no more, is not the source's, or is held under
        a name the entry has no mark of."""
        ...

    def unfinished(self, environment: str) -> Mapping[str, str]:
        """By the ``_id`` of a component of ``environment``, the name a
        rename written down for it was to give it, where that rename was
        not made and the same node's was made in the other environment:
        the run was stopped between the two, and it is made now."""
        ...

    def finished(self, environment: str, components: Collection[str]) -> None:
        """Says that the renames of ``unfinished`` were made for
        ``components``."""
        ...

    def withheld(self, environment: str) -> Collection[str]:
        """The nodes ``environment`` is to leave as they are: those whose
        component the environment the run reads left under its earlier name,
        which they are then pushed under everywhere."""
        ...

    def begin(
        self,
        environment: str,
        moves: Mapping[str, str],
        given: Mapping[str, Tuple[str, str]],
    ) -> None:
        """Writes ``moves``, component ``_id`` to node ID, where a run that
        starts after this one stopped will read them, and with each the
        marks of ``given`` (``held_mark``): of the name its component has
        and of the one the rename gives it, in that order. Raises
        ``APIError`` when that cannot be done: the renames are then not
        sent."""
        ...

    def answered(self, environment: str) -> bool:
        """Whether ``environment`` has said how it stands (``settled``) in
        this push: two environments configured at one place are one, and
        its components are renamed once."""
        ...

    def settled(self, environment: str, done: Collection[str], kept: Collection[str]) -> None:
        """Says how ``environment`` stands once its renames are planned:
        the nodes whose component has the node's name, or will once they
        are sent (``done``), and the nodes whose component keeps another
        (``kept``)."""
        ...


# Hex digits of a mark of the name a component is held under.
HELD_MARK_HEX = 12


def held_mark(component_id: str, name: str) -> str:
    """What the journal keeps of the name a component had, or was given:
    digits of a digest of the component's ``_id`` and that name, the ID's
    length first so that no two pairs read alike. No name can be read from
    it, in an environment of real names or of pseudonyms."""
    text = f"{len(component_id)}:{component_id}{name}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:HELD_MARK_HEX]


def former_names_of(connector: "SourceConnector") -> Dict[str, str]:
    """By node ID, the former names ``connector`` reports, or none: a connector
    that never cut inside a word reports none."""
    return _names_by_node(connector.read_report().former_names)


def names_as_read_of(connector: "SourceConnector") -> Dict[str, str]:
    """By node ID, the source names ``connector`` reports of the nodes it told
    apart from a namesake itself, or none."""
    return _names_by_node(connector.read_report().names_as_read)


def _names_by_node(found: object) -> Dict[str, str]:
    """``found`` where it is a mapping, without what is no name by a node's ID."""
    if not isinstance(found, Mapping):
        return {}
    return {
        node: name
        for node, name in cast(Mapping[object, object], found).items()
        if isinstance(node, str) and isinstance(name, str) and name
    }


def former_pushed_names(
    nodes: Sequence[ResourceNode], former: Mapping[str, str], whatever_named: bool = False
) -> Dict[str, str]:
    """By node ID, the name each of ``nodes`` was pushed under when ``former``
    gave the names of some of them: the tree qualified under those names as
    such a release qualified it, with the digest it told two namesakes apart
    by (``digest_cut_inside_a_word``). Nothing when ``former`` names none of
    them, unless ``whatever_named``: the digest alone may have changed a name.
    ``nodes`` carry the names their source gave them, as before the tree is
    qualified; they are not changed."""
    if not whatever_named and not any(node.id in former for node in nodes):
        return {}
    before = [dataclasses.replace(node, name=former.get(node.id, node.name)) for node in nodes]
    qualify_duplicate_names(before, digest_cut_inside_a_word)
    return {node.id: node.name for node in before}


def with_former_names(
    nodes: Sequence[ResourceNode],
    before: Mapping[str, str],
    last_pushed: Collection[str] = (),
    arrived: Collection[str] = (),
) -> List[ResourceNode]:
    """``nodes``, each that ``before`` says was pushed under another name than
    it is pushed under now as a copy that carries that name. ``last_pushed``
    names the nodes whose name in ``before`` is the one the last push gave
    them; any other is one an earlier release cut inside a word. ``arrived``
    names the nodes the record of the last push has not seen: each is a copy
    that says so."""
    out: List[ResourceNode] = []
    for node in nodes:
        carried: Dict[str, Any] = {}
        if before.get(node.id, node.name) != node.name:
            field = LAST_PUSHED_NAME_FIELD if node.id in last_pushed else FORMER_NAME_FIELD
            carried[field] = before[node.id]
        if node.id in arrived:
            carried[ARRIVED_FIELD] = True
        out.append(
            dataclasses.replace(node, extra_fields={**node.extra_fields, **carried})
            if carried
            else node
        )
    return out


def without_namesake_names(nodes: Sequence[ResourceNode]) -> List[ResourceNode]:
    """``nodes`` for an environment that is not renamed because a namesake
    came or went: each without the name the last push gave it, and without
    the word that the record has not seen it. A name an earlier release cut
    inside a word stays, and is renamed from as it always was."""
    dropped = (LAST_PUSHED_NAME_FIELD, ARRIVED_FIELD)
    return [
        dataclasses.replace(
            node, extra_fields={k: v for k, v in node.extra_fields.items() if k not in dropped}
        )
        if any(field in node.extra_fields for field in dropped)
        else node
        for node in nodes
    ]


def former_field(node: ResourceNode) -> Optional[str]:
    """The field ``node`` carries a former name in, where that name differs
    from its own."""
    for name in _FORMER_NAME_FIELDS:
        value: object = node.extra_fields.get(name)
        if isinstance(value, str) and value and value != node.name:
            return name
    return None


def with_stated_former_names(
    nodes: Sequence[ResourceNode],
    former: Mapping[str, str],
    before: Mapping[str, str],
    held: Collection[str],
    marked: Collection[str] = (),
) -> List[ResourceNode]:
    """``nodes`` for a second look, after the renames from the names of
    ``before`` were made: each node that no component of ``held``, the names
    the workspace holds now, is under, and whose former name as its connector
    stated it (``former``) is another than the one ``before`` gave it, as a
    copy that carries the stated name; every other node as it is.

    ``before`` holds the names a tree pushed whole by an earlier release had.
    A node whose kind was not read on the first run after it was carried into
    that run's tree under the name it had, with no former name, and where its
    namesakes were renamed it was pushed under that name without what told
    them apart. The run that lists the kind again finds its component under
    the name as stated.

    ``marked`` holds the names that carry an orphan mark. A component under
    one of them was given up by an earlier run: a namesake that appeared took
    another name and left it to age out. It is no node's to take over, with
    its references and what was set on it by hand, so a stated name that is
    marked is passed over."""
    return [
        dataclasses.replace(node, extra_fields={**node.extra_fields, FORMER_NAME_FIELD: stated})
        if (stated := former.get(node.id))
        and stated != before.get(node.id)
        and stated not in marked
        and node.name not in held
        else node
        for node in nodes
    ]


def former_name(node: ResourceNode) -> Optional[str]:
    """The name ``node`` was pushed under before names were cut between words,
    or before a namesake came or went, where it carries one that differs from
    its own."""
    held = former_field(node)
    return None if held is None else str(node.extra_fields[held])


def carries_former_names(nodes: Sequence[ResourceNode]) -> bool:
    """Whether any of ``nodes`` carries a former name to rename from."""
    return any(former_name(node) is not None for node in nodes)


def kept_former_names(
    nodes: Sequence[ResourceNode], renames: Sequence[Rename], held: Collection[str]
) -> Set[str]:
    """The former names of ``nodes`` that ``renames`` did not rename, no node is
    pushed under and a component of ``held``, the names the workspace holds,
    still has: that component is left as it is. A former name no component has
    is no one's to keep, and a mark made of it runs its course."""
    renamed = {rename.old_name for rename in renames}
    pushed = {node.name for node in nodes}
    formers = {name for node in nodes if (name := former_name(node)) is not None}
    return (formers & set(held)) - renamed - pushed


def _identified(component: Component) -> Optional[Tuple[str, str]]:
    """(``_id``, name) of a component that has both."""
    component_id, name = component.get("_id"), component.get("name")
    if isinstance(component_id, str) and component_id and isinstance(name, str):
        return component_id, name
    return None


def plan_cut_name_renames(
    nodes: Sequence[ResourceNode],
    components: Sequence[Component],
    owner_of: OwnerOf,
    moved: Collection[str] = (),
) -> Tuple[List[Rename], int]:
    """The renames one environment's components need, and how many components
    under a former name are left as they are: each of several of the source
    under that name, each under a former name two nodes carry, and one whose
    new name is taken. ``moved`` holds the ``_id`` of each component another
    plan of the run renamed already, by its key (a person, ADR 0056; a CALM
    element): it is no longer under its former name, and is passed over."""
    plan = _plan(nodes, components, owner_of, moved=moved)
    return plan.renames, len(plan.left)


@dataclasses.dataclass
class _Plan:
    """What one environment's components need, and what becomes of each node
    that carries a former name."""

    renames: List[Rename] = dataclasses.field(default_factory=list[Rename])
    # By the ``_id`` of each component looked at, the ID of its node.
    node_of: Dict[str, str] = dataclasses.field(default_factory=dict[str, str])
    # For each component left as it is, whether a namesake's coming or going
    # named it, and not a cut inside a word.
    left: List[bool] = dataclasses.field(default_factory=list[bool])
    # The nodes whose component has the node's name, or will once renamed.
    done: Set[str] = dataclasses.field(default_factory=set[str])
    # The nodes whose component keeps another name.
    kept: Set[str] = dataclasses.field(default_factory=set[str])
    # The components renamed because a namesake came or went.
    namesakes: Set[str] = dataclasses.field(default_factory=set[str])
    # The ``_id``s of the source's components that hold one former name
    # together, by group: an operator has to say which is the node's.
    twins: List[List[str]] = dataclasses.field(default_factory=list[List[str]])


def _without_former_name(node: ResourceNode) -> ResourceNode:
    """``node`` as one that carries no former name."""
    fields = {k: v for k, v in node.extra_fields.items() if k not in _FORMER_NAME_FIELDS}
    return dataclasses.replace(node, extra_fields=fields)


def _named(nodes: Sequence[ResourceNode]) -> bool:
    """Whether a namesake's coming or going named the former name of each of
    ``nodes``, and no cut inside a word."""
    return any(former_field(node) == LAST_PUSHED_NAME_FIELD for node in nodes)


def _plan(
    nodes: Sequence[ResourceNode],
    components: Sequence[Component],
    owner_of: OwnerOf,
    withheld: Collection[str] = (),
    moved: Collection[str] = (),
) -> _Plan:
    """The plan for one environment. ``withheld`` are the nodes whose
    component is left as it is, whatever name they carry, and ``moved`` the
    ``_id`` of each component a plan by key renames in the same run."""
    plan = _Plan()
    nodes = [_without_former_name(node) if node.id in withheld else node for node in nodes]
    moves: List[Rename] = []
    pushed = {node.name for node in nodes}
    # The names a node comes to from another, or as one no push has seen:
    # what held one before hands it on.
    handed_on = {
        node.name
        for node in nodes
        if former_name(node) is not None or node.extra_fields.get(ARRIVED_FIELD) is True
    }
    wanted: Dict[Tuple[str, str], List[ResourceNode]] = {}
    for node in nodes:
        old = former_name(node)
        if old is None:
            continue
        if old in pushed and old not in handed_on:
            if former_field(node) == LAST_PUSHED_NAME_FIELD:
                # The record gives the name to this node and the tree to
                # another that had it all along: no one can say whose the
                # component is.
                plan.left.append(True)
            continue
        wanted.setdefault((node.source, old), []).append(node)
    held: Dict[Tuple[str, str], List[Component]] = {}
    for component in components:
        name, owner = component.get("name"), owner_of(component.get("description"))
        if component.get("_id") in moved:
            continue
        if isinstance(name, str) and owner is not None and (owner, name) in wanted:
            held.setdefault((owner, name), []).append(component)
    for place in sorted(held):
        targets, holders = wanted[place], held[place]
        identified = _identified(holders[0]) if len(holders) == 1 else None
        if len(targets) != 1 or identified is None:
            plan.left.extend(_named(targets) for _ in holders)
            plan.kept.update(node.id for node in targets)
            if len(holders) > 1:
                plan.twins.append(sorted(str(holder.get("_id")) for holder in holders))
            continue
        plan.node_of[identified[0]] = targets[0].id
        if _named(targets):
            plan.namesakes.add(identified[0])
        moves.append(Rename(identified[0], place[1], targets[0].name, personal=True))
    plan.renames = settle(moves, holders_by_name(components))
    made = {rename.component_id for rename in plan.renames}
    for move in moves:
        node_id = plan.node_of[move.component_id]
        if move.component_id in made:
            plan.done.add(node_id)
        else:
            plan.kept.add(node_id)
            plan.left.append(move.component_id in plan.namesakes)
    return plan


def _described(
    plan: _Plan,
    components: Sequence[Component],
    nodes: Sequence[ResourceNode],
    remark: Optional[Remark],
) -> Dict[str, str]:
    """By the ``_id`` of each component the plan renames, the description
    ``remark`` gives it with its node's name, where it gives one."""
    if remark is None:
        return {}
    by_id = {node.id: node for node in nodes}
    held = {str(component.get("_id")): component for component in components}
    described: Dict[str, str] = {}
    for rename in plan.renames:
        component, node = (
            held.get(rename.component_id),
            by_id.get(plan.node_of[rename.component_id]),
        )
        text = remark(component, node) if component is not None and node is not None else None
        if text is not None:
            described[rename.component_id] = text
    return described


def _say_renamed(
    target: RenameTarget, workspace_id: str, renames: Sequence[Rename], namesakes: Collection[str]
) -> None:
    """Says, by count and by cause, the renames an environment was sent."""
    log = logging.getLogger(__name__)
    audit = AuditLogger("CutNameRename")
    apart = sum(1 for rename in renames if rename.component_id in namesakes)
    if len(renames) > apart:
        log.info(
            "Workspace '%s': renamed %d component(s) in place from a name an earlier "
            "release cut inside a word.",
            sanitize_for_log(workspace_id, 64),
            len(renames) - apart,
        )
        audit.log(
            "ardoq.cut_names.renamed",
            environment=target.host,
            workspace_id=workspace_id,
            count=len(renames) - apart,
        )
    if apart:
        log.info(
            "Workspace '%s': renamed %d component(s) in place to the name each is told "
            "apart from a namesake by now.",
            sanitize_for_log(workspace_id, 64),
            apart,
        )
        audit.log(
            "ardoq.duplicate_names.renamed",
            environment=target.host,
            workspace_id=workspace_id,
            count=apart,
        )


@dataclasses.dataclass(frozen=True)
class BegunRenames:
    """The renames planned for one environment and written down, not yet
    sent: ``send`` sends them."""

    target: Optional[RenameTarget] = None
    workspace_id: str = ""
    renames: Sequence[Rename] = ()
    # By the ``_id`` of a component, the description it takes with its name.
    described: Mapping[str, str] = dataclasses.field(default_factory=dict[str, str])
    # The components renamed because a namesake came or went.
    namesakes: Collection[str] = ()

    def send(self) -> List[Rename]:
        """Sends the renames and returns them, said by count."""
        renames, target, workspace_id = list(self.renames), self.target, self.workspace_id
        if not renames or target is None:
            return []
        for batch in RenamePlan(renames=renames).operation_batches():
            for operation in batch:
                text = self.described.get(str(operation["match"]["where"]["_id"]))
                if text is not None:
                    operation["data"]["description"] = text
            target.push_batch(batch, workspace_id=workspace_id, atomic=True)
        _say_renamed(target, workspace_id, renames, self.namesakes)
        return renames


def rename_cut_names_in_place(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Optional[Sequence[Component]] = None,
    moved: Collection[str] = (),
    journal: Optional[RenameJournal] = None,
    remark: Optional[Remark] = None,
) -> List[Rename]:
    """Renames the components of ``target`` the plan names and returns those
    renames (``begin_renames_in_place``, then ``BegunRenames.send``)."""
    return begin_renames_in_place(
        target, workspace_id, nodes, owner_of, components, moved, journal, remark
    ).send()


def begin_renames_in_place(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Optional[Sequence[Component]] = None,
    moved: Collection[str] = (),
    journal: Optional[RenameJournal] = None,
    remark: Optional[Remark] = None,
) -> BegunRenames:
    """Plans the renames of the components of ``target`` and writes them
    down; nothing is sent. ``components`` are the workspace's when the
    caller has just read them; otherwise they are read here. Reads nothing
    when no node carries a former name. Each rename is written in
    ``journal`` before it is sent, and what becomes of each node is said
    there. ``remark`` gives the description a renamed component takes in
    the same update, where it takes one: a masked environment's mark says
    whose a component is, and is never left to say the name the component
    had. ``moved`` holds the ``_id`` of each component a plan by key renames
    in the same run: it is passed over."""
    place = target.place
    if not carries_former_names(nodes) or (journal is not None and journal.answered(place)):
        return BegunRenames()
    withheld = journal.withheld(place) if journal is not None else ()
    read = target.fetch_components(workspace_id) if components is None else components
    plan = _plan(nodes, read, owner_of, withheld, moved)
    # Told by count, never by name, and apart: a name a namesake's coming or
    # going changed, and one an earlier release cut inside a word.
    log = logging.getLogger(__name__)
    audit = AuditLogger("CutNameRename")
    kept_apart = sum(plan.left)
    if len(plan.left) > kept_apart:
        log.warning(
            "Workspace '%s': %d component(s) keep a name an earlier release cut inside a "
            "word: another component of the source or another node has that name too, or "
            "the name it would take is held. None of them is renamed, marked or removed "
            "this run.",
            sanitize_for_log(workspace_id, 64),
            len(plan.left) - kept_apart,
        )
        audit.log(
            "ardoq.cut_names.kept",
            environment=target.host,
            workspace_id=workspace_id,
            count=len(plan.left) - kept_apart,
        )
    if kept_apart:
        log.warning(
            "Workspace '%s': %d component(s) keep the name the last push gave them, though "
            "a namesake came or went: another component of the source or another node has "
            "that name too, or the name it would take is held. None of them is renamed, "
            "marked or removed this run, and each node is pushed under the name its "
            "component has.",
            sanitize_for_log(workspace_id, 64),
            kept_apart,
        )
        audit.log(
            "ardoq.duplicate_names.kept",
            environment=target.host,
            workspace_id=workspace_id,
            count=kept_apart,
        )
    for twins in plan.twins[:MAX_LOGGED_TWINS]:
        # Which they are is what an operator needs, and an ``_id`` names no one.
        log.warning(
            "Workspace '%s' in %s: the components with the _id %s are all the source's and "
            "all hold one name a node was pushed under. None is renamed, and Ardoq refuses "
            "a push to that name, until all but one are removed.",
            sanitize_for_log(workspace_id, 64),
            sanitize_for_log(target.host, 128),
            ", ".join(sanitize_for_log(twin, 64) for twin in twins[:MAX_LOGGED_TWINS]),
        )
    renames = plan.renames
    if renames and journal is not None:
        journal.begin(
            place,
            {r.component_id: plan.node_of[r.component_id] for r in renames},
            {
                r.component_id: (
                    held_mark(r.component_id, r.old_name),
                    held_mark(r.component_id, r.new_name),
                )
                for r in renames
            },
        )
    if journal is not None:
        journal.settled(place, plan.done, plan.kept)
    return BegunRenames(
        target, workspace_id, renames, _described(plan, read, nodes, remark), plan.namesakes
    )


def settle_renames_begun(
    target: RenameTarget, workspace_id: str, owner_of: OwnerOf, journal: RenameJournal
) -> None:
    """Tells ``journal`` what ``target`` holds of the components a run that
    was stopped wrote renames down for, before anything else is made of the
    tree: the record of the names is then settled from what Ardoq holds, and
    never from what that run left of it. Reads nothing where nothing is
    written down for the environment. A rename whose component is no more,
    is another source's or was renamed since is let go, said by count.

    A rename written down here and not made, whose node the other
    environment has renamed, is made now (``RenameJournal.unfinished``): the
    run was stopped between the two, and both then hold the node alike."""
    place = target.place
    asked = journal.asked(place)
    held: Dict[str, Tuple[Optional[str], str]] = {}
    components: List[Component] = target.fetch_components(workspace_id) if asked else []
    for component in components:
        found = _identified(component)
        if found is not None and found[0] in asked:
            held[found[0]] = (owner_of(component.get("description")), found[1])
    let_go = journal.found(place, held)
    if let_go:
        logging.getLogger(__name__).warning(
            "Workspace '%s': %d rename(s) an earlier run wrote down as begun are let go: "
            "the component is no more, or is not the source's, or was renamed since. Each "
            "such node is found by its name.",
            sanitize_for_log(workspace_id, 64),
            let_go,
        )
        AuditLogger("CutNameRename").log(
            "ardoq.duplicate_names.let_go",
            environment=target.host,
            workspace_id=workspace_id,
            count=let_go,
        )
    moves = [
        Rename(component_id, held[component_id][1], name)
        for component_id, name in journal.unfinished(place).items()
    ]
    renames = settle(moves, holders_by_name(components))
    if renames:
        made = [rename.component_id for rename in renames]
        BegunRenames(target, workspace_id, renames, namesakes=made).send()
        journal.finished(place, made)


def under_former_names(
    components: Sequence[Component],
    wanted: Mapping[str, str],
    renamed: Mapping[str, str],
    mark_in: Callable[[object], Optional[str]],
) -> List[Component]:
    """``components``, with each that carries a mark ``wanted`` names given the
    name it pairs that mark with: a former name as ``shown_former_names``
    shows it. The mark is that of the name the component was last pushed
    under, so the component is that node's whatever name it is held under,
    also one another node is pushed under now; and every one that carries
    the mark holds the name, so that two are two holders and neither is
    renamed. The plan takes only those of the node's source. One held under
    the name ``renamed`` pairs the former name with, the one its node is
    pushed under now, keeps it: an earlier run renamed it and its push then
    failed, and the push rewrites its mark. ``mark_in`` reads the mark of a
    description."""
    out: List[Component] = []
    for component in components:
        name = wanted.get(mark_in(component.get("description")) or "")
        if name is None or component.get("name") == renamed.get(name):
            out.append(component)
        else:
            out.append({**component, "name": name})
    return out


def marked_where_not_renamed(
    renames: Sequence[Rename],
    nodes: Sequence[ResourceNode],
    elsewhere: Sequence[Optional[Sequence[Rename]]],
    needless: Sequence[Collection[str]] = (),
) -> List[Rename]:
    """``renames``, those of the environment a run reads, with each from a
    former name of ``nodes`` that one of the others did not make given as no
    person's rename: the aligner then marks its former name, and an
    environment that still holds a component under it lets it age out.
    ``elsewhere`` holds what each other environment renamed, None for one
    whose rename failed or was not asked. ``needless`` holds, for each of them
    in the same order, the former names it needed no rename for: it shows the
    former name as it shows the name now (a masked environment, ADR 0061), so
    its component is under that name already and nothing there ages out."""
    former = {name for node in nodes if (name := former_name(node)) is not None}
    made = [
        None if done is None else {r.old_name for r in done} | set(same)
        for done, same in itertools.zip_longest(elsewhere, needless, fillvalue=())
    ]
    return [
        dataclasses.replace(rename, personal=False)
        if rename.old_name in former and any(m is None or rename.old_name not in m for m in made)
        else rename
        for rename in renames
    ]


def shown_former_names(
    nodes: Sequence[ResourceNode],
    shown: Sequence[ResourceNode],
    show: Callable[[ResourceNode], str],
    marked: Callable[[str], bool] = lambda name: False,
) -> Tuple[List[ResourceNode], Dict[str, str], Dict[str, str]]:
    """``shown``, the nodes as an environment holds them, each whose node of
    ``nodes`` carries a former name carrying that name as ``show`` shows it, a
    node under that name; by each name so shown, the former name itself; and
    by each, the name its node is held under now.

    Two names may be shown alike, and a name is not always shown as it was
    when its component was pushed: what it is told apart from another by
    depends on the tree it stood in. A former name shown as a name another
    node is held under now would be taken for that node's, and two former
    names shown alike for each other's. Where a component carries the mark
    of the former name (``marked`` says so of a name), such a name is given
    with the node's ID after it, which no component is held under: the
    component is then found by its mark alone (``under_former_names``)."""
    carrying = [
        (node, held, carried)
        for node, held in zip(nodes, shown, strict=True)
        if (carried := former_field(node)) is not None
    ]
    olds = {node.id: str(node.extra_fields[carried]) for node, _, carried in carrying}
    masks = {
        node.id: show(dataclasses.replace(node, name=olds[node.id])) for node, _, _ in carrying
    }
    alike = collections.Counter(masks.values())
    taken = {held.name for held in shown}
    by_id = {node.id: (held, carried) for node, held, carried in carrying}
    out: List[ResourceNode] = []
    names: Dict[str, str] = {}
    renamed: Dict[str, str] = {}
    for node, held in zip(nodes, shown, strict=True):
        if node.id not in by_id:
            out.append(held)
            continue
        carried, old, masked = by_id[node.id][1], olds[node.id], masks[node.id]
        mistaken = (masked in taken and masked != held.name) or alike[masked] > 1
        if mistaken and marked(old):
            masked = f"{masked}\x00{node.id}"
        names[masked] = old
        renamed[masked] = held.name
        out.append(dataclasses.replace(held, extra_fields={**held.extra_fields, carried: masked}))
    return out, names, renamed


def renamed_back(renames: Sequence[Rename], names: Mapping[str, str]) -> List[Rename]:
    """``renames`` with each former name an environment held as one of
    ``names`` given back as the model's."""
    return [
        dataclasses.replace(rename, old_name=names.get(rename.old_name, rename.old_name))
        for rename in renames
    ]
