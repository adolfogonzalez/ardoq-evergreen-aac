"""Keeps a component whose name an earlier release cut inside a word: a
Lucidchart shape, page or document (ADR 0026, the note of 2026-12-22), a
ServiceNow record, a cloud's security finding, an AWS or Azure messaging
resource, an IriusRisk project, component, threat or countermeasure, an
identity of AWS IAM, Entra ID or OCI, an Ansible inventory's group, and the
title of discovered software and the vendor ServiceNow's records name, whose
node IDs are made of the name (ADR 0068 and its notes).
Nothing here names a source: a connector states its former names and this
module does the rest.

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
each component a plan by key renamed (``moved``). A node that is still under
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
this alone (ADR 0026 and ADR 0068 say when they go).
"""

import dataclasses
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
    Sequence,
    Set,
    Tuple,
    cast,
)

from ardoq_sync.models import ResourceNode, qualify_duplicate_names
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

# The source a component's description names, or None for one made by hand.
OwnerOf = Callable[[Any], Optional[str]]


def former_names_of(connector: "SourceConnector") -> Dict[str, str]:
    """By node ID, the former names ``connector`` reports, or none: a connector
    that never cut inside a word reports none."""
    return _names_by_node(connector.read_report().former_names)


def _names_by_node(found: object) -> Dict[str, str]:
    """``found`` where it is a mapping, without what is no name by a node's ID."""
    if not isinstance(found, Mapping):
        return {}
    return {
        node: name
        for node, name in cast(Mapping[object, object], found).items()
        if isinstance(node, str) and isinstance(name, str) and name
    }


def former_pushed_names(nodes: Sequence[ResourceNode], former: Mapping[str, str]) -> Dict[str, str]:
    """By node ID, the name each of ``nodes`` was pushed under when ``former``
    gave the names of some of them: the tree qualified under those names as a
    push qualifies it (``qualify_duplicate_names``). Nothing when ``former``
    names none of them. Called before the tree itself is qualified; the nodes
    are not changed."""
    if not any(node.id in former for node in nodes):
        return {}
    before = [dataclasses.replace(node, name=former.get(node.id, node.name)) for node in nodes]
    qualify_duplicate_names(before)
    return {node.id: node.name for node in before}


def with_former_names(
    nodes: Sequence[ResourceNode], before: Mapping[str, str]
) -> List[ResourceNode]:
    """``nodes``, each that ``before`` says was pushed under another name than
    it is pushed under now as a copy that carries that name."""
    return [
        dataclasses.replace(
            node, extra_fields={**node.extra_fields, FORMER_NAME_FIELD: before[node.id]}
        )
        if before.get(node.id, node.name) != node.name
        else node
        for node in nodes
    ]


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
    where it carries one that differs from its own."""
    value: object = node.extra_fields.get(FORMER_NAME_FIELD)
    return value if isinstance(value, str) and value and value != node.name else None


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
    pushed = {node.name for node in nodes}
    wanted: Dict[Tuple[str, str], Optional[ResourceNode]] = {}
    for node in nodes:
        old = former_name(node)
        if old is None or old in pushed:
            continue
        place = (node.source, old)
        wanted[place] = None if place in wanted else node
    if not wanted:
        return [], 0
    held: Dict[Tuple[str, str], List[Component]] = {}
    for component in components:
        name, owner = component.get("name"), owner_of(component.get("description"))
        if component.get("_id") in moved:
            continue
        if isinstance(name, str) and owner is not None and (owner, name) in wanted:
            held.setdefault((owner, name), []).append(component)
    moves: List[Rename] = []
    left = 0
    for place in sorted(held):
        target, found = wanted[place], held[place]
        identified = _identified(found[0]) if len(found) == 1 else None
        if target is None or identified is None:
            left += len(found)
            continue
        moves.append(Rename(identified[0], place[1], target.name, personal=True))
    renames = settle(moves, holders_by_name(components))
    return renames, left + len(moves) - len(renames)


def rename_cut_names_in_place(
    target: RenameTarget,
    workspace_id: str,
    nodes: Sequence[ResourceNode],
    owner_of: OwnerOf,
    components: Optional[Sequence[Component]] = None,
    moved: Collection[str] = (),
) -> List[Rename]:
    """Renames the components of ``target`` the plan names and returns those
    renames. ``components`` are the workspace's when the caller has just read
    them; otherwise they are read here. Reads nothing when no node carries a
    former name. ``moved`` holds the ``_id`` of each component a plan by key
    renamed before this one, in the same run."""
    if not carries_former_names(nodes):
        return []
    read = target.fetch_components(workspace_id) if components is None else components
    renames, left = plan_cut_name_renames(nodes, read, owner_of, moved)
    log = logging.getLogger(__name__)
    audit = AuditLogger("CutNameRename")
    if left:
        log.warning(
            "Workspace '%s': %d component(s) keep a name an earlier release cut inside a "
            "word: another component of the source or another node has that name too, or "
            "the name it would take is held. None of them is renamed, marked or removed "
            "this run.",
            sanitize_for_log(workspace_id, 64),
            left,
        )
        audit.log(
            "ardoq.cut_names.kept",
            environment=target.host,
            workspace_id=workspace_id,
            count=left,
        )
    if not renames:
        return []
    for batch in RenamePlan(renames=renames).operation_batches():
        target.push_batch(batch, workspace_id=workspace_id, atomic=True)
    log.info(
        "Workspace '%s': renamed %d component(s) in place from a name an earlier release "
        "cut inside a word.",
        sanitize_for_log(workspace_id, 64),
        len(renames),
    )
    audit.log(
        "ardoq.cut_names.renamed",
        environment=target.host,
        workspace_id=workspace_id,
        count=len(renames),
    )
    return renames


def under_former_names(
    components: Sequence[Component],
    wanted: Mapping[str, str],
    pushed: Collection[str],
    mark_in: Callable[[object], Optional[str]],
) -> List[Component]:
    """``components``, with each that carries a mark ``wanted`` names given the
    name it pairs that mark with: a former name as a push masks it now. A
    component an earlier tree masked otherwise is so found by the mark of its
    former name, and every one that carries it holds that name, so that two
    are two holders and neither is renamed; the plan takes only those of the
    node's source. One held under a name of ``pushed``, those the nodes are
    pushed under now, keeps it: it is that node's, renamed by an earlier run
    whose push then failed, and the push rewrites its mark. ``mark_in`` reads
    the mark of a description."""
    out: List[Component] = []
    for component in components:
        name = wanted.get(mark_in(component.get("description")) or "")
        if name is None or component.get("name") in pushed:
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
) -> Tuple[List[ResourceNode], Dict[str, str]]:
    """``shown``, the nodes as an environment holds them, each whose node of
    ``nodes`` carries a former name carrying that name as ``show`` shows it, a
    node under that name; and, by each name so shown, the former name itself."""
    out: List[ResourceNode] = []
    names: Dict[str, str] = {}
    for node, held in zip(nodes, shown, strict=True):
        old = former_name(node)
        if old is None:
            out.append(held)
            continue
        masked = show(dataclasses.replace(node, name=old))
        names[masked] = old
        out.append(
            dataclasses.replace(held, extra_fields={**held.extra_fields, FORMER_NAME_FIELD: masked})
        )
    return out, names


def renamed_back(renames: Sequence[Rename], names: Mapping[str, str]) -> List[Rename]:
    """``renames`` with each former name an environment held as one of
    ``names`` given back as the model's."""
    return [
        dataclasses.replace(rename, old_name=names.get(rename.old_name, rename.old_name))
        for rename in renames
    ]
