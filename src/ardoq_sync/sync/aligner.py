import logging
import re
from datetime import datetime
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT
from ardoq_sync.connectors.contract import UntoldTypes
from ardoq_sync.models import (
    MAX_QUALIFIED_NAME_LENGTH,
    ResourceNode,
    qualify_duplicate_names,
    source_qualified_names,
)
from ardoq_sync.security_findings.catalog import findings_owner, says_reported
from ardoq_sync.sync.calm_identity import Rename, node_unique_id
from ardoq_sync.sync.client import (
    HELD_NAME,
    ArdoqTarget,
    node_owner,
    owner_of,
    resource_type_of,
)
from ardoq_sync.sync.cut_name_rename import (
    carries_former_names,
    former_name,
    kept_former_names,
    with_former_names,
    with_stated_former_names,
)
from ardoq_sync.sync.identity_rename import (
    carries_identities,
    carry_keys,
    conflicting_holders,
    hides_names,
    unconfirmed,
)
from ardoq_sync.sync.lifecycle import GC_SAFETY_THRESHOLD_PERCENT
from ardoq_sync.sync.link_authorship import StoodFor
from ardoq_sync.sync.pushed_name_steps import PushedNameSteps
from ardoq_sync.sync.pushed_names import PushedNames, WriteAhead
from ardoq_sync.sync.unread_kinds import folded_kinds, kind_among, not_read_line
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.identity_names import description_key
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import parse_iso_utc

MAX_LOGGED_ORPHANS = 10
# Sources that no longer push trees. Their components ("Threatens:" ones, from
# ThreatEngine) belong to no current source, so any tree may remove them.
RETIRED_SOURCES = frozenset({"ThreatEngine"})

# The description an earlier release's flat catalogue wrote for a source's items.
# Such a component is still the source's own, so its tree takes it over by name.
_LEGACY_CATALOG_DESCRIPTION = re.compile(r"^Synced from ([^.\n]+)\. Type:")

OrphanMarks = Dict[str, str]


def component_owner(description: Any) -> Optional[str]:
    """The source a component belongs to: its provenance line's, or the source an
    earlier release's flat catalogue named; None for a component made by hand."""
    owner = owner_of(description)
    if owner is None and isinstance(description, str):
        legacy = _LEGACY_CATALOG_DESCRIPTION.match(description)
        owner = legacy.group(1).strip() if legacy else None
    return owner


# State key for the components a tripped breaker held back, per "<workspace>|<source>".
WITHHELD_STATE_KEY = "aligner_withheld"
ORPHAN_STATE_KEY = "aligner_orphans"
# State key for whether each source's last tree hid its names, per
# "<workspace>|<source>". State saved before it was kept lacks it.
NAMES_HIDDEN_STATE_KEY = "aligner_names_hidden"


# Why an orphan that was due is left.
LEFT_FOR_COMPONENT = "holds a component that stays"
LEFT_FOR_LINK = (
    "is a duplicate of another source's component and carries a link the sync did not make, "
    "holds a component that stays, or has no such component to stand for it there"
)


class ModelAligner:
    """
    Reconciles existing Ardoq components in a workspace against the structured
    hierarchy a connector produced, then pushes the tree.

    Components the tree lacks are orphans and are always logged. With ``marks``
    (component name -> first-missing time, persisted by the caller), the source's
    own orphans are deleted in every environment once missing for
    GC_STALE_DAYS_LIMIT days, unless more than GC_SAFETY_THRESHOLD_PERCENT of its
    own components went missing in one run. A component is the
    source's own only when its provenance line names the source, so other sources
    in a shared workspace and components people added are never deleted. A marked
    name the primary environment no longer holds stays marked until it is due, and
    so does the old name of a CALM component renamed in place there, so another
    environment that still holds the name (one that could not rename) deletes it.

    When the breaker trips, ``last_withheld`` names the components it held back, so
    an operator can accept a deliberate removal (``accept_withheld_orphans``).
    ``last_push_succeeded`` says whether the latest call pushed its tree, and
    ``last_source_absent`` whether a source that returned no tree was read to hold
    no component in the workspace, so that its empty read changes nothing there.

    A source that could not list a kind of component this run names its resource
    type as unread. Its components of that type the tree lacks are then spared:
    not marked, not counted by the breaker and not deleted, in any environment.
    One already marked keeps its mark's day, so a kind that is refused now and
    then does not hold off for good the deletion of what a read found gone.
    ``last_spared`` names them.

    ``names_hidden`` says, by ``<workspace>|<source>``, whether each source's
    last tree hid its names; ``last_names_hidden`` says it of the latest tree,
    and is None after a call that pushed none, for the caller to keep.

    ``pushed_names`` is the state's record, by ``<workspace>|<source>``, of
    what the last push named each node (``pushed_names.PushedNames``). The
    aligner reads it and writes what it pushed into it; without it no
    component is renamed because a namesake came or went. ``save_names_ahead``
    writes one tree's record where the next run reads it, before the run
    ends: the renames about to be made, and those made.
    """

    def __init__(
        self,
        ardoq: ArdoqTarget,
        names_hidden: Optional[Mapping[str, bool]] = None,
        pushed_names: Optional[Dict[str, Any]] = None,
        save_names_ahead: Optional[WriteAhead] = None,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.ModelAligner")
        self._audit = AuditLogger("ModelAligner")
        self.ardoq = ardoq
        self._names_hidden: Mapping[str, bool] = names_hidden if names_hidden is not None else {}
        # The state's record of what the last push named each source's nodes.
        self._pushed_names = pushed_names
        self._save_names_ahead = save_names_ahead
        self.last_names_hidden: Optional[bool] = None
        self.last_withheld: List[str] = []
        self._stood_for: Mapping[str, StoodFor] = {}
        self.last_kept_linked: List[str] = []
        self.last_spared: List[str] = []
        self.last_spared_kinds: Dict[str, int] = {}
        # By type, the components found gone from a tree that listed it whole.
        self.last_listed_gone: Dict[str, List[str]] = {}
        # By type, the names of the source's orphans the last push deleted.
        self.last_deleted: Dict[str, List[str]] = {}
        # By type, the names the caller said may be taken for gone this push,
        # each under every name the workspace may hold it by.
        self._listed_whole: Mapping[str, Mapping[str, str]] = {}
        # Whether the source of this push names its types in no set case.
        self._fold = False
        self.last_spared_marked = True
        self.last_push_succeeded = False
        self.last_source_absent = False

    def align_workspace(
        self,
        workspace_id: str,
        target_nodes: List[ResourceNode],
        source: Optional[str] = None,
        marks: Optional[OrphanMarks] = None,
        now: Optional[datetime] = None,
        also_owned: Collection[str] = (),
        replaced: Collection[str] = (),
        unread_types: Collection[str] = (),
        unread_lines: Optional[Mapping[str, str]] = None,
        listed_whole: Optional[Mapping[str, Collection[str]]] = None,
        every_type_unread: bool = False,
        case_insensitive_types: bool = False,
        rewritten: Collection[str] = (),
        former_names: Optional[Mapping[str, str]] = None,
        names_as_read: Optional[Mapping[str, str]] = None,
        untold_types: Optional[UntoldTypes] = None,
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> Optional[OrphanMarks]:
        """Pushes the tree and returns the updated marks; ``marks`` itself is not
        changed. Without marks, or when nothing can safely change, the marks given
        are returned.

        ``replaced`` names owners whose components this tree holds whole and
        replaces (a cloud's security findings, read whole this run): one of
        theirs the tree no longer holds is deleted in this run, with no grace
        period, when the component it is under was pushed and says its cloud
        reported, and unless the breaker withheld the source's own orphans. One
        under a resource that is missing keeps that resource's grace period and
        goes with it. They are never counted by the breaker.

        ``rewritten`` names owners whose components the run itself works out and
        writes into this tree, whatever the source's read held (the comparison of
        the designs with what runs, ADR 0065). The tree is all there is of them:
        one of theirs it does not hold is deleted in this run, once the tree was
        pushed, whether or not orphans are deleted, marks are kept or the breaker
        withheld the source's own; with no tree, all of theirs are deleted. They
        are never counted by the breaker.

        ``also_owned`` names further sources whose components this tree carries in
        full (the threat intelligence added to it); their orphans are removed with
        the source's own. Nodes that share a name are renamed in place first, so the
        names compared here are the names pushed.

        ``unread_types`` names the resource types the source could not list this
        run. The source's own components of those types that the tree lacks are
        treated as present: a listing that was refused says nothing of them. A
        mark one of them already holds is kept as it is, for the next run that
        lists its type to judge; so is the mark of a name this environment no
        longer holds, whose type cannot be told, and no environment deletes it.
        ``unread_lines`` gives, by resource type, the line each of them is to say
        in its description, so that none passes for current.
        ``listed_whole`` narrows a type that a source reading several trees
        could not list in some of them alone: by resource type, the names of
        the components known, from what the sync itself last recorded, to
        have stood in a tree that listed the type whole this run
        (``unread_kinds.listed_whole``). Only those are not spared, and
        ``last_listed_gone`` names the ones found. Every other component of
        the type is spared, wherever it stands in Ardoq: a parent a person
        or another tree moved or renamed says nothing of which tree a
        component was read from. A type it does not name is unread everywhere.

        ``every_type_unread`` says the source read something whose type it
        could not tell: every one of its components the tree lacks is spared,
        whatever its type, and nothing is marked, deleted or replaced. The
        marks are returned less those of the names the tree holds, a renamed
        component's under its new name; a name still missing keeps its date.

        ``case_insensitive_types`` says the source names a type in no set case
        (``unread_kinds.folds_case``): an unread type is then matched whatever
        its case. For any other source, two types that differ in case alone
        are two types.

        ``former_names`` gives, by node ID, the name an earlier release gave a
        node by cutting inside a word (``cut_name_rename``): its component is
        renamed in place to the node's name where that can be done, and is
        otherwise left as it is for the run, neither marked nor counted. So is
        the component of a node whose name changed because a namesake came or
        went (``pushed_names``); ``names_as_read`` gives, by node ID, the name
        its source gave a node the connector itself told apart from one.

        ``untold_types`` says the source held records back without saying of
        which type, only of which they are not: a type Ardoq holds of the
        source that it does not rule out is unread as if ``unread_types``
        named it, though neither the tree nor its last copy holds one.

        ``stood_for`` names the components another source's component now stands
        for (ADR 0086): one that is due is left in an environment while a reference
        the sync did not make reaches or leaves it there, and while the component
        that stands for it is not there; ``last_kept_linked`` names those left. No
        other record is pushed under such a name.
        """
        self._stood_for = dict(stood_for or {})
        self.last_kept_linked = []
        self.last_withheld = []
        self.last_spared = []
        self.last_spared_kinds = {}
        self.last_listed_gone = {}
        self.last_deleted = {}
        self._listed_whole = self._held_names(workspace_id, listed_whole or {})
        self._fold = case_insensitive_types
        self.last_spared_marked = True
        self.last_push_succeeded = False
        self.last_source_absent = False
        self.last_names_hidden = None
        if not target_nodes:
            return self._align_empty_tree(
                workspace_id,
                source,
                marks,
                now,
                also_owned,
                unread_types,
                unread_lines or {},
                every_type_unread,
                case_insensitive_types,
                rewritten,
                untold_types,
            )
        steps = PushedNameSteps(
            self._log,
            self._audit,
            self._pushed_names,
            self._save_names_ahead,
            workspace_id,
            source,
            target_nodes,
            names_as_read,
            former_names,
            tuple(self.ardoq.record_places()),
        )
        names = steps.names
        if not steps.settle(self.ardoq):
            return marks
        never_pushed = names.never_pushed
        qualify_duplicate_names(target_nodes)
        # The name the last push gave each node, or an earlier release that cut
        # inside a word.
        before = names.before(target_nodes)

        self._log.info(
            "Aligning workspace '%s' with %d target nodes.", workspace_id, len(target_nodes)
        )

        try:
            # A masked environment serves a component under a former name too.
            existing = self._held(workspace_id, with_former_names(target_nodes, before))
        except APIError as e:
            self._log.error(
                "ModelAligner: cannot fetch existing components: %s",
                sanitize_for_log(e),
            )
            return marks

        held_back = unconfirmed(target_nodes, existing, owner_of, resource_type_of)
        if held_back:
            # Nothing Ardoq holds is theirs yet, so nothing is orphaned by it.
            roots = sum(1 for node in target_nodes if node.id in held_back and not node.parent_id)
            self._log.warning(
                "Workspace '%s': %d new root(s) and what is beneath them, %d node(s), are "
                "not pushed this run: each may be a component the workspace already holds "
                "under another name, and the reading that says so was not made.",
                workspace_id,
                roots,
                len(held_back),
            )
            target_nodes = [node for node in target_nodes if node.id not in held_back]
            if not target_nodes:
                return marks
        unread_types, unread_lines = with_untold(
            existing, source, unread_types, unread_lines or {}, untold_types
        )
        # What the reading would have said of such a root is not known: its
        # component keeps the key it has.
        carry_keys(target_nodes, existing, owner_of, resource_type_of)
        own = {*([source] if source else []), *also_owned}
        hidden = bool(hides_names(target_nodes))
        self.last_names_hidden = hidden
        # A read that lacks a part of the source says nothing of the names it
        # lacks, and the record keeps them; never those of a tree that hides
        # its names, which may be people's.
        whole = hidden or not (held_back or unread_types or every_type_unread)
        self._avoid_foreign_names(workspace_id, target_nodes, existing, own, hidden)
        renaming = steps.with_former_names(target_nodes, before)
        renames = self._rename_calm_components(workspace_id, renaming, existing, names)
        if renames is None:
            steps.rename_failed()
            return marks
        steps.renamed(renames, renaming)
        kept_earlier = steps.keep_earlier_names(target_nodes, renaming)
        if kept_earlier:
            try:
                # Read again under the names now pushed: a masked environment
                # serves a component under the name its node has in the tree.
                existing = self._held(workspace_id, target_nodes)
            except APIError as e:
                self._log.error(
                    "ModelAligner: cannot fetch existing components: %s", sanitize_for_log(e)
                )
                return marks
        # A component under a name cut inside a word that was not renamed is left
        # as it is for the run.
        held_now = {str(c["name"]) for c in existing if isinstance(c.get("name"), str)}
        # One a node is pushed under once more is found, not spared.
        kept_cut = kept_former_names(renaming, renames, held_now) - kept_earlier
        # The components read before the renames, under the names they now have.
        existing = renamed_components(existing, renames)
        # A node still under no component may be held under its former name as
        # stated, where a run before this one pushed it without its namesakes.
        held_now = {str(c["name"]) for c in existing if isinstance(c.get("name"), str)}
        again = with_stated_former_names(target_nodes, former_names or {}, before, held_now)
        given_up = self._given_up(workspace_id, again, marks)
        if given_up:
            again = with_stated_former_names(
                target_nodes, former_names or {}, before, held_now, given_up
            )
        if carries_former_names(again):
            more = self._rename_calm_components(workspace_id, again, existing)
            if more is None:
                return marks
            kept_cut |= kept_former_names(again, more, held_now)
            existing = renamed_components(existing, more)
            renames = [*renames, *more]
        # A person's old name is kept nowhere: its mark moves to the new name.
        marks = moved_marks(marks, renames)
        target_names = {n.name for n in target_nodes}
        existing_names = {c["name"] for c in existing if c.get("name")}
        # A key two components carry names no one of them: both stay as they are.
        shared_key = set(conflicting_holders(target_nodes, existing, owner_of)) - target_names
        self._log_orphans(
            workspace_id,
            _loggable_orphans(existing, target_names | shared_key | kept_cut, own),
            hidden,
        )

        already_aligned = len(target_names & existing_names)
        self._log.info(
            "Workspace '%s': %d components already present, %d will be upserted.",
            workspace_id,
            already_aligned,
            len(target_names) - already_aligned,
        )

        renamed_away = {rename.old_name for rename in renames if not rename.personal} - {
            rename.new_name for rename in renames
        }
        # Where a run that did not end renamed a node, an environment pushed
        # by name holds it under the name it was renamed from, which that run
        # did not mark, and never held it under the one it was renamed to.
        renamed_away = (renamed_away - never_pushed) | names.renamed_from
        try:
            self.ardoq.push_model_tree(target_nodes, workspace_id)
        except APIError as e:
            self._log.error(
                "ModelAligner: push failed for workspace '%s': %s",
                workspace_id,
                sanitize_for_log(e),
            )
            if source is None or marks is None or not renamed_away:
                return marks
            return marked_away(marks, renamed_away, target_names, now)

        self.last_push_succeeded = True
        steps.pushed(target_nodes, whole)
        self._log.info(
            "Workspace '%s' alignment complete - %d components reconciled.",
            workspace_id,
            len(target_nodes),
        )
        if rewritten:
            self._remove_rewritten(workspace_id, existing, target_names, rewritten)
        # The names this run holds, before any spared name joins them, and the
        # name an environment that holds pseudonyms holds each under.
        present = target_names | shared_key | held_names(existing)
        spared: Set[str] = set()
        if source is not None and (unread_types or every_type_unread):
            spared = self._spared(
                workspace_id,
                source,
                existing,
                target_names,
                unread_types,
                unread_lines or {},
                every_type_unread,
                case_insensitive_types,
            )
        spared |= kept_cut
        target_names = target_names | spared | shared_key
        if source is None or marks is None:
            return marks
        if every_type_unread:
            # What the tree lacks may be anything of the source's: nothing is gone,
            # and a name the tree holds again is no longer missing.
            return {name: since for name, since in marks.items() if name not in present}
        updated = self._remove_own_orphans(
            workspace_id,
            source,
            existing,
            target_names,
            marks,
            now,
            also_owned,
            renamed_away=renamed_away,
            spared=spared,
            unread_types=unread_types,
            names_hidden=hidden,
        )
        if replaced and not self.last_withheld:
            heard = {node.name for node in target_nodes if says_reported(node.extra_fields)}
            self._remove_replaced(workspace_id, existing, target_names, replaced, heard)
        return updated

    def _held(self, workspace_id: str, nodes: Sequence[ResourceNode]) -> List[Dict[str, Any]]:
        """The components the workspace holds, each under the name ``nodes`` give
        it. A destination that holds pseudonyms (ADR 0061) says which component
        is which node's; any other holds the names themselves."""
        return self.ardoq.held_as_modelled(workspace_id, nodes)

    def _held_names(
        self, workspace_id: str, listed: Mapping[str, Collection[str]]
    ) -> Dict[str, Dict[str, str]]:
        """By kind, each name the workspace may hold one of ``listed``'s names
        under, with that name. A destination that holds pseudonyms (ADR 0061)
        says which, from one reading of the workspace for every kind, so that a
        name whose masked form holds another name's pseudonym is found by the
        mark its component carries; any other holds the names themselves. Two
        names that share a form may each be held under the other's, so which
        component is whose is unknown: neither is given, and each such
        component is kept as one of a kind that was not read rather than taken
        for gone."""
        names = sorted({name for kind_names in listed.values() for name in kind_names})
        if not names:
            return {kind: {name: name for name in named} for kind, named in listed.items()}
        stored = self.ardoq.stored_forms(names, workspace_id)
        forms = {name: set(held) for name, held in stored.items()}
        owners: Dict[str, Set[str]] = {}
        for name, held in forms.items():
            for form in held:
                owners.setdefault(form, set()).add(name)
        shared = {name for named in owners.values() if len(named) > 1 for name in named}
        return {
            kind: {
                form: name
                for name in kind_names
                if name not in shared
                for form in forms.get(name, {name})
            }
            for kind, kind_names in listed.items()
        }

    def _listed_names(self, kind: str) -> Mapping[str, str]:
        """By each name the workspace may hold it under, the name the tree knows
        of each component of ``kind`` that may be taken for gone this push; the
        type matched whatever its case for a source that names it in no set
        case, as ``_spared`` matches it."""
        if kind in self._listed_whole or not self._fold:
            return self._listed_whole.get(kind, {})
        stated = kind_among(folded_kinds(self._listed_whole, True), kind, True)
        return self._listed_whole.get(stated, {}) if stated is not None else {}

    def _spared(
        self,
        workspace_id: str,
        source: str,
        existing: List[Dict[str, Any]],
        target_names: Set[str],
        unread_types: Collection[str],
        lines: Mapping[str, str],
        every_type: bool = False,
        fold: bool = False,
    ) -> Set[str]:
        """The names of ``source``'s components of a type it could not list this
        run that the tree lacks, which are kept, each made to say that its kind
        was not read. ``last_spared_kinds`` counts them by type, and
        ``last_spared_marked`` is False when they could not be made to say so.
        For a type that is unread in some trees alone, the names known to have
        stood in a tree that listed it whole (``_listed_whole``, under every
        name the workspace may hold each by): one of those is not spared and
        is named in ``last_listed_gone`` by the name the tree knows; any other
        is.
        With ``fold``, a type is matched whatever its case: such a source may
        name it in another case than a component was pushed with, as Resource
        Graph does not promise the case of a type, and the component is counted
        under the type as named.
        With ``every_type``, a component of a type the source did not name is
        spared too, counted under its own type, and says that its kind was not
        read where ``lines`` gives no line for that type.

        The source's components the tree lacks that hold a spared one, at any
        depth, are kept with it: Ardoq deletes no component that holds one it
        keeps. They keep any mark's day and are judged once nothing under them
        is spared. A name is kept so only when every component of the source by
        that name holds a spared one; otherwise it is judged, and Ardoq deletes
        the one that holds nothing that stays and keeps the other with its mark."""
        # By the type, case-folded with ``fold``, the type as the source names it.
        unread = folded_kinds(unread_types, fold)
        marked = dict(lines)
        spared: Set[str] = set()
        spared_ids: Set[str] = set()
        for component in existing:
            description = component.get("description")
            kind = resource_type_of(description)
            stated = kind_among(unread, kind, fold)
            if every_type and stated is None:
                stated = kind
            if (
                component.get("name")
                and str(component["name"]) not in target_names
                and owner_of(description) == source
                and kind is not None
                and stated is not None
            ):
                name = str(component["name"])
                # Each name it may be held under, with the name the tree knows.
                held = self._listed_whole.get(kind, self._listed_whole.get(stated, {}))
                if name in held:
                    # Its own tree listed the kind whole, and it is not there.
                    self.last_listed_gone.setdefault(stated, []).append(held[name])
                    continue
                if kind not in marked and stated in marked:
                    marked[kind] = marked[stated]
                elif kind not in marked and every_type:
                    marked[kind] = not_read_line("")
                spared.add(name)
                if component.get("_id"):
                    spared_ids.add(str(component["_id"]))
                self.last_spared_kinds[stated] = self.last_spared_kinds.get(stated, 0) + 1
        self.last_spared = sorted(spared)
        holding = _holding(existing, spared_ids, spared | target_names, source)
        if holding:
            self._log.info(
                "Workspace '%s': %d %s component(s) that hold a spared one are kept with it.",
                sanitize_for_log(workspace_id, 64),
                len(holding),
                sanitize_for_log(source, 64),
            )
        if spared:
            self._log.warning(
                "Workspace '%s': %d %s component(s) of a kind that was not read this run "
                "are kept, and say that they were not read.",
                sanitize_for_log(workspace_id, 64),
                len(spared),
                sanitize_for_log(source, 64),
            )
            self._mark_spared(workspace_id, source, marked)
            self._audit.log(
                "aligner.orphans.spared",
                workspace_id=workspace_id,
                source=source,
                count=len(spared),
            )
        return spared | holding

    def _mark_spared(self, workspace_id: str, source: str, lines: Mapping[str, str]) -> None:
        """Has the spared components say in every environment that their kind was
        not read. A failure is tried again next run: the line is written once."""
        if not lines:
            self.last_spared_marked = False
            return
        try:
            self.ardoq.mark_unread_components(workspace_id, self.last_spared, source, dict(lines))
        except APIError as e:
            self.last_spared_marked = False
            self._log.error(
                "Workspace '%s': %d spared %s component(s) could not be marked as not "
                "read; tried again next run: %s",
                sanitize_for_log(workspace_id, 64),
                len(self.last_spared),
                sanitize_for_log(source, 64),
                sanitize_for_log(e),
            )

    def _remove_replaced(
        self,
        workspace_id: str,
        existing: List[Dict[str, Any]],
        target_names: Set[str],
        replaced: Collection[str],
        heard: Set[str],
    ) -> None:
        """Deletes the components of ``replaced`` owners the tree no longer holds,
        where the component each is under is one of ``heard``: pushed this run and
        saying its cloud reported. Any other is spared: its parent is missing, and
        takes it along when its own grace period ends, or was not heard."""
        names = {
            str(component["_id"]): str(component["name"])
            for component in existing
            if component.get("_id") and component.get("name")
        }
        theirs = [
            component
            for component in existing
            if component.get("name")
            and str(component["name"]) not in target_names
            and owner_of(component.get("description")) in replaced
        ]
        gone = sorted(
            {
                str(component["name"])
                for component in theirs
                if names.get(str(component.get("parent"))) in heard
            }
        )
        spared = {str(component["name"]) for component in theirs} - set(gone)
        # An environment that missed an earlier delete holds findings this one
        # no longer does; it loses them when it catches up.
        self._reconcile_carried_orphans(workspace_id, target_names | spared, set(replaced))
        if not gone:
            return
        try:
            answer: object = self.ardoq.delete_owned_components(
                workspace_id, gone, sorted(replaced)
            )
        except Exception as e:
            self._log.error(
                "Workspace '%s': deleting %d component(s) the tree replaced failed; "
                "retried next run: %s",
                sanitize_for_log(workspace_id, 64),
                len(gone),
                sanitize_for_log(e),
            )
            return
        left = _left(answer, gone)
        self._log.info(
            "Workspace '%s': deleted %d component(s) their owner no longer reports.",
            sanitize_for_log(workspace_id, 64),
            len(gone) - len(left),
        )
        self._audit.log(
            "aligner.replaced.removed", workspace_id=workspace_id, count=len(gone) - len(left)
        )

    def _remove_rewritten(
        self,
        workspace_id: str,
        existing: List[Dict[str, Any]],
        target_names: Set[str],
        rewritten: Collection[str],
    ) -> None:
        """Deletes every component of the ``rewritten`` owners the tree does not
        hold. The run wrote all there is of them into the tree, so nothing of the
        source's read, its marks or its breaker has a say."""
        gone = sorted(
            {
                str(component["name"])
                for component in existing
                if component.get("name")
                and str(component["name"]) not in target_names
                and owner_of(component.get("description")) in rewritten
            }
        )
        self._reconcile_carried_orphans(workspace_id, target_names, set(rewritten))
        if not gone:
            return
        try:
            answer: object = self.ardoq.delete_owned_components(
                workspace_id, gone, sorted(rewritten)
            )
        except Exception as e:
            self._log.error(
                "Workspace '%s': deleting %d component(s) the run rewrote failed; "
                "retried next run: %s",
                sanitize_for_log(workspace_id, 64),
                len(gone),
                sanitize_for_log(e),
            )
            return
        left = _left(answer, gone)
        self._log.info(
            "Workspace '%s': deleted %d component(s) the run no longer writes.",
            sanitize_for_log(workspace_id, 64),
            len(gone) - len(left),
        )
        self._audit.log(
            "aligner.replaced.removed", workspace_id=workspace_id, count=len(gone) - len(left)
        )

    def source_is_absent(self, workspace_id: str, source: str) -> bool:
        """Whether ``source`` owns no component in the workspace, read without
        aligning anything. False when the workspace could not be read: nothing
        then says the source is gone."""
        try:
            existing = self._held(workspace_id, ())
        except APIError as e:
            self._log.error(
                "ModelAligner: cannot fetch existing components: %s",
                sanitize_for_log(e),
            )
            return False
        return not any(owner_of(c.get("description")) == source for c in existing)

    def _align_empty_tree(
        self,
        workspace_id: str,
        source: Optional[str],
        marks: Optional[OrphanMarks],
        now: Optional[datetime],
        also_owned: Collection[str],
        unread_types: Collection[str],
        unread_lines: Mapping[str, str],
        every_type: bool = False,
        fold: bool = False,
        rewritten: Collection[str] = (),
        untold_types: Optional[UntoldTypes] = None,
    ) -> Optional[OrphanMarks]:
        """A source that returned no tree: nothing is pushed, but the components it
        left in the workspace are its orphans like any others. All of them going at
        once trips the breaker, which names them for the operator; accepted, they
        are deleted after the grace period. Skipping the workspace instead left a
        decommissioned source's components in Ardoq for good.

        A tree may be empty because the source could not list its types: those
        of ``unread_types`` are spared as with a tree, said to be unread and
        keeping any mark's day, and only the others may be marked or deleted.
        With ``every_type``, the source read something whose type it could not
        tell: every one of its components is spared, and nothing is marked or
        deleted. ``fold`` matches a type whatever its case, as with a tree."""
        if source is None:
            self._log.info("No target nodes for workspace '%s' - skipping align.", workspace_id)
            return marks
        try:
            existing = self._held(workspace_id, ())
        except APIError as e:
            self._log.error(
                "ModelAligner: cannot fetch existing components: %s",
                sanitize_for_log(e),
            )
            return marks
        if rewritten:
            # The run wrote nothing of theirs, so nothing of theirs is current.
            self._remove_rewritten(workspace_id, existing, set(), rewritten)
        unread_types, unread_lines = with_untold(
            existing, source, unread_types, unread_lines, untold_types
        )
        owns_any = any(owner_of(c.get("description")) == source for c in existing)
        self.last_source_absent = not owns_any
        spared: Set[str] = set()
        if owns_any and (unread_types or every_type):
            spared = self._spared(
                workspace_id, source, existing, set(), unread_types, unread_lines, every_type, fold
            )
        if marks is None:
            if owns_any:
                # Orphan deletion is off, so nothing is marked; the caller is told
                # the source still has components and must not take the read as whole.
                self._log.warning(
                    "Workspace '%s': %s returned no tree and still has components there; "
                    "none is marked or deleted. Orphan deletion is off, so the source stays held "
                    "back until it returns records, its components are removed from the "
                    "workspace, or orphan deletion is switched on.",
                    workspace_id,
                    source,
                )
            else:
                self._log.info("No target nodes for workspace '%s' - skipping align.", workspace_id)
            return marks
        if every_type:
            # What the read lacks may be anything of the source's: nothing is gone.
            return dict(marks)
        if not owns_any:
            if any(parse_iso_utc(since) is not None for since in marks.values()):
                return self._remove_own_orphans(
                    workspace_id,
                    source,
                    existing,
                    set(),
                    marks,
                    now,
                    also_owned,
                    unread_types=unread_types,
                    names_hidden=self._hid_names(workspace_id, source),
                )
            owners = {source, *RETIRED_SOURCES, *also_owned}
            self._reconcile_carried_orphans(workspace_id, set(marks), owners)
            self._log.info("No target nodes for workspace '%s' - skipping align.", workspace_id)
            return marks
        self._log.warning(
            "Workspace '%s': %s returned no tree; its components are treated as orphans%s.",
            workspace_id,
            source,
            ", but for those of a kind it could not list" if unread_types else "",
        )
        return self._remove_own_orphans(
            workspace_id,
            source,
            existing,
            spared,
            marks,
            now,
            also_owned,
            spared=spared,
            unread_types=unread_types,
            names_hidden=self._hid_names(workspace_id, source),
        )

    def _hid_names(self, workspace_id: str, source: str) -> Optional[bool]:
        """For a source that returned no tree: True when its last tree hid its
        names or no tree of it is known to have shown them, so that what it
        left is counted; otherwise None, for what is left to decide."""
        return None if self._names_hidden.get(f"{workspace_id}|{source}") is False else True

    def _is_anothers(self, name: str, node: ResourceNode) -> bool:
        """Whether a component a home stands for has ``name`` and is of a record
        that is not ``node``."""
        kept = self._stood_for.get(name)
        return kept is not None and kept.record_id not in {"", node.id}

    def _avoid_foreign_names(
        self,
        workspace_id: str,
        nodes: List[ResourceNode],
        existing: List[Dict[str, Any]],
        tree_owners: Collection[str],
        hidden: bool = False,
    ) -> None:
        """Renames, in place, each node whose name a component of another source, or
        one made by hand, already holds, to ``<name> (<source>)``; and one whose name
        a duplicate of another record still holds (ADR 0086). A tree read with
        names hidden has how many were renamed logged, and none of the names.

        An upsert matches on the name, so pushing the node under that name would take
        the other component over, rewrite its provenance and, once the node's source
        dropped it, delete it as that source's orphan in every environment.
        """
        owners: Dict[str, Set[Optional[str]]] = {}
        for comp in existing:
            comp_name = comp.get("name")
            if isinstance(comp_name, str):
                owners.setdefault(comp_name, set()).add(component_owner(comp.get("description")))
        tree_names = {node.name for node in nodes}
        qualified: List[str] = []
        for node in nodes:
            ours: Set[Optional[str]] = {
                node.source,
                node_owner(node.source, node.resource_type),
                *tree_owners,
            }
            # A duplicate may be there in another environment alone.
            another = self._is_anothers(node.name, node)
            if not another and owners.get(node.name, set()) <= ours:
                continue
            name, distinct = source_qualified_names(node)
            if (
                len(name) > MAX_QUALIFIED_NAME_LENGTH
                or name in tree_names
                or not (owners.get(name, set()) <= ours)
                or self._is_anothers(name, node)
            ):
                name = distinct
            qualified.append(node.name)
            node.name = name
        if not qualified:
            return
        self._audit.log(
            "aligner.foreign_names.qualified", workspace_id=workspace_id, count=len(qualified)
        )
        if hidden:
            self._log.warning(
                "Workspace '%s': %d name(s) belong to a component of another source or one "
                "made by hand; pushed under a qualified name instead.",
                sanitize_for_log(workspace_id, 64),
                len(qualified),
            )
            return
        self._log.warning(
            "Workspace '%s': %d name(s) belong to a component of another source or one "
            "made by hand; pushed under a qualified name instead: %s",
            sanitize_for_log(workspace_id, 64),
            len(qualified),
            [sanitize_for_log(name, 120) for name in qualified[:MAX_LOGGED_ORPHANS]],
        )

    def _rename_calm_components(
        self,
        workspace_id: str,
        nodes: List[ResourceNode],
        existing: List[Dict[str, Any]],
        journal: Optional[PushedNames] = None,
    ) -> Optional[List[Rename]]:
        """Renames in place the components of renamed CALM elements, before the
        upsert would make new ones (calm_identity.py), and returns the primary
        environment's renames. None when the rename failed: it may still have been
        made, so pushing by name could make a second component for an element, and
        the tree waits for the next run, which plans the rename again."""
        if (
            not any(node_unique_id(node) for node in nodes)
            and not carries_identities(nodes)
            and not carries_former_names(nodes)
        ):
            return []
        try:
            return list(self.ardoq.rename_calm_components(workspace_id, nodes, existing, journal))
        except APIError as e:
            self._log.error(
                "Workspace '%s': renaming CALM components failed; the tree is not pushed "
                "this run: %s",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(e),
            )
            self._audit.log("aligner.calm_rename.failed", workspace_id=workspace_id)
            return None

    def _given_up(
        self, workspace_id: str, nodes: Sequence[ResourceNode], marks: Optional[OrphanMarks]
    ) -> Set[str]:
        """The former names of ``nodes`` whose component carries an orphan mark,
        under any name the workspace may hold it by (a pseudonym, ADR 0061): an
        earlier run gave that component up, and no node takes it over."""
        names = sorted({name for node in nodes if (name := former_name(node)) is not None})
        if not names or not marks:
            return set()
        forms = self.ardoq.stored_forms(names, workspace_id)
        return {name for name in names if marks.keys() & set(forms.get(name, ()))}

    def _log_orphans(self, workspace_id: str, orphaned: List[str], hidden: bool = False) -> None:
        """Says which of the tree's own components it no longer holds. A tree read
        with names hidden has them counted, never named."""
        if not orphaned:
            return
        if hidden:
            self._log.warning(
                "Workspace '%s': %d orphaned component(s) found.",
                sanitize_for_log(workspace_id, 64),
                len(orphaned),
            )
            return
        suffix = "..." if len(orphaned) > MAX_LOGGED_ORPHANS else ""
        self._log.warning(
            "Workspace '%s': %d orphaned component(s) found. Orphans: %s%s",
            workspace_id,
            len(orphaned),
            [sanitize_for_log(name, 120) for name in orphaned[:MAX_LOGGED_ORPHANS]],
            suffix,
        )

    def _remove_own_orphans(
        self,
        workspace_id: str,
        source: str,
        existing: List[Dict[str, Any]],
        target_names: Set[str],
        marks: OrphanMarks,
        now: Optional[datetime],
        also_owned: Collection[str] = (),
        renamed_away: Collection[str] = (),
        spared: Collection[str] = (),
        unread_types: Collection[str] = (),
        names_hidden: Optional[bool] = None,
    ) -> OrphanMarks:
        """Marks the source's orphans, deletes those missing for the days of
        grace, and returns the marks left. A component this run spares, of a
        kind it could not read where it stands, is neither marked nor deleted;
        one already marked keeps its mark's day, so the first later run that
        reads its kind there and still lacks it deletes it when due, and one
        that finds it again clears the mark. A marked name this environment no
        longer holds has no kind to tell: while a type of ``unread_types`` may
        be its kind where it stood, it is kept the same way, and deleted from
        no environment."""
        owners = {source, *RETIRED_SOURCES, *also_owned}
        by_owner: Dict[str, Set[str]] = {}
        for component in existing:
            owner = owner_of(component.get("description"))
            if component.get("name") and owner in owners:
                by_owner.setdefault(str(owner), set()).add(str(component["name"]))
        owned = {name for names in by_owner.values() for name in names}
        orphans = owned - target_names
        # The breaker guards against a partial read of the source's own data. Retired
        # sources' components are always missing, and the caller vouches for the
        # others it names, so neither counts towards it.
        own = by_owner.get(source, set())
        unmarked = own - set(marks)
        newly_missing = (own - target_names) - set(marks)
        if unmarked and len(newly_missing) / len(unmarked) > GC_SAFETY_THRESHOLD_PERCENT:
            self._log.error(
                "Workspace '%s': %d of %d %s components went missing in one run; "
                "orphan deletion withheld.",
                workspace_id,
                len(newly_missing),
                len(unmarked),
                source,
            )
            self._audit.log(
                "aligner.deletion_breaker.tripped",
                workspace_id=workspace_id,
                source=source,
                previously_active=len(unmarked),
                newly_missing=len(newly_missing),
                threshold=GC_SAFETY_THRESHOLD_PERCENT,
            )
            self.last_withheld = sorted(newly_missing)
            return marked_away(marks, renamed_away, target_names, now)

        moment = now or datetime.now().astimezone()
        missing = orphans | (set(renamed_away) - target_names)
        # A mark that is no date, as one an earlier release saved redacted for a
        # name ending in a credential's word, would never come due: it starts over.
        updated: OrphanMarks = {}
        for name in sorted(missing):
            since = marks.get(name)
            dated = since is not None and parse_iso_utc(since) is not None
            updated[name] = since if since is not None and dated else moment.isoformat()
        unjudged = set(spared)
        for name in sorted(unjudged & set(marks)):
            # Spared is not found: an absence that had started goes on being
            # counted, and is judged by the next run that reads the kind there.
            if parse_iso_utc(marks[name]) is not None:
                updated[name] = marks[name]
        # Gone from the primary environment, a marked name may still be held by
        # another, so it stays marked until it is due there too; and until a run
        # reads whatever kind it may be, since what holds it there is unread.
        held = {str(c["name"]) for c in existing if isinstance(c.get("name"), str)}
        # An environment that holds pseudonyms serves a component under the name
        # the model gives it, and says the name it is held under (ADR 0061): a
        # mark made under that name while the model did not name it is the
        # component's, and goes once the model names it again.
        held.update(held_names(existing))
        for name, since in marks.items():
            if name not in held and name not in target_names and parse_iso_utc(since):
                updated.setdefault(name, since)
                if any(name not in self._listed_names(kind) for kind in unread_types):
                    unjudged.add(name)
        updated = dict(sorted(updated.items()))
        due = sorted(
            name
            for name, since in updated.items()
            if name not in unjudged
            and (stamp := parse_iso_utc(since)) is not None
            and (moment - stamp).days >= GC_STALE_DAYS_LIMIT
        )
        findings = findings_owner(source)
        self._audit.log(
            "aligner.orphans.marked",
            workspace_id=workspace_id,
            source=source,
            marked=len(updated),
            due=len(due),
        )
        if not due:
            self._reconcile_carried_orphans(
                workspace_id, target_names | set(updated), owners, (findings,)
            )
            return updated
        # A resource that goes takes the findings under it along: left behind,
        # they would keep their parent in Ardoq for good.
        held_by_due = {
            str(component["_id"])
            for component in existing
            if component.get("_id") and component.get("name") in due
        }
        under_due = sorted(
            str(component["name"])
            for component in existing
            if component.get("name")
            and component.get("parent") in held_by_due
            and owner_of(component.get("description")) == findings
        )
        going, their_owners = due, owners
        if under_due:
            going, their_owners = [*due, *under_due], {*owners, findings}
        try:
            guarded = {name: self._stood_for[name] for name in due if name in self._stood_for}
            answer: object = self.ardoq.delete_owned_components(
                workspace_id, going, sorted(their_owners), *([guarded] if guarded else [])
            )
        except Exception as e:
            self._log.error(
                "Workspace '%s': deleting %d %s orphan(s) failed; retried next run: %s",
                workspace_id,
                len(due),
                source,
                sanitize_for_log(e),
            )
            return updated
        # Ardoq deletes no component that holds one it keeps. Each environment
        # judges its own components, one by one, and names what it left: such a
        # name keeps its mark and its day, and is not said to be deleted.
        left = _left(answer, due)
        deleted = [name for name in due if name not in left]
        self.last_kept_linked = sorted(name for name in left if name in self._stood_for)
        if left:
            hidden = _may_hide(existing, owners, left) if names_hidden is None else names_hidden
            linked = {name: left[name] for name in self.last_kept_linked}
            others = {name: where for name, where in left.items() if name not in linked}
            if linked:
                self._log_left(workspace_id, source, linked, hidden, LEFT_FOR_LINK)
            if others:
                self._log_left(workspace_id, source, others, hidden)
        # Another source's namesake was neither asked to go nor deleted: its
        # kind is not one of these.
        theirs = [c for c in existing if owner_of(c.get("description")) in {None, *their_owners}]
        self.last_deleted = {
            kind: sorted(self._listed_names(kind).get(name, name) for name in names)
            for kind, names in deleted_by_kind(deleted, theirs, self._listed_whole).items()
        }
        if deleted:
            self._log.info(
                "Workspace '%s': deleted %d %s orphan(s) missing for %d days or more.",
                workspace_id,
                len(deleted),
                source,
                GC_STALE_DAYS_LIMIT,
            )
        remaining = {name: since for name, since in updated.items() if name not in deleted}
        self._reconcile_carried_orphans(
            workspace_id, target_names | set(remaining), owners, (findings,)
        )
        return remaining

    def _log_left(
        self,
        workspace_id: str,
        source: str,
        left: Mapping[str, Sequence[str]],
        hidden: bool,
        why: str = LEFT_FOR_COMPONENT,
    ) -> None:
        """Says which orphans that were due an environment left, and where: what
        holds one there may be a person's component or one of the source's own
        that only that environment holds. A source whose names are hidden has
        them counted and never named."""
        environments = sorted({where for places in left.values() for where in places})
        named = "" if hidden else _shown([_placed(name, left[name]) for name in sorted(left)])
        self._log.info(
            "Workspace '%s': %d %s orphan(s) due are left where each %s, in %s; they keep "
            "their mark until it goes%s",
            sanitize_for_log(workspace_id, 64),
            len(left),
            sanitize_for_log(source, 64),
            why,
            ", ".join(sanitize_for_log(where, 64) for where in environments),
            f": {named}" if named else ".",
        )
        self._audit.log(
            "aligner.orphans.left",
            workspace_id=workspace_id,
            source=source,
            count=len(left),
            environments=",".join(environments),
            names=named,
        )

    def _reconcile_carried_orphans(
        self,
        workspace_id: str,
        keep_names: Set[str],
        owners: Set[str],
        dependants: Sequence[str] = (),
    ) -> None:
        """Has an environment that missed deletes catch up. ``dependants`` are
        owners whose components go with a missed one they are under: a resource's
        security findings, which would otherwise keep it there for good."""
        if dependants:
            self.ardoq.reconcile_carried_orphans(
                workspace_id,
                keep_names,
                sorted(owners),
                sorted(dependants),
                *([self._stood_for] if self._stood_for else []),
            )
        else:
            self.ardoq.reconcile_carried_orphans(workspace_id, keep_names, sorted(owners))


def deleted_by_kind(
    due: Collection[str],
    existing: Sequence[Mapping[str, Any]],
    listed_whole: Mapping[str, Collection[str]],
) -> Dict[str, List[str]]:
    """By resource type, the names in ``due`` that were deleted. A component's
    type is read from its description. A name this environment no longer
    holds, as one a person deleted, is taken as of each type ``listed_whole``
    names, the types unread under some roots alone, whatever names it gives
    this run; but not of a type of which a component is known by that name
    under its parent's (``<name> (<parent>)``): that one may be what the name
    stood for, and is still there. Such a component whose type cannot be read
    keeps the name from every type."""
    kinds: Dict[str, Set[str]] = {}
    untyped: Set[str] = set()
    for component in existing:
        name: object = component.get("name")
        if isinstance(name, str):
            kind = resource_type_of(component.get("description"))
            kinds.setdefault(name, set()).update([kind] if kind else [])
            if not kind:
                untyped.add(name)
    missing = {name for name in due if name not in kinds}
    qualified: Dict[str, Set[str]] = {}
    for name, held in kinds.items():
        cut = name.find(" (")
        while cut > 0:
            if name[:cut] in missing:
                spared = set(listed_whole) if name in untyped else held
                qualified.setdefault(name[:cut], set()).update(spared)
            cut = name.find(" (", cut + 1)
    deleted: Dict[str, List[str]] = {}
    for name in sorted(due):
        types = kinds.get(name)
        if types is None:
            types = set(listed_whole) - qualified.get(name, set())
        for kind in sorted(types):
            deleted.setdefault(kind, []).append(name)
    return deleted


def with_untold(
    existing: Sequence[Mapping[str, Any]],
    source: Optional[str],
    unread_types: Collection[str],
    unread_lines: Mapping[str, str],
    untold: Optional[UntoldTypes],
) -> Tuple[Collection[str], Mapping[str, str]]:
    """``unread_types`` and the line of each, with the types ``source``'s
    components in Ardoq have that ``untold`` does not rule out."""
    if untold is None:
        return unread_types, unread_lines
    held = {
        kind
        for component in existing
        if owner_of(component.get("description")) == source
        and (kind := resource_type_of(component.get("description")))
    }
    line = not_read_line("", untold.cause)
    added = dict.fromkeys(held - untold.but_for - set(unread_types), line)
    return {*unread_types, *added}, {**added, **unread_lines}


def held_names(existing: Sequence[Dict[str, Any]]) -> Set[str]:
    """The names an environment that holds pseudonyms (ADR 0061) says it holds
    the components it serves under the model's names under (``HELD_NAME``)."""
    return {str(c[HELD_NAME]) for c in existing if isinstance(c.get(HELD_NAME), str)}


def _left(answer: object, asked: Collection[str]) -> Dict[str, List[str]]:
    """The names of ``asked`` an answer of ``delete_owned_components`` says were
    left, each with the environments that left it. Any other answer says
    nothing was left."""
    if not is_json_object(answer):
        return {}
    wanted = set(asked)
    return {
        name: sorted(str(where) for where in places) if is_json_array(places) else []
        for name, places in sorted(answer.items())
        if name in wanted
    }


def _placed(name: str, places: Sequence[str]) -> str:
    """``name`` with the environments that hold it, for a log line."""
    where = ", ".join(sanitize_for_log(place, 64) for place in places)
    return f"{sanitize_for_log(name, 120)} ({where})"


def _shown(items: Sequence[str]) -> str:
    """At most ``MAX_LOGGED_ORPHANS`` of ``items``, and how many more there are."""
    shown = ", ".join(items[:MAX_LOGGED_ORPHANS])
    more = len(items) - MAX_LOGGED_ORPHANS
    return f"{shown} and {more} more" if more > 0 else shown


def _may_hide(
    existing: Sequence[Mapping[str, Any]], owners: Collection[str], left: Collection[str]
) -> bool:
    """With no tree to say whether its source hides its names: whether the
    names ``left`` must be counted rather than named. They are when a component
    of ``owners`` carries a person's key, and when the primary environment no
    longer holds one of them: its component can then not be judged a person's
    or not, and a name that cannot be judged is never given."""
    own = [component for component in existing if owner_of(component.get("description")) in owners]
    held = {str(component.get("name")) for component in own}
    return any(name not in held for name in left) or any(
        description_key(component.get("description")) is not None for component in own
    )


def _holding(
    existing: Sequence[Mapping[str, Any]],
    spared_ids: Collection[str],
    kept_names: Collection[str],
    source: str,
) -> Set[str]:
    """The names of ``source``'s components, outside ``kept_names``, of which
    every component holds one whose id is in ``spared_ids``, at any depth, found
    through each component's parent as the primary environment holds it.

    A name of which one component holds nothing spared is left out: it is
    judged as an orphan, and Ardoq deletes that one and keeps the one that holds
    a component that stays."""
    by_id = {str(c["_id"]): c for c in existing if c.get("_id")}
    ids_by_name: Dict[str, Set[str]] = {}
    for component in existing:
        name: object = component.get("name")
        if (
            isinstance(name, str)
            and name
            and name not in kept_names
            and owner_of(component.get("description")) == source
        ):
            ids_by_name.setdefault(name, set()).add(str(component.get("_id")))
    holds: Set[str] = set()
    for spared_id in spared_ids:
        parent: object = by_id[spared_id].get("parent") if spared_id in by_id else None
        # A component already passed has had its whole line walked.
        while isinstance(parent, str) and parent in by_id and parent not in holds:
            holds.add(parent)
            parent = by_id[parent].get("parent")
    return {name for name, ids in ids_by_name.items() if ids <= holds}


def _loggable_orphans(
    existing: Sequence[Dict[str, Any]], present: Set[str], owners: Collection[str]
) -> List[str]:
    """The names of the components the tree lacks that its log may name: those of
    its own sources. Sources share workspaces, so another's components, which this
    tree never holds, are not its orphans, and may be people. A tree that names no
    source logs every component but one that carries a person's key."""
    named: Set[str] = set()
    for component in existing:
        name, description = component.get("name"), component.get("description")
        if not isinstance(name, str) or not name or name in present:
            continue
        if owners:
            if owner_of(description) in owners:
                named.add(name)
        elif description_key(description) is None:
            named.add(name)
    return sorted(named)


def marked_away(
    marks: OrphanMarks,
    renamed_away: Collection[str],
    target_names: Set[str],
    now: Optional[datetime],
) -> OrphanMarks:
    """``marks`` with each name renamed away in place this run marked too, when the
    run ends before its orphans are compared (a failed push, a tripped breaker). The
    primary environment has nothing left to rename next run, so an environment that
    still holds the old name would otherwise keep it for good. These names never count
    towards the breaker: the primary no longer holds them."""
    away = set(renamed_away) - target_names
    if not away:
        return dict(marks)
    moment = (now or datetime.now().astimezone()).isoformat()
    return dict(sorted({**{name: moment for name in away}, **marks}.items()))


def moved_marks(marks: Optional[OrphanMarks], renames: Sequence[Rename]) -> Optional[OrphanMarks]:
    """``marks`` with the mark of each person's old name under the new one, the
    earlier time kept when both are marked; ``marks`` itself is not changed."""
    moved = {rename.old_name: rename.new_name for rename in renames if rename.personal}
    if not marks or not moved.keys() & marks.keys():
        return marks
    updated: OrphanMarks = {}
    for name, since in marks.items():
        kept = moved.get(name, name)
        updated[kept] = min(updated[kept], since) if kept in updated else since
    return dict(sorted(updated.items()))


def renamed_components(
    components: List[Dict[str, Any]], renames: Sequence[Rename]
) -> List[Dict[str, Any]]:
    """``components`` with the renamed ones under their new names; the list and its
    components are not changed."""
    if not renames:
        return components
    names = {rename.component_id: rename.new_name for rename in renames}
    return [
        {**component, "name": names[component["_id"]]}
        if isinstance(component.get("_id"), str) and component["_id"] in names
        else component
        for component in components
    ]


def accept_withheld_orphans(
    state: Dict[str, Any], workspace_id: str, source: str, now: datetime
) -> int:
    """Marks the components the breaker last held back for ``workspace_id`` and
    ``source`` as orphans from ``now``, so they are deleted after the grace period
    unless they return. Returns how many were accepted; 0 when nothing is withheld.

    This is the operator's answer to a deliberate removal of more than the breaker's
    share of a source's components, which would otherwise trip it on every run.
    """
    key = f"{workspace_id}|{source}"
    withheld = state.get(WITHHELD_STATE_KEY)
    entry = withheld.pop(key, None) if is_json_object(withheld) else None
    names = entry.get("names") if is_json_object(entry) else None
    if not is_json_array(names):
        return 0
    accepted = sorted({name for name in names if isinstance(name, str) and name})
    orphans = state.get(ORPHAN_STATE_KEY)
    if not is_json_object(orphans):
        orphans = state[ORPHAN_STATE_KEY] = {}
    marks = orphans.get(key)
    marks = dict(marks) if is_json_object(marks) else {}
    for name in accepted:
        marks.setdefault(name, now.isoformat())
    if marks:
        orphans[key] = marks
    return len(accepted)
