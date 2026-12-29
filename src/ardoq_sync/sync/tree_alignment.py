"""One source's tree through the aligner, with the orphan marks the sync state
keeps for it, and what the state keeps of the push: the marks that are left,
the orphans the breaker withheld, whether the tree hid its names, and which
sources' reads the run holds back as ones that may be partial."""

import copy
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import UntoldTypes
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY, ModelAligner
from ardoq_sync.sync.link_authorship import StoodFor
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.run_switches import aligner_on, orphan_deletion_on, orphans_judged
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log


def state_key(connector: SourceConnector) -> str:
    """The key of a source's entries in sync state: its workspace and its name."""
    return f"{connector.get_ardoq_workspace_id()}|{connector.source_name}"


def read_is_held_back(state: SyncRunState, connector: SourceConnector) -> bool:
    """Whether a breaker holds this source's read back, so that it may be
    partial: the catalogue's breaker in this run, or the aligner's, which
    withheld the source's orphans at its last push and has not been answered
    since."""
    tripped = connector.source_name in state.lifecycle.tripped_sources
    return tripped or state_key(connector) in state.withheld


def held_back_sources(state: SyncRunState) -> List[str]:
    """The sources whose read this run holds back so far as one that may be
    partial: by a deletion breaker, or because their read came back empty and
    could not be confirmed, or a kind they could not list left nothing that can
    be kept. The design workspace takes the running ones."""
    return [c.source_name for c in state.connectors if c.source_name in state.withheld_this_run]


def unanswered_sources(state: SyncRunState) -> List[str]:
    """The sources whose orphans the aligner withheld at an earlier push, a word
    no run has answered since: with orphan deletion off none answers it until it
    is accepted (Runbook 17)."""
    return [c.source_name for c in state.connectors if state_key(c) in state.withheld]


@dataclass(frozen=True)
class TreePush:
    """One source's tree on its way through the aligner, and what the run
    knows of the read it came from.

    ``now`` is when the run marks what it finds missing. ``also_owned`` names
    the other owners whose components this tree holds all there is of, and
    ``replaced`` those whose components this read replaces whole.
    ``unread_types`` are the kinds the source could not list, ``unread_lines``
    what each is marked with, and ``listed_whole`` the roots that listed a kind
    another root could not. ``every_type``: the source read something it named
    no type for, so every one of its types is unread. ``fold``: the source
    names its types in no set case, so an unread type is matched whatever its
    case. ``rewritten`` names the owners whose components the run itself wrote
    into the tree, which holds all there is of them. ``former_names`` gives, by
    node ID, the name an earlier release cut inside a word
    (``cut_name_rename``), and ``names_as_read`` the name its source gave a
    node the connector itself told apart from a namesake (``pushed_names``).
    ``untold_types`` says which types the records the source held back are
    not of (``ReadReport.untold_types``). ``stood_for`` names the components of
    the source that another source's component now stands for (ADR 0086)."""

    now: datetime
    workspace_id: str
    source: str
    nodes: List[ResourceNode]
    also_owned: Sequence[str] = ()
    replaced: Sequence[str] = ()
    unread_types: Collection[str] = ()
    unread_lines: Optional[Mapping[str, str]] = None
    listed_whole: Optional[Mapping[str, Collection[str]]] = None
    every_type: bool = False
    fold: bool = False
    rewritten: Sequence[str] = ()
    former_names: Optional[Mapping[str, str]] = None
    names_as_read: Optional[Mapping[str, str]] = None
    untold_types: Optional[UntoldTypes] = None
    stood_for: Optional[Mapping[str, StoodFor]] = None


def restart_marks_while_off(state: SyncRunState, now: datetime) -> None:
    """While either switch is off no run looks for what is missing, so no mark may
    age: each starts over at ``now``. What is still missing once both are on is
    then missing for the whole grace period before it is deleted (ADR 0088). What
    was saved started over when the run began (``start_saved_marks_over``)."""
    if not state.publishes or orphans_judged(state.flags):
        return
    held = state.orphan_marks if state.orphan_marks is not None else {}
    count = 0
    for key, marks in held.items():
        if is_json_object(marks):
            held[key] = dict.fromkeys(marks, now.isoformat())
            count += len(marks)
    state.log.warning(
        "No component a model tree no longer holds is deleted: the model aligner is %s and "
        "orphan deletion is %s. %d component(s) marked as missing start their grace period "
        "over (Runbook 17).",
        "on" if aligner_on(state.flags) else "off",
        "on" if orphan_deletion_on(state.flags) else "off",
        count,
    )
    state.audit.log(
        "aligner.deletion.off",
        run_id=state.run_id,
        model_aligner=aligner_on(state.flags),
        orphan_deletion=orphan_deletion_on(state.flags),
        marks=count,
    )


def start_saved_marks_over(state: SyncRunState, saved: Dict[str, Any], now: datetime) -> None:
    """While either switch is off, gives every mark of ``saved``, the state a run has
    just read, the time of the run, and saves it before anything else is done: a run
    stopped at any point then leaves no mark that aged. The run's save at its end is
    joined on what is written here."""
    marks: object = saved.get(ORPHAN_STATE_KEY)
    if not state.publishes or orphans_judged(state.flags) or not is_json_object(marks):
        return
    started_over = {
        key: dict.fromkeys(names, now.isoformat()) if is_json_object(names) else names
        for key, names in marks.items()
    }
    if started_over == marks:
        return
    try:
        state.store.save_state({**saved, ORPHAN_STATE_KEY: started_over})
    except Exception as e:
        state.log.error(
            "The grace period of what is missing could not be started over in the sync state "
            "ahead of the run; the save at its end does it: %s",
            sanitize_for_log(e),
        )
        return
    saved[ORPHAN_STATE_KEY] = started_over
    state.loaded[ORPHAN_STATE_KEY] = copy.deepcopy(started_over)


def align_tree(state: SyncRunState, aligner: ModelAligner, push: TreePush) -> bool:
    """Pushes through the aligner, with this source's orphan marks when they can be
    kept; otherwise orphans are only logged. Returns whether the tree was pushed."""
    workspace_id, source, nodes, now = push.workspace_id, push.source, push.nodes, push.now
    also_owned, replaced, unread_types = push.also_owned, push.replaced, push.unread_types
    unread_lines, listed_whole = push.unread_lines, push.listed_whole
    every_type, fold = push.every_type, push.fold
    # With the aligner off the records of the design comparison stay too.
    rewritten = push.rewritten if aligner_on(state.flags) else ()
    former_names = push.former_names
    key = f"{workspace_id}|{source}"
    marks: Optional[Dict[str, str]] = None
    if state.orphan_marks is not None:
        stored = state.orphan_marks.get(key)
        marks = dict(stored) if is_json_object(stored) else {}
    if push.stood_for:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=every_type,
            case_insensitive_types=fold,
            rewritten=rewritten,
            former_names=former_names,
            names_as_read=push.names_as_read,
            untold_types=push.untold_types,
            stood_for=push.stood_for,
        )
        state.merged.run.kept_for_links[source] = list(aligner.last_kept_linked)
    elif push.untold_types is not None:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=every_type,
            case_insensitive_types=fold,
            rewritten=rewritten,
            former_names=former_names,
            names_as_read=push.names_as_read,
            untold_types=push.untold_types,
        )
    elif push.names_as_read:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=every_type,
            case_insensitive_types=fold,
            rewritten=rewritten,
            former_names=former_names,
            names_as_read=push.names_as_read,
        )
    elif former_names:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=every_type,
            case_insensitive_types=fold,
            rewritten=rewritten,
            former_names=former_names,
        )
    elif rewritten:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=every_type,
            case_insensitive_types=fold,
            rewritten=rewritten,
        )
    elif every_type:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            every_type_unread=True,
            case_insensitive_types=fold,
        )
    elif unread_types and listed_whole is not None:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            listed_whole,
            case_insensitive_types=fold,
        )
    elif unread_types:
        updated = aligner.align_workspace(
            workspace_id,
            nodes,
            source,
            marks,
            now,
            also_owned,
            replaced,
            unread_types,
            unread_lines,
            case_insensitive_types=fold,
        )
    else:
        updated = aligner.align_workspace(
            workspace_id, nodes, source, marks, now, also_owned, replaced, unread_types
        )
    if aligner.last_names_hidden is not None:
        state.names_hidden[key] = aligner.last_names_hidden
    if marks is not None and state.orphan_marks is not None and updated is not None:
        if updated:
            state.orphan_marks[key] = updated
        else:
            state.orphan_marks.pop(key, None)
        if aligner.last_withheld:
            state.withheld[key] = {"names": aligner.last_withheld, "at": now.isoformat()}
        elif not every_type and orphans_judged(state.flags):
            # A run that took nothing for gone, or judged nothing, says nothing
            # of what the breaker last held back.
            state.withheld.pop(key, None)
    if aligner.last_withheld:
        state.withheld_this_run.add(source)
    return aligner.last_push_succeeded
