"""The references of a record that stands behind the component of another
source, made to and from that component (ADR 0086).

Every link step goes on naming the records it always named. What it asks for is
read here on its way to Ardoq: a link with an end that was left out of its tree
is taken out of its set, whose reference to the old component then goes, and is
kept for the last link step. That one makes it from home to home, together with
the references the trees state among their own records. Each such reference says
in its description that it was made for a merged record, so the step removes its
own and no other, and no other step removes one of them.

A link both of whose ends have one home says nothing any more and is dropped. A
link to a record that waits for the merged model is dropped until it is pushed.
A link to a home the run did not push is not known to be made: it counts as
unresolved in its own set, so the reference there is stays.
"""

from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.sync.fold_plan import RecordKey
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, LinkSet, LinkTarget
from ardoq_sync.sync.mapper import reference_type_ids
from ardoq_sync.sync.merged_memory import MovedSet
from ardoq_sync.sync.run_switches import orphans_judged
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.sync.manager_handoff import SyncRunState

# A link between two homes by their records, so one said twice is made once.
Ends = Tuple[RecordKey, RecordKey]


@dataclass
class StatedLinks:
    """The links of one run that were taken out of their sets, by the set they go
    to, and what the run knows of each kind of link, a source and its text."""

    moved: Dict[MovedSet, Dict[Ends, CrossWorkspaceLink]] = field(
        default_factory=dict[MovedSet, Dict[Ends, CrossWorkspaceLink]]
    )
    # The kinds the link steps reconciled: any other says nothing of what is gone.
    spoken: Set[Tuple[str, str]] = field(default_factory=set[Tuple[str, str]])
    # The kinds of which a link could not be told: none of their links is stale.
    doubtful: Set[Tuple[str, str]] = field(default_factory=set[Tuple[str, str]])
    # The workspaces and texts of links whose type the workspace's model lacks.
    without_type: Set[Tuple[str, str]] = field(default_factory=set[Tuple[str, str]])
    # Each workspace's reference types by name, read once.
    types: Dict[str, Dict[str, int]] = field(default_factory=dict[str, Dict[str, int]])


class MergedLinks:
    """Moves a run's links from the records behind a home to the home."""

    def __init__(self, state: "SyncRunState") -> None:
        self._state = state
        self._merged = state.merged
        self._stated = state.merged.run.stated
        self._pushed: Mapping[RecordKey, ResourceNode] = {
            (node.source, node.id): node for nodes in state.pushed_trees.values() for node in nodes
        }
        self._absent = state.merged.run.absent

    def route(self, source_workspace: str, targets: Sequence[LinkTarget]) -> List[LinkTarget]:
        """``targets`` without the links that name a record left out of its tree."""
        speakers = self._sources_of(source_workspace)
        return [
            (
                workspace,
                [self._routed(source_workspace, speakers, link_set) for link_set in sets],
            )
            for workspace, sets in targets
        ]

    def _routed(self, source_workspace: str, speakers: Sequence[str], link_set: LinkSet) -> LinkSet:
        text = link_set.description
        said = {(speaker, text) for speaker in speakers}
        self._stated.spoken |= said
        if link_set.known_unresolved or link_set.kept_records or link_set.unread:
            self._stated.doubtful |= said
        kept: List[CrossWorkspaceLink] = []
        unresolved: List[str] = []
        for link in link_set.links:
            source = (link.source.source, link.source.id)
            target = (link.target.source, link.target.id)
            if source not in self._absent and target not in self._absent:
                kept.append(link)
            elif not self._move(
                (source, target),
                link_set.reference_type,
                source_workspace,
                text,
                link.source.source,
                False,
            ):
                unresolved.append(
                    f"{link.source.name} -> {link.target.name} (the component that stands "
                    "for one of them was not pushed this run)"
                )
        if len(kept) == len(link_set.links):
            return link_set
        return replace(
            link_set, links=kept, known_unresolved=[*link_set.known_unresolved, *unresolved]
        )

    def _move(
        self,
        ends: Ends,
        reference_type: ReferenceType,
        workspace: str,
        text: str,
        stated_by: str,
        in_tree: bool,
    ) -> bool:
        """Keeps the link for the last step, or drops it when nothing is left of
        it; False when a home was not pushed, so the link cannot be made."""
        homes = [self._merged.home_of(key) for key in ends]
        if None in homes or homes[0] == homes[1]:
            return True
        source, target = (self._pushed.get(home) if home else None for home in homes)
        places = [self._workspace_of(home[0]) for home in homes if home]
        if source is None or target is None or places[0] is None or places[1] is None:
            self._stated.doubtful.add((stated_by, text))
            return False
        type_id = self._type_in(places[0], reference_type, workspace)
        if type_id is None:
            self._stated.without_type.add((places[0], text))
            self._stated.doubtful.add((stated_by, text))
            return True
        moved = MovedSet(places[0], places[1], type_id, text, stated_by, in_tree)
        self._stated.moved.setdefault(moved, {})[
            ((source.source, source.id), (target.source, target.id))
        ] = CrossWorkspaceLink(source, target)
        return True

    def reconcile(self) -> int:
        """Makes the moved links and removes those of an earlier run that are not
        stated any more. Returns how many could not be resolved."""
        merged, stated = self._merged, self._stated
        unresolved = 0
        for cut in merged.run.cut:
            by = cut.source[0]
            workspace = self._workspace_of(by)
            if by not in self._state.pushed_trees or workspace is None:
                continue
            if not self._move(
                (cut.source, cut.target), cut.reference_type, workspace, cut.description, by, True
            ):
                unresolved += 1
        for place, text in sorted(stated.without_type):
            self._state.log.warning(
                "Workspace '%s' has no reference type of the name '%s' has where it was "
                "stated, so no such reference is made for a merged record there.",
                sanitize_for_log(place, 64),
                sanitize_for_log(text, 64),
            )
        remembered = merged.memory.moved
        entries = sorted({*stated.moved, *remembered})
        held: List[MovedSet] = []
        unresolved += len(stated.without_type)
        for workspace in sorted({entry.source_workspace for entry in entries}):
            of_workspace = [entry for entry in entries if entry.source_workspace == workspace]
            left, count = self._reconcile_workspace(workspace, of_workspace)
            held.extend(left)
            unresolved += count
        merged.memory.moved = held
        return unresolved

    def _reconcile_workspace(
        self, workspace: str, entries: Sequence[MovedSet]
    ) -> Tuple[List[MovedSet], int]:
        """The sets of ``entries`` that may still have a reference in Ardoq, and how
        many of their links could not be resolved."""
        targets: Dict[str, List[LinkSet]] = {}
        held: List[MovedSet] = []
        for entry in entries:
            links = list(self._stated.moved.get(entry, {}).values())
            whole = self._is_whole(entry)
            if links or not whole or not orphans_judged(self._state.flags):
                # One that is not stated and may not be removed is asked for again.
                held.append(entry)
            if links or whole:
                targets.setdefault(entry.target_workspace, []).append(
                    LinkSet(
                        links,
                        entry.reference_type,
                        entry.description,
                        kept_records=0 if whole else 1,
                        by_description=True,
                    )
                )
        if not targets:
            return held, 0
        try:
            results = self._state.ardoq.reconcile_link_targets(workspace, sorted(targets.items()))
        except Exception as e:
            self._state.log.error(
                "The references of merged records in '%s' were not reconciled; tried again "
                "next run: %s",
                sanitize_for_log(workspace, 64),
                sanitize_for_log(e),
            )
            return list(entries), 0
        return held, sum(len(result.unresolved) for found in results for result in found)

    def _is_whole(self, entry: MovedSet) -> bool:
        """Whether this run said all there is to say of ``entry``, so that what it
        did not state is gone."""
        pushed, run = self._state.pushed_trees, self._merged.run
        concerned = {source for source, _ in run.plan.folded}
        for workspace in {entry.source_workspace, entry.target_workspace}:
            concerned.update(self._sources_of(workspace))
        said = (entry.stated_by, entry.text)
        if not concerned <= set(pushed) or said in self._stated.doubtful:
            return False
        if entry.in_tree:
            return entry.stated_by in pushed and entry.stated_by in run.whole
        return said in self._stated.spoken

    def _type_in(
        self, workspace: str, reference_type: ReferenceType, stated_in: str
    ) -> Optional[int]:
        """The ID in ``workspace`` of the type a reference was stated with in
        another. The two every model is set up with are the same everywhere."""
        settings = self._state.settings
        everywhere = (
            settings.ardoq_reference_type_contains,
            settings.ardoq_reference_type_connects,
            settings.ardoq_reference_type_conforms_to,
        )
        if isinstance(reference_type, int):
            if workspace == stated_in or reference_type in everywhere:
                return reference_type
            names = [n for n, i in self._types(stated_in).items() if i == reference_type]
            return self._types(workspace).get(names[0]) if len(names) == 1 else None
        return self._types(workspace).get(reference_type)

    def _types(self, workspace: str) -> Dict[str, int]:
        types = self._stated.types
        if workspace not in types:
            try:
                model = self._state.ardoq.fetch_metamodel(workspace)
            except Exception as e:
                self._state.log.error(
                    "The reference types of '%s' could not be read: %s",
                    sanitize_for_log(workspace, 64),
                    sanitize_for_log(e),
                )
                model = {}
            types[workspace] = reference_type_ids(model.get("referenceTypes"))
        return types[workspace]

    def _sources_of(self, workspace: str) -> List[str]:
        return sorted(
            {
                connector.source_name
                for connector in (*self._state.connectors, *self._state.excluded)
                if connector.reads_tree() and connector.get_ardoq_workspace_id() == workspace
            }
        )

    def _workspace_of(self, source: str) -> Optional[str]:
        for connector in (*self._state.connectors, *self._state.excluded):
            if connector.source_name == source:
                return connector.get_ardoq_workspace_id()
        return None
