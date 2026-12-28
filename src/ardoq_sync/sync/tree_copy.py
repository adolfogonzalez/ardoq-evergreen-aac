"""What the tree stage keeps of a tree as it was read (ADR 0066): the read
itself, the kinds a source could not list this run and what is carried forward
of them, the Bronze copy and the copy for the canonical model, and what the
run's state says became of each kind that was not read.

``TreeSyncRunner`` (``ardoq_sync.sync.manager_trees``) owns one ``TreeCopy`` and
asks it at each of these points; the rules themselves are in
``ardoq_sync.sync.unread_kinds`` and ``ardoq_sync.sync.carried_facets``.
"""

from datetime import datetime
from typing import Any, Callable, Collection, Dict, List, Mapping, Sequence, Set

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.models import ResourceNode, is_found_gone
from ardoq_sync.source_descriptors import SOURCES_BY_NAME
from ardoq_sync.sync.canonical_handoff import release, spill_finops
from ardoq_sync.sync.carried_facets import carry_facets, facets_of
from ardoq_sync.sync.identity_rename import hides_names
from ardoq_sync.sync.manager_handoff import SyncHandoffPublisher, SyncRunState
from ardoq_sync.sync.manager_tree_gaps import TreeGaps
from ardoq_sync.sync.pushed_names import forget_retired
from ardoq_sync.sync.run_records import canonical_records
from ardoq_sync.sync.unread_kinds import (
    ABSENT,
    SPARED,
    WITHHELD,
    carry_forward,
    causes_of,
    folded_kinds,
    folds_case,
    forget,
    held_only,
    kept_nodes,
    kind_among,
    kinds_of,
    lost_records,
    not_read_line,
    note_unread,
    record_held,
    record_outcome,
    remember,
    report_unread,
    settle,
    state_of,
    take_first_days,
    unread_day,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log


def read_tree(state: SyncRunState, connector: SourceConnector) -> List[ResourceNode]:
    """The connector's tree from the records it returned this run, or a fresh read
    for connectors that build no tree from them (or when nothing was extracted)."""
    with state.results_lock:
        records = state.extracted_records.get(connector.source_name)
    if records is not None:
        materialised = list(records)
        tree = connector.resource_tree_from(materialised)
        spill_finops(connector)
        if tree:
            with state.results_lock:
                popped = state.extracted_records.pop(connector.source_name, None)
            release(popped)
        if tree is not None:
            return tree
    read = connector.fetch_resource_tree()
    if read is None:
        raise TypeError(f"{type(connector).__name__} reads a tree and returned none")
    return read


class TreeCopy:
    """Keeps each tree as it was read, and what could not be read of it."""

    def __init__(
        self,
        state: SyncRunState,
        gaps: TreeGaps,
        handoff: SyncHandoffPublisher,
        now: Callable[[], datetime],
    ) -> None:
        self._state = state
        self._gaps = gaps
        self._handoff = handoff
        # The runner's clock: one moment source for the whole tree stage.
        self._now = now
        # By source, for this run: the kinds it could not list whose last read
        # could not be used, each with the day it was last read; how many records
        # of each Bronze last held and keeps; and the kinds whose records Bronze
        # and the canonical model cannot be given, so they keep what they had.
        self._lost: Dict[str, Dict[str, str]] = {}
        self._kept_of_lost: Dict[str, Dict[str, int]] = {}
        self._kinds_held_back: Dict[str, Set[str]] = {}
        # By ``<workspace>|<source>``, why each kind it named unread this run
        # was not read, where that is not its own listing (``causes_of``).
        self._causes: Dict[str, Dict[str, str]] = {}
        # By the same key, why a kind Ardoq alone names was not read whole.
        self._untold_causes: Dict[str, str] = {}

    def start_run(self) -> None:
        """Forgets what the last run could not read."""
        self._state.kept_nodes = {}
        self._lost, self._kept_of_lost, self._kinds_held_back = {}, {}, {}
        self._causes, self._untold_causes = {}, {}

    def note_causes(self, workspace_id: str, connector: SourceConnector) -> None:
        """Keeps why the source says each kind was not read: one it named unread,
        and one that what it held back may be of."""
        key = f"{workspace_id}|{connector.source_name}"
        report = connector.read_report()
        causes: Dict[str, str] = {}
        self._untold_causes.pop(key, None)
        if report.untold_types is not None:
            self._untold_causes[key] = report.untold_types.cause
            held = sorted(self._gaps.untold(connector.source_name))
            causes = causes_of(dict.fromkeys(held, report.untold_types.cause))
        self._causes[key] = {**causes, **causes_of(report.unread_causes)}

    def lose(self, source: str, lost: Dict[str, str], held_back: bool) -> None:
        """A source that returned no tree lost ``lost``, each kind with the day
        it was last read. ``held_back``: Bronze and the canonical model keep
        what they had of those kinds."""
        self._lost[source] = lost
        if held_back:
            self._kinds_held_back[source] = set(lost)

    def forget_lost(self, source: str) -> None:
        """An empty read taken as whole lost nothing."""
        self._lost.pop(source, None)

    def kinds_held_back(self, source: str) -> int:
        """How many kinds of ``source`` Bronze and the canonical model cannot be given."""
        return len(self._kinds_held_back.get(source, ()))

    def report(self) -> None:
        """Says, once every tree has had its turn, what was not read this run."""
        report_unread(
            self._state.unread_kinds,
            self._causes,
            self._state.log,
            self._state.audit,
            self._state.publishes,
        )

    def forget_unread(self) -> None:
        """Drops the unread kinds, and the record of the Bronze copy, of every
        source this run is not set to read at all: one that is switched off or
        gone. Not when a connector could not be built, which says nothing of
        whether its source is still wanted."""
        if not (self._state.unread_kinds or self._state.tree_copies or self._state.pushed_names):
            return
        if self._state.discovery_failures:
            return
        try:
            live = {
                f"{c.get_ardoq_workspace_id()}|{c.source_name}"
                for c in [*self._state.connectors, *self._state.excluded]
            }
        except Exception as e:
            self._state.log.warning(
                "The unread kinds of sources no longer read are kept this run: %s",
                sanitize_for_log(e),
            )
            return
        gone = forget(self._state.unread_kinds, live, self._state.store)
        if gone:
            self._state.log.info(
                "Forgot the unread kinds of %d source(s) that are no longer read.", len(gone)
            )
        retired = self._gaps.forget_retired(live)
        if retired:
            self._state.log.info(
                "Forgot the Bronze copy records of %d source(s) that are no longer read.",
                retired,
            )
        forget_retired(self._state.pushed_names, live)

    def carry_unread(
        self, connector: SourceConnector, nodes: Sequence[ResourceNode]
    ) -> List[ResourceNode]:
        """The nodes last read of each kind ``connector`` could not list this run,
        to add to its tree, after keeping this run's read of the kinds it did
        list. A kind whose last read cannot be used is kept for ``keep_as_read``
        and the aligner to deal with."""
        source = connector.source_name
        report = connector.read_report()
        optional = kinds_of(report.optional_resource_types)
        unread, _ = self._gaps.stated(connector)
        facets = facets_of(report.carried_facets)
        key = f"{connector.get_ardoq_workspace_id()}|{source}"
        store = self._state.store
        if not optional and not unread and not facets:
            if key in self._state.unread_kinds:
                # This source's alone: the other sources' kinds and files stay.
                others = set(self._state.unread_kinds) - {key}
                forget(self._state.unread_kinds, others, store)
            return []
        held: object = self._state.unread_kinds.get(key)
        entry: Dict[str, Any] = held if is_json_object(held) else {}
        self._state.unread_kinds[key] = entry
        now = self._now()
        # A part of a listed component that was not read is shown as last read,
        # in Ardoq's fields and in the read model, which holds only what a run
        # hands it.
        shown, unkept_facets = carry_facets(
            entry, key, nodes, facets, now.date().isoformat(), store, unread
        )
        for facet in sorted(name for name, count in shown.items() if count):
            self._state.log.warning(
                "[%s] The %s of %d component(s) were not read this run and are shown as last read.",
                source,
                facet,
                shown[facet],
            )
        if unkept_facets:
            self._state.log.error(
                "[%s] What was read of %d part(s) of its components could not be kept; a run "
                "that cannot read one of them will show it empty.",
                source,
                len(unkept_facets),
            )
        hidden = bool(hides_names(nodes))
        gone = self._gaps.place(connector, nodes, entry)
        fold = folds_case(connector)
        carry = carry_forward(
            entry, key, nodes, unread, now, store, hidden, gone, fold, report.held_back
        )
        folded = folded_kinds(unread, fold)
        listed = {kind for kind in optional if kind_among(folded, kind, fold) is None}
        unkept = remember(entry, key, nodes, listed, now, store)
        settle(entry, key, optional, unread, store, fold)
        if unkept:
            self._state.log.error(
                "[%s] The read of %d kind(s) it may be refused could not be kept; a run "
                "that cannot list one of them will spare its components instead.",
                source,
                len(unkept),
            )
        if carry.lost:
            self._lost[source] = carry.lost
        return carry.nodes

    def note_unread(self, connector: SourceConnector) -> Dict[str, str]:
        """For a source that returned no tree, what ``carry_unread`` records of
        each kind it could not list, with no node carried and no read kept as the
        last: an empty read may be partial. Returns each of those kinds with the
        day it was last read."""
        source = connector.source_name
        report = connector.read_report()
        optional = kinds_of(report.optional_resource_types)
        unread, _ = self._gaps.stated(connector)
        facets = facets_of(report.carried_facets)
        key = f"{connector.get_ardoq_workspace_id()}|{source}"
        if not optional and not unread and not facets:
            if key in self._state.unread_kinds:
                # This source's alone: the other sources' kinds and files stay.
                others = set(self._state.unread_kinds) - {key}
                forget(self._state.unread_kinds, others, self._state.store)
            return {}
        held: object = self._state.unread_kinds.get(key)
        entry: Dict[str, Any] = held if is_json_object(held) else {}
        self._state.unread_kinds[key] = entry
        fold = folds_case(connector)
        lost = note_unread(entry, unread, self._now(), fold, report.held_back)
        settle(entry, key, optional, unread, self._state.store, fold)
        return lost

    def unread_lines(
        self, workspace_id: str, source: str, unread: Collection[str], fold: bool
    ) -> Dict[str, str]:
        """By unread kind, the line its components in Ardoq that the tree lacks
        are to say: since which day, where the state knows it, and why, where
        the source names what was not read. ``fold``: the source names its
        types in no set case (``unread_kinds.folds_case``)."""
        causes = self._causes.get(f"{workspace_id}|{source}", {})
        return {
            kind: not_read_line(day, causes.get(kind, ""))
            for kind, day in self.last_read(workspace_id, source, unread, fold).items()
        }

    def last_read(
        self, workspace_id: str, source: str, unread: Collection[str], fold: bool = False
    ) -> Dict[str, str]:
        """By unread kind, the day since which it was not read (``unread_day``),
        or nothing where the state does not know it. ``fold`` as for ``unread_lines``."""
        entry: object = self._state.unread_kinds.get(f"{workspace_id}|{source}")
        days: Dict[str, str] = {}
        for kind in sorted(unread):
            state = state_of(entry, kind, fold)
            days[kind] = unread_day(state) if state is not None else ""
        return days

    def record_unread(
        self, workspace_id: str, source: str, spared: Mapping[str, Any], fold: bool
    ) -> None:
        """Says in the run's state what became of each kind that was not carried:
        spared, with how many components Ardoq or Bronze keep; held back, when
        Bronze and the canonical model keep what they had; or absent, when
        nothing is held of it anywhere. ``fold``: the source names its types in
        no set case (``unread_kinds.folds_case``)."""
        key = f"{workspace_id}|{source}"
        self._record_untold(key, spared, fold)
        entry: object = self._state.unread_kinds.get(key)
        if not is_json_object(entry):
            return
        kept = self._kept_of_lost.get(source, {})
        held_back = self._kinds_held_back.get(source, set())
        # The kinds unread only for a read of something of no type are counted together.
        in_hold = 0
        # The aligner, the carry and the Bronze copy name a kind as one another
        # do (unread_kinds.folded_kinds); with ``fold``, the state holds it in
        # whichever case it was kept in.
        for kind in sorted(self._lost.get(source, {})):
            in_ardoq: object = spared.get(kind)
            count = in_ardoq if type(in_ardoq) is int and in_ardoq else kept.get(kind, 0)
            if held_only(entry, kind):
                in_hold += count
            if kind in held_back:
                record_outcome(entry, kind, WITHHELD, count, fold)
            else:
                record_outcome(entry, kind, SPARED if count else ABSENT, count, fold)
        record_held(entry, in_hold)

    def _record_untold(self, key: str, spared: Mapping[str, Any], fold: bool) -> None:
        """Keeps in the run's state each kind of ``spared`` that nothing but Ardoq
        named, where the source held records back without saying of which type:
        the summary then names it, and the next run holds it from the state."""
        cause = self._untold_causes.get(key)
        if cause is None:
            return
        for kind, count in sorted(spared.items()):
            entry: object = self._state.unread_kinds.get(key)
            if type(count) is not int or count <= 0 or state_of(entry, kind, fold) is not None:
                continue
            if not is_json_object(entry):
                entry = self._state.unread_kinds[key] = {}
            note_unread(entry, [kind], self._now(), fold, held_back=True)
            record_outcome(entry, kind, SPARED, count, fold)
            self._causes.setdefault(key, {}).update(causes_of({kind: cause}))

    def keep_as_read(self, connector: SourceConnector, nodes: List[ResourceNode]) -> bool:
        """Copies the tree as it was read, before Entrio cleansing may rename its nodes
        in place, to Bronze and for the canonical model. Bronze holds the same
        records, so an architecture element keeps its runtime binding and declared
        links there too, for drift and the product diagrams. The copy is kept on
        disk until it is staged and is not in memory once this returns.

        A kind the source could not list, whose last read could not be carried
        into the tree, keeps the records Bronze last held of it, each saying it
        was not read. Returns False, with nothing written, when those cannot be
        used either: Bronze and the canonical model then keep what they had."""
        source = connector.source_name
        records = canonical_records(connector, nodes)
        lost = self._lost.get(source)
        if lost:
            try:
                previous: object = self._state.store.read_source_raw(f"{source}_tree")
            except Exception as e:
                self._state.log.error(
                    "[%s] The last Bronze copy could not be read: %s", source, sanitize_for_log(e)
                )
                self._kinds_held_back[source] = set(lost)
                return False
            take_first_days(
                self._state.unread_kinds.get(f"{connector.get_ardoq_workspace_id()}|{source}"),
                lost,
                previous,
                folds_case(connector),
            )
            # A component found gone keeps its record, marked, until Ardoq has
            # deleted it; nothing downstream reads that record.
            found = self._gaps.found_gone(
                connector, previous, records, self._now().date().isoformat()
            )
            # This run's read of a component stands, whatever Bronze last held of it.
            read = {str(record.get("id")) for record in records if is_json_object(record)}
            fold = folds_case(connector)
            kept, altered = lost_records(previous, lost, self._gaps.gone(source), found, read, fold)
            if altered:
                self._kinds_held_back[source] = altered
                return False
            folded = folded_kinds(lost, fold)
            counts: Dict[str, int] = {}
            for record in kept:
                records.append(record)
                kind = kind_among(folded, record.get("resource_type"), fold)
                if kind is not None and not is_found_gone(record):
                    counts[kind] = counts.get(kind, 0) + 1
            self._kept_of_lost[source] = counts
            self._state.kept_nodes[source] = kept_nodes(kept)
        self._state.store.write_source_raw(f"{source}_tree", records)
        self._gaps.copy_written(connector, records)
        # A source the canonical model keeps no tables for
        # (``Source.canonical``). The product reference is built from the other
        # trees; the canonical model holds those, and a second copy of their
        # products would count them twice. A scorecard is a statement about an
        # application, not a part of the estate (ADR 0050).
        described = SOURCES_BY_NAME.get(source)
        if described is not None and not described.canonical:
            return True
        if self._state.canonical is not None:
            self._handoff.keep_canonical(
                source, [record for record in records if not is_found_gone(record)]
            )
        return True
