"""The steps of the tree stage that make one component stand for the records
several sources hold of one thing (ADR 0086). Both are listed, in the order they
run, in ``ardoq_sync.sync.tree_steps.TREE_STEPS``; the rule itself is in
``ardoq_sync.sync.merged_records``.

Both act on a run that publishes, after the Bronze copy: what was read, Bronze
and the canonical model hold every record, whatever Ardoq is shown.
"""

from typing import (
    TYPE_CHECKING,
    AbstractSet,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
)

from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.client import owner_of
from ardoq_sync.sync.fold_plan import RecordKey
from ardoq_sync.sync.merged_records import FOLDING_SOURCES
from ardoq_sync.sync.pushed_names import last_pushed_names
from ardoq_sync.sync.run_switches import orphans_judged
from ardoq_sync.sync.tree_alignment import state_key
from ardoq_sync.sync.tree_step import Phase, TreeRun, TreeStep
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

if TYPE_CHECKING:
    from ardoq_sync.connectors.base import SourceConnector


def _applies(source: str, run: TreeRun) -> bool:
    return source in FOLDING_SOURCES and run.state.merged.active and run.state.publishes


class FoldedRecords(TreeStep):
    """Leaves out of a tree the records that stand behind the component of another
    source, and gives each such component the values of the merged record."""

    name = "folded_records"
    phase = Phase.AFTER_COPY

    def read_ahead(
        self, run: TreeRun, ordered: Sequence["SourceConnector"]
    ) -> Mapping[str, List[ResourceNode]]:
        """The trees of every source whose records may be one thing, read before
        any is pushed: what stands behind a component is known only once each of
        them was read. Those another step has read already are taken from it."""
        state = run.state
        if not state.merged.active or not state.publishes:
            return {}
        read: Dict[str, List[ResourceNode]] = {}
        known: Dict[str, List[ResourceNode]] = {}
        whole: Set[str] = set()
        in_ardoq: Set[RecordKey] = set()
        unrecorded: Set[str] = set()
        for connector in ordered:
            source = connector.source_name
            if (
                source not in FOLDING_SOURCES
                or not connector.reads_tree()
                or source in state.failed_sources
                or source in state.lifecycle.tripped_sources
                or source in run.unread_ahead
            ):
                continue
            nodes = run.read_first.get(source)
            if nodes is None:
                nodes = run.read_ahead_of_push(connector)
                if nodes is None:
                    continue
                read[source] = nodes
            known[source] = nodes
            if nodes and _read_whole(connector):
                whole.add(source)
            pushed = _in_ardoq(run, connector, nodes)
            if pushed is None:
                unrecorded.add(source)
                pushed = [node.id for node in nodes]
            in_ardoq.update((source, node_id) for node_id in pushed)
        state.merged.decide(known, whole, in_ardoq, utc_now(), unrecorded)
        return read

    def applies(self, source: str, run: TreeRun) -> bool:
        return _applies(source, run)

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        source, merged = connector.source_name, run.state.merged
        merged.fold(source, nodes, run.state.settings)
        place = state_key(connector)
        record: object = run.state.pushed_names.get(place)
        before = last_pushed_names(record, merged.run.left_out[source])
        merged.note_duplicates(place, {name: node_id for node_id, name in before.items()})


class FoldedRecordsSettled(TreeStep):
    """Once the tree stands in Ardoq, keeps for the next run what its components
    stand for and which older ones may still be there."""

    name = "folded_records_settled"
    phase = Phase.AFTER_PUSH

    def applies(self, source: str, run: TreeRun) -> bool:
        return _applies(source, run)

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        state, place = run.state, state_key(connector)
        left_out = {id(node) for node in state.merged.run.left_out.get(connector.source_name, ())}
        state.merged.settle(
            connector.source_name,
            place,
            [node for node in nodes if id(node) not in left_out],
            _still_there(run, place),
        )


def _in_ardoq(
    run: TreeRun, connector: "SourceConnector", nodes: Sequence[ResourceNode]
) -> Optional[Collection[str]]:
    """The IDs of ``nodes`` that have a component, by the record of the last push,
    or, of a source without one, by what its workspace holds; None when neither
    could be read."""
    source, place = connector.source_name, connector.get_ardoq_workspace_id()
    record: object = run.state.pushed_names.get(state_key(connector))
    if record is not None:
        return last_pushed_names(record, nodes)
    try:
        held = {
            component.get("name")
            for component in run.state.ardoq.held_as_modelled(place, nodes)
            if owner_of(component.get("description")) == source
        }
    except Exception as e:
        run.state.log.warning(
            "[%s] What Ardoq holds of it could not be read, so none of its components "
            "takes in the records of another source yet: %s",
            source,
            sanitize_for_log(e),
        )
        return None
    return {node.id for node in nodes if node.name in held}


def _read_whole(connector: "SourceConnector") -> bool:
    report = connector.read_report()
    return not (
        report.unread_resource_types
        or any(report.unread_resource_types_by_root.values())
        or report.untyped_resources
        or report.untold_types is not None
    )


def _still_there(run: TreeRun, place: str) -> Optional[AbstractSet[str]]:
    """The names of the components of ``place`` that are missing from its tree and
    not deleted yet; None when the run keeps no such marks, when a switch of the
    aligner is off, so that what is missing is not marked, or when an environment
    drifted: its catch-up deletes what the others no longer hold, and has to know
    which of those are duplicates."""
    marks = run.state.orphan_marks
    if marks is None or not orphans_judged(run.state.flags):
        return None
    if run.state.ardoq.drifted_environments(full_run=False):
        return None
    withheld: object = run.state.withheld.get(place)
    names: object = withheld.get("names") if is_json_object(withheld) else None
    held = {name for name in names if isinstance(name, str)} if is_json_array(names) else set[str]()
    return held | set(marks.get(place, {}))
