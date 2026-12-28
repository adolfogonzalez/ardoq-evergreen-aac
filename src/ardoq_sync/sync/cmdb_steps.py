"""The steps of the tree stage that belong to the CMDB: the comparison of
ServiceNow's configuration items with what the other sources discovered
(ADR 0045), the corrected names and vendors of its records (ADR 0059), and
the software inventory its items give the other trees (ADR 0032). Each is
listed, in the order it runs, in ``ardoq_sync.sync.tree_steps.TREE_STEPS``.
"""

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Dict, List, Mapping, Optional, Sequence, Set

from ardoq_sync.cmdb_first.elements import DataElements
from ardoq_sync.cmdb_first.elements import load as load_data_elements
from ardoq_sync.connectors.servicenow import ServiceNowConnector
from ardoq_sync.models import ResourceNode
from ardoq_sync.sync.cmdb_first import (
    DISCOVERY_SOURCES,
    CmdbRecords,
    Discovered,
    clear_stamps,
    keep_unsettled,
    stamp_cmdb_items,
    stamp_discovered,
)
from ardoq_sync.sync.entrio_enrichment import stamp_names, vendor_names_before, vendor_nodes
from ardoq_sync.sync.posture import SERVICENOW_SOURCE
from ardoq_sync.sync.tree_step import AddedFormerNames, Phase, TreeRun, TreeStep
from ardoq_sync.utils.flag_keys import FF_FEATURE_CMDB_FIRST
from ardoq_sync.utils.security import sanitize_for_log

if TYPE_CHECKING:
    from ardoq_sync.connectors.base import SourceConnector

# The trees the comparison has something to say of.
COMPARED_SOURCES = (SERVICENOW_SOURCE, *DISCOVERY_SOURCES)


@dataclass
class CmdbNotes:
    """With the CMDB first: the map of data elements, the discovery sources'
    trees as they were read whole ahead of the push, the configuration items
    judged against them, and the sources whose nodes this run compared."""

    elements: Optional[DataElements] = None
    discovered: Optional[Discovered] = None
    cmdb: Optional[CmdbRecords] = None
    compared: Set[str] = field(default_factory=lambda: set())
    # Of the tree whose turn it is, the resources nothing can be said of.
    unsettled: List[ResourceNode] = field(default_factory=lambda: [])


class CmdbCoverage(TreeStep):
    """Says on ServiceNow's configuration items whether this run discovered
    them, and on each discovery source's resources whether the CMDB holds
    them, with what each side holds that the other does not and where they
    disagree. Nothing is said without a whole ServiceNow tree of this run."""

    name = "cmdb_coverage"

    def read_ahead(
        self, run: TreeRun, ordered: Sequence["SourceConnector"]
    ) -> Mapping[str, List[ResourceNode]]:
        """The trees of the sources whose resources configuration items name, read
        before any tree is pushed: the ServiceNow tree goes first, and each item
        says whether this run discovered it, so what was discovered has to be
        known first. Each tree is pushed in its turn, from this read, and held
        until then. Empty with the CMDB not first, and when no whole ServiceNow
        tree is read this run. A source whose read fails is recorded once and is
        not read again. A source the deletion breaker held back may have been
        read in part: it is read in its own turn and is no evidence of what was
        discovered. A map of data elements that contradicts itself stops the
        run here, and only with the flag on."""
        state = run.state
        if not state.flags.is_enabled(FF_FEATURE_CMDB_FIRST, default=False):
            return {}
        notes = run.note(CmdbNotes)
        notes.elements = load_data_elements()
        tripped = state.lifecycle.tripped_sources
        if not any(
            c.source_name == SERVICENOW_SOURCE
            and c.reads_tree()
            and c.source_name not in state.failed_sources
            and c.source_name not in tripped
            for c in ordered
        ):
            state.log.info(
                "The CMDB is first, but no whole ServiceNow tree is read this run; nothing "
                "says whether the CMDB holds a resource, and Ardoq keeps what it held."
            )
            return {}
        discovered = Discovered()
        trees: Dict[str, List[ResourceNode]] = {}
        for connector in ordered:
            source = connector.source_name
            if (
                source not in DISCOVERY_SOURCES
                or not connector.reads_tree()
                or source in state.failed_sources
                or source in tripped
            ):
                continue
            try:
                nodes = run.read_tree(connector)
            except Exception as e:
                run.unread_ahead.add(source)
                state.record_read_failure(source, tree=True)
                state.log.error(
                    "[%s] Model-tree read failed: %s", source, sanitize_for_log(e), exc_info=True
                )
                continue
            trees[source] = nodes
            if nodes:
                # An empty read is not taken as the source holding nothing: an item
                # that names its resources says the source was not read.
                discovered.add_tree(source, nodes)
        notes.discovered = discovered
        return trees

    def applies(self, source: str, run: TreeRun) -> bool:
        return run.note(CmdbNotes).elements is not None and source in COMPARED_SOURCES

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        notes = run.note(CmdbNotes)
        source = connector.source_name
        elements = notes.elements
        if elements is None:
            return
        try:
            if source == SERVICENOW_SOURCE:
                discovered, notes.discovered = notes.discovered, None
                if discovered is None or not nodes:
                    # No tree is not an estate without items; the resources then
                    # say nothing.
                    return
                # The index is needed for the items only and is let go here; each
                # tree is let go at its turn.
                whole = connector.read_report().untold_types is None
                notes.cmdb = stamp_cmdb_items(nodes, discovered, elements, whole)
            elif notes.cmdb is None:
                return
            else:
                held = stamp_discovered(source, nodes, notes.cmdb, elements)
                run.state.log.info("[%s] The CMDB holds %d of its resources.", source, held)
                notes.unsettled, notes.cmdb.unsettled = notes.cmdb.unsettled, []
                if notes.unsettled:
                    run.state.log.warning(
                        "[%s] ServiceNow held configuration items back, so whether the CMDB "
                        "holds %d of its resources is not said.",
                        source,
                        len(notes.unsettled),
                    )
        except Exception as e:
            # A comparison that stops part way says nothing of this tree, and the
            # tree is still pushed: the run loses the comparison, not the source.
            clear_stamps(nodes)
            if source == SERVICENOW_SOURCE:
                notes.cmdb = None
            run.state.log.error(
                "[%s] The comparison with the CMDB failed: %s",
                source,
                sanitize_for_log(e),
                exc_info=True,
            )
            return
        notes.compared.add(source)


class CmdbUnsettled(TreeStep):
    """With the CMDB first, a tree this run could not compare has no value for
    the comparison's fields, not an empty one: Ardoq keeps what it holds. So has
    a resource no item names while ServiceNow held items back. After the Bronze
    copy, which holds nothing of the comparison for either."""

    name = "cmdb_unsettled"
    phase = Phase.AFTER_COPY

    def applies(self, source: str, run: TreeRun) -> bool:
        notes = run.note(CmdbNotes)
        return (
            notes.elements is not None
            and (source not in notes.compared or bool(notes.unsettled))
            and source in COMPARED_SOURCES
        )

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        notes = run.note(CmdbNotes)
        unsettled, notes.unsettled = notes.unsettled, []
        keep_unsettled(unsettled if connector.source_name in notes.compared else nodes)


class CorrectedNames(TreeStep):
    """Stamps the names Entrio corrected on ServiceNow's records (ADR 0059).
    Before the Bronze copy: the names are data Databricks holds as well as
    Ardoq. Once the trees are pushed it exports the portfolio, reads Entrio and
    plans or sends the corrections, as the settings ask."""

    name = "corrected_names"
    phase = Phase.BEFORE_COPY

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == SERVICENOW_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        stamp_names(nodes, run.state.entrio_enrichment)

    def finish(self, run: TreeRun, ordered: Sequence["SourceConnector"]) -> None:
        """The corrections go out only when ServiceNow's tree was read whole."""
        state = run.state
        enrichment = state.entrio_enrichment
        if enrichment is None:
            return
        whole = (
            SERVICENOW_SOURCE not in state.withheld_this_run
            and SERVICENOW_SOURCE not in state.failed_sources
        )
        writer = next(
            (
                connector
                for connector in ordered
                if whole and isinstance(connector, ServiceNowConnector)
            ),
            None,
        )
        enrichment.refresh(writer)


class Vendors(TreeStep):
    """Adds the vendors of ServiceNow's records to its tree, for Ardoq alone
    (ADR 0059): after the Bronze copy."""

    name = "vendors"
    phase = Phase.AFTER_COPY

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == SERVICENOW_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        enrichment = run.state.entrio_enrichment
        # A vendor's ID is made of its name: one whose name an earlier release
        # cut inside a word is found by that name and renamed (ADR 0068).
        former = vendor_names_before(nodes, enrichment)
        if former:
            run.note(AddedFormerNames).state(connector.source_name, former)
        nodes.extend(vendor_nodes(nodes, enrichment))


class SoftwareInventory(TreeStep):
    """Keeps what ServiceNow's items say is installed on, and open against, the
    resources the other trees hold (ADR 0032), once its tree is the run's whole
    read of it: an empty one says the CMDB was read and holds none."""

    name = "software_inventory"
    phase = Phase.AFTER_PUSH

    def applies(self, source: str, run: TreeRun) -> bool:
        return source == SERVICENOW_SOURCE

    def stamp(self, run: TreeRun, connector: "SourceConnector", nodes: List[ResourceNode]) -> None:
        kept = run.state.kept_nodes.get(connector.source_name, [])
        run.state.runtime_index.add_inventory([*nodes, *kept])
