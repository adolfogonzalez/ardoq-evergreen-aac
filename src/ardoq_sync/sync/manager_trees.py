"""``SyncManager``'s collaborator for model trees: building each source's tree,
adding threat intelligence, pushing it through the aligner and reconciling the
links between trees."""

from datetime import datetime
from typing import (
    Any,
    Dict,
    List,
    Optional,
    Sequence,
    Set,
)

from ardoq_sync.architecture.technology_products import enrich_resource_nodes
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import DeclaresArchitecture, TakesTrees
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import run_started_at
from ardoq_sync.security_findings.attach import findings_read_whole
from ardoq_sync.security_findings.catalog import findings_owner
from ardoq_sync.sync.aligner import ModelAligner
from ardoq_sync.sync.carried_facets import drop_markers, facets_of
from ardoq_sync.sync.cut_name_rename import former_names_of, names_as_read_of
from ardoq_sync.sync.design_workspace import DesignWorkspace
from ardoq_sync.sync.entrio_enrichment import cleansed_trees
from ardoq_sync.sync.link_steps import LINK_STEPS, reconcile_links
from ardoq_sync.sync.manager_handoff import (
    SyncHandoffPublisher,
    SyncRunState,
)
from ardoq_sync.sync.manager_tree_gaps import TreeGaps
from ardoq_sync.sync.posture import ArchitectureRun, stamp_posture
from ardoq_sync.sync.push_order import push_order
from ardoq_sync.sync.pushed_names import save_record_ahead
from ardoq_sync.sync.rotation_posture import stamp_rotation_posture
from ardoq_sync.sync.run_records import (
    link_view,
    score_nodes,
)
from ardoq_sync.sync.run_switches import aligner_on
from ardoq_sync.sync.runtime_resources import (
    RuntimeLink,
    RuntimeResourceIndex,
    hydrate_runtime_nodes,
)
from ardoq_sync.sync.threat_engine import ThreatMatch
from ardoq_sync.sync.tree_alignment import TreePush, align_tree
from ardoq_sync.sync.tree_copy import TreeCopy, read_tree
from ardoq_sync.sync.tree_step import AddedFormerNames, Phase, TreeRun, run_steps
from ardoq_sync.sync.tree_steps import TREE_STEPS
from ardoq_sync.sync.tree_threats import TreeThreats
from ardoq_sync.sync.trees_so_far import RunSoFar
from ardoq_sync.sync.unpublished_trees import UnpublishedTrees
from ardoq_sync.sync.unread_kinds import (
    folds_case,
)
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log
from ardoq_sync.utils.timeutils import utc_now

# The longest reason a connector gives for a tree it does not build: the names
# it made safe itself, cut at the default length and marked as cut, inside its
# own sentence. Longer than that is no reason one of them wrote.
_REASON_MAX_LEN = 400


def _now() -> datetime:
    """The moment, read through this module's own name for the clock: the tree
    stage has one clock, whichever of its collaborators asks."""
    return utc_now()


class TreeSyncRunner:
    """Builds, enriches and pushes every tree source's tree, then joins the trees."""

    def __init__(self, state: SyncRunState, handoff: SyncHandoffPublisher) -> None:
        self._reference: Optional[TakesTrees] = None
        # The sources this run read whole that have no tree to push: one that
        # holds nothing, and one whose records reach Ardoq as a flat catalogue.
        self._whole_without_tree: Set[str] = set()
        # What a source built from the others' trees is told of the run.
        self.so_far = RunSoFar(state, self._whole_without_tree)
        self._state = state
        # Where each source's read was whole in some places only.
        self._gaps = TreeGaps(state)
        self._handoff = handoff
        # The architects' designs, pushed to a workspace of their own (ADR 0065).
        self._design = DesignWorkspace(state)
        # What a step of the tree stage reads and writes of the run.
        self.run = TreeRun(state, self._gaps, self._design, lambda c: read_tree(state, c))
        # Each tree as it was read, and what could not be read of it.
        self.copy = TreeCopy(state, self._gaps, handoff, _now)
        # The threat rules a tree matches and the threat intelligence added to it.
        self.threats = TreeThreats(state)
        # The deletion breaker of a tree where nothing is published (ADR 0072).
        self._unpublished = UnpublishedTrees(state)

    def _save_names_ahead(self, key: str, record: Optional[Dict[str, Any]]) -> bool:
        """Writes one tree's record of the names of its push into the saved
        state as it stands; whether that was done (sync/pushed_names.py)."""
        try:
            return save_record_ahead(self._state.store, self._state.pushed_names_known, key, record)
        except Exception as e:
            self._state.log.error(
                "The record of the names of a push could not be written in the sync state "
                "ahead of the run's end: %s",
                sanitize_for_log(e),
            )
            return False

    def push_model_trees(self) -> None:
        """Builds and pushes the hierarchical model tree for every capable connector."""
        # No aligner where nothing is published (ADR 0072): each tree is read,
        # stamped, copied and staged as any other, and neither aligned nor pushed.
        aligner: Optional[ModelAligner] = None
        if self._state.publishes:
            aligner = ModelAligner(
                self._state.ardoq,
                self._state.names_hidden,
                self._state.pushed_names,
                self._save_names_ahead,
            )
        self._state.threat_matches = {}
        self._state.threat_unread = {}
        self._state.node_quality = {}
        self._state.unresolved_links = 0
        self._state.pushed_trees = {}
        self._whole_without_tree.clear()
        if self._state.rotation_posture is not None:
            self._state.rotation_posture.start_run()
        if self._state.entrio_enrichment is not None:
            # Judged by the run's own start, so the same run stamps the same.
            self._state.entrio_enrichment.start_run(run_started_at(self._state.run_id or ""))
        self._state.merged.start_run()
        self._state.runtime_index = RuntimeResourceIndex()
        self._state.runtime_bindings = None
        self.copy.start_run()
        self._gaps.start_run()
        self.run.start()
        self.copy.forget_unread()

        self._design.start_run(
            self._state.connectors,
            [
                *(c.source_name for c in self._state.excluded),
                *sorted(self._state.discovery_failures),
            ],
        )
        # Each source's descriptor says when its tree is pushed, and why then.
        ordered = push_order(self._state.connectors, self._design.enabled)
        # What a step has to know of the trees before any is pushed.
        read_first = self.run.read_first
        for step in TREE_STEPS:
            read_first.update(step.read_ahead(self.run, ordered))
        self._reference = next((c for c in ordered if isinstance(c, TakesTrees)), None)
        if self._reference is not None:
            self._reference.start_run()
        for connector in ordered:
            if not connector.reads_tree():
                continue
            reason = connector.withhold_reason(self.so_far)
            if reason is not None:
                self._state.withheld_this_run.add(connector.source_name)
                # A connector writes the reason, so it is a value from outside
                # this module: made safe here, whatever the connector did.
                self._state.log.warning(
                    "[%s] Not built this run: %s; what %s is kept.",
                    connector.source_name,
                    sanitize_for_log(reason, max_len=_REASON_MAX_LEN),
                    "Ardoq holds"
                    if self._state.publishes
                    else "Bronze and the canonical model hold",
                )
                continue
            if connector.source_name in self.run.unread_ahead:
                # Its read ahead of the push failed and was recorded then.
                continue
            if self._design.refuses(connector):
                # Its workspace is another source's too: nothing of it is pushed.
                self._state.record_push_failure([connector.source_name], tree=True)
                continue
            if connector.source_name in self._state.failed_sources:
                self._state.log.warning(
                    "[%s] Extraction failed this run; its tree is not built from a second read.",
                    connector.source_name,
                )
                continue
            try:
                if connector.source_name in read_first:
                    nodes = read_first.pop(connector.source_name)
                else:
                    nodes = read_tree(self._state, connector)
            except Exception as e:
                # The source could not be read, as when its extraction fails: Ardoq
                # refused nothing, so the run loses this source, not its push.
                self._state.record_read_failure(connector.source_name, tree=True)
                self._state.log.error(
                    "[%s] Model-tree read failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                continue
            try:
                # Every type a read of something of no type may lack.
                self._gaps.hold_every_type(connector, nodes, utc_now())
                self._gaps.hold_untold_types(connector, nodes)
                # The last read of a kind the source could not list this run, so
                # the tree that is stamped, kept, pushed and linked is whole
                # (unread_kinds.py). Not for a read a breaker holds back.
                if nodes and connector.source_name not in self._state.lifecycle.tripped_sources:
                    nodes.extend(self.copy.carry_unread(connector, nodes))
                else:
                    # Nothing is carried, and the source's marks of what it
                    # could not read are still the run's alone.
                    drop_markers(nodes, facets_of(connector.read_report().carried_facets))
            except Exception as e:
                self._state.record_push_failure([connector.source_name], tree=True)
                self._state.log.error(
                    "[%s] The kinds that were not read could not be carried: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
                continue
            run_steps(TREE_STEPS, Phase.READ, self.run, connector, nodes)
            try:
                self._push_tree(aligner, connector, nodes)
            except Exception as e:
                self._state.record_push_failure([connector.source_name], tree=True)
                self._state.log.error(
                    "[%s] Model-tree push failed: %s",
                    connector.source_name,
                    sanitize_for_log(e),
                    exc_info=True,
                )
        self.copy.report()
        self._gaps.report_removed_references()
        for step in TREE_STEPS:
            step.finish(self.run, ordered)

    def observe(self, connector: SourceConnector, nodes: Sequence[ResourceNode]) -> None:
        """Hands a tree, as pushed or as a whole empty read, to what is built
        from the trees: the product reference and the comparison with the designs."""
        source = connector.source_name
        if self._reference is not None:
            self._reference.observe(source, nodes)
        if not self._design.enabled:
            return
        # With the kinds it could not list, under every root or some, since when,
        # and what stood under a root that listed such a kind.
        unread, _ = self._gaps.stated(connector)
        fold = folds_case(connector)
        self._design.observe(
            source,
            nodes,
            unread,
            self.copy.last_read(connector.get_ardoq_workspace_id(), source, unread, fold),
            self._gaps.listed_whole(connector),
            fold,
            self._gaps.held_since(connector),
        )

    def _push_tree(
        self,
        aligner: Optional[ModelAligner],
        connector: SourceConnector,
        nodes: List[ResourceNode],
    ) -> None:
        """Adds threat intelligence to one connector's tree and pushes it.
        Without an ``aligner`` nothing is published (ADR 0072): the tree is
        kept as read and goes nowhere else."""
        source = connector.source_name
        ws_id = connector.get_ardoq_workspace_id()
        self.copy.note_causes(ws_id, connector)
        with self._state.results_lock:
            if nodes and not self._state.extracted.get(source):
                # A source read only as a tree has no catalogue records to count.
                self._state.extracted[source] = len(nodes)
        held_back = source in self._state.lifecycle.tripped_sources
        if not nodes:
            with self._state.results_lock:
                has_extracted = bool(self._state.extracted_records.get(source))
                if has_extracted:
                    self._state.treeless_sources.add(source)
            if has_extracted:
                # The source's records reach Ardoq as a flat catalogue instead.
                if held_back:
                    self._state.withheld_this_run.add(source)
                else:
                    self._whole_without_tree.add(source)
                    if aligner is not None and aligner_on(self._state.flags):
                        align_tree(
                            self._state,
                            aligner,
                            TreePush(
                                now=utc_now(),
                                workspace_id=ws_id,
                                source=source,
                                nodes=nodes,
                                also_owned=self._design.retired_owners(source),
                                rewritten=self._design.rewritten_owners(source),
                            ),
                        )
                return
            absent = False
            kept_in_ardoq: object = {}
            # What it could not list is recorded and reported as for a tree, save
            # for a read a breaker holds back, as there.
            lost = {} if held_back else self.copy.note_unread(connector)
            if held_back:
                self._state.withheld_this_run.add(source)
            elif aligner is None:
                # Nothing is published: whether the source holds nothing is said
                # by the last Bronze copy of its tree, where Ardoq would say it.
                # Not tripping the breaker does not say it: what the copy holds
                # of a kind this run could not list is held still.
                unread, _ = self._gaps.stated(connector)
                absent = self._unpublished.empty_read_is_whole(connector, unread, utc_now())
            elif aligner_on(self._state.flags):
                # Nothing to push: what the source left in Ardoq is now orphaned,
                # save what is of a kind it could not list.
                unread, _ = self._gaps.stated(connector)
                align_tree(
                    self._state,
                    aligner,
                    TreePush(
                        now=utc_now(),
                        workspace_id=ws_id,
                        source=source,
                        nodes=nodes,
                        also_owned=self._design.retired_owners(source),
                        unread_types=unread,
                        unread_lines=self.copy.unread_lines(
                            ws_id, source, unread, folds_case(connector)
                        ),
                        listed_whole=self._gaps.listed_whole(connector),
                        every_type=self._gaps.holds_every_type(source),
                        untold_types=connector.read_report().untold_types,
                        fold=folds_case(connector),
                        rewritten=self._design.rewritten_owners(source),
                        stood_for=self._state.merged.stood_for(f"{ws_id}|{source}", source),
                    ),
                )
                absent = aligner.last_source_absent
                kept_in_ardoq = aligner.last_spared_kinds
            else:
                # The aligner is off and changes nothing, but whether the source
                # owns anything in the workspace still decides what its empty
                # read means.
                absent = aligner.source_is_absent(ws_id, source)
            if lost:
                # Nothing is carried; Ardoq keeps what it spared, and Bronze and the
                # canonical model keep what they had of the whole source, unless it
                # holds nothing anywhere and its empty read is taken as whole.
                self.copy.lose(source, lost, held_back=not absent)
            in_ardoq = kept_in_ardoq if is_json_object(kept_in_ardoq) else {}
            if lost or in_ardoq:
                self.copy.record_unread(ws_id, source, in_ardoq, folds_case(connector))
            if source in self._state.withheld_this_run:
                return
            if absent:
                # It had nothing in Ardoq and has nothing now: an empty read is whole.
                self.copy.forget_lost(source)
                self.copy.keep_as_read(connector, [])
                self._gaps.settle(ws_id, source, True)
                if aligner is None:
                    self._unpublished.copy_written(connector)
                self.observe(connector, [])
                self._whole_without_tree.add(source)
                run_steps(TREE_STEPS, Phase.AFTER_PUSH, self.run, connector, [])
                return
            # A source that drops to none is taken as a read that may be partial,
            # whether or not a breaker was there to say so: Bronze and the canonical
            # model keep what they had.
            self._state.withheld_this_run.add(source)
            self._state.log.warning(
                "[%s] Returned no tree, and it could not be confirmed that it holds "
                "nothing %s; Bronze, the canonical model and its links keep what "
                "they had.",
                source,
                "in Ardoq" if aligner is not None else "any more",
            )
            return
        run_steps(TREE_STEPS, Phase.BEFORE_COPY, self.run, connector, nodes)
        if aligner is None and not held_back:
            # The aligner's breaker, where there is no Ardoq to count in.
            unread, _ = self._gaps.stated(connector)
            held_back = self._unpublished.holds_back(connector, nodes, unread, utc_now())
        if held_back:
            # More of the catalogue went missing than the breaker allows, so this read
            # may be partial: Bronze and the canonical model keep the last whole one.
            self._state.withheld_this_run.add(source)
            self._state.log.warning(
                "[%s] The deletion breaker tripped; its tree is %s, but Bronze, the "
                "canonical model and its links keep what they had.",
                source,
                self._fate(aligner),
            )
        elif not self.copy.keep_as_read(connector, nodes):
            # A kind that was not read, and of which neither the last read nor
            # Bronze's last copy can be used: published without it, Bronze would
            # lose it and the canonical model would take it for gone.
            self._state.withheld_this_run.add(source)
            if self._gaps.holds_every_type(source):
                self._state.log.warning(
                    "[%s] The read held something of no type, and the last Bronze copy "
                    "cannot be used for what it lacks; its tree is %s, but Bronze, the "
                    "canonical model and its links keep what they had until a read names "
                    "a type for everything.",
                    source,
                    self._fate(aligner),
                )
            else:
                self._state.log.warning(
                    "[%s] %d kind(s) could not be listed and nothing kept of them can be "
                    "used; its tree is %s, but Bronze, the canonical model and its "
                    "links keep what they had until the listing returns.",
                    source,
                    self.copy.kinds_held_back(source),
                    self._fate(aligner),
                )
        if source in self._state.withheld_this_run and not self._gaps.before_push_without_copy(
            connector, nodes
        ):
            self._state.record_push_failure([source], tree=True)
            return
        if aligner is None and source not in self._state.withheld_this_run:
            self._unpublished.copy_written(connector)
        self._handoff.record_policy_evidence(connector)
        # After the Bronze copy, so Bronze and the canonical model keep what was read.
        enrich_resource_nodes(nodes)
        if source not in self._state.withheld_this_run:
            # A read a breaker held back may be partial, and is not the estate.
            self.observe(connector, nodes)
        # A source that declares an architecture binds some of its nodes to
        # running resources: they take what the trees pushed before it hold.
        declared = connector if isinstance(connector, DeclaresArchitecture) else None
        architecture: Optional[ArchitectureRun] = None
        links: Sequence[RuntimeLink] = ()
        if declared is not None:
            links = declared.last_runtime_links
            hydrate_runtime_nodes(declared.last_runtime_links, self._state.runtime_index)
            if declared.last_parsed is not None:
                architecture = ArchitectureRun(declared.last_parsed, declared.last_patterns)
        self.threats.take_software_inputs(source, nodes, links)
        # Also after the Bronze copy: a posture is the sync's reading of this run,
        # not part of the source's record (ADR 0031).
        stamp_posture(source, nodes, self._state.pushed_trees, architecture)
        # What the rotation ledger says of each application (ADR 0033), after the
        # step above has dropped any unsettled mark a node arrived with.
        stamp_rotation_posture(nodes, self._state.rotation_posture)
        run_steps(TREE_STEPS, Phase.AFTER_COPY, self.run, connector, nodes)
        # From the names the run already holds: no name of a tree is sent
        # anywhere to be cleansed (ADR 0059).
        nodes = cleansed_trees(self._state.flags, nodes, self._state.entrio_enrichment)

        matches = self.threats.match(source, nodes)
        inputs_missing = self.threats.inputs_missing(source, links)
        nodes, intel_complete = self.threats.apply(source, nodes, inputs_missing)

        # Whether the sync's records are what Ardoq now holds of this source is
        # said whatever becomes of the push: one that raised may have changed
        # Ardoq, and counts as a tree pushed without its copy.
        pushed = False
        try:
            if aligner is None:
                # Nothing is published and nothing is sent: the tree stands as
                # this run read it, and what follows keeps it as it keeps a tree
                # that was pushed. No name, mark or time of a push is recorded.
                self.copy.record_unread(ws_id, source, {}, folds_case(connector))
            elif aligner_on(self._state.flags):
                # The aligner reports drift, pushes the tree and removes its orphans.
                owns_intel = intel_complete and self.is_only_tree_source(connector, ws_id)
                # A cloud's findings read whole this run replace those in Ardoq
                # (ADR 0048); a read a breaker held back may lack their resources.
                whole = findings_read_whole(nodes) and not held_back
                # The kinds of component the source could not list this run, and
                # for a kind it could not list in some of its trees alone, which.
                unread, _ = self._gaps.stated(connector)
                fold = folds_case(connector)
                pushed = align_tree(
                    self._state,
                    aligner,
                    TreePush(
                        now=utc_now(),
                        workspace_id=ws_id,
                        source=source,
                        nodes=nodes,
                        also_owned=(
                            *self.threats.owners(owns_intel),
                            *self._design.retired_owners(source),
                        ),
                        replaced=(findings_owner(source),) if whole else (),
                        unread_types=unread,
                        unread_lines=self.copy.unread_lines(ws_id, source, unread, fold),
                        listed_whole=self._gaps.listed_whole(connector),
                        every_type=self._gaps.holds_every_type(source),
                        untold_types=connector.read_report().untold_types,
                        fold=fold,
                        rewritten=self._design.rewritten_owners(source),
                        former_names={
                            **former_names_of(connector),
                            **self.run.note(AddedFormerNames).of(source),
                        },
                        names_as_read=names_as_read_of(connector),
                        stood_for=self._state.merged.stood_for(f"{ws_id}|{source}", source),
                    ),
                )
                if pushed:
                    self._gaps.remember_gone(
                        ws_id, source, aligner.last_listed_gone, aligner.last_deleted
                    )
                spared: object = aligner.last_spared_kinds
                spared_kinds = spared if is_json_object(spared) else {}
                if pushed and (unread or spared_kinds):
                    # Components of a kind that was not carried into the tree, or
                    # that Ardoq alone names: Ardoq keeps them, marked as not
                    # read, and the state says how many.
                    self.copy.record_unread(ws_id, source, spared_kinds, fold)
            else:
                self._state.ardoq.push_model_tree(nodes, ws_id)
                pushed = True
                self.copy.record_unread(ws_id, source, {}, folds_case(connector))
        finally:
            # With no target the tree stands once it was kept: nothing was to be pushed.
            stands = pushed or aligner is None
            self._gaps.settle(ws_id, source, stands)
        if not stands:
            # The aligner logged why; the tree is not in Ardoq, so the run fails.
            self._state.record_push_failure([source], tree=True)
        if stands:
            self._state.node_quality[source] = score_nodes(source, nodes)
        # Links are reconciled against what Ardoq holds, so matches and runtime
        # resources count only once the components they name have been pushed, and
        # never for a source a breaker held back: a link to a component this read
        # lacks would be removed on the word of a read that may be partial.
        if not stands or source in self._state.withheld_this_run:
            return
        # The tree is in Ardoq and was not held back: a reference of a type the
        # source owns that it no longer states between two of its components goes.
        self._gaps.remove_unstated_references(connector, ws_id, nodes, utc_now().date().isoformat())
        # Kept until the links are reconciled, as link views: the whole of every
        # pushed tree was held until the end of the run.
        # With the records another source's component stands for: they were read,
        # and what is joined to one of them is joined to that component.
        read = [*nodes, *self._state.merged.run.left_out.get(source, ())]
        views = [link_view(node) for node in read]
        # A read of something of no type may lack any resource a threat is linked
        # to: the source's threat links stay as they are.
        if matches is not None and not self._gaps.holds_every_type(source):
            by_id = {view.id: view for view in views}
            self._state.threat_matches[source] = [
                ThreatMatch(by_id.get(m.resource.id, link_view(m.resource)), m.threat_id)
                for m in matches
            ]
            unread_now, _ = self._gaps.stated(connector)
            if unread_now:
                self._state.threat_unread[source] = frozenset(unread_now)
        self._state.pushed_trees[source] = views
        self._state.runtime_index.add_tree(source, views)
        run_steps(TREE_STEPS, Phase.AFTER_PUSH, self.run, connector, read)
        if declared is not None:
            self._state.runtime_bindings = list(declared.last_runtime_links)

    @staticmethod
    def _fate(aligner: Optional[ModelAligner]) -> str:
        """What becomes of a tree the run holds back from Bronze: it is pushed
        all the same, or, where nothing is published, only read."""
        return "pushed" if aligner is not None else "read"

    def is_only_tree_source(self, connector: SourceConnector, workspace_id: str) -> bool:
        """True when no other connector, in this run or left out of it, pushes a tree
        to ``workspace_id``. Threat-intelligence components do not say which tree they
        came with, so only then is one missing from this tree missing altogether."""
        return not any(
            other is not connector
            and other.reads_tree()
            and other.get_ardoq_workspace_id() == workspace_id
            for other in self._state.connectors + self._state.excluded
        )

    def reconcile_links(self) -> None:
        """Joins the pushed trees: every kind of link, in the order ``LINK_STEPS`` lists them.
        The links are references in Ardoq, so a run that publishes nowhere
        makes none (ADR 0072)."""
        if not self._state.publishes:
            return
        reconcile_links(LINK_STEPS, self.run)
