"""The design workspace in a run of the sync (ADR 0065).

With the design workspace on, the Lucidchart tree is the architects' C4 designs
and goes to an Ardoq workspace no other source writes to. This module is what
the tree stage calls for it:

- it decides once, when the run starts, whether the Lucidchart tree is the
  designs: from the connector that was built, not from the flag again;
- it refuses to push the designs when another source of the run shares their
  workspace, so neither side is written by the other's sync;
- it reads each running source's tree as it is pushed, and keeps of it only the
  dog-tag keys its records carry and the pairs of keys its connections join, of
  the records read this run: a source that could not list a kind of resource,
  under every root or some, was read in part, and what it carried forward of
  that kind from an earlier read is not taken as running (ADR 0060);
- before the design tree is copied for Bronze and pushed, it compares the tree
  with what was kept (``architecture.design_consistency``), writes each design
  element's status, and adds the differences to the tree as records, so Ardoq
  and the read model are given the same comparison. A running source the run
  is set to read and did not, as one a source filter or an unfinished restore
  left out or whose connector could not be built, and one whose read the run
  holds back as one that may be partial, make the comparison in part, naming
  them;
- after the push it links each design element to the application, the product
  or the discovered resource it designs. The references start in the design
  workspace; a running workspace is given none and loses none. A running
  source that could not list a kind of resource says nothing of what is gone:
  a reference to a component of that kind is kept, saying its kind was not
  read, and none is made to what the source carried forward of it; it goes
  only once a read that listed the kind whole no longer finds the component
  (ADR 0060).

The Lucidchart tree is pushed after the running sources for that. Nothing here
is done in a run whose connector was built with the flag off, but that the
comparison's records of an earlier run are then removed with the tree's orphans.
"""

import logging
from dataclasses import replace
from typing import (
    Callable,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.architecture import design_consistency as consistency
from ardoq_sync.architecture.c4 import RuntimeBinding
from ardoq_sync.architecture.manifest_parser import ParsedManifest
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.contract import ReadsDesigns
from ardoq_sync.connectors.lucidchart_design import shared_in
from ardoq_sync.csdm import BUSINESS_APPLICATION_TYPE, TECHNOLOGY_PRODUCT_TYPE
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.lucid_design_attributes import (
    CONSISTENCY_OWNER,
    RESOURCE_LINK_NAME,
    RESOURCE_LINK_SETTING,
    SOURCE,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import KUBERNETES_SOURCE, SERVICENOW_SOURCE
from ardoq_sync.sync.link_reconciler import (
    CrossWorkspaceLinkReconciler,
    WorkspaceLinkPlan,
    plan_targets,
)
from ardoq_sync.sync.link_sets import CrossWorkspaceLink, UnreadKinds
from ardoq_sync.sync.posture import drift_postures
from ardoq_sync.sync.runtime_resources import PROVIDER_SOURCES, RuntimeResourceIndex
from ardoq_sync.sync.unread_kinds import FOUND_GONE_FIELD, is_carried, not_read_link_line
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD
from ardoq_sync.utils.feature_flags import FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import sanitize_for_log

# The sources that say what runs: the clouds and VMware, the clusters, and the
# CMDB's record of the applications and products in service.
RUNNING_SOURCES: Tuple[str, ...] = (
    *PROVIDER_SOURCES.values(),
    KUBERNETES_SOURCE,
    SERVICENOW_SOURCE,
)
NO_RUNNING_SOURCE = "no running source is part of this run"
# What the comparison names as not read for a source that read only what it
# named no type for: its read may lack a component of any kind.
ANY_KIND = "any kind"
# A connector that could not be built is recorded by its module, or by its class
# when the module was imported (``connector_discovery``); one an unfinished
# restore held back, by its source. Each running source's connector module is
# the source's name in lower case and its class that name and "Connector".
_RUNNING_BY_NAME: Mapping[str, str] = {
    name: source
    for source in RUNNING_SOURCES
    for name in (source.lower(), f"{source.lower()}connector")
}
# The ServiceNow records a key is the name of, and the field that holds it.
_OWNER_FIELDS: Mapping[str, str] = {
    BUSINESS_APPLICATION_TYPE: DOG_TAG_APM_FIELD,
    TECHNOLOGY_PRODUCT_TYPE: DOG_TAG_TRMP_FIELD,
}
Pushed = Mapping[str, Sequence[ResourceNode]]
WorkspaceOf = Callable[[str], Optional[str]]

_audit = AuditLogger("DesignWorkspace")


def _count(value: object) -> int:
    """``value`` where it is a whole number, else none."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def designs_read(connectors: Collection[SourceConnector]) -> bool:
    """Whether the Lucidchart connector among ``connectors`` was built to read
    the designs: the run's one decision, which nothing reads the flag again for."""
    design = next((c for c in connectors if c.source_name == SOURCE), None)
    return isinstance(design, ReadsDesigns) and design.design_workspace is True


def decided_flags(connectors: Collection[SourceConnector]) -> Dict[str, bool]:
    """The flags a run decides on once, when its connectors are built, each
    with its decision: the design fields, and the readiness check after the
    pushes, follow the decision the designs' connector was built with, not a
    second read of its flag (ADR 0065)."""
    return {FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE: designs_read(connectors)}


def running_source_named(name: str) -> Optional[str]:
    """The running source ``name`` stands for, as the run records a source it
    left out: by the source's name, or its connector's module or class."""
    return _RUNNING_BY_NAME.get(name.lower())


def read_this_run(node: ResourceNode) -> bool:
    """Whether ``node`` is what its source read this run: not the last read of
    a kind the source could not list, carried forward, nor a record kept of a
    component found gone."""
    return not is_carried(node) and FOUND_GONE_FIELD not in node.extra_fields


def _owned_key(node: ResourceNode) -> Optional[str]:
    """The key a ServiceNow application or product record is the owner of."""
    field = _OWNER_FIELDS.get(node.resource_type) if node.source == SERVICENOW_SOURCE else None
    key = node.extra_fields.get(field) if field else None
    return key if isinstance(key, str) and key else None


def owners_by_key(pushed: Pushed) -> Dict[str, Optional[ResourceNode]]:
    """Key -> the ServiceNow application or product that owns it; None for a key
    two records hold, which names neither."""
    owners: Dict[str, Optional[ResourceNode]] = {}
    for node in pushed.get(SERVICENOW_SOURCE, ()):
        key = _owned_key(node)
        if key is not None:
            owners[key] = None if key in owners else node
    return owners


def design_link_plans(
    pushed: Pushed,
    index: RuntimeResourceIndex,
    workspace_of: WorkspaceOf,
) -> Dict[str, WorkspaceLinkPlan]:
    """The links each running workspace's components should be given from the
    design: one plan for every running source pushed this run, even an empty one,
    so a link is removed once its design element or its counterpart is gone. A
    source that was not pushed has no plan, and keeps its links.

    A design element is linked to the discovered resource it is bound to, and to
    the ServiceNow application or product that owns each key it names. A binding
    whose resource this run's tree lacks links nothing; the comparison lists it.
    Nothing is linked to what a source did not read this run: what it carried
    forward of a kind it could not list, or kept of a component found gone. The
    references such a component has are kept by the reconciler
    (``DesignWorkspace.reconcile``)."""
    plans: Dict[str, WorkspaceLinkPlan] = {}
    for source in RUNNING_SOURCES:
        workspace = workspace_of(source) if source in pushed else None
        if workspace is not None:
            plans.setdefault(workspace, WorkspaceLinkPlan()).owners.add(source)
    owners = owners_by_key(pushed)
    servicenow = workspace_of(SERVICENOW_SOURCE) if SERVICENOW_SOURCE in pushed else None
    for node in pushed.get(SOURCE, ()):
        if not consistency.is_design_element(node):
            continue
        binding = consistency.binding_of(node)
        if binding is not None and binding[0] in index.providers:
            workspace = workspace_of(PROVIDER_SOURCES[binding[0]])
            target = index.resolve(RuntimeBinding(binding[0], binding[1]))
            # A binding to a resource that is not there is a difference the
            # comparison lists, not a link left unresolved: one wrong ID must not
            # keep every other architect's stale links in place.
            if (
                workspace is not None
                and workspace in plans
                and target is not None
                and read_this_run(target)
            ):
                plans[workspace].links.append(CrossWorkspaceLink(node, target))
        if servicenow is None or servicenow not in plans:
            continue
        for key in consistency.keys_of(node.extra_fields):
            owner = owners.get(key)
            if owner is not None and read_this_run(owner):
                plans[servicenow].links.append(CrossWorkspaceLink(node, owner))
    return plans


class Run(Protocol):
    """What the design workspace reads of the run it is part of."""

    @property
    def settings(self) -> EngineSettings: ...

    @property
    def log(self) -> logging.Logger: ...


class DesignWorkspace:
    """The design workspace's part of one tree stage. It logs through the run's
    logger, which the stage hands it, and is told when a run starts."""

    def __init__(self, run: Run) -> None:
        self._run = run
        self._running = consistency.RunningEstate()
        self._observed: Set[str] = set()
        # By running source, the kinds it could not list this run; by kind, the
        # line a reference kept to one of its components says; and, by a kind it
        # could not list under some roots alone, the names that stood where it was.
        self._unread: Dict[str, Tuple[str, ...]] = {}
        self._link_lines: Dict[str, Dict[str, str]] = {}
        self._listed_whole: Dict[str, Dict[str, FrozenSet[str]]] = {}
        # By running source that read something of no type, the line a reference
        # kept to any of its components says.
        self._every_lines: Dict[str, str] = {}
        # The running sources that name their kinds in no set case.
        self._folded: Set[str] = set()
        self._expected: Tuple[str, ...] = ()
        self._left_out: Tuple[str, ...] = ()
        self._shared_with: Optional[str] = None
        self._designs: Optional[SourceConnector] = None
        self._on = False

    @property
    def enabled(self) -> bool:
        """Whether this run treats the Lucidchart tree as designs. Decided once,
        when the run starts, from the connector that was built: the flag is not
        read again, so the reading of the designs, the check of their workspace,
        the comparison and the links of one run all follow one decision."""
        return self._on

    def start_run(
        self, connectors: Sequence[SourceConnector], left_out: Collection[str] = ()
    ) -> None:
        """Forgets the last run, and looks for a source that shares the design
        workspace in any Ardoq environment. ``left_out`` names what the run
        leaves out of what it is set to read: the sources a source filter or an
        unfinished restore took out of it, and the connectors that could not be
        built. A running source among them is not read, and the comparison is in
        part, naming it."""
        self._running = consistency.RunningEstate()
        self._observed = set()
        self._unread, self._link_lines, self._listed_whole = {}, {}, {}
        self._every_lines, self._folded = {}, set()
        self._expected = tuple(
            sorted({c.source_name for c in connectors if c.source_name in RUNNING_SOURCES})
        )
        self._left_out = tuple(
            sorted({source for name in left_out if (source := running_source_named(name))})
        )
        self._shared_with = None
        design = next((c for c in connectors if c.source_name == SOURCE), None)
        self._designs = design
        self._on = designs_read(connectors)
        if design is None or not self._on:
            return
        own = design.get_ardoq_workspace_id()
        for connector in connectors:
            if connector is design:
                continue
            if shared_in(self._run.settings, own, connector.get_ardoq_workspace_id() or ""):
                self._shared_with = connector.source_name
                self._run.log.error(
                    "[%s] The design workspace is also the workspace of %s; the designs "
                    "are not pushed, compared or linked until it is a workspace of its own.",
                    SOURCE,
                    sanitize_for_log(connector.source_name),
                )
                _audit.log(
                    "design.workspace.shared",
                    source=SOURCE,
                    shared_with=sanitize_for_log(connector.source_name),
                )
                return

    def is_designs(self, source: str) -> bool:
        """Whether ``source``'s tree is the designs, pushed after what runs."""
        return source == SOURCE and self.enabled

    def goes_after_running(self, connector: SourceConnector) -> bool:
        """Whether ``connector``'s tree is the designs, pushed after what runs."""
        return self.is_designs(connector.source_name)

    def refuses(self, connector: SourceConnector) -> bool:
        """Whether ``connector``'s tree is the designs and their workspace is shared."""
        return self._shared_with is not None and self.goes_after_running(connector)

    def observe(
        self,
        source: str,
        nodes: Sequence[ResourceNode],
        unread: Collection[str] = (),
        last_read: Optional[Mapping[str, str]] = None,
        listed_whole: Optional[Mapping[str, Collection[str]]] = None,
        fold: bool = False,
        held_since: Optional[str] = None,
    ) -> None:
        """Keeps the keys and the joined pairs of keys of a running source's tree,
        of the records it read this run. ``unread`` names the kinds the source
        could not list this run, under every root or some: its read is then in
        part, and the comparison says which kinds were not read. ``last_read``
        gives, by such a kind, the day it was last read, and ``listed_whole``,
        by a kind not listed under some roots alone, the names known to have
        stood under a root that listed it (``unread_kinds.listed_whole``): the
        links keep every other reference to a component of the kind. ``fold``
        says the source names its kinds in no set case
        (``unread_kinds.folds_case``): a component's kind is matched to one of
        them whatever the case of either. ``held_since``, the day since which
        the source has read something it named no type for, or "" when that is
        not known, is given only for such a read: every reference into the
        source is then kept, whatever the kind of the component it reaches."""
        if source not in RUNNING_SOURCES or not self.enabled:
            return
        self._observed.add(source)
        if held_since is not None:
            self._every_lines[source] = not_read_link_line(held_since)
        if unread or held_since is not None:
            self._unread[source] = tuple(sorted(set(unread))) or (ANY_KIND,)
            if fold:
                self._folded.add(source)
            days = last_read or {}
            # A kind unread for the hold alone was last read before it began.
            self._link_lines[source] = {
                kind: not_read_link_line(days.get(kind) or held_since or "")
                for kind in self._unread[source]
            }
            self._listed_whole[source] = {
                kind: frozenset(names) for kind, names in (listed_whole or {}).items()
            }
        nodes = [node for node in nodes if read_this_run(node)]
        primary: Dict[str, str] = {}
        for node in nodes:
            keys = consistency.keys_of(node.extra_fields)
            for key in keys:
                self._running.counts[key] = self._running.counts.get(key, 0) + 1
            if keys:
                primary[node.id] = keys[0]
            owned = _owned_key(node)
            if owned is not None:
                self._running.names.setdefault(owned, node.name)
        for node in nodes:
            start = primary.get(node.id)
            if start is None:
                continue
            targets = [*node.connections, *(target for target, _ in node.relationships)]
            for target in targets:
                end = primary.get(target)
                if end is not None and end != start:
                    self._running.relationships.add(consistency.pair(start, end))

    def _notes(self) -> Tuple[str, ...]:
        """What the source of the designs left out of its read: the kit of
        ready-made shapes, when it is shared with the integration user."""
        designs = self._designs
        skipped = _count(designs.design_kits_skipped if isinstance(designs, ReadsDesigns) else 0)
        if skipped > 0:
            return (f"{skipped} design kit document(s) skipped",)
        return ()

    def _missing(self, held_back: Collection[str] = ()) -> Tuple[str, ...]:
        """The running sources the run set out to read and did not: left out of
        it, or not observed. One whose read is held back is named as such."""
        if not self._expected and not self._left_out:
            return (NO_RUNNING_SOURCE,)
        unobserved = {
            source
            for source in self._expected
            if source not in self._observed and source not in held_back
        }
        return tuple(sorted(unobserved.union(self._left_out)))

    def stamp(
        self,
        source: str,
        nodes: List[ResourceNode],
        pushed: Pushed,
        held_back: bool = False,
        withheld: Collection[str] = (),
        unanswered: Collection[str] = (),
    ) -> None:
        """Compares the design tree with what the run observed, writes each design
        element's status and adds the differences to the tree. A comparison that
        fails is logged and leaves the tree as it was read, with a record that
        says so. ``held_back`` says a breaker holds the read of the designs
        back: it may be partial, so the comparison is in part and nothing is
        said to run without a design. ``withheld`` names the sources whose read
        the run holds back as one that may be partial: a running source among
        them may have been read in part, and the comparison is in part, naming
        it. ``unanswered`` names those whose orphans the aligner withheld at an
        earlier push, a word not answered since: the comparison stays in part,
        naming them apart, until it is accepted or a push with orphan deletion
        on answers it."""
        if source != SOURCE or not nodes or not self.enabled:
            return
        try:
            held = tuple(sorted(set(withheld).intersection(self._expected)))
            standing = tuple(sorted(set(unanswered).intersection(self._expected) - set(held)))
            self._running.missing = self._missing((*held, *standing))
            self._running.held_back = held
            self._running.unanswered = standing
            self._running.unread = dict(self._unread)
            bindings = {
                node.id: RuntimeBinding(*bound)
                for node in nodes
                if consistency.is_design_element(node)
                and (bound := consistency.binding_of(node)) is not None
            }
            bound_statuses: Dict[str, str] = {}
            if bindings:
                parsed = ParsedManifest(schema_version=2, records=[], runtime=bindings)
                bound_statuses = {
                    node_id: self._binding_status(status, bindings[node_id].provider)
                    for node_id, (status, _) in drift_postures(
                        parsed, None, self._read_trees(pushed)
                    ).items()
                }
            comparison = consistency.compare(
                nodes, self._running, bound_statuses, design_whole=not held_back
            )
            comparison.notes = (*comparison.notes, *self._notes())
            findings = consistency.finding_nodes(comparison)
        except Exception as e:
            self._run.log.error(
                "[%s] The designs could not be compared with what runs: %s",
                SOURCE,
                sanitize_for_log(e),
            )
            _audit.log("design.comparison.failure", source=SOURCE, reason=type(e).__name__)
            # The record says the comparison failed, and replaces the last run's
            # differences, which would otherwise pass for this run's.
            nodes.append(consistency.failure_node())
            return
        consistency.stamp_statuses(nodes, comparison)
        nodes.extend(findings)
        self._run.log.info(
            "[%s] %d design elements compared with what runs: %s.",
            SOURCE,
            len(comparison.statuses),
            sanitize_for_log(comparison.summary(), 400),
        )

    def _read_trees(self, pushed: Pushed) -> Pushed:
        """``pushed`` with what a source read in part carried forward left out:
        a binding to a resource of a kind not read this run is not proven."""
        return {
            source: [node for node in nodes if read_this_run(node)]
            if source in self._unread
            else nodes
            for source, nodes in pushed.items()
        }

    def _binding_status(self, status: str, provider: str) -> str:
        """The drift engine's status of a binding, but that no resource is called
        missing from a provider whose source could not list a kind this run, as
        the resource may be of that kind, nor from one whose read the run holds
        back, as the resource may only not have been read."""
        source = PROVIDER_SOURCES.get(provider)
        if status == consistency.DRIFT_PHANTOM and (
            source in self._unread
            or source in self._running.held_back
            or source in self._running.unanswered
        ):
            return consistency.DRIFT_NOT_OBSERVABLE
        return status

    def rewritten_owners(self, source: str) -> Tuple[str, ...]:
        """The owners whose components the run itself writes into the design
        tree, which holds all there is of them: the comparison's records, in a
        run that treats the Lucidchart tree as designs. Those of an earlier run
        that the tree lacks are deleted with its push, whatever the read held; a
        run that read no design wrote none, and none is left to pass for current.
        Never for a tree that was refused or not read: that is not pushed."""
        return (CONSISTENCY_OWNER,) if source == SOURCE and self._on else ()

    def retired_owners(self, source: str) -> Tuple[str, ...]:
        """The owners whose components go with the tree's own orphans: the
        comparison's records, in a run that makes no comparison."""
        return (CONSISTENCY_OWNER,) if source == SOURCE and not self._on else ()

    def without_designs(self, pushed: Pushed) -> Pushed:
        """``pushed`` as a running source's links read it: the design tree pushed
        and holding nothing. No reference of a running workspace is planned into
        the design workspace, and those an earlier run left there, to a shape
        that is now a design element, are deleted."""
        if SOURCE not in pushed or not self.enabled:
            return pushed
        return {**pushed, SOURCE: ()}

    def reconcile(
        self, links: CrossWorkspaceLinkReconciler, pushed: Pushed, index: RuntimeResourceIndex
    ) -> int:
        """Links the design elements pushed this run to what they design; returns
        how many links did not resolve."""
        if SOURCE not in pushed or not self.enabled:
            return 0
        connector = links.connector_named(SOURCE)
        if connector is None:
            return 0

        def workspace_of(source: str) -> Optional[str]:
            found = links.connector_named(source)
            return found.get_ardoq_workspace_id() if found is not None else None

        plans = design_link_plans(pushed, index, workspace_of)
        reference_type = links.settings.lucidchart_design_reference_type
        if reference_type is None:
            if any(plan.links for plan in plans.values()):
                self._run.log.warning(
                    "%s is enabled and design elements name what runs, but %s is not a "
                    "numeric reference type - no reference is written.",
                    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
                    RESOURCE_LINK_SETTING,
                )
            return 0
        # Every set says what its sources could not list, even nothing: a
        # reference kept so is then linked again, or goes, and no longer says so.
        targets = [
            (
                workspace,
                [
                    replace(link_set, unread=self._unread_of(plans[workspace].owners))
                    for link_set in sets
                ],
            )
            for workspace, sets in plan_targets(plans, reference_type, RESOURCE_LINK_NAME)
        ]
        return links.push_link_targets(
            "Design link reconciliation failed", connector.get_ardoq_workspace_id(), targets
        )

    def _unread_of(self, sources: Collection[str]) -> UnreadKinds:
        """What ``sources`` could not list this run, as a link set reads it."""
        return UnreadKinds(
            {source: self._link_lines[source] for source in sources if source in self._link_lines},
            {
                source: self._listed_whole[source]
                for source in sources
                if source in self._listed_whole
            },
            tuple(sorted(set(sources) & self._folded)),
            {source: line for source, line in self._every_lines.items() if source in sources},
        )
