"""One component for the records of several sources that are one thing
(ADR 0086): what a run knows of them, and what it does to each source's tree.

The tree of a source loses the records that stand behind the component of
another source, their home. The home is given the values of the merged record,
the fields only the others hold, and what they say is installed on it. A
reference to or from a record left out is kept aside, to be made to its home
once every tree is pushed (``ardoq_sync.sync.merged_links``).

Nothing here is written to a node the Bronze copy holds: a home is a copy.
"""

import logging
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import (
    AbstractSet,
    Any,
    Callable,
    Collection,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.default_registries import (
    DOG_TAG_STATUS,
    KEPT_WHILE_UNREAD,
    LIFECYCLE_POSTURE,
    MERGED_GIVEN,
    MERGED_UNREAD,
    UNSETTLED_POSTURE_FIELDS,
    VR_EXPOSURE_POSTURE,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.feature_manifest import in_effect
from ardoq_sync.merged_attributes import MERGED_FROM, MERGED_VALUE_SOURCES
from ardoq_sync.models import ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE, TRAIT_CMDB_NAMED, sources_with
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient
from ardoq_sync.store.uc_semantics import Relation
from ardoq_sync.sync.aligner import ORPHAN_STATE_KEY
from ardoq_sync.sync.fold_plan import FoldPlan, RecordKey, RunRecords, plan_folds
from ardoq_sync.sync.link_authorship import HomeComponent, StoodFor
from ardoq_sync.sync.mapper import OWNER_EMAIL_FIELD, ArdoqModelMapper
from ardoq_sync.sync.merged_links import StatedLinks
from ardoq_sync.sync.merged_memory import (
    MERGED_STATE_KEY,
    Given,
    MergedMemory,
    memory_of,
    readable,
)
from ardoq_sync.sync.merged_model import (
    MERGED_ATTRIBUTES,
    VIEW_ENTITIES,
    VIEW_ENTITY_RECORDS,
    MergedModel,
    ModelRead,
    Values,
)
from ardoq_sync.sync.posture import dog_tag_status, lifecycle_posture, vr_exposure_posture
from ardoq_sync.utils.feature_flags import FeatureFlags
from ardoq_sync.utils.flag_keys import FF_FEATURE_MERGED_RECORD
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.timeutils import utc_now

# The sources whose records are of things that exist, in the order in which one
# of them gives a thing its component: what discovers it, and then the CMDB.
FOLDING_SOURCES: Tuple[str, ...] = (*sources_with(TRAIT_CMDB_NAMED), SERVICENOW_SOURCE)
# Runs in which a component is emptied of a field it is given no more: a run that
# could not read the workspace's fields empties none. After them the field is a
# person's to fill.
CLEARING_RUNS = 3
# What the posture step worked out of the home's own record alone.
POSTURES = (DOG_TAG_STATUS, LIFECYCLE_POSTURE, VR_EXPOSURE_POSTURE)


class CutReference(NamedTuple):
    """A reference a tree states of which an end was left out."""

    source: RecordKey
    target: RecordKey
    reference_type: ReferenceType
    description: str


@dataclass
class RunFolds:
    """What one run decided and did."""

    plan: FoldPlan = field(default_factory=FoldPlan.nothing)
    model: Optional[ModelRead] = None
    # By home, the records behind it, in the order their fields are taken.
    behind: Dict[RecordKey, List[RecordKey]] = field(
        default_factory=dict[RecordKey, List[RecordKey]]
    )
    entity_of: Dict[RecordKey, str] = field(default_factory=dict[RecordKey, str])
    # The records behind a home, as this run read them.
    read: Dict[RecordKey, ResourceNode] = field(default_factory=dict[RecordKey, ResourceNode])
    # By source, the nodes its pushed tree lacks for standing behind a home or
    # for waiting; and the homes as they were pushed.
    left_out: Dict[str, List[ResourceNode]] = field(default_factory=dict[str, List[ResourceNode]])
    absent: Set[RecordKey] = field(default_factory=set[RecordKey])
    homes: Dict[RecordKey, ResourceNode] = field(default_factory=dict[RecordKey, ResourceNode])
    # By component that is or was a home, its given fields once it is pushed.
    given: Dict[RecordKey, Dict[str, int]] = field(default_factory=dict[RecordKey, Dict[str, int]])
    cut: List[CutReference] = field(default_factory=list[CutReference])
    apart: Set[RecordKey] = field(default_factory=set[RecordKey])
    # The sources whose tree was read with nothing missing.
    whole: AbstractSet[str] = frozenset()
    stated: StatedLinks = field(default_factory=StatedLinks)
    # By source, the duplicates that were due and are kept: each carries a link the
    # sync did not make, or holds a component that stays.
    kept_for_links: Dict[str, List[str]] = field(default_factory=dict[str, List[str]])
    # What the run did, once its links are made; None until then.
    counts: Optional[Dict[str, Any]] = None


class MergedRecords:
    """The merged records of a deployment, across its runs. Without a ``model``
    the feature is off: what an earlier run folded is then taken apart, once."""

    def __init__(self, model: Optional[MergedModel] = None) -> None:
        self._log = logging.getLogger(f"{__name__}.MergedRecords")
        self._audit = AuditLogger("MergedRecords")
        self._model = model
        self.memory = MergedMemory()
        self.run = RunFolds()

    @property
    def enabled(self) -> bool:
        return self._model is not None

    @property
    def moves_links(self) -> bool:
        """Whether a link of this run may name a record behind a home, or an earlier
        run made one for a home that may be stated of the record itself again."""
        return bool(self.run.absent or self.memory.moved)

    @property
    def active(self) -> bool:
        """Whether a run has anything to do for the feature, on or just turned off."""
        return self.enabled or not self.memory.empty

    def home_of(self, key: RecordKey) -> Optional[RecordKey]:
        """The record whose component stands for ``key`` in this run, itself where
        it was not left out; None while it waits."""
        return self.run.plan.folded.get(key) if key in self.run.absent else key

    def recall(self, state: Mapping[str, Any]) -> None:
        """Takes up what the last run left in the saved ``state``. When the names of
        the duplicates cannot be read, each component its source lacks may be one."""
        held: object = state.get(MERGED_STATE_KEY)
        self.memory = memory_of(held)
        if readable(held):
            return
        self._log.warning(
            "What the last run kept of the merged records cannot be read: each component "
            "that is due to be deleted is judged as a duplicate until it is gone."
        )
        marks: object = state.get(ORPHAN_STATE_KEY)
        for place, names in marks.items() if is_json_object(marks) else ():
            if is_json_object(names) and place.rsplit("|", 1)[-1] in FOLDING_SOURCES:
                self.note_duplicates(place, dict.fromkeys(names, ""))

    def keep(self, state: Dict[str, Any]) -> None:
        """Leaves in ``state`` what the next run needs, and no key when that is
        nothing."""
        kept = self.memory.kept()
        if kept is None:
            state.pop(MERGED_STATE_KEY, None)
        else:
            state[MERGED_STATE_KEY] = kept

    def start_run(self) -> None:
        self.run = RunFolds()

    def decide(
        self,
        trees: Mapping[str, Sequence[ResourceNode]],
        whole: AbstractSet[str],
        in_ardoq: AbstractSet[RecordKey],
        now: datetime,
        unrecorded: AbstractSet[str] = frozenset(),
    ) -> None:
        """Works out the run's plan from the trees read ahead of the push. ``in_ardoq``
        are the records their last push gave a component."""
        run = self.run
        run.whole = whole
        if self._model is not None:
            self._plan(self._model, trees, in_ardoq, now, unrecorded)
        self.memory.folds = run.plan.state
        homes = {home.key for home in run.plan.state.homes.values()}
        held = {source: {node.id for node in trees[source]} for source in whole}
        for key in [key for key in self.memory.given if key not in homes]:
            if key[0] in held and key[1] not in held[key[0]]:
                # Its component goes as any whose record its source gave up. That of
                # a home is there for as long as the home keeps its place.
                del self.memory.given[key]

    def _plan(
        self,
        model: MergedModel,
        trees: Mapping[str, Sequence[ResourceNode]],
        in_ardoq: AbstractSet[RecordKey],
        now: datetime,
        unrecorded: AbstractSet[str],
    ) -> None:
        run = self.run
        run.model = model.read(now)
        before = self.memory.folds
        kinds: Dict[RecordKey, str] = {}
        holders: Set[RecordKey] = set()
        for source, nodes in trees.items():
            for node in nodes:
                if node.source == source:
                    kinds[(source, node.id)] = node.resource_type
                if node.parent_id:
                    holders.add((source, node.parent_id))
        # A folded record still has a component while its duplicate is there, and a
        # home one that a push gave it, whatever became of its source since.
        still = {
            (place.rsplit("|", 1)[-1], record)
            for place, names in self.memory.duplicates.items()
            for record in names.values()
        }
        known = {*in_ardoq, *self.memory.given, *(key for key in before.folded if key in still)}
        run.plan = plan_folds(
            run.model.records if run.model else None,
            RunRecords(FOLDING_SOURCES, kinds, run.whole, known, now, holders, unrecorded),
            before,
        )
        run.apart.update(run.plan.apart)
        run.entity_of = {home.key: entity for entity, home in run.plan.state.homes.items()}
        rank = {source: at for at, source in enumerate(FOLDING_SOURCES)}
        for key, home in sorted(run.plan.folded.items(), key=lambda i: (rank[i[0][0]], i[0][1])):
            run.behind.setdefault(home, []).append(key)
        for source, nodes in trees.items():
            for node in nodes:
                if (source, node.id) in run.plan.folded:
                    run.read[(source, node.id)] = node

    def fold(self, source: str, nodes: List[ResourceNode], settings: EngineSettings) -> None:
        """Leaves out of ``nodes``, in place, what stands behind a home or waits,
        and puts a copy with the merged values in place of each home."""
        plan = self.run.plan
        parents = {node.parent_id for node in nodes if node.parent_id}
        absent: Dict[str, ResourceNode] = {}
        for node in nodes:
            key = (source, node.id)
            if node.source != source or (key not in plan.folded and key not in plan.waiting):
                continue
            if node.id in parents:
                # Without it what it holds would have no place.
                self.run.apart.add(key)
                continue
            absent[node.id] = node
        if len(absent) == len({node.id for node in nodes}):
            # A tree is never emptied: Ardoq would be told the source holds nothing.
            self.run.apart.update((source, node_id) for node_id in absent)
            absent = {}
        self.run.left_out[source] = list(absent.values())
        self.run.absent.update((source, node_id) for node_id in absent)
        for node in absent.values():
            self.run.read.setdefault((source, node.id), node)
        nodes[:] = [
            self._home(source, self._without_cut(source, node, absent, settings), settings)
            for node in nodes
            if node.id not in absent
        ]
        for node in absent.values():
            self._without_cut(source, node, absent, settings)
        # As the mapper does, a reference to what the tree does not hold is left.
        held = {node.id for node in (*nodes, *absent.values())}
        self.run.cut = [
            cut for cut in self.run.cut if cut.source[0] != source or cut.target[1] in held
        ]

    def _without_cut(
        self,
        source: str,
        node: ResourceNode,
        absent: Mapping[str, ResourceNode],
        settings: EngineSettings,
    ) -> ResourceNode:
        """``node`` without the references of which an end is left out, which are
        kept aside; the node itself where it has none."""
        alone = node.id in absent
        connections = [p for p in node.connections if not alone and p not in absent]
        relationships = [r for r in node.relationships if not alone and r[0] not in absent]
        if len(connections) == len(node.connections) and len(relationships) == len(
            node.relationships
        ):
            return node
        own = (source, node.id)
        connects = settings.ardoq_reference_type_connects
        self.run.cut.extend(
            CutReference(own, (source, peer), connects, "Connects")
            for peer in node.connections
            if alone or peer in absent
        )
        self.run.cut.extend(
            CutReference(own, (source, peer), kind, str(kind))
            for peer, kind in node.relationships
            if alone or peer in absent
        )
        return replace(node, connections=connections, relationships=relationships)

    def _home(self, source: str, node: ResourceNode, settings: EngineSettings) -> ResourceNode:
        """``node`` as the component of its entity; itself where it is no home and
        carries nothing of one it was."""
        key = (source, node.id)
        behind = self.run.behind.get(key, []) if node.source == source else []
        before = self.memory.given.get(key)
        if not behind and before is None:
            return node
        given = before.fields if before else {}
        fields = dict(node.extra_fields)
        if not behind:
            fields[MERGED_GIVEN] = sorted(given)
            self.run.given[key] = _given_after(given, (), fields)
            return replace(node, extra_fields=fields)
        read = [self.run.read[key] for key in behind if key in self.run.read]
        named = {MERGED_FROM, MERGED_VALUE_SOURCES}
        fields[MERGED_FROM] = ", ".join(sorted({source, *(name for name, _ in behind)}))
        if self.run.model is None:
            fields[MERGED_UNREAD] = [*MERGED_ATTRIBUTES, MERGED_VALUE_SOURCES, *POSTURES]
        else:
            values = self.run.model.values.get(self.run.entity_of[key], {})
            fields.update((name, held.value) for name, held in values.items())
            named.update(values)
            said = _supplied(values, settings.attribute_registry)
            if said:
                fields[MERGED_VALUE_SOURCES] = said
            if len(read) < len(behind):
                fields[MERGED_UNREAD] = []
        for other in read:
            _join_marks(fields, other)
        for other in read:
            named.update(ArdoqModelMapper.fill_fields(fields, other, settings.attribute_registry))
        if self.run.model is not None:
            named.update(_judged_again(replace(node, extra_fields=fields)))
        shown = _field_names(settings.attribute_registry)
        now = {shown[name] for name in named if name in shown}
        fields[MERGED_GIVEN] = sorted({*given, *now})
        self.run.given[key] = _given_after(given, now, fields)
        return replace(
            node,
            extra_fields=fields,
            technologies=_joined(node.technologies, [o.technologies for o in read]),
            known_vulnerabilities=_joined(
                node.known_vulnerabilities, [o.known_vulnerabilities for o in read]
            ),
        )

    def stood_for(self, place: str, source: str) -> Dict[str, StoodFor]:
        """The components of ``place``, a workspace and its ``source``, that a home
        stands for, by name. One is let go where its home is, so a home that no
        push is known to have made is told without a name."""
        return {
            name: StoodFor(record, self._home_component((source, record)))
            for name, record in self.memory.duplicates.get(place, {}).items()
        }

    def _home_component(self, key: RecordKey) -> Optional[HomeComponent]:
        home = self.memory.folds.folded.get(key)
        if home is None:
            return None
        made = self.memory.given.get(home)
        going = any(at.key == home and at.missing_since for at in self.memory.folds.homes.values())
        if made is None or going:
            return HomeComponent("", frozenset(), home[0])
        return HomeComponent(made.place.rsplit("|", 1)[0], frozenset({made.name}), home[0])

    def note_duplicates(self, place: str, names: Mapping[str, str]) -> None:
        """Keeps the ``names`` of components of ``place``, each with its record's ID."""
        held = {**self.memory.duplicates.get(place, {}), **names}
        if held:
            self.memory.duplicates[place] = held

    def settle(
        self,
        source: str,
        place: str,
        nodes: Sequence[ResourceNode],
        still_there: Optional[AbstractSet[str]],
    ) -> None:
        """Once the tree stands in Ardoq: what its homes carry, how each is named,
        and which duplicates may still be there (None: that is not known)."""
        names: Set[str] = set()
        for node in nodes:
            key = (source, node.id)
            names.add(node.name)
            if self.run.behind.get(key):
                self.run.homes[key] = node
            fields = self.run.given.get(key)
            if fields:
                self.memory.given[key] = Given(place, node.name, fields)
            elif fields is not None:
                self.memory.given.pop(key, None)
        held = self.memory.duplicates.pop(place, {})
        self.note_duplicates(
            place,
            {
                name: record
                for name, record in held.items()
                if name not in names and (still_there is None or name in still_there)
            },
        )
        # A home that stands behind another now, and whose component is gone, is as
        # any record without one.
        still = set(self.memory.duplicates.get(place, {}).values())
        for key in self.run.absent & self.memory.given.keys():
            if key[0] == source and key[1] not in still:
                del self.memory.given[key]

    def close(self) -> None:
        """Counts what the run did, for its log, its audit trail and its evidence."""
        plan, run = self.run.plan, self.run
        kept = sum(len(names) for names in run.kept_for_links.values())
        run.counts = {
            "modelUsed": run.model is not None,
            "folded": len(run.absent & set(plan.folded)),
            "waiting": len(run.absent & set(plan.waiting)),
            "overdue": len(plan.overdue),
            "apart": len(run.apart),
            "homesMoved": len(plan.moved),
            "keptForLinks": kept,
        }
        self._log.info(
            "Merged records: %d stand behind another source's component, %d wait for the "
            "merged model, %d stay components of their own for now, %d component(s) moved to "
            "another source, %d duplicate(s) are kept.",
            run.counts["folded"],
            run.counts["waiting"],
            run.counts["apart"],
            run.counts["homesMoved"],
            kept,
        )
        if plan.overdue:
            self._log.warning(
                "%d record(s) the merged model did not settle in time are pushed as "
                "components of their own.",
                len(plan.overdue),
            )
        self._audit.log(
            "merged_records.applied",
            model_used=run.counts["modelUsed"],
            folded=run.counts["folded"],
            waiting=run.counts["waiting"],
            overdue=run.counts["overdue"],
            apart=run.counts["apart"],
            homes_moved=run.counts["homesMoved"],
            kept_for_links=kept,
        )


def build_merged_records(
    flags: FeatureFlags, client: Callable[[], SqlWarehouseClient], settings: EngineSettings
) -> MergedRecords:
    """The run's merged records, reading the curated data when the feature and the
    canonical data model are on. Without a catalog its views have no name: the
    read says so and nothing is folded."""
    if not in_effect(flags, FF_FEATURE_MERGED_RECORD):
        return MergedRecords()
    catalog, gold = settings.unity_catalog_catalog, settings.canonical_schemas.gold
    records = Relation(catalog, gold, VIEW_ENTITY_RECORDS) if catalog else None
    entities = Relation(catalog, gold, VIEW_ENTITIES) if catalog else None
    return MergedRecords(MergedModel(client, records, entities))


def _given_after(
    before: Mapping[str, int], now: Collection[str], fields: Mapping[str, Any]
) -> Dict[str, int]:
    """By field a component was given, the runs that emptied it once this one is
    pushed. One run in which something was not read or worked out empties none."""
    unread = (
        MERGED_UNREAD in fields
        or bool(fields.get(UNSETTLED_POSTURE_FIELDS))
        or any(fields.get(mark) is True for mark in KEPT_WHILE_UNREAD)
    )
    emptied = {
        name: runs if unread else runs + 1 for name, runs in before.items() if name not in now
    }
    return {
        **dict.fromkeys(now, 0),
        **{name: runs for name, runs in emptied.items() if runs < CLEARING_RUNS},
    }


def _supplied(values: Values, registry: Mapping[str, str]) -> str:
    """Which source supplied each merged value, by the name of its Ardoq field."""
    shown = _field_names(registry)
    return "; ".join(
        f"{field_name}: {source}"
        for field_name, source in sorted(
            (shown[name], held.source) for name, held in values.items() if name in shown
        )
    )


def _field_names(registry: Mapping[str, str]) -> Dict[str, str]:
    """By attribute, the Ardoq field it is shown in."""
    return {**registry, "owner_email": OWNER_EMAIL_FIELD}


def _judged_again(home: ResourceNode) -> List[str]:
    """Works out again, on the fields of ``home``, each posture that follows from
    fields the merged record gave it: before, it was that of the home's own record.
    One the run could not work out stays so. Returns those it has."""
    fields, today = home.extra_fields, utc_now().date()
    judges: Mapping[str, Callable[[], Optional[str]]] = {
        DOG_TAG_STATUS: lambda: dog_tag_status(home),
        LIFECYCLE_POSTURE: lambda: lifecycle_posture(home, today),
        VR_EXPOSURE_POSTURE: lambda: vr_exposure_posture(home, today),
    }
    unsettled: object = fields.get(UNSETTLED_POSTURE_FIELDS)
    skipped = unsettled if is_json_array(unsettled) else ()
    found = {name: judge() for name, judge in judges.items() if name not in skipped}
    fields.update((name, value) for name, value in found.items() if value is not None)
    return [name for name, value in found.items() if value is not None]


def _join_marks(fields: Dict[str, Any], other: ResourceNode) -> None:
    """Marks in ``fields`` what the run could not work out or read of ``other``, so
    that Ardoq keeps what the home was given of it."""
    for mark in KEPT_WHILE_UNREAD:
        if other.extra_fields.get(mark) is True:
            fields[mark] = True
    unsettled: object = other.extra_fields.get(UNSETTLED_POSTURE_FIELDS)
    if is_json_array(unsettled):
        own: object = fields.get(UNSETTLED_POSTURE_FIELDS)
        fields[UNSETTLED_POSTURE_FIELDS] = [*(own if is_json_array(own) else ()), *unsettled]


def _joined(own: Sequence[Any], others: Sequence[Sequence[Any]]) -> List[Any]:
    held = list(own)
    for items in others:
        held.extend(item for item in items if item not in held)
    return held
