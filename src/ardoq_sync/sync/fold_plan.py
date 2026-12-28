"""Which source's record is the one Ardoq component of a real thing (ADR 0086).

The canonical model says which records of the sources are one thing. This module
decides, for each record a run read, whether it is pushed or stands behind the
component of another: the entity's home. It reads and writes nothing: the run
hands it what the model settled, what was read and what the state kept, and
gets a ``FoldPlan`` back.

The home is the record of the source that comes first in the order: the one that
discovers the thing, whose tree holds its network and its disks. Of two records
of one source it is the one that has a component, and it stays the home.

Every doubt leaves Ardoq as it is. A record whose source was not read whole
counts as still there. Without a settled model nothing is newly folded, and what
was folded stays so while its home is there. A home its source no longer holds
keeps its place for the days a missing component is given before it is deleted,
so an outage at one source moves nothing; only another record of that same source
takes the place at once, as a machine does that replaced one. A record that holds
others in its source's tree is not folded, because they would be left without a
place. One that has a component is not folded before its home has one too, and a
home gives way to a better one only once that one has its component.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import AbstractSet, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.catalog_identity import GC_STALE_DAYS_LIMIT

# A record: its source and its ID in that source's tree.
RecordKey = Tuple[str, str]

# Runs a record waits for the model to settle it before it is pushed alone.
MAX_RUNS_WAITING = 3


@dataclass(frozen=True)
class SettledRecord:
    """A record as the model settled it, with the entity it is."""

    key: RecordKey
    entity_id: str


@dataclass(frozen=True)
class Home:
    """The record whose component stands for an entity. ``missing_since`` is when
    a whole read of its source first lacked it, None while it is there."""

    key: RecordKey
    missing_since: Optional[datetime] = None


@dataclass(frozen=True)
class FoldState:
    """What the sync state keeps from one run to the next: the home of each
    entity of more than one record, the home each folded record stands behind,
    and how many runs a record has waited."""

    homes: Mapping[str, Home] = field(default_factory=dict[str, Home])
    folded: Mapping[RecordKey, RecordKey] = field(default_factory=dict[RecordKey, RecordKey])
    waiting: Mapping[RecordKey, int] = field(default_factory=dict[RecordKey, int])


@dataclass(frozen=True)
class RunRecords:
    """What the run read of the folding sources. ``order`` names those sources,
    the one that gives a home first. ``kinds`` holds the resource type of each
    record that was read, and ``whole`` the sources whose read lacks nothing: a
    record of any other may be there though it was not read. ``holders`` are the
    records that hold others, and ``in_ardoq`` those that have a component, never
    one that was only to get it: a push may have failed. Of a
    source in ``unrecorded`` nothing says what was pushed: each of its records may
    have one, and none is known to."""

    order: Sequence[str]
    kinds: Mapping[RecordKey, str]
    whole: AbstractSet[str]
    in_ardoq: AbstractSet[RecordKey]
    now: datetime
    holders: AbstractSet[RecordKey] = frozenset()
    unrecorded: AbstractSet[str] = frozenset()


@dataclass(frozen=True)
class FoldPlan:
    """The run's decision. A record in none of ``folded`` and ``waiting`` is
    pushed as its own component. ``moved`` gives, by entity, the home it had
    and the one it has now; ``overdue`` the records pushed because the model
    did not settle them in time; ``apart`` those that have a home and are pushed
    all the same, because they hold others or because the home has no component
    yet and they have, or no record of the thing has."""

    state: FoldState
    moved: Mapping[str, Tuple[RecordKey, RecordKey]] = field(
        default_factory=dict[str, Tuple[RecordKey, RecordKey]]
    )
    overdue: Tuple[RecordKey, ...] = ()
    apart: Tuple[RecordKey, ...] = ()

    @classmethod
    def nothing(cls) -> "FoldPlan":
        """The plan of a run in which every record is its own component."""
        return cls(FoldState())

    @property
    def folded(self) -> Mapping[RecordKey, RecordKey]:
        return self.state.folded

    @property
    def waiting(self) -> Mapping[RecordKey, int]:
        return self.state.waiting


def plan_folds(
    settled: Optional[Sequence[SettledRecord]], run: RunRecords, before: FoldState
) -> FoldPlan:
    """The plan for one run. ``settled`` is None when the model could not be
    read, was not whole or was too old."""
    if settled is None:
        return _without_the_model(run, before)
    return _with_the_model(settled, run, before)


def _without_the_model(run: RunRecords, before: FoldState) -> FoldPlan:
    homes = {entity: _aged(home, run) for entity, home in before.homes.items()}
    folded = _still_folded(before, homes, run)
    # One whose home is gone was settled once: it is pushed again, and does not wait.
    waiting, overdue = _unsettled(run, before, folded, set(before.folded))
    return FoldPlan(FoldState(homes, folded, waiting), overdue=overdue)


def _with_the_model(
    settled: Sequence[SettledRecord], run: RunRecords, before: FoldState
) -> FoldPlan:
    entity_of = {record.key: record.entity_id for record in settled}
    known = {*run.in_ardoq, *before.folded, *(home.key for home in before.homes.values())}
    members: Dict[str, List[RecordKey]] = {}
    for record in settled:
        if record.key[0] in run.order and _is_held(record.key, run, known):
            members.setdefault(record.entity_id, []).append(record.key)
    homes: Dict[str, Home] = {}
    folded: Dict[RecordKey, RecordKey] = {}
    moved: Dict[str, Tuple[RecordKey, RecordKey]] = {}
    apart: List[RecordKey] = []
    for entity, keys in sorted(members.items()):
        held = before.homes.get(entity)
        coming: Optional[RecordKey] = None
        home = Home(min(keys, key=lambda key: _rank(key, run)))
        if held is not None and held.key != home.key:
            if _keeps_its_place(entity, held, home, entity_of, run):
                home = _aged(held, run)
            elif held.key in keys and _has_component(held.key, run):
                if _has_component(home.key, run):
                    moved[entity] = (held.key, home.key)
                else:
                    # It is pushed first, and stands for the others from the next run.
                    coming, home = home.key, Home(held.key)
            else:
                moved[entity] = (held.key, home.key)
        others = [key for key in keys if key != home.key]
        # A home whose push failed gives the thing no component: from the next run
        # its records are pushed until one of them has one.
        first = held is None or held.key != home.key
        shown = first or any(key in run.in_ardoq for key in others)
        behind = [
            key
            for key in others
            if key not in run.holders
            and key != coming
            and (
                _has_component(home.key, run)
                or (shown and key not in run.in_ardoq)
                or (home.key[0] in run.unrecorded and before.folded.get(key) == home.key)
            )
        ]
        apart.extend(key for key in others if key not in behind)
        if behind or held is not None:
            homes[entity] = home
        folded.update((key, home.key) for key in behind)
    waiting, overdue = _unsettled(run, before, folded, {*entity_of, *before.folded})
    return FoldPlan(FoldState(homes, folded, waiting), moved, overdue, tuple(sorted(apart)))


def _may_be_there(key: RecordKey, run: RunRecords) -> bool:
    """Whether the source holds the record, or was not read well enough to say."""
    return key in run.kinds or key[0] not in run.whole


def _is_held(key: RecordKey, run: RunRecords, known: AbstractSet[RecordKey]) -> bool:
    """Whether its source holds the record: it was read, or an earlier run knew it
    and its source was not read well enough to say it is gone."""
    return key in run.kinds or (key in known and key[0] not in run.whole)


def _has_component(key: RecordKey, run: RunRecords) -> bool:
    """Whether Ardoq is known to hold a component of the record."""
    return key in run.in_ardoq and key[0] not in run.unrecorded


def _rank(key: RecordKey, run: RunRecords) -> Tuple[int, bool, str]:
    return (run.order.index(key[0]), key not in run.in_ardoq, key[1])


def _aged(home: Home, run: RunRecords) -> Home:
    if _may_be_there(home.key, run):
        return Home(home.key)
    return Home(home.key, home.missing_since or run.now)


def _stands(home: Home, run: RunRecords) -> bool:
    since = home.missing_since
    return since is None or (run.now - since).days < GC_STALE_DAYS_LIMIT


def _keeps_its_place(
    entity: str,
    held: Home,
    other: Home,
    entity_of: Mapping[RecordKey, str],
    run: RunRecords,
) -> bool:
    """Whether the home an entity had stands before ``other``: not one of a source
    that comes after it, one the model says is another thing, one its source no
    longer holds while it holds ``other``, or one that has been missing for the
    days of grace."""
    if held.key[0] not in run.order:
        return False
    if run.order.index(held.key[0]) > run.order.index(other.key[0]):
        return False
    if entity_of.get(held.key, entity) != entity:
        return False
    if held.key[0] == other.key[0] and not _may_be_there(held.key, run):
        return False
    return _stands(_aged(held, run), run)


def _still_folded(
    before: FoldState, homes: Mapping[str, Home], run: RunRecords
) -> Dict[RecordKey, RecordKey]:
    standing = {
        home.key
        for home in homes.values()
        if _stands(home, run) and (home.key in run.in_ardoq or home.key[0] in run.unrecorded)
    }
    return {
        key: home
        for key, home in before.folded.items()
        if key[0] in run.order
        and home in standing
        and key not in run.holders
        and _may_be_there(key, run)
    }


def _unsettled(
    run: RunRecords,
    before: FoldState,
    folded: Mapping[RecordKey, RecordKey],
    known: Set[RecordKey],
) -> Tuple[Dict[RecordKey, int], Tuple[RecordKey, ...]]:
    """The records that wait, with the runs each has waited, and those that have
    waited too long. One waits only where it is new and of a kind its source has
    a folded record of: any other would be pushed as its own component whatever
    the model says of it."""
    folding = {(key[0], run.kinds[key]) for key in folded if key in run.kinds}
    waiting: Dict[RecordKey, int] = {}
    overdue: List[RecordKey] = []
    for key, kind in sorted(run.kinds.items()):
        if (key[0], kind) not in folding or key in known:
            continue
        if key in run.in_ardoq or key in run.holders:
            continue
        runs = before.waiting.get(key, 0) + 1
        if runs > MAX_RUNS_WAITING:
            overdue.append(key)
        else:
            waiting[key] = runs
    return waiting, tuple(overdue)
