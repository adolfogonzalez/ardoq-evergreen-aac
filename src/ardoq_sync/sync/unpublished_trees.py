"""The deletion breaker of a tree where nothing is published (ADR 0072).

Where a run pushes to Ardoq, the aligner compares a source's tree with the
components the source owns there, and holds the source back when more than a
fifth of them went missing at once: the read may be partial, so Bronze and the
canonical model keep what they had. A run with no publishing target has no
Ardoq to compare with. It compares with the sync's own record instead, the
Bronze copy the last run that was not held back left of the same tree, and
holds the source back by the same share.

Two questions are asked of that copy, and they are not one. What the breaker
counts is what this run could have read: every record the copy holds that was
not found gone, of a kind the source could list this run. What the source
holds is more: a record of a kind the source could not list this run is held
too, as a component of that kind is spared in Ardoq. So a source that returns
no tree holds nothing only when the copy holds no record at all that was not
found gone, save what an operator accepted as gone. Passing the breaker never
says that.

What the breaker holds back it names in the sync state where the aligner names
its own (``aligner_withheld``), by node ID, so the operator's answer is the
same one: the ``accept_orphans`` operation moves the IDs to the marks of the
source, the next run no longer counts them, the copy is written without them,
and the marks go.

A copy that cannot be read, or that is not a list of records, says nothing of
what the source held: the source is held back, the event is audited, and the
state names it beside the breaker's own with ``copy: unreadable``. The same
operation is the operator's answer: it sets the copy aside under another
name, so that the next read of the source is taken as its first.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Collection, Dict, FrozenSet, List, Optional, Protocol, Sequence, Set

from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.models import ResourceNode, is_found_gone
from ardoq_sync.sync.aligner import WITHHELD_STATE_KEY
from ardoq_sync.sync.lifecycle import GC_SAFETY_THRESHOLD_PERCENT
from ardoq_sync.sync.manager_handoff import SyncRunState
from ardoq_sync.sync.unread_kinds import folds_case
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

# What an entry of that record says of a copy that could not be read.
COPY_FIELD = "copy"
COPY_UNREADABLE = "unreadable"


class _SetsCopiesAside(Protocol):
    def set_source_raw_aside(self, source_name: str) -> Optional[str]: ...


@dataclass(frozen=True)
class _LastCopy:
    """What the last Bronze copy of a tree says the source held."""

    # How many records it holds that were not found gone and that no operator
    # accepted as gone: what the source holds, read this run or not.
    held: int
    # Of those, the IDs of the ones of a kind this run could list: what a read
    # of this run lacks is counted against these.
    counted: FrozenSet[str]


class _Unreadable(Exception):
    """The last copy does not say what the source held."""


def _judged(
    records: Sequence[object], unread: Collection[str], fold: bool, accepted: Collection[str]
) -> _LastCopy:
    held = 0
    counted: Set[str] = set()
    for record in records:
        if not is_json_object(record):
            raise _Unreadable("it holds something that is no record")
        if is_found_gone(record):
            continue
        named: object = record.get("id")
        if not isinstance(named, str) or not named:
            # Nothing could name it as missing or accept it as gone, so the
            # source would be held back with no way to release it.
            raise _Unreadable("it holds a record with no id")
        if named in accepted:
            continue
        held += 1
        kind = str(record.get("resource_type") or "")
        if (kind.casefold() if fold else kind) not in unread:
            counted.add(named)
    return _LastCopy(held, frozenset(counted))


class UnpublishedTrees:
    """Judges each tree of a run with no publishing target against the last
    Bronze copy of it."""

    def __init__(self, state: SyncRunState) -> None:
        self._state = state

    def holds_back(
        self,
        connector: SourceConnector,
        nodes: Sequence[ResourceNode],
        unread: Collection[str],
        now: datetime,
    ) -> bool:
        """Whether more than the breaker's share of what the last copy of this
        source's tree held, of the kinds the source could list this run, is
        missing from ``nodes``; logged, audited and recorded for the operator
        when it is. ``unread`` are the kinds the source could not list this
        run. A copy that cannot be read holds the source back too: nothing
        says what it had."""
        copy = self._last_copy(connector, unread, now)
        return copy is None or self._trips(connector, copy, nodes, now)

    def empty_read_is_whole(
        self, connector: SourceConnector, unread: Collection[str], now: datetime
    ) -> bool:
        """Whether a source that returned no tree holds nothing: the last copy
        of its tree holds no record that was not found gone, save what an
        operator accepted as gone. A record of a kind the source could not
        list this run, or one the copy says was not read, is held, so the
        read is not whole. Where the copy holds records this run could have
        read, the breaker trips and names them. A copy that cannot be read
        says nothing, and the read is not whole."""
        copy = self._last_copy(connector, unread, now)
        if copy is None or self._trips(connector, copy, (), now):
            return False
        return copy.held == 0

    def copy_written(self, connector: SourceConnector) -> None:
        """The Bronze copy of this run now stands for the source's tree: it
        holds none of what was accepted as gone, so those marks have done
        their work."""
        if self._state.orphan_marks is not None:
            self._state.orphan_marks.pop(self._key(connector), None)

    @staticmethod
    def _key(connector: SourceConnector) -> str:
        return f"{connector.get_ardoq_workspace_id()}|{connector.source_name}"

    def _last_copy(
        self, connector: SourceConnector, unread: Collection[str], now: datetime
    ) -> Optional[_LastCopy]:
        """The last copy of ``connector``'s tree as judged for this run: one
        that holds nothing where there is none yet, and None, said and
        recorded, where there is one that cannot be used."""
        source = connector.source_name
        name = f"{source}_tree"
        fold = folds_case(connector)
        kinds = {kind.casefold() if fold else kind for kind in unread}
        try:
            previous: object = self._state.store.read_source_raw(name)
            if previous is None and self._state.store.holds_source_raw(name):
                raise _Unreadable("it is not a list of records")
            records: List[Any] = list(previous) if isinstance(previous, list) else []
            return _judged(records, kinds, fold, self._marks(self._key(connector)))
        except Exception as e:
            self._state.log.error(
                "[%s] The last Bronze copy cannot be used, so what this read lacks cannot be "
                "counted; Bronze and the canonical model keep what they had until the copy "
                "is put back or the accept_orphans operation sets it aside: %s",
                source,
                sanitize_for_log(e),
            )
            self._state.audit.log(
                "tree.last_copy.unreadable", source=source, error=type(e).__name__
            )
            self._state.withheld[self._key(connector)] = {
                "names": [],
                "at": now.isoformat(),
                COPY_FIELD: COPY_UNREADABLE,
            }
            return None

    def _trips(
        self,
        connector: SourceConnector,
        copy: _LastCopy,
        nodes: Sequence[ResourceNode],
        now: datetime,
    ) -> bool:
        source = connector.source_name
        key = self._key(connector)
        missing = copy.counted - {node.id for node in nodes}
        if copy.counted and len(missing) / len(copy.counted) > GC_SAFETY_THRESHOLD_PERCENT:
            self._state.log.error(
                "[%s] %d of %d resources of the last read went missing in one run; Bronze "
                "and the canonical model keep what they had until the removal is accepted.",
                source,
                len(missing),
                len(copy.counted),
            )
            self._state.audit.log(
                "tree.deletion_breaker.tripped",
                source=source,
                previously_active=len(copy.counted),
                newly_missing=len(missing),
                threshold=GC_SAFETY_THRESHOLD_PERCENT,
            )
            self._state.withheld[key] = {"names": sorted(missing), "at": now.isoformat()}
            return True
        self._state.withheld.pop(key, None)
        return False

    def _marks(self, key: str) -> Dict[str, str]:
        """The IDs an operator accepted as gone from this tree, which the
        breaker no longer counts."""
        marks = self._state.orphan_marks
        held: object = marks.get(key) if marks is not None else None
        return dict(held) if is_json_object(held) else {}


def set_unreadable_copy_aside(
    state: Dict[str, Any], store: _SetsCopiesAside, workspace_id: str, source: str
) -> bool:
    """The operator's answer to a last copy that cannot be read: where the
    sync state says so of ``source`` in ``workspace_id``, the copy is set
    aside under another name and the entry is removed, so the next read is
    taken as the source's first. False where the state says no such thing of
    it; the state is the caller's to save."""
    withheld: object = state.get(WITHHELD_STATE_KEY)
    key = f"{workspace_id}|{source}"
    if not is_json_object(withheld):
        return False
    entry: object = withheld.get(key)
    if not is_json_object(entry) or entry.get(COPY_FIELD) != COPY_UNREADABLE:
        return False
    store.set_source_raw_aside(f"{source}_tree")
    withheld.pop(key, None)
    return True
