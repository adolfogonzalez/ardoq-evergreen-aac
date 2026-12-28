"""What the sync state keeps of the merged records from one run to the next
(ADR 0086): the home of each merged entity, the records that stand behind one,
those that wait, what a home was given of other sources once it stood in Ardoq,
the names under which duplicates may still be there, and the sets of links made
for a home.

A state is text from a file. An entry that is not of the form written here is
left out: the record it named is then judged as one never folded, which adds a
component and removes none. Whether the names of the duplicates could be read is
told apart (``readable``), because a duplicate that is not known as one is an
orphan like any other.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Tuple, Union

from ardoq_sync.sync.fold_plan import FoldState, Home, RecordKey
from ardoq_sync.sync.tree_references import merged_description
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.timeutils import parse_iso_utc

MERGED_STATE_KEY = "merged_records"


class MovedSet(NamedTuple):
    """Links of one type from one workspace to another, made for homes in place of
    what the source ``stated_by`` said of records behind them: in its own tree
    (``in_tree``), or as a link between trees. ``text`` is what such a reference
    says it is."""

    source_workspace: str
    target_workspace: str
    reference_type: int
    text: str
    stated_by: str
    in_tree: bool

    @property
    def description(self) -> str:
        return merged_description(self.text, self.stated_by)


class Given(NamedTuple):
    """A component that was pushed as the home of others: its workspace and source,
    its name there, and the Ardoq fields it was given of their records, each with
    the runs that emptied it since it is given no more."""

    place: str
    name: str
    fields: Dict[str, int]


@dataclass
class MergedMemory:
    folds: FoldState = field(default_factory=FoldState)
    # By home, its component and what that was given. Only a push that stood adds one.
    given: Dict[RecordKey, Given] = field(default_factory=dict[RecordKey, Given])
    # By "<workspace>|<source>", the names of components a home stands for now, each
    # with the ID of its record, empty when that is not known.
    duplicates: Dict[str, Dict[str, str]] = field(default_factory=dict[str, Dict[str, str]])
    moved: List[MovedSet] = field(default_factory=list[MovedSet])

    @property
    def empty(self) -> bool:
        folds = self.folds
        held = (folds.homes, folds.folded, folds.waiting, self.given, self.duplicates, self.moved)
        return not any(held)

    def kept(self) -> Optional[Dict[str, Any]]:
        """The memory as the state keeps it, or None when there is nothing."""
        if self.empty:
            return None
        entity_of = {home.key: entity for entity, home in self.folds.homes.items()}
        return {
            "homes": {
                entity: [*home.key, home.missing_since.isoformat() if home.missing_since else None]
                for entity, home in sorted(self.folds.homes.items())
            },
            "folded": _by_source({key: entity_of[to] for key, to in self.folds.folded.items()}),
            "waiting": _by_source(self.folds.waiting),
            "given": _by_source(
                {key: [at.place, at.name, dict(at.fields)] for key, at in self.given.items()}
            ),
            "duplicates": {
                place: dict(sorted(names.items()))
                for place, names in sorted(self.duplicates.items())
            },
            "moved": [list(entry) for entry in sorted(self.moved)],
        }


def memory_of(held: object) -> MergedMemory:
    """The memory the state holds, less what is not in the form above."""
    if not is_json_object(held):
        return MergedMemory()
    homes = {entity: home for entity, entry in _items(held.get("homes")) if (home := _home(entry))}
    folded = {
        key: homes[entity].key
        for key, entity in _records(held.get("folded"))
        if isinstance(entity, str) and entity in homes
    }
    waiting = _runs(held.get("waiting"))
    given = {
        key: made
        for key, entry in _records(held.get("given"))
        if (made := _given(entry)) is not None
    }
    duplicates = {
        place: names
        for place, entry in _items(held.get("duplicates"))
        if (names := {name: record for name, record in _items(entry) if isinstance(record, str)})
    }
    entries: object = held.get("moved")
    moved = [
        found
        for entry in (entries if is_json_array(entries) else ())
        if (found := _moved(entry)) is not None
    ]
    return MergedMemory(FoldState(homes, folded, waiting), given, duplicates, moved)


def readable(held: object) -> bool:
    """Whether the state's part says which components a home stands for: that it has
    no such part says there is none."""
    if held is None:
        return True
    if not is_json_object(held):
        return False
    places: object = held.get("duplicates")
    return is_json_object(places) and all(
        is_json_object(names) and all(isinstance(record, str) for record in names.values())
        for names in places.values()
    )


def _by_source(
    records: Mapping[RecordKey, Union[str, int, List[object]]],
) -> Dict[str, Dict[str, object]]:
    kept: Dict[str, Dict[str, object]] = {}
    for (source, record), value in sorted(records.items(), key=lambda item: item[0]):
        kept.setdefault(source, {})[record] = value
    return kept


def _items(held: object) -> List[Tuple[str, object]]:
    return list(held.items()) if is_json_object(held) else []


def _records(held: object) -> List[Tuple[RecordKey, object]]:
    return [
        ((source, record), value)
        for source, records in _items(held)
        for record, value in _items(records)
    ]


def _runs(held: object) -> Dict[RecordKey, int]:
    return {
        key: runs
        for key, runs in _records(held)
        if isinstance(runs, int) and not isinstance(runs, bool) and runs > 0
    }


def _given(entry: object) -> Optional[Given]:
    if not is_json_array(entry) or len(entry) != 3:
        return None
    place, name, fields = entry
    if not isinstance(place, str) or not isinstance(name, str):
        return None
    return Given(
        place,
        name,
        {
            shown: runs
            for shown, runs in _items(fields)
            if isinstance(runs, int) and not isinstance(runs, bool)
        },
    )


def _home(entry: object) -> Optional[Home]:
    if not is_json_array(entry) or len(entry) != 3:
        return None
    source, record, since = entry
    if not isinstance(source, str) or not isinstance(record, str):
        return None
    if since is None:
        return Home((source, record))
    missing = parse_iso_utc(since) if isinstance(since, str) else None
    return Home((source, record), missing) if missing else None


def _moved(entry: object) -> Optional[MovedSet]:
    if not is_json_array(entry) or len(entry) != 6:
        return None
    source, target, reference_type, text, stated_by, in_tree = entry
    if (
        isinstance(source, str)
        and isinstance(target, str)
        and isinstance(reference_type, int)
        and not isinstance(reference_type, bool)
        and isinstance(text, str)
        and isinstance(stated_by, str)
        and isinstance(in_tree, bool)
    ):
        return MovedSet(source, target, reference_type, text, stated_by, in_tree)
    return None
