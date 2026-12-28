"""Keeps a component whose name changed because a namesake came or went
(ADR 0069).

Ardoq finds the component an upsert addresses by its name, so nodes of one
tree that share a name are told apart before a push: ``<name> (<parent>)``,
and a digest of the node's ID where that is not enough
(``models.qualify_duplicate_names``). A node whose name a component of another
source, or one made by hand, holds is pushed as ``<name> (<source>)``. Each of
these depends on what else there is: the day a second ``Payments`` is read,
the first is pushed as ``Payments (Retail)``, and the day it leaves, as
``Payments`` again. Pushed by name alone, each change made a new component
and left the old one, with its references, its history and what people added
to it, to age out as an orphan.

So the run keeps, for each source's tree, what the last push named its nodes,
and before the next push hands the rename in place of ``cut_name_rename`` the
name each node had then. That rename does the rest: by the component's own
``_id``, masked where the environment is, never by a delete.

**Where.** In the environment the run reads and in the primary, the two a
run cannot go on without: a failure of either stops the run, so neither is
ever a run behind the record. Every other environment is pushed by name, as
it was before this record was kept: the node makes a new component there and
the one under the earlier name ages out as an orphan
(``cut_name_rename.without_namesake_names``).

**What is kept**, in the sync state under ``pushed_names``, by workspace and
source:

- ``seen``: for every node of the pushed tree, twelve digits of a digest of
  its ID and of the name its source gave it. No name and no ID can be read
  from it. It says that this node was pushed, and under that source name.
- ``names``: by node ID, the name a node was pushed under, for the nodes
  pushed under another name than their source gave them. In most trees
  there is none.
- ``places``: the places of the environments the record was written for
  (``ArdoqClient.place``): the one the run read, then the primary where
  that is another.
- ``renaming``: by place, and by the ``_id`` of a component there, what a
  rename was begun for (``cut_name_rename.RenameJournal``): the ID of the
  node, two marks (``held_mark``) of the name the component had and of the
  one the rename gives it, as that environment holds them, the node's mark
  for ``seen``, and the name the node is pushed under. Written before the
  rename is sent, and taken away by the push that succeeds after it, or by
  the next run. In most runs there is none. With each, the name the
  record gave the node then (``was``).
- ``renamed_from``: by node ID, the name the last push that ended gave a
  node for which a run that did not end wrote a rename down. Every
  environment that is pushed by name still holds the node under it, and no
  run has marked it yet as a name to age out (``PushedNames.renamed_from``).
  Taken away by the push that succeeds. In most runs there is none.

**When a component is renamed.** Only when the node is in ``seen`` with the
name its source gives it now: it was pushed, and its own name did not change.
What it was pushed under is then in ``names``, or is its source name. Where
that differs from the name it is pushed under now, the component is renamed.
A node the source itself renamed is not in ``seen`` under its new name, and
is pushed as a renamed resource always was. So is a node no push has seen.

**A record that is not read.** A record says what two environments hold.
Where the run reads another environment, or has another primary, than the
record was written for (the masking switch was turned, or the environments
were set up anew), the record says nothing of them: it is dropped whole,
said once by a warning and an audit event, and the run renames nothing in
place, as the first run of a tree. Its push writes the record anew for the
places it has, and the run after renames in place again. So is a record
that is not, in every part, in the form above: nothing is raised for it.

**A run that was stopped.** Where ``renaming`` holds anything, the next
run first makes the record what the environment it reads holds (``found``,
``settle``), before anything is made of the tree. A component of the
source that stands under the name its entry's rename gave it was renamed:
the record takes the node's name from the entry, as the write the stopped
run did not reach would have. One that stands under the name it had was
not: the record stays. Where the two environments are two, the primary is
renamed first, so a run stopped between them leaves a rename the primary
made and the other did not: it is made there now (``unfinished``), and the
two hold the node alike again. An entry whose component is no more, is
another source's, or stands under any other name is let go. The settled
record is written ahead and the entries taken away, and every step after
reads a record that is true of Ardoq, as after a run that was not stopped.
The names the entries say their nodes had are kept (``renamed_from``): the
stopped run marked none of them, and an environment pushed by name would
hold a component under one for good.

**When the record changes.** After a push that succeeded, to what was
pushed. After a rename that succeeded, for the renamed nodes alone, and
that at once in the saved state too (``save_record_ahead``): a run that
stops before its end has then left what it renamed where the next run reads
it. Before a rename, for ``renaming`` alone. Before anything else, where a
stopped run left ``renaming``, to what Ardoq holds. Never otherwise: a run
that fails leaves the record of the last push that succeeded, and the next
run plans from it. A read that could not list all of a source keeps
what the record says of the nodes it lacks.

**A rename that is not made.** Where the environment the run reads leaves a
component under the name the last push gave it (another holds the name it
would take, or two hold the one it has), the node is pushed under that
earlier name once more (``PushedNames.held_back``): it stays on its own
component, the record keeps the earlier name, and the run after the one
that finds the way clear renames it.

**How large it may grow.** Twelve bytes for each node, and for each node
pushed under another name than its source gave it, its ID and that name.
A record over ``MAX_RECORD_BYTES``, or one that would take the records of
all the trees over ``MAX_RECORDS_BYTES``, is not kept: first without what it
says of the nodes a read lacked, then not at all. A tree without a record is
pushed as one no push has seen, so a namesake that comes or goes then makes
a new component, as before there was a record.

A node no record has seen may still hold a name an earlier release told
apart by a digest cut inside a word (``models.digest_cut_inside_a_word``): the
tree is then named once more as that release named it, as
``cut_name_rename.former_pushed_names`` does for a connector's former names.
"""

import dataclasses
import hashlib
import re
import threading
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    FrozenSet,
    Mapping,
    NamedTuple,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    TypeGuard,
)

from ardoq_sync.models import NAME_DIGEST_HEX, ResourceNode, with_digest
from ardoq_sync.sync.calm_identity import Rename
from ardoq_sync.sync.cut_name_rename import (
    LAST_PUSHED_NAME_FIELD,
    former_field,
    former_name,
    former_pushed_names,
    held_mark,
)
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_array, is_json_object

# State key for what the last push named each source's nodes, per
# "<workspace>|<source>".
PUSHED_NAMES_STATE_KEY = "pushed_names"
SEEN_KEY = "seen"
NAMES_KEY = "names"
RENAMING_KEY = "renaming"
PLACES_KEY = "places"
RENAMED_FROM_KEY = "renamed_from"
# How many hex digits say that a node was pushed under a source name. Two
# namesakes are told apart by them, never a whole estate, so they need not
# be many.
SEEN_HEX = 12
# The most one tree's record may weigh, and the records of all the trees
# together: the sync state is one file with a limit of its own
# (``store.state_file.MAX_STATE_FILE_BYTES``), and holds more than these.
MAX_RECORD_BYTES = 8 * 1024 * 1024
MAX_RECORDS_BYTES = 24 * 1024 * 1024
# What ``models.with_digest`` ends a name with.
_DIGEST_END = re.compile(rf"\[[0-9a-f]{{{NAME_DIGEST_HEX}}}\]$")
# One writer of the saved state at a time, of those that write a record ahead.
_AHEAD_LOCK = threading.Lock()

# Writes a tree's record where the next run reads it; whether it could.
WriteAhead = Callable[[str, Optional[Dict[str, Any]]], bool]


class StateStore(Protocol):
    """What writing a record ahead needs of the store of the sync state."""

    def load_state(self) -> Dict[str, Any]: ...

    def save_state(self, state: Dict[str, Any]) -> None: ...


def seen_mark(node_id: str, source_name: str) -> str:
    """What the record keeps of a node pushed under ``source_name``: digits
    of a digest of both, the ID's length first so that no two pairs read
    alike."""
    text = f"{len(node_id)}:{node_id}{source_name}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:SEEN_HEX]


def _marks(held: str) -> Set[str]:
    """The marks of a kept ``seen``."""
    return {held[start : start + SEEN_HEX] for start in range(0, len(held), SEEN_HEX)}


# In an entry of ``renaming``: the node; the marks of the names its component
# had and is given, in that order; and what the record keeps of the node once
# the rename is made, its mark in ``seen`` and the name it is pushed under.
ENTRY_NODE_KEY = "node"
ENTRY_GIVEN_KEY = "given"
ENTRY_SEEN_KEY = "seen"
ENTRY_NAME_KEY = "name"
ENTRY_WAS_KEY = "was"
_ENTRY_KEYS = frozenset(
    (ENTRY_NODE_KEY, ENTRY_GIVEN_KEY, ENTRY_SEEN_KEY, ENTRY_NAME_KEY, ENTRY_WAS_KEY)
)
_RECORD_KEYS = frozenset((SEEN_KEY, NAMES_KEY, RENAMING_KEY, PLACES_KEY, RENAMED_FROM_KEY))
# Why a record the state held was not read: it is not in the form this
# release writes, or was written for other environments than the run's.
DROPPED_FOR_FORM = "form"
DROPPED_FOR_PLACES = "places"


class _Entry(NamedTuple):
    """One rename written down."""

    node: str
    had: str
    given: str
    seen: str
    name: str
    was: str

    def kept(self) -> Dict[str, Any]:
        """The entry as the state keeps it."""
        return {
            ENTRY_NODE_KEY: self.node,
            ENTRY_GIVEN_KEY: [self.had, self.given],
            ENTRY_SEEN_KEY: self.seen,
            ENTRY_NAME_KEY: self.name,
            ENTRY_WAS_KEY: self.was,
        }


def _text(held: object) -> bool:
    return isinstance(held, str) and bool(held)


def _entry(held: object) -> Optional[_Entry]:
    """One kept entry; None for what is not one in every part."""
    if not is_json_object(held) or held.keys() != _ENTRY_KEYS:
        return None
    node, marks, seen, name, was = (
        held[ENTRY_NODE_KEY],
        held[ENTRY_GIVEN_KEY],
        held[ENTRY_SEEN_KEY],
        held[ENTRY_NAME_KEY],
        held[ENTRY_WAS_KEY],
    )
    if not is_json_array(marks) or len(marks) != 2:
        return None
    if not all(_text(part) for part in (node, seen, name, was, *marks)) or len(seen) != SEEN_HEX:
        return None
    return _Entry(node, str(marks[0]), str(marks[1]), seen, name, was)


def _journal(held: object) -> Optional[Dict[str, Dict[str, _Entry]]]:
    """A kept ``renaming``: by environment, the entry of each component;
    None where any part of it is not what this release writes."""
    if not is_json_object(held):
        return None
    found: Dict[str, Dict[str, _Entry]] = {}
    for environment, moves in held.items():
        if not is_json_object(moves) or not moves:
            return None
        entries = {component: _entry(entry) for component, entry in moves.items()}
        if any(entry is None for entry in entries.values()):
            return None
        found[environment] = {c: entry for c, entry in entries.items() if entry is not None}
    return found


def _is_record(held: object) -> TypeGuard[Dict[str, Any]]:
    """Whether ``held`` is a record in the form this release writes: its
    keys and no other, each part whole."""
    if not is_json_object(held) or not set(held) <= _RECORD_KEYS:
        return False
    seen: object = held.get(SEEN_KEY, "")
    names: object = held.get(NAMES_KEY, {})
    places: object = held.get(PLACES_KEY, [])
    renamed_from: object = held.get(RENAMED_FROM_KEY, {})
    return (
        isinstance(seen, str)
        and len(seen) % SEEN_HEX == 0
        and is_json_object(names)
        and all(_text(name) for name in names.values())
        and is_json_object(renamed_from)
        and all(_text(name) for name in renamed_from.values())
        and is_json_array(places)
        and all(_text(place) for place in places)
        and _journal(held.get(RENAMING_KEY, {})) is not None
    )


def _read(held: object, places: Sequence[str]) -> Tuple[Mapping[str, Any], Optional[str]]:
    """The record ``held`` where it is one, written for ``places``; else
    none, and why it was dropped where the state held something. Of a
    record written for other places, the names its nodes were renamed from
    are still read: whatever the run reads now, an environment pushed by
    name may hold a component under one."""
    if held is None:
        return {}, None
    if not _is_record(held):
        return {}, DROPPED_FOR_FORM
    if list(held.get(PLACES_KEY, [])) != list(places):
        return {RENAMED_FROM_KEY: _renamed_from(held)}, DROPPED_FOR_PLACES
    if not set(held.get(RENAMING_KEY, {})) <= set(places):
        # Renames written down for a place the record is not of: no run of
        # this release writes that.
        return {}, DROPPED_FOR_FORM
    return held, None


def _renamed_from(record: Mapping[str, Any]) -> Dict[str, str]:
    """By node, the name the last push that ended gave it, for each node a
    rename is written down for in ``record`` or was in a run before: the
    earliest said, which is the one the push gave."""
    names: Dict[str, str] = dict(record.get(RENAMED_FROM_KEY, {}))
    # A node written down in two places was given one name by that push.
    for moves in (_journal(record.get(RENAMING_KEY, {})) or {}).values():
        for entry in moves.values():
            names.setdefault(entry.node, entry.was)
    return names


def _text_weight(text: str) -> int:
    """About the bytes ``text`` takes in the saved state, where what is not
    ASCII is written as an escape of six."""
    return len(text) if text.isascii() else len(text) + 5 * sum(1 for c in text if c > "\x7f")


def record_weight(record: object) -> int:
    """About the bytes ``record`` takes in the saved state; nothing for what
    is no record."""
    if not _is_record(record):
        return 0
    weight = len(record.get(SEEN_KEY, ""))
    for part in (NAMES_KEY, RENAMED_FROM_KEY):
        for node, name in record.get(part, {}).items():
            weight += _text_weight(node) + _text_weight(name) + 8
    weight += 16 if record.get(RENAMED_FROM_KEY) else 0
    for place in record.get(PLACES_KEY, []):
        weight += _text_weight(place) + 16
    for place, moves in (_journal(record.get(RENAMING_KEY, {})) or {}).items():
        weight += _text_weight(place) + 24
        for component, entry in moves.items():
            names = _text_weight(entry.name) + _text_weight(entry.was)
            weight += len(component) + _text_weight(entry.node) + names + 108
    return weight


def last_pushed_names(record: object, nodes: Sequence[ResourceNode]) -> Dict[str, str]:
    """By node ID, the name the last push gave each of ``nodes`` that it made or
    kept a component for, as ``record``, their tree's, says. Without a record
    any node may have been pushed, under the name it has."""
    if not is_json_object(record):
        return {node.id: node.name for node in nodes}
    names: object = record.get(NAMES_KEY)
    given = {**names} if is_json_object(names) else {}
    seen: object = record.get(SEEN_KEY)
    marks = _marks(seen) if isinstance(seen, str) else set[str]()
    found: Dict[str, str] = {}
    for node in nodes:
        name: object = given.get(node.id)
        if isinstance(name, str):
            found[node.id] = name
        elif seen_mark(node.id, node.name) in marks:
            found[node.id] = node.name
    return found


def kept_records(state: Mapping[str, Any]) -> Dict[str, Any]:
    """The records a saved ``state`` holds, by workspace and source."""
    held = state.get(PUSHED_NAMES_STATE_KEY)
    return dict(held) if is_json_object(held) else {}


def keep_records(state: Dict[str, Any], records: Mapping[str, Any]) -> None:
    """Puts the run's records in ``state``, and no key at all when no source
    has one."""
    if records:
        state[PUSHED_NAMES_STATE_KEY] = dict(records)
    else:
        state.pop(PUSHED_NAMES_STATE_KEY, None)


def forget_retired(records: Dict[str, Any], live: Collection[str]) -> int:
    """Drops the record of every workspace and source not in ``live``, those
    this run is set to read; how many went. A source that comes back is
    pushed as one no push has seen."""
    retired = [key for key in records if key not in live]
    for key in retired:
        del records[key]
    return len(retired)


def save_record_ahead(
    store: StateStore, known: Set[str], key: str, record: Optional[Dict[str, Any]]
) -> bool:
    """Writes ``record`` for ``key`` into the saved state as it stands, and
    nothing else of this run's; whether that was done. ``known`` are the keys
    the run read a record for, or wrote one for: a record of them that the
    saved state no longer holds was taken away while the run was going, by a
    restore of its workspace, and is not written back. Raises what the store
    raises."""
    with _AHEAD_LOCK:
        saved: object = store.load_state()
        if not is_json_object(saved):
            return False
        records = kept_records(saved)
        if key in known and key not in records:
            return False
        if record is None:
            if key not in records:
                return True
            del records[key]
        else:
            records[key] = record
        state = dict(saved)
        keep_records(state, records)
        store.save_state(state)
        if record is not None:
            known.add(key)
        return True


def drop_taken_away(records: Dict[str, Any], known: Collection[str], on_disk: object) -> int:
    """Drops from ``records``, a run's about to be saved, each of ``known``
    (``save_record_ahead``) that ``on_disk``, the saved state now, holds no
    more: a restore took it away while the run was going, and the run's save
    would put it back. How many went."""
    if not is_json_object(on_disk):
        return 0
    saved = kept_records(on_disk)
    taken = [key for key in records if key in known and key not in saved]
    for key in taken:
        del records[key]
    return len(taken)


def push_under_earlier_names(nodes: Sequence[ResourceNode], back: Mapping[str, str]) -> int:
    """Gives each of ``nodes`` that ``back`` names the name it holds there,
    the one its component kept (``PushedNames.held_back``), in place. A node
    that would be pushed under such a name beside it has no component of its
    own under it, and would be written onto that one: it is told apart by a
    digest of its ID instead. How many were."""
    if not back:
        return 0
    kept = set(back.values())
    apart = 0
    for node in nodes:
        if node.id in back:
            node.name = back[node.id]
        elif node.name in kept:
            node.name = with_digest(node.name, node.id)
            apart += 1
    return apart


class PushedNames:
    """What the last push named the nodes of one source's tree, and what this
    push names them. Made before the tree is told apart, from the record the
    state keeps (``held``) and the nodes as their source named them.

    ``places`` are the places of the environments the record is kept for:
    the one the run reads, and the primary where that is another. A record
    that was written for other places, or is not in the form this release
    writes, is not read: ``dropped`` says why, the run then renames nothing
    in place, as a first run, and its push writes the record anew.

    ``as_read`` gives, by node ID, the source name of a node whose connector
    told it apart from a namesake itself (``ReadReport.names_as_read``), and
    ``former`` the name an earlier release gave a node by cutting inside a
    word (``ReadReport.former_names``). ``write`` writes the record where the
    next run reads it, at once; without it the record is the caller's to
    save.

    It is the journal of the renames too (``cut_name_rename.RenameJournal``)."""

    def __init__(
        self,
        held: object,
        nodes: Sequence[ResourceNode],
        as_read: Optional[Mapping[str, str]] = None,
        former: Optional[Mapping[str, str]] = None,
        write: Optional[Callable[[Optional[Dict[str, Any]]], bool]] = None,
        source: Optional[str] = None,
        places: Sequence[str] = (),
    ) -> None:
        record, self.dropped = _read(held, places)
        self._places = list(places)
        self._seen = _marks(record.get(SEEN_KEY, ""))
        self._names: Dict[str, str] = dict(record.get(NAMES_KEY, {}))
        self._renaming = _journal(record.get(RENAMING_KEY, {})) or {}
        self._renamed_from: Dict[str, str] = dict(record.get(RENAMED_FROM_KEY, {}))
        self._source = source
        # The name each node is handed to the rename under.
        self._handed: Dict[str, str] = {}
        # By environment that said what it holds of the renames written
        # down, and by node: the component, its entry, and whether the
        # rename was made there.
        self._found: Dict[str, Dict[str, Tuple[str, _Entry, bool]]] = {}
        stated = as_read or {}
        self._source_names = {node.id: stated.get(node.id, node.name) for node in nodes}
        self._former = dict(former or {})
        self._last_pushed: FrozenSet[str] = frozenset()
        self._write = write
        self._lock = threading.Lock()
        # The environment the run reads: the first of the places.
        self._reader: Optional[str] = self._places[0] if self._places else None
        self._never_pushed = self._given_unpushed()
        # By environment that answered: the nodes its components are named
        # for, and those whose component keeps another name.
        self._settled: Dict[str, Tuple[Set[str], Set[str]]] = {}
        # How many nodes a read lacked were let go of for the record's weight,
        # and whether the record itself was.
        self.let_go = 0
        self.not_kept = False

    @property
    def last_pushed(self) -> FrozenSet[str]:
        """The nodes whose name in ``before`` is the one the last push gave."""
        return self._last_pushed

    @property
    def renamed_from(self) -> FrozenSet[str]:
        """The names the last push that ended gave the nodes a run that did
        not end wrote a rename down for. That run marked none of them, and
        an environment pushed by name holds a component under each still:
        one no node is pushed under now is to be marked, as a name renamed
        away this run is, and ages out there."""
        with self._lock:
            return frozenset(self._renamed_from.values())

    @property
    def never_pushed(self) -> FrozenSet[str]:
        """The names those nodes had when this run began, each given by a
        rename of a run that did not end: no push gave one, so no
        environment pushed by name holds a component under it, and a rename
        away from it leaves nothing there to mark."""
        return self._never_pushed

    def _given_unpushed(self) -> FrozenSet[str]:
        names = (
            self._names.get(node) or self._source_names.get(node) for node in self._renamed_from
        )
        return frozenset(name for name in names if name)

    @property
    def pending(self) -> bool:
        """Whether a rename was begun that no push has vouched for since."""
        with self._lock:
            return bool(self._renaming)

    def _was_pushed(self, node: ResourceNode) -> bool:
        """Whether the last push held ``node`` under the name its source gives
        it now."""
        name = self._source_names.get(node.id)
        return name is not None and seen_mark(node.id, name) in self._seen

    def arrived(self, nodes: Sequence[ResourceNode]) -> FrozenSet[str]:
        """The nodes of ``nodes`` the record has not seen, under the name
        their source gives them now; none where there is no record, which
        says nothing of what came since."""
        if not self._seen:
            return frozenset()
        return frozenset(node.id for node in nodes if not self._was_pushed(node))

    def before(self, nodes: Sequence[ResourceNode]) -> Dict[str, str]:
        """By node ID, the name each of ``nodes`` was pushed under, for those
        of which that is known. ``nodes`` are the tree told apart, as it is
        about to be pushed; they are not changed.

        A node the last push held under the name it has now may still stand,
        in an environment that could not rename it then, under the name an
        earlier release gave it: that name is given for it."""
        before = self._as_earlier_releases(nodes)
        last_pushed: Set[str] = set()
        for node in nodes:
            if not self._was_pushed(node):
                continue
            pushed = self._names.get(node.id, self._source_names[node.id])
            if pushed != node.name or node.id not in before:
                before[node.id] = pushed
                last_pushed.add(node.id)
        self._last_pushed = frozenset(last_pushed)
        return before

    def _as_earlier_releases(self, nodes: Sequence[ResourceNode]) -> Dict[str, str]:
        """What a release that cut inside a word named the nodes: under its
        connector's former names, and with its digest where a name of the
        tree ends in one now."""
        digest = any(_DIGEST_END.search(node.name) for node in nodes)
        if not digest and not any(node.id in self._former for node in nodes):
            return {}
        as_read = [
            dataclasses.replace(node, name=self._source_names.get(node.id, node.name))
            for node in nodes
        ]
        return former_pushed_names(as_read, self._former, whatever_named=digest)

    # The journal of the renames (``cut_name_rename.RenameJournal``).

    def handed(self, nodes: Sequence[ResourceNode]) -> None:
        """Takes the nodes as they are handed to the rename: what a rename
        written down says the record keeps of its node is taken from them."""
        self._handed = {node.id: node.name for node in nodes}

    def asked(self, environment: str) -> Collection[str]:
        with self._lock:
            return set(self._renaming.get(environment, {}))

    def found(self, environment: str, held: Mapping[str, Tuple[Optional[str], str]]) -> int:
        with self._lock:
            found: Dict[str, Tuple[str, _Entry, bool]] = {}
            gone = 0
            for component, entry in sorted(self._renaming.get(environment, {}).items()):
                made = self._made(component, entry, held)
                if made is None:
                    gone += 1
                else:
                    found.setdefault(entry.node, (component, entry, made))
            self._found[environment] = found
            return gone

    def _made(
        self, component: str, entry: _Entry, held: Mapping[str, Tuple[Optional[str], str]]
    ) -> Optional[bool]:
        """Whether the rename of ``entry`` was made, by what the environment
        holds its component under; None where the entry is not to be
        believed: the component is no more, is not the source's, or is held
        under a name the entry has no mark of."""
        if component not in held:
            return None
        owner, name = held[component]
        if owner is None or owner != self._source:
            return None
        mark = held_mark(component, name)
        if mark == entry.given:
            return True
        return False if mark == entry.had else None

    def unfinished(self, environment: str) -> Dict[str, str]:
        with self._lock:
            if environment != self._reader:
                # Only the environment the run reads holds real names beside
                # a primary that does not, and is renamed after it.
                return {}
            made_there = {
                node
                for found in self._found.values()
                for node, (_, _, made) in found.items()
                if made
            }
            return {
                component: entry.name
                for node, (component, entry, made) in self._found.get(environment, {}).items()
                if not made and node in made_there
            }

    def finished(self, environment: str, components: Collection[str]) -> None:
        with self._lock:
            found = self._found.get(environment, {})
            for node, (component, entry, _) in list(found.items()):
                if component in components:
                    found[node] = (component, entry, True)

    def settle(self) -> bool:
        """Makes the record what the environment the run reads holds, once
        each environment has said what it holds of the renames written down
        (``found``), and writes it ahead; whether that could be done. A
        rename that was made is in the record as the push that was stopped
        would have left it, and the name its node had is kept to be marked
        (``renamed_from``); one that was not leaves the record as it is.
        What was written down goes with it."""
        with self._lock:
            for node, (_, entry, made) in self._found.get(self._reader or "", {}).items():
                if made:
                    self._seen.add(entry.seen)
                    if entry.name == self._source_names.get(node):
                        self._names.pop(node, None)
                    else:
                        self._names[node] = entry.name
                    self._renamed_from.setdefault(node, entry.was)
            self._never_pushed = self._given_unpushed()
            self._renaming = {}
            self._found = {}
            return self._write is None or self._write(self._record())

    def withheld(self, environment: str) -> Collection[str]:
        with self._lock:
            if environment == self._reader:
                return frozenset()
            return frozenset(self._settled.get(self._reader or "", (set[str](), set[str]()))[1])

    def begin(
        self, environment: str, moves: Mapping[str, str], given: Mapping[str, Tuple[str, str]]
    ) -> None:
        with self._lock:
            entries = self._renaming.setdefault(environment, {})
            for component, node in moves.items():
                name = self._handed.get(node)
                if name is None:
                    # Not handed to the rename: no run of the sync asks this.
                    continue
                had, gives = given[component]
                source_name = self._source_names.get(node, name)
                was = self._names.get(node, source_name)
                entries[component] = _Entry(
                    node, had, gives, seen_mark(node, source_name), name, was
                )
            if self._write is not None and not self._write(self._record()):
                raise APIError(
                    "The renames about to be made could not be written in the sync state."
                )

    def answered(self, environment: str) -> bool:
        with self._lock:
            return environment in self._settled

    def settled(self, environment: str, done: Collection[str], kept: Collection[str]) -> None:
        with self._lock:
            self._settled[environment] = (set(done), set(kept))

    def held_back(self, nodes: Sequence[ResourceNode]) -> Dict[str, str]:
        """By node ID, the name the last push gave each of ``nodes``, those
        handed to the rename, whose component the environment the run reads
        left under that name: the node is pushed under it once more."""
        with self._lock:
            kept = self._settled.get(self._reader or "", (set[str](), set[str]()))[1]
        return {
            node.id: str(node.extra_fields[LAST_PUSHED_NAME_FIELD])
            for node in nodes
            if node.id in kept and former_field(node) == LAST_PUSHED_NAME_FIELD
        }

    def renamed(self, renames: Sequence[Rename], nodes: Sequence[ResourceNode]) -> None:
        """Takes the renames the environment the run reads made: each of
        ``nodes`` whose component was renamed from its former name is under
        its own name there now, whatever becomes of the push."""
        made = {(rename.old_name, rename.new_name) for rename in renames}
        for node in nodes:
            old = former_name(node)
            if old is not None and (old, node.name) in made:
                self._keep(node)

    def _keep(self, node: ResourceNode) -> None:
        source_name = self._source_names.get(node.id, node.name)
        self._seen.add(seen_mark(node.id, source_name))
        if node.name == source_name:
            self._names.pop(node.id, None)
        else:
            self._names[node.id] = node.name

    def pushed(self, nodes: Sequence[ResourceNode], whole: bool = True) -> None:
        """Takes a push that succeeded: the record is what ``nodes`` were
        pushed under, and the renames written down are vouched for by it.
        Not ``whole``, the read lacked a part of the source, and what the
        record says of the nodes it lacks is kept, unless the record would
        weigh too much with it."""
        seen, names = self._seen, self._names
        held = {node.id for node in nodes}
        self._seen, self._names = set[str](), dict[str, str]()
        for node in nodes:
            self._keep(node)
        with self._lock:
            self._renaming = {}
            self._renamed_from = {}
        if whole:
            return
        lacked_marks = seen - self._seen
        lacked_names = {node: name for node, name in names.items() if node not in held}
        self._seen |= lacked_marks
        self._names.update(lacked_names)
        if record_weight(self._record()) > MAX_RECORD_BYTES:
            self._seen -= lacked_marks
            for lacked in lacked_names:
                del self._names[lacked]
            self.let_go = len(lacked_marks)

    def _record(self) -> Optional[Dict[str, Any]]:
        """The record as the state keeps it, or None for one that holds
        nothing. Called with the lock held, or by the one thread there is."""
        record: Dict[str, Any] = {}
        if self._seen:
            record[SEEN_KEY] = "".join(sorted(self._seen))
        if self._seen and self._names:
            record[NAMES_KEY] = dict(sorted(self._names.items()))
        if self._renaming:
            record[RENAMING_KEY] = {
                environment: {component: entry.kept() for component, entry in sorted(moves.items())}
                for environment, moves in sorted(self._renaming.items())
            }
        if self._renamed_from:
            record[RENAMED_FROM_KEY] = dict(sorted(self._renamed_from.items()))
        if record and self._places:
            record[PLACES_KEY] = list(self._places)
        return record or None

    def saved(self) -> Optional[Dict[str, Any]]:
        """The record as the state keeps it, or None for one that holds
        nothing."""
        with self._lock:
            return self._record()

    def keep_in(self, records: Optional[Dict[str, Any]], key: str, ahead: bool = False) -> bool:
        """Puts the record in ``records``, the state's, under ``key``, or takes
        the key away for a record that holds nothing, or that weighs more
        than a record may, alone or with the others (``not_kept`` then says
        so). ``ahead`` writes it where the next run reads it too; whether
        that was done, where it was asked."""
        record = self.saved()
        if record is not None and records is not None:
            others = sum(record_weight(other) for at, other in records.items() if at != key)
            weight = record_weight(record)
            if weight > MAX_RECORD_BYTES or weight + others > MAX_RECORDS_BYTES:
                record, self.not_kept = None, True
        if records is not None:
            if record is None:
                records.pop(key, None)
            else:
                records[key] = record
        if ahead and self._write is not None:
            return self._write(record)
        return True
