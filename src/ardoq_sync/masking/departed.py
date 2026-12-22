"""The names a masked tree had, kept so that one that leaves stays masked
(ADR 0061).

A name of a tree is replaced by its pseudonym wherever the tree's text holds
it. Once its component leaves the tree, the run no longer knows it is a
name, and a description that still says ``Talks to edgefake01`` would be sent
with the real name in it. So each run that pushes a tree to a masked
environment writes down, for every name the tree masks, a digest of the name
under the deployment's key, the pseudonym the name is shown as and how many
words it has. A name on record that the tree no longer holds has left: the
tree's text is read run of words by run of words, each run of as many words
as such a name has, and a run whose digest is on record is that name.

**The one rule.** A pseudonym of a name that left is put in place of a run
of text only when the digest of that run, under the key, is the digest on
record. Nothing is taken for a name by where it stands or by what stands
beside it, and nothing is read from an environment to decide it.

**What is compared.** The digest is of the name as ``names.folded`` writes
it, without the difference between capital and small letters or between the
ways an accent is written, so a text that writes ``EDGEFAKE01`` names the
component ``edgefake01``. It is of a kind of its own: it is no pseudonym and
shares no digits with one.

**What is kept.** By workspace and source: the digest, and under it the
pseudonym and the number of words as one string. No name, no node and no
digest without the key. The record is a file of its own beside the sync
state, and it is written before the tree it was worked out from is sent: a
run that stops after its pushes has left its names on record.

**Whose names a text is read for.** A source's, wherever it is pushed: a
tree is read for every name on record for its sources, in any workspace,
that the tree itself does not hold. A name that left a source in one
workspace is known to the text the source brings to another.

**What goes.** A name a tree of its source holds, and one that left and that
a text still names, is never dropped. A name that left and that no text
names is dated by a whole run, and only such a name may go, the longest
dated first, and only when the record is full. Where a full record has no
dated name left to drop, the tree is not pushed masked at all
(``MaskingRecordError``): nothing is sent with a record that lacks a name.
Nothing goes by its age. A part written with another key, which is said
beside it by its fingerprint, is no record.

**What refuses.** A record that was not read, one that could not be, and one
that is not wholly a record: a part of another shape may be all that is left
of names that departed, and no tree is pushed masked beside it.
"""

import datetime
import logging
import re
import threading
from typing import Any, Callable, Collection, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from ardoq_sync.masking.names import (
    MAX_NAME_WORDS,
    folded,
    is_placeholder,
    is_public_word,
    word_spans,
)
from ardoq_sync.masking.pseudonyms import Pseudonymizer
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.json_types import is_json_object

# The kind of the digest a name is on record under: apart from every kind a
# pseudonym, a mark or a qualifier is made with.
DIGEST_KIND = "tree-name"
DIGEST_DIGITS = 24
# The most names on record for a deployment. A name is 51 to 75 bytes of the
# record's file as it is written, so a full record is some 49 to 72 MiB of
# the 128 MiB the file may be (``store.databricks.MAX_MASKING_NAMES_BYTES``).
MAX_ENTRIES = 1_000_000
# Why a tree is not pushed masked (``MaskingRecordError.reason``).
REASON_FULL = "full"
REASON_UNREADABLE = "unreadable"
REASON_UNSAVED = "unsaved"
# Beside the names of a source: the fingerprint of the key their digests
# were made with.
KEY_FIELD = "key"
# Where an earlier version kept the record: under this key of the sync state.
EARLIER_STATE_KEY = "masking_departed_names"
_NAMES = "names"
_DIGEST = re.compile(rf"[0-9a-f]{{{DIGEST_DIGITS}}}")
# What a name is shown as: a pseudonym of any kind, which holds no space.
_REPLACEMENT = re.compile(r"[!-~]{1,128}")
_WORDS = re.compile(r"[1-9][0-9]?")

# What replaces a name, and the number of words it has.
Entry = Tuple[str, int]
# The same, and the day since which no text names it, where it left.
_Kept = Tuple[str, int, Optional[datetime.date]]


# What writes the record to its store.
Saver = Callable[[Dict[str, Any]], None]
# The digests of those of the given names that the text of the tree being
# pushed names: asked only where room is to be made, so that no name the
# push itself would have to mask is dropped for it.
NamedIn = Callable[[Mapping[str, Entry]], Collection[str]]


class MaskingRecordError(APIError):
    """The record of the names of the masked trees cannot hold, or could not
    keep, the names of a tree: the tree is not pushed masked. ``reason`` is
    one of the ``REASON_`` words, and says nothing of any name. It is a push
    that failed, and is handled as one Ardoq refused."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def today() -> datetime.date:
    return datetime.datetime.now(datetime.timezone.utc).date()


def digest_of(pseudonymizer: Pseudonymizer, run: str) -> str:
    """What a name, or a run of words that may be one, is on record under."""
    return pseudonymizer.digest(DIGEST_KIND, folded(run))[:DIGEST_DIGITS]


def name_key(pseudonymizer: Pseudonymizer, name: str) -> Optional[Tuple[str, int]]:
    """The digest ``name`` is on record under and its number of words: of
    what stands between its first and its last letter or digit, which is what
    a text repeats. None for a name with no word, or with more words than a
    text is read for."""
    spans = word_spans(name)
    if not spans or len(spans) > MAX_NAME_WORDS:
        return None
    return digest_of(pseudonymizer, name[spans[0][0] : spans[-1][1]]), len(spans)


def names_in(
    texts: Iterable[str], departed: Mapping[str, Entry], pseudonymizer: Pseudonymizer
) -> Tuple[Dict[str, str], Set[str]]:
    """The runs of words of ``texts`` that are names of ``departed``, each
    with what replaces it, and the digests of the names found. Only the runs
    of as many words as a name of ``departed`` has are digested, each once
    for each such number, and a run is a name only when its digest is one of
    ``departed``, for a name of that many words. The name of a vendor or a
    product is not looked for: its component left, and the word is the
    product's again. Nor is a source's word for having no value, which a
    record written before such words were told apart may hold."""
    sizes = sorted({words for _, words in departed.values()})
    found: Dict[str, str] = {}
    named: Set[str] = set()
    for text in texts:
        spans = word_spans(text)
        for size in sizes:
            for first in range(len(spans) - size + 1):
                run = text[spans[first][0] : spans[first + size - 1][1]]
                if run in found:
                    continue
                digest = digest_of(pseudonymizer, run)
                entry = departed.get(digest)
                if (
                    entry is not None
                    and entry[1] == size
                    and not is_public_word(run)
                    and not is_placeholder(run)
                ):
                    found[run] = entry[0]
                    named.add(digest)
    return found, named


def _day(value: object) -> Optional[datetime.date]:
    if not isinstance(value, str):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def _kept(value: object) -> Optional[_Kept]:
    """One name as a run before kept it, or None for what is none: what
    replaces it, its number of words and, where it left and no text names
    it, the day since which, with a space between them."""
    if not isinstance(value, str):
        return None
    parts = value.split(" ")
    if len(parts) not in (2, 3) or not _REPLACEMENT.fullmatch(parts[0]):
        return None
    if not _WORDS.fullmatch(parts[1]) or not 0 < int(parts[1]) <= MAX_NAME_WORDS:
        return None
    since = _day(parts[2]) if len(parts) == 3 else None
    if len(parts) == 3 and since is None:
        return None
    return parts[0], int(parts[1]), since


def _written(kept: _Kept) -> str:
    replacement, words, since = kept
    dated = f" {since.isoformat()}" if since is not None else ""
    return f"{replacement} {words}{dated}"


class _Part:
    """What is kept for one source of one workspace."""

    def __init__(self, key: Optional[str] = None) -> None:
        self.names: Dict[str, _Kept] = {}
        # The fingerprint of the key the digests were made with, where known.
        self.key = key


_Record = Dict[str, Dict[str, _Part]]


class _NoRecord(Exception):
    """What a run before kept is not wholly a record."""


def _part(held: object) -> _Part:
    if not is_json_object(held) or set(held) != {KEY_FIELD, _NAMES}:
        raise _NoRecord
    key: object = held[KEY_FIELD]
    names: object = held[_NAMES]
    if not isinstance(key, str) or not key or not is_json_object(names):
        raise _NoRecord
    part = _Part(key)
    for digest, value in names.items():
        kept = _kept(value)
        if kept is None or not _DIGEST.fullmatch(digest):
            raise _NoRecord
        part.names[digest] = kept
    return part


def _recorded(previous: object) -> _Record:
    """The record as a run before kept it; none (``None``) is an empty one.
    Raises ``_NoRecord`` for what is not a record through and through: a part
    that is left out for its shape would be read as names that never were."""
    record: _Record = {}
    if previous is None:
        return record
    if not is_json_object(previous):
        raise _NoRecord
    for workspace, sources in previous.items():
        if not workspace or not is_json_object(sources):
            raise _NoRecord
        for source, held in sources.items():
            if not source:
                raise _NoRecord
            part = _part(held)
            if part.names:
                record.setdefault(workspace, {})[source] = part
    return record


def _as_written(record: _Record) -> Dict[str, Any]:
    kept: Dict[str, Any] = {}
    for workspace, parts in sorted(record.items()):
        sources: Dict[str, object] = {}
        for source, part in sorted(parts.items()):
            if not part.names:
                continue
            held: Dict[str, object] = {}
            if part.key is not None:
                held[KEY_FIELD] = part.key
            held[_NAMES] = {
                digest: _written(kept_name) for digest, kept_name in sorted(part.names.items())
            }
            sources[source] = held
        if sources:
            kept[workspace] = sources
    return kept


def with_earlier(record: object, earlier: object) -> Dict[str, Any]:
    """``record`` with what ``earlier`` holds and it does not: the record as
    an earlier version kept it in the sync state, which also said when a
    source was last pushed. A name both hold is kept as ``record`` has it,
    and a part they wrote with different keys is ``record``'s. Raises
    ``MaskingRecordError`` where either is not wholly a record."""
    try:
        merged = _recorded(record)
        if is_json_object(earlier):
            earlier = {
                workspace: {
                    source: {k: v for k, v in part.items() if k != "absent"}
                    if is_json_object(part)
                    else part
                    for source, part in sources.items()
                }
                if is_json_object(sources)
                else sources
                for workspace, sources in earlier.items()
            }
        for workspace, parts in _recorded(earlier).items():
            for source, part in parts.items():
                mine = merged.setdefault(workspace, {}).setdefault(source, _Part(part.key))
                if mine.key == part.key:
                    mine.names = {**part.names, **mine.names}
    except _NoRecord as e:
        raise MaskingRecordError(
            REASON_UNREADABLE,
            "The record of the names of the masked trees that the sync state holds is not "
            "wholly a record (Runbook 34).",
        ) from e
    return _as_written(merged)


class DepartedNames:
    """The record of the names the masked trees of a deployment had, and of
    which of them left. One is shared by the masked environments of a
    deployment, which push from threads of their own and work out the same
    record from the same model."""

    def __init__(
        self,
        previous: object = None,
        fingerprint: Optional[str] = None,
        day: Optional[datetime.date] = None,
        loaded: bool = True,
    ) -> None:
        self._log = logging.getLogger(f"{__name__}.DepartedNames")
        self._lock = threading.Lock()
        # Held while the record is written: a push that finds it being
        # written waits for the write its names are in.
        self._saving = threading.Lock()
        self._record: _Record = {}
        self._count = 0
        self._fingerprint: Optional[str] = fingerprint
        self._today = today()
        # By source, for the sources this run pushed: the names the trees
        # pushed hold, and the names that left which a text of the run named.
        self._held: Dict[str, Set[str]] = {}
        self._found: Dict[str, Set[str]] = {}
        self._saver: Optional[Saver] = None
        self._unsaved = False
        self._unreadable = False
        # False for one that was made and never given the record a run
        # before kept: it knows no name that left, and writes none down.
        self._loaded = loaded
        if loaded:
            self.load(previous, fingerprint, day)

    def load(
        self,
        previous: object,
        fingerprint: Optional[str] = None,
        day: Optional[datetime.date] = None,
        saver: Optional[Saver] = None,
        unreadable: bool = False,
    ) -> bool:
        """Starts over from the record a run before kept, and says whether
        it is one. ``fingerprint`` is that of the deployment's key: a part
        written with another key holds digests this one cannot make again,
        and is no record. ``saver`` writes the record to its store
        (``save``). ``unreadable`` says that the store holds a record that
        could not be read; one that is not wholly a record is the same. No
        tree is pushed masked until it can be read, for the names that left
        are in it."""
        try:
            record = _recorded(previous)
        except _NoRecord:
            record = {}
            unreadable = True
        if fingerprint is not None:
            for parts in record.values():
                for source in [source for source, part in parts.items() if part.key != fingerprint]:
                    del parts[source]
        with self._lock:
            self._today = day if day is not None else today()
            self._held = {}
            self._found = {}
            self._fingerprint = fingerprint
            self._record = record
            self._count = sum(
                len(part.names) for parts in record.values() for part in parts.values()
            )
            self._saver = saver
            self._unsaved = False
            self._unreadable = unreadable
            self._loaded = True
        return not unreadable

    def entries(self) -> int:
        """How many names are on record."""
        with self._lock:
            return self._count

    def update(
        self,
        workspace: str,
        current: Mapping[str, Mapping[str, Entry]],
        named_in: Optional[NamedIn] = None,
    ) -> Dict[str, Entry]:
        """Writes down the names the tree being pushed to ``workspace`` masks
        (``current``: source -> digest -> what replaces the name and its
        number of words), and returns the names on record for those sources,
        in any workspace, that the tree does not hold: the ones that left,
        and the ones another tree of the source holds. Every source the tree
        has a node of is in ``current``, with no name where it masks none. A
        tree with no node is no tree: a read that came back empty says
        nothing of its source, and is never given here. Where room is to be
        made, ``named_in`` says which dated names the tree's text names,
        and those are not dropped.

        Raises ``MaskingRecordError``, with nothing written down, where the
        record cannot hold the tree's names, could not be read or was never
        read."""
        held: Set[str] = set()
        for names in current.values():
            held.update(names)
        departed: Dict[str, Entry] = {}
        with self._lock:
            self._refuse_unread()
            parts = self._record.get(workspace, {})
            added: Dict[str, Dict[str, _Kept]] = {}
            for source, names in current.items():
                part = parts.get(source)
                new = added.setdefault(source, {})
                for digest, (replacement, words) in names.items():
                    if part is None or digest not in part.names:
                        new[digest] = (replacement, words, None)
            self._make_room(sum(len(new) for new in added.values()), held, named_in)
            parts = self._record.setdefault(workspace, {})
            for source, names in current.items():
                part = parts.setdefault(source, _Part())
                if added[source]:
                    self._unsaved = True
                part.key = self._fingerprint
                self._held.setdefault(source, set()).update(held)
                self._count += len(added[source])
                part.names.update(added[source])
                for digest, (replacement, words) in names.items():
                    if part.names[digest][2] is not None:
                        self._unsaved = True
                    part.names[digest] = (replacement, words, None)
            for source in current:
                for part in self._parts_of(source):
                    for digest, (replacement, words, _) in part.names.items():
                        if digest not in held:
                            departed.setdefault(digest, (replacement, words))
        return departed

    def _parts_of(self, source: str) -> List[_Part]:
        """What is kept for ``source``, in every workspace."""
        return [parts[source] for _, parts in sorted(self._record.items()) if source in parts]

    def note(
        self,
        workspace: str,
        source: str,
        digest: str,
        entry: Entry,
        named_in: Optional[NamedIn] = None,
    ) -> None:
        """Puts on record a name the model no longer holds and that an
        environment was found to hold unmasked: it left before any run
        could write it down. A name on record for ``source`` already, in any
        workspace, is left as it is. ``named_in`` is as for ``update``.
        Raises ``MaskingRecordError`` where the record cannot hold it, could
        not be read or was never read."""
        with self._lock:
            self._refuse_unread()
            if any(digest in part.names for part in self._parts_of(source)):
                return
            self._make_room(1, set(), named_in)
            part = self._record.setdefault(workspace, {}).setdefault(source, _Part())
            part.key = self._fingerprint
            part.names[digest] = (entry[0], entry[1], None)
            self._count += 1
            self._unsaved = True

    def named(self, sources: Iterable[str], departed: Collection[str], found: Set[str]) -> None:
        """Says which names of ``departed`` a text of a tree of ``sources``
        still names (``found``). Such a name is not dated, and one that was
        dated no longer is: it is kept whatever the record holds."""
        named = {digest for digest in found if digest in departed}
        with self._lock:
            for source in sources:
                self._found.setdefault(source, set()).update(named)
                for part in self._parts_of(source):
                    for digest in named:
                        kept = part.names.get(digest)
                        if kept is not None and kept[2] is not None:
                            part.names[digest] = (kept[0], kept[1], None)
                            self._unsaved = True

    def save(self) -> None:
        """Writes the record to its store where it holds what the store does
        not, before the tree it was worked out from is sent: a run that stops
        later has left its names on record. Raises ``MaskingRecordError``
        where it cannot be written, whatever kept it from being; the tree is
        then not sent, and the next save writes again."""
        with self._saving:
            with self._lock:
                saver = self._saver
                if saver is None or not self._unsaved:
                    return
                written = self._written()
                self._unsaved = False
            try:
                saver(written)
            except BaseException as e:
                with self._lock:
                    self._unsaved = True
                if not isinstance(e, Exception):
                    raise
                raise MaskingRecordError(
                    REASON_UNSAVED,
                    "The record of the names of the masked trees could not be written "
                    f"({type(e).__name__}).",
                ) from e

    def record(self, whole_run: bool = False) -> Dict[str, Any]:
        """What to keep in the record's store; nothing for a deployment that
        has no name on record. ``whole_run`` is said after a run that failed
        nowhere and held nothing back. Only then is anything dated: each name
        of a source the run pushed that no tree of the source pushed by the
        run holds and that no text of the run named."""
        with self._lock:
            if whole_run:
                self._date()
            return self._written()

    def _written(self) -> Dict[str, Any]:
        return _as_written(self._record)

    def _refuse_unread(self) -> None:
        if not self._loaded:
            raise MaskingRecordError(
                REASON_UNREADABLE,
                "The record of the names of the masked trees was not read (Runbook 34).",
            )
        if self._unreadable:
            raise MaskingRecordError(
                REASON_UNREADABLE,
                "The record of the names of the masked trees could not be read (Runbook 34).",
            )

    def _date(self) -> None:
        """Dates, for the sources this run pushed, each name no tree of the
        source holds and no text of the run named, in every workspace."""
        for source, held in self._held.items():
            live = held | self._found.get(source, set())
            for part in self._parts_of(source):
                for digest, (replacement, words, since) in part.names.items():
                    if (since is None) != (digest in live):
                        dated = None if digest in live else self._today
                        part.names[digest] = (replacement, words, dated)
                        self._unsaved = True

    def _make_room(self, wanted: int, held: Set[str], named_in: Optional[NamedIn]) -> None:
        """Makes room for ``wanted`` more names where the record is full, by
        dropping names that left and that no text names: the dated ones, the
        longest dated first. One the tree being pushed holds again
        (``held``), or a tree of its source pushed by this run holds, is not
        among them, and nor is one the text of the tree being pushed names
        (``named_in``): it was dated by a run whose text did not name it.
        Raises ``MaskingRecordError`` where they are too few: no name a tree
        holds or a text names is ever dropped."""
        excess = self._count + wanted - MAX_ENTRIES
        if excess <= 0 or wanted <= 0:
            return
        dated: List[Tuple[datetime.date, str, str, str]] = []
        candidates: Dict[str, Entry] = {}
        for held_in, parts in self._record.items():
            for source, part in parts.items():
                back = held | self._held.get(source, set())
                for digest, (replacement, words, since) in part.names.items():
                    if since is not None and digest not in back:
                        dated.append((since, digest, held_in, source))
                        candidates[digest] = (replacement, words)
        if named_in is not None and candidates:
            named = set(named_in(candidates))
            dated = [entry for entry in dated if entry[1] not in named]
        if len(dated) < excess:
            raise MaskingRecordError(
                REASON_FULL,
                f"The record of the names of the masked trees is full: it holds {self._count} "
                f"names of the {MAX_ENTRIES} it may, {wanted} more are to be written down and "
                f"only {len(dated)} left their tree and are named by no text.",
            )
        dated.sort()
        for _, digest, held_in, source in dated[:excess]:
            del self._record[held_in][source].names[digest]
        # What makes room is written with the names it was made for.
        self._count -= excess
        self._log.warning(
            "The record of the names of the masked trees is full (%d names); %d names "
            "that left their tree and that no text names were dropped, the longest "
            "unnamed first (Runbook 34).",
            MAX_ENTRIES,
            excess,
        )
