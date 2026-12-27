"""The rules of the review pack of one application, read from ``rules.json``
(ADR 0078).

One data file says what the pack is made of: its parts in order, the sections
of each part with the curated view a section reads, the columns it reads and
how its rows are found for one application, where a row of the section says
its basis, its source and when it was read, what a section with no row means,
and the questions for the application team. A question is asked of a row
whose status column holds a word the file names as a gap, of a list that
holds something, or of a section that has no row; the file is the one place
that says which are gaps and what is asked of each.

A section finds its rows by the application's key, by the enterprise entity
IDs that carry the key, or by a set of IDs: the application's own, or the IDs
an earlier section returned in one of its columns (``idSets``), such as the
design elements of the application or the resources it runs on. Nothing is
ever found by a name.

Every name of the file ends in the text of a statement, so each is held to a
strict pattern when the file is read, and a file that says anything else is
refused by name. The module reads no configuration and no network.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, cast

from ardoq_sync.utils.json_types import is_json_array, is_json_object

RULES_FILE = "rules.json"

# How the rows of a section are found for one application: by its key, by the
# enterprise entity IDs that carry the key, by sets of IDs (the application's
# and those earlier sections returned), or not at all (the section holds what
# is true of the whole estate, such as the sources that were read).
MATCH_KEY = "key"
MATCH_ENTITY = "entity"
MATCH_IDS = "ids"
MATCH_ALL = "all"
MATCHES: Tuple[str, ...] = (MATCH_KEY, MATCH_ENTITY, MATCH_IDS, MATCH_ALL)
# The set of IDs every pack holds: the applications that carry the key.
APPLICATION_SET = "application"
# What a row found by the application's own ID is said to be found on.
APPLICATION_WORD = "application"
# The field a pack adds to a row of a section that says so: which of the
# section's sets of IDs the row was found by.
FOUND_ON = "found_on"

# A fixed condition of a section: the column holds one of the values, or none.
WHERE_IN = "in"
WHERE_NOT_IN = "nin"
WHERE_OPS: Tuple[str, ...] = (WHERE_IN, WHERE_NOT_IN)

# How a row is held to a question's rule: its status is the word or starts
# with it, or its list holds something; or the section has no row at all.
WORD_EQUALS = "equals"
WORD_STARTS = "starts with"
LIST_NOT_EMPTY = "list not empty"
NO_ROW = "no row"
WORD_MATCHES: Tuple[str, ...] = (WORD_EQUALS, WORD_STARTS, LIST_NOT_EMPTY, NO_ROW)

# The column of the first section that names the application: the pack reads
# every other section for the enterprise entity IDs it finds there.
APPLICATION_ID_COLUMN = "application_enterprise_entity_id"
# What a question's text is given in place of the subject of its row.
SUBJECT = "{subject}"
# What the text of a question asked once of many rows is given their number for.
COUNT = "{count}"

MAX_RULES_BYTES = 256 * 1024
MAX_ROWS = 200
MAX_APPLICATIONS = 20
MAX_SECTIONS = 40
MAX_COLUMNS = 60
MAX_QUESTIONS = 100
MAX_VALUES = 20
_KEYS = frozenset(
    {
        "$comment",
        "defaultRows",
        "maxRows",
        "maxApplications",
        "parts",
        "idSets",
        "sections",
        "questions",
        "notInPack",
    }
)
_ID_SET_KEYS = frozenset({"set", "section", "column", "word", "wholeIn"})
_PART_KEYS = frozenset({"part", "title"})
_SECTION_KEYS = frozenset(
    {
        "section",
        "part",
        "view",
        "match",
        "columns",
        "lists",
        "maps",
        "numbers",
        "times",
        "dates",
        "sort",
        "basis",
        "source",
        "readIn",
        "restricted",
        "where",
        "absence",
        "emptyMeans",
        "foundOn",
        "hidden",
    }
)
_MATCH_KEYS = frozenset({"by", "column", "of", "and"})
_ALSO_KEYS = frozenset({"column", "of"})
_WHERE_KEYS = frozenset({"column", "op", "values"})
_ABSENCE_KEYS = frozenset({"section", "column"})
_QUESTION_KEYS = frozenset(
    {
        "section",
        "column",
        "match",
        "word",
        "ask",
        "subject",
        "subjects",
        "when",
        "unless",
        "counted",
    }
)
_CONDITION_KEYS = frozenset({"column", "word"})
_NOT_IN_PACK_KEYS = frozenset({"what", "readWith"})
# A column, a section or a view as it stands in a statement.
_NAME = re.compile(r"_?[a-z][a-z0-9_]{0,79}")
# A status word, an area or a value of a fixed condition: no quote, no backslash.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}")
# What a reader is told or asked, in one line.
_SENTENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ,.;:?(){}_/-]{0,599}")
# The kinds a column is read as; a column of none of them is text.
_KINDS: Tuple[str, ...] = ("lists", "maps", "numbers", "times", "dates")


class ReviewPackRulesError(ValueError):
    """The rules file does not say what it must."""


@dataclass(frozen=True)
class Part:
    """One part of the pack, in the order the file lists them."""

    part: str
    title: str


@dataclass(frozen=True)
class Where:
    """A condition every read of a section carries."""

    column: str
    op: str
    values: Tuple[str, ...]


@dataclass(frozen=True)
class IdSet:
    """A set of enterprise entity IDs a later section finds its rows by: the
    values one column holds in the rows an earlier section returned."""

    name: str
    section: str
    column: str
    # What a row found by an ID of the set is said to be found on.
    word: str
    # Where every ID of the set can be read, for a set the pack cut.
    whole_in: str


@dataclass(frozen=True)
class Section:
    """One section: the view it reads and how."""

    section: str
    part: str
    view: str
    match: str
    # The column the application is found by; empty where ``match`` is ``all``.
    match_column: str
    # The sets whose IDs the match column may hold, where ``match`` is ``ids``.
    match_of: Tuple[str, ...]
    # A second column and the sets whose IDs it must hold as well.
    also: Optional[Tuple[str, Tuple[str, ...]]]
    columns: Tuple[str, ...]
    lists: FrozenSet[str]
    maps: FrozenSet[str]
    numbers: FrozenSet[str]
    times: FrozenSet[str]
    dates: FrozenSet[str]
    sort: Tuple[str, ...]
    # The columns of a row that say what it rests on, which source said it and
    # the batch, run or time it was read in; None where the view holds none.
    basis: Optional[str]
    source: Optional[str]
    read_in: Optional[str]
    # Read only for a caller who may read what the exposure views hold.
    restricted: bool
    where: Optional[Where]
    # The section and column that say how an absence of rows here is to be
    # read: nothing found, nothing reported or not read.
    absence: Optional[Tuple[str, str]]
    # What it means that the section has no row, in the file's own words.
    empty_means: str
    # Whether each row says which of the section's sets it was found by.
    found_on: bool
    # Read only for the IDs it returns, and shown in no part.
    hidden: bool

    def sets(self) -> Tuple[str, ...]:
        """Every set of IDs the section is found by, once."""
        named = (*self.match_of, *(self.also[1] if self.also else ()))
        return tuple(dict.fromkeys(named))


@dataclass(frozen=True)
class QuestionRule:
    """A status word that names a gap, and what is asked of a row that holds it."""

    section: str
    # The status column, or the list; None for a rule of a section with no row.
    column: Optional[str]
    match: str
    # The status word; empty for a rule of a list or of a section with no row.
    word: str
    ask: str
    # The column that names what the row is about, and the values it may be
    # named by in a question; a value outside them is not repeated.
    subject: Optional[str]
    subjects: Tuple[str, ...]
    # A column and the word it must hold for the question to be asked: where
    # two rows state one gap, the row it is asked of.
    when: Optional[Tuple[str, str]] = None
    # A column and the word of it the question is not asked of.
    unless: Optional[Tuple[str, str]] = None
    # Asked once of all the rows that fit, with their number, and not of each.
    counted: bool = False

    @property
    def status(self) -> str:
        """What a question of this rule says it was asked for: the rule's
        word, or how the rule is matched where it has none. Never a value of
        a row."""
        return self.word or self.match

    def fits(self, row: Mapping[str, Any]) -> bool:
        """Whether ``row`` holds the word of this rule in its status column, or
        something in its list."""
        if self.column is None:
            return False
        if self.when is not None and row.get(self.when[0]) != self.when[1]:
            return False
        if self.unless is not None and row.get(self.unless[0]) == self.unless[1]:
            return False
        held: object = row.get(self.column)
        if self.match == LIST_NOT_EMPTY:
            return isinstance(held, list) and len(cast(List[object], held)) > 0
        if not isinstance(held, str):
            return False
        if self.match == WORD_STARTS:
            return held.startswith(self.word)
        return held == self.word


@dataclass(frozen=True)
class NotInPack:
    """Something a reviewer may look for that the pack does not hold."""

    what: str
    read_with: str


@dataclass(frozen=True)
class ReviewPackRules:
    """The rules file, checked."""

    default_rows: int
    max_rows: int
    max_applications: int
    parts: Tuple[Part, ...]
    id_sets: Tuple[IdSet, ...]
    sections: Tuple[Section, ...]
    questions: Tuple[QuestionRule, ...]
    not_in_pack: Tuple[NotInPack, ...]

    def id_set(self, name: str) -> IdSet:
        for held in self.id_sets:
            if held.name == name:
                return held
        raise KeyError(name)

    def set_word(self, name: str) -> str:
        """What a row found by an ID of the set ``name`` is found on."""
        return APPLICATION_WORD if name == APPLICATION_SET else self.id_set(name).word

    def section(self, name: str) -> Section:
        for section in self.sections:
            if section.section == name:
                return section
        raise KeyError(name)

    def views(self) -> Tuple[str, ...]:
        """Every view a section reads, once, in the file's order."""
        return tuple(dict.fromkeys(section.view for section in self.sections))


def _closed(held: Mapping[str, Any], allowed: FrozenSet[str], where: str) -> None:
    unknown = sorted(set(held) - allowed)
    if unknown:
        raise ReviewPackRulesError(f"{where} has the unknown key(s) {', '.join(unknown)}.")


def _text(value: object, pattern: "re.Pattern[str]", where: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ReviewPackRulesError(f"{where} is not written as the rules allow.")
    return value


def _texts(value: object, pattern: "re.Pattern[str]", where: str, most: int) -> Tuple[str, ...]:
    if not is_json_array(value) or len(value) > most:
        raise ReviewPackRulesError(f"{where} is a list of at most {most}.")
    found = tuple(_text(item, pattern, where) for item in value)
    if len(set(found)) != len(found):
        raise ReviewPackRulesError(f"{where} names a value twice.")
    return found


def _whole(value: object, low: int, high: int, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ReviewPackRulesError(f"{where} is a whole number from {low} to {high}.")
    return value


def _objects(value: object, where: str, most: int) -> List[Dict[str, Any]]:
    if not is_json_array(value) or not value or len(value) > most:
        raise ReviewPackRulesError(f"{where} is a list of 1 to {most} objects.")
    found: List[Dict[str, Any]] = []
    for item in value:
        if not is_json_object(item):
            raise ReviewPackRulesError(f"{where} holds something that is no object.")
        found.append(item)
    return found


def _parts(raw: object) -> Tuple[Part, ...]:
    parts: List[Part] = []
    for item in _objects(raw, "parts", MAX_VALUES):
        _closed(item, _PART_KEYS, "A part")
        parts.append(
            Part(
                _text(item.get("part"), _NAME, "The name of a part"),
                _text(item.get("title"), _SENTENCE, "The title of a part"),
            )
        )
    names = [part.part for part in parts]
    if len(set(names)) != len(names):
        raise ReviewPackRulesError("parts names a part twice.")
    return tuple(parts)


def _column_of(raw: object, columns: Sequence[str], where: str) -> Optional[str]:
    if raw is None:
        return None
    name = _text(raw, _NAME, where)
    if name not in columns:
        raise ReviewPackRulesError(f"{where} is no column the section reads.")
    return name


def _set_names(raw: object, where: str) -> Tuple[str, ...]:
    names = _texts(raw, _NAME, where, MAX_VALUES)
    if not names:
        raise ReviewPackRulesError(f"{where} name at least one set of IDs.")
    return names


def _also(raw: object, columns: Sequence[str], where: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    if raw is None:
        return None
    if not is_json_object(raw):
        raise ReviewPackRulesError(f"The second match of {where} is an object.")
    _closed(raw, _ALSO_KEYS, f"The second match of {where}")
    column = _column_of(raw.get("column"), columns, f"The second match column of {where}")
    if column is None:
        raise ReviewPackRulesError(f"The second match of {where} names a column.")
    return column, _set_names(raw.get("of"), f"The sets of the second match of {where}")


@dataclass(frozen=True)
class _Match:
    by: str
    column: str
    of: Tuple[str, ...]
    also: Optional[Tuple[str, Tuple[str, ...]]]


def _match(raw: object, columns: Sequence[str], where: str) -> _Match:
    if not is_json_object(raw):
        raise ReviewPackRulesError(f"{where} does not say how its rows are found.")
    _closed(raw, _MATCH_KEYS, f"The match of {where}")
    by: object = raw.get("by")
    if by not in MATCHES:
        raise ReviewPackRulesError(f"{where} is matched by one of {', '.join(MATCHES)}.")
    column = _column_of(raw.get("column"), columns, f"The match column of {where}")
    if (by == MATCH_ALL) != (column is None):
        raise ReviewPackRulesError(f"{where} names a match column unless it is matched by all.")
    if by != MATCH_IDS:
        if "of" in raw or "and" in raw:
            raise ReviewPackRulesError(f"{where} names sets of IDs and is not matched by ids.")
        of = (APPLICATION_SET,) if by == MATCH_ENTITY else ()
        return _Match(str(by), column or "", of, None)
    return _Match(
        MATCH_IDS,
        column or "",
        _set_names(raw.get("of"), f"The sets of {where}"),
        _also(raw.get("and"), columns, where),
    )


def _where(raw: object, columns: Sequence[str], where: str) -> Optional[Where]:
    if raw is None:
        return None
    if not is_json_object(raw):
        raise ReviewPackRulesError(f"The condition of {where} is an object.")
    _closed(raw, _WHERE_KEYS, f"The condition of {where}")
    column = _column_of(raw.get("column"), columns, f"The condition column of {where}")
    op: object = raw.get("op")
    values = _texts(raw.get("values"), _WORD, f"The condition values of {where}", MAX_VALUES)
    if column is None or op not in WHERE_OPS or not values:
        raise ReviewPackRulesError(
            f"The condition of {where} names a column, one of {', '.join(WHERE_OPS)} and values."
        )
    return Where(column, str(op), values)


def _absence(raw: object, where: str) -> Optional[Tuple[str, str]]:
    if raw is None:
        return None
    if not is_json_object(raw):
        raise ReviewPackRulesError(f"The absence of {where} is an object.")
    _closed(raw, _ABSENCE_KEYS, f"The absence of {where}")
    return (
        _text(raw.get("section"), _NAME, f"The absence section of {where}"),
        _text(raw.get("column"), _NAME, f"The absence column of {where}"),
    )


def _section(item: Mapping[str, Any], parts: Sequence[str]) -> Section:
    _closed(item, _SECTION_KEYS, "A section")
    name = _text(item.get("section"), _NAME, "The name of a section")
    where = f"the section {name}"
    part = _text(item.get("part"), _NAME, f"The part of {where}")
    if part not in parts:
        raise ReviewPackRulesError(f"The part of {where} is no part of the file.")
    columns = _texts(item.get("columns"), _NAME, f"The columns of {where}", MAX_COLUMNS)
    if not columns:
        raise ReviewPackRulesError(f"{where} reads no column.")
    kinds: Dict[str, FrozenSet[str]] = {}
    for kind in _KINDS:
        named = _texts(item.get(kind, []), _NAME, f"The {kind} of {where}", MAX_COLUMNS)
        if not set(named) <= set(columns):
            raise ReviewPackRulesError(f"The {kind} of {where} name a column it does not read.")
        kinds[kind] = frozenset(named)
    typed = [name for kind in _KINDS for name in kinds[kind]]
    if len(set(typed)) != len(typed):
        raise ReviewPackRulesError(f"A column of {where} is of two kinds.")
    sort = _texts(item.get("sort"), _NAME, f"The sort of {where}", MAX_COLUMNS)
    if not sort or not set(sort) <= set(columns) - kinds["lists"] - kinds["maps"]:
        raise ReviewPackRulesError(f"{where} is sorted by columns it reads that hold one value.")
    flags: Dict[str, bool] = {}
    for flag in ("restricted", "foundOn", "hidden"):
        value: object = item.get(flag, False)
        if not isinstance(value, bool):
            raise ReviewPackRulesError(f"{flag} of {where} is true or false.")
        flags[flag] = value
    match = _match(item.get("match"), columns, where)
    if flags["foundOn"] and (not match.of or FOUND_ON in columns):
        raise ReviewPackRulesError(
            f"{where} says what a row was found on only where it is found by sets of IDs "
            f"and reads no column named {FOUND_ON}."
        )
    hidden = flags["hidden"]
    if hidden and (flags["restricted"] or "emptyMeans" in item or "absence" in item):
        raise ReviewPackRulesError(
            f"{where} is hidden, so it is not restricted and says nothing of its absence."
        )
    empty_means = (
        "" if hidden else _text(item.get("emptyMeans"), _SENTENCE, f"emptyMeans of {where}")
    )
    return Section(
        section=name,
        part=part,
        view=_text(item.get("view"), _NAME, f"The view of {where}"),
        match=match.by,
        match_column=match.column,
        match_of=match.of,
        also=match.also,
        columns=columns,
        lists=kinds["lists"],
        maps=kinds["maps"],
        numbers=kinds["numbers"],
        times=kinds["times"],
        dates=kinds["dates"],
        sort=sort,
        basis=_column_of(item.get("basis"), columns, f"The basis column of {where}"),
        source=_column_of(item.get("source"), columns, f"The source column of {where}"),
        read_in=_column_of(item.get("readIn"), columns, f"The readIn column of {where}"),
        restricted=flags["restricted"],
        where=_where(item.get("where"), columns, where),
        absence=_absence(item.get("absence"), where),
        empty_means=empty_means,
        found_on=flags["foundOn"],
        hidden=hidden,
    )


def _id_sets(raw: object) -> Tuple[IdSet, ...]:
    if not is_json_array(raw) or len(raw) > MAX_VALUES:
        raise ReviewPackRulesError(f"idSets is a list of at most {MAX_VALUES} objects.")
    found: List[IdSet] = []
    for item in raw:
        if not is_json_object(item):
            raise ReviewPackRulesError("idSets holds something that is no object.")
        _closed(item, _ID_SET_KEYS, "A set of IDs")
        found.append(
            IdSet(
                _text(item.get("set"), _NAME, "The name of a set of IDs"),
                _text(item.get("section"), _NAME, "The section of a set of IDs"),
                _text(item.get("column"), _NAME, "The column of a set of IDs"),
                _text(item.get("word"), _WORD, "The word of a set of IDs"),
                _text(item.get("wholeIn"), _SENTENCE, "Where a set of IDs is read whole"),
            )
        )
    names = [held.name for held in found]
    if len(set(names)) != len(names) or APPLICATION_SET in names:
        raise ReviewPackRulesError(
            f"idSets names each set once, and none is named {APPLICATION_SET}."
        )
    return tuple(found)


def _held_sets(sections: Sequence[Section], id_sets: Sequence[IdSet]) -> None:
    """Holds every set to a column of one value in a section that is read
    before any section found by it, so the sections can be read in order."""
    place = {section.section: number for number, section in enumerate(sections)}
    by_name = {section.section: section for section in sections}
    sources = {held.name: held for held in id_sets}
    for held in id_sets:
        source = by_name.get(held.section)
        if (
            source is None
            or held.column not in source.columns
            or held.column in source.lists | source.maps
        ):
            raise ReviewPackRulesError(
                f"The set of IDs {held.name} names no column of one value of a section."
            )
    for section in sections:
        for name in section.sets():
            if name == APPLICATION_SET:
                continue
            source_set = sources.get(name)
            if source_set is None or place[source_set.section] >= place[section.section]:
                raise ReviewPackRulesError(
                    f"The section {section.section} is found by a set of IDs that no earlier "
                    "section gives."
                )
            if section.hidden and by_name[source_set.section].restricted:
                raise ReviewPackRulesError(
                    f"The hidden section {section.section} is found by the IDs of a "
                    "restricted section."
                )


def _sections(raw: object, parts: Sequence[str], id_sets: Sequence[IdSet]) -> Tuple[Section, ...]:
    sections = tuple(_section(item, parts) for item in _objects(raw, "sections", MAX_SECTIONS))
    by_name = {section.section: section for section in sections}
    if len(by_name) != len(sections):
        raise ReviewPackRulesError("sections names a section twice.")
    first = sections[0]
    if (
        first.match != MATCH_KEY
        or first.restricted
        or first.hidden
        or APPLICATION_ID_COLUMN not in first.columns
    ):
        raise ReviewPackRulesError(
            "The first section finds the application: it is matched by key, is not "
            f"restricted or hidden and reads {APPLICATION_ID_COLUMN}."
        )
    unused = sorted(set(parts) - {section.part for section in sections if not section.hidden})
    if unused:
        raise ReviewPackRulesError(f"No section is of the part(s) {', '.join(unused)}.")
    _held_sets(sections, id_sets)
    for section in sections:
        if section.absence is None:
            continue
        told_by = by_name.get(section.absence[0])
        if (
            told_by is None
            or section.absence[1] not in told_by.columns
            or told_by.hidden
            or (told_by.restricted and not section.restricted)
        ):
            raise ReviewPackRulesError(
                f"The absence of the section {section.section} names no column of a section "
                "its reader reads."
            )
    return sections


def _question(item: Mapping[str, Any], sections: Mapping[str, Section]) -> QuestionRule:
    _closed(item, _QUESTION_KEYS, "A question")
    section = sections.get(str(item.get("section")))
    if section is None or section.hidden:
        raise ReviewPackRulesError("A question names no section of the file that is shown.")
    where = f"A question of the section {section.section}"
    column = _column_of(item.get("column"), section.columns, f"The column of {where.lower()}")
    match: object = item.get("match", WORD_EQUALS)
    if match not in WORD_MATCHES or (column is None) != (match == NO_ROW):
        raise ReviewPackRulesError(
            f"{where} is matched by one of {', '.join(WORD_MATCHES)} and names a column "
            f"unless it is matched by {NO_ROW}."
        )
    worded = match in (WORD_EQUALS, WORD_STARTS)
    if worded != ("word" in item) or ((match == LIST_NOT_EMPTY) != (column in section.lists)):
        raise ReviewPackRulesError(
            f"{where} names a word of a column of text, or a list and no word, or neither."
        )
    word = _text(item.get("word"), _WORD, f"The word of {where.lower()}") if worded else ""
    subject = _column_of(item.get("subject"), section.columns, f"The subject of {where.lower()}")
    subjects = _texts(item.get("subjects", []), _WORD, f"The subjects of {where.lower()}", 50)
    ask = _text(item.get("ask"), _SENTENCE, f"What {where.lower()} asks")
    if (subject is None) != (not subjects) or ((SUBJECT in ask) != (subject is not None)):
        raise ReviewPackRulesError(
            f"{where} names a subject, the values it may take and {SUBJECT} in what it asks, "
            "or none of the three."
        )
    counted: object = item.get("counted", False)
    if (
        not isinstance(counted, bool)
        or (COUNT in ask) != counted
        or (counted and (subject is not None or match == NO_ROW))
    ):
        raise ReviewPackRulesError(
            f"{where} is counted and holds {COUNT} in what it asks, with no subject, or neither."
        )
    bare = ask.replace(SUBJECT, "").replace(COUNT, "")
    if bare.count("{") or bare.count("}"):
        raise ReviewPackRulesError(f"{where} holds a brace that is not {SUBJECT} or {COUNT}.")
    when = _condition("when", item.get("when"), section, where)
    unless = _condition("unless", item.get("unless"), section, where)
    if (when is not None or unless is not None) and match == NO_ROW:
        raise ReviewPackRulesError(f"{where} is of a section with no row and has no condition.")
    return QuestionRule(
        section.section, column, str(match), word, ask, subject, subjects, when, unless, counted
    )


def _condition(key: str, raw: object, section: Section, where: str) -> Optional[Tuple[str, str]]:
    if raw is None:
        return None
    if not is_json_object(raw):
        raise ReviewPackRulesError(f"{key} of {where.lower()} is an object.")
    _closed(raw, _CONDITION_KEYS, f"{key} of {where.lower()}")
    column = _column_of(raw.get("column"), section.columns, f"The {key} column of {where.lower()}")
    if column is None:
        raise ReviewPackRulesError(f"{key} of {where.lower()} names a column.")
    return column, _text(raw.get("word"), _WORD, f"The {key} word of {where.lower()}")


def _questions(raw: object, sections: Sequence[Section]) -> Tuple[QuestionRule, ...]:
    by_name = {section.section: section for section in sections}
    rules = tuple(_question(item, by_name) for item in _objects(raw, "questions", MAX_QUESTIONS))
    seen = [(rule.section, rule.column, rule.match, rule.word) for rule in rules]
    if len(set(seen)) != len(seen):
        raise ReviewPackRulesError("questions names one word of one column twice.")
    return rules


def _not_in_pack(raw: object) -> Tuple[NotInPack, ...]:
    found: List[NotInPack] = []
    for item in _objects(raw, "notInPack", MAX_VALUES):
        _closed(item, _NOT_IN_PACK_KEYS, "An entry of notInPack")
        found.append(
            NotInPack(
                _text(item.get("what"), _SENTENCE, "What an entry of notInPack names"),
                _text(item.get("readWith"), _SENTENCE, "readWith of an entry of notInPack"),
            )
        )
    return tuple(found)


def parse_rules(text: str) -> ReviewPackRules:
    """The rules ``text`` holds, or ``ReviewPackRulesError`` naming what it lacks."""
    if len(text.encode("utf-8")) > MAX_RULES_BYTES:
        raise ReviewPackRulesError(f"The rules file is larger than {MAX_RULES_BYTES} bytes.")
    try:
        document: object = json.loads(text)
    except ValueError as error:
        raise ReviewPackRulesError("The rules file is not JSON.") from error
    if not is_json_object(document):
        raise ReviewPackRulesError("The rules file is not an object.")
    _closed(document, _KEYS, "The rules file")
    missing = sorted(_KEYS - {"$comment"} - set(document))
    if missing:
        raise ReviewPackRulesError(f"The rules file lacks {', '.join(missing)}.")
    max_rows = _whole(document.get("maxRows"), 1, MAX_ROWS, "maxRows")
    parts = _parts(document.get("parts"))
    id_sets = _id_sets(document.get("idSets"))
    sections = _sections(document.get("sections"), [part.part for part in parts], id_sets)
    return ReviewPackRules(
        default_rows=_whole(document.get("defaultRows"), 1, max_rows, "defaultRows"),
        max_rows=max_rows,
        max_applications=_whole(
            document.get("maxApplications"), 1, MAX_APPLICATIONS, "maxApplications"
        ),
        parts=parts,
        id_sets=id_sets,
        sections=sections,
        questions=_questions(document.get("questions"), sections),
        not_in_pack=_not_in_pack(document.get("notInPack")),
    )


@lru_cache(maxsize=1)
def load_rules() -> ReviewPackRules:
    """The rules the package ships."""
    text = resources.files("ardoq_sync.review_pack").joinpath(RULES_FILE).read_text("utf-8")
    return parse_rules(text)
