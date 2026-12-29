"""The review pack of one application (ADR 0078): what the curated views hold
of it, as one answer.

``build_pack`` is the one builder; the API resource and the MCP tool both call
it. It is given a way to read a section's view (``SectionReader``, which the
data source answers) and reads each section of the rules
(``ardoq_sync.review_pack.rules``): first the section that finds the
application by its key, then the other sections, each after the sections
whose IDs it is found by. A section found by the key is one statement. A
section found by IDs is one statement for each ``IDS_A_STATEMENT`` of them,
at most ``STATEMENTS_A_SECTION``, whose rows are put back in the section's
order before its limit is applied; no statement binds more IDs to one column
than the API lets a caller name. ``most_statements`` says how many statements
a pack can make, which the rules alone decide, whatever the application; a
few run at once, each is bound by the caller's limit, and the whole pack by a
number of seconds.

A section finds its rows by the key, by the enterprise entity IDs that carry
it, or by the IDs an earlier section returned (the design elements of the
application, the resources it runs on, the risks tied to it). Nothing is found
by a name.

The pack repeats the rows of the views. It keeps every column, a null as a
null and a status word as the view wrote it; it adds no status, no score of its own and
no verdict. To a row of a section found by several sets of IDs it adds one
field, ``found_on``, which names the set. The only other text of its own is
the questions and what each section says an absence of rows means, which come
from the rules file and repeat no value of a row but a subject the rules list
and a count of rows.

A section the rules mark restricted is read only for a caller who may read
what the exposure views hold. For any other caller it is not read at all: the
pack says that it was withheld and by which scope, and so cannot say whether
it would have held a row. The IDs such a section would have given are not
searched by either, and the sections found by them say so. The same caller is
shown no entry of a record of which source supplied an attribute that would
say an intelligence attribute was set.

Nothing here imports the web framework, so the MCP server builds a pack
without it.
"""

import asyncio
import itertools
import json
import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import (
    Any,
    Callable,
    Coroutine,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TypeVar,
    cast,
)

from ardoq_sync.api import SCOPE_INTEL
from ardoq_sync.api.core.querying import (
    MAX_IN_VALUES,
    FieldType,
    Filter,
    Op,
    Query,
    Repository,
    SortKey,
)
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.review_pack.rules import (
    APPLICATION_ID_COLUMN,
    APPLICATION_SET,
    COUNT,
    FOUND_ON,
    MATCH_ALL,
    MATCH_KEY,
    NO_ROW,
    SUBJECT,
    WHERE_IN,
    QuestionRule,
    ReviewPackRules,
    ReviewPackRulesError,
    Section,
    load_rules,
)

# The form of an application's key: the number of a ServiceNow business application.
APPLICATION_KEY_PATTERN = r"^APM[0-9]{5,20}$"
STATE_READ = "read"
STATE_WITHHELD = "withheld"
# How the IDs of one set stood when a section was searched by them.
IDS_COMPLETE = "complete"
IDS_CUT = "cut"
IDS_WITHHELD = "withheld"
# The scope that reads a restricted section.
RESTRICTED_SCOPE = SCOPE_INTEL
# The attributes of an entity only a caller with that scope is shown, and whose
# entry in the record of which source supplied each attribute is hidden with
# them: the entry would say that the attribute was set.
INTEL_ATTRIBUTES: Tuple[str, ...] = (
    "exploitation_state",
    "inherent_risk_score",
    "vr_remediation_status",
    "vr_open_vit_count",
    "vr_critical_vit_count",
    "vr_overdue_sla_count",
    "vr_max_risk_score",
)
STATEMENT = (
    "This pack repeats what the curated views hold of the application, each row with the "
    "columns of its view. It approves nothing, rejects nothing and gives no score of its "
    "own. A status of None found, Not reported or Not read is the view's own word. A section "
    "with no row is not by itself a finding of none: empty_means of the section says what no "
    "row means there, and absence_read_from, where it is set, names the status that says whether "
    "nothing was found, nothing was reported or the sources were not read. The one field "
    "the pack adds to a row is found_on, in the sections found by IDs: it names which IDs "
    "of searched_by the row was found by. Rows are found by the key and by IDs, never by a "
    "name."
)
# How many statements of one pack run at once: a pack leaves the other
# readers of the warehouse their share of its threads.
STATEMENTS_AT_ONCE = 4
# How many IDs one statement binds to one column: what the API lets a caller
# name in one list. A longer list is read in several statements.
IDS_A_STATEMENT = MAX_IN_VALUES
# How many statements one section may be read in. Rules whose bounds could
# need more are refused before anything is read.
STATEMENTS_A_SECTION = 8
# How long one pack may take, where the caller sets no other bound.
DEFAULT_PACK_SECONDS = 60.0
# The section that reads the application's own record.
RECORD_SECTION = "application"
# The status of a live record. The canonical model's word, said again here
# because the API imports nothing of that model; a test holds the two equal.
LIVE_RECORD = "ACTIVE"
# What a question says in place of a subject the rules do not list.
UNNAMED_SUBJECT = "part the row names"

_T = TypeVar("_T")
ColumnMap = Mapping[str, Tuple[str, FieldType]]
# The rows of one section's view, or None where the deployment has no Gold schema.
SectionReader = Callable[[str], Optional[Repository]]


class ReviewPackError(Exception):
    """A pack could not be built."""


class ApplicationNotFound(ReviewPackError):
    """No Business Application of the curated data carries the key."""


class ReviewNotWritten(ReviewPackError):
    """A Business Application carries the key, and no run wrote its review yet."""


class ReviewPackNotConfigured(ReviewPackError):
    """The deployment has no curated views to read a pack from."""


class ReviewPackTimedOut(ReviewPackError):
    """The views did not answer within the time one pack is given."""


def provenance_without_intel(provenance: Mapping[str, Any]) -> Dict[str, Any]:
    """``provenance``, the record of which source supplied each attribute of
    an entity, without the entries of the intelligence attributes."""
    return {name: source for name, source in provenance.items() if name not in INTEL_ATTRIBUTES}


def column_map(section: Section) -> ColumnMap:
    """Each column ``section`` reads with the expression and the type it is read
    as: a list or a map as JSON text, a date as text, a count as a number."""
    columns: Dict[str, Tuple[str, FieldType]] = {}
    for name in section.columns:
        if name in section.lists or name in section.maps:
            columns[name] = (f"to_json({name})", FieldType.STRING)
        elif name in section.numbers:
            columns[name] = (name, FieldType.INTEGER)
        elif name in section.times:
            columns[name] = (name, FieldType.DATETIME)
        elif name in section.dates:
            columns[name] = (f"CAST({name} AS STRING)", FieldType.STRING)
        else:
            columns[name] = (name, FieldType.STRING)
    return columns


def _decoded(value: object) -> object:
    """A list or a map read as JSON text; text that is no JSON is no value."""
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return None


def _row(section: Section, record: Mapping[str, Any], with_intel: bool) -> Dict[str, Any]:
    """One row with every column of the section: a column the record lacks is
    null, as the view left it."""
    row: Dict[str, Any] = {}
    for name in section.columns:
        value: object = record.get(name)
        if name in section.lists or name in section.maps:
            value = _decoded(value)
            if name in section.maps and not with_intel and isinstance(value, dict):
                value = provenance_without_intel(cast(Dict[str, Any], value))
        elif isinstance(value, datetime):
            value = value.isoformat()
        row[name] = value
    return row


@dataclass
class _Ids:
    """The sets of IDs the sections are found by, as the reads give them."""

    held: Dict[str, List[str]] = field(default_factory=dict[str, List[str]])
    # The sets drawn from a section that was cut: more IDs matched than these.
    cut: Dict[str, bool] = field(default_factory=dict[str, bool])
    # The cut sets a higher limit of rows a section would give more IDs of.
    more_with_limit: Dict[str, bool] = field(default_factory=dict[str, bool])

    def of(self, names: Sequence[str]) -> Tuple[str, ...]:
        """Every ID of the sets ``names`` that were read, once."""
        found: Dict[str, None] = {}
        for name in names:
            for value in self.held.get(name, ()):
                found[value] = None
        return tuple(found)

    def set_of(self, names: Sequence[str], value: object) -> Optional[str]:
        """The first of ``names`` whose set holds ``value``."""
        for name in names:
            if value in self.held.get(name, ()):
                return name
        return None


def _id_lists(section: Section, ids: _Ids) -> List[Tuple[str, Tuple[str, ...]]]:
    """Each column ``section`` is found by with the IDs it may hold: none of
    them where a set it is found by holds nothing, so that no row can match."""
    lists: List[Tuple[str, Tuple[str, ...]]] = []
    if section.match in (MATCH_KEY, MATCH_ALL):
        return lists
    found_by = [(section.match_column, section.match_of)]
    if section.also is not None:
        found_by.append(section.also)
    for column, names in found_by:
        lists.append((column, ids.of(names)))
    return lists


def _pieces(values: Sequence[str]) -> List[Tuple[str, ...]]:
    """``values`` in lists of at most ``IDS_A_STATEMENT``, in their order."""
    return [tuple(piece) for piece in itertools.batched(values, IDS_A_STATEMENT)]


def section_queries(section: Section, key: str, ids: _Ids, limit: int) -> List[Query]:
    """The reads of ``section`` for the application: its rows in the section's
    order, at most ``limit`` and one more each. One read, but for a section
    found by more IDs than one statement binds: then one for each list of
    ``IDS_A_STATEMENT`` of them, which between them name every ID once. None
    where it is found by IDs and there is none to find it by: a column with
    no ID has no list, so there is no statement to make."""
    lists = _id_lists(section, ids)
    fixed: List[Filter] = []
    if section.match == MATCH_KEY:
        fixed.append(Filter(section.match_column, Op.EQ, key))
    if section.where is not None:
        op = Op.IN if section.where.op == WHERE_IN else Op.NIN
        fixed.append(Filter(section.where.column, op, section.where.values))
    sort = tuple(SortKey(name) for name in section.sort)
    queries: List[Query] = []
    for chosen in itertools.product(*(_pieces(values) for _, values in lists)):
        found_by = [
            Filter(column, Op.IN, piece) for (column, _), piece in zip(lists, chosen, strict=True)
        ]
        queries.append(Query(filters=(*found_by, *fixed), sort=sort, limit=limit))
    return queries


def _most_ids(names: Sequence[str], rules: ReviewPackRules) -> int:
    """How many IDs the sets ``names`` can hold between them: an application
    for each the pack reads, and of any other set an ID for each row read."""
    return sum(
        rules.max_applications if name == APPLICATION_SET else rules.max_rows for name in names
    )


def most_statements_of(section: Section, rules: ReviewPackRules) -> int:
    """The most statements ``section`` can be read in under ``rules``."""
    if section.match in (MATCH_KEY, MATCH_ALL):
        return 1
    count = math.ceil(_most_ids(section.match_of, rules) / IDS_A_STATEMENT)
    if section.also is not None:
        count *= math.ceil(_most_ids(section.also[1], rules) / IDS_A_STATEMENT)
    return count


def most_statements(rules: ReviewPackRules, with_restricted: bool) -> int:
    """The most statements one pack can make under ``rules``, whatever the
    application: for a caller who reads the restricted sections, or not."""
    return sum(
        most_statements_of(section, rules)
        for section in rules.sections
        if with_restricted or not section.restricted
    )


def checked_rules(rules: ReviewPackRules) -> ReviewPackRules:
    """``rules``, refused where a section could need more statements than one
    section is read in."""
    for section in rules.sections:
        if most_statements_of(section, rules) > STATEMENTS_A_SECTION:
            raise ReviewPackRulesError(
                f"The section {section.section} could be found by more IDs than "
                f"{STATEMENTS_A_SECTION} statements of {IDS_A_STATEMENT} hold."
            )
    return rules


def _in_order(section: Section, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``rows`` in the order the section's view is read in: by its sort
    columns, a null after every value."""

    def place(row: Mapping[str, Any]) -> Tuple[Tuple[bool, Any], ...]:
        return tuple((row.get(name) is None, row.get(name)) for name in section.sort)

    return sorted(rows, key=place)


@dataclass(frozen=True)
class _Read:
    """What one section's read gave: its rows, cut to the limit, whether more
    matched, and how the sets of IDs it was found by stood."""

    section: Section
    rows: List[Dict[str, Any]]
    has_more: bool
    searched_by: Tuple[Dict[str, Any], ...] = ()


@dataclass(frozen=True)
class _Pack:
    """What every read of one pack is given."""

    reader: SectionReader
    rules: ReviewPackRules
    key: str
    with_intel: bool
    # The statements that run at once, each taking a place.
    places: asyncio.Semaphore


def _reads(pack: _Pack, section: Section) -> Repository:
    """The rows of the view of ``section``."""
    repository = pack.reader(section.section)
    if repository is None:
        raise ReviewPackNotConfigured(
            "The canonical model's Gold schema is not configured, so there is no view to "
            "read a review pack from."
        )
    return repository


async def _fetch(pack: _Pack, section: Section, ids: _Ids, limit: int) -> List[Dict[str, Any]]:
    """The rows of ``section`` in its order: at most ``limit`` and one more of
    each statement it is read in, so more than ``limit`` where more match."""
    repository = _reads(pack, section)

    async def one(query: Query) -> List[Mapping[str, Any]]:
        async with pack.places:
            return list(await repository.fetch(query))

    queries = section_queries(section, pack.key, ids, limit)
    answers = await _together([one(query) for query in queries])
    rows = [_row(section, record, pack.with_intel) for answer in answers for record in answer]
    if len(answers) > 1:
        rows = _in_order(section, rows)
    if section.found_on:
        for row in rows:
            name = ids.set_of(section.match_of, row.get(section.match_column))
            row[FOUND_ON] = None if name is None else pack.rules.set_word(name)
    return rows


def _searched_by(pack: _Pack, section: Section, ids: _Ids) -> Tuple[Dict[str, Any], ...]:
    """Each set of IDs ``section`` is found by: where the IDs came from, how
    many there were, and whether the set was whole, cut or withheld."""
    stated: List[Dict[str, Any]] = []
    for name in section.sets():
        drawn = None if name == APPLICATION_SET else pack.rules.id_set(name)
        # A hidden section is shown in no part, so it is not named here.
        source = None if drawn is None or pack.rules.section(drawn.section).hidden else drawn
        if name not in ids.held:
            state = IDS_WITHHELD
        elif ids.cut.get(name, False):
            state = IDS_CUT
        else:
            state = IDS_COMPLETE
        stated.append(
            {
                "ids": name,
                "found_on": pack.rules.set_word(name),
                "from_section": None if source is None else source.section,
                "whole_in": None if drawn is None else drawn.whole_in,
                "state": state,
                "count": len(ids.held.get(name, ())),
                "requires": RESTRICTED_SCOPE if state == IDS_WITHHELD else None,
            }
        )
    return tuple(stated)


def _entities(rows: Sequence[Mapping[str, Any]]) -> List[str]:
    """The applications the rows name, each once, in the rows' order."""
    found: Dict[str, None] = {}
    for row in rows:
        entity = row.get(APPLICATION_ID_COLUMN)
        if isinstance(entity, str) and entity:
            found[entity] = None
    return list(found)


def _of(rows: Sequence[Dict[str, Any]], entities: Sequence[str]) -> List[Dict[str, Any]]:
    return [row for row in rows if row.get(APPLICATION_ID_COLUMN) in entities]


def _section_body(read: _Read) -> Dict[str, Any]:
    section = read.section
    absence = section.absence
    return {
        "section": section.section,
        "view": section.view,
        "state": STATE_READ,
        "basis_column": section.basis,
        "source_column": section.source,
        "read_in_column": section.read_in,
        "searched_by": list(read.searched_by),
        "rows": read.rows,
        "returned": len(read.rows),
        "has_more": read.has_more,
        "empty_means": section.empty_means,
        "absence_read_from": (
            None if absence is None else {"section": absence[0], "column": absence[1]}
        ),
    }


def _withheld_body(section: Section) -> Dict[str, Any]:
    return {
        "section": section.section,
        "view": section.view,
        "state": STATE_WITHHELD,
        "requires": RESTRICTED_SCOPE,
    }


def _asked(rule: QuestionRule, row: Optional[Mapping[str, Any]], count: int) -> str:
    """The text of ``rule``. The subject of ``row`` is repeated only when it is
    one the rules list, and the count is a number of rows: no other value of a
    row reaches a question."""
    text = rule.ask.replace(COUNT, str(count))
    if rule.subject is None:
        return text
    subject: object = None if row is None else row.get(rule.subject)
    named = subject if isinstance(subject, str) and subject in rule.subjects else UNNAMED_SUBJECT
    return text.replace(SUBJECT, named)


def _questions_of(read: _Read, rules: Sequence[QuestionRule]) -> List[Dict[str, Any]]:
    """The questions of one section: of a section with no row, of each row
    that fits a rule, and once, with their number, of the rows that fit a
    counted rule, at the first of them."""
    asked: List[Dict[str, Any]] = []

    def ask(rule: QuestionRule, place: Optional[int], count: int) -> None:
        row = None if place is None else read.rows[place - 1]
        asked.append(
            {
                "part": read.section.part,
                "section": read.section.section,
                "view": read.section.view,
                "column": rule.column,
                "status": rule.status,
                "row": place,
                "rows": count,
                "question": _asked(rule, row, count),
            }
        )

    if not read.rows:
        for rule in rules:
            if rule.match == NO_ROW:
                ask(rule, None, 0)
        return asked
    counted: Dict[int, int] = {
        number: sum(1 for row in read.rows if rule.fits(row))
        for number, rule in enumerate(rules)
        if rule.counted
    }
    for place, row in enumerate(read.rows, start=1):
        for number, rule in enumerate(rules):
            if not rule.fits(row):
                continue
            if not rule.counted:
                ask(rule, place, 1)
            elif counted[number]:
                ask(rule, place, counted[number])
                # Asked once: no later row of the rule asks it again.
                counted[number] = 0
    return asked


def questions(rules: ReviewPackRules, reads: Sequence[_Read]) -> List[Dict[str, Any]]:
    """The questions of the sections that were read, in the order of the
    sections and of their rows, numbered from one."""
    asked: List[Dict[str, Any]] = []
    for read in reads:
        of_section = [rule for rule in rules.questions if rule.section == read.section.section]
        for question in _questions_of(read, of_section):
            asked.append({"number": len(asked) + 1, **question})
    return asked


def _rest(read: _Read, rules: ReviewPackRules, ids: _Ids, rows: int) -> str:
    """What a cut section does not hold, and where it can be read: of a
    section more rows match than it returned, and of each set of IDs it was
    searched by that was not whole. A higher limit is advised only where it
    would read more."""
    section = read.section
    said: List[str] = []
    if read.has_more:
        found_by = (
            "every row"
            if section.match == MATCH_ALL
            else f"the rows whose {section.match_column} names what the section is found by"
        )
        more = (
            f"Ask again with a limit of up to {rules.max_rows} rows a section; past that, read"
            if rows < rules.max_rows
            else f"{rules.max_rows} rows a section is the most the pack reads: read"
        )
        said.append(
            f"More rows match than were returned. {more} {found_by} of the view "
            f"{section.view}. A question is asked only of a row that was returned."
        )
    for entry in read.searched_by:
        if entry["state"] != IDS_CUT:
            continue
        name = str(entry["ids"])
        column = section.match_column
        if section.also is not None and name not in section.match_of:
            column = section.also[0]
        advice = (
            f"Ask again with a limit of up to {rules.max_rows} rows a section to search by "
            "more of them."
            if ids.more_with_limit.get(name, False)
            else "No limit of rows a section makes the pack read more of them."
        )
        said.append(
            f"The section was searched by {entry['count']} IDs of the set {name} "
            f"({entry['found_on']}), and more may belong to the set than the pack read: "
            "nothing was searched for on the rest, and no row here says nothing of them. "
            f"{advice} Every ID of the set is in {entry['whole_in']}; read the view "
            f"{section.view} by its column {column} for the rest."
        )
    return " ".join(said)


def _cut(
    rules: ReviewPackRules, reads: Sequence[_Read], ids: _Ids, rows: int
) -> List[Dict[str, Any]]:
    return [
        {
            "part": read.section.part,
            "section": read.section.section,
            "view": read.section.view,
            "returned": len(read.rows),
            "applications_read": None,
            "rest": _rest(read, rules, ids, rows),
        }
        for read in reads
        if read.has_more or any(entry["state"] == IDS_CUT for entry in read.searched_by)
    ]


def _too_many_applications(
    first: Section, rules: ReviewPackRules, seen: int, read: int
) -> Dict[str, Any]:
    """The entry of a key more applications carry than the pack read, or may:
    ``seen`` applications were found before the rows of the key were cut."""
    by_key = [
        section.section
        for section in rules.sections[1:]
        if section.match == MATCH_KEY and not section.hidden
    ]
    why = (
        f"More Business Applications carry the key than the {rules.max_applications} the "
        "pack reads, the first by enterprise entity ID"
        if seen > rules.max_applications
        else (
            f"The rows of the key were cut at {rules.max_rows} before every Business "
            "Application that carries it was seen, so more may carry it than the pack read"
        )
    )
    return {
        "part": first.part,
        "section": first.section,
        "view": first.view,
        "returned": None,
        "applications_read": read,
        "rest": (
            f"{why}: applications lists those it read. Read the others in the view "
            f"{first.view} by their {first.match_column}. The sections found by the key "
            f"itself ({', '.join(by_key)}) hold the rows of every application that carries "
            "it, also of those not listed. A key two applications share is a data quality "
            "finding of its own."
        ),
    }


def checked_limit(limit: Optional[int], rules: ReviewPackRules) -> int:
    """``limit`` as the rules bound it; the rules' default when none is given."""
    if limit is None:
        return rules.default_rows
    if isinstance(limit, bool) or not 1 <= limit <= rules.max_rows:
        raise ValueError(f"A section holds from 1 to {rules.max_rows} rows.")
    return limit


def checked_seconds(seconds: float) -> float:
    """``seconds``, refused where it is no time a pack can be given: a pack
    with no time is never read, and one with no end is not bound."""
    if isinstance(seconds, bool) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("A review pack is given a number of seconds above zero.")
    return seconds


async def _together(reads: Sequence[Coroutine[Any, Any, _T]]) -> List[_T]:
    """Every read's answer. When one fails the others are stopped before the
    failure is raised: none is left to run for a pack nobody is given."""
    tasks = [asyncio.ensure_future(read) for read in reads]
    try:
        return list(await asyncio.gather(*tasks))
    except BaseException:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise


def _waves(sections: Sequence[Section], rules: ReviewPackRules) -> List[List[Section]]:
    """``sections`` in the groups they are read in: each section after every
    section whose IDs it is found by. The rules list a section after those."""
    wanted = {section.section for section in sections}
    depth: Dict[str, int] = {}
    for section in sections:
        sources = [rules.id_set(name).section for name in section.sets() if name != APPLICATION_SET]
        depth[section.section] = 1 + max(
            (depth[source] for source in sources if source in wanted), default=0
        )
    return [
        [section for section in sections if depth[section.section] == wave]
        for wave in range(1, max(depth.values(), default=0) + 1)
    ]


def _take_ids(rules: ReviewPackRules, read: _Read, ids: _Ids, rows: int) -> None:
    """Keeps the IDs the rows of ``read`` give to the sets drawn from it, and
    whether each set is whole. A set that is not would hold more under a higher
    limit only where a section that is shown, read to the caller's limit of
    ``rows``, was cut below the rules' bound on the way to it."""
    cut_before = [str(entry["ids"]) for entry in read.searched_by if entry["state"] == IDS_CUT]
    cut_here = read.has_more and not read.section.hidden and rows < rules.max_rows
    for held in rules.id_sets:
        if held.section != read.section.section:
            continue
        found: Dict[str, None] = {}
        for row in read.rows:
            value = row.get(held.column)
            if isinstance(value, str) and value:
                found[value] = None
        ids.held[held.name] = list(found)
        ids.cut[held.name] = read.has_more or bool(cut_before)
        ids.more_with_limit[held.name] = cut_here or any(
            ids.more_with_limit.get(name, False) for name in cut_before
        )


async def _is_known(pack: _Pack) -> bool:
    """Whether a live Business Application carries the key. The coverage view
    holds what the last run stored; the view of the entities answers as the
    model is now. The columns read are shown to every reader as they are."""
    repository = _reads(pack, pack.rules.section(RECORD_SECTION))
    query = Query(
        filters=(
            Filter("dog_tag_apm", Op.EQ, pack.key),
            Filter("csdm_class", Op.EQ, BUSINESS_APPLICATION),
            Filter("current_record_status", Op.EQ, LIVE_RECORD),
        ),
        sort=(SortKey("dog_tag_apm"),),
        limit=1,
    )
    return bool(await repository.fetch(query))


async def _built(pack: _Pack, rows: int) -> Dict[str, Any]:
    held = pack.rules
    first = held.sections[0]
    ids = _Ids()
    # Read to the rules' own bound, whatever the caller's limit: every
    # application that carries the key must be seen before any other read.
    found = await _fetch(pack, first, ids, held.max_rows)
    every = _entities(found)
    if not found and await _is_known(pack):
        raise ReviewNotWritten(
            f"The curated data holds a Business Application with the key {pack.key}, and its "
            "review is not written yet. Task 5 of the canonical job (canonical_gold_reconcile) "
            "writes the coverage a pack begins with, for every application the newest load "
            "holds. Ask again once it has succeeded."
        )
    if not every:
        raise ApplicationNotFound(
            f"No Business Application of the curated data carries the key {pack.key}."
        )
    entities = sorted(every)[: held.max_applications]
    ids.held[APPLICATION_SET] = entities
    of_these = _of(found, entities)
    reads: Dict[str, _Read] = {first.section: _Read(first, of_these[:rows], len(of_these) > rows)}
    wanted = [section for section in held.sections[1:] if pack.with_intel or not section.restricted]

    async def one(section: Section) -> _Read:
        # A hidden section is read for its IDs alone, to the rules' own bound.
        most = held.max_rows if section.hidden else rows
        searched_by = _searched_by(pack, section, ids)
        answer = await _fetch(pack, section, ids, most)
        return _Read(section, answer[:most], len(answer) > most, searched_by)

    for wave in _waves(wanted, held):
        for read in await _together([one(section) for section in wave]):
            reads[read.section.section] = read
            _take_ids(held, read, ids, rows)
    shown = [section for section in held.sections if not section.hidden]
    in_order = [reads[section.section] for section in shown if section.section in reads]
    cut = _cut(held, in_order, ids, rows)
    if len(every) > held.max_applications or len(found) > held.max_rows:
        cut.insert(0, _too_many_applications(first, held, len(every), len(entities)))
    return {
        "application_key": pack.key,
        "applications": entities,
        "statement": STATEMENT,
        "section_limit": rows,
        "parts": [
            {
                "part": part.part,
                "title": part.title,
                "sections": [
                    _section_body(reads[section.section])
                    if section.section in reads
                    else _withheld_body(section)
                    for section in shown
                    if section.part == part.part
                ],
            }
            for part in held.parts
        ],
        "questions": questions(held, in_order),
        "cut": cut,
        "withheld": [
            {"part": section.part, "section": section.section, "requires": RESTRICTED_SCOPE}
            for section in shown
            if section.section not in reads
        ],
        "not_in_pack": [
            {"what": entry.what, "read_with": entry.read_with} for entry in held.not_in_pack
        ],
    }


async def build_pack(
    reader: SectionReader,
    application_key: str,
    may_read_restricted: bool,
    limit: Optional[int] = None,
    rules: Optional[ReviewPackRules] = None,
    seconds: float = DEFAULT_PACK_SECONDS,
) -> Dict[str, Any]:
    """The review pack of the application ``application_key``.

    ``reader`` answers the rows of a section's view; ``may_read_restricted``
    says whether the caller reads the restricted sections; ``limit`` bounds
    the rows of each section and ``seconds`` the time of the whole pack; a
    ``ValueError`` where either is no bound, and where the rules could need
    more statements for a section than one is read in.
    ``ApplicationNotFound`` when no application carries the key,
    ``ReviewNotWritten`` when one does and no run wrote its coverage yet,
    ``ReviewPackNotConfigured`` when there is no view to read,
    ``ReviewPackTimedOut`` when the views did not answer in time: the reads
    still running are stopped and no part of a pack is given.
    """
    held = checked_rules(rules or load_rules())
    rows = checked_limit(limit, held)
    deadline = asyncio.timeout(checked_seconds(seconds))
    try:
        async with deadline:
            pack = _Pack(
                reader,
                held,
                application_key,
                may_read_restricted,
                asyncio.Semaphore(STATEMENTS_AT_ONCE),
            )
            return await _built(pack, rows)
    except TimeoutError as error:
        if not deadline.expired():
            raise
        raise ReviewPackTimedOut(
            f"The curated views did not answer the review pack within {seconds:g} seconds. "
            "Nothing of it is given; ask again, or with a lower limit of rows a section."
        ) from error
