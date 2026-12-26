"""What the curated data answers of the four review questions (ADR 0071).

``data/review_expected.json`` lists, for the reference application, the facts
a reviewer needs under each question, one fact on a line. A fact names what
the Gold views must hold for it, in one of three forms:

- ``{"relationship": [source, type, target]}``: a row of the current
  relationships view between the entities of those names. Where a name is
  the name of several entities, ``"source_type"`` or ``"target_type"`` says
  which, by its entity type; without it the fact is reported as ambiguous
  and is never matched to whichever came first;
- ``{"entity": name, "has": {column: value}}``: a row of the current entity
  view of that name with those values, and, with ``"from"``, with that source
  as the provenance of each column;
- ``{"row": [values]}``: a row of a Gold view that holds every value, an
  enterprise ID read as the name of its entity. With ``"in"`` it is a row of
  that view and no other. Without, any view will do: that is for what no
  view holds yet, and a row the data holds today always names its view.

A fact is ``answered`` when everything it names is found, ``partly`` when some
of it is, and ``missing`` when none is. A fact that is not answered today
says so on its own line, with ``"today"`` and the reason as ``"gap"``: those
lines are the known gaps. A fact that is partly answered also says which of
the things it names are not found today, with ``"today": "missing"`` on each:
the others are held, each by itself, so one of them lost is a loss though the
fact is still partly answered, and one of the missing found is a gain.
``problems`` then holds the file to the data both
ways: an answered fact that is lost is a problem, and so is a gap that has
closed while its line still says otherwise, so the list never claims a gap
the data no longer has. Closing a gap is an edit of that fact's one line.
"""

import dataclasses
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from _fakewarehouse_state import Row
from _review_run import STAND_IN_NOTICE, ReviewRun

from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object

EXPECTED = Path(__file__).parent / "data" / "review_expected.json"

ANSWERED, PARTLY, MISSING = "answered", "partly", "missing"
STATUSES: Tuple[str, ...] = (ANSWERED, PARTLY, MISSING)
_DOCUMENT_KEYS = frozenset({"about", "application", "questions", "facts"})
_FACT_KEYS = frozenset({"id", "question", "fact", "find", "today", "gap"})
_FIND_FORMS: Mapping[str, frozenset[str]] = {
    "relationship": frozenset({"relationship", "source_type", "target_type", "today"}),
    "entity": frozenset({"entity", "has", "from", "today"}),
    "row": frozenset({"row", "in", "today"}),
}
_ENTITY_ID_SUFFIX = "enterprise_entity_id"
_PROVENANCE = "_attr_provenance"
_SOURCES = "contributing_sources"


class ExpectedFileError(ValueError):
    """The expected file does not say what it must."""


@dataclasses.dataclass(frozen=True)
class Fact:
    """One expected fact: what must be found, and what is found of it today."""

    id: str
    question: str
    text: str
    find: Tuple[Mapping[str, Any], ...]
    today: str = ANSWERED
    gap: str = ""


@dataclasses.dataclass(frozen=True)
class Expected:
    """The expected file: the application, the questions in order and the facts."""

    application_key: str
    application_name: str
    questions: Tuple[Tuple[str, str], ...]
    facts: Tuple[Fact, ...]


@dataclasses.dataclass(frozen=True)
class Found:
    """One thing a fact names: whether the data holds it, and from which source."""

    find: Mapping[str, Any]
    held: bool
    basis: str = ""
    # Why it could not be looked for at all, such as a name several entities share.
    problem: str = ""


@dataclasses.dataclass(frozen=True)
class Finding:
    """One fact against the data."""

    fact: Fact
    found: Tuple[Found, ...]

    @property
    def status(self) -> str:
        held = sum(1 for item in self.found if item.held)
        if held == len(self.found):
            return ANSWERED
        return PARTLY if held else MISSING


def _closed(held: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(held) - allowed)
    if unknown:
        raise ExpectedFileError(f"{where} has the unknown key(s) {', '.join(unknown)}.")


def _fact(raw: object, questions: Sequence[str], seen: Sequence[str]) -> Fact:
    if not is_json_object(raw):
        raise ExpectedFileError("A fact is an object.")
    where = f"Fact {raw.get('id')!r}"
    _closed(raw, _FACT_KEYS, where)
    identifier, question, text, find = (raw.get(k) for k in ("id", "question", "fact", "find"))
    if not (isinstance(identifier, str) and identifier) or identifier in seen:
        raise ExpectedFileError(f"{where} needs an id of its own.")
    if question not in questions:
        raise ExpectedFileError(f"{where} names no question of the file.")
    if not (isinstance(text, str) and text.strip()):
        raise ExpectedFileError(f"{where} states no fact.")
    if not (is_json_array(find) and find):
        raise ExpectedFileError(f"{where} names nothing to find.")
    for item in find:
        _check_find(item, where)
    today, gap = raw.get("today", ANSWERED), raw.get("gap", "")
    if today not in STATUSES or not isinstance(gap, str):
        raise ExpectedFileError(f"{where} has a today that is not one of {', '.join(STATUSES)}.")
    if (today == ANSWERED) != (not gap.strip()):
        raise ExpectedFileError(
            f"{where}: a fact that is not answered today gives its gap, and an answered one none."
        )
    marked = sum(1 for item in find if is_json_object(item) and "today" in item)
    if marked and (today != PARTLY or marked == len(find)):
        raise ExpectedFileError(
            f"{where}: only a partly answered fact marks what is missing of it, and never all."
        )
    return Fact(identifier, str(question), text, tuple(find), str(today), gap)


def _check_find(item: object, where: str) -> None:
    if not is_json_object(item):
        raise ExpectedFileError(f"{where}: what to find is an object.")
    form = next((name for name in _FIND_FORMS if name in item), None)
    if form is None:
        raise ExpectedFileError(f"{where}: what to find is a relationship, an entity or a row.")
    _closed(item, _FIND_FORMS[form], where)
    if item.get("today", MISSING) != MISSING:
        raise ExpectedFileError(f"{where}: a thing to find is marked only as missing today.")
    for key in ("source_type", "target_type", "in"):
        if not isinstance(item.get(key, ""), str) or item.get(key) == "":
            raise ExpectedFileError(f"{where}: {key} is text.")
    value = item[form]
    if form == "relationship":
        if not (
            is_json_array(value) and len(value) == 3 and all(isinstance(v, str) for v in value)
        ):
            raise ExpectedFileError(f"{where}: a relationship is [source, type, target].")
    elif form == "entity":
        has = item.get("has")
        if not (isinstance(value, str) and is_json_object(has) and has):
            raise ExpectedFileError(f"{where}: an entity is a name and the columns it has.")
        if not isinstance(item.get("from", ""), str):
            raise ExpectedFileError(f"{where}: an entity's source is text.")
    elif not (is_json_array(value) and value):
        raise ExpectedFileError(f"{where}: a row is a list of the values it holds.")


def load_expected(path: Path = EXPECTED) -> Expected:
    """The expected file, or ``ExpectedFileError`` where it is not well formed."""
    document: object = json.loads(path.read_text("ascii"))
    if not is_json_object(document):
        raise ExpectedFileError("The expected file is an object.")
    _closed(document, _DOCUMENT_KEYS, "The expected file")
    application, questions, facts = (document.get(k) for k in ("application", "questions", "facts"))
    if not (is_json_object(application) and is_json_array(questions) and is_json_array(facts)):
        raise ExpectedFileError("The expected file names an application, questions and facts.")
    asked: List[Tuple[str, str]] = []
    for question in questions:
        if not (is_json_object(question) and set(question) == {"id", "question"}):
            raise ExpectedFileError("A question is an id and a question.")
        asked.append((str(question["id"]), str(question["question"])))
    ids = [identifier for identifier, _ in asked]
    if len(set(ids)) != len(ids):
        raise ExpectedFileError("Two questions share an id.")
    held: List[Fact] = []
    for raw in facts:
        held.append(_fact(raw, ids, [fact.id for fact in held]))
    unasked = sorted(set(ids) - {fact.question for fact in held})
    if unasked:
        raise ExpectedFileError(f"No fact is expected under {', '.join(unasked)}.")
    return Expected(
        str(application.get("key", "")), str(application.get("name", "")), tuple(asked), tuple(held)
    )


class Curated:
    """The Gold views of one run, each row with its enterprise IDs read as the
    names of their entities, as a reviewer joins them."""

    def __init__(self, views: Mapping[str, Sequence[Row]]) -> None:
        entities = views.get(VIEW_ENTITY_CURRENT, ())
        self._names: Dict[str, str] = {
            str(row["enterprise_entity_id"]): str(row["canonical_name"])
            for row in entities
            if row.get("canonical_name") is not None
        }
        self._relationships: Sequence[Row] = views.get(VIEW_RELATIONSHIPS_CURRENT, ())
        # The entities of each name: the ID each is now, with its entity type.
        self._named_entities: Dict[str, Dict[str, str]] = {}
        for row in entities:
            if row.get("canonical_name") is None:
                continue
            now = row.get("current_enterprise_entity_id") or row["enterprise_entity_id"]
            held = self._named_entities.setdefault(str(row["canonical_name"]), {})
            held[str(now)] = str(row.get("entity_type") or "")
        self.views: Dict[str, List[Row]] = {
            name: [self._named(row) for row in rows] for name, rows in views.items()
        }

    @classmethod
    def of(cls, run: ReviewRun) -> "Curated":
        return cls({view: run.gold(view) for view in run.gold_views()})

    def _named(self, row: Row) -> Row:
        named: Row = {}
        for column, cell in row.items():
            if column.endswith(_ENTITY_ID_SUFFIX) and isinstance(cell, str):
                named[column] = self._names.get(cell, cell)
            else:
                named[column] = cell
        return named

    def entities(self, name: str) -> List[Row]:
        return [
            row for row in self.views.get(VIEW_ENTITY_CURRENT, []) if row["canonical_name"] == name
        ]

    def find(self, item: Mapping[str, Any]) -> Found:
        if "relationship" in item:
            return self._relationship(item)
        if "entity" in item:
            return self._entity(item)
        return self._row(item)

    def _relationship(self, item: Mapping[str, Any]) -> Found:
        source, kind, target = item["relationship"]
        ends: List[frozenset[str]] = []
        for end, name in (("source", source), ("target", target)):
            wanted: Optional[str] = item.get(f"{end}_type")
            held = self._named_entities.get(name, {})
            if wanted is None and len(held) > 1:
                types = ", ".join(sorted(held.values()))
                return Found(
                    item,
                    False,
                    problem=f"{name!r} is {len(held)} entities ({types}); "
                    f"say which with {end}_type.",
                )
            ends.append(
                frozenset(i for i, kind_of in held.items() if wanted is None or kind_of == wanted)
            )
        for row in self._relationships:
            if (
                row.get(f"source_{_ENTITY_ID_SUFFIX}") in ends[0]
                and row.get(f"target_{_ENTITY_ID_SUFFIX}") in ends[1]
                and row.get("relationship_type") == kind
            ):
                return Found(item, True, _sources(row))
        return Found(item, False)

    def _entity(self, item: Mapping[str, Any]) -> Found:
        has: Mapping[str, Any] = item["has"]
        wanted: Optional[str] = item.get("from")
        for row in self.entities(item["entity"]):
            if any(row.get(column) != value for column, value in has.items()):
                continue
            provenance = row.get(_PROVENANCE)
            given = provenance if is_json_object(provenance) else {}
            basis = sorted({str(given.get(column, "")) for column in has} - {""})
            if wanted is None or basis == [wanted]:
                return Found(item, True, ", ".join(basis) or _sources(row))
        return Found(item, False)

    def _row(self, item: Mapping[str, Any]) -> Found:
        values: Sequence[Any] = item["row"]
        only: Optional[str] = item.get("in")
        for view, rows in self.views.items():
            if only is not None and view != only:
                continue
            for row in rows:
                if all(_holds(row, value) for value in values):
                    basis = _sources(row)
                    return Found(item, True, f"{view}, {basis}" if basis else view)
        return Found(item, False)


def _sources(row: Row) -> str:
    sources = row.get(_SOURCES)
    return ", ".join(str(source) for source in sources) if is_json_array(sources) else ""


def _holds(row: Row, value: object) -> bool:
    """Whether a cell of ``row`` is ``value`` or a list that holds it. A number
    is never a truth value's equal, as Python would have it."""
    for cell in row.values():
        cells = cell if is_json_array(cell) else [cell]
        if any(held == value and type(held) is type(value) for held in cells):
            return True
    return False


def evaluate(expected: Expected, curated: Curated) -> List[Finding]:
    """Each expected fact against the curated data, in the file's order."""
    return [
        Finding(fact, tuple(curated.find(item) for item in fact.find)) for fact in expected.facts
    ]


def application_problems(expected: Expected, curated: Curated) -> List[str]:
    """Why the answers would be about nothing: the reference application is not
    one entity of the curated data under its key."""
    held = [
        row
        for row in curated.entities(expected.application_name)
        if row.get("dog_tag_apm") == expected.application_key
    ]
    if len(held) == 1:
        return []
    return [
        f"{expected.application_name} ({expected.application_key}) is {len(held)} entities of "
        "the curated data; one is expected."
    ]


def expected_held(fact: Fact) -> Optional[List[bool]]:
    """For each thing ``fact`` names, whether the data holds it today as the
    fact's line has it. None for a partly answered fact that does not say
    which: it is then held to its status alone."""
    if fact.today == ANSWERED:
        return [True] * len(fact.find)
    if fact.today == MISSING:
        return [False] * len(fact.find)
    if not any("today" in item for item in fact.find):
        return None
    return ["today" not in item for item in fact.find]


def problems(findings: Sequence[Finding]) -> List[str]:
    """Where the data and the expected file disagree, a line for each: a thing
    the line has as held that is not found, a thing it has as missing that is
    found, and a name that could not be told from another."""
    found: List[str] = []
    for finding in findings:
        fact, status = finding.fact, finding.status
        found += [f"AMBIGUOUS {fact.id}: {item.problem}" for item in finding.found if item.problem]
        held = expected_held(fact)
        if held is None:
            worse = STATUSES.index(status) > STATUSES.index(fact.today)
            better = STATUSES.index(status) < STATUSES.index(fact.today)
            lost = [item for item in finding.found if not item.held] if worse else []
            gained = [item for item in finding.found if item.held] if better else []
        else:
            pairs = list(zip(finding.found, held, strict=True))
            lost = [item for item, was in pairs if was and not item.held]
            gained = [item for item, was in pairs if not was and item.held]
        now = f"is now {status}" if status != fact.today else f"is still {status}"
        if lost:
            found.append(
                f"LOST {fact.id}: was {fact.today}, {now}. Not found: "
                + "; ".join(json.dumps(item.find) for item in lost)
            )
        if gained:
            found.append(
                f"GAINED {fact.id}: listed as {fact.today}, {now}. Change the "
                "fact's line in the expected file: set its today, drop the mark of what is "
                "found, and drop its gap once it is answered. Found: "
                + "; ".join(json.dumps(item.find) for item in gained)
            )
    return found


def _mark(status: str) -> str:
    return {ANSWERED: "answered", PARTLY: "partly  ", MISSING: "missing "}[status]


def report(
    expected: Expected,
    findings: Sequence[Finding],
    found: Sequence[str],
    notice: str = STAND_IN_NOTICE,
) -> str:
    """The four questions with the status of each fact, the known gaps by
    name, and what the run does not prove; ``notice`` is what it says of
    Ardoq."""
    lines = [
        f"Offline architecture review of {expected.application_name} "
        f"({expected.application_key}), from the curated data alone",
        notice,
        "",
    ]
    totals = dict.fromkeys(STATUSES, 0)
    for number, (identifier, question) in enumerate(expected.questions, 1):
        asked = [finding for finding in findings if finding.fact.question == identifier]
        counts = {status: sum(1 for f in asked if f.status == status) for status in STATUSES}
        for status in STATUSES:
            totals[status] += counts[status]
        lines.append(
            f"{number}. {question}  [{counts[ANSWERED]} answered, {counts[PARTLY]} partly, "
            f"{counts[MISSING]} missing]"
        )
        for finding in asked:
            basis = sorted({item.basis for item in finding.found if item.held and item.basis})
            source = f"  (from {'; '.join(basis)})" if basis else ""
            lines.append(f"   {_mark(finding.status)}  {finding.fact.text}{source}")
        lines.append("")
    gaps = [finding for finding in findings if finding.fact.today != ANSWERED]
    lines.append(f"Known gaps ({len(gaps)}): facts the curated data does not answer yet")
    lines += [f"   {f.fact.id} [{f.fact.today}]: {f.fact.gap}" for f in gaps]
    lines.append("")
    lines.append(
        f"Total: {totals[ANSWERED]} answered, {totals[PARTLY]} partly, {totals[MISSING]} missing "
        f"of {len(findings)} expected facts."
    )
    if found:
        lines.append("")
        lines.append(f"FAILED: the data and the expected file disagree on {len(found)} point(s):")
        lines += [f"   {line}" for line in found]
    else:
        lines.append("PASSED: every fact has the status the expected file gives it.")
    return "\n".join(lines) + "\n"
