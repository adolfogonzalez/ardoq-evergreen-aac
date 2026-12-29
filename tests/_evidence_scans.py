"""What a document claims, read out of its text: how many sources, workspaces
and use cases there are, and what was proven on an Ardoq tenant (ADR 0081)."""

import re
from typing import Dict, Iterator, List, NamedTuple, Sequence, Set, Tuple

from ardoq_sync.architecture.ardoq_use_cases import USE_CASES
from ardoq_sync.evidence_records import TENANT_CHECKS
from ardoq_sync.source_descriptors import SOURCES, WORKSPACES

LISTED_SOURCES = sum(source.listed for source in SOURCES)
# The use cases wanted whatever product or feature is on.
BASELINE_USE_CASES = sum(not case.products for case in USE_CASES)

_TEENS = "ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split()
_TENS = ("twenty", "thirty", "forty", "fifty")
_UNITS = "one two three four five six seven eight nine".split()
# A count under ten is of a part ("the four cloud sources"), never of them all.
_WORDS: Dict[str, int] = {
    **{word: 10 + place for place, word in enumerate(_TEENS)},
    **{word: 20 + 10 * place for place, word in enumerate(_TENS)},
    **{
        f"{ten}-{unit}": 20 + 10 * place + 1 + rest
        for place, ten in enumerate(_TENS)
        for rest, unit in enumerate(_UNITS)
    },
}
_NUMBER = "|".join(sorted(_WORDS, key=len, reverse=True)) + "|[1-9][0-9]+"
_QUALIFIER = (
    "Ardoq|Enterprise Architecture|configured|connector-owned|different|enterprise|"
    "feature-flagged|flagged|known|listed|mainline|supported|synced"
)
# Before a number, these say a bound, or what one estate or one run held.
_BOUND = "at least|at most|estate of|fewer than|less than|limits? of|more than|run read|up to"
_COUNT = re.compile(
    rf"(?P<bound>\b(?:{_BOUND})\s+)?(?<![\w.,-])(?P<number>{_NUMBER})"
    rf"(?:[- ](?:(?:{_QUALIFIER})[- ])*(?P<nouns>sources|connectors|workspaces|use[- ]cases)"
    r"|-(?P<noun>source|connector|workspace|use-case))\b"
    r"(?P<alone>'? alone)?",
    re.IGNORECASE,
)


class Count(NamedTuple):
    """A total a document states: the words, the number and the right one."""

    words: str
    stated: int
    right: int


def stated_counts(text: str) -> List[Count]:
    """Every total of ten or more sources, connectors, workspaces or use cases
    in ``text``, beside what the code says. A bound ("at most 30 sources") is no
    total, nor is what one estate or one run held."""
    found: List[Count] = []
    for match in _COUNT.finditer(" ".join(text.split())):
        if match["bound"]:
            continue
        noun = (match["nouns"] or match["noun"]).lower()
        if noun.startswith("use"):
            right = BASELINE_USE_CASES if match["alone"] else len(USE_CASES)
        else:
            right = len(WORKSPACES) if noun.startswith("workspace") else LISTED_SOURCES
        number = match["number"].lower()
        stated = _WORDS[number] if number in _WORDS else int(number)
        found.append(Count(match.group(), stated, right))
    return found


def source_counts(text: str) -> List[Count]:
    return [c for c in stated_counts(text) if re.search(r"(source|connector)s?$", c.words, re.I)]


def wrong_counts(text: str) -> List[str]:
    return [
        f"'{count.words}' and the code has {count.right}"
        for count in stated_counts(text)
        if count.stated != count.right
    ]


RECORDED_CHECKS = {check.date: check for check in TENANT_CHECKS}
_DATE = re.compile(r"\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b")
_TENANT = re.compile(
    r"\bArdoq (?:tenant|organisation|environment|sandbox)\b"
    r"|\b(?:live|real|production|non-production) Ardoq\b"
    r"|\bsandbox (?:tenant|workspace)\b|\bcustomer tenant\b"
    r"|\bagainst (?:a|an|the) (?:live |real )?tenant\b|\bin a (?:live|real) tenant\b"
    r"|\bagainst Ardoq\b",
    re.IGNORECASE,
)
# "run" alone is a noun in most sentences.
_PROVEN = (
    r"\b(?:checked|confirmed|demonstrated|exercised|passed|proved|proven|ran|"
    r"(?:been|was|were) run|seen|succeeded|tested|validated|verified|worked|works)\b"
)
_PROOF = re.compile(_PROVEN, re.IGNORECASE)
# "In Ardoq" stands in many sentences that prove nothing, so only the few words
# after a word of proof are looked at.
_PROOF_IN_ARDOQ = re.compile(rf"{_PROVEN}(?: [\w-]+){{0,3}} in Ardoq\b", re.IGNORECASE)
_DENIAL = re.compile(
    r"\b(?:not|no|never|none|nor|neither|nothing|cannot|unverified|unproven|unconfirmed|"
    r"until|pending|unless|to be|needs an ardoq tenant)\b",
    re.IGNORECASE,
)
# Read over before the words above are looked for: what the code does each time,
# by a function the sentence names, is no proof, a stand-in is no tenant, and a
# run without an error denies nothing.
_READ_OVER = re.compile(
    r"\b(?:is|are) (?:checked|tested|validated|verified) "
    r"(?:before\b|against the tenant that\b|by `*[\w.]+\(\))"
    r"|\bworked out\b|\bstands? in for an? (?:live |real )?Ardoq tenant\b"
    r"|\b(?:no|without(?: an?)?) (?:errors?|failures?|problems?)\b",
    re.IGNORECASE,
)
_CONDITION = re.compile(r"^\W*(?:if|once|when|whether)\b", re.IGNORECASE)
_BLOCK = re.compile(r"^(?:#+ |[-*] |[0-9]+\. |\||>|$)")


def _blocks(text: str) -> Iterator[Tuple[str, str]]:
    """Each heading, paragraph, list item and table cell, with the heading it
    stands under."""
    heading = ""
    held: List[str] = []
    for line in [*text.split("\n"), ""]:
        bare = line.strip()
        if held and (_BLOCK.match(bare) and not (bare.startswith("> ") and held[0][:1] == ">")):
            yield heading, " ".join(part.removeprefix("> ") for part in held)
            held = []
        if bare.startswith("|"):
            for cell in bare.strip("|").split(" | "):
                yield heading, cell.strip()
        elif bare.startswith("#"):
            heading = bare
            yield heading, bare
        elif bare:
            held.append(bare)


def _is_recorded(sentence: str, dates: Set[str]) -> bool:
    """Whether every date is a recorded check's and ``sentence`` names its subject."""
    said = sentence.lower()
    return bool(dates) and all(
        date in RECORDED_CHECKS
        and any(word.lower() in said for word in RECORDED_CHECKS[date].subjects)
        for date in dates
    )


def unrecorded_tenant_claims(text: str) -> List[str]:
    """The sentences of ``text`` that call something proven on an Ardoq tenant
    and are of no check this repository records: they bear no date of one, or
    name nothing of its subject. A sentence with no date takes that of its
    heading. One that denies the proof, or sets it as a condition, claims
    nothing."""
    claims: List[str] = []
    for heading, block in _blocks(text):
        for sentence in re.split(r"(?<=[.;])\s+", block):
            said = _READ_OVER.sub(" ", sentence)
            if not (_PROOF_IN_ARDOQ.search(said) or _TENANT.search(said) and _PROOF.search(said)):
                continue
            if _DENIAL.search(said) or _CONDITION.search(said):
                continue
            if not _is_recorded(sentence, set(_DATE.findall(sentence) or _DATE.findall(heading))):
                claims.append(sentence)
    return claims


def without_table_rows(text: str) -> str:
    return "\n".join(line for line in text.split("\n") if not line.startswith("|"))


def log_entries(testing_guide: str) -> Dict[str, Sequence[str]]:
    """By date, the entries of the test log: the rows of the table of live runs,
    and each paragraph of the guide that bears the date."""
    entries: Dict[str, List[str]] = {}
    for line in testing_guide.split("\n## Live runs\n", 1)[1].split("\n"):
        row = re.match(r"\| (20[0-9]{2}-[0-9]{2}-[0-9]{2}) \|", line)
        if row:
            entries.setdefault(row[1], []).append(line)
    for paragraph in testing_guide.split("\n\n"):
        if not paragraph.lstrip().startswith("|"):
            for date in set(_DATE.findall(paragraph)):
                entries.setdefault(date, []).append(" ".join(paragraph.split()))
    return {date: tuple(found) for date, found in entries.items()}
