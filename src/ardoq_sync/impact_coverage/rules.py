"""The rules of impact and of review coverage, read from ``rules.json`` (ADR 0077).

One data file says which way a failure travels along each relationship type,
how far a walk follows it, which areas a review has and which sources can
answer each, and which links between two sources the curated data holds. The
Gold views and their comments are built from it, so a change of the file
changes all of them together.

The table of directions is the one place that says a failure travels: a type
it does not hold is read as a connection of no known direction, so what lies
at its other end is possibly affected and never affected.

Every value of the file ends in the text of a statement or of a comment, so
each is held to a closed vocabulary or to a strict pattern when the file is
read. The module reads no configuration and no network.
"""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.utils.json_types import is_json_array, is_json_object

RULES_FILE = "rules.json"

# What the failure of one end of a relationship does to the other.
EFFECT_AFFECTED = "affected"
EFFECT_POSSIBLY = "possibly"
EFFECT_NONE = "none"
EFFECTS: Tuple[str, ...] = (EFFECT_AFFECTED, EFFECT_POSSIBLY, EFFECT_NONE)

# What a row rests on: a person or a record said so, a source read it from what
# runs, or it is lineage a platform worked out.
BASIS_DECLARED = "declared"
BASIS_OBSERVED = "observed"
BASIS_LINEAGE = "lineage"
BASES: Tuple[str, ...] = (BASIS_DECLARED, BASIS_OBSERVED, BASIS_LINEAGE)

# The kinds of batch a review area is answered from.
KIND_RECORDS = "records"
KIND_FINOPS = "finops"
BATCH_KINDS: Tuple[str, ...] = (KIND_RECORDS, KIND_FINOPS)

# The areas of a review. The file gives each its sources and may leave none out.
AREA_COMPOSITION = "composition"
AREA_TECHNOLOGY = "technology"
AREA_INFRASTRUCTURE = "infrastructure"
AREA_EXPOSURE = "exposure"
AREA_DATA_FLOWS = "data flows"
AREA_OWNERSHIP = "ownership"
AREA_RECOVERY = "recovery targets"
AREA_COST = "cost"
# What the policy engine and the drift comparison found of an application's
# design (ADR 0079): two areas, since one engine may have run without the other.
AREA_POLICY = "policy findings"
AREA_DRIFT = "drift findings"
# The architecture decisions that govern an application (ADR 0084).
AREA_DECISIONS = "decisions"
# How an application scored, and what the products it runs on are set up to do
# (ADR 0090).
AREA_SCORECARD = "scorecard"
AREA_CAPABILITIES = "product capabilities"
REVIEW_AREAS: Tuple[str, ...] = (
    AREA_COMPOSITION,
    AREA_TECHNOLOGY,
    AREA_INFRASTRUCTURE,
    AREA_EXPOSURE,
    AREA_DATA_FLOWS,
    AREA_OWNERSHIP,
    AREA_RECOVERY,
    AREA_COST,
    AREA_POLICY,
    AREA_DRIFT,
    AREA_DECISIONS,
    AREA_SCORECARD,
    AREA_CAPABILITIES,
)

# Whether the curated data holds a link the sync makes between two sources.
LINK_CARRIED = "carried"
LINK_PARTLY = "partly"
LINK_NOT_CARRIED = "not carried"
LINK_STATUSES: Tuple[str, ...] = (LINK_CARRIED, LINK_PARTLY, LINK_NOT_CARRIED)

MAX_RULES_BYTES = 256 * 1024
MAX_STEPS = 8
MAX_ENTITIES_PER_STEP = 100_000
MAX_DIRECTIONS = 200
MAX_LISTED = 50
_KEYS = frozenset(
    {
        "$comment",
        "maxSteps",
        "maxEntitiesPerStep",
        "failureDirections",
        "doubtedDirections",
        "lineageTypes",
        "declaredSources",
        "dependencySources",
        "reviewAreas",
        "taggedSources",
        "crossSourceLinks",
    }
)
_DIRECTION_KEYS = frozenset({"type", "sourceFails", "targetFails"})
_DOUBT_KEYS = frozenset({"type", "sources"})
_AREA_KEYS = frozenset({"area", "kind", "sources"})
_LINK_KEYS = frozenset({"link", "links", "status", "in", "gap"})
# A word or a relationship type as it stands in a statement: no quote, no
# backslash, nothing a statement could read as its own.
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _-]{0,79}")
_NAME = re.compile(r"[a-z][a-z0-9_]{0,79}")
_SENTENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ,;:()_-]{0,239}")


class ImpactRulesError(ValueError):
    """The rules file does not say what it must."""


@dataclass(frozen=True)
class FailureDirection:
    """One relationship type with what the failure of each end does to the other."""

    relationship_type: str
    source_fails: str
    target_fails: str

    @property
    def known(self) -> bool:
        """Whether the type states a direction a failure travels in."""
        return EFFECT_AFFECTED in (self.source_fails, self.target_fails)


@dataclass(frozen=True)
class DoubtedDirection:
    """One relationship type whose direction the named sources leave in doubt:
    a relationship of the type that no other source states is read as a
    connection of no known direction."""

    relationship_type: str
    sources: Tuple[str, ...]


@dataclass(frozen=True)
class ReviewArea:
    """One area of a review, with the batches that can answer it."""

    area: str
    kind: str
    sources: Tuple[str, ...]


@dataclass(frozen=True)
class CrossSourceLink:
    """One kind of link the sync makes between two sources, and whether the
    curated data holds it."""

    link: str
    links: str
    status: str
    held_in: str
    gap: str


@dataclass(frozen=True)
class ImpactRules:
    """The rules file, checked."""

    max_steps: int
    max_entities_per_step: int
    directions: Tuple[FailureDirection, ...]
    doubted: Tuple[DoubtedDirection, ...]
    lineage_types: Tuple[str, ...]
    declared_sources: Tuple[str, ...]
    dependency_sources: Tuple[str, ...]
    areas: Tuple[ReviewArea, ...]
    tagged_sources: Tuple[str, ...]
    links: Tuple[CrossSourceLink, ...]

    @property
    def direction_of(self) -> Mapping[str, FailureDirection]:
        """The table by relationship type."""
        return {direction.relationship_type: direction for direction in self.directions}

    def types_with(self, effect: str, source_fails: bool) -> Tuple[str, ...]:
        """The types along which the failure of the source (or, without
        ``source_fails``, of the target) has ``effect`` on the other end."""
        return tuple(
            direction.relationship_type
            for direction in self.directions
            if (direction.source_fails if source_fails else direction.target_fails) == effect
        )

    @property
    def undirected_types(self) -> Tuple[str, ...]:
        """The types that state a connection and no direction: what lies at
        their other end is possibly affected, whichever end fails."""
        return tuple(
            direction.relationship_type
            for direction in self.directions
            if direction.source_fails == EFFECT_POSSIBLY
            and direction.target_fails == EFFECT_POSSIBLY
        )


def _object(raw: object, keys: frozenset[str], where: str) -> Dict[str, Any]:
    if not is_json_object(raw):
        raise ImpactRulesError(f"{where} is not an object.")
    if set(raw) - keys or keys - set(raw) - {"$comment"}:
        raise ImpactRulesError(f"{where} holds the keys {sorted(raw)}, not {sorted(keys)}.")
    return dict(raw)


def _listed(raw: object, where: str, limit: int = MAX_LISTED) -> Sequence[Any]:
    if not is_json_array(raw) or len(raw) > limit:
        raise ImpactRulesError(f"{where} is not a list of at most {limit}.")
    return raw


def _matching(
    raw: object, where: str, pattern: "re.Pattern[str]", allowed: Optional[Sequence[str]] = None
) -> str:
    if not isinstance(raw, str) or not pattern.fullmatch(raw) or raw != raw.strip():
        raise ImpactRulesError(f"{where} is not a word a statement can hold.")
    if allowed is not None and raw not in allowed:
        raise ImpactRulesError(f"{where} is {raw!r}, not one of {', '.join(allowed)}.")
    return raw


def _distinct(values: Sequence[str], where: str) -> Tuple[str, ...]:
    if len(set(values)) != len(values):
        raise ImpactRulesError(f"{where} names a value twice.")
    return tuple(values)


def _words(raw: object, where: str) -> Tuple[str, ...]:
    return _distinct([_matching(item, where, _WORD) for item in _listed(raw, where)], where)


def _some_words(raw: object, where: str) -> Tuple[str, ...]:
    """A list that must name something: an empty one would leave a statement
    with nothing to read, or an answer that no source stands behind."""
    found = _words(raw, where)
    if not found:
        raise ImpactRulesError(f"{where} names nothing.")
    return found


def _whole(raw: object, where: str, most: int) -> int:
    # A truth value is a whole number to Python and is none here.
    if isinstance(raw, bool) or not isinstance(raw, int) or not 1 <= raw <= most:
        raise ImpactRulesError(f"{where} is not a whole number from 1 to {most}.")
    return raw


def _directions(raw: object) -> Tuple[FailureDirection, ...]:
    found: List[FailureDirection] = []
    for item in _listed(raw, "failureDirections", MAX_DIRECTIONS):
        held = _object(item, _DIRECTION_KEYS, "A failure direction")
        kind = _matching(held["type"], "A failure direction's type", _WORD)
        found.append(
            FailureDirection(
                kind,
                _matching(held["sourceFails"], f"sourceFails of {kind}", _WORD, EFFECTS),
                _matching(held["targetFails"], f"targetFails of {kind}", _WORD, EFFECTS),
            )
        )
    if not found:
        raise ImpactRulesError("failureDirections names no relationship type.")
    _distinct([direction.relationship_type for direction in found], "failureDirections")
    return tuple(found)


def _doubts(raw: object, directions: Sequence[FailureDirection]) -> Tuple[DoubtedDirection, ...]:
    known = {direction.relationship_type for direction in directions}
    found: List[DoubtedDirection] = []
    for item in _listed(raw, "doubtedDirections"):
        held = _object(item, _DOUBT_KEYS, "A doubted direction")
        kind = _matching(held["type"], "A doubted direction's type", _WORD)
        if kind not in known:
            raise ImpactRulesError(f"doubtedDirections names {kind}, of no direction.")
        found.append(DoubtedDirection(kind, _some_words(held["sources"], f"sources of {kind}")))
    _distinct([doubt.relationship_type for doubt in found], "doubtedDirections")
    return tuple(found)


def _areas(raw: object) -> Tuple[ReviewArea, ...]:
    found: List[ReviewArea] = []
    for item in _listed(raw, "reviewAreas"):
        held = _object(item, _AREA_KEYS, "A review area")
        area = _matching(held["area"], "A review area", _WORD, REVIEW_AREAS)
        kind = _matching(held["kind"], f"kind of {area}", _WORD, BATCH_KINDS)
        named = _words(held["sources"], f"sources of {area}")
        # Records are read source by source; costs come from whichever source
        # gave any, so an area of costs names none.
        if (kind == KIND_RECORDS) != bool(named):
            raise ImpactRulesError(
                f"sources of {area} must name a source of records, and none of another kind."
            )
        found.append(ReviewArea(area, kind, named))
    # Every area, once, in the order a review reads them.
    if tuple(area.area for area in found) != REVIEW_AREAS:
        raise ImpactRulesError(f"reviewAreas must be {', '.join(REVIEW_AREAS)}, in that order.")
    return tuple(found)


def _links(raw: object) -> Tuple[CrossSourceLink, ...]:
    found: List[CrossSourceLink] = []
    for item in _listed(raw, "crossSourceLinks"):
        held = _object(item, _LINK_KEYS, "A cross-source link")
        link = _matching(held["link"], "A cross-source link", _NAME)
        status = _matching(held["status"], f"status of {link}", _WORD, LINK_STATUSES)
        held_in = held["in"]
        gap = held["gap"]
        if held_in != "":
            _matching(held_in, f"in of {link}", _NAME)
        if gap != "":
            _matching(gap, f"gap of {link}", _SENTENCE)
        # What is held says where, and what is not wholly held says why not.
        if (status == LINK_NOT_CARRIED) != (held_in == "") or (status == LINK_CARRIED) != (
            gap == ""
        ):
            raise ImpactRulesError(
                f"The link {link} must name where it is held unless it is not carried, "
                "and its gap unless it is carried."
            )
        found.append(
            CrossSourceLink(
                link,
                _matching(held["links"], f"links of {link}", _SENTENCE),
                status,
                str(held_in),
                str(gap),
            )
        )
    if not found:
        raise ImpactRulesError("crossSourceLinks names no link.")
    _distinct([link.link for link in found], "crossSourceLinks")
    return tuple(found)


def parse_rules(text: str) -> ImpactRules:
    """The rules ``text`` states, or ImpactRulesError saying what is wrong with it."""
    if len(text.encode("utf-8")) > MAX_RULES_BYTES:
        raise ImpactRulesError(f"The impact rules are larger than {MAX_RULES_BYTES} bytes.")
    try:
        raw: object = json.loads(text)
    except ValueError as error:
        raise ImpactRulesError("The impact rules are not valid JSON.") from error
    held = _object(raw, _KEYS, "The impact rules")
    directions = _directions(held["failureDirections"])
    lineage = _words(held["lineageTypes"], "lineageTypes")
    unknown = sorted(set(lineage) - {direction.relationship_type for direction in directions})
    if unknown:
        raise ImpactRulesError(f"lineageTypes names {', '.join(unknown)}, of no direction.")
    return ImpactRules(
        max_steps=_whole(held["maxSteps"], "maxSteps", MAX_STEPS),
        max_entities_per_step=_whole(
            held["maxEntitiesPerStep"], "maxEntitiesPerStep", MAX_ENTITIES_PER_STEP
        ),
        directions=directions,
        doubted=_doubts(held["doubtedDirections"], directions),
        lineage_types=lineage,
        declared_sources=_words(held["declaredSources"], "declaredSources"),
        dependency_sources=_some_words(held["dependencySources"], "dependencySources"),
        areas=_areas(held["reviewAreas"]),
        tagged_sources=_some_words(held["taggedSources"], "taggedSources"),
        links=_links(held["crossSourceLinks"]),
    )


@lru_cache(maxsize=1)
def load_rules() -> ImpactRules:
    """The rules that ship with the package."""
    text = resources.files(__package__ or "ardoq_sync.impact_coverage").joinpath(RULES_FILE)
    return parse_rules(text.read_text(encoding="utf-8"))
