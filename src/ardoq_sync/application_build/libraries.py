"""The libraries of a repository, in the one shape a record carries them (ADR 0082).

A reader of a code host tells each repository's record four things, and the Gold
views of how an application is built read them (ADR 0075):

- whether its dependencies were read, partly read, not available or not
  permitted. A repository that says nothing of it was not asked about;
- why, in the reader's own words, where they were not read whole; and where they
  were read, what the host's report may leave out without saying so;
- how many libraries the host reported;
- the libraries, one short text each: the ecosystem, how the library stands to
  the repository, its name and its version, a space between two. A record has a
  bounded size and a repository may have thousands, so no key is repeated.

None of the fields has a name in Ardoq, so none is sent there.
"""

import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Sequence, Tuple

STATUS_FIELD = "dependency_status"
REASON_FIELD = "dependency_status_reason"
REPORTED_FIELD = "dependencies_reported"
LIBRARIES_FIELD = "dependency_libraries"

READ = "Read"
PARTLY_READ = "Partly read"
NOT_AVAILABLE = "Not available"
NOT_PERMITTED = "Not permitted"
# What a reader says of a repository it asked about, in the views' order.
DEPENDENCY_STATUSES: Tuple[str, ...] = (READ, PARTLY_READ, NOT_AVAILABLE, NOT_PERMITTED)

# Said of every report that was read: the host leaves out a language whose
# manifests it does not read, and nothing in the report tells it from none.
REPORT_LIMIT = (
    "the report holds what GitHub's dependency graph reads and does not say what it leaves "
    "out, such as the libraries of a Gradle build that submits none: a language of the "
    "repository without a library here is not one without any"
)

DIRECT = "Direct"
UNPLACED = "Direct or not placed"
TRANSITIVE = "Transitive"
# How a library stands to the repository, the nearest first, by the letter a
# record keeps for it.
RELATIONSHIPS: Tuple[Tuple[str, str], ...] = (("d", DIRECT), ("u", UNPLACED), ("t", TRANSITIVE))
_LETTERS = {word: letter for letter, word in RELATIONSHIPS}
_NEAREST_FIRST = {word: place for place, (_, word) in enumerate(RELATIONSHIPS)}

NPM = "npm"

MAX_NAME_LENGTH = 200
MAX_VERSION_LENGTH = 100
_ECOSYSTEM = re.compile(r"[a-z][a-z0-9.+-]{0,29}")
_NAME = re.compile(r"[!-~]{1,%d}" % MAX_NAME_LENGTH)
# A version, a range or a commit. A slash or an at sign is of an address, which
# may hold a user and a password.
_VERSION = re.compile(r"[ !#-.0-?A-Z\[\]^_a-z|~]{1,%d}" % MAX_VERSION_LENGTH)


@dataclass(frozen=True)
class Library:
    """One library at one version. ``version`` is empty where none is told."""

    ecosystem: str
    name: str
    version: str
    relationship: str

    def entry(self) -> str:
        """The library as a record carries it."""
        parts = (self.ecosystem, _LETTERS[self.relationship], self.name, self.version)
        return " ".join(part for part in parts if part)


def is_ecosystem(text: str) -> bool:
    return _ECOSYSTEM.fullmatch(text) is not None


def is_library_name(text: str) -> bool:
    return _NAME.fullmatch(text) is not None


def is_version(text: str) -> bool:
    return _VERSION.fullmatch(text) is not None


@dataclass(frozen=True)
class DependencyReading:
    """What one repository's dependencies were read as. ``reported`` counts the
    libraries the host named, the ones a record has no room for among them."""

    status: str
    reason: str = ""
    libraries: Tuple[Library, ...] = ()
    reported: int = 0


def nearest_first(libraries: Sequence[Library]) -> List[Library]:
    """The order a record keeps its libraries in, so that a bound cuts the ones
    furthest from the repository."""
    return sorted(
        libraries,
        key=lambda held: (
            _NEAREST_FIRST[held.relationship],
            held.ecosystem,
            held.name,
            held.version,
        ),
    )


def fields_of(reading: DependencyReading, room: int) -> Tuple[Dict[str, Any], int]:
    """The fields of the record of a repository, with as many of its libraries
    as ``room`` bytes of JSON hold, and the bytes those take. A list that is cut
    is never called read whole."""
    entries: List[str] = []
    used = 0
    for library in nearest_first(reading.libraries):
        entry = library.entry()
        size = len(json.dumps(entry)) + 2
        if used + size > room:
            break
        entries.append(entry)
        used += size
    status = reading.status
    reasons = [reading.reason] if reading.reason else []
    if len(entries) < len(reading.libraries):
        status = PARTLY_READ
        reasons.append(
            f"{len(entries)} of {reading.reported} libraries are listed, the nearest to the "
            "repository first: a record or a run holds no more"
        )
    fields: Dict[str, Any] = {STATUS_FIELD: status}
    if status in (READ, PARTLY_READ):
        reasons.append(REPORT_LIMIT)
        fields[REPORTED_FIELD] = reading.reported
        fields[LIBRARIES_FIELD] = entries
    if reasons:
        fields[REASON_FIELD] = "; ".join(reasons)
    return fields, used
