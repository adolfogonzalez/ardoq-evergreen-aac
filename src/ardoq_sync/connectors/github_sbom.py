"""The libraries of a repository, from the software bill of materials GitHub makes
of its dependency graph (ADR 0082).

The document is SPDX 2.3 as JSON. A package names itself by a package URL, whose
type is its ecosystem. The repository is a package too: the one the document
describes. What it depends on is not its direct dependencies alone: GitHub hangs
there every package it cannot place, such as the lines of a pinned list of
requirements. So:

- a library only another package depends on is transitive;
- a library the repository depends on is direct where the repository's own
  package.json names it, at the one version that hangs there;
- any other library is direct or not placed, which is all the document says.

An action of a workflow is a package of the document and no library of the
application, so it is left out. A version may be missing, or a range where the
repository pins none, and is kept as it is written. A package the document only
refers to is one that could not be read.
"""

from dataclasses import dataclass
from typing import AbstractSet, Dict, Mapping, Optional, Set, Tuple

from ardoq_sync.application_build.libraries import (
    DIRECT,
    NPM,
    TRANSITIVE,
    UNPLACED,
    Library,
    is_ecosystem,
    is_library_name,
    is_version,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object

SPDX_VERSION_START = "SPDX-2."
DOCUMENT_ID = "SPDXRef-DOCUMENT"
DESCRIBES = "DESCRIBES"
DEPENDS_ON = "DEPENDS_ON"
PURL_TYPE = "purl"
PURL_START = "pkg:"
# An action of a workflow, which is no library.
ACTION = "githubactions"
# How GitHub's own comment on a document starts where versions are missing.
UNRESOLVED_START = "Exact versions could not be resolved"


class ReportError(ValueError):
    """The document is not the one GitHub documents, in words of our own."""


@dataclass(frozen=True)
class Report:
    """What a document names. ``unreadable`` packages are left out of the
    libraries, and ``versions_left_out`` are of libraries kept without theirs.
    ``unresolved`` says that GitHub could not tell the version of some."""

    libraries: Tuple[Library, ...]
    unreadable: int
    versions_left_out: int
    unresolved: bool = False


# A library without its place: its ecosystem, its name and its version.
_Named = Tuple[str, str, str]


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _ecosystem(package: Mapping[str, object]) -> str:
    """The type of the package URL a package names itself by, or nothing."""
    references = package.get("externalRefs")
    for reference in references if is_json_array(references) else ():
        if not is_json_object(reference) or reference.get("referenceType") != PURL_TYPE:
            continue
        locator = _text(reference.get("referenceLocator"))
        ecosystem = locator.removeprefix(PURL_START).partition("/")[0].lower()
        if locator.startswith(PURL_START) and is_ecosystem(ecosystem):
            return ecosystem
    return ""


def _edges(document: Mapping[str, object]) -> Tuple[str, Dict[str, Set[str]]]:
    """The package the document describes, and what each package depends on."""
    relationships = document.get("relationships")
    if not is_json_array(relationships):
        raise ReportError("the report holds no relationships")
    described: Set[str] = set()
    depends: Dict[str, Set[str]] = {}
    for relationship in relationships:
        if not is_json_object(relationship):
            raise ReportError("the report holds a relationship that is none")
        kind = relationship.get("relationshipType")
        source = _text(relationship.get("spdxElementId"))
        target = _text(relationship.get("relatedSpdxElement"))
        if kind == DESCRIBES and source == DOCUMENT_ID:
            described.add(target)
        elif kind == DEPENDS_ON:
            depends.setdefault(source, set()).add(target)
    if len(described) != 1 or not all(described):
        raise ReportError("the report does not say which repository it is of")
    return described.pop(), depends


def _named(package: Mapping[str, object], ecosystem: str) -> Optional[Tuple[_Named, bool]]:
    """A library and whether its version was left out, or None for a package
    that has no name to show."""
    name, version = _text(package.get("name")), _text(package.get("versionInfo"))
    if not ecosystem or not is_library_name(name):
        return None
    kept = not version or is_version(version)
    return (ecosystem, name, version if kept else ""), not kept


def parse_report(document: object, named: AbstractSet[str] = frozenset()) -> Report:
    """The libraries of ``document``, each at each version once. ``named`` are the
    dependencies the repository's own package.json names."""
    if not is_json_object(document):
        raise ReportError("the report is no JSON object")
    if not _text(document.get("spdxVersion")).startswith(SPDX_VERSION_START):
        raise ReportError("the report is of no version of SPDX that is read")
    packages = document.get("packages")
    if not is_json_array(packages):
        raise ReportError("the report holds no packages")
    root, depends = _edges(document)
    hung = depends.get(root, set[str]())
    needed = set[str]().union(*depends.values())
    # A library may be there under several IDs: hanging on the repository once
    # is enough to stand nearest to it.
    on_repository: Dict[_Named, bool] = {}
    transitive: Set[_Named] = set()
    unreadable = left_out = 0
    held: Set[str] = set()
    for package in packages:
        if not is_json_object(package):
            unreadable += 1
            continue
        identifier = _text(package.get("SPDXID"))
        held.add(identifier)
        ecosystem = _ecosystem(package)
        if identifier == root or ecosystem == ACTION:
            continue
        found = _named(package, ecosystem)
        if found is None:
            unreadable += 1
            continue
        library, without_version = found
        left_out += without_version
        on_repository[library] = on_repository.get(library, False) or identifier in hung
        if identifier in needed:
            transitive.add(library)
    versions: Dict[str, Set[str]] = {}
    for (ecosystem, name, version), hangs in on_repository.items():
        if hangs and ecosystem == NPM and name in named:
            versions.setdefault(name, set()).add(version)

    def relationship(library: _Named, hangs: bool) -> str:
        ecosystem, name, _ = library
        if hangs and ecosystem == NPM and len(versions.get(name, ())) == 1:
            return DIRECT
        return TRANSITIVE if library in transitive and not hangs else UNPLACED

    return Report(
        tuple(
            Library(*library, relationship(library, hangs))
            for library, hangs in on_repository.items()
        ),
        unreadable + len(needed - held),
        left_out,
        _text(document.get("comment")).startswith(UNRESOLVED_START),
    )
