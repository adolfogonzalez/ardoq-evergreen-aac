"""Repositories that carry what the reader of GitHub's reports writes on them
(ADR 0082), and an application they belong to.

The libraries are those of ``data/dependency_reports``, read by the product's
own parser and written by its own contract, so a record here is what the source
stages.
"""

from typing import Any, Dict, List

import _build_records as build_records
from _dependency_reports import report

from ardoq_sync.application_build.libraries import (
    NOT_PERMITTED,
    READ,
    DependencyReading,
    fields_of,
)
from ardoq_sync.connectors.github_sbom import parse_report

# An application of five repositories: one for each answer, one only its design
# leads to and one that carries the key of Shop. It declares a sixth nobody holds.
READING_ROOM = "APM00895"
READING_ROOM_NAME = "Reading Room"
# Two applications of the CMDB carry this key, and one repository.
SHARED_KEY = "APM00896"
REFUSED = "GitHub refuses the token the report of the repository"
ROOM = 50_000


def read(language: str, *named: str, room: int = ROOM) -> Dict[str, Any]:
    """The fields of a repository whose report is the document of ``language``."""
    libraries = parse_report(report(language), frozenset(named)).libraries
    return fields_of(DependencyReading(READ, "", libraries, len(libraries)), room)[0]


def not_read(status: str, reason: str) -> Dict[str, Any]:
    return fields_of(DependencyReading(status, reason), ROOM)[0]


def cmdb() -> List[object]:
    return [
        build_records.application("reading-room", READING_ROOM, READING_ROOM_NAME),
        build_records.application("reading-east", SHARED_KEY, "Reading East"),
        build_records.application("reading-west", SHARED_KEY, "Reading West"),
    ]


def design() -> List[object]:
    return [
        build_records.element(
            "arch-reading",
            READING_ROOM_NAME,
            "Software System",
            "Context",
            repositories=[
                "Example-Org/Reading-Shelf.git",
                "example-org/reading-annex",
                "example-org/reading-lost",
            ],
            dog_tag_apm=READING_ROOM,
        )
    ]


def code() -> List[object]:
    return [
        build_records.repository(
            "example-org/reading-web",
            READING_ROOM,
            "github-tech-dep-axios",
            "github-tech-dep-left-pad",
            **read("javascript", "axios"),
        ),
        # Room for one library of its four.
        build_records.repository("example-org/reading-router", READING_ROOM, **read("go", room=60)),
        build_records.repository(
            "example-org/reading-closed", READING_ROOM, **not_read(NOT_PERMITTED, REFUSED)
        ),
        build_records.repository("example-org/reading-shelf", None, **read("python")),
        build_records.repository("example-org/reading-twins", SHARED_KEY, **read("python")),
        build_records.repository(
            "example-org/reading-annex", build_records.SHOP, **not_read(NOT_PERMITTED, REFUSED)
        ),
        *(
            build_records.resource("GitHub", f"github-tech-dep-{name}", name, "SoftwareLibrary")
            for name in ("axios", "left-pad")
        ),
    ]
