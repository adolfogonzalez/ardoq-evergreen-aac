"""Whole runs of the sync with the dependency reports of GitHub (ADR 0082).

The offline review's own run (``_review_run``), over its invented estate, read
once with the switch off and once with it on and GitHub's reports answering for
one repository and refusing the other. The libraries reach the curated data with
their versions; Ardoq, a stand-in here, is sent the requests recorded for the
review, byte for byte.
"""

import functools
import json
import unittest
from typing import Any, Dict, List, Mapping
from unittest.mock import patch

import _review_sources as sources
from _dependency_reports import API, NOW, GitHubSide, refused
from _review_answers import Curated
from _review_run import FLAGS_ON, ReviewRun, run_review
from test_github_dependencies import document, package
from test_offline_review import RECORDED, sent, views

from ardoq_sync.application_build.libraries import DIRECT, NOT_PERMITTED, READ, TRANSITIVE
from ardoq_sync.canonical.application_build_sql import AREA_LIBRARIES, FOUND, NOT_READ
from ardoq_sync.canonical.application_build_views import (
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_REPOSITORIES_CURRENT,
    VIEW_APPLICATION_TECHNOLOGIES_CURRENT,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.github_dependencies import DependencyReader, api_session
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.utils.flag_keys import FF_FEATURE_GITHUB_DEPENDENCY_REPORTS

SWITCHED_ON = (*FLAGS_ON, FF_FEATURE_GITHUB_DEPENDENCY_REPORTS)
SERVICE = "example-payments/payments-api"
GATEWAY = "example-payments/payments-gateway"
# A library of a library, which no package.json names.
BELOW = "send"

_github = sources.github


def reports() -> GitHubSide:
    """The service's report, and a gateway the token may not read."""
    held = document(package("express", "4.19.2"), package("pg", "8.11.5"))
    held["packages"].extend([package("ioredis", "5.4.1"), package(BELOW, "0.18.0")])
    root = held["packages"][0]["SPDXID"]
    express, ioredis, below = (held["packages"][at]["SPDXID"] for at in (1, 3, 4))
    held["relationships"].extend(
        {
            "spdxElementId": above,
            "relatedSpdxElement": of,
            "relationshipType": "DEPENDS_ON",
        }
        for above, of in ((root, ioredis), (express, below))
    )
    side = GitHubSide()
    side.holds(SERVICE, 1, held)
    side.at(f"{API}/repos/{GATEWAY}/dependency-graph/sbom/generate-report", refused(403))
    return side


SIDE = reports()


def github(flags: Any, settings: EngineSettings) -> SourceConnector:
    connector = _github(flags, settings)
    assert isinstance(connector, GitHubConnector)
    connector.dependency_reader = DependencyReader(
        API,
        lambda: api_session(SIDE.session()),
        now=lambda: NOW,
        sleep=lambda seconds: None,
    )
    return connector


@functools.cache
def the_run(on: bool) -> ReviewRun:
    with patch.object(sources, "github", github), SIDE.installed():
        return run_review(flags_on=SWITCHED_ON if on else FLAGS_ON)


class TestTheRun(unittest.TestCase):
    def repositories(self, run: ReviewRun) -> Dict[str, Mapping[str, Any]]:
        return {
            str(row["repository"]): row for row in run.gold(VIEW_APPLICATION_REPOSITORIES_CURRENT)
        }

    def test_the_libraries_reach_the_curated_data_with_their_versions(self) -> None:
        self.assertEqual(list(the_run(True).failed), [])
        curated = Curated(views(the_run(True)))
        for name, version, relationship in (
            ("express", "4.19.2", DIRECT),
            ("pg", "8.11.5", DIRECT),
            ("ioredis", "5.4.1", DIRECT),
            (BELOW, "0.18.0", TRANSITIVE),
        ):
            row = ["payments-api", name, version, "npm", relationship]
            with self.subTest(row=row):
                found = curated.find({"row": row, "in": VIEW_APPLICATION_TECHNOLOGIES_CURRENT})
                self.assertTrue(found.held)

    def test_the_repository_that_was_refused_takes_nothing_from_the_other(self) -> None:
        told = {
            name: (row["dependency_status"], row["dependencies_listed"])
            for name, row in self.repositories(the_run(True)).items()
        }
        self.assertEqual(
            told,
            {
                SERVICE: (READ, 4),
                GATEWAY: (NOT_PERMITTED, None),
                # Declared by the architecture, and not held by the code host.
                "example-org/payments-gateway": (NOT_READ, None),
            },
        )
        (area,) = [
            row
            for row in the_run(True).gold(VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
            if row["build_area"] == AREA_LIBRARIES
            and row["application_key"] == sources.APPLICATION_KEY
        ]
        # Not read are the one that was refused and the one GitHub does not hold.
        self.assertEqual(
            (area["build_status"], area["facts_found"], area["things_not_read"]), (FOUND, 4, 2)
        )

    def test_ardoq_is_sent_the_recorded_requests_with_the_switch_on_and_off(self) -> None:
        recorded: Dict[str, List[str]] = json.loads(RECORDED.read_text("ascii"))
        read, unread = the_run(True), the_run(False)
        self.assertEqual(sent(unread), recorded["canonical data model on"])
        self.assertEqual(sent(read), recorded["canonical data model on"])
        self.assertEqual(read.request_digest(), unread.request_digest())
        for _, _, body in read.requests:
            for word in (BELOW, "0.18.0", "4.19.2", "dependency_status", "dependency_libraries"):
                self.assertNotIn(f'"{word}'.encode(), body)


if __name__ == "__main__":
    unittest.main()
