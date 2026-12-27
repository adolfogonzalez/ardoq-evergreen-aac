"""Opt-in: the libraries of real repositories, from the reports GitHub makes
(ADR 0082).

The reader runs as shipped against GitHub's API for the repositories a variable
names, so the test finds out what no recorded answer can: that GitHub still
answers the three steps with these statuses, that the file is still at the host
the reader follows the redirect to, and that the document still says what is
read from it. A repository that does not exist is asked about beside them, and
must read as not available without a word lost of the others.

It reads only. GitHub makes a report on its own side when it is asked for one;
nothing in a repository changes. ``docs/testing.md`` says what to set up.
"""

import unittest
import uuid
from typing import Dict

from _live import GITHUB_REPOSITORIES, GITHUB_TOKEN, have, setting

from ardoq_sync.application_build.libraries import (
    NOT_AVAILABLE,
    READ,
    DependencyReading,
)
from ardoq_sync.connectors.github import GITHUB_API_BASE_URL
from ardoq_sync.connectors.github_dependencies import (
    REASON_NO_GRAPH,
    REASON_UNRESOLVED,
    DependencyReader,
    Repository,
    api_session,
)
from ardoq_sync.utils.security import create_session_with_retries


@unittest.skipUnless(
    have(GITHUB_TOKEN, GITHUB_REPOSITORIES), "set the variables of GitHub's dependency reports"
)
class LiveDependencyReports(unittest.TestCase):
    def read(self, *names: str) -> Dict[str, DependencyReading]:
        session = create_session_with_retries()
        self.addCleanup(session.close)
        session.headers["Authorization"] = f"Bearer {setting(GITHUB_TOKEN)}"
        reader = DependencyReader(GITHUB_API_BASE_URL, lambda: api_session(session))
        return reader.read([Repository(name) for name in names])

    def test_the_libraries_of_each_repository_are_read(self) -> None:
        names = [name.strip() for name in setting(GITHUB_REPOSITORIES).split(",") if name.strip()]
        owner = names[0].partition("/")[0]
        missing = f"{owner}/missing-{uuid.uuid4().hex}"
        readings = self.read(*names, missing)
        for name in names:
            with self.subTest(repository=name):
                reading = readings[name]
                self.assertEqual(reading.status, READ)
                self.assertIn(reading.reason, ("", REASON_UNRESOLVED))
                self.assertGreater(reading.reported, 0)
        # A repository may pin nothing, and its report then holds names alone.
        self.assertTrue(
            any(library.version for name in names for library in readings[name].libraries)
        )
        self.assertEqual(
            (readings[missing].status, readings[missing].reason), (NOT_AVAILABLE, REASON_NO_GRAPH)
        )


if __name__ == "__main__":
    unittest.main()
