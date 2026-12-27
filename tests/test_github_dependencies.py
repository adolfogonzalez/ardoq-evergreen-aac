"""The libraries of repositories, read from the reports GitHub makes (ADR 0082).

The reader and the connector run on sessions as the engine builds them, over a
transport that answers as GitHub's API and the host of its files did
(``_dependency_reports``): the documents of five languages, every refusal, the
one redirect that is followed and the bounds.
"""

import dataclasses
import io
import json
import threading
import time
import unittest
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from unittest.mock import patch

import requests
from _dependency_reports import (
    API,
    FILE_HOST,
    NOW,
    SIGNATURE,
    TOKEN,
    Answer,
    GitHubSide,
    burst,
    file_url,
    found,
    generated,
    identifier,
    limits,
    refused,
    report,
    waiting,
)
from _testsupport import FakeFlags
from requests.adapters import HTTPAdapter

from ardoq_sync.application_build.libraries import (
    DIRECT,
    NOT_AVAILABLE,
    NOT_PERMITTED,
    PARTLY_READ,
    READ,
    REPORT_LIMIT,
    TRANSITIVE,
    UNPLACED,
    DependencyReading,
    Library,
    fields_of,
)
from ardoq_sync.canonical.bronze_silver import prepare_batch
from ardoq_sync.connectors import github, github_dependencies
from ardoq_sync.connectors.github import GitHubConnector
from ardoq_sync.connectors.github_dependencies import DependencyReader, Repository, api_session
from ardoq_sync.connectors.github_sbom import ReportError, parse_report
from ardoq_sync.models import ResourceNode
from ardoq_sync.read_surface import MAX_PAYLOAD_BYTES
from ardoq_sync.utils.flag_keys import FF_FEATURE_GITHUB_DEPENDENCY_REPORTS
from ardoq_sync.utils.security import BoundedSession, create_session_with_retries

LANGUAGES = ("python", "java", "dotnet", "go", "javascript")
Told = Tuple[str, str, str, str]


def told(libraries: Sequence[Library]) -> List[Told]:
    return sorted((one.ecosystem, one.name, one.version, one.relationship) for one in libraries)


def package(name: str, version: Optional[str] = "1.0.0", kind: str = "npm") -> Dict[str, Any]:
    held: Dict[str, Any] = {
        "name": name,
        "SPDXID": f"SPDXRef-{kind}-{name}-{version}",
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:{kind}/{name}@{version}",
            }
        ],
    }
    if version is not None:
        held["versionInfo"] = version
    return held


def document(*packages: Any) -> Dict[str, Any]:
    """A report whose every package hangs on the repository."""
    root = package("com.github.example-org/shop", "main", "github")
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relatedSpdxElement": root["SPDXID"],
            "relationshipType": "DESCRIBES",
        }
    ]
    relationships.extend(
        {
            "spdxElementId": root["SPDXID"],
            "relatedSpdxElement": held["SPDXID"],
            "relationshipType": "DEPENDS_ON",
        }
        for held in packages
        if isinstance(held, dict)
    )
    return {
        "spdxVersion": "SPDX-2.3",
        "packages": [root, *packages],
        "relationships": relationships,
    }


class TestTheDocument(unittest.TestCase):
    def test_each_language_gives_names_and_versions(self) -> None:
        expected: Mapping[str, List[Told]] = {
            "python": [
                ("pypi", "anyio", "4.16.0", UNPLACED),
                ("pypi", "pydantic", "2.14.4", UNPLACED),
                ("pypi", "pydantic-core", "2.50.5", TRANSITIVE),
                ("pypi", "starlette", "1.7.0", UNPLACED),
            ],
            "java": [
                ("maven", "com.puppycrawl.tools:checkstyle", "12.3.1", UNPLACED),
                ("maven", "org.postgresql:postgresql", "", UNPLACED),
                ("maven", "org.webjars.npm:bootstrap", "5.3.9", UNPLACED),
            ],
            "dotnet": [
                ("nuget", "IdentityModel", "7.0.0", UNPLACED),
                ("nuget", "Microsoft.Maui.Controls", "11.0.10", UNPLACED),
                ("nuget", "Pgvector", ">= 0", UNPLACED),
            ],
            "go": [
                ("golang", "github.com/quic-go/qpack", "v0.6.0", TRANSITIVE),
                ("golang", "github.com/quic-go/quic-go", "v0.60.0", UNPLACED),
                ("golang", "golang.org/x/crypto", "v0.60.0", TRANSITIVE),
                ("golang", "golang.org/x/net", "v0.64.0", UNPLACED),
            ],
            "javascript": [
                ("npm", "asynckit", "0.4.0", TRANSITIVE),
                ("npm", "axios", "1.16.0", DIRECT),
                ("npm", "follow-redirects", "1.16.2", TRANSITIVE),
                ("npm", "follow-redirects", "1.16.3", UNPLACED),
                ("npm", "form-data", "4.0.6", TRANSITIVE),
                ("npm", "form-data", "4.0.7", DIRECT),
                ("npm", "mime-types", "2.1.35", TRANSITIVE),
                # Three versions hang on the repository, and which of them its
                # package.json asked for the report does not say.
                ("npm", "typescript", "4.9.5", UNPLACED),
                ("npm", "typescript", "5.9.3", UNPLACED),
                ("npm", "typescript", "7.0.2", UNPLACED),
            ],
        }
        named = frozenset({"axios", "form-data", "typescript", "pydantic", "asynckit"})
        for language in LANGUAGES:
            with self.subTest(language=language):
                read = parse_report(report(language), named)
                self.assertEqual(told(read.libraries), expected[language])
                self.assertEqual((read.unreadable, read.versions_left_out), (0, 0))

    def test_a_library_under_two_ids_stands_nearest_to_the_repository_once(self) -> None:
        hung, below = package("left"), {**package("left"), "SPDXID": "SPDXRef-again"}
        held = document(hung, package("right"))
        held["packages"].append(below)
        held["relationships"].append(
            {
                "spdxElementId": package("right")["SPDXID"],
                "relatedSpdxElement": "SPDXRef-again",
                "relationshipType": "DEPENDS_ON",
            }
        )
        for packages in (held["packages"], held["packages"][::-1]):
            read = parse_report({**held, "packages": packages})
            self.assertEqual(
                told(read.libraries),
                [("npm", "left", "1.0.0", UNPLACED), ("npm", "right", "1.0.0", UNPLACED)],
            )

    def test_direct_is_said_of_a_library_of_npm_alone(self) -> None:
        """A package.json names nothing of another language."""
        held = document(package("redis"), package("redis", "7.0.0", "pypi"))
        self.assertEqual(
            told(parse_report(held, frozenset({"redis"})).libraries),
            [("npm", "redis", "1.0.0", DIRECT), ("pypi", "redis", "7.0.0", UNPLACED)],
        )

    def test_only_the_document_says_which_repository_it_is_of(self) -> None:
        held = document(package("a"))
        described = held["relationships"][0]
        held["relationships"].append(
            {**described, "spdxElementId": "SPDXRef-other", "relatedSpdxElement": "SPDXRef-b"}
        )
        self.assertEqual(told(parse_report(held).libraries), [("npm", "a", "1.0.0", UNPLACED)])

    def test_the_repository_is_no_package_that_could_not_be_read(self) -> None:
        held = document(package("a"))
        held["packages"][0]["externalRefs"] = []
        self.assertEqual(parse_report(held).unreadable, 0)

    def test_a_package_nothing_depends_on_is_not_called_transitive(self) -> None:
        held = document()
        held["packages"].append(package("loose"))
        self.assertEqual(told(parse_report(held).libraries), [("npm", "loose", "1.0.0", UNPLACED)])

    def test_a_package_of_another_repository_is_a_library(self) -> None:
        """Only the repository itself and the actions of its workflows are none."""
        held = document(
            package("example-org/vendored", "v2.1.0", "github"),
            package("actions/checkout", "4.0.0", "githubactions"),
        )
        read = parse_report(held)
        self.assertEqual(
            told(read.libraries), [("github", "example-org/vendored", "v2.1.0", UNPLACED)]
        )
        self.assertEqual(read.unreadable, 0)

    def test_a_package_the_report_only_refers_to_is_one_not_read(self) -> None:
        held = document(package("a"), package("b"))
        held["packages"] = held["packages"][:1]
        read = parse_report(held)
        self.assertEqual((read.libraries, read.unreadable), ((), 2))
        held["packages"].append(package("a"))
        self.assertEqual(parse_report(held).unreadable, 1)

    def test_a_package_that_depends_on_the_repository_leaves_nothing_unread(self) -> None:
        held = document(package("a"))
        held["relationships"].append(
            {
                "spdxElementId": package("a")["SPDXID"],
                "relatedSpdxElement": held["packages"][0]["SPDXID"],
                "relationshipType": "DEPENDS_ON",
            }
        )
        self.assertEqual(parse_report(held).unreadable, 0)

    def test_a_name_in_package_json_is_the_reports_with_the_same_case_alone(self) -> None:
        held = document(package("JSONStream"), package("moment"))
        self.assertEqual(
            told(parse_report(held, frozenset({"jsonstream", "moment"})).libraries),
            [("npm", "JSONStream", "1.0.0", UNPLACED), ("npm", "moment", "1.0.0", DIRECT)],
        )

    def test_githubs_word_that_versions_are_missing_is_told(self) -> None:
        said = (
            "Exact versions could not be resolved for some packages. For more information: "
            "https://docs.github.com/en/code-security"
        )
        for comment, unresolved in ((said, True), ("Something else.", False), (None, False)):
            held = {**document(package("a")), "comment": comment}
            self.assertEqual(parse_report(held).unresolved, unresolved)

    def test_a_repository_without_a_manifest_has_no_library(self) -> None:
        self.assertEqual(parse_report(document()).libraries, ())

    def test_what_cannot_be_read_is_counted_and_never_guessed(self) -> None:
        nameless = {**package("x"), "name": 7}
        spaced = package("two words")
        without_url = package("y")
        without_url["externalRefs"] = []
        other_url = {**package("z"), "externalRefs": [{"referenceType": "cpe23Type"}, "pkg:npm/z"]}
        named = {"referenceType": "purl", "referenceLocator": "npm/v@1.0.0"}
        no_url = {**package("v"), "externalRefs": [named]}
        of_another_type = {"referenceType": "cpe23Type", "referenceLocator": "pkg:npm/u@1.0.0"}
        no_purl = {**package("u"), "externalRefs": [of_another_type]}
        odd_kind = package("w", kind="N P M")
        odd = (nameless, spaced, without_url, other_url, no_url, no_purl, odd_kind, "text")
        read = parse_report(document(*odd, package("kept")))
        self.assertEqual(told(read.libraries), [("npm", "kept", "1.0.0", UNPLACED)])
        self.assertEqual((read.unreadable, read.versions_left_out), (8, 0))

    def test_a_version_that_may_hold_an_address_is_not_shown(self) -> None:
        for version in (
            "git+https://user:word@example.com/a.git",
            "file:../a",
            "1.0\n2",
            "9" * 101,
        ):
            with self.subTest(version=version[:20]):
                read = parse_report(document(package("a", version)))
                self.assertEqual(told(read.libraries), [("npm", "a", "", UNPLACED)])
                self.assertEqual((read.unreadable, read.versions_left_out), (0, 1))
        for version in (
            ">= 2.5,< 4",
            "^2.0.0 || 3.*",
            "v0.0.0-20180306012644-bacd9c7ef1dd+x",
            "~1",
        ):
            read = parse_report(document(package("a", version)))
            self.assertEqual(told(read.libraries), [("npm", "a", version, UNPLACED)])

    def test_a_document_of_another_shape_is_refused_whole(self) -> None:
        whole = document(package("a"))
        described = whole["relationships"][0]
        shapes: Tuple[Tuple[object, str], ...] = (
            ([], "no JSON object"),
            ({"sbom": whole}, "no version of SPDX"),
            ({**whole, "spdxVersion": "SPDX-3.0"}, "no version of SPDX"),
            ({**whole, "packages": None}, "no packages"),
            ({**whole, "relationships": None}, "no relationships"),
            ({**whole, "relationships": ["x", described]}, "a relationship that is none"),
            ({**whole, "relationships": whole["relationships"][1:]}, "which repository"),
            (
                {**whole, "relationships": [described, {**described, "relatedSpdxElement": "b"}]},
                "which repository",
            ),
            (
                {**whole, "relationships": [{**described, "relatedSpdxElement": None}]},
                "which repository",
            ),
        )
        for held, reason in shapes:
            with self.subTest(reason=reason), self.assertRaisesRegex(ReportError, reason):
                parse_report(held)


class TestWhatARecordCarries(unittest.TestCase):
    LIBRARIES = (
        Library("npm", "ms", "2.1.3", TRANSITIVE),
        Library("npm", "vary", "", UNPLACED),
        Library("npm", "express", "4.19.2", DIRECT),
    )

    def reading(self, status: str = READ, reason: str = "") -> DependencyReading:
        return DependencyReading(status, reason, self.LIBRARIES, 3)

    def test_the_nearest_libraries_come_first(self) -> None:
        fields, used = fields_of(self.reading(), 1000)
        entries = ["npm d express 4.19.2", "npm u vary", "npm t ms 2.1.3"]
        self.assertEqual(
            fields,
            {
                "dependency_status": READ,
                "dependency_status_reason": REPORT_LIMIT,
                "dependencies_reported": 3,
                "dependency_libraries": entries,
            },
        )
        self.assertEqual(used, sum(len(json.dumps(entry)) + 2 for entry in entries))

    def test_a_list_that_is_cut_says_so_and_is_never_read_whole(self) -> None:
        _, whole = fields_of(self.reading(), 1000)
        self.assertEqual(fields_of(self.reading(), whole)[0]["dependency_status"], READ)
        fields, used = fields_of(self.reading(), whole - 1)
        self.assertEqual(fields["dependency_status"], PARTLY_READ)
        self.assertTrue(
            fields["dependency_status_reason"].startswith("2 of 3 libraries are listed")
        )
        self.assertEqual(fields["dependency_libraries"], ["npm d express 4.19.2", "npm u vary"])
        self.assertEqual(fields["dependencies_reported"], 3)
        self.assertLess(used, whole)
        both, _ = fields_of(self.reading(PARTLY_READ, "1 package was odd"), 0)
        self.assertEqual(both["dependency_libraries"], [])
        self.assertTrue(
            both["dependency_status_reason"].startswith("1 package was odd; 0 of 3 libraries")
        )
        for reason in (fields, both):
            self.assertTrue(reason["dependency_status_reason"].endswith(f"; {REPORT_LIMIT}"))

    def test_a_report_read_whole_says_what_it_may_leave_out(self) -> None:
        """A Gradle build that submits nothing is in no report, and no word of
        the report says so."""
        reason = fields_of(self.reading(), 1000)[0]["dependency_status_reason"]
        self.assertIn("does not say what it leaves out", reason)
        self.assertIn("a language of the repository without a library here", reason)

    def test_no_library_further_off_takes_the_place_of_a_nearer_one(self) -> None:
        room = len(json.dumps("npm t ms 2.1.3")) + 2
        self.assertEqual(fields_of(self.reading(), room)[0]["dependency_libraries"], [])

    def test_a_repository_that_was_not_read_carries_no_list(self) -> None:
        for status in (NOT_AVAILABLE, NOT_PERMITTED):
            fields, used = fields_of(DependencyReading(status, "why"), 1000)
            self.assertEqual(
                fields, {"dependency_status": status, "dependency_status_reason": "why"}
            )
            self.assertEqual(used, 0)

    def test_a_repository_read_with_no_library_says_so(self) -> None:
        fields, _ = fields_of(DependencyReading(READ), 1000)
        self.assertEqual(
            fields,
            {
                "dependency_status": READ,
                "dependency_status_reason": REPORT_LIMIT,
                "dependencies_reported": 0,
                "dependency_libraries": [],
            },
        )


class Clock:
    """Time that passes only while the reader waits."""

    def __init__(self) -> None:
        self.at = 1000.0
        self.waits: List[float] = []

    def __call__(self) -> float:
        return self.at

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.at += seconds


class Slow(io.BytesIO):
    """A body of which half a second passes for every byte that arrives."""

    def __init__(self, held: bytes, clock: Clock) -> None:
        super().__init__(held)
        self._clock = clock

    def read(self, size: Optional[int] = -1, /) -> bytes:
        held = super().read(size)
        self._clock.at += 0.5 * len(held)
        return held


class Stalled(io.BytesIO):
    """A body that stops arriving after its first part."""

    def read(self, size: Optional[int] = -1, /) -> bytes:
        if self.tell():
            raise TimeoutError("stalled")
        return super().read(size)


class ReaderCase(unittest.TestCase):
    def setUp(self) -> None:
        self.side = GitHubSide()
        self.clock = Clock()
        self.enterContext(self.side.installed())
        # Nothing but the reader's own clock is waited on.
        self.enterContext(
            patch("urllib3.util.retry.Retry.sleep", side_effect=AssertionError("urllib3 waited"))
        )

    def reader(self) -> DependencyReader:
        return DependencyReader(
            API,
            lambda: api_session(self.side.session()),
            clock=self.clock,
            now=lambda: NOW + self.clock.at - 1000.0,
            sleep=self.clock.sleep,
        )

    def read(self, *names: str) -> Dict[str, DependencyReading]:
        return self.reader().read([Repository(name) for name in names])

    def reading(self) -> DependencyReading:
        return self.read("example-org/shop")["example-org/shop"]

    def assert_not_read(self, status: str, reason: str) -> None:
        reading = self.reading()
        self.assertEqual((reading.status, reading.reason), (status, reason))
        self.assertEqual((reading.libraries, reading.reported), ((), 0))


class TestTheSteps(ReaderCase):
    def test_a_report_is_asked_for_waited_for_and_fetched(self) -> None:
        self.side.holds("example-org/shop", 1, report("go"))
        reading = self.reading()
        self.assertEqual((reading.status, reading.reason, reading.reported), (READ, "", 4))
        self.assertEqual(len(reading.libraries), 4)
        steps = "https://api.github.com/repos/example-org/shop/dependency-graph/sbom"
        fetch = f"{steps}/fetch-report/00000000-0000-4000-8000-000000000001"
        self.assertEqual(
            [asked.url for asked in self.side.asked],
            [
                f"{steps}/generate-report",
                fetch,
                fetch,
                "https://dgpproduction.blob.core.windows.net/sboms/"
                f"00000000-0000-4000-8000-000000000001.json?{SIGNATURE}",
            ],
        )
        self.assertEqual(self.clock.waits, [1])

    def test_the_token_goes_to_the_api_and_never_to_the_host_of_the_file(self) -> None:
        self.side.holds("example-org/shop", 1, report("go"))
        self.reading()
        *api, file = self.side.asked
        for asked in api:
            self.assertEqual(asked.headers["Authorization"], f"Bearer {TOKEN}")
            self.assertEqual(asked.headers["X-GitHub-Api-Version"], "2026-03-10")
            self.assertEqual(asked.headers["Accept"], "application/vnd.github+json")
        self.assertNotIn("Authorization", file.headers)
        self.assertNotIn(TOKEN, json.dumps(dict(file.headers)))

    def test_the_sessions_of_the_reader_send_nothing_again_by_themselves(self) -> None:
        """urllib3 would log the address of a file, and wait beside the reader."""
        source = create_session_with_retries()
        source.headers["Authorization"] = f"Bearer {TOKEN}"
        source.proxies = {"https": "https://proxy.example.com"}
        source.verify = "/etc/ssl/example.pem"
        asking, file = api_session(source), github_dependencies._file_session()
        for session in (source, asking, file):
            self.addCleanup(session.close)
        for session in (asking, file):
            adapter = session.get_adapter("https://example.com/")
            assert isinstance(adapter, HTTPAdapter)
            self.assertEqual(adapter.max_retries.total, 0)
        self.assertEqual(asking.headers["Authorization"], f"Bearer {TOKEN}")
        self.assertEqual((asking.proxies, asking.verify), (source.proxies, source.verify))
        assert isinstance(file, BoundedSession)
        self.assertEqual(file.max_response_bytes, 16 * 1024 * 1024)
        self.assertNotIn("Authorization", file.headers)

    def test_every_session_is_closed_whatever_came_of_it(self) -> None:
        connector = self.side.session()
        self.side.holds("example-org/shop", 1, report("go"))
        self.side.steps("example-org/lost", 2, file=[requests.ConnectionError("reset")])
        self.side.steps("example-org/odd", 3, file=[RuntimeError("odd")])
        reader = DependencyReader(
            API, lambda: api_session(connector), clock=self.clock, sleep=self.clock.sleep
        )
        reader.read([Repository(f"example-org/{name}") for name in ("shop", "lost", "odd")])
        self.assertEqual(len(self.side.paths(FILE_HOST)), 5)
        self.assertEqual(self.side.open, [connector.get_adapter(API)])

    def test_the_wait_is_the_one_github_asks_for_within_a_bound(self) -> None:
        answers = [
            waiting(None),
            waiting("0"),
            waiting("7"),
            waiting("600"),
            waiting("soon"),
            found(file_url(1)),
        ]
        self.side.holds("example-org/shop", 1, report("go"))
        self.side.at(
            f"{API}/repos/example-org/shop/dependency-graph/sbom/fetch-report/{identifier(1)}",
            *answers,
        )
        self.assertEqual(self.reading().status, READ)
        self.assertEqual(self.clock.waits, [2, 1, 7, 15, 2])

    def test_a_report_that_is_never_made_is_given_up(self) -> None:
        self.side.steps("example-org/shop", 1, fetch=[waiting()])
        self.assert_not_read(
            NOT_AVAILABLE, "GitHub had not finished the report in the time it was given"
        )
        self.assertEqual(len(self.side.asked), 1 + 15)

    def test_only_the_id_is_taken_from_the_address_github_gives(self) -> None:
        elsewhere = f"https://attacker.example.com/a/sbom/fetch-report/{identifier(1)}"
        self.side.holds("example-org/shop", 1, report("go"))
        generate = f"{API}/repos/example-org/shop/dependency-graph/sbom/generate-report"
        self.side.at(generate, Answer(201, {"sbom_url": elsewhere}, limits("dependency_sbom")))
        self.assertEqual(self.reading().status, READ)
        self.assertEqual({urlhost(asked.url) for asked in self.side.asked}, HOSTS)
        for address in (
            None,
            7,
            "",
            f"{API}/repos/o/r/dependency-graph/sbom/fetch-report/",
            f"{API}/repos/o/r/dependency-graph/sbom/fetch-report/{identifier(1)}/more",
            f"{API}/repos/o/r/dependency-graph/sbom/fetch-report/../../{identifier(1)}",
            f"{API}/repos/o/r/other/{identifier(1)}",
            f"{API}/?/sbom/fetch-report/{identifier(1)}",
        ):
            with self.subTest(address=address):
                self.side.asked.clear()
                self.side.at(
                    generate, Answer(201, {"sbom_url": address}, limits("dependency_sbom"))
                )
                self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_ANSWER)
                self.assertEqual(len(self.side.asked), 1)

    def test_an_answer_that_is_no_object_is_not_the_documented_one(self) -> None:
        for body in (b"[]", b"<html>", b""):
            self.side.steps("example-org/shop", 1, generate=[Answer(201, body, {})])
            self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_ANSWER)

    def test_every_refusal_says_what_it_is(self) -> None:
        for status, state, asked_for, made in (
            (
                401,
                NOT_PERMITTED,
                github_dependencies.REASON_REFUSED,
                github_dependencies.REASON_REFUSED,
            ),
            (
                403,
                NOT_PERMITTED,
                github_dependencies.REASON_REFUSED,
                github_dependencies.REASON_REFUSED,
            ),
            (
                404,
                NOT_AVAILABLE,
                github_dependencies.REASON_NO_GRAPH,
                github_dependencies.REASON_GONE,
            ),
            (
                301,
                NOT_AVAILABLE,
                github_dependencies.REASON_MOVED,
                github_dependencies.REASON_MOVED,
            ),
            (
                500,
                NOT_AVAILABLE,
                github_dependencies.REASON_ANSWER,
                github_dependencies.REASON_ANSWER,
            ),
            (
                200,
                NOT_AVAILABLE,
                github_dependencies.REASON_ANSWER,
                github_dependencies.REASON_ANSWER,
            ),
        ):
            with self.subTest(status=status, step="generate-report"):
                self.side.steps("example-org/shop", 1, generate=[refused(status)])
                self.assert_not_read(state, asked_for)
            with self.subTest(status=status, step="fetch-report"):
                self.side.steps("example-org/shop", 1, fetch=[refused(status)])
                self.assert_not_read(state, made)


HOSTS = {"api.github.com", FILE_HOST}


def urlhost(url: str) -> str:
    return url.split("/")[2]


class TestTheRedirect(ReaderCase):
    def test_it_is_followed_to_the_known_host_alone(self) -> None:
        path = f"/sboms/{identifier(1)}.json?{SIGNATURE}"
        for location in (
            f"http://{FILE_HOST}{path}",
            f"https://other.blob.core.windows.net{path}",
            f"https://{FILE_HOST}.example.com{path}",
            f"https://{FILE_HOST}@example.com{path}",
            f"https://user:word@{FILE_HOST}{path}",
            f"https://{FILE_HOST}:8443{path}",
            f"https://{FILE_HOST}:none{path}",
            "https://api.github.com/user",
            "/relative",
            "",
        ):
            with self.subTest(location=location[:60]):
                self.side.asked.clear()
                self.side.steps("example-org/shop", 1, fetch=[found(location)])
                self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_HOST)
                self.assertEqual({urlhost(asked.url) for asked in self.side.asked}, {API[8:]})

    def test_one_without_an_address_is_not_the_documented_answer(self) -> None:
        self.side.steps("example-org/shop", 1, fetch=[Answer(302, b"", limits("core", 4900))])
        self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_ANSWER)

    def test_the_host_named_with_its_own_port_is_the_known_one(self) -> None:
        self.side.holds("example-org/shop", 1, report("go"))
        self.side.at(
            f"{API}/repos/example-org/shop/dependency-graph/sbom/fetch-report/{identifier(1)}",
            found(file_url(1, f"{FILE_HOST}:443")),
        )
        self.side.at(
            file_url(1, f"{FILE_HOST}:443"), Answer(200, json.dumps(report("go")).encode(), {})
        )
        self.assertEqual(self.reading().status, READ)

    def test_a_second_redirect_is_not_followed(self) -> None:
        self.side.steps(
            "example-org/shop", 1, file=[found("https://example.com/elsewhere"), found("x")]
        )
        self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_DOWNLOAD)
        self.assertEqual(len(self.side.paths(FILE_HOST)), 1)

    def test_a_file_that_cannot_be_had_leaves_the_repository_unread(self) -> None:
        self.side.steps("example-org/shop", 1, file=[Answer(403, b"<Error/>", {})])
        self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_DOWNLOAD)
        for body in (b"{", b"[" * 200_000, b"\xff\xfe"):
            self.side.steps("example-org/shop", 1, file=[Answer(200, body, {})])
            self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_JSON)
        self.side.holds("example-org/shop", 1, {"message": "x"})
        self.assert_not_read(NOT_AVAILABLE, "the report is of no version of SPDX that is read")

    def test_a_file_is_asked_for_three_times_at_most(self) -> None:
        lost = requests.ConnectionError(f"https://{FILE_HOST}/x?{SIGNATURE}")
        self.side.steps("example-org/shop", 1, file=[lost])
        self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_DOWNLOAD)
        self.assertEqual(len(self.side.paths(FILE_HOST)), 3)
        self.side.steps(
            "example-org/shop",
            1,
            file=[lost, refused(503), Answer(200, json.dumps(report("go")).encode(), {})],
        )
        self.assertEqual(self.reading().status, READ)

    def test_a_report_past_its_bound_is_not_read_in_part(self) -> None:
        self.side.steps(
            "example-org/shop", 1, file=[Answer(200, b" " * (16 * 1024 * 1024 + 1), {})]
        )
        self.assert_not_read(NOT_AVAILABLE, "the report is larger than 16 MiB")

    def test_no_log_line_holds_the_address_of_a_file(self) -> None:
        self.side.steps(
            "example-org/shop", 1, file=[RuntimeError(f"https://{FILE_HOST}/x?{SIGNATURE}")]
        )
        self.side.steps("example-org/two", 2, file=[refused(403)])
        self.side.steps("example-org/three", 3, fetch=[found(f"https://evil.test/?{SIGNATURE}")])
        with self.assertLogs("ardoq_sync", "DEBUG") as logged:
            readings = self.read("example-org/shop", "example-org/two", "example-org/three")
        self.assertEqual({one.status for one in readings.values()}, {NOT_AVAILABLE})
        self.assertEqual(readings["example-org/shop"].reason, github_dependencies.REASON_NO_ANSWER)
        text = "\n".join(logged.output)
        self.assertIn("The dependencies of example-org/shop failed to be read: RuntimeError.", text)
        for word in ("sig=", FILE_HOST, "evil.test", TOKEN):
            self.assertNotIn(word, text)
            self.assertNotIn(word, "".join(one.reason for one in readings.values()))


class TestSeveralRepositories(ReaderCase):
    def test_one_that_cannot_be_read_takes_nothing_from_another(self) -> None:
        self.side.holds("example-org/shop", 1, report("javascript"))
        self.side.steps("example-org/closed", 2, generate=[refused(403)])
        self.side.steps(
            "example-org/lost", 3, generate=[requests.ConnectionError("connection reset")]
        )
        self.side.holds("example-org/orders", 4, report("python"))
        names = ("example-org/shop", "example-org/closed", "example-org/lost", "example-org/orders")
        readings = self.read(*names)
        self.assertEqual(tuple(readings), names)
        self.assertEqual(
            [readings[name].status for name in names],
            [READ, NOT_PERMITTED, NOT_AVAILABLE, READ],
        )
        self.assertEqual([len(readings[name].libraries) for name in names], [10, 0, 0, 4])

    def test_a_report_with_an_odd_entry_is_read_in_part(self) -> None:
        self.side.holds(
            "example-org/shop", 1, document(package("a", "x@y"), package("two words"), package("b"))
        )
        reading = self.reading()
        self.assertEqual(reading.status, PARTLY_READ)
        self.assertEqual(
            reading.reason,
            "1 package(s) of the report could not be read; "
            "1 version(s) are written in a form that is not shown",
        )
        self.assertEqual((len(reading.libraries), reading.reported), (2, 3))

    def test_versions_github_could_not_resolve_are_told_in_our_words(self) -> None:
        said = "Exact versions could not be resolved for some packages. For more: https://x.test"
        self.side.holds("example-org/shop", 1, {**document(package("a")), "comment": said})
        reading = self.reading()
        self.assertEqual(
            (reading.status, reading.reason),
            (READ, "GitHub could not resolve the exact version of some libraries"),
        )

    def test_no_more_than_four_are_read_at_once(self) -> None:
        names = [f"example-org/r{number}" for number in range(12)]
        for number, name in enumerate(names):
            self.side.holds(name, number, report("go"))
        lock, now, most = threading.Lock(), 0, 0
        send = self.side.send

        def counted(*args: Any, **kwargs: Any) -> requests.Response:
            nonlocal now, most
            with lock:
                now += 1
                most = max(most, now)
            time.sleep(0.005)
            try:
                return send(*args, **kwargs)
            finally:
                with lock:
                    now -= 1

        with patch.object(self.side, "send", counted):
            readings = self.read(*names)
        self.assertEqual({one.status for one in readings.values()}, {READ})
        self.assertLessEqual(most, 4)

    def test_nothing_is_asked_for_no_repository(self) -> None:
        self.assertEqual(self.read(), {})
        self.assertEqual(self.side.asked, [])


class TestTheAllowance(ReaderCase):
    """Repositories read one after the other, so the order of the waits is known."""

    def setUp(self) -> None:
        super().setUp()
        for patched in (patch.object(github_dependencies, "MAX_WORKERS", 1),):
            patched.start()
            self.addCleanup(patched.stop)

    def generate(self, name: str = "shop") -> str:
        return f"{API}/repos/example-org/{name}/dependency-graph/sbom/generate-report"

    def test_a_refusal_for_asking_too_often_is_waited_out(self) -> None:
        spent = Answer(403, {}, limits("dependency_sbom", 0))
        for refusal, wait in (
            (spent, 61),
            # What is left when a burst is refused is no reason to wait for the
            # allowance to be given anew.
            (Answer(429, {}, limits("dependency_sbom", 5)), 60),
            (Answer(429, {}, {}), 60),
            (burst(), 60),
            (burst()._replace(body={"message": "API Rate Limit Exceeded"}), 60),
            (burst()._replace(headers={**limits("core", 4000), "Retry-After": "90"}), 90),
            (Answer(403, {}, {"Retry-After": "9"}), 9),
            (Answer(403, {}, {"Retry-After": "4000"}), 120),
            (Answer(403, {}, {**limits("x", 0), "X-RateLimit-Reset": "1"}), 60),
        ):
            with self.subTest(wait=wait, status=refusal.status):
                self.clock = Clock()
                self.side.holds("example-org/shop", 1, report("go"))
                self.side.at(self.generate(), refusal, generated("example-org/shop", 1))
                self.assertEqual(self.reading().status, READ)
                self.assertEqual(self.clock.waits, [wait, 1])

    def test_a_shorter_refusal_does_not_end_a_longer_one(self) -> None:
        """Two repositories are refused at once, and the longer wait is said first."""
        reader = self.reader()
        for seconds in ("90", "5"):
            answer = requests.Response()
            answer.status_code = 429
            answer.headers["Retry-After"] = seconds
            self.assertTrue(reader._limited(answer))
        self.assertEqual(reader._limited_until, self.clock.at + 90)

    def test_a_refusal_of_the_token_is_no_limit(self) -> None:
        for body in (
            {"message": "Resource not accessible by personal access token"},
            {"message": 7},
            b"[]",
            b"<html>",
        ):
            self.side.asked.clear()
            self.side.at(self.generate(), Answer(403, body, limits("core", 80)))
            self.assert_not_read(NOT_PERMITTED, github_dependencies.REASON_REFUSED)
            self.assertEqual(len(self.side.asked), 1)

    def test_one_request_is_sent_four_times_at_most_whatever_is_answered(self) -> None:
        limit, fault = Answer(429, {}, {"Retry-After": "45"}), refused(503)
        lost = requests.ConnectionError("reset")
        for answers, reason in (
            ([limit], github_dependencies.REASON_LIMITED),
            ([fault], github_dependencies.REASON_ANSWER),
            ([lost], github_dependencies.REASON_NO_ANSWER),
            ([fault, limit, lost, limit], github_dependencies.REASON_LIMITED),
            ([limit, fault, limit, fault], github_dependencies.REASON_ANSWER),
        ):
            with self.subTest(reason=reason, answers=len(answers)):
                self.clock = Clock()
                self.side.asked.clear()
                self.side.at(self.generate(), *answers)
                self.assert_not_read(NOT_AVAILABLE, reason)
                self.assertEqual(len(self.side.asked), 4)
                self.assertEqual(len(self.clock.waits), 3)
        self.assertEqual(self.clock.waits[0], 45)

    def test_a_fault_of_the_moment_is_no_answer(self) -> None:
        faults: List[Union[Answer, Exception]] = [
            requests.ConnectionError("reset"),
            requests.Timeout("late"),
            *(refused(status) for status in (500, 502, 503, 504)),
        ]
        for fault in faults:
            self.side.holds("example-org/shop", 1, report("go"))
            self.side.at(self.generate(), fault, generated("example-org/shop", 1))
            self.assertEqual(self.reading().status, READ)

    def test_no_wait_and_no_answer_outlasts_the_time_of_the_reading(self) -> None:
        for answer in (
            Answer(503, {}, {"Retry-After": "25"}),
            Answer(429, {}, {"Retry-After": "25"}),
            waiting("15"),
        ):
            with (
                self.subTest(status=answer.status),
                patch.object(github_dependencies, "READING_SECONDS", 12),
            ):
                self.side.asked.clear()
                self.side.at(self.generate(), answer)
                self.side.steps("example-org/shop", 1, fetch=[answer])
                self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_TIME)
                self.assertEqual(self.clock.waits, [])
                self.assertEqual([asked.timeout for asked in self.side.asked], [12, 12])

    def test_a_file_that_trickles_does_not_outlast_the_reading(self) -> None:
        whole = json.dumps(report("go")).encode()
        self.side.steps("example-org/shop", 1, file=[Answer(200, Slow(whole, self.clock), {})])
        began = self.clock.at
        self.assertGreater(0.5 * len(whole), 1800)
        self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_TIME)
        self.assertLessEqual(self.clock.at - began, 1800 + 0.5 * 64)

    def test_a_file_is_not_asked_for_once_the_time_is_over(self) -> None:
        late = found(file_url(1))._replace(body=Slow(b"moved" * 5, self.clock))
        self.side.steps("example-org/shop", 1, fetch=[late])
        with patch.object(github_dependencies, "READING_SECONDS", 12):
            self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_TIME)
        self.assertEqual(self.side.paths(FILE_HOST), [])

    def test_the_wait_before_another_download_does_not_outlast_the_reading(self) -> None:
        busy = Answer(503, {}, {"Retry-After": "25"})
        self.side.steps("example-org/shop", 1, fetch=[found(file_url(1))], file=[busy])
        with patch.object(github_dependencies, "READING_SECONDS", 12):
            self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_TIME)
        self.assertEqual((self.clock.waits, len(self.side.paths(FILE_HOST))), ([], 1))

    def test_a_file_that_stalls_is_read_anew_from_its_start(self) -> None:
        whole = json.dumps(report("go")).encode()
        self.side.steps(
            "example-org/shop",
            1,
            file=[Answer(200, Stalled(whole), {}), Answer(200, whole, {})],
        )
        self.assertEqual(self.reading().status, READ)
        self.assertEqual(len(self.side.paths(FILE_HOST)), 2)

    def test_a_file_is_not_asked_for_again_when_the_time_is_over(self) -> None:
        self.side.steps("example-org/shop", 1, fetch=[found(file_url(1))], file=[refused(503)])
        with patch.object(github_dependencies, "READING_SECONDS", 0.5):
            self.assert_not_read(NOT_AVAILABLE, github_dependencies.REASON_NO_TIME)
        # Waited for once, for less than was left, and not a second time.
        self.assertEqual(len(self.side.paths(FILE_HOST)), 2)
        self.assertAlmostEqual(self.side.asked[-1].timeout, 0.5 - 0.3)

    def test_it_is_waited_out_three_times_and_no_more(self) -> None:
        self.side.at(self.generate(), Answer(429, {}, {"Retry-After": "5"}))
        self.assert_not_read(NOT_AVAILABLE, "GitHub allows no more requests for reports now")
        self.assertEqual(len(self.side.asked), 4)
        self.assertEqual(self.clock.waits, [5, 5, 5])

    def test_after_the_last_report_that_is_allowed_the_next_waits(self) -> None:
        last = generated("example-org/shop", 1, remaining=0)
        for reset, wait in ((NOW + 60, 61), (NOW + 9, 10), (NOW - 9, 1)):
            # One worker, so that the first wait is the one after the last report.
            with self.subTest(wait=wait), patch.object(github_dependencies, "MAX_WORKERS", 1):
                self.clock = Clock()
                self.side.holds("example-org/shop", 1, report("go"))
                headers = {**last.headers, "X-RateLimit-Reset": str(reset)}
                self.side.at(self.generate(), last._replace(headers=headers))
                self.side.holds("example-org/two", 2, report("go"))
                readings = self.read("example-org/shop", "example-org/two")
                self.assertEqual([one.status for one in readings.values()], [READ, READ])
                self.assertEqual(self.clock.waits[0], wait)

    def test_the_requests_of_the_other_readers_are_left_to_them(self) -> None:
        fetch = f"{API}/repos/example-org/shop/dependency-graph/sbom/fetch-report/{identifier(1)}"
        for left, states in ((500, [READ, READ]), (499, [READ, NOT_AVAILABLE])):
            with self.subTest(left=left):
                self.side.holds("example-org/shop", 1, report("go"))
                self.side.holds("example-org/two", 2, report("go"))
                self.side.at(
                    fetch,
                    found(file_url(1))._replace(
                        headers={**limits("core", left), "Location": file_url(1)}
                    ),
                )
                self.side.asked.clear()
                readings = self.read("example-org/shop", "example-org/two")
                self.assertEqual([one.status for one in readings.values()], states)
        self.assertEqual(readings["example-org/two"].reason, github_dependencies.REASON_RESERVE)
        self.assertFalse(any("/two/" in path for path in self.side.paths()))

    def test_a_small_allowance_of_reports_is_not_the_shared_one(self) -> None:
        self.side.holds("example-org/shop", 1, report("go"))
        self.side.at(self.generate(), generated("example-org/shop", 1, remaining=3))
        self.assertEqual(self.reading().status, READ)

    def test_the_reading_ends_when_its_time_does(self) -> None:
        names = [f"example-org/r{number}" for number in range(40)]
        for number, name in enumerate(names):
            self.side.steps(name, number, fetch=[waiting("15")])
        send = self.side.send

        def slow(*args: Any, **kwargs: Any) -> requests.Response:
            self.clock.at += 1
            return send(*args, **kwargs)

        with patch.object(self.side, "send", slow):
            readings = list(self.read(*names).values())
        self.assertLessEqual(sum(self.clock.waits), 1800)
        self.assertEqual(readings[0].reason, github_dependencies.REASON_NOT_READY)
        self.assertEqual(readings[-1].reason, github_dependencies.REASON_NO_TIME)
        self.assertFalse(any("/r39/" in path for path in self.side.paths()))


class TestTheConnector(unittest.TestCase):
    """The GitHub source with the reading switched off and on."""

    def setUp(self) -> None:
        self.side = GitHubSide()
        self.repositories: List[Dict[str, Any]] = [
            self.repository("shop", "TypeScript"),
            self.repository("orders", "Python"),
            self.repository("closed", "Go"),
        ]
        self.side.holds("acme/shop", 1, report("javascript"))
        self.side.holds("acme/orders", 2, report("python"))
        self.side.steps("acme/closed", 3, generate=[refused(403)])
        self.side.otherwise(self.other)
        self.enterContext(self.side.installed())

    def repository(self, name: str, language: str, **more: Any) -> Dict[str, Any]:
        return {
            "name": name,
            "full_name": f"acme/{name}",
            "language": language,
            "size": 10,
            "contributors_url": f"{API}/repos/acme/{name}/contributors",
            **more,
        }

    def other(self, url: str) -> Answer:
        if url.startswith(f"{API}/orgs/acme/repos"):
            return Answer(200, json.dumps(self.repositories).encode(), {})
        if url == f"{API}/repos/acme/shop/contents/package.json":
            # {"dependencies": {"axios": "^1", "left-pad": "1"}}
            content = "eyJkZXBlbmRlbmNpZXMiOiB7ImF4aW9zIjogIl4xIiwgImxlZnQtcGFkIjogIjEifX0="
            return Answer(200, {"content": content}, {})
        if "/contributors?" in url:
            return Answer(200, b'[{"login": "dev"}]', {})
        return refused(404)

    def tree(self, *on: str) -> List[ResourceNode]:
        session = self.side.session()
        connector = GitHubConnector(session, "acme", flags=FakeFlags(**dict.fromkeys(on, True)))
        connector.dependency_reader = DependencyReader(
            API, lambda: api_session(session), sleep=lambda seconds: None
        )
        return connector.fetch_resource_tree()

    @staticmethod
    def fields(nodes: Sequence[ResourceNode]) -> Dict[str, Dict[str, Any]]:
        return {
            node.name: {
                key: value for key, value in node.extra_fields.items() if key.startswith("depend")
            }
            for node in nodes
            if node.resource_type == "GitHubRepository"
        }

    def test_switched_off_nothing_is_asked_and_no_field_is_written(self) -> None:
        nodes = self.tree()
        self.assertFalse(any("dependency-graph" in path for path in self.side.paths()))
        self.assertEqual(self.side.paths(FILE_HOST), [])
        self.assertEqual(self.fields(nodes), {"shop": {}, "orders": {}, "closed": {}})

    def test_switched_on_only_the_fields_of_the_repositories_are_added(self) -> None:
        before = self.tree()
        after = self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS)
        for node in after:
            for name in list(node.extra_fields):
                if name.startswith("depend"):
                    del node.extra_fields[name]
        self.assertEqual(
            [dataclasses.asdict(node) for node in after],
            [dataclasses.asdict(node) for node in before],
        )

    def test_each_repository_says_what_was_read_of_it(self) -> None:
        fields = self.fields(self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS))
        self.assertEqual(fields["shop"]["dependency_status"], READ)
        # The name its package.json holds makes the one version there direct.
        self.assertIn("npm d axios 1.16.0", fields["shop"]["dependency_libraries"])
        self.assertIn("npm u form-data 4.0.7", fields["shop"]["dependency_libraries"])
        self.assertEqual(fields["orders"]["dependencies_reported"], 4)
        self.assertEqual(
            fields["closed"],
            {
                "dependency_status": NOT_PERMITTED,
                "dependency_status_reason": github_dependencies.REASON_REFUSED,
            },
        )

    def test_the_reports_are_asked_for_after_everything_else_is_read(self) -> None:
        self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS)
        asked = ["dependency-graph" in path for path in self.side.paths()]
        self.assertEqual(asked, sorted(asked))
        self.assertIn(True, asked)

    def test_the_reader_it_is_built_with_holds_its_token(self) -> None:
        self.repositories = self.repositories[:1]
        self.side.steps(
            "acme/shop",
            1,
            fetch=[found(file_url(1))],
            file=[Answer(200, json.dumps(report("javascript")).encode(), {})],
        )
        session = self.side.session()
        connector = GitHubConnector(
            session, "acme", flags=FakeFlags(**{FF_FEATURE_GITHUB_DEPENDENCY_REPORTS: True})
        )
        nodes = connector.fetch_resource_tree()
        self.assertEqual(self.fields(nodes)["shop"]["dependency_status"], READ)
        reports = [asked for asked in self.side.asked if "dependency-graph" in asked.url]
        self.assertEqual({asked.headers["Authorization"] for asked in reports}, {f"Bearer {TOKEN}"})
        # The reader closes the session it asks by, and it is not the connector's.
        self.assertIn(session.get_adapter(API), self.side.open)

    def test_a_name_that_could_leave_its_path_is_not_asked_about(self) -> None:
        self.repositories.append(
            {**self.repository("x", "Go"), "full_name": "acme/..", "contributors_url": None}
        )
        fields = self.fields(self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS))
        self.assertEqual(
            fields["x"],
            {
                "dependency_status": NOT_AVAILABLE,
                "dependency_status_reason": "its name cannot be written in a request",
            },
        )
        # An address is written without its dots before it is asked.
        reports = [path for path in self.side.paths() if "dependency-graph" in path]
        self.assertTrue(all(path.startswith("/repos/acme/") for path in reports))
        self.assertEqual(fields["shop"]["dependency_status"], READ)

    def test_a_record_with_thousands_of_libraries_is_kept_and_says_it_is_cut(self) -> None:
        libraries = [package(f"@example-org/library-{number}") for number in range(6000)]
        self.side.holds("acme/shop", 1, document(*libraries))
        self.repositories[0]["topics"] = [f"topic-{number}" for number in range(800)]
        nodes = self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS)
        [shop] = [node for node in nodes if node.name == "shop"]
        self.assertEqual(shop.extra_fields["dependency_status"], PARTLY_READ)
        self.assertEqual(shop.extra_fields["dependencies_reported"], 6000)
        listed = len(shop.extra_fields["dependency_libraries"])
        self.assertGreater(listed, 500)
        self.assertIn(
            f"{listed} of 6000 libraries are listed",
            shop.extra_fields["dependency_status_reason"],
        )
        size = len(json.dumps(dataclasses.asdict(shop)))
        self.assertLess(size, MAX_PAYLOAD_BYTES)
        # What is left is the margin: no room that could hold a library is lost.
        self.assertGreater(size, MAX_PAYLOAD_BYTES - github.RECORD_MARGIN_BYTES - 200)
        batch = prepare_batch(
            "github",
            "20261227T000000Z-00000000",
            nodes,
            datetime(2026, 12, 27, tzinfo=timezone.utc),
        )
        self.addCleanup(batch.close)
        self.assertEqual(batch.quarantined_by_reason(), {})

    def test_the_libraries_of_a_run_have_a_bound_of_their_own(self) -> None:
        # What is left after the first repository holds none of the second, whose
        # nearest library takes 23 bytes.
        entry = len(json.dumps("npm d axios 1.16.0")) + 2
        with patch.object(github, "MAX_LIBRARY_BYTES", entry + 20):
            fields = self.fields(self.tree(FF_FEATURE_GITHUB_DEPENDENCY_REPORTS))
        self.assertEqual(fields["shop"]["dependency_libraries"], ["npm d axios 1.16.0"])
        self.assertEqual(fields["shop"]["dependency_status"], PARTLY_READ)
        self.assertEqual(fields["orders"]["dependency_libraries"], [])
        self.assertEqual(fields["orders"]["dependency_status"], PARTLY_READ)
        self.assertTrue(
            fields["orders"]["dependency_status_reason"].startswith("0 of 4 libraries are listed")
        )


if __name__ == "__main__":
    unittest.main()
