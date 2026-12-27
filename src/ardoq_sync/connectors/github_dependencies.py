"""Reads what each repository depends on from the report GitHub makes of its
dependency graph (ADR 0082).

GitHub makes the report on request, in three steps, all of them reads:

1. ``generate-report`` answers 201 with an address that ends in the ID of the
   report. Only the ID is taken from it;
2. ``fetch-report`` answers 202 while the report is made, and then a redirect;
3. the redirect leads to a file at another host, under an address that is signed
   for a short time.

The second host is the one place a redirect is followed. It is followed once, by
hand, over https, to the one host GitHub was seen to use, on a session that
never carries the token. The address opens the file for whoever holds it, so no
log line names it, and no text of an exception, which may hold it.

A repository whose report cannot be had says so and why, and takes nothing from
another. Nothing here fails the source. The report is asked for with an
allowance of its own, of so many a minute; the other requests share the one
every reader with this token has, and stop before it is used up.

One request is sent four times at most, for whatever reason it is sent again.
Once the time the reading was given is over, nothing more is asked or waited for:
so the sessions here have no retries of urllib3's own, which would wait beside
that. What is under way then may last longer. A timeout holds for the next bytes
of an answer and not for the whole of it, so an answer of the API that trickles is
read to its end, and a file until the chunk that is being filled is full.
"""

import json
import logging
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass
from typing import AbstractSet, Callable, Dict, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

import requests

from ardoq_sync.application_build.libraries import (
    NOT_AVAILABLE,
    NOT_PERMITTED,
    PARTLY_READ,
    READ,
    DependencyReading,
)
from ardoq_sync.connectors.github_sbom import Report, ReportError, parse_report
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import (
    PerThreadSession,
    ResponseTooLarge,
    copy_settings,
    create_session_with_retries,
    sanitize_for_log,
    send_repeated,
    validate_url,
)

# The version of the REST API whose documentation the three steps are written from.
API_VERSION = "2026-03-10"
API_HEADERS: Mapping[str, str] = {
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": API_VERSION,
}
# GitHub documents that the report is fetched by a redirect and names no host.
# This is the one every report read for ADR 0082 was at.
REPORT_HOST = "dgpproduction.blob.core.windows.net"
HTTPS_PORT = 443
_REPORT_ADDRESS = re.compile(
    r"/sbom/fetch-report/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/?"
)
_REDIRECTS = frozenset({301, 302, 303, 307, 308})

MAX_WORKERS = 4
HTTP_TIMEOUT = 30
DOWNLOAD_TIMEOUT = 30
DOWNLOAD_ATTEMPTS = 3
MAX_REPORT_BYTES = 16 * 1024 * 1024
# The time is looked at after each chunk, and a chunk is waited for until it is
# full: a small one keeps short what a file that trickles takes beyond the time.
CHUNK_BYTES = 64
MAX_POLLS = 15
DEFAULT_POLL_SECONDS = 2
MAX_POLL_SECONDS = 15
# What the reports of all repositories may take together.
READING_SECONDS = 1800
# How often one request is sent in all, with a wait between two.
MAX_SENDS = 4
# After these a request is sent again as after a lost connection. A 429 is not
# among them: it is waited out as GitHub asks, by every worker.
FAULTS = (500, 502, 503, 504)
# How long one refusal for asking too often is waited out.
MAX_LIMIT_SECONDS = 120
DEFAULT_LIMIT_SECONDS = 60
# GitHub refuses a burst with a 403 that has requests left and may name no wait;
# only its message tells it from a refusal of the token.
RATE_LIMIT = "rate limit"
# What is left of the allowance the token shares with every other reader.
SHARED_RESOURCE = "core"
SHARED_RESERVE = 500

REASON_NO_GRAPH = (
    "GitHub holds no dependency graph for the repository, or does not show the token its contents"
)
REASON_REFUSED = "GitHub refuses the token the report of the repository"
REASON_MOVED = "GitHub answers for the repository at another address"
REASON_LIMITED = "GitHub allows no more requests for reports now"
REASON_RESERVE = "the requests the token has left are kept for its other readers"
REASON_NO_TIME = "the time to read the dependencies of the repositories ran out"
REASON_NOT_READY = "GitHub had not finished the report in the time it was given"
REASON_GONE = "GitHub no longer held the report"
REASON_ANSWER = "GitHub gave an answer that is not the documented one"
REASON_HOST = "GitHub names a host for the report that is not the known one"
REASON_DOWNLOAD = "the file of the report could not be fetched"
REASON_TOO_LARGE = f"the report is larger than {MAX_REPORT_BYTES // (1024 * 1024)} MiB"
REASON_NO_JSON = "the report is no JSON"
REASON_NO_ANSWER = "GitHub gave no answer"
REASON_UNRESOLVED = "GitHub could not resolve the exact version of some libraries"


class _NotRead(Exception):
    """Why one repository's dependencies were not read, in words of our own."""

    def __init__(self, reason: str, status: str = NOT_AVAILABLE) -> None:
        super().__init__(reason)
        self.reason, self.status = reason, status


@dataclass(frozen=True)
class Repository:
    """A repository to ask about, with what its own package.json names."""

    full_name: str
    named: AbstractSet[str] = frozenset()


def _seconds(value: object) -> Optional[int]:
    return ascii_int(value.strip()) if isinstance(value, str) else None


def report_id(address: object) -> str:
    """The ID of the report at the end of the address GitHub answers with. The
    address itself is not asked: the request is built from the ID."""
    path = urlsplit(address).path if isinstance(address, str) else ""
    found = _REPORT_ADDRESS.search(path)
    if found is None or found.end() != len(path):
        raise _NotRead(REASON_ANSWER)
    return found.group(1)


def file_address(location: object) -> str:
    """The address a redirect names, as it was given, where it is one of the
    known host over https, with no user and at no port of its own."""
    if not isinstance(location, str):
        raise _NotRead(REASON_ANSWER)
    try:
        # Refuses any other scheme, a user in the address and a malformed port.
        # What it returns is written anew, and a signature holds for the original.
        validate_url(location, "address of a dependency report")
    except ConfigurationError:
        raise _NotRead(REASON_HOST) from None
    parts = urlsplit(location)
    if parts.hostname != REPORT_HOST or parts.port not in (None, HTTPS_PORT):
        raise _NotRead(REASON_HOST)
    return location


def api_session(source: requests.Session) -> requests.Session:
    """A session with the token and the settings of ``source``, for the reader's
    own requests to the API."""
    session = create_session_with_retries(retries=0)
    copy_settings(source, session)
    return session


def _file_session() -> requests.Session:
    # Without urllib3's retries, which log the address of the request before each.
    return create_session_with_retries(retries=0, max_response_bytes=MAX_REPORT_BYTES)


class DependencyReader:
    """Reads the reports of repositories, a few at once. ``asking`` makes the
    session that holds the token, and ``file_session`` one for each file."""

    def __init__(
        self,
        base_url: str,
        asking: Callable[[], requests.Session],
        file_session: Callable[[], requests.Session] = _file_session,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._base_url = base_url
        self._asking = asking
        self._file_session = file_session
        self._sessions = PerThreadSession()
        self._clock, self._now, self._sleep = clock, now, sleep
        self._log = logging.getLogger(f"{__name__}.DependencyReader")
        # Guards the two below, which every worker reads and writes.
        self._lock = threading.Lock()
        self._limited_until = 0.0
        self._reserve_reached = False
        self._until = 0.0

    def read(self, repositories: Sequence[Repository]) -> Dict[str, DependencyReading]:
        """What was read of each repository, by its full name: never fewer than
        were asked about."""
        self._until = self._clock() + READING_SECONDS
        session = self._asking()
        self._sessions = PerThreadSession(session)
        try:
            readings = self._sessions.map(
                self._reading, repositories, MAX_WORKERS, "github-dependencies"
            )
        finally:
            session.close()
        found = {
            repository.full_name: reading
            for repository, reading in zip(repositories, readings, strict=True)
        }
        statuses = Counter(reading.status for reading in found.values())
        self._log.info(
            "Read the dependencies of %d of %d repositories, %d of them in part.",
            statuses[READ] + statuses[PARTLY_READ],
            len(found),
            statuses[PARTLY_READ],
        )
        refused = Counter(
            reading.reason
            for reading in found.values()
            if reading.status not in (READ, PARTLY_READ)
        )
        for reason, count in sorted(refused.items()):
            self._log.warning(
                "The dependencies of %d repositories were not read: %s.", count, reason
            )
        return found

    def _reading(self, repository: Repository) -> DependencyReading:
        try:
            return _whole_or_part(self._report(repository))
        except _NotRead as refused:
            return DependencyReading(refused.status, refused.reason)
        except ReportError as malformed:
            return DependencyReading(NOT_AVAILABLE, str(malformed))
        except Exception as error:
            # The text of the exception may hold the signed address of a file.
            self._log.warning(
                "The dependencies of %s failed to be read: %s.",
                sanitize_for_log(repository.full_name, 200),
                type(error).__name__,
            )
            return DependencyReading(NOT_AVAILABLE, REASON_NO_ANSWER)

    def _report(self, repository: Repository) -> Report:
        steps = f"{self._base_url}/repos/{repository.full_name}/dependency-graph/sbom"
        identifier = self._generated(f"{steps}/generate-report")
        content = self._file(self._made(f"{steps}/fetch-report/{identifier}"))
        try:
            document: object = json.loads(content)
        except (ValueError, RecursionError):
            raise _NotRead(REASON_NO_JSON) from None
        return parse_report(document, repository.named)

    # --- GitHub's API ------------------------------------------------------

    def _generated(self, address: str) -> str:
        response = self._asked(address)
        if response.status_code != 201:
            raise _refusal(response.status_code, REASON_NO_GRAPH)
        try:
            answer: object = response.json()
        except ValueError:
            raise _NotRead(REASON_ANSWER) from None
        return report_id(answer.get("sbom_url") if is_json_object(answer) else None)

    def _made(self, address: str) -> str:
        """The address of the file, once GitHub has made it."""
        for _ in range(MAX_POLLS):
            response = self._asked(address)
            if response.status_code == 302:
                return file_address(response.headers.get("Location"))
            if response.status_code != 202:
                raise _refusal(response.status_code, REASON_GONE)
            asked = _seconds(response.headers.get("Retry-After"))
            self._wait(
                min(MAX_POLL_SECONDS, max(1, DEFAULT_POLL_SECONDS if asked is None else asked))
            )
        raise _NotRead(REASON_NOT_READY)

    def _asked(self, address: str) -> requests.Response:
        """What GitHub answers, once it is not that too much was asked."""
        sent = 0

        def send() -> requests.Response:
            nonlocal sent
            sent += 1
            return self._answer(address)

        while sent < MAX_SENDS:
            self._wait_for_the_limit()
            response = send_repeated(
                send, attempts=MAX_SENDS - sent, sleep=self._wait, statuses=FAULTS
            )
            if not self._limited(response):
                return response
        raise _NotRead(REASON_LIMITED)

    def _answer(self, address: str) -> requests.Response:
        try:
            return self._sessions.get().get(
                address,
                headers=dict(API_HEADERS),
                timeout=self._within(HTTP_TIMEOUT),
                allow_redirects=False,
            )
        except requests.TooManyRedirects as refused:
            # A session of the engine refuses every redirect, one it was told not
            # to follow too, and hands over the answer that held it.
            if refused.response is None:
                raise
            return refused.response

    def _limited(self, response: requests.Response) -> bool:
        """Whether GitHub refused the request for its number, having noted how
        long to ask nothing more: also after the last one that is allowed."""
        headers = response.headers
        left = _seconds(headers.get("X-RateLimit-Remaining"))
        retry_after = _seconds(headers.get("Retry-After"))
        shared = headers.get("X-RateLimit-Resource") == SHARED_RESOURCE
        refused = response.status_code == 429 or (
            response.status_code == 403
            and (left == 0 or retry_after is not None or _names_a_rate_limit(response))
        )
        with self._lock:
            if shared and left is not None and left < SHARED_RESERVE:
                self._reserve_reached = True
            if refused or left == 0:
                reset = _seconds(headers.get("X-RateLimit-Reset")) if left == 0 else None
                wait = DEFAULT_LIMIT_SECONDS
                if retry_after is not None:
                    wait = retry_after
                elif reset is not None:
                    # A refusal that names no wait is given a minute at least.
                    least = DEFAULT_LIMIT_SECONDS if refused else 1
                    wait = max(least, reset - int(self._now()) + 1)
                until = self._clock() + min(MAX_LIMIT_SECONDS, wait)
                self._limited_until = max(self._limited_until, until)
        return refused

    def _wait_for_the_limit(self) -> None:
        with self._lock:
            if self._reserve_reached:
                raise _NotRead(REASON_RESERVE)
            wait = self._limited_until - self._clock()
        self._wait(max(0.0, wait))

    def _wait(self, seconds: float) -> None:
        if self._clock() + seconds >= self._until:
            raise _NotRead(REASON_NO_TIME)
        if seconds > 0:
            self._sleep(seconds)

    def _within(self, seconds: float) -> float:
        """``seconds``, or what is left of the reading where that is less."""
        self._wait(0)
        return min(seconds, self._until - self._clock())

    # --- The file ----------------------------------------------------------

    def _file(self, address: str) -> bytes:
        session = self._file_session()
        content = bytearray()

        def send() -> requests.Response:
            content.clear()
            with session.get(
                address,
                timeout=self._within(DOWNLOAD_TIMEOUT),
                allow_redirects=False,
                stream=True,
            ) as response:
                if response.status_code == 200:
                    for chunk in response.iter_content(CHUNK_BYTES):
                        self._wait(0)
                        content.extend(chunk)
                return response

        try:
            response = send_repeated(send, attempts=DOWNLOAD_ATTEMPTS, sleep=self._wait)
            if response.status_code != 200:
                raise _NotRead(REASON_DOWNLOAD)
            return bytes(content)
        except ResponseTooLarge:
            raise _NotRead(REASON_TOO_LARGE) from None
        except requests.RequestException:
            raise _NotRead(REASON_DOWNLOAD) from None
        finally:
            session.close()


def _names_a_rate_limit(response: requests.Response) -> bool:
    try:
        answer: object = response.json()
    except ValueError:
        return False
    message = answer.get("message") if is_json_object(answer) else None
    return isinstance(message, str) and RATE_LIMIT in message.lower()


def _refusal(status: int, not_found: str) -> _NotRead:
    if status in (401, 403):
        return _NotRead(REASON_REFUSED, NOT_PERMITTED)
    if status == 404:
        return _NotRead(not_found)
    return _NotRead(REASON_MOVED if status in _REDIRECTS else REASON_ANSWER)


def _whole_or_part(report: Report) -> DependencyReading:
    missing: List[str] = []
    if report.unreadable:
        missing.append(f"{report.unreadable} package(s) of the report could not be read")
    if report.versions_left_out:
        missing.append(
            f"{report.versions_left_out} version(s) are written in a form that is not shown"
        )
    status = PARTLY_READ if missing else READ
    if report.unresolved:
        missing.append(REASON_UNRESOLVED)
    return DependencyReading(
        status,
        "; ".join(missing),
        report.libraries,
        len(report.libraries) + report.unreadable,
    )
