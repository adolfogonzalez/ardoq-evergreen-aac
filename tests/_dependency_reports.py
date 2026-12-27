"""GitHub's dependency reports, as the REST API and the host of the files answered
for ADR 0082: the statuses, the headers and the shape of the documents.

``GitHubSide`` stands behind real sessions, each built by the product's own code
with only its transport replaced (``installed``), so what a test finds in
``asked`` is the request as it would have left, sent again as often as the
retries the session was built with say. The documents of
``data/dependency_reports`` are cut from reports of well-known public
repositories, one for each language, under the names of an invented organisation.
"""

import io
import json
import threading
from pathlib import Path
from typing import (
    Any,
    Callable,
    ContextManager,
    Dict,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Union,
)
from unittest.mock import patch
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3 import HTTPResponse
from urllib3.exceptions import MaxRetryError
from urllib3.util.retry import Retry

from ardoq_sync.connectors import github_dependencies
from ardoq_sync.utils.security import create_session_with_retries

REPORTS = Path(__file__).parent / "data" / "dependency_reports"
API = "https://api.github.com"
# Where every report was found; the query is the signature that opens the file.
FILE_HOST = "dgpproduction.blob.core.windows.net"
SIGNATURE = "sv=2026-04-06&se=2026-12-27T01%3A00%3A00Z&sr=b&sp=r&sig=c2lnbmF0dXJl%2Fb3BlbnM%3D"
TOKEN = "example-token"  # noqa: S105 - opens nothing
RESET_AT = 1_800_000_060
NOW = 1_800_000_000


class Asked(NamedTuple):
    """One request as it left the session."""

    url: str
    headers: Mapping[str, str]
    timeout: Any


class Answer(NamedTuple):
    status: int
    body: Union[Mapping[str, Any], bytes, io.BytesIO]
    headers: Mapping[str, str]


def report(language: str) -> Dict[str, Any]:
    """The document of ``language``, as the file host gives it."""
    document: Dict[str, Any] = json.loads((REPORTS / f"{language}.json").read_text("ascii"))
    return document


def identifier(number: int) -> str:
    return f"00000000-0000-4000-8000-{number:012d}"


def limits(resource: str, remaining: int = 90) -> Dict[str, str]:
    return {
        "X-RateLimit-Resource": resource,
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(RESET_AT),
    }


def generated(full_name: str, number: int, remaining: int = 90) -> Answer:
    address = f"{API}/repos/{full_name}/dependency-graph/sbom/fetch-report/{identifier(number)}"
    return Answer(201, {"sbom_url": address}, limits("dependency_sbom", remaining))


def waiting(seconds: Optional[str] = "1") -> Answer:
    headers = limits("core", 4900)
    if seconds is not None:
        headers["Retry-After"] = seconds
    return Answer(202, {}, headers)


def file_url(number: int, host: str = FILE_HOST) -> str:
    return f"https://{host}/sboms/{identifier(number)}.json?{SIGNATURE}"


def found(location: str) -> Answer:
    return Answer(302, b"", {**limits("core", 4900), "Location": location})


def refused(status: int, **headers: str) -> Answer:
    named = {name.replace("_", "-"): value for name, value in headers.items()}
    return Answer(status, {"message": "Not Found"}, {**limits("core", 4900), **named})


def burst() -> Answer:
    """The refusal of too many requests at once, as GitHub documents it: a 403
    with requests left and, here, without a wait in its headers."""
    message = (
        "You have exceeded a secondary rate limit. Please wait a few minutes before you try again."
    )
    return Answer(403, {"message": message}, limits("dependency_sbom", 80))


class Transport(HTTPAdapter):
    """The transport of one session: it sends again what the retries it was
    built with say, by urllib3's own rules, and counts itself open until closed."""

    def __init__(self, side: "GitHubSide", retries: Retry) -> None:
        super().__init__(max_retries=retries)
        self._side = side
        side.open.append(self)

    def send(self, request: requests.PreparedRequest, *args: Any, **kwargs: Any) -> Any:
        retries: Retry = self.max_retries
        method = str(request.method)
        while True:
            response = self._side.send(request, *args, **kwargs)
            wait = "Retry-After" in response.headers
            if not retries.is_retry(method, response.status_code, wait):
                return response
            try:
                retries = retries.increment(method, request.url, response.raw)
            except MaxRetryError:
                return response
            retries.sleep(response.raw)

    def close(self) -> None:
        if self in self._side.open:
            self._side.open.remove(self)
        super().close()


class GitHubSide(HTTPAdapter):
    """Both hosts. Each repository has what its three steps answer, one after the
    other; a step asked more often than it has answers gives its last again."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self._answers: Dict[str, List[Union[Answer, Exception]]] = {}
        self._others: Callable[[str], Answer] = lambda url: refused(404)
        self.asked: List[Asked] = []
        self.open: List[Transport] = []

    def otherwise(self, answer: Callable[[str], Answer]) -> None:
        """What any other address of the API answers."""
        self._others = answer

    def at(self, address: str, *answers: Union[Answer, Exception]) -> None:
        self._answers[address] = list(answers)

    def steps(
        self,
        full_name: str,
        number: int,
        generate: Sequence[Union[Answer, Exception]] = (),
        fetch: Sequence[Union[Answer, Exception]] = (),
        file: Sequence[Union[Answer, Exception]] = (),
    ) -> None:
        """What a repository's report answers; a step not given answers as
        GitHub does when all is well, with one wait."""
        steps = f"{API}/repos/{full_name}/dependency-graph/sbom"
        self.at(f"{steps}/generate-report", *(generate or [generated(full_name, number)]))
        self.at(
            f"{steps}/fetch-report/{identifier(number)}",
            *(fetch or [waiting(), found(file_url(number))]),
        )
        if file:
            self.at(file_url(number), *file)

    def holds(self, full_name: str, number: int, document: object) -> None:
        """A repository whose report is ``document``, made after one wait."""
        body = document if isinstance(document, bytes) else json.dumps(document).encode("utf-8")
        self.steps(
            full_name,
            number,
            file=[Answer(200, body, {"Content-Type": "text/plain; charset=utf-8"})],
        )

    def send(self, request: requests.PreparedRequest, *_: Any, **how: Any) -> requests.Response:
        url = str(request.url)
        with self._lock:
            self.asked.append(
                Asked(
                    url,
                    {name: str(held) for name, held in request.headers.items()},
                    how.get("timeout"),
                )
            )
            answers = self._answers.get(url)
            answer = (
                self._others(url)
                if not answers
                else (answers.pop(0) if len(answers) > 1 else answers[0])
            )
        if isinstance(answer, Exception):
            raise answer
        body = answer.body
        if not isinstance(body, io.BytesIO):
            body = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
        raw = HTTPResponse(
            body=body,
            headers=dict(answer.headers),
            status=answer.status,
            preload_content=False,
        )
        response: requests.Response = self.build_response(request, raw)
        return response

    def built(self, *args: Any, **kwargs: Any) -> requests.Session:
        """A session as the engine builds one, with this side of the network."""
        session = create_session_with_retries(*args, **kwargs)
        adapter = session.get_adapter(API)
        assert isinstance(adapter, HTTPAdapter)
        session.mount("https://", Transport(self, adapter.max_retries))
        return session

    def installed(self) -> ContextManager[Any]:
        """Every session the reader builds, for the API and for a file, while it lasts."""
        return patch.object(github_dependencies, "create_session_with_retries", self.built)

    def session(self) -> requests.Session:
        """The session of the connector, which holds the token."""
        session = self.built()
        session.headers["Authorization"] = f"Bearer {TOKEN}"
        return session

    def paths(self, host: str = "api.github.com") -> List[str]:
        """The paths ``host`` was asked for, in order."""
        parts = [urlsplit(asked.url) for asked in self.asked]
        return [part.path for part in parts if part.hostname == host]
