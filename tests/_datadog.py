"""A stand-in for the one endpoint of Datadog APM the platform asks (ADR 0089).

It holds calls between services, each with the moment it was seen, and answers
for the environment, the time and the token of a request as Datadog documents
it: a service that sent a trace is listed with the services it called, and
nothing says when, how often or on which host. No live organisation has been
read, so what the page leaves open is an option of the call here.
"""

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from unittest.mock import MagicMock

import requests
from _connection_logs import Clock
from _testsupport import FakeResponse

from ardoq_sync.connectors.datadog_connections import DatadogConnectionReader, ServiceDependencies
from ardoq_sync.connectors.datadog_organisations import Organisation

NOW = 1_800_000_000
DAY = 24 * 60 * 60
TOKEN = "token-value.for-tests"


@dataclass(frozen=True)
class Trace:
    """``service`` called ``called``, or sent a trace without a call, some days ago."""

    service: str
    called: Optional[str] = None
    environment: str = "prod"
    days_ago: float = 0.5


@dataclass(frozen=True)
class Asked:
    url: str
    environment: str
    start: int
    end: int
    headers: Mapping[str, str]
    timeout: Tuple[float, float]
    allow_redirects: bool


Answer = Callable[[Asked], Any]


class Datadog:
    """One organisation. ``answers`` takes the place of what it holds, a request
    each, where a test needs a refusal; the last of them stays."""

    def __init__(self, traces: Sequence[Trace] = (), token: str = TOKEN) -> None:
        self.traces = list(traces)
        self.token = token
        self.asked: List[Asked] = []
        self.answers: List[Any] = []
        self.answer: Optional[Answer] = None
        self.session = MagicMock(spec=requests.Session)
        self.session.get.side_effect = self._get

    def _get(self, url: str, **kwargs: Any) -> FakeResponse:
        params: Dict[str, Any] = kwargs["params"]
        asked = Asked(
            url,
            params["env"],
            params["start"],
            params["end"],
            kwargs["headers"],
            kwargs["timeout"],
            kwargs["allow_redirects"],
        )
        self.asked.append(asked)
        given: Any = None
        if self.answer is not None:
            given = self.answer(asked)
        elif self.answers:
            given = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(given, Exception):
            raise given
        if isinstance(given, FakeResponse):
            return given
        if asked.headers.get("Authorization") != f"Bearer {self.token}":
            return FakeResponse(403, {"errors": ["Forbidden"]})
        return FakeResponse(200, self._held(asked) if given is None else given)

    def _held(self, asked: Asked) -> Dict[str, Any]:
        found: Dict[str, List[str]] = {}
        for trace in self.traces:
            seen = NOW - trace.days_ago * DAY
            if trace.environment == asked.environment and asked.start <= seen < asked.end:
                called = found.setdefault(trace.service, [])
                if trace.called is not None and trace.called not in called:
                    called.append(trace.called)
        return {service: {"calls": called} for service, called in found.items()}


def limited(seconds: Optional[str]) -> FakeResponse:
    """The answer of a used-up rate, with the header that says when it is free."""
    response = FakeResponse(429, {"errors": [{"title": "Too many requests"}]})
    if seconds is not None:
        response.headers["X-RateLimit-Reset"] = seconds
    return response


def organisation(
    name: str = "main",
    clusters: Optional[Mapping[str, str]] = None,
    site: str = "datadoghq.eu",
    token: str = TOKEN,
) -> Organisation:
    return Organisation(name, site, token, dict(clusters or {"shop": ""}))


def reader_of(
    *held: Tuple[Organisation, Datadog], hours: int = 24, clock: Optional[Clock] = None
) -> DatadogConnectionReader:
    ticking = clock or Clock()
    return DatadogConnectionReader(
        [ServiceDependencies(one, fake.session, ticking.sleep) for one, fake in held],
        hours,
        clock=ticking,
        now=lambda: NOW + 0.7,
    )
