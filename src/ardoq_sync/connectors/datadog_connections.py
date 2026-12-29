"""The calls of Kubernetes workloads, from the traces Datadog APM already holds
(ADR 0089).

Datadog knows which service called which, by name, and its own tagging has the
workload state that name. So a workload is tied to a service by what it states
of itself and by nothing else: the two labels of Datadog on it or on its pod
template, or the plain value of the two variables Datadog's libraries read. A
similar name, an application label or a namespace ties none.

One name often stands on several workloads, such as a blue and a green one.
Datadog does not tell them apart. Where they are one application's, each has the
calls, with a note that the name is shared. Where they are not, or where the
application of one is not known, none is tied.

The one endpoint asked answers for a time and an environment, and says neither
when a call was seen nor how often. Each day of the window is therefore asked
apart, the newest first, and no count is stated. A service listed with no call
may be one that calls nothing or one that sends no traces, so its workload is
read in part.

The endpoint is a public beta of Datadog. Whatever it fails to answer is a
reason on a workload and never a failure of the source.
"""

import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

import requests

from ardoq_sync.connectors.datadog_organisations import (
    MAX_ENVIRONMENT_LENGTH,
    MAX_SERVICE_LENGTH,
    Organisation,
    tag_value,
)
from ardoq_sync.data_flows.observed import (
    HOURS_OF_A_DAY,
    MAX_DESTINATIONS,
    Destination,
    ObservedReading,
    ReadingTime,
    ReadingWords,
    host_name,
    not_read,
    window_days,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import (
    RETRY_AFTER_MAX_SECONDS,
    ResponseTooLarge,
    create_session_with_retries,
    sanitize_for_log,
    send_repeated,
)

DEPENDENCIES = "/api/v1/service_dependencies"
MAX_ENVIRONMENTS = 10
MAX_ANSWER_BYTES = 8 * 1024 * 1024
CONNECT_SECONDS = 10
ANSWER_SECONDS = 30
ATTEMPTS = 2
# What one question may take at worst, its repeat and the wait before it included.
QUESTION_SECONDS = ATTEMPTS * (CONNECT_SECONDS + ANSWER_SECONDS) + RETRY_AFTER_MAX_SECONDS
# The longest a used-up rate is waited out, once a question.
MAX_RATE_SECONDS = 60
RATE_RESET = "X-RateLimit-Reset"
# So many questions in a row without a usable answer end the asking.
MAX_FAILURES = 3
_SECONDS_OF_A_DAY = HOURS_OF_A_DAY * 60 * 60
# 429 is waited out here, by the header Datadog names.
_REPEATED = (500, 502, 503, 504)

_LABEL = "tags.datadoghq.com/"
SERVICE, ENVIRONMENT = "service", "env"
_VARIABLES = {"DD_SERVICE": SERVICE, "DD_ENV": ENVIRONMENT}
# What Datadog writes in place of the address of an end that sends no traces.
BLOCKED_ADDRESS = "blocked-ip-address"

REASON_NO_ORGANISATION = "no Datadog organisation is named for its cluster"
REASON_NO_SERVICE = "it states no Datadog service"
REASON_NO_ENVIRONMENT = "it states no Datadog environment"
REASON_ONE_CONTAINER = "it states its Datadog service or environment for one container alone"
REASON_ELSEWHERE = "it takes its Datadog service or environment from elsewhere"
REASON_DISAGREE = "it states more than one Datadog service or environment"
REASON_FORM = "it states a Datadog service or environment that Datadog would write otherwise"
REASON_SEVERAL = (
    "its Datadog service is stated by workloads that are not known to be of one application"
)
REASON_ENVIRONMENTS = (
    f"more than {MAX_ENVIRONMENTS} Datadog environments are stated and those most stated are read"
)
REASON_NO_CALL = "Datadog lists its service without a call, as it may list one that sends no traces"
REASON_CALLED_ALONE = "its service was seen only where another called it"
REASON_CUT = (
    f"more than {MAX_DESTINATIONS} destinations were seen and those with a record are kept first"
)
REASON_NO_TIME = "the time to ask Datadog ran out"
REASON_DENIED = "Datadog refused the token or its scope"
REASON_RATE = "Datadog allows no more questions now"
REASON_REFUSED = "Datadog refused the question for a day"
REASON_NO_ANSWER = "Datadog gave no answer for a day"
REASON_SHAPE = "Datadog gave an answer for a day that cannot be read"
REASON_LARGE = "Datadog gave an answer for a day that is larger than the platform reads"
# A database or a queue sends no traces and Datadog lists it as a service too, by
# a name of its own choosing. One that has the name a workload states cannot be
# told from it.
NOTE_NEVER_CALLING = (
    "the service called was not seen calling, so it may be a store or a queue of that name"
)

_WORDS = ReadingWords(other_side=REASON_CALLED_ALONE, destinations_cut=REASON_CUT)

# By service, in lower case, the services it called.
Calls = Dict[str, Set[str]]


@dataclass(frozen=True)
class Statement:
    """The service and the environment a workload states of itself, or why the
    platform cannot say. An environment not stated at all is empty. The
    claimed ones are all it states, also where a reason ties it to
    none: another workload that states the same service may then not be alone."""

    service: str = ""
    environment: str = ""
    reason: str = ""
    claimed_services: FrozenSet[str] = frozenset()
    claimed_environments: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class Workload:
    """A workload of a cluster: its record, its application keys and what it states."""

    record_id: str
    cluster: str
    applications: Tuple[str, ...]
    statement: Statement


class _Unanswered(Exception):
    """A question Datadog did not answer. ``last`` says that no other question of
    the organisation would be answered either."""

    def __init__(self, reason: str, last: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.last = last


def _texts(container: Mapping[str, Any]) -> Iterable[Tuple[str, str]]:
    """The plain values of the two variables of Datadog in one container, and
    nothing for one that takes its value from elsewhere. No other variable is
    looked at: it may hold a secret."""
    listed: object = container.get("env")
    for variable in listed if is_json_array(listed) else ():
        if not is_json_object(variable):
            continue
        name, value = variable.get("name"), variable.get("value")
        part = _VARIABLES.get(name) if isinstance(name, str) else None
        if part is None:
            continue
        if isinstance(value, str) and "$(" not in value and "valueFrom" not in variable:
            # An empty value is one that is not set.
            if value.strip():
                yield part, value
        elif value is not None or variable.get("valueFrom") is not None:
            yield part, ""


def statement_of(labels: Sequence[object], containers: Iterable[Mapping[str, Any]]) -> Statement:
    """What a workload states, by the labels of it and of its pod template and by
    the variables of its containers."""
    whole: Dict[str, Set[str]] = {SERVICE: set(), ENVIRONMENT: set()}
    of_one: Dict[str, Set[str]] = {SERVICE: set(), ENVIRONMENT: set()}
    for held in labels:
        for key, value in held.items() if is_json_object(held) else ():
            if not key.startswith(_LABEL) or not isinstance(value, str) or not value.strip():
                continue
            one, _, part = key[len(_LABEL) :].rpartition(".")
            if part in whole:
                (of_one if one else whole)[part].add(value.strip().lower())
    elsewhere: Set[str] = set()
    for container in containers:
        for part, text in _texts(container):
            if text:
                whole[part].add(text.strip().lower())
            else:
                elsewhere.add(part)
    service, environment, reason = _settled(whole, of_one, elsewhere)
    return Statement(
        service,
        environment,
        reason,
        frozenset(whole[SERVICE] | of_one[SERVICE]),
        frozenset(whole[ENVIRONMENT] | of_one[ENVIRONMENT]),
    )


def _settled(
    whole: Mapping[str, Set[str]], of_one: Mapping[str, Set[str]], elsewhere: Set[str]
) -> Tuple[str, str, str]:
    """The one service and the one environment stated for the whole workload, or
    why there is none. ``of_one`` was stated for one container and ``elsewhere``
    names the parts a variable takes from another place, which no label settles."""
    for part in (SERVICE, ENVIRONMENT):
        if of_one[part] and not whole[part]:
            return "", "", REASON_ONE_CONTAINER
        if len(whole[part] | of_one[part]) > 1:
            return "", "", REASON_DISAGREE
        if part in elsewhere and not whole[part]:
            return "", "", REASON_ELSEWHERE
    service, environment = (next(iter(whole[part]), "") for part in (SERVICE, ENVIRONMENT))
    if not service:
        return "", "", REASON_NO_SERVICE
    if not tag_value(service, MAX_SERVICE_LENGTH) or (
        environment and not tag_value(environment, MAX_ENVIRONMENT_LENGTH)
    ):
        return "", "", REASON_FORM
    return service, environment, ""


class ServiceDependencies:
    """Asks one Datadog organisation which service called which."""

    def __init__(
        self,
        organisation: Organisation,
        session: requests.Session,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.organisation = organisation
        self._session = session
        self._sleep = sleep
        self._url = f"{organisation.api}{DEPENDENCIES}"

    def close(self) -> None:
        self._session.close()

    def of_a_day(self, environment: str, end: int, budget: ReadingTime) -> Calls:
        """Each service listed for the day that ended at ``end``, in seconds
        since the epoch. Raises ``_Unanswered``."""
        response = self._sent(environment, end, budget)
        if response.status_code == 429:
            seconds = ascii_int(str(response.headers.get(RATE_RESET) or ""))
            wait = MAX_RATE_SECONDS + 1 if seconds is None else max(1, seconds)
            if wait > MAX_RATE_SECONDS or budget.left() < wait + QUESTION_SECONDS:
                raise _Unanswered(REASON_RATE, last=True)
            self._sleep(wait)
            response = self._sent(environment, end, budget)
        if response.status_code == 429:
            raise _Unanswered(REASON_RATE, last=True)
        if response.status_code in (401, 403):
            raise _Unanswered(REASON_DENIED, last=True)
        if response.status_code == 400:
            raise _Unanswered(REASON_REFUSED)
        if response.status_code != 200:
            raise _Unanswered(REASON_NO_ANSWER)
        try:
            return _calls(response.json())
        except (ValueError, RecursionError):
            raise _Unanswered(REASON_SHAPE) from None

    def _sent(self, environment: str, end: int, budget: ReadingTime) -> requests.Response:
        if budget.left() < QUESTION_SECONDS:
            raise _Unanswered(REASON_NO_TIME, last=True)

        params: Dict[str, Union[str, int]] = {
            "env": environment,
            "start": end - _SECONDS_OF_A_DAY,
            "end": end,
        }

        def send() -> requests.Response:
            return self._session.get(
                self._url,
                params=params,
                headers={
                    "Authorization": f"Bearer {self.organisation.token}",
                    "Accept": "application/json",
                },
                timeout=(CONNECT_SECONDS, ANSWER_SECONDS),
                allow_redirects=False,
            )

        try:
            return send_repeated(send, ATTEMPTS, self._sleep, statuses=_REPEATED)
        except ResponseTooLarge:
            raise _Unanswered(REASON_LARGE) from None
        except requests.RequestException:
            raise _Unanswered(REASON_NO_ANSWER) from None


def _calls(body: object) -> Calls:
    """The services of an answer, each once whatever the case it is written in.
    An answer that is not what Datadog documents is used in no part."""
    if not is_json_object(body):
        raise ValueError("not an object")
    found: Calls = {}
    for service, entry in body.items():
        called: object = entry.get("calls") if is_json_object(entry) else None
        if not is_json_array(called):
            raise ValueError("no list of calls")
        held = found.setdefault(service.strip().lower(), set())
        for name in called:
            if not isinstance(name, str):
                raise ValueError("a service that is no text")
            held.add(name.strip().lower())
    return found


@dataclass
class _Answers:
    """What the days of one environment showed: by service, how many days ago it
    was first listed, and the same by pair of services; and what is missing."""

    listed: Dict[str, int] = field(default_factory=dict[str, int])
    calls: Dict[Tuple[str, str], int] = field(default_factory=dict[Tuple[str, str], int])
    gaps: List[str] = field(default_factory=list[str])

    def add(self, day: int, calls: Calls) -> None:
        """``day`` 0 is the newest; the days are added from it backwards."""
        for service, called in calls.items():
            self.listed[service] = day
            for name in called:
                self.calls[(service, name)] = day


# The workloads tied to each service of one environment.
Tied = Mapping[str, Sequence[Workload]]


class DatadogConnectionReader:
    """Reads what the named organisations show of the workloads of a source."""

    def __init__(
        self,
        clients: Sequence[ServiceDependencies],
        window_hours: int,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], float] = time.time,
    ) -> None:
        self._clients = tuple(clients)
        self._hours = window_hours
        self._clock = clock
        self._now = now
        self._log = logging.getLogger(f"{__name__}.DatadogConnectionReader")

    @classmethod
    def create(
        cls, organisations: Sequence[Organisation], window_hours: int
    ) -> "DatadogConnectionReader":
        # A session each: a cookie of one organisation is never sent for another.
        clients = [
            ServiceDependencies(
                organisation,
                create_session_with_retries(retries=0, max_response_bytes=MAX_ANSWER_BYTES),
            )
            for organisation in organisations
        ]
        return cls(clients, window_hours)

    def close(self) -> None:
        for client in self._clients:
            client.close()

    def fields(self, workloads: Sequence[Workload]) -> Dict[str, Dict[str, Any]]:
        """The three observed fields of each workload, by record ID."""
        budget = ReadingTime(self._clock)
        end = int(self._now())
        found: Dict[str, Dict[str, Any]] = {}
        for place, client in enumerate(self._clients):
            clusters = client.organisation.clusters
            own = [workload for workload in workloads if workload.cluster in clusters]
            # What one organisation leaves of its share is the next ones'.
            share = budget.left() / (len(self._clients) - place)
            found.update(self._organisation(client, own, ReadingTime(self._clock, share), end))
        for workload in workloads:
            if workload.record_id not in found:
                found[workload.record_id] = not_read(self._hours, REASON_NO_ORGANISATION)
        return found

    def _organisation(
        self,
        client: ServiceDependencies,
        workloads: Sequence[Workload],
        budget: ReadingTime,
        end: int,
    ) -> Dict[str, Dict[str, Any]]:
        found: Dict[str, Dict[str, Any]] = {}
        environments: Dict[str, Dict[str, List[Workload]]] = {}
        for workload in workloads:
            environment, reason = _environment(workload, client.organisation)
            if reason:
                found[workload.record_id] = not_read(self._hours, reason)
            else:
                services = environments.setdefault(environment, {})
                services.setdefault(workload.statement.service, []).append(workload)
        untied = [workload for workload in workloads if workload.record_id in found]
        claims: Dict[str, Tied] = {}
        for environment, services in environments.items():
            claims[environment] = {
                service: [*held, *_claiming(untied, service, environment, client.organisation)]
                for service, held in services.items()
            }
            for service, held in claims[environment].items():
                if not _one_application(held):
                    for workload in services.pop(service):
                        found[workload.record_id] = not_read(self._hours, REASON_SEVERAL)
        asked = _most_stated(environments)
        for environment, services in environments.items():
            if environment not in asked:
                for workload in _all_of(services):
                    found[workload.record_id] = not_read(self._hours, REASON_ENVIRONMENTS)
        answers = self._ask(client, asked, budget, end)
        for environment in asked:
            found.update(
                self._stated(environments[environment], answers[environment], claims[environment])
            )
        self._log.info(
            "Asked Datadog organisation %s about %d of %d Kubernetes workloads in %d "
            "environment(s).",
            client.organisation.name,
            sum(len(_all_of(environments[environment])) for environment in asked),
            len(workloads),
            len(asked),
        )
        return found

    def _ask(
        self,
        client: ServiceDependencies,
        environments: Sequence[str],
        budget: ReadingTime,
        end: int,
    ) -> Dict[str, _Answers]:
        """The days of each environment, every newest day first, so that a time
        that runs out leaves each environment its newest days."""
        answers = {environment: _Answers() for environment in environments}
        stopped, failures = "", 0
        said: Set[str] = set()
        for day in range(window_days(self._hours)):
            for environment, held in answers.items():
                reason = stopped
                if not reason:
                    try:
                        held.add(
                            day,
                            client.of_a_day(environment, end - day * _SECONDS_OF_A_DAY, budget),
                        )
                        failures = 0
                        continue
                    except _Unanswered as unanswered:
                        reason, failures = unanswered.reason, failures + 1
                        if unanswered.last or failures >= MAX_FAILURES:
                            stopped = reason
                if reason not in held.gaps:
                    held.gaps.append(reason)
                if reason not in said:
                    said.add(reason)
                    self._log.warning(
                        "Observed calls: Datadog organisation %s: %s.",
                        client.organisation.name,
                        sanitize_for_log(reason),
                    )
        return answers

    def _stated(self, services: Tied, answers: _Answers, claims: Tied) -> Dict[str, Dict[str, Any]]:
        """The fields of the workloads tied to a service of one environment.
        ``claims`` holds every workload that states each of those services."""
        reading = ObservedReading(self._hours, _WORDS)
        for reason in answers.gaps:
            reading.missing(reason)
        with_calls = {caller for caller, _ in answers.calls}
        for service, day in answers.listed.items():
            for workload in services.get(service, ()):
                reading.shown(workload.record_id, (day + 1) * HOURS_OF_A_DAY)
                if service not in with_calls:
                    reading.limited(workload.record_id, REASON_NO_CALL)
        for (caller, called), day in answers.calls.items():
            callers, targets = services.get(caller, ()), services.get(called, ())
            for target in targets:
                reading.mentioned(target.record_id)
            if caller == called:
                continue
            note = _note(
                len(claims[caller]) if callers else 0,
                len(claims[called]) if targets else 0,
                called in with_calls,
            )
            ends = [Destination(target.record_id) for target in targets] or [_unknown(called)]
            for workload in callers:
                for destination in ends:
                    reading.called(
                        workload.record_id,
                        destination,
                        observations=0,
                        held_hours=day * HOURS_OF_A_DAY,
                        note=note,
                    )
        return {
            workload.record_id: reading.fields_of(workload.record_id)
            for workload in _all_of(services)
        }


def _environment(workload: Workload, organisation: Organisation) -> Tuple[str, str]:
    """The environment of a workload that states a service, or why it is not
    known: its own, or the one the settings state for its whole cluster."""
    if workload.statement.reason:
        return "", workload.statement.reason
    environment = workload.statement.environment or organisation.clusters[workload.cluster]
    return environment, "" if environment else REASON_NO_ENVIRONMENT


def _one_application(workloads: Sequence[Workload]) -> bool:
    """Whether a service is one workload's, or that of workloads that each carry
    the one same application key."""
    keys = {workload.applications for workload in workloads}
    return len(workloads) == 1 or (len(keys) == 1 and len(next(iter(keys))) == 1)


def _claiming(
    workloads: Iterable[Workload], service: str, environment: str, organisation: Organisation
) -> List[Workload]:
    """Those of ``workloads``, none of them tied, that state ``service`` too and
    may state it in ``environment``. One that states no environment, and whose
    cluster has none, may be in any."""
    found: List[Workload] = []
    for workload in workloads:
        statement = workload.statement
        if service not in statement.claimed_services:
            continue
        stated = statement.claimed_environments
        if not stated and statement.reason != REASON_ELSEWHERE:
            stated = frozenset({organisation.clusters[workload.cluster]} - {""})
        if not stated or environment in stated:
            found.append(workload)
    return found


def _all_of(services: Tied) -> List[Workload]:
    return [workload for held in services.values() for workload in held]


def _most_stated(environments: Mapping[str, Tied]) -> Tuple[str, ...]:
    """The environments asked for: at most ``MAX_ENVIRONMENTS``, those most tied
    workloads state first. One without a tied workload is not asked for."""
    counts = Counter({name: len(_all_of(services)) for name, services in environments.items()})
    stated = sorted((-count, name) for name, count in counts.items() if count)
    return tuple(name for _, name in stated[:MAX_ENVIRONMENTS])


def _note(callers: int, targets: int, calls_too: bool) -> str:
    """What has to be known of a call between services that so many workloads
    state; ``calls_too`` says that the one called was seen calling."""
    parts = [
        text
        for count, text in (
            (callers, f"the service that called is stated by {callers} workloads"),
            (targets, f"the service called is stated by {targets} workloads"),
        )
        if count > 1
    ]
    if targets and not calls_too:
        parts.append(NOTE_NEVER_CALLING)
    return "; ".join(parts)


def _unknown(called: str) -> Destination:
    """A service no workload is tied to: its name where that has the form of a
    host or service name. Neither an address nor the words Datadog puts in place
    of one say what was called."""
    named: Optional[str] = host_name(called)
    if not named or named == BLOCKED_ADDRESS or canonical_ip(named):
        return Destination()
    return Destination(name=named)
