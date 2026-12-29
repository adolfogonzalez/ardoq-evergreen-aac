"""Connections a cloud's own logs or an application's traces show, in the one shape
every reader gives them (ADR 0080, ADR 0089).

A reader asks a log the organisation already collects for totals by pair, never
for its lines, and tells an ``ObservedReading`` what it was answered: which
record was seen, which called what, and which part of the logs was not read. The
reading turns that into three fields of each record:

- its connections: a destination each, with the ports and protocols seen, the
  days it was seen over where they are more than the record's own, and a note
  where something of it has to be known to read it right;
- its state: whether the logs show its own traffic, in part or at all, and why
  not. Being called shows nothing of what a record calls itself;
- the window: the days of traffic the log held of it, at most those asked for.

The Gold views read the fields and nothing of the cloud they came from
(ADR 0074), so a reader for another cloud adds no column and no rule but its
name in ``rules.json``. A field has no name in Ardoq, so none is sent there.

How often a connection was seen says that it was seen. Telemetry is sampled and
a flow record stands for many packets, so it is never a volume. A source that
does not say how often states none.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from ardoq_sync.data_flows.rules import (
    MAX_PORT,
    STATE_NOT_READ,
    STATE_NOT_REPORTED,
    STATE_PARTLY_READ,
    STATE_REPORTED,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.numbers import ascii_int, number_of

CONNECTIONS_FIELD = "observed_connections"
STATUS_FIELD = "observed_connection_status"
WINDOW_FIELD = "observed_connection_window_days"

# The keys of one connection of a record. A key without a value is left out.
RECORD_KEY = "destination_record_id"
UNSETTLED_KEY = "destination_address_unsettled"
ADDRESS_KEY = "destination_address"
NAME_KEY = "destination_name"
PORTS_KEY = "destination_ports"
PROTOCOLS_KEY = "observed_protocols"
OBSERVATIONS_KEY = "observations"
CONNECTION_WINDOW_KEY = "window_days"
NOTE_KEY = "note"

HOURS_OF_A_DAY = 24
DEFAULT_WINDOW_HOURS = 24
MAX_WINDOW_HOURS = 30 * HOURS_OF_A_DAY
# A log is written by the hour at worst, so the first record of a whole window
# is up to this much younger than the window.
WRITTEN_WITHIN_HOURS = 2

# The bounds of one record: the most seen are kept, and its state says the cut.
MAX_DESTINATIONS = 200
MAX_PORTS_SHOWN = 20
# The pairs one query may answer with; it is asked for one more, which says that
# there were more.
MAX_PAIRS = 5000
# What all the queries of one cloud may take together, in seconds.
READING_SECONDS = 900

REASON_PAIRS_CUT = f"the log holds more than {MAX_PAIRS} pairs and the most seen are kept"
REASON_DESTINATIONS_CUT = (
    f"more than {MAX_DESTINATIONS} destinations were seen and the most seen are kept"
)
REASON_NO_TIME = "the time to read the logs ran out"
REASON_OTHER_SIDE = "it was seen from the other end alone and its own traffic is not in the logs"
REASON_SHORT = "the log is not known to hold a whole day of it"
MAX_REASONS = 3


@dataclass(frozen=True)
class ReadingWords:
    """The reasons a reading gives itself, as they are true of its source."""

    other_side: str = REASON_OTHER_SIDE
    destinations_cut: str = REASON_DESTINATIONS_CUT


LOG_WORDS = ReadingWords()

PROTOCOL_OTHER = "Other"
# The kinds of call application telemetry names, lower-cased, as they are
# shown. The kind is text the application sends, so any other is not repeated.
_KINDS_OF_CALL = {
    "http": "HTTP",
    "http (tracked component)": "HTTP",
    "sql": "SQL",
    "azure blob": "Azure blob",
    "azure table": "Azure table",
    "azure queue": "Azure queue",
    "azure service bus": "Azure Service Bus",
    "azure event hubs": "Azure Event Hubs",
    "azure documentdb": "Azure Cosmos DB",
    "grpc": "gRPC",
    "kafka": "Kafka",
    "mongodb": "MongoDB",
    "mysql": "MySQL",
    "postgresql": "PostgreSQL",
    "redis": "Redis",
    "wcf service": "WCF",
    "web service": "Web service",
}

_HOST = re.compile(r"[a-z0-9_](?:[a-z0-9._-]{0,251}[a-z0-9_])?")
_THIS_MACHINE = frozenset({"localhost", "localhost.localdomain"})


def kind_of_call(value: object) -> str:
    """The kind of a call as the closed list writes it, or that it is another."""
    text = value.strip().lower() if isinstance(value, str) else ""
    return _KINDS_OF_CALL.get(text, PROTOCOL_OTHER)


def port_of(value: object) -> Optional[int]:
    """``value`` as a port, or None: a query answers a number or its text."""
    if isinstance(value, bool):
        return None
    number = ascii_int(value.strip()) if isinstance(value, str) else value
    return number if isinstance(number, int) and 1 <= number <= MAX_PORT else None


def count_of(value: object) -> int:
    """How often a pair was seen, as a query answers it; at least once, since a
    row says that it was."""
    if isinstance(value, bool):
        return 1
    number = ascii_int(value.strip()) if isinstance(value, str) else value
    return max(1, number) if isinstance(number, int) else 1


def of_this_machine(address: str) -> bool:
    """Whether an address, in its canonical writing, leads nowhere outside the
    machine that called it or its own link."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return (
        parsed.is_loopback or parsed.is_unspecified or parsed.is_link_local or parsed.is_multicast
    )


def host_name(value: object) -> str:
    """``value`` as a bare host name in lower case, or nothing: a text with a
    path, a parameter, a user or a space is no host name and is not kept."""
    text = value.strip().rstrip(".").lower() if isinstance(value, str) else ""
    return text if _HOST.fullmatch(text) else ""


def hours_of(value: object) -> int:
    """The whole hours a query answers a log to go back, 0 where it does not say."""
    number = number_of(value)
    return max(0, int(number)) if number is not None else 0


def window_days(hours: int) -> int:
    """The whole days of a window the settings hold in hours."""
    return max(1, hours // HOURS_OF_A_DAY)


def _days_back(hours: int) -> int:
    """The whole days that hold a moment ``hours`` ago. A log answers whole hours
    rounded down, so a moment 48 hours ago is more than two days old."""
    return hours // HOURS_OF_A_DAY + 1


@dataclass(frozen=True)
class Destination:
    """What a record called: a record a log named by its ID, or the address or
    host name it was called at, or none of them. ``unsettled`` says that the
    reader knows of a holder of the address and could not say that it was the
    one called: nothing else may tie the address either."""

    record_id: str = ""
    address: str = ""
    name: str = ""
    unsettled: bool = False


@dataclass
class ReadingTime:
    """The seconds the queries of one cloud may take together."""

    clock: Callable[[], float]
    seconds: float = READING_SECONDS
    _until: float = field(init=False)

    def __post_init__(self) -> None:
        self._until = self.clock() + self.seconds

    def left(self) -> float:
        return self._until - self.clock()


@dataclass
class _Seen:
    """How often a destination was seen, by port and protocol, how many hours
    ago first, and what has to be known of it."""

    counts: Dict[Tuple[Optional[int], str], int] = field(
        default_factory=dict[Tuple[Optional[int], str], int]
    )
    hours: int = 0
    note: str = ""

    def total(self) -> int:
        return sum(self.counts.values())


class ObservedReading:
    """What the logs of one kind show of the records they can show."""

    def __init__(self, hours: int, words: ReadingWords = LOG_WORDS) -> None:
        self._hours = hours
        self._words = words
        self._calls: Dict[str, Dict[Destination, _Seen]] = {}
        # By record whose own traffic is logged, the hours of it the log holds.
        self._shown: Dict[str, int] = {}
        self._mentioned: Set[str] = set()
        self._limits: Dict[str, List[str]] = {}
        self._gaps: List[str] = []

    @property
    def gaps(self) -> Tuple[str, ...]:
        """Why a part of the logs is missing from the reading, each once."""
        return tuple(self._gaps)

    def missing(self, reason: str) -> None:
        """A log, or a part of one, was not read. ``reason`` is the reader's own
        words, never the text of an answer."""
        if reason not in self._gaps:
            self._gaps.append(reason)

    def shown(self, record_id: str, held_hours: int) -> None:
        """The log holds the record's own traffic, from ``held_hours`` ago on.
        Of two logs the shorter is what is known of the whole."""
        if record_id:
            self._shown[record_id] = min(held_hours, self._shown.get(record_id, held_hours))

    def mentioned(self, record_id: str) -> None:
        """A log of another holds traffic of the record."""
        if record_id:
            self._mentioned.add(record_id)

    def limited(self, record_id: str, reason: str) -> None:
        """A part of what the log holds of the record could not be used."""
        if record_id:
            held = self._limits.setdefault(record_id, [])
            if reason not in held:
                held.append(reason)

    def called(
        self,
        caller: str,
        destination: Destination,
        port: Optional[int] = None,
        protocol: str = "",
        observations: int = 1,
        held_hours: int = 0,
        note: str = "",
    ) -> None:
        """``caller``, a record, called ``destination``, first ``held_hours``
        ago. A call to itself is none. Two logs that hold one connection do not
        make it two: the larger count of a port and the longer time are kept.
        Neither end is shown by it (``shown``). ``observations`` is 0 where the
        source does not say how often, and no count is then stated."""
        self.mentioned(caller)
        self.mentioned(destination.record_id)
        if not caller or destination.record_id == caller or of_this_machine(destination.address):
            return
        if destination.name in _THIS_MACHINE:
            return
        seen = self._calls.setdefault(caller, {}).setdefault(destination, _Seen())
        key = (port, protocol)
        seen.counts[key] = max(seen.counts.get(key, 0), observations)
        seen.hours = max(seen.hours, held_hours)
        seen.note = note or seen.note

    def fields_of(self, record_id: str) -> Dict[str, Any]:
        """The three fields of a record this reading could show. One the logs do
        not show is not one that calls nothing: a log covers only what logging
        is on for."""
        calls = self._calls.get(record_id, {})
        reasons = list(self._limits.get(record_id, ()))
        shown = record_id in self._shown
        held = self._shown.get(record_id, 0) + WRITTEN_WITHIN_HOURS
        if shown and held < HOURS_OF_A_DAY:
            reasons.append(REASON_SHORT)
        if record_id in self._mentioned and not shown:
            reasons.append(self._words.other_side)
        if len(calls) > MAX_DESTINATIONS:
            reasons.append(self._words.destinations_cut)
        seen = shown or bool(reasons)
        reasons.extend(self._gaps)
        if seen:
            state = _stated(STATE_PARTLY_READ, reasons) if reasons else STATE_REPORTED
        else:
            state = _stated(STATE_NOT_READ, reasons) if reasons else STATE_NOT_REPORTED
        # Of one the logs do not show, what was asked for is all there is to say.
        window = window_days(min(held, self._hours) if seen else self._hours)
        fields: Dict[str, Any] = {STATUS_FIELD: state, WINDOW_FIELD: window}
        if calls:
            ordered = sorted(calls.items(), key=_most_seen_first)
            fields[CONNECTIONS_FIELD] = [
                _connection(destination, seen_there, self._longer(seen_there, window))
                for destination, seen_there in ordered[:MAX_DESTINATIONS]
            ]
        return fields

    def _longer(self, seen: _Seen, window: int) -> int:
        """The days a connection was seen over where ``window``, its caller's own,
        does not hold them, or 0. Another log than the caller's may know a call
        for longer; none was asked for more than the reading's window."""
        days = min(_days_back(seen.hours), window_days(self._hours))
        return days if days > window else 0


def not_read(hours: int, reason: str) -> Dict[str, Any]:
    """The fields of a record no log is named for."""
    return {STATUS_FIELD: _stated(STATE_NOT_READ, [reason]), WINDOW_FIELD: window_days(hours)}


def _stated(state: str, reasons: Iterable[str]) -> str:
    listed = list(reasons)
    more = len(listed) - MAX_REASONS
    said = "; ".join(listed[:MAX_REASONS])
    return f"{state}: {said}; and {more} more" if more > 0 else f"{state}: {said}"


def _most_seen_first(item: Tuple[Destination, _Seen]) -> Tuple[int, bool, str, str, str]:
    """The order a cut keeps. Where no count is stated all would rank alike, and
    a destination with a record says more than a name."""
    destination, seen = item
    total = seen.total()
    unknown = total == 0 and not destination.record_id
    return -total, unknown, destination.record_id, destination.address, destination.name


def _connection(destination: Destination, seen: _Seen, longer_window: int) -> Dict[str, Any]:
    ports = sorted({port for port, _ in seen.counts if port is not None})
    protocols = sorted({protocol for _, protocol in seen.counts if protocol})
    held: Dict[str, Any] = {
        RECORD_KEY: destination.record_id,
        UNSETTLED_KEY: "true" if destination.unsettled else "",
        ADDRESS_KEY: destination.address,
        NAME_KEY: destination.name,
        PORTS_KEY: ", ".join(str(port) for port in ports[:MAX_PORTS_SHOWN]),
        PROTOCOLS_KEY: ", ".join(protocols),
        OBSERVATIONS_KEY: seen.total(),
        CONNECTION_WINDOW_KEY: longer_window,
        NOTE_KEY: seen.note,
    }
    return {key: value for key, value in held.items() if value}


def destination_at(value: object) -> Destination:
    """The end a text names: an address in its one writing, a host name, or
    neither when it is no more than a text."""
    address = canonical_ip(value)
    return Destination(address=address) if address else Destination(name=host_name(value))
