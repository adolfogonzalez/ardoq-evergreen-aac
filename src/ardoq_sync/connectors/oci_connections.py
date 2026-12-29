"""The connections of OCI compute instances, from the VCN flow logs the
organisation already keeps in the Logging service (ADR 0087).

The Logging Search API is asked for totals by network interface (VNIC), address
and port, over a bounded window. A log is named inside the text of a search, so
its name is one ``log_names`` has checked. The search language has no
conditional expression, so each kind of total is a search of its own:

- ``data_flows.port_rule`` says which flows are calls, here in the searches
  where one flow can say it;
- a public address is kept only where it was called on a port no caller uses:
  it may be a person's otherwise. A caller from outside is counted without its
  address;
- ``data_flows.interface_logs`` ties the interfaces and their addresses to the
  instances, as the Compute and Networking APIs list them now.

The service answers no more totals than it is asked for and does not say that
it left some out, so it is asked for one more than is kept. A search goes back
14 days at most. Nothing here turns a log on.
"""

import logging
import time
from datetime import datetime, timezone
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from ardoq_sync.data_flows.interface_logs import (
    ASIDE,
    IDLE,
    IPV6,
    OUTSIDE,
    SKIPPED,
    Interface,
    Interfaces,
    Row,
    note,
)
from ardoq_sync.data_flows.log_names import OciLog
from ardoq_sync.data_flows.observed import (
    HOURS_OF_A_DAY,
    MAX_PAIRS,
    REASON_NO_TIME,
    REASON_PAIRS_CUT,
    ObservedReading,
    ReadingTime,
)
from ardoq_sync.data_flows.port_rule import (
    CALL,
    FIRST_CLIENT_PORT,
    FIRST_OLD_CLIENT_PORT,
    FIRST_PORT_OF_ANY_CALLER,
    REPLY,
    UNDECIDED,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.security import sanitize_for_log

INSTANCE_TYPE = "instance"
SUBNET_TYPE = "subnet"
# The longest window one search of the service may ask for.
MAX_SEARCH_HOURS = 14 * HOURS_OF_A_DAY
SECONDS_OF_AN_HOUR = 3600
# The settings of the SDK's clients, and the longest one call can take with them.
CONNECT_SECONDS, ANSWER_SECONDS = 10, 60
CALL_SECONDS = CONNECT_SECONDS + ANSWER_SECONDS
PAGE_SIZE = 500
# The most pages of all the listings of a run together.
MAX_LISTED_PAGES = 1000


def _any(field: str, values: Sequence[str]) -> str:
    return " or ".join(f"{field} = '{value}'" for value in values)


# The private ranges and the shared one, as the search language can say them.
_PRIVATE_RANGES: Tuple[str, ...] = (
    "10.*",
    *(f"172.{number}.*" for number in range(16, 32)),
    "192.168.*",
    *(f"100.{number}.*" for number in range(64, 128)),
)
_FROM_PRIVATE = _any("data.sourceAddress", _PRIVATE_RANGES)
_TO_PRIVATE = _any("data.destinationAddress", _PRIVATE_RANGES)
_ACCEPTED = (
    "data.status = 'OK' and data.action = 'ACCEPT' and (data.protocol = 6 or data.protocol = 17)"
)
_CALL = (
    f"((data.sourcePort >= {FIRST_CLIENT_PORT} and data.destinationPort < {FIRST_CLIENT_PORT}) "
    f"or (data.sourcePort >= {FIRST_PORT_OF_ANY_CALLER} "
    f"and data.destinationPort < {FIRST_OLD_CLIENT_PORT})) "
    f"and (data.destinationPort < {FIRST_PORT_OF_ANY_CALLER} or {_TO_PRIVATE})"
)
_REPLY = (
    f"(data.sourcePort < {FIRST_CLIENT_PORT} and data.destinationPort >= {FIRST_CLIENT_PORT}) "
    f"or (data.sourcePort < {FIRST_OLD_CLIENT_PORT} "
    f"and data.destinationPort >= {FIRST_PORT_OF_ANY_CALLER})"
)
_VNIC = "oracle.vnicocid"
_SOURCE, _TARGET = "data.sourceAddress", "data.destinationAddress"
_SOURCE_PORT, _TARGET_PORT = "data.sourcePort", "data.destinationPort"
_PROTOCOL, _STATUS = "data.protocol", "data.status"
_COUNT, _FIRST, _LOWEST, _HIGHEST = "seen", "first", "lowest", "highest"
_CALLER_PORTS = f", min({_SOURCE_PORT}) as {_LOWEST}, max({_SOURCE_PORT}) as {_HIGHEST}"


def _totals(where: str, by: Sequence[str], more: str = "") -> str:
    return (
        f"| where {where} | summarize count() as {_COUNT}, min(datetime) as {_FIRST}{more} "
        f"by {', '.join((_VNIC, *by))} | sort by {_COUNT} desc"
    )


# Each search of a log, after its name, with the kind of total it gives.
SEARCHES: Tuple[Tuple[str, str], ...] = (
    (
        CALL,
        _totals(
            f"{_ACCEPTED} and {_CALL} and ({_FROM_PRIVATE})",
            (_SOURCE, _TARGET, _TARGET_PORT, _PROTOCOL),
            _CALLER_PORTS,
        ),
    ),
    (
        CALL,
        _totals(
            f"{_ACCEPTED} and {_CALL} and not ({_FROM_PRIVATE})",
            (_TARGET, _TARGET_PORT, _PROTOCOL),
            _CALLER_PORTS,
        ),
    ),
    (REPLY, _totals(f"{_ACCEPTED} and ({_REPLY})", (_SOURCE_PORT, _PROTOCOL))),
    (UNDECIDED, _totals(f"{_ACCEPTED} and not ({_CALL}) and not ({_REPLY})", ())),
    (ASIDE, _totals(f"not ({_ACCEPTED})", (_STATUS,))),
)
_KIND_OF_STATUS: Mapping[str, str] = {"SKIPDATA": SKIPPED, "NODATA": IDLE}

REASON_INTERFACES = "the network interfaces could not be listed"
REASON_SUBNET = "a network interface is in a subnet that is not listed to the reader"
REASON_INTERFACES_CUT = "the region holds more network interfaces than are read"
REASON_NOTHING = "a log holds no VCN flow log record for the window"
REASON_NO_ANSWER = "the Logging service gave no answer for a log"
_REASONS: Mapping[int, str] = {
    400: "a log was not found or refused the search",
    401: "permission to search a log is refused",
    403: "permission to search a log is refused",
    404: "a log was not found or may not be read",
    429: "the Logging service allows no more searches now",
}


def _code(error: BaseException) -> str:
    """The status and code of an SDK error, or its class, never its message."""
    status: object = getattr(error, "status", None)
    code: object = getattr(error, "code", None)
    if isinstance(status, int) and isinstance(code, str):
        return f"{status} {code}"
    return type(error).__name__


def _text(value: object) -> str:
    """A value of a total as text, a whole number in one writing."""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else ""
    return str(value).strip()


def _attached(attachments: Sequence[Any], start: float) -> Dict[str, Tuple[str, bool, bool]]:
    """By VNIC its instance, whether it was attached before the window began and
    whether it is the instance's first one, which can never be detached."""
    live = [
        held
        for held in attachments
        if held.lifecycle_state == "ATTACHED" and held.vnic_id and held.instance_id
    ]
    first: Dict[str, datetime] = {}
    for held in live:
        earliest = first.get(held.instance_id, held.time_created)
        first[held.instance_id] = min(earliest, held.time_created)
    return {
        held.vnic_id: (
            held.instance_id,
            held.time_created.timestamp() <= start,
            held.time_created == first[held.instance_id],
        )
        for held in live
    }


class OciFlowLogReader:
    """Reads what the flow logs of a region show of its instances. ``logs``,
    ``compute`` and ``network`` are the SDK's Logging Search, Compute and
    Virtual Network clients."""

    def __init__(
        self,
        logs: Any,
        compute: Any,
        network: Any,
        named: Sequence[OciLog],
        window_hours: int,
        search_details: Callable[..., Any],
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._logs, self._compute, self._network = logs, compute, network
        self._named = tuple(named)
        self._hours = min(window_hours, MAX_SEARCH_HOURS)
        self._search_details = search_details
        self._now, self._clock = now, clock
        self._log = logging.getLogger(f"{__name__}.OciFlowLogReader")

    @property
    def clients(self) -> Tuple[Any, ...]:
        """The SDK's clients, for whoever closes them."""
        return self._logs, self._compute, self._network

    def fields(
        self, instances: Mapping[str, str], places: Mapping[str, Sequence[str]]
    ) -> Dict[str, Dict[str, Any]]:
        """The fields of each instance of the region, by record ID; ``instances``
        gives the record ID by OCID and ``places`` the compartments that hold an
        instance and a subnet. Nothing is asked for none."""
        if not instances:
            return {}
        reading = ObservedReading(self._hours)
        budget = ReadingTime(self._clock)
        end = self._now()
        start = end - self._hours * SECONDS_OF_AN_HOUR
        try:
            interfaces = self._interfaces(places, start, reading, budget)
        except Exception as error:
            self._log.warning(
                "Observed connections: %s: %s", REASON_INTERFACES, sanitize_for_log(_code(error))
            )
            reading.missing(REASON_INTERFACES)
            interfaces = None
        if interfaces is not None:
            # An interface may be in several logs, so all are read before any is judged.
            rows: List[Row] = []
            for log in self._named:
                rows.extend(self._read(log, (start, end), reading, budget))
            note(rows, interfaces, instances, reading)
        self._log.info(
            "Read the observed connections of %d OCI instances; %d part(s) of the logs not read.",
            len(instances),
            len(reading.gaps),
        )
        return {record: reading.fields_of(record) for record in instances.values()}

    def _interfaces(
        self,
        places: Mapping[str, Sequence[str]],
        start: float,
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> Optional[Interfaces]:
        """The interfaces of the region with their addresses. None, with the
        reason told to ``reading``, where not all could be listed: an address the
        rest may hold cannot be said to be one interface's."""
        pages = _Pages(budget)
        try:
            attached = _attached(
                [
                    held
                    for place in sorted(set(places.get(INSTANCE_TYPE, ())))
                    for held in pages.of(self._compute.list_vnic_attachments, compartment_id=place)
                ],
                start,
            )
            held: Dict[str, Interface] = {}
            for place in sorted(set(places.get(SUBNET_TYPE, ()))):
                for subnet in pages.of(self._network.list_subnets, compartment_id=place):
                    listed = list(pages.of(self._network.list_private_ips, subnet_id=subnet.id))
                    if subnet.ipv6_cidr_block or subnet.ipv6_cidr_blocks:
                        listed.extend(pages.of(self._network.list_ipv6s, subnet_id=subnet.id))
                    held.update(_interfaces_of(subnet.vcn_id, listed, attached))
        except _Cut as cut:
            reading.missing(str(cut))
            return None
        if not held.keys() >= attached.keys():
            reading.missing(REASON_SUBNET)
            return None
        return Interfaces(held)

    def _read(
        self,
        log: OciLog,
        window: Tuple[float, float],
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> List[Row]:
        """The totals of one log, at most ``MAX_PAIRS`` of each kind. What is
        missing is told to ``reading``."""
        rows: List[Row] = []
        for kind, search in SEARCHES:
            if budget.left() < CALL_SECONDS:
                reading.missing(REASON_NO_TIME)
                return rows
            try:
                answer = self._logs.search_logs(
                    self._search_details(
                        time_start=datetime.fromtimestamp(window[0], timezone.utc),
                        time_end=datetime.fromtimestamp(window[1], timezone.utc),
                        search_query=f'search "{"/".join(log)}" {search}',
                    ),
                    limit=MAX_PAIRS + 1,
                )
                listed = [result.data for result in answer.data.results or ()]
            except Exception as error:
                status: object = getattr(error, "status", None)
                reason = _REASONS.get(status if isinstance(status, int) else 0, REASON_NO_ANSWER)
                self._log.warning(
                    "Observed connections: %s: %s", reason, sanitize_for_log(_code(error))
                )
                reading.missing(reason)
                return rows
            if len(listed) > MAX_PAIRS or answer.next_page:
                reading.missing(REASON_PAIRS_CUT)
            rows.extend(_row(kind, held, window[1]) for held in listed[:MAX_PAIRS])
        if not rows:
            reading.missing(REASON_NOTHING)
        return rows


class _Cut(Exception):
    """The listings were stopped at a bound, which the text names."""


class _Pages:
    """The pages of the SDK's listings, bounded together in number and time."""

    def __init__(self, budget: ReadingTime) -> None:
        self._budget = budget
        self._left = MAX_LISTED_PAGES

    def of(self, operation: Callable[..., Any], **asked: Any) -> Iterator[Any]:
        page: Dict[str, str] = {}
        while True:
            if self._left < 1:
                raise _Cut(REASON_INTERFACES_CUT)
            if self._budget.left() < CALL_SECONDS:
                raise _Cut(REASON_NO_TIME)
            self._left -= 1
            answer = operation(**asked, limit=PAGE_SIZE, **page)
            yield from answer.data or ()
            if not answer.next_page:
                return
            page = {"page": answer.next_page}


def _interfaces_of(
    network: str, listed: Sequence[Any], attached: Mapping[str, Tuple[str, bool, bool]]
) -> Dict[str, Interface]:
    """The interfaces of one subnet, from the addresses it lists. An address of
    no VNIC is kept as an interface of its own: a service holds it."""
    addresses: Dict[str, Set[str]] = {}
    primary: Dict[str, Set[str]] = {}
    for held in listed:
        name = held.vnic_id or held.id
        address = canonical_ip(held.ip_address)
        addresses.setdefault(name, set()).add(address)
        # An IPv6 address says nothing of being the primary one.
        if getattr(held, "is_primary", None) is True:
            primary.setdefault(name, set()).add(address)
    found: Dict[str, Interface] = {}
    for name, own in addresses.items():
        instance, before, first = attached.get(name, ("", False, False))
        fixed: FrozenSet[str] = frozenset(primary.get(name, ()) if before else ())
        found[name] = Interface(network, frozenset(own - {""}), fixed, instance, before or first)
    return found


def _row(kind: str, held: object, now: float) -> Row:
    """One total of a search, as ``interface_logs`` reads it."""
    total: Mapping[str, object] = held if is_json_object(held) else {}
    target = _text(total.get(_TARGET))
    first = total.get(_FIRST)
    hours = (now - first / 1000) // SECONDS_OF_AN_HOUR if isinstance(first, (int, float)) else 0
    return {
        "interfaceId": _text(total.get(_VNIC)),
        "kind": _KIND_OF_STATUS.get(_text(total.get(_STATUS)), kind),
        "caller": _text(total.get(_SOURCE)) or (IPV6 if ":" in target else OUTSIDE),
        "called": target,
        "servicePort": _text(total.get(_TARGET_PORT)) or _text(total.get(_SOURCE_PORT)),
        "transport": _text(total.get(_PROTOCOL)),
        "observations": _text(total.get(_COUNT)),
        "lowest": _text(total.get(_LOWEST)),
        "highest": _text(total.get(_HIGHEST)),
        "hours": str(max(0, int(hours))),
    }
