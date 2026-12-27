"""The connections of EC2 instances, from the VPC flow logs the organisation
already keeps in CloudWatch Logs (ADR 0080).

CloudWatch Logs Insights is asked for totals by interface, address and port,
over a bounded window, and gives each group a number of rows and a time. A log
group is a parameter of the request and is never written into the query.

Insights names the fields of a flow log of the default format, which says of a
flow neither who opened it nor which resource stands behind an address. What
cannot be decided is counted by interface, with no address, and the state of
the interface's instance says so:

- a flow from a port of ``FIRST_CLIENT_PORT`` or above to one below it is a
  call, and so is one from any caller's port to one below ``FIRST_OLD_CLIENT_PORT``.
  The flow the other way is its reply. Everything else is undecided, and so is
  a call that ``_fixed`` or ``_crowded`` shows to be the answers of a service;
- a public address is kept only where it was called on a port no caller uses:
  it may be a person's otherwise;
- a call is taken from the interface of the instance that made it. The same
  call seen on the interface of a gateway, or at the other end, is none again;
- an address is an instance's only where the interface holds it for good and
  was attached before the window began, in the same VPC. Any other address an
  interface of the region holds is kept as one that ties to nothing.

An instance is shown by the accepted traffic of its own interfaces alone: one
that was only called has no logged traffic of its own, and a log may hold
refused traffic and nothing else. Nothing here turns a log on.
"""

import logging
import time
from dataclasses import dataclass
from datetime import datetime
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
)

from ardoq_sync.data_flows.observed import (
    MAX_PAIRS,
    REASON_NO_TIME,
    REASON_PAIRS_CUT,
    Destination,
    ObservedReading,
    ReadingTime,
    count_of,
    hours_of,
    port_of,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.numbers import ascii_number
from ardoq_sync.utils.security import sanitize_for_log

# What the reader's policy must allow. StopQuery ends a query that took too long.
REQUIRED_ACTIONS: Tuple[str, ...] = (
    "logs:StartQuery",
    "logs:GetQueryResults",
    "logs:StopQuery",
    "ec2:DescribeNetworkInterfaces",
)

# What the service may spend on the query of one log group, in seconds.
QUERY_SECONDS = 180
POLL_SECONDS = 2.0
SECONDS_OF_AN_HOUR = 3600
INTERFACE_PAGE_SIZE = 500
MAX_INTERFACE_PAGES = 200
# The settings of the SDK's clients, and the longest one call can take with
# them: each attempt to its two timeouts, and the waits between the attempts.
CLIENT_SETTINGS: Mapping[str, Any] = {
    "connect_timeout": 5,
    "read_timeout": 10,
    "retries": {"total_max_attempts": 3, "mode": "standard"},
}
CALL_SECONDS = 50

# Linux opens a connection from 32768 on and Windows from 49152 on. A load
# balancer, a NAT gateway and a function open one from 1024 on.
FIRST_CLIENT_PORT = 32768
# No caller opens a connection from a port below this one but a few old
# services, which call one another.
FIRST_PORT_OF_ANY_CALLER = 1024
# Those few open one from this port on: the clients of NFS and of rsh.
FIRST_OLD_CLIENT_PORT = 512
# More ports of one address called from another are the ports its callers use:
# no application has so many services at one address.
MAX_PORTS_OF_A_PAIR = 20

# What a total is of.
CALL, REPLY, UNDECIDED = "call", "reply", "undecided"
SKIPPED, IDLE, ASIDE = "skipped", "idle", "aside"
_ACCEPTED = frozenset({CALL, REPLY, UNDECIDED})
# In place of the address of a caller no private range holds.
OUTSIDE, IPV6 = "outside", "ipv6"
FLOWS_QUERY = f"""filter ispresent(interfaceId) and ispresent(logStatus)
| fields case(
    logStatus = "SKIPDATA", "{SKIPPED}",
    logStatus = "NODATA", "{IDLE}",
    action != "ACCEPT" or protocol not in [6, 17], "{ASIDE}",
    ((srcPort >= {FIRST_CLIENT_PORT} and dstPort < {FIRST_CLIENT_PORT})
        or (srcPort >= {FIRST_PORT_OF_ANY_CALLER} and dstPort < {FIRST_OLD_CLIENT_PORT}))
      and (dstPort < {FIRST_PORT_OF_ANY_CALLER} or isPrivateIP(dstAddr)
        or isIpv4InSubnet(dstAddr, "100.64.0.0/10")), "{CALL}",
    (srcPort < {FIRST_CLIENT_PORT} and dstPort >= {FIRST_CLIENT_PORT})
      or (srcPort < {FIRST_OLD_CLIENT_PORT} and dstPort >= {FIRST_PORT_OF_ANY_CALLER}), "{REPLY}",
    "{UNDECIDED}") as kind,
  floor((now() * 1000 - toMillis(@timestamp)) / 3600000) as age
| fields case(
    kind != "{CALL}", "-",
    isPrivateIP(srcAddr) or isIpv4InSubnet(srcAddr, "100.64.0.0/10"), srcAddr,
    isValidIpV6(srcAddr), "{IPV6}",
    "{OUTSIDE}") as caller,
  if(kind = "{CALL}", dstAddr, "-") as called,
  case(kind = "{CALL}", dstPort, kind = "{REPLY}", srcPort, 0) as servicePort,
  if(kind in ["{CALL}", "{REPLY}"], protocol, 0) as transport,
  if(kind = "{CALL}", srcPort, 0) as callerPort
| stats count(*) as observations, min(callerPort) as lowest, max(callerPort) as highest,
    max(age) as hours by interfaceId, kind, caller, called, servicePort, transport
| sort observations desc
| limit {MAX_PAIRS + 1}"""

_TRANSPORTS = {"6": "TCP", "17": "UDP"}
_WAITING = frozenset({"Scheduled", "Running"})
_COMPLETE = "Complete"
_NUMBERS = frozenset({"observations", "lowest", "highest", "hours", "servicePort", "transport"})

REASON_INTERFACES = "the network interfaces could not be listed"
REASON_INTERFACES_CUT = "the region holds more network interfaces than are read"
REASON_NOTHING = "a log group holds no flow log record of the default format for the window"
REASON_NO_ACCEPTED = "the log holds no accepted traffic of it"
REASON_UNDECIDED = "some of its traffic does not say which end called"
REASON_SKIPPED = "the flow log skipped some of its records"
REASON_IPV6 = "its calls over IPv6 are not read"
REASON_PUBLIC_RANGE = "its calls from an address outside the private ranges are not read"
REASON_OTHER_ADDRESS = "some of its traffic is of addresses it does not hold now"
REASON_ATTACHED = "a network interface was attached to it within the window"
REASON_NOT_LOGGED = "one of its network interfaces has no record in the logs"
REASON_TOO_LONG = "no answer came for a log group in the time a query has"
REASON_FAILED = "the query of a log group did not finish"
_REASONS: Mapping[str, str] = {
    "ResourceNotFoundException": "a log group was not found",
    "AccessDeniedException": "permission to query a log group is refused",
    "MalformedQueryException": "a log group refused the query",
    "InvalidParameterException": "a log group refused the query",
    "LimitExceededException": "CloudWatch Logs allows no more queries now",
    "ThrottlingException": "CloudWatch Logs allows no more queries now",
}
REASON_NO_ANSWER = "CloudWatch Logs gave no answer for a log group"


Row = Mapping[str, str]


@dataclass(frozen=True)
class Interface:
    """A network interface as EC2 lists it now: its VPC, its addresses and the
    instance it is attached to, if it is one's. ``own`` says that it was that
    instance's through the whole window, and ``fixed`` which of its addresses
    were: a secondary address can be moved to another interface at any time."""

    vpc: str
    addresses: FrozenSet[str]
    fixed: FrozenSet[str]
    instance: str
    own: bool


class Interfaces:
    """The interfaces of a region, by ID and by the addresses they hold."""

    def __init__(self, held: Mapping[str, Interface]) -> None:
        self._held = dict(held)
        self._addresses = {a for interface in self._held.values() for a in interface.addresses}
        self._fixed = {
            (interface.vpc, address): interface.instance
            for interface in self._held.values()
            for address in interface.fixed
        }

    def get(self, interface_id: str) -> Optional[Interface]:
        return self._held.get(interface_id)

    def instance_at(self, vpc: str, address: str) -> str:
        """The instance that held ``address`` in ``vpc`` through the window."""
        return self._fixed.get((vpc, address), "")

    def hold(self, address: str) -> bool:
        """Whether an interface of the region, in any VPC, holds ``address``."""
        return address in self._addresses

    def of_instances(self) -> Iterable[Tuple[str, str]]:
        """Each interface of an instance, with the instance."""
        return ((name, held.instance) for name, held in self._held.items() if held.instance)


def _addresses(raw: Mapping[str, object], key: str, name: str, primary: bool = False) -> Set[str]:
    listed = raw.get(key)
    return {
        address
        for entry in (listed if is_json_array(listed) else ())
        if is_json_object(entry) and (not primary or entry.get("Primary") is True)
        if (address := canonical_ip(entry.get(name)))
    }


def interface_of(raw: object, start: float) -> Optional[Tuple[str, Interface]]:
    """An interface and its ID, from an entry of DescribeNetworkInterfaces, for
    a window that begins at ``start``, in Unix seconds."""
    if not is_json_object(raw):
        return None
    interface_id, vpc = raw.get("NetworkInterfaceId"), raw.get("VpcId")
    if not isinstance(interface_id, str) or not isinstance(vpc, str):
        return None
    attachment: object = raw.get("Attachment")
    attached: Mapping[str, object] = attachment if is_json_object(attachment) else {}
    instance, since = attached.get("InstanceId"), attached.get("AttachTime")
    before = isinstance(since, datetime) and since.timestamp() <= start
    private = _addresses(raw, "PrivateIpAddresses", "PrivateIpAddress")
    primary = _addresses(raw, "PrivateIpAddresses", "PrivateIpAddress", primary=True)
    return interface_id, Interface(
        vpc,
        frozenset(private | _addresses(raw, "Ipv6Addresses", "Ipv6Address")),
        frozenset(primary if before else ()),
        instance if isinstance(instance, str) else "",
        # The first interface of an instance can never be detached from it.
        before or attached.get("DeviceIndex") == 0,
    )


def _code(error: BaseException) -> str:
    """The code of an SDK error, or its class: its message can name the caller."""
    response: object = getattr(error, "response", None)
    details = response.get("Error") if is_json_object(response) else None
    code = details.get("Code") if is_json_object(details) else None
    return code if isinstance(code, str) and code else type(error).__name__


class FlowLogReader:
    """Reads what the flow logs of one region show of its instances."""

    def __init__(
        self,
        logs: Any,
        ec2: Any,
        groups: Sequence[str],
        window_hours: int,
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._logs, self._ec2 = logs, ec2
        self._groups = tuple(groups)
        self._hours = window_hours
        self._now, self._clock, self._sleep = now, clock, sleep
        self._log = logging.getLogger(f"{__name__}.FlowLogReader")

    def close(self) -> None:
        for client in (self._logs, self._ec2):
            close_client = getattr(client, "close", None)
            if callable(close_client):
                close_client()

    def fields(self, instances: Mapping[str, str]) -> Dict[str, Dict[str, Any]]:
        """The fields of each instance of the region, by record ID; ``instances``
        gives the record ID by instance ID. Nothing is asked for none."""
        if not instances:
            return {}
        reading = ObservedReading(self._hours)
        budget = ReadingTime(self._clock)
        end = int(self._now())
        start = end - self._hours * SECONDS_OF_AN_HOUR
        interfaces = self._interfaces(reading, budget, start)
        if interfaces is not None:
            # An interface may be in several groups, its accepted traffic in one
            # and its refused in another, so all are read before any is judged.
            rows: List[Row] = []
            for group in self._groups:
                rows.extend(self._read_group(group, (start, end), reading, budget))
            _note(rows, interfaces, instances, reading)
        self._log.info(
            "Read the observed connections of %d EC2 instances; %d part(s) of the logs not read.",
            len(instances),
            len(reading.gaps),
        )
        return {record: reading.fields_of(record) for record in instances.values()}

    def _interfaces(
        self, reading: ObservedReading, budget: ReadingTime, start: float
    ) -> Optional[Interfaces]:
        held: Dict[str, Interface] = {}
        try:
            pages = self._ec2.get_paginator("describe_network_interfaces").paginate(
                PaginationConfig={"PageSize": INTERFACE_PAGE_SIZE}
            )
            for number, page in enumerate(pages, 1):
                if number > MAX_INTERFACE_PAGES:
                    # An address the rest may hold cannot be said to be one interface's.
                    reading.missing(REASON_INTERFACES_CUT)
                    return None
                listed: object = page.get("NetworkInterfaces") if is_json_object(page) else None
                for raw in listed if is_json_array(listed) else ():
                    named = interface_of(raw, start)
                    if named is not None:
                        held[named[0]] = named[1]
                if budget.left() < CALL_SECONDS:
                    reading.missing(REASON_NO_TIME)
                    return None
        except Exception as error:
            self._log.warning(
                "Observed connections: %s: %s", REASON_INTERFACES, sanitize_for_log(_code(error))
            )
            reading.missing(REASON_INTERFACES)
            return None
        return Interfaces(held)

    def _read_group(
        self,
        group: str,
        window: Tuple[int, int],
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> Sequence[Row]:
        """The totals of one log group, at most ``MAX_PAIRS``. What is missing
        is told to ``reading``."""
        # Beside its wait, a query takes the calls that start it, ask for it a
        # last time and stop it.
        seconds = min(QUERY_SECONDS, budget.left() - 3 * CALL_SECONDS)
        if seconds < 1:
            reading.missing(REASON_NO_TIME)
            return ()
        try:
            rows = self._answer(group, window, seconds, reading)
        except Exception as error:
            code = _code(error)
            reason = _REASONS.get(code, REASON_NO_ANSWER)
            self._log.warning("Observed connections: %s: %s", reason, sanitize_for_log(code))
            reading.missing(reason)
            return ()
        if rows is None:
            return ()
        if not rows:
            reading.missing(REASON_NOTHING)
        if len(rows) > MAX_PAIRS:
            reading.missing(REASON_PAIRS_CUT)
        return rows[:MAX_PAIRS]

    def _answer(
        self, group: str, window: Tuple[int, int], seconds: float, reading: ObservedReading
    ) -> Optional[List[Dict[str, str]]]:
        """The rows of the query of one log group; None, with the reason told to
        ``reading``, where it did not finish. A query is left running by no way
        out of here."""
        started: object = self._logs.start_query(
            logGroupNames=[group],
            startTime=window[0],
            endTime=window[1],
            queryString=FLOWS_QUERY,
        )
        query_id = started.get("queryId") if is_json_object(started) else None
        until = self._clock() + seconds
        while True:
            try:
                answer: object = self._logs.get_query_results(queryId=query_id)
            except Exception:
                self._stop(query_id)
                raise
            status = answer.get("status") if is_json_object(answer) else None
            if status == _COMPLETE and is_json_object(answer):
                return _rows(answer.get("results"))
            if status not in _WAITING:
                reading.missing(REASON_FAILED)
                return None
            left = until - self._clock()
            if left <= 0:
                self._stop(query_id)
                reading.missing(REASON_TOO_LONG)
                return None
            self._sleep(min(POLL_SECONDS, left))

    def _stop(self, query_id: object) -> None:
        """Ends a query nobody waits for. One that cannot be ended runs out by
        itself, so a refusal costs the reading nothing."""
        try:
            self._logs.stop_query(queryId=query_id)
        except Exception as error:
            self._log.warning(
                "A CloudWatch Logs query could not be stopped: %s", sanitize_for_log(_code(error))
            )


def _whole(text: str) -> str:
    """A number of a total in one writing, or nothing for anything else: the
    service writes one port as ``5432`` in one column and ``5432.0`` in another."""
    number = ascii_number(text)
    return str(int(number)) if number is not None and number.is_integer() else ""


def _rows(results: object) -> List[Dict[str, str]]:
    """The rows of an answer, each a list of fields with their values."""
    rows: List[Dict[str, str]] = []
    for result in results if is_json_array(results) else ():
        row: Dict[str, str] = {}
        for held in result if is_json_array(result) else ():
            if not is_json_object(held):
                continue
            name, value = held.get("field"), held.get("value")
            if isinstance(name, str) and isinstance(value, str):
                row[name] = _whole(value) if name in _NUMBERS else value.strip()
        rows.append(row)
    return rows


def _note(
    rows: Sequence[Row],
    interfaces: Interfaces,
    instances: Mapping[str, str],
    reading: ObservedReading,
) -> None:
    """Tells ``reading`` the totals of all the log groups, an interface at a
    time. One the region does not list is another account's, or gone since, and
    says nothing here."""
    held: Dict[str, List[Row]] = {}
    for row in rows:
        held.setdefault(row.get("interfaceId", ""), []).append(row)
    for name, totals in held.items():
        interface = interfaces.get(name)
        if interface is not None:
            _note_interface(totals, interface, interfaces, instances, reading)
    # A log that was not read, or not whole, may hold the others.
    if not reading.gaps:
        _note_unlogged(set(held), interfaces, instances, reading)


def _note_unlogged(
    logged: Set[str],
    interfaces: Interfaces,
    instances: Mapping[str, str],
    reading: ObservedReading,
) -> None:
    """An instance with a logged interface and another without any record, not
    even one of no traffic, is shown in part."""
    partly = {instance for name, instance in interfaces.of_instances() if name in logged}
    for name, instance in interfaces.of_instances():
        if instance in partly and name not in logged:
            reading.limited(instances.get(instance, ""), REASON_NOT_LOGGED)


def _note_interface(
    rows: Sequence[Row],
    interface: Interface,
    interfaces: Interfaces,
    instances: Mapping[str, str],
    reading: ObservedReading,
) -> None:
    """Tells ``reading`` what one interface logged."""
    record = instances.get(interface.instance, "")
    if not interface.own:
        # What it logged may be of the instance that had it before.
        reading.limited(record, REASON_ATTACHED)
        return
    accepted = [hours_of(row.get("hours")) for row in rows if row.get("kind") in _ACCEPTED]
    if accepted or REASON_PAIRS_CUT in reading.gaps:
        # Refused traffic, or none, does not say how long the accepted is logged.
        reading.shown(record, max(accepted, default=0))
    else:
        reading.limited(record, REASON_NO_ACCEPTED)
    calls = [row for row in rows if row.get("kind") == CALL]
    fixed, crowded = _fixed(calls), _crowded(calls)
    answered: Set[Tuple[str, str]] = set()
    for row in calls:
        if _callers(row) <= fixed or _pair(row) in crowded:
            reading.limited(record, REASON_UNDECIDED)
            continue
        answered.add(_service(row))
        _note_call(row, record, interface, interfaces, instances, reading)
    for row in rows:
        kind = row.get("kind")
        if kind == SKIPPED:
            reading.limited(record, REASON_SKIPPED)
        elif kind == UNDECIDED or (kind == REPLY and _service(row) not in answered):
            reading.limited(record, REASON_UNDECIDED)


def _service(row: Row) -> Tuple[str, str]:
    return row.get("servicePort", ""), row.get("transport", "")


def _callers(row: Row) -> Set[Tuple[str, str, str]]:
    """The lowest and the highest port a call was made from, each with who made
    it and the transport."""
    who, transport = row.get("caller", ""), row.get("transport", "")
    return {(who, transport, row.get(end, "")) for end in ("lowest", "highest")}


def _fixed(calls: Sequence[Row]) -> Set[Tuple[str, str, str]]:
    """The ports that are a service's and no caller's: one address used the port,
    and no other, towards two ports or more. A service above
    ``FIRST_CLIENT_PORT`` answers callers below it so, a load balancer's many
    among them, and its answers read as calls."""
    towards: Dict[Tuple[str, str, str], Set[str]] = {}
    for row in calls:
        callers = _callers(row)
        if len(callers) == 1 and row.get("caller") not in (OUTSIDE, IPV6):
            towards.setdefault(callers.pop(), set()).add(row.get("servicePort", ""))
    return {port for port, services in towards.items() if len(services) > 1}


def _pair(row: Row) -> Tuple[str, str]:
    return row.get("caller", ""), row.get("called", "")


def _crowded(calls: Sequence[Row]) -> Set[Tuple[str, str]]:
    """The pairs of addresses with more ports called than services: two services
    above ``FIRST_CLIENT_PORT`` that answer one address share no port that
    ``_fixed`` could tell, and answer it on every port it called from. The
    callers from outside are many and no pair."""
    towards: Dict[Tuple[str, str], Set[str]] = {}
    for row in calls:
        if row.get("caller") not in (OUTSIDE, IPV6):
            towards.setdefault(_pair(row), set()).add(row.get("servicePort", ""))
    return {pair for pair, ports in towards.items() if len(ports) > MAX_PORTS_OF_A_PAIR}


def _note_call(
    row: Row,
    record: str,
    interface: Interface,
    interfaces: Interfaces,
    instances: Mapping[str, str],
    reading: ObservedReading,
) -> None:
    """Tells ``reading`` one call that an interface logged: its instance's own,
    or one that reached it."""
    who = row.get("caller", "")
    caller, called = canonical_ip(who), canonical_ip(row.get("called"))
    if called in interface.addresses:
        if caller not in interface.addresses:
            reading.mentioned(instances.get(interfaces.instance_at(interface.vpc, caller), ""))
        return
    if caller not in interface.addresses or not called:
        reasons = {OUTSIDE: REASON_PUBLIC_RANGE, IPV6: REASON_IPV6}
        reading.limited(record, reasons.get(who, REASON_OTHER_ADDRESS))
        return
    target = instances.get(interfaces.instance_at(interface.vpc, called), "")
    reading.called(
        record,
        Destination(target, called, unsettled=not target and interfaces.hold(called)),
        port_of(row.get("servicePort")),
        _TRANSPORTS.get(row.get("transport", ""), ""),
        count_of(row.get("observations")),
        hours_of(row.get("hours")),
    )
