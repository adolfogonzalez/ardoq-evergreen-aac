"""The connections of EC2 instances, from the VPC flow logs the organisation
already keeps in CloudWatch Logs (ADR 0080).

CloudWatch Logs Insights is asked for totals by interface, address and port,
over a bounded window, and gives each group a number of rows and a time. A log
group is a parameter of the request and is never written into the query.

Insights names the fields of a flow log of the default format, which says of a
flow neither who opened it nor which resource stands behind an address. What
cannot be decided is counted by interface, with no address, and the state of
the interface's instance says so:

- ``data_flows.port_rule`` says which flows are calls, here in the query where
  one flow can say it;
- a public address is kept only where it was called on a port no caller uses:
  it may be a person's otherwise;
- ``data_flows.interface_logs`` ties the interfaces and their addresses to the
  instances.

A log may hold refused traffic and nothing else, which shows no instance.
Nothing here turns a log on.
"""

import logging
import time
from datetime import datetime
from typing import (
    Any,
    Callable,
    Dict,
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
from ardoq_sync.data_flows.observed import (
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

_WAITING = frozenset({"Scheduled", "Running"})
_COMPLETE = "Complete"
_NUMBERS = frozenset({"observations", "lowest", "highest", "hours", "servicePort", "transport"})

REASON_INTERFACES = "the network interfaces could not be listed"
REASON_INTERFACES_CUT = "the region holds more network interfaces than are read"
REASON_NOTHING = "a log group holds no flow log record of the default format for the window"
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
            note(rows, interfaces, instances, reading)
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
