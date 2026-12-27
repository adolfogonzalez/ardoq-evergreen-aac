"""The connections of Azure workloads, from the Log Analytics workspaces the
organisation already collects its telemetry and flow logs in (ADR 0080).

Two tables, each asked in the workspaces its own setting names:

- ``AppDependencies``: which monitored application called which target, and of
  what kind. The application is the Application Insights component the row
  belongs to, by its resource ID. The target is the component whose request
  names the call as its parent (``AppRequests``), an identifier the telemetry
  itself carries; else the host the call was made to, cut in the query from
  everything beside it. The command of the call, its properties and its user
  are selected by no query.
- ``NTANetAnalytics``: which virtual machine called which machine, load
  balancer, application gateway or address, and on which port, from the flow
  logs traffic analytics reads. Only what was allowed is a connection. A caller
  that is no machine is not selected: its address may be a person's.

A resource is shown by its own telemetry or by its own side of a flow, never by
being called.

Each query asks for totals by pair and is given a window, a number of rows and
a time. No setting is written into a query: a workspace is part of the address
alone, where it can only be a GUID. Nothing here turns a log on.
"""

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import requests

from ardoq_sync.data_flows.observed import (
    MAX_PAIRS,
    REASON_NO_TIME,
    REASON_PAIRS_CUT,
    Destination,
    ObservedReading,
    ReadingTime,
    count_of,
    destination_at,
    hours_of,
    kind_of_call,
    port_of,
)
from ardoq_sync.utils.azure_auth import TokenCredential
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.log_analytics import (
    SECONDS_BESIDE_THE_WAIT,
    LogAnalyticsClient,
    LogAnalyticsError,
)
from ardoq_sync.utils.security import (
    RETRY_AFTER_MAX_SECONDS,
    PostRetry,
    create_session_with_retries,
    sanitize_for_log,
)

TELEMETRY_TABLE = "AppDependencies"
TRAFFIC_TABLE = "NTANetAnalytics"
# What the service may spend on one query, in seconds.
QUERY_SECONDS = 120
# A query that took too long takes as long again, so each is repeated once.
QUERY_RETRIES = 1

COMPONENT_TYPE = "microsoft.insights/components"
MACHINE_TYPE = "microsoft.compute/virtualmachines"
_BALANCER_TYPE = "microsoft.network/loadbalancers"
_GATEWAY_TYPE = "microsoft.network/applicationgateways"

# The host and the port at the head of a target, whatever scheme, user, path,
# parameter, database or role is written around them; no match for a target
# that begins with anything else.
TARGET_PATTERN = (
    r"^(?:[A-Za-z][A-Za-z0-9+.-]*://)?(?:tcp:)?(?:[^/@\s|]*@)?"
    r"(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))(?:[:,]([0-9]{1,5}))?(?:[/\\|?#]|\s*\||\s*$)"
)

# The calls of a browser are its user's and not the application's, and an
# InProc dependency is no call to anything else.
_CALLS = f"""{TELEMETRY_TABLE}
| where isnotempty(_ResourceId) and ClientType !~ "Browser"
| where DependencyType !startswith "InProc"
| extend TargetHost = tolower(strcat(extract(@"{TARGET_PATTERN}", 1, Target),
                                     extract(@"{TARGET_PATTERN}", 2, Target))),
         TargetPort = extract(@"{TARGET_PATTERN}", 3, Target)"""
# How far back the log of a total goes, in whole hours.
_HELD = """| extend HeldHours = toint((now() - Earliest) / 1h)
| project-away Earliest"""
_MOST_SEEN = f"| top {MAX_PAIRS + 1} by Observations desc"

CALLS_QUERY = f"""{_CALLS}
| summarize Observations = count(), Earliest = min(TimeGenerated)
    by Caller = tolower(_ResourceId), TargetHost, TargetPort, DependencyType
{_HELD}
{_MOST_SEEN}"""
ANSWERED_QUERY = f"""{_CALLS}
| project Caller = tolower(_ResourceId), TargetHost, TargetPort, DependencyType,
          OperationId, CallId = Id
| join kind=inner (
    AppRequests
    | where isnotempty(ParentId) and isnotempty(_ResourceId)
    | project OperationId, ParentId, Callee = tolower(_ResourceId)
  ) on OperationId, $left.CallId == $right.ParentId
| summarize Observations = count()
    by Caller, Callee, TargetHost, TargetPort, DependencyType
{_MOST_SEEN}"""
# A public address stands in a list of its own, an entry each: the address and,
# after a bar, its counts. A point-to-site client is a person's device. A flow
# seen at a firewall between the two ends is on neither end's side; a table
# written before the service told so has no column for it.
TRAFFIC_QUERY = f"""{TRAFFIC_TABLE}
| where SubType =~ "FlowLog" and FlowType !~ "P2S"
| where FlowStatus in~ ("A", "Allowed")
| where isnotempty(SrcVm) or isnotempty(DestVm)
| mv-expand PublicEnd = iff(isempty(DestIp), split(DestPublicIps, " "), dynamic([""]))
    to typeof(string)
| extend DestAddress = iff(isempty(DestIp), tostring(split(PublicEnd, "|")[0]), DestIp)
| extend Caller = iff(isempty(SrcVm), "", tolower(strcat(SrcSubscription, "/", SrcVm))),
         Callee = iff(isempty(DestVm), "", tolower(strcat(DestSubscription, "/", DestVm))),
         Side = iff(column_ifexists("IsFlowCapturedAtUdrHop", false), "", FlowDirection)
| summarize Observations = count(), Earliest = min(TimeGenerated)
    by Caller, Callee, Side, Balancer = tolower(DestLoadBalancer),
       Gateway = tolower(DestApplicationGateway), DestAddress, DestPort, L4Protocol
{_HELD}
{_MOST_SEEN}"""

# The side of a flow it was logged at.
_OUTBOUND, _INBOUND = frozenset({"o", "outbound"}), frozenset({"i", "inbound"})
_TRANSPORTS = {"t": "TCP", "tcp": "TCP", "u": "UDP", "udp": "UDP"}

Row = Mapping[str, Any]
# The record IDs of the estate's resources, by resource ID in lower case.
Records = Mapping[str, str]


def _text(row: Row, key: str) -> str:
    value: object = row.get(key)
    return value.strip().lower() if isinstance(value, str) else ""


def resource_id(path: str, resource_type: str) -> str:
    """The resource ID, in lower case, of what a flow log names as
    ``subscription/group/name``; nothing for a name of any other form."""
    parts = path.split("/")
    if len(parts) != 3 or not all(parts):
        return ""
    subscription, group, name = parts
    return f"/subscriptions/{subscription}/resourcegroups/{group}/providers/{resource_type}/{name}"


@dataclass(frozen=True)
class _Call:
    """What one total of the telemetry says was called, how often and how many
    hours ago first."""

    caller: str
    destination: Destination
    port: Optional[int]
    kind: str
    observations: int
    held_hours: int


def reason_of(error: APIError, table: str) -> str:
    """Why a table was not read, in the platform's own words: the text of an
    answer is not repeated, and a refusal that has two causes names both."""
    status = error.status if isinstance(error, LogAnalyticsError) else None
    if status is None:
        return "the platform could not sign in to Log Analytics"
    if status == "400":
        return f"a workspace holds no {table} table or refused the query"
    if status in ("401", "403"):
        return f"permission to read {table} is refused"
    if status == "404":
        return "a workspace was not found"
    if status in ("504", "N/A"):
        return f"no answer came for {table} in the time a query has"
    if status == "204":
        return f"a workspace gave an empty answer for {table}"
    return f"a workspace gave no answer for {table}"


def wait_of(left: float) -> int:
    """The seconds the service may spend on a query, so that the query and its
    repeats end inside the ``left`` seconds of the reading; below 1 where they
    could not."""
    each = (left - RETRY_AFTER_MAX_SECONDS) / (QUERY_RETRIES + 1)
    return min(QUERY_SECONDS, int(each) - SECONDS_BESIDE_THE_WAIT)


def _show(reading: ObservedReading, rows: Iterable[Tuple[str, Row]]) -> None:
    """Tells ``reading`` which records the rows of a workspace show, each as far
    back as its own oldest row: the log of one says nothing of another's."""
    held: Dict[str, int] = {}
    for record, row in rows:
        held[record] = max(held.get(record, 0), hours_of(row.get("HeldHours")))
    for record, hours in held.items():
        reading.shown(record, hours)


def _shown_by(row: Row, caller: str, called: str) -> str:
    """The record on whose side a flow was logged."""
    side = _text(row, "Side")
    if side in _OUTBOUND:
        return caller
    return called if side in _INBOUND else ""


class AzureConnectionReader:
    """Reads what the named workspaces show of the resources of a tree."""

    def __init__(
        self,
        telemetry: Sequence[LogAnalyticsClient],
        traffic: Sequence[LogAnalyticsClient],
        window_hours: int,
        session: Optional[requests.Session] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._telemetry = tuple(telemetry)
        self._traffic = tuple(traffic)
        self._hours = window_hours
        self._session = session
        self._clock = clock
        self._log = logging.getLogger(f"{__name__}.AzureConnectionReader")

    @classmethod
    def create(
        cls,
        credential: TokenCredential,
        telemetry_workspaces: Sequence[str],
        traffic_workspaces: Sequence[str],
        window_hours: int,
    ) -> "AzureConnectionReader":
        session = create_session_with_retries(
            retries=QUERY_RETRIES, post_retry=PostRetry.IDEMPOTENT
        )
        clients = {
            workspace: LogAnalyticsClient(workspace, credential, session)
            for workspace in dict.fromkeys((*telemetry_workspaces, *traffic_workspaces))
        }
        return cls(
            [clients[workspace] for workspace in telemetry_workspaces],
            [clients[workspace] for workspace in traffic_workspaces],
            window_hours,
            session,
        )

    def close(self) -> None:
        """Closes the session the workspaces are asked through; the credential is
        the connector's."""
        if self._session is not None:
            self._session.close()

    def fields(self, types: Mapping[str, str], records: Records) -> Dict[str, Dict[str, Any]]:
        """The fields of each application and machine of the estate, by record ID.
        ``types`` holds the type, in lower case, of each resource of
        ``records``. A kind no workspace is named for has none."""
        budget = ReadingTime(self._clock)
        found: Dict[str, Dict[str, Any]] = {}
        for kind, clients, read in (
            (COMPONENT_TYPE, self._telemetry, self._read_telemetry),
            (MACHINE_TYPE, self._traffic, self._read_traffic),
        ):
            wanted = [records[resource] for resource, held in types.items() if held == kind]
            if not clients or not wanted:
                continue
            reading = ObservedReading(self._hours)
            for client in clients:
                read(client, records, reading, budget)
            for record in wanted:
                found[record] = reading.fields_of(record)
            self._log.info(
                "Read the observed connections of %d Azure resources (%s); %d part(s) of the "
                "logs not read.",
                len(wanted),
                kind,
                len(reading.gaps),
            )
        return found

    def _rows(
        self,
        client: LogAnalyticsClient,
        table: str,
        kql: str,
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> Optional[Tuple[Row, ...]]:
        """The rows of a query, at most ``MAX_PAIRS``; None where it was not
        answered. What is missing is told to ``reading``."""
        wait = wait_of(budget.left())
        if wait < 1:
            reading.missing(REASON_NO_TIME)
            return None
        try:
            answer = client.query(kql, f"PT{self._hours}H", wait)
        except APIError as error:
            reason = reason_of(error, table)
            self._log.warning(
                "Observed connections: %s: %s", reason, sanitize_for_log(type(error).__name__)
            )
            reading.missing(reason)
            return None
        if answer.partial:
            reading.missing(f"a workspace answered with a part of {table}")
        if len(answer.rows) > MAX_PAIRS:
            reading.missing(REASON_PAIRS_CUT)
        return answer.rows[:MAX_PAIRS]

    def _read_telemetry(
        self,
        client: LogAnalyticsClient,
        records: Records,
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> None:
        calls = self._rows(client, TELEMETRY_TABLE, CALLS_QUERY, reading, budget)
        if calls is None:
            return
        if not calls:
            reading.missing(f"a workspace holds no call of a server in {TELEMETRY_TABLE}")
            return
        _show(reading, ((records.get(_text(row, "Caller"), ""), row) for row in calls))
        answered = self._rows(
            client, f"{TELEMETRY_TABLE} with AppRequests", ANSWERED_QUERY, reading, budget
        )
        # A target a component of the estate answered for is that component, the
        # caller itself included, and is not shown again as a host nobody knows.
        known = set[Tuple[str, str, str, str]]()
        held: Dict[Tuple[str, str, str, str], int] = {}
        for row in calls:
            held[_target(row)] = max(held.get(_target(row), 0), hours_of(row.get("HeldHours")))
        seen: List[_Call] = []
        for row in answered or ():
            callee = records.get(_text(row, "Callee"), "")
            if not callee:
                continue
            known.add(_target(row))
            # Where the calls were cut, how long ago this one was is not known.
            seen.append(_call(row, records, held.get(_target(row), self._hours), callee))
        for row in calls:
            if _target(row) not in known:
                seen.append(_call(row, records, hours_of(row.get("HeldHours"))))
        _note_calls(reading, seen)

    def _read_traffic(
        self,
        client: LogAnalyticsClient,
        records: Records,
        reading: ObservedReading,
        budget: ReadingTime,
    ) -> None:
        rows = self._rows(client, TRAFFIC_TABLE, TRAFFIC_QUERY, reading, budget)
        if rows is None:
            return
        if not rows:
            reading.missing(f"a workspace holds no allowed flow of a machine in {TRAFFIC_TABLE}")
            return
        ends = [
            (
                records.get(resource_id(_text(row, "Caller"), MACHINE_TYPE), ""),
                _called(row, records),
                row,
            )
            for row in rows
        ]
        _show(reading, ((_shown_by(row, caller, called), row) for caller, called, row in ends))
        for caller, called, row in ends:
            address = destination_at(row.get("DestAddress")).address
            reading.called(
                caller,
                Destination(called, address, unsettled=not called and _is_named(row)),
                port_of(row.get("DestPort")),
                _TRANSPORTS.get(_text(row, "L4Protocol"), ""),
                count_of(row.get("Observations")),
                hours_of(row.get("HeldHours")),
            )


def _call(row: Row, records: Records, held_hours: int, callee: str = "") -> _Call:
    at = destination_at(row.get("TargetHost"))
    return _Call(
        records.get(_text(row, "Caller"), ""),
        Destination(callee, at.address, at.name),
        port_of(row.get("TargetPort")),
        kind_of_call(row.get("DependencyType")),
        count_of(row.get("Observations")),
        held_hours,
    )


def _note_calls(reading: ObservedReading, calls: Iterable[_Call]) -> None:
    """Tells ``reading`` the calls of one workspace. A kind of call is text the
    application writes, so one kind in two writings is two totals of different
    calls, and their counts are added; ``reading`` takes the larger of two
    workspaces, which may hold the same calls."""
    totals: Dict[Tuple[str, Destination, Optional[int], str], Tuple[int, int]] = {}
    for call in calls:
        key = (call.caller, call.destination, call.port, call.kind)
        observations, hours = totals.get(key, (0, 0))
        totals[key] = (observations + call.observations, max(hours, call.held_hours))
    for (caller, destination, port, kind), (observations, hours) in totals.items():
        reading.called(caller, destination, port, kind, observations, hours)


def _target(row: Row) -> Tuple[str, str, str, str]:
    """What a call was made by and to, as both telemetry queries group it."""
    port: object = row.get("TargetPort")
    return (
        _text(row, "Caller"),
        _text(row, "TargetHost"),
        str(port or "").strip(),
        _text(row, "DependencyType"),
    )


def _is_named(row: Row) -> bool:
    """Whether the log names the resource called. One the estate does not hold
    is known to be another than any record its address might be tied to."""
    return any(_text(row, key) for key in ("Callee", "Gateway", "Balancer"))


def _called(row: Row, records: Records) -> str:
    """The record of the resource a flow log names as the end called: a machine
    before the load balancer or the gateway in front of it."""
    for key, resource_type in (
        ("Callee", MACHINE_TYPE),
        ("Gateway", _GATEWAY_TYPE),
        ("Balancer", _BALANCER_TYPE),
    ):
        record = records.get(resource_id(_text(row, key), resource_type), "")
        if record:
            return record
    return ""
