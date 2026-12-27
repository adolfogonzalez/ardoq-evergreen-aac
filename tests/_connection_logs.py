"""The logs of two clouds as their query services answer them (ADR 0080).

A Log Analytics workspace answers a query with a table of columns and rows,
CloudWatch Logs Insights with lists of field and value, and EC2 with pages of
network interfaces. Each fake answers one shape of that and keeps what it was
asked. ``totals`` answers raw flow log records as the query of the flow logs
does, by the rule it states and in the writing the service was seen to use.
Every address is of a private or a documentation range, and every subscription,
workspace and account is made up.
"""

import ipaddress
import json
import time
from collections import Counter
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union

import requests
from _testsupport import FakeResponse

from ardoq_sync.connectors.azure_connections import (
    ANSWERED_QUERY,
    CALLS_QUERY,
    TRAFFIC_QUERY,
)

TELEMETRY = "11111111-2222-3333-4444-555555555555"
TRAFFIC = "66666666-7777-8888-9999-000000000000"
SUBSCRIPTION = "0a0a0a0a-1b1b-2c2c-3d3d-4e4e4e4e4e4e"
GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-pay/providers"

CALLS, ANSWERED, FLOWS = "calls", "answered", "flows"
_QUERIES = {CALLS_QUERY: CALLS, ANSWERED_QUERY: ANSWERED, TRAFFIC_QUERY: FLOWS}
COLUMNS: Mapping[str, Tuple[str, ...]] = {
    CALLS: ("Caller", "TargetHost", "TargetPort", "DependencyType", "Observations", "HeldHours"),
    ANSWERED: ("Caller", "Callee", "TargetHost", "TargetPort", "DependencyType", "Observations"),
    FLOWS: (
        "Caller",
        "Callee",
        "Side",
        "Balancer",
        "Gateway",
        "DestAddress",
        "DestPort",
        "L4Protocol",
        "Observations",
        "HeldHours",
    ),
}


def component(name: str) -> str:
    return f"{GROUP}/Microsoft.Insights/components/{name}"


def machine_id(name: str) -> str:
    return f"{GROUP}/Microsoft.Compute/virtualMachines/{name}"


def in_flow_log(name: str) -> str:
    """A resource as traffic analytics names it, in lower case as the query
    answers it."""
    return f"{SUBSCRIPTION}/rg-pay/{name}".lower()


def table(kind: str, rows: Sequence[Sequence[Any]], partial: bool = False) -> Dict[str, Any]:
    """The answer of a workspace to the query of ``kind``."""
    answer: Dict[str, Any] = {
        "tables": [
            {
                "name": "PrimaryResult",
                "columns": [{"name": name, "type": "string"} for name in COLUMNS[kind]],
                "rows": [list(row) for row in rows],
            }
        ]
    }
    if partial:
        answer["error"] = {"code": "PartialError", "message": "SECRET TEXT OF THE SERVICE"}
    return answer


class Refusal(requests.HTTPError):
    """An HTTP refusal of the query API."""

    def __init__(self, status: int) -> None:
        self.status = status
        answer = FakeResponse(status, {"error": {"message": "SECRET TEXT OF THE SERVICE"}})
        super().__init__("SECRET TEXT OF THE SERVICE", response=answer)


def refused(status: int) -> Refusal:
    """A refusal, whose text the platform repeats nowhere."""
    return Refusal(status)


Answer = Union[Dict[str, Any], Exception]


class Workspaces(requests.Session):
    """The query API: the answer of each workspace to each query, or a failure.
    A query nothing was said of answers no row."""

    def __init__(self, answers: Optional[Mapping[Tuple[str, str], Answer]] = None) -> None:
        super().__init__()
        self.answers = dict(answers or {})
        self.asked: List[Tuple[str, str]] = []
        self.bodies: List[Dict[str, Any]] = []
        self.headers_sent: List[Dict[str, str]] = []
        self.closed = 0

    def post(self, url: Any, data: Any = None, json: Any = None, **kwargs: Any) -> FakeResponse:
        workspace = str(url).split("/workspaces/")[1].split("/")[0]
        kind = _QUERIES[json["query"]]
        self.asked.append((workspace, kind))
        self.bodies.append(json)
        self.headers_sent.append(dict(kwargs["headers"]))
        answer = self.answers.get((workspace, kind), table(kind, []))
        if isinstance(answer, Refusal):
            return FakeResponse(answer.status, {}, raise_for_status=answer)
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(payload=answer)

    def close(self) -> None:
        self.closed += 1


class Credential:
    """The identity the engine runs as."""

    def __init__(self) -> None:
        self.closed = 0

    def get_token(self, *scopes: str) -> SimpleNamespace:
        return SimpleNamespace(token="tok", expires_on=time.time() + 3600)

    def close(self) -> None:
        self.closed += 1


class Clock:
    """A clock that moves only when something waits."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class SdkError(Exception):
    """An error as the AWS SDK raises one."""

    def __init__(self, code: str) -> None:
        super().__init__("SECRET TEXT OF THE SERVICE")
        self.response = {"Error": {"Code": code, "Message": "SECRET TEXT OF THE SERVICE"}}


@dataclass(frozen=True)
class Flow:
    """One record of a flow log of the default format, as old as ``age`` hours."""

    interface: str
    source: str = "-"
    target: str = "-"
    source_port: int = 0
    target_port: int = 0
    protocol: int = 6
    action: str = "ACCEPT"
    status: str = "OK"
    age: float = 23.5

    @property
    def reply(self) -> "Flow":
        """The flow the other way, as the same interface logs it."""
        return replace(
            self,
            source=self.target,
            target=self.source,
            source_port=self.target_port,
            target_port=self.source_port,
        )


def _private(address: str) -> bool:
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
    parsed = ipaddress.ip_address(address)
    return any(parsed in ipaddress.ip_network(held) for held in ranges)


# What a total without a call or a reply gives in place of both ends.
_NOTHING = ("-", "-", "0", "0")


def _calls(source_port: int, target_port: int) -> bool:
    """Whether the ports say that the first of them is the caller's."""
    return (source_port >= 32768 > target_port) or (source_port >= 1024 and target_port < 512)


def _total_of(flow: Flow) -> Tuple[Tuple[str, ...], int]:
    """What a record is counted under, and the port its caller used."""
    if flow.status != "OK":
        kind = {"SKIPDATA": "skipped", "NODATA": "idle"}[flow.status]
        return (flow.interface, kind, *_NOTHING), 0
    if flow.action != "ACCEPT" or flow.protocol not in (6, 17):
        return (flow.interface, "aside", *_NOTHING), 0
    transport = str(flow.protocol)
    if _calls(flow.source_port, flow.target_port) and (
        flow.target_port < 1024 or _private(flow.target)
    ):
        outside = "ipv6" if ":" in flow.source else "outside"
        caller = flow.source if _private(flow.source) else outside
        # The service writes a port that came through a condition so.
        port = f"{flow.target_port}.0"
        return (flow.interface, "call", caller, flow.target, port, transport), flow.source_port
    if _calls(flow.target_port, flow.source_port):
        return (flow.interface, "reply", "-", "-", f"{flow.source_port}.0", transport), 0
    return (flow.interface, "undecided", *_NOTHING), 0


def totals(*flows: Flow) -> List[Dict[str, str]]:
    """The answer of the flow log query to a log of ``flows``."""
    held: Dict[Tuple[str, ...], List[Tuple[int, int]]] = {}
    seen: Counter[Tuple[str, ...]] = Counter()
    for flow in flows:
        key, port = _total_of(flow)
        seen[key] += 1
        held.setdefault(key, []).append((port, int(flow.age)))
    names = ("interfaceId", "kind", "caller", "called", "servicePort", "transport")
    return [
        {
            **dict(zip(names, key, strict=True)),
            "observations": str(count),
            "lowest": str(min(port for port, _ in held[key])),
            "highest": str(max(port for port, _ in held[key])),
            "hours": str(max(age for _, age in held[key])),
        }
        for key, count in seen.most_common()
    ]


class Insights:
    """CloudWatch Logs Insights: by log group the rows of its query, the state
    it ends in, or the failure to start it."""

    def __init__(
        self,
        groups: Mapping[str, Union[Sequence[Mapping[str, str]], str, Exception]],
        waits: int = 1,
        poll: Optional[Exception] = None,
    ) -> None:
        self.groups = dict(groups)
        self.poll = poll
        self.waits = waits
        self.started: List[Dict[str, Any]] = []
        self.stopped: List[str] = []
        self.closed = 0
        self._polls: Dict[str, int] = {}

    def start_query(self, **asked: Any) -> Dict[str, str]:
        (group,) = asked["logGroupNames"]
        held = self.groups[group]
        if isinstance(held, Exception):
            raise held
        self.started.append(asked)
        return {"queryId": group}

    def get_query_results(self, queryId: str) -> Dict[str, Any]:  # noqa: N803 - the SDK's name
        self._polls[queryId] = self._polls.get(queryId, 0) + 1
        if self.poll is not None:
            raise self.poll
        held = self.groups[queryId]
        if isinstance(held, str):
            return {"status": held, "results": []}
        assert not isinstance(held, Exception)
        if self._polls[queryId] <= self.waits:
            return {"status": "Running", "results": []}
        return {
            "status": "Complete",
            "results": [
                [{"field": name, "value": value} for name, value in row.items()] for row in held
            ],
        }

    def stop_query(self, queryId: str) -> Dict[str, bool]:  # noqa: N803 - the SDK's name
        self.stopped.append(queryId)
        return {"success": True}

    def close(self) -> None:
        self.closed += 1


LONG_AGO = datetime(2020, 1, 1, tzinfo=timezone.utc)


def interface(
    name: str,
    vpc: str,
    addresses: Sequence[str],
    instance: Optional[str] = None,
    since: datetime = LONG_AGO,
    device: int = 0,
    ipv6: Sequence[str] = (),
) -> Dict[str, Any]:
    """An entry of DescribeNetworkInterfaces, whose first address is its primary
    one. One attached to no instance is a load balancer's, a NAT gateway's or a
    managed service's."""
    held: Dict[str, Any] = {
        "NetworkInterfaceId": name,
        "VpcId": vpc,
        "PrivateIpAddresses": [
            {"PrivateIpAddress": address, "Primary": number == 0}
            for number, address in enumerate(addresses)
        ],
        "Ipv6Addresses": [{"Ipv6Address": address} for address in ipv6],
        "Attachment": {"Status": "attached", "AttachTime": since, "DeviceIndex": device},
    }
    if instance is not None:
        held["Attachment"]["InstanceId"] = instance
    return held


class Ec2:
    """DescribeNetworkInterfaces, a page for each list given."""

    def __init__(self, *pages: Union[Sequence[Dict[str, Any]], Exception]) -> None:
        self.pages = pages
        self.asked: List[Tuple[str, Dict[str, Any]]] = []
        self.closed = 0

    def get_paginator(self, name: str) -> "Ec2":
        self.asked.append((name, {}))
        return self

    def paginate(self, **asked: Any) -> Iterator[Dict[str, Any]]:
        self.asked[-1] = (self.asked[-1][0], asked)
        for page in self.pages:
            if isinstance(page, Exception):
                raise page
            yield {"NetworkInterfaces": list(page)}

    def close(self) -> None:
        self.closed += 1


def said(value: object) -> str:
    """Everything a set of fields holds, as text."""
    return json.dumps(value, sort_keys=True)
