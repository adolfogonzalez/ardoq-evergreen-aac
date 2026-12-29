"""The flow logs of Google Cloud and Oracle Cloud as their query services answer
them (ADR 0087).

BigQuery answers a query with a schema and rows of cells, and the Logging
Search API of Oracle Cloud with a list of results. Each fake works the totals
out of raw flow log records by the rule its query states, in the writing the
service was seen to use, and keeps what it was asked. Every address is of a
private or a documentation range, and every project and OCID is made up.
"""

from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

import requests
from _connection_logs import LONG_AGO, calls, private
from _testsupport import FakeResponse

from ardoq_sync.connectors.oci_connections import SEARCHES

PROJECT = "payments-test"
PUBLIC_PORTS = 1024


@dataclass(frozen=True)
class VpcFlow:
    """One record of VPC Flow Logs, as old as ``age`` hours. ``source`` and
    ``target`` are ``project/zone/name`` of an instance, or None; ``side`` is the
    end that logged it."""

    source: Optional[str]
    target: Optional[str]
    source_ip: str
    target_ip: str
    source_port: int
    target_port: int
    side: str = "SRC"
    protocol: Optional[int] = 6
    disposition: Optional[str] = None
    serverless: bool = False
    age: float = 23.5

    @property
    def reply(self) -> "VpcFlow":
        """The flow the other way, as the same end logs it."""
        return replace(
            self,
            source=self.target,
            target=self.source,
            source_ip=self.target_ip,
            target_ip=self.source_ip,
            source_port=self.target_port,
            target_port=self.source_port,
            side="DEST" if self.side == "SRC" else "SRC",
        )

    @property
    def far(self) -> "VpcFlow":
        """The same flow as the other end logs it."""
        return replace(self, side="DEST" if self.side == "SRC" else "SRC")


VPC_COLUMNS = (
    "logged_by",
    "kind",
    "side",
    "caller_instance",
    "caller",
    "called_instance",
    "called",
    "service_port",
    "transport",
)


def _vpc_kind(flow: VpcFlow, logged_by: Optional[str]) -> str:
    if flow.serverless:
        return "aside"
    if logged_by is None:
        return "unnamed"
    if flow.disposition == "DROPPED" or flow.protocol not in (6, 17):
        return "aside"
    if calls(flow.source_port, flow.target_port):
        kept = flow.target_port < PUBLIC_PORTS or flow.target or private(flow.target_ip)
        return "call" if kept else "undecided"
    return "reply" if calls(flow.target_port, flow.source_port) else "undecided"


def vpc_totals(*flows: VpcFlow) -> List[Dict[str, str]]:
    """The answer of the flow log query to a dataset of ``flows``."""
    held: Dict[Tuple[str, ...], List[Tuple[int, int]]] = defaultdict(list)
    for flow in flows:
        logged_by = flow.source if flow.side == "SRC" else flow.target
        kind = _vpc_kind(flow, logged_by)
        if kind == "aside" and logged_by is None:
            continue
        call, transport = kind == "call", str(flow.protocol)
        ends = (
            (flow.source or "", flow.source_ip if private(flow.source_ip) else "")
            + (flow.target or "", flow.target_ip, str(flow.target_port), transport)
            if call
            else ("", "", "", "")
            + ((str(flow.source_port), transport) if kind == "reply" else ("0", "0"))
        )
        key = (logged_by or "", kind, flow.side, *ends)
        held[key].append((flow.source_port if call else 0, int(flow.age)))
    ordered = sorted(held.items(), key=lambda item: -len(item[1]))
    return [
        {
            **dict(zip(VPC_COLUMNS, key, strict=True)),
            "observations": str(len(seen)),
            "lowest": str(min(port for port, _ in seen)),
            "highest": str(max(port for port, _ in seen)),
            "hours": str(max(age for _, age in seen)),
        }
        for key, seen in ordered
    ]


def bigquery_answer(rows: Sequence[Mapping[str, Any]], **more: Any) -> Dict[str, Any]:
    """The answer of ``jobs.query`` that holds ``rows``."""
    names = list(dict.fromkeys(name for row in rows for name in row))
    return {
        "jobComplete": True,
        "schema": {"fields": [{"name": name, "type": "STRING"} for name in names]},
        "rows": [{"f": [{"v": row.get(name)} for name in names]} for row in rows],
        **more,
    }


def bigquery_refusal(status: int, reason: str = "") -> requests.HTTPError:
    """A refusal, whose text the platform repeats nowhere."""
    text = "SECRET TEXT OF THE SERVICE"
    body = {"error": {"message": text, "errors": [{"reason": reason, "message": text}]}}
    return requests.HTTPError(text, response=FakeResponse(status, body))


class BigQuery(requests.Session):
    """``jobs.query`` and ``jobs.cancel``: the answer of each dataset, or a
    failure."""

    def __init__(self, answers: Mapping[str, Union[Dict[str, Any], Exception]]) -> None:
        super().__init__()
        self.answers = dict(answers)
        self.urls: List[str] = []
        self.bodies: List[Dict[str, Any]] = []
        self.sent: List[Dict[str, Any]] = []
        self.cancelled: List[Tuple[str, Any]] = []
        self.closed = 0

    def post(self, url: Any, data: Any = None, json: Any = None, **kwargs: Any) -> FakeResponse:
        if str(url).endswith("/cancel"):
            self.cancelled.append((str(url), kwargs.get("params")))
            return FakeResponse(payload={})
        self.urls.append(str(url))
        self.bodies.append(json)
        self.sent.append(kwargs)
        answer = self.answers[json["defaultDataset"]["datasetId"]]
        if isinstance(answer, requests.HTTPError):
            assert answer.response is not None
            return FakeResponse(answer.response.status_code, None, raise_for_status=answer)
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(payload=answer)

    def close(self) -> None:
        self.closed += 1


class GoogleCredential:
    """A service account, whose token is as wide as the scope asked for."""

    def __init__(self, failure: Optional[Exception] = None) -> None:
        self.scopes: List[str] = []
        self.signed_in = 0
        self.token = ""
        self._failure = failure

    def with_scopes(self, scopes: Sequence[str]) -> "GoogleCredential":
        self.scopes.extend(scopes)
        return self

    def refresh(self, request: object) -> None:
        if self._failure is not None:
            raise self._failure
        self.signed_in += 1
        self.token = "tok"  # noqa: S105 - made up


class ServiceError(Exception):
    """An error as the OCI SDK raises one."""

    def __init__(self, status: int, code: str = "Refused") -> None:
        super().__init__("SECRET TEXT OF THE SERVICE")
        self.status, self.code = status, code


@dataclass(frozen=True)
class VcnFlow:
    """One record of a VCN flow log, as old as ``age`` hours."""

    vnic: str
    source: str = ""
    target: str = ""
    source_port: int = 0
    target_port: int = 0
    protocol: int = 6
    action: str = "ACCEPT"
    status: str = "OK"
    age: float = 23.5

    @property
    def reply(self) -> "VcnFlow":
        """The flow the other way, as the same interface logs it."""
        return replace(
            self,
            source=self.target,
            target=self.source,
            source_port=self.target_port,
            target_port=self.source_port,
        )


_VNIC, _STATUS, _PROTOCOL = "oracle.vnicocid", "data.status", "data.protocol"
_SOURCE, _TARGET = "data.sourceAddress", "data.destinationAddress"
_SOURCE_PORT, _TARGET_PORT = "data.sourcePort", "data.destinationPort"


def _search_of(flow: VcnFlow) -> Tuple[int, Dict[str, Any]]:
    """Which of the searches counts a record, and what it is counted by."""
    vnic = {_VNIC: flow.vnic}
    if flow.status != "OK" or flow.action != "ACCEPT" or flow.protocol not in (6, 17):
        return 4, {**vnic, _STATUS: flow.status}
    transport = {_PROTOCOL: flow.protocol}
    if calls(flow.source_port, flow.target_port) and (
        flow.target_port < PUBLIC_PORTS or private(flow.target)
    ):
        called = {**vnic, _TARGET: flow.target, _TARGET_PORT: flow.target_port, **transport}
        return (0, {**called, _SOURCE: flow.source}) if private(flow.source) else (1, called)
    if calls(flow.target_port, flow.source_port):
        return 2, {**vnic, _SOURCE_PORT: flow.source_port, **transport}
    return 3, vnic


def vcn_totals(search: int, flows: Sequence[VcnFlow], now: float) -> List[Dict[str, Any]]:
    """The answer of one of the searches to a log of ``flows``."""
    held: Dict[Tuple[Tuple[str, Any], ...], List[VcnFlow]] = defaultdict(list)
    for flow in flows:
        place, by = _search_of(flow)
        if place == search:
            held[tuple(by.items())].append(flow)
    rows: List[Dict[str, Any]] = []
    for key, seen in sorted(held.items(), key=lambda item: -len(item[1])):
        oldest = int((now - max(flow.age for flow in seen) * 3600) * 1000)
        row: Dict[str, Any] = {**dict(key), "seen": len(seen), "first": oldest}
        if search < 2:
            ports = [flow.source_port for flow in seen]
            row.update(lowest=min(ports), highest=max(ports))
        rows.append(row)
    return rows


Log = Union[Sequence[VcnFlow], Exception]


class LogSearch:
    """The Logging Search API: by log its records, or the failure to search it.
    It answers as many totals as it is asked for and says nothing of the rest."""

    def __init__(self, logs: Mapping[str, Log], now: float) -> None:
        self.logs, self.now = dict(logs), now
        self.asked: List[Tuple[Any, int]] = []
        self.next_page: Optional[str] = None

    def search_logs(self, details: Any, limit: int) -> SimpleNamespace:
        self.asked.append((details, limit))
        _, named, search = details.search_query.split('"')
        held = self.logs[named]
        if isinstance(held, Exception):
            raise held
        place = [text for _, text in SEARCHES].index(search.strip())
        rows = vcn_totals(place, held, self.now)[:limit]
        return SimpleNamespace(
            data=SimpleNamespace(results=[SimpleNamespace(data=row) for row in rows]),
            next_page=self.next_page,
        )


def attachment(
    vnic: str, instance: str, since: datetime = LONG_AGO, state: str = "ATTACHED"
) -> SimpleNamespace:
    """An entry of ListVnicAttachments."""
    return SimpleNamespace(
        vnic_id=vnic, instance_id=instance, time_created=since, lifecycle_state=state
    )


def subnet(name: str, vcn: str, ipv6: bool = False) -> SimpleNamespace:
    """An entry of ListSubnets."""
    blocks = ["2001:db8::/64"] if ipv6 else []
    return SimpleNamespace(id=name, vcn_id=vcn, ipv6_cidr_block=None, ipv6_cidr_blocks=blocks)


def private_ip(address: str, vnic: Optional[str], primary: bool = True) -> SimpleNamespace:
    """An entry of ListPrivateIps. One of no VNIC is a service's."""
    return SimpleNamespace(id=f"ip-{address}", ip_address=address, vnic_id=vnic, is_primary=primary)


def ipv6(address: str, vnic: Optional[str]) -> SimpleNamespace:
    """An entry of ListIpv6s, which says nothing of a primary address."""
    return SimpleNamespace(id=f"ip-{address}", ip_address=address, vnic_id=vnic)


class Listings:
    """The Compute and Virtual Network APIs: each listing by what it is asked
    of, ``page`` entries at a time, or the failure to list."""

    def __init__(
        self, held: Mapping[Tuple[str, str], Union[Sequence[Any], Exception]], page: int = 500
    ) -> None:
        self.held, self.page = dict(held), page
        self.asked: List[Tuple[str, str]] = []

    def _list(self, kind: str, of: str, asked: Mapping[str, Any]) -> SimpleNamespace:
        self.asked.append((kind, of))
        listed = self.held.get((kind, of), ())
        if isinstance(listed, Exception):
            raise listed
        start = int(asked.get("page", "0"))
        end = start + min(self.page, asked["limit"])
        more = str(end) if end < len(listed) else None
        return SimpleNamespace(data=list(listed[start:end]), next_page=more)

    def list_vnic_attachments(self, compartment_id: str, **asked: Any) -> SimpleNamespace:
        return self._list("attachments", compartment_id, asked)

    def list_subnets(self, compartment_id: str, **asked: Any) -> SimpleNamespace:
        return self._list("subnets", compartment_id, asked)

    def list_private_ips(self, subnet_id: str, **asked: Any) -> SimpleNamespace:
        return self._list("addresses", subnet_id, asked)

    def list_ipv6s(self, subnet_id: str, **asked: Any) -> SimpleNamespace:
        return self._list("ipv6", subnet_id, asked)


def asked_window(details: Any) -> Tuple[float, float]:
    """The bounds of a search, in seconds of the epoch."""
    start, end = details.time_start, details.time_end
    assert start.tzinfo is timezone.utc and end.tzinfo is timezone.utc
    return start.timestamp(), end.timestamp()
