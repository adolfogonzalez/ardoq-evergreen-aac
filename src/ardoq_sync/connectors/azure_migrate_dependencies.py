"""Dependencies between the servers of a VMware estate, as Azure Migrate's
agentless dependency analysis recorded them (ADR 0064).

Azure Migrate serves them to no reader. It offers one action on a site,
``exportDependencies``, which writes the connections of a window of at most 30
days to a file and answers with an address to fetch it from. This module calls
that action, which is the one thing the engine's Azure identity is asked to do
on Azure Migrate that is not a read, and it does so only behind a flag of its
own.

One run asks for at most one export of each site and waits a bounded time for
it. The file's address carries its own signature: it is fetched over HTTPS,
from Azure Blob Storage only, without the identity's token, without
following a redirect and up to a bounded size, and it is never logged or kept.
The file is read as untrusted text: every name, address, port and process is
checked or bounded before it is counted.

Nothing here raises. An export that is refused, fails, does not finish or
cannot be read leaves its site not read, which is not the same as a site whose
servers have no dependencies. A row that cannot be read is left out and
counted, and what is read of its file is then not the whole of it; what a
site's file says that cannot be drawn leaves that site not read.

A reference from one server to another that a later export no longer lists is
removed (sync/tree_references.py), but only on the word of a run that read
every export whole. A run is not whole when an export was not read, a row was
left out, a server calls more servers than are drawn, or a row names a server
by a name or an address two servers share; and the calls of a server whose
analysis is off, or that Azure Migrate did not discover, are shown as last
read, since the export then records nothing of whether they have ended. So
are the calls to a server of the tree that no export can name, one Azure
Migrate does not discover or lists as deleted: a row calling it names only an
address. A row of one site's export may name a server another site
discovered.
"""

import csv
import io
import ipaddress
import json
import logging
import re
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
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
from urllib.parse import urlsplit

import requests

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.connectors.azure_migrate_reader import is_said, words_of
from ardoq_sync.models import CarriedFacet, FacetJoiner, ResourceNode
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.utils.bounded_lists import ended, left_out, without_more
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import sanitize_for_log, send_repeated, validate_url

logger = logging.getLogger(__name__)

ARM_BASE_URL = "https://management.azure.com"
API_VERSION = "2023-06-06"
# The one permission this reading needs beyond reading.
EXPORT_ACTION = "Microsoft.OffAzure/vmwareSites/exportDependencies/action"
# Azure Migrate keeps dependency data for export for 30 days.
WINDOW_DAYS = 30
MAX_SITES = 20
MAX_WAIT_SECONDS = 180
MIN_POLL_SECONDS = 2
MAX_POLL_SECONDS = 30
DEFAULT_POLL_SECONDS = 5
HTTP_TIMEOUT = 60
DOWNLOAD_TIMEOUT = 120
MAX_EXPORT_BYTES = 64 * 1024 * 1024
MAX_CSV_BYTES = 256 * 1024 * 1024
MAX_ROWS = 2_000_000
MAX_FLOWS = 200_000
# Of one line of the file: its characters and its cells. The file has ten
# columns; a line beyond either is no row of it, and the file is not read.
MAX_LINE_CHARS = 16_384
MAX_CELLS = 64
# Of one pair of servers: the ports and the process names kept.
MAX_PER_FLOW = 20
# Of one machine: the machines and addresses listed, and the references drawn.
MAX_LISTED = 20
MAX_PORTS_LISTED = 30
MAX_TARGETS = 200
MAX_NAME = 200
MAX_PROCESS = 80
MAX_LIST_TEXT = 500
NO_PORT = "port not reported"

# Each Azure environment by Resource Manager's host, with the suffix of a blob
# endpoint there, as Microsoft documents them: global Azure, Azure Government
# and Azure operated by 21Vianet. The file of an export is fetched only from
# the environment the export was asked of.
AZURE_ENVIRONMENTS: Mapping[str, str] = {
    "management.azure.com": "blob.core.windows.net",
    "management.usgovcloudapi.net": "blob.core.usgovcloudapi.net",
    "management.chinacloudapi.cn": "blob.core.chinacloudapi.cn",
}
_ACCOUNT = r"[a-z0-9]{3,24}"
_SUBSCRIPTION = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_SITE_ID = re.compile(
    r"^/subscriptions/[0-9a-f-]{36}/resourcegroups/[-\w()][-\w.()]{0,89}"
    r"/providers/microsoft\.offazure/vmwaresites/[-\w][-\w.]{0,259}$",
    re.ASCII | re.IGNORECASE,
)
_OPERATION_ID = re.compile(
    r"^/subscriptions/[0-9a-f-]{36}/resourcegroups/[-\w()][-\w.()]{0,89}"
    r"/providers/microsoft\.offazure/vmwaresites/[-\w][-\w.]{0,259}"
    r"/operationsstatus/[-\w][-\w.]{0,259}$",
    re.ASCII | re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
# Matched whole, with ``fullmatch``, as every pattern here is.
_PORT = re.compile(r"\d{1,5}", re.ASCII)
_FAILED_STATES = frozenset({"failed", "canceled", "cancelled"})

# The columns of the exported file, as Microsoft documents them, lower-cased.
SOURCE_NAME = "source server name"
SOURCE_ADDRESS = "source ip"
SOURCE_PROCESS = "source process"
DESTINATION_NAME = "destination server name"
DESTINATION_ADDRESS = "destination ip"
DESTINATION_PROCESS = "destination process"
DESTINATION_PORT = "destination port"
REQUIRED_COLUMNS = (SOURCE_NAME, DESTINATION_NAME, DESTINATION_ADDRESS, DESTINATION_PORT)

# Source name, source address, destination name, destination address.
Pair = Tuple[str, str, str, str]
TokenProvider = Callable[[], str]


@dataclass
class Flow:
    """What was observed between one pair of servers."""

    ports: Set[str] = field(default_factory=set[str])
    source_processes: Set[str] = field(default_factory=set[str])
    destination_processes: Set[str] = field(default_factory=set[str])
    observations: int = 0

    def add(self, other: "Flow") -> None:
        """Adds what ``other`` observed, all of it or, should it raise, none."""
        ports = _kept(self.ports, other.ports)
        sources = _kept(self.source_processes, other.source_processes)
        destinations = _kept(self.destination_processes, other.destination_processes)
        self.ports, self.source_processes, self.destination_processes = (
            ports,
            sources,
            destinations,
        )
        self.observations += other.observations


@dataclass
class SiteDependencies:
    """The dependencies of one site, each pair of servers once."""

    flows: Dict[Pair, Flow] = field(default_factory=dict[Pair, Flow])
    # The rows that could not be read and were left out.
    skipped: int = 0
    # The processes named too long to keep without cutting inside a word.
    refused: int = 0


class _NotRead(Exception):
    """Why a site's dependencies were not read, in words safe to log."""


def _order(value: str) -> Tuple[int, int, str]:
    """Ports by number, then names by their letters. A name is one of a
    process, which may be anything: ``isdigit()`` alone accepts digits ``int()``
    cannot read, such as a superscript two."""
    return (0, int(value), "") if value.isascii() and value.isdigit() else (1, 0, value)


def _kept(kept: Set[str], more: Set[str]) -> Set[str]:
    """``kept`` with ``more``: the lowest ``MAX_PER_FLOW`` of all that was seen,
    so what is kept of a pair does not depend on the order of the file's rows."""
    seen = kept | more
    return seen if len(seen) <= MAX_PER_FLOW else set(sorted(seen, key=_order)[:MAX_PER_FLOW])


def _clean(value: object, limit: int) -> str:
    """``value`` as one bounded line of text from the file, or nothing."""
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub(" ", value).strip()[:limit]


def _address(value: object) -> str:
    """``value`` as an IP address in its canonical writing, or nothing."""
    text = _clean(value, 64)
    try:
        return str(ipaddress.ip_address(text)) if text else ""
    except ValueError:
        return ""


def _port(value: object) -> str:
    text = _clean(value, 8)
    # As a number written one way: "0443" and "443" are one port.
    return str(int(text)) if _PORT.fullmatch(text) and 0 < int(text) <= 65535 else ""


def _csv_text(content: bytes) -> io.TextIOBase:
    """The exported file as text. The portal hands the file out zipped, so a
    ZIP archive is opened and its one CSV read, up to a bounded size."""
    if not content.startswith(b"PK"):
        # Decoded as it is read, a line at a time: never a second copy of the
        # whole file as text, which holds four bytes for each character.
        return io.TextIOWrapper(
            io.BytesIO(content), encoding="utf-8-sig", errors="replace", newline=""
        )
    archive = zipfile.ZipFile(io.BytesIO(content))
    members = sorted(
        (m for m in archive.infolist() if m.filename.lower().endswith(".csv")),
        key=lambda member: member.filename,
    )
    if len(members) != 1:
        raise _NotRead("the exported archive does not hold one CSV file")
    if members[0].file_size > MAX_CSV_BYTES:
        raise _NotRead(f"the exported file is larger than {MAX_CSV_BYTES} bytes")
    # A member yields no more bytes than the size it declares.
    return io.TextIOWrapper(
        archive.open(members[0]), encoding="utf-8-sig", errors="replace", newline=""
    )


def _lines(text: io.TextIOBase) -> Iterator[str]:
    """The file's lines, none longer than ``MAX_LINE_CHARS``: a longer one is
    never held whole, and would be split into a cell for each comma."""
    while True:
        line = text.readline(MAX_LINE_CHARS + 1)
        if not line:
            return
        if len(line) > MAX_LINE_CHARS:
            raise _NotRead(
                f"the exported file holds a line of more than {MAX_LINE_CHARS} characters"
            )
        yield line


def _rows(text: io.TextIOBase) -> Iterator[Mapping[str, str]]:
    reader = csv.reader(_lines(text))
    no_header: List[str] = []
    first = next(reader, no_header)
    header = [_clean(cell, 64).lower() for cell in first]
    if any(column not in header for column in REQUIRED_COLUMNS):
        raise _NotRead("the exported file does not hold the documented columns")
    for count, cells in enumerate(reader):
        if count >= MAX_ROWS:
            raise _NotRead(f"the exported file holds more than {MAX_ROWS} rows")
        if len(cells) > MAX_CELLS:
            raise _NotRead(f"the exported file holds a row of more than {MAX_CELLS} cells")
        yield dict(zip(header, cells, strict=False))


def parse_export(content: bytes) -> SiteDependencies:
    """The exported file as one flow for each pair of servers. Raises ``_NotRead``
    when it is not the documented file or is beyond a bound: part of a site's
    dependencies is not its dependencies."""
    found = SiteDependencies()
    try:
        for row in _rows(_csv_text(content)):
            try:
                _count_row(found, row)
            except (ValueError, TypeError, ArithmeticError, LookupError):
                # One row that cannot be read is not the file: it is left out
                # and counted, and the read is then not the whole of the file.
                found.skipped += 1
    except (csv.Error, zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError) as e:
        raise _NotRead(f"the exported file could not be read ({type(e).__name__})") from e
    return found


def _count_row(found: SiteDependencies, row: Mapping[str, str]) -> None:
    """Adds one row of the file to the flow of its pair of servers."""
    port = _port(row.get(DESTINATION_PORT))
    pair: Pair = (
        _clean(row.get(SOURCE_NAME), MAX_NAME).lower(),
        _address(row.get(SOURCE_ADDRESS)),
        _clean(row.get(DESTINATION_NAME), MAX_NAME).lower(),
        _address(row.get(DESTINATION_ADDRESS)),
    )
    if not (pair[0] or pair[1]) or not (pair[2] or pair[3]):
        return
    # Cut between words, if at all: a process may name a host.
    source, destination = (
        words_of(row.get(column), MAX_PROCESS) for column in (SOURCE_PROCESS, DESTINATION_PROCESS)
    )
    found.refused += sum(
        1
        for column, kept in ((SOURCE_PROCESS, source), (DESTINATION_PROCESS, destination))
        if not kept and is_said(row.get(column))
    )
    seen = Flow(
        {port} if port else set(),
        {source} if source else set(),
        {destination} if destination else set(),
        1,
    )
    flow = found.flows.get(pair)
    if flow is None:
        if len(found.flows) >= MAX_FLOWS:
            raise _NotRead(f"the exported file holds more than {MAX_FLOWS} pairs")
        flow = Flow()
        flow.add(seen)
        found.flows[pair] = flow
    else:
        flow.add(seen)


class DependencyExporter:
    """Asks Azure Migrate for the dependencies of a site and reads the file it
    writes. ``arm`` carries the identity's token to Resource Manager; ``storage``
    is a session of its own, so the token never goes to the file's host."""

    def __init__(
        self,
        arm: requests.Session,
        storage: requests.Session,
        token: TokenProvider,
        subscription_id: str,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
        now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        arm_base_url: str = ARM_BASE_URL,
    ) -> None:
        if not _SUBSCRIPTION.fullmatch(subscription_id.lower()):
            raise ValueError("AZURE_MIGRATE_SUBSCRIPTION_ID is not a subscription ID.")
        scheme, _, host = arm_base_url.partition("://")
        suffix = AZURE_ENVIRONMENTS.get(host) if scheme == "https" else None
        if suffix is None:
            raise ValueError("Resource Manager's address is that of no known Azure environment.")
        self._arm_base = arm_base_url
        # A storage account's blob endpoint in that environment, and no other's.
        self._storage_host = re.compile(rf"{_ACCOUNT}\.{re.escape(suffix)}")
        self._log = logging.getLogger(f"{__name__}.DependencyExporter")
        self._arm = arm
        self._storage = storage
        self._token = token
        self._subscription = f"/subscriptions/{subscription_id.lower()}/"
        self._sleep = sleep or time.sleep
        self._clock = clock or time.monotonic
        self._now = now
        self._asked = 0
        self._refused = False

    def close(self) -> None:
        self._storage.close()

    def export(self, site_id: str) -> Optional[SiteDependencies]:
        """The dependencies of the site, or None when they were not read. Asks
        once for a site, never again in a run once the identity was refused, and
        for at most ``MAX_SITES`` sites."""
        if self._refused:
            return None
        if self._asked >= MAX_SITES:
            self._log.warning(
                "Azure Migrate dependencies were asked of %d sites; the rest are not read.",
                MAX_SITES,
            )
            return None
        self._asked += 1
        try:
            found = parse_export(self._download(self._exported(site_id)))
            if found.skipped:
                self._log.warning(
                    "%d rows of an Azure Migrate export of dependencies could not be read "
                    "and were left out.",
                    found.skipped,
                )
            return found
        except _NotRead as e:
            self._log.warning("Azure Migrate dependencies were not read: %s.", sanitize_for_log(e))
        except requests.RequestException as e:
            # The exception's text may hold the file's signed address.
            self._log.warning("Azure Migrate dependencies were not read: %s.", type(e).__name__)
        except Exception as e:
            # The identity gave no token, or a session failed in a way of its
            # own: whatever it was, the dependencies never fail the source.
            self._log.warning("Azure Migrate dependencies were not read: %s.", type(e).__name__)
        return None

    # --- Resource Manager --------------------------------------------------

    def _send(
        self, method: str, url: str, with_version: bool, body: Optional[Dict[str, Any]] = None
    ) -> requests.Response:

        def send() -> requests.Response:
            return self._arm.request(
                method,
                url,
                params={"api-version": API_VERSION} if with_version else None,
                json=body,
                headers={"Authorization": f"Bearer {self._token()}"},
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )

        # The request that starts an export is sent once: sent again, it would
        # start another. A read of its status is repeated here and not by
        # urllib3, which names the address, subscription ID and all, in the
        # warning it logs before each retry of its own.
        return send() if method != "GET" else send_repeated(send, sleep=self._sleep)

    def _exported(self, site_id: str) -> str:
        """Starts the export and waits for it; the address of the file."""
        if not _SITE_ID.fullmatch(site_id) or not site_id.lower().startswith(self._subscription):
            raise _NotRead("the site is outside the subscription read")
        end = self._now()
        window = {
            "startTime": (end - timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "endTime": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        response = self._send("POST", f"{self._arm_base}{site_id}/exportDependencies", True, window)
        if response.status_code in (401, 403):
            self._refused = True
            raise _NotRead(
                f"the identity may not call {EXPORT_ACTION} (status {response.status_code})"
            )
        if response.status_code not in (200, 202):
            raise _NotRead(f"the export answered status {response.status_code}")
        payload = self._payload(response)
        status = self._status_url(response, payload)
        result = self._result_url(response)
        deadline = self._clock() + MAX_WAIT_SECONDS
        polled = False
        while True:
            state = _clean(payload.get("status"), 32).lower()
            link = self._link(payload)
            if link and state in ("", "succeeded"):
                return link
            if state in _FAILED_STATES:
                raise _NotRead(f"the export ended as {state}")
            if state == "succeeded" and result is not None:
                # ``Azure-AsyncOperation`` said that the export ended; what it
                # made is read, once, where ``Location`` said it would be.
                response, result = self._send("GET", result, False), None
                if response.status_code != 200:
                    raise _NotRead(f"the export's result answered {response.status_code}")
                payload, polled = self._payload(response), True
                continue
            # A status read that answers 200 without a state is the result.
            if state == "succeeded" or (polled and response.status_code == 200 and not state):
                raise _NotRead("the export named no file")
            if status is None:
                raise _NotRead("the export named no operation to wait for")
            wait = self._retry_after(response)
            if self._clock() + wait > deadline:
                raise _NotRead(f"the export did not finish in {MAX_WAIT_SECONDS} seconds")
            self._sleep(wait)
            response = self._send("GET", status[0], status[1])
            polled = True
            if response.status_code not in (200, 202):
                raise _NotRead(f"the export's status answered {response.status_code}")
            payload = self._payload(response)

    @staticmethod
    def _payload(response: requests.Response) -> Mapping[str, Any]:
        try:
            payload: object = response.json() if response.content else {}
        except ValueError:
            return {}
        return payload if is_json_object(payload) else {}

    def _status_url(
        self, response: requests.Response, payload: Mapping[str, Any]
    ) -> Optional[Tuple[str, bool]]:
        """Where the operation's status is read, and whether the API version is
        to be added. Resource Manager's rule for an operation that goes on
        ("Track asynchronous Azure operations"): ``Azure-AsyncOperation`` when
        the answer has it, ``Location`` only when it has not; each carries its
        own version. Failing both, the ID of the operation in the answer. Each
        must be Resource Manager's, in the subscription read."""
        for header in ("Azure-AsyncOperation", "Location"):
            named = response.headers.get(header)
            if named:
                return self._checked(named), False
        found: object = payload.get("id")
        if isinstance(found, str) and _OPERATION_ID.fullmatch(found):
            if found.lower().startswith(self._subscription):
                return f"{self._arm_base}{found}", True
        return None

    def _result_url(self, response: requests.Response) -> Optional[str]:
        """Where the export's result is read once ``Azure-AsyncOperation`` says
        it ended: the ``Location`` an answer names beside it, or None."""
        location = response.headers.get("Location")
        if not location or not response.headers.get("Azure-AsyncOperation"):
            return None
        return self._checked(location)

    def _checked(self, named: str) -> str:
        """An address an answer named, as it may be read: Resource Manager's own,
        over HTTPS, within the subscription read."""
        try:
            checked = validate_url(named, "Azure Migrate operation")
        except ConfigurationError as e:
            raise _NotRead("the export named an operation that is no address") from e
        if not checked.lower().startswith(f"{self._arm_base}{self._subscription}"):
            raise _NotRead("the export named an operation outside the subscription read")
        return checked

    @staticmethod
    def _retry_after(response: requests.Response) -> int:
        asked = response.headers.get("Retry-After", "")
        # isdigit() alone accepts digits int() cannot read, such as a superscript two.
        plain = asked.isascii() and asked.isdigit()
        seconds = int(asked) if plain else DEFAULT_POLL_SECONDS
        return max(MIN_POLL_SECONDS, min(MAX_POLL_SECONDS, seconds))

    @staticmethod
    def _link(payload: Mapping[str, Any]) -> str:
        """The file's address in an operation's result, which is JSON written
        as text holding ``SASUri``, or nothing."""
        held: object = payload.get("properties")
        result: object = held.get("result") if is_json_object(held) else None
        if isinstance(result, str):
            try:
                result = json.loads(result)
            except ValueError:
                return ""
        for source in (result, payload):
            if is_json_object(source):
                for key, value in source.items():
                    if key.lower() == "sasuri" and isinstance(value, str):
                        return value
        return ""

    # --- The file ------------------------------------------------------------

    def _download(self, link: str) -> bytes:
        try:
            checked = validate_url(link, "Azure Migrate export")
        except ConfigurationError as e:
            raise _NotRead("the export named a file at no valid address") from e
        address = urlsplit(checked)
        host = (address.hostname or "").lower()
        if not self._storage_host.fullmatch(host) or address.port not in (None, 443):
            raise _NotRead("the export named a file outside Azure Blob Storage")
        # No token: the address carries its own signature, and the identity's
        # token is Resource Manager's alone.
        # Repeated here and not by urllib3, which would name the address, with
        # its signature, in the warning it logs before each retry of its own.
        response = send_repeated(
            lambda: self._storage.get(checked, timeout=DOWNLOAD_TIMEOUT, allow_redirects=False),
            sleep=self._sleep,
        )
        if response.status_code != 200:
            raise _NotRead(f"the exported file answered status {response.status_code}")
        content = response.content
        if len(content) > MAX_EXPORT_BYTES:
            raise _NotRead(f"the exported file is larger than {MAX_EXPORT_BYTES} bytes")
        return content


# --- What a machine says of its dependencies --------------------------------


def dependency_facet(
    resource_type: str, node_prefix: str, reference_type: ReferenceType, datacenter_type: str
) -> CarriedFacet:
    """The dependencies of a machine as a part of it that may go unread: the
    run then shows the fields and the references of the last export that was
    read, with its day (sync/carried_facets.py), joined by what this run's
    exports say of it. The references are the machine's relationships of
    ``reference_type`` to other machines; ``datacenter_type`` is the resource
    type of the nodes that tell which datacenter a machine stands in."""
    return CarriedFacet(
        name="dependencies",
        resource_type=resource_type,
        unread_field=names.DEPENDENCIES_UNREAD_FIELD,
        unnamed_field=names.DEPENDENCIES_UNNAMED_FIELD,
        since_field=names.DEPENDENCY_LAST_READ_FIELD,
        fields=tuple(
            name
            for name in (*names.AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES, names.DEPENDENCIES_FIELD)
            # The status is written every run, and the day by the run itself.
            if name not in (names.DEPENDENCY_STATUS_FIELD, names.DEPENDENCY_LAST_READ_FIELD)
        ),
        connection_prefix=node_prefix,
        reference_type=reference_type,
        join=JoinedDependencies(resource_type, reference_type, datacenter_type),
    )


@dataclass(frozen=True)
class JoinedDependencies:
    """How a machine whose own calls this run did not read whole is shown,
    when something was kept of it: what was kept and what this run's exports
    say of it, as one list with each destination once, as the newer read says
    it, and every field recounted from that list. A destination the tree does
    not hold this run is kept and not shown. Its callers are the machines the
    tree draws calling it, and the addresses outside the estate that called it
    are those either read named.

    A machine read whole that kept calls to machines no export could name this
    run shows what it read with those calls as last kept (``_with_kept_calls``)."""

    resource_type: str
    reference_type: ReferenceType
    datacenter_type: str

    def __call__(self, nodes: Sequence[ResourceNode]) -> FacetJoiner:
        tree = {node.id: node for node in nodes}
        callers: Dict[str, Set[str]] = {}
        for node in nodes:
            if node.resource_type != self.resource_type:
                continue
            for peer, kind in node.relationships:
                if kind == self.reference_type and peer != node.id:
                    callers.setdefault(peer, set()).add(node.id)

        def joined(
            node: ResourceNode,
            kept: Mapping[str, Any],
            kept_day: str,
            read: Mapping[str, Any],
            only: Optional[FrozenSet[str]] = None,
        ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
            def datacenter(node_id: str) -> Optional[str]:
                return _datacenter(node_id, tree, self.datacenter_type)

            if only is not None:
                return _with_kept_calls(node.id, kept, kept_day, read, only, tree, datacenter)
            return _joined_fields(
                node.id, kept, read, tree, len(callers.get(node.id, ())), datacenter
            )

        return joined


def _datacenter(
    node_id: str, tree: Mapping[str, ResourceNode], datacenter_type: str
) -> Optional[str]:
    """The node of the datacenter ``node_id`` stands in, found by its parents."""
    seen: Set[str] = set()
    found = tree.get(node_id)
    while found is not None and found.id not in seen:
        if found.resource_type == datacenter_type:
            return found.id
        seen.add(found.id)
        found = tree.get(found.parent_id) if found.parent_id else None
    return None


def _destination(entry: Mapping[str, Any]) -> Optional[Tuple[bool, str]]:
    """Whom one listed dependency calls: a machine of the tree by its record,
    or an address outside it."""
    record: object = entry.get("destination_record_id")
    if isinstance(record, str) and record:
        return True, record
    address: object = entry.get("destination_address")
    if isinstance(address, str) and address:
        return False, address
    return None


def _entries(fields: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    listed: object = fields.get(names.DEPENDENCIES_FIELD)
    return [entry for entry in (listed if is_json_array(listed) else ()) if is_json_object(entry)]


def _split(value: object) -> List[str]:
    """The values one listed dependency joins in one text."""
    return [part for part in value.split(", ") if part] if isinstance(value, str) else []


def _numbers(value: object) -> Set[str]:
    return {part for part in _split(value) if part.isascii() and part.isdigit() and len(part) <= 5}


def _values(text: object) -> Tuple[List[str], int]:
    """The values a text of ``_joined`` names, and how many it stands for."""
    if not isinstance(text, str) or not text:
        return [], 0
    head, count = without_more(text)
    values = _split(head)
    return values, len(values) + (left_out(count.strip()) or 0)


def _joined_fields(
    node_id: str,
    kept: Mapping[str, Any],
    read: Mapping[str, Any],
    tree: Mapping[str, ResourceNode],
    callers: int,
    datacenter: Callable[[str], Optional[str]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The fields to keep and the fields to show of a machine, joined from
    what was kept of it and what this run read of it (``JoinedDependencies``)."""
    by_destination: Dict[Tuple[bool, str], Mapping[str, Any]] = {}
    for entry in (*_entries(kept), *_entries(read)):
        destination = _destination(entry)
        if destination is not None:
            by_destination[destination] = entry
    named, more = _values(kept.get(names.DEPENDENCY_SOURCE_ADDRESSES_FIELD))
    named_now, more_now = _values(read.get(names.DEPENDENCY_SOURCE_ADDRESSES_FIELD))
    callers_outside = sorted({*named, *named_now})
    # A text that left some out says how many: the hidden ones may be any.
    counted = max(more, more_now, len(callers_outside))
    return _recounted(node_id, by_destination, tree, callers, callers_outside, counted, datacenter)


def _with_kept_calls(
    node_id: str,
    kept: Mapping[str, Any],
    kept_day: str,
    read: Mapping[str, Any],
    only: FrozenSet[str],
    tree: Mapping[str, ResourceNode],
    datacenter: Callable[[str], Optional[str]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The fields to keep and the fields to show of a machine read whole this
    run that kept calls to the machines of ``only``, which no export could
    name this run: what it read, with each such call as last kept and the day
    it was last read. Its reference to the machine is kept, so the call is
    counted as one to that machine, never as one to the address outside the
    estate the export took the machine for when it called it there."""
    carried: List[Dict[str, Any]] = []
    for entry in _entries(kept):
        destination = _destination(entry)
        if destination is not None and destination[0] and destination[1] in only:
            day: object = entry.get(names.DEPENDENCY_ROW_LAST_READ)
            carried.append(
                {
                    **entry,
                    names.DEPENDENCY_ROW_LAST_READ: day
                    if isinstance(day, str) and day
                    else kept_day,
                }
            )
    taken = {entry.get("destination_address") for entry in carried} - {None, ""}
    by_destination: Dict[Tuple[bool, str], Mapping[str, Any]] = {}
    for entry in _entries(read):
        destination = _destination(entry)
        if destination is not None and (destination[0] or destination[1] not in taken):
            by_destination[destination] = entry
    for entry in carried:
        by_destination.setdefault((True, entry["destination_record_id"]), entry)
    inbound: object = read.get(names.DEPENDENCY_INBOUND_FIELD)
    callers = inbound if isinstance(inbound, int) and not isinstance(inbound, bool) else 0
    callers_outside, counted = _values(read.get(names.DEPENDENCY_SOURCE_ADDRESSES_FIELD))
    return _recounted(node_id, by_destination, tree, callers, callers_outside, counted, datacenter)


def _recounted(
    node_id: str,
    by_destination: Mapping[Tuple[bool, str], Mapping[str, Any]],
    tree: Mapping[str, ResourceNode],
    callers: int,
    callers_outside: Sequence[str],
    counted: int,
    datacenter: Callable[[str], Optional[str]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The fields to keep and to show of a machine, each recounted from its
    calls by destination: those to machines the tree does not hold are kept
    and not shown. ``callers_outside`` names the addresses outside the estate
    seen calling it, of ``counted`` in all."""
    inside = sorted(
        ((key, entry) for (machine, key), entry in by_destination.items() if machine),
        key=lambda pair: (str(pair[1].get("destination_name") or pair[0]).lower(), pair[0]),
    )
    held = [(key, entry) for key, entry in inside if key in tree]
    outside = sorted(
        ((key, entry) for (machine, key), entry in by_destination.items() if not machine),
        key=lambda pair: pair[0],
    )
    ports: Set[str] = set()
    processes: Set[str] = set()
    for _, entry in (*held, *outside):
        ports |= _numbers(entry.get("destination_ports"))
        processes.update(_split(entry.get("source_processes")))
    listed = [
        f"{entry.get('destination_name') or key}: "
        f"{_joined(_by_number(_numbers(entry.get('destination_ports'))), 10) or NO_PORT}"
        for key, entry in held
    ]
    here = datacenter(node_id)
    shown = [dict(entry) for _, entry in (*held, *outside)]
    show: Dict[str, Any] = {
        names.DEPENDENCY_OUTBOUND_FIELD: len(held),
        names.DEPENDENCY_INBOUND_FIELD: callers,
        names.DEPENDENCY_EXTERNAL_FIELD: len(outside) + counted,
        names.DEPENDENCY_CROSS_DATACENTER_FIELD: sum(
            1
            for key, _ in held
            if here is not None and (there := datacenter(key)) is not None and there != here
        ),
        names.DEPENDENCIES_FIELD: shown[:MAX_TARGETS],
    }
    texts = {
        names.DEPENDENCY_TARGETS_FIELD: _targets_text(listed),
        names.DEPENDENCY_PORTS_FIELD: _joined(_by_number(ports), MAX_PORTS_LISTED),
        names.DEPENDENCY_PROCESSES_FIELD: _joined(sorted(processes), MAX_LISTED),
        names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD: _joined(
            [key for key, _ in outside], MAX_LISTED
        ),
        names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: _joined(
            callers_outside, MAX_LISTED, counted - len(callers_outside)
        ),
    }
    show.update({name: text for name, text in texts.items() if text})
    absent = [dict(entry) for key, entry in inside if key not in tree]
    return {**show, names.DEPENDENCIES_FIELD: (shown + absent)[:MAX_TARGETS]}, show


@dataclass
class DependencyReport:
    """What a run's exports said whole, and what they did not. Only a run that
    read every site's export, and drew every dependency it read, knows which
    references between machines have ended."""

    # Whether dependencies were asked for at all.
    asked: bool = False
    # The node keys of the machines whose site's export was not read.
    unread: Set[str] = field(default_factory=set[str])
    # Whether a machine calls more machines than are drawn from one.
    cut: bool = False
    # Whether a row named a machine by a name or an address two share, and
    # so named neither.
    ambiguous: bool = False
    # The node keys of the machines whose own calls no export records whole:
    # those whose analysis is off, and those Azure Migrate did not discover.
    # Their references are shown as last read, and the run is still whole.
    partial: Set[str] = field(default_factory=set[str])
    # The node keys of the machines of the tree no export can name: those
    # Azure Migrate does not discover, or lists as deleted. A row that calls
    # one names an address outside the estate, so the references to it are
    # kept as last kept, and the run is still whole.
    unnamed: Set[str] = field(default_factory=set[str])

    @property
    def whole(self) -> bool:
        return self.asked and not self.unread and not self.cut and not self.ambiguous


def mark_unread(records: Sequence[Dict[str, Any]]) -> DependencyReport:
    """Says of every machine among ``records`` that its dependencies were not
    read this run, when the discovery itself could not be read."""
    report = DependencyReport(asked=True)
    for record in records:
        if record.get("kind") == "vm":
            record[names.DEPENDENCY_STATUS_FIELD] = names.NOT_REPORTED
            report.unread.add(str(record.get("key") or record.get("id")))
    return report


@dataclass
class _Summary:
    targets: Dict[str, Flow] = field(default_factory=dict[str, Flow])
    # The address each target was called at, for the read model.
    target_addresses: Dict[str, str] = field(default_factory=dict[str, str])
    outside: Dict[str, Flow] = field(default_factory=dict[str, Flow])
    callers: Set[str] = field(default_factory=set[str])
    outside_callers: Set[str] = field(default_factory=set[str])


def _joined(values: Sequence[str], limit: int, hidden: int = 0, separator: str = ", ") -> str:
    """Up to ``limit`` values as one bounded text that says how many it left
    out, ``hidden`` more counted among them. A value that does not fit is
    left out whole, never cut: masking replaces a host name or an address
    only whole."""
    shown = list(values[:limit])
    text = separator.join(shown)
    while shown and len(text) > MAX_LIST_TEXT:
        shown.pop()
        text = separator.join(shown)
    return ended(text, len(values) - len(shown) + hidden)


def _targets_text(listed: Sequence[str]) -> str:
    """The machines a machine calls, each with its ports, as one bounded text:
    a machine that does not fit is left out whole and counted."""
    return _joined(listed, MAX_LISTED, separator="; ")


def _by_number(ports: Set[str]) -> List[str]:
    return sorted(ports, key=int)


class _Index:
    """Machines by the names and addresses the files may know them by. A name
    or an address two machines share names neither."""

    def __init__(self) -> None:
        self._found: Dict[str, Optional[str]] = {}

    def add(self, key: str, aliases: Sequence[str]) -> None:
        for alias in {alias.lower() for alias in aliases if alias}:
            self._found[alias] = key if self._found.get(alias, key) == key else None

    def get(self, alias: str) -> Optional[str]:
        """The one machine known by ``alias``, if one is."""
        return self._found.get(alias) if alias else None

    def shared(self, name: str, address: str) -> bool:
        """Whether the name or the address a row gives is one two machines share."""
        return any(
            alias and alias in self._found and self._found[alias] is None
            for alias in (name, address)
        )


def _properties(resource: Mapping[str, Any]) -> Mapping[str, Any]:
    found: object = resource.get("properties")
    return found if is_json_object(found) else {}


def _aliases(held: Mapping[str, Any]) -> List[str]:
    aliases = [_clean(held.get("displayName"), MAX_NAME), _clean(held.get("vmFqdn"), MAX_NAME)]
    adapters: object = held.get("networkAdapters")
    for adapter in adapters if is_json_array(adapters) else ():
        listed: object = adapter.get("ipAddressList") if is_json_object(adapter) else None
        aliases.extend(_address(address) for address in (listed if is_json_array(listed) else ()))
    return aliases


def _site_of(machine_id: str) -> str:
    return machine_id.split("/machines/", 1)[0]


def _merged(into: Dict[str, _Summary], more: Mapping[str, _Summary]) -> None:
    """Adds what one site's export says of each machine to what the others said:
    a machine two sites discovered is one machine."""
    for key, said in more.items():
        held = into.setdefault(key, _Summary())
        for target, flow in said.targets.items():
            held.targets.setdefault(target, Flow()).add(flow)
        for target, address in said.target_addresses.items():
            held.target_addresses.setdefault(target, address)
        for address, flow in said.outside.items():
            held.outside.setdefault(address, Flow()).add(flow)
        held.callers |= said.callers
        held.outside_callers |= said.outside_callers


def _machine(own: _Index, everywhere: _Index, name: str, address: str) -> Optional[str]:
    """The machine a row of one site's export names: by its name and then by
    its address, each first among the machines that site discovered and then
    among every site's. A row of one site's export may call a machine another
    site discovered; but names and private address ranges repeat across
    sites, and one the export's own site holds once is the machine it saw."""
    for alias in (name, address):
        for index in (own, everywhere):
            found = index.get(alias)
            if found is not None:
                return found
    return None


def _summaries(
    own: _Index, everywhere: _Index, export: SiteDependencies
) -> Tuple[Dict[str, _Summary], int]:
    """What one site's export says of each of its machines, and how many of its
    rows name a machine by a name or an address two machines share and that
    nothing else in the row tells apart. ``own`` holds the machines of the
    export's site, ``everywhere`` those of every site."""
    summaries: Dict[str, _Summary] = {}
    shared = 0
    for (source_name, source_ip, target_name, target_ip), flow in sorted(export.flows.items()):
        source = _machine(own, everywhere, source_name, source_ip)
        target = _machine(own, everywhere, target_name, target_ip)
        if (source is None and everywhere.shared(source_name, source_ip)) or (
            target is None and everywhere.shared(target_name, target_ip)
        ):
            # Which machine the row meant cannot be told; that it was not
            # drawn says nothing of whether the call has ended.
            shared += 1
        if source is not None and target is not None and source != target:
            summary = summaries.setdefault(source, _Summary())
            summary.targets.setdefault(target, Flow()).add(flow)
            summary.target_addresses.setdefault(target, target_ip)
            summaries.setdefault(target, _Summary()).callers.add(source)
        elif source is not None and target is None and target_ip:
            summaries.setdefault(source, _Summary()).outside.setdefault(target_ip, Flow()).add(flow)
        elif source is None and target is not None and source_ip:
            summaries.setdefault(target, _Summary()).outside_callers.add(source_ip)
    return summaries, shared


def stamp_dependencies(
    machines: Sequence[Mapping[str, Any]],
    dependencies: Optional[Mapping[str, Optional[SiteDependencies]]],
    machine_keys: Mapping[str, str],
    records: Mapping[str, Dict[str, Any]],
    node_prefix: str,
) -> DependencyReport:
    """Writes onto each machine's record what the exports say of it: whom it
    calls and who calls it. ``dependencies`` is each site's export by the key of
    the site's ID, None for a site that was not read, and None altogether when
    dependencies were not asked for, which stamps nothing. ``machine_keys`` is
    each machine's node key by the key of its ID; ``records`` each machine's
    record by that node key. Returns which machines' exports were not read and
    whether any machine's dependencies were cut, or named ambiguously, and
    which machines' own calls no export records: no record says so itself, so
    that the raw copy of what was read holds no marker of the run's.

    Never raises: the file is untrusted, and what a site's export says that
    cannot be drawn leaves that site not read, as an export that could not be
    fetched does."""
    report = DependencyReport(asked=dependencies is not None)
    if dependencies is None:
        return report
    # The machines of each site, and of every site.
    by_site: Dict[str, _Index] = {}
    everywhere = _Index()
    enabled: Set[str] = set()
    # A machine two sites discovered stands in both.
    sites_of: Dict[str, Set[str]] = {}
    for machine in machines:
        machine_id = str(machine.get("id") or "").strip().lower()
        key = machine_keys.get(machine_id)
        if key is None or key not in records:
            continue
        held = _properties(machine)
        site = _site_of(machine_id)
        sites_of.setdefault(key, set()).add(site)
        aliases = _aliases(held)
        by_site.setdefault(site, _Index()).add(key, aliases)
        everywhere.add(key, aliases)
        if _clean(held.get("dependencyMapping"), 32).lower() == "enabled":
            enabled.add(key)
    # A machine of the tree that Azure Migrate did not discover, or lists as
    # deleted: nothing recorded its calls, and no row can name it.
    report.unnamed.update(key for key in records if key not in sites_of)
    report.partial.update(report.unnamed)
    summaries: Dict[str, _Summary] = {}
    unread: Set[str] = set()
    shared = 0
    for site in sorted(by_site):
        export = dependencies.get(site)
        if export is None:
            unread.add(site)
            continue
        # A row left out may have been a machine's only call to another.
        report.cut = report.cut or export.skipped > 0
        try:
            found, named_twice = _summaries(by_site[site], everywhere, export)
            _merged(summaries, found)
            shared += named_twice
        except Exception as e:
            unread.add(site)
            logger.warning(
                "The Azure Migrate dependencies of a site could not be drawn and are "
                "taken as not read: %s.",
                type(e).__name__,
            )
    refused = sum(export.refused for export in dependencies.values() if export is not None)
    if refused:
        logger.warning(
            "Azure Migrate: %d process name(s) of the dependency exports were left out whole: "
            "each begins with a word longer than a process name is kept, and no word is cut.",
            refused,
        )
    if shared:
        report.ambiguous = True
        logger.warning(
            "%d row(s) of the Azure Migrate dependency exports name a server by a name or "
            "an address two servers share, and are not drawn; no dependency is removed "
            "this run.",
            shared,
        )
    for key in sorted(sites_of):
        said = summaries.get(key)
        record = records[key]
        not_read = bool(sites_of[key] & unread)
        if not not_read and key not in enabled:
            # Its analysis is off: the export holds only the calls the
            # machines it talks to saw, and says nothing of whether its own
            # have ended.
            report.partial.add(key)
        fields: Optional[Dict[str, Any]] = None
        if not not_read and (said is not None or key in enabled):
            try:
                fields = _fields(said or _Summary(), record, records, node_prefix)
            except Exception as e:
                not_read = True
                logger.warning(
                    "The Azure Migrate dependencies of a machine could not be drawn and "
                    "are taken as not read: %s.",
                    type(e).__name__,
                )
        if fields is None:
            record[names.DEPENDENCY_STATUS_FIELD] = names.NOT_REPORTED
            if not_read:
                # Not read is not gone: the run shows what was last read of it.
                report.unread.add(key)
            continue
        report.cut = report.cut or (said is not None and len(said.targets) > MAX_TARGETS)
        record.update(fields)
    return report


def _fields(
    summary: _Summary,
    record: Mapping[str, Any],
    records: Mapping[str, Mapping[str, Any]],
    node_prefix: str,
) -> Dict[str, Any]:
    def name_of(key: str) -> str:
        return str(records[key].get("name") or key)

    targets = sorted(summary.targets, key=lambda key: (name_of(key).lower(), key))
    ports: Set[str] = set()
    processes: Set[str] = set()
    for flow in (*summary.targets.values(), *summary.outside.values()):
        ports |= flow.ports
        processes |= flow.source_processes
    listed = [
        f"{name_of(key)}: {_joined(_by_number(summary.targets[key].ports), 10) or NO_PORT}"
        for key in targets
    ]
    outside = sorted(summary.outside)
    entries: List[Dict[str, Any]] = [
        _entry(f"{node_prefix}{key}", name_of(key), summary.target_addresses[key], flow)
        for key, flow in ((key, summary.targets[key]) for key in targets)
    ]
    entries += [_entry(None, None, address, summary.outside[address]) for address in outside]
    fields: Dict[str, Any] = {
        names.DEPENDENCY_STATUS_FIELD: names.DEPENDENCIES_REPORTED,
        names.DEPENDENCY_OUTBOUND_FIELD: len(targets),
        names.DEPENDENCY_INBOUND_FIELD: len(summary.callers),
        names.DEPENDENCY_EXTERNAL_FIELD: len(outside) + len(summary.outside_callers),
        names.DEPENDENCY_CROSS_DATACENTER_FIELD: sum(
            1 for key in targets if records[key].get("datacenter") != record.get("datacenter")
        ),
        names.DEPENDENCIES_FIELD: entries[:MAX_TARGETS],
        # The references drawn from this machine, to machines of the tree only.
        "depends_on": targets[:MAX_TARGETS],
    }
    texts = {
        names.DEPENDENCY_TARGETS_FIELD: _targets_text(listed),
        names.DEPENDENCY_PORTS_FIELD: _joined(_by_number(ports), MAX_PORTS_LISTED),
        names.DEPENDENCY_PROCESSES_FIELD: _joined(sorted(processes), MAX_LISTED),
        names.DEPENDENCY_DESTINATION_ADDRESSES_FIELD: _joined(outside, MAX_LISTED),
        names.DEPENDENCY_SOURCE_ADDRESSES_FIELD: _joined(
            sorted(summary.outside_callers), MAX_LISTED
        ),
    }
    fields.update({name: text for name, text in texts.items() if text})
    return fields


def _entry(
    record_id: Optional[str], name: Optional[str], address: str, flow: Flow
) -> Dict[str, Any]:
    """One dependency of a machine as the read model holds it. A destination
    outside the tree has an address and no record."""
    return {
        "destination_record_id": record_id,
        "destination_name": name,
        "destination_address": address or None,
        "destination_ports": ", ".join(_by_number(flow.ports)) or None,
        "source_processes": ", ".join(sorted(flow.source_processes)) or None,
        "destination_processes": ", ".join(sorted(flow.destination_processes)) or None,
        "observations": flow.observations,
    }
