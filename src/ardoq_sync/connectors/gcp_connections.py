"""The connections of Compute Engine instances, from the VPC Flow Logs the
organisation already keeps in a log bucket of Cloud Logging (ADR 0087).

A log bucket that is upgraded to Observability Analytics and linked to a
BigQuery dataset answers SQL. Each dataset named is asked once for totals by
the instance that logged a flow, the end called and the port, over a bounded
window. The dataset is a field of the request and never written into the query.

A flow log record names the instance at each end by project, zone and name,
which is its resource name, and says which end logged it (``reporter``). It does
not say which end opened the connection, so ``data_flows.port_rule`` decides
that as it does for AWS:

- a call is taken from the record of the instance that made it alone. The same
  call logged at the other end shows that end its service, and no connection;
- a public address is kept only where it was called on a port no caller uses:
  it may be a person's otherwise;
- an address no instance is named for, and an interface of the project holds, is
  kept as one that ties to nothing;
- traffic a firewall dropped is no connection and shows no instance.

A record without the instance that logged it was written with its metadata left
out. It can be tied to nothing, and every instance is then said to be read in
part or not at all. Nothing here turns a log on.
"""

import ipaddress
import logging
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Sequence, Set, Union

from ardoq_sync.data_flows.log_names import Dataset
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
from ardoq_sync.data_flows.port_rule import (
    ACCEPTED,
    CALL,
    FIRST_CLIENT_PORT,
    FIRST_OLD_CLIENT_PORT,
    FIRST_PORT_OF_ANY_CALLER,
    REPLY,
    UNDECIDED,
    Total,
    decided,
)
from ardoq_sync.utils.bigquery import (
    ANSWER_SECONDS,
    CONNECT_TIMEOUT,
    BigQueryClient,
    BigQueryError,
    QueryTimedOut,
    SignInFailed,
)
from ardoq_sync.utils.ip_addresses import canonical_ip
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import (
    RETRY_AFTER_MAX_SECONDS,
    PostRetry,
    create_session_with_retries,
    sanitize_for_log,
)

INSTANCE_TYPE = "compute.googleapis.com/instance"
# What the service may spend on the query of one dataset, in seconds.
QUERY_SECONDS = 120
QUERY_RETRIES = 1

# What a total is of, beside the kinds of the port rule.
UNNAMED, ASIDE = "unnamed", "aside"
OUTBOUND, INBOUND = "SRC", "DEST"
_LOGS = '"compute.googleapis.com/vpc_flows", "networkmanagement.googleapis.com/vpc_flows"'


def _instance(end: str) -> str:
    """The resource path of the instance at one end, or NULL."""
    held = f"json_payload.{end}_instance"
    return (
        f'CONCAT(JSON_VALUE({held}.project_id), "/", JSON_VALUE({held}.zone), "/", '
        f"JSON_VALUE({held}.vm_name))"
    )


def _private(address: str) -> str:
    """Whether an address is in a private or shared range, never NULL."""
    number = f"NET.IPV4_TO_INT64(NET.SAFE_IP_FROM_STRING({address}))"
    blocks = " OR ".join(
        f"{number} BETWEEN {low} AND {high}"
        for low, high in (
            (0x0A000000, 0x0AFFFFFF),  # 10.0.0.0/8
            (0xAC100000, 0xAC1FFFFF),  # 172.16.0.0/12
            (0xC0A80000, 0xC0A8FFFF),  # 192.168.0.0/16
            (0x64400000, 0x647FFFFF),  # 100.64.0.0/10
        )
    )
    return f"IFNULL(IF(STRPOS({address}, ':') > 0, FALSE, {blocks}), FALSE)"


FLOWS_QUERY = f"""WITH flows AS (
  SELECT
    timestamp,
    JSON_VALUE(json_payload.reporter) AS side,
    JSON_VALUE(json_payload.disposition) AS disposition,
    {_instance("src")} AS src,
    {_instance("dest")} AS dest,
    JSON_VALUE(json_payload.connection.src_ip) AS src_ip,
    JSON_VALUE(json_payload.connection.dest_ip) AS dest_ip,
    SAFE_CAST(JSON_VALUE(json_payload.connection.src_port) AS INT64) AS src_port,
    SAFE_CAST(JSON_VALUE(json_payload.connection.dest_port) AS INT64) AS dest_port,
    SAFE_CAST(JSON_VALUE(json_payload.connection.protocol) AS INT64) AS protocol,
    JSON_QUERY(json_payload, "$.src_serverless_details") IS NOT NULL AS src_serverless,
    JSON_QUERY(json_payload, "$.dest_serverless_details") IS NOT NULL AS dest_serverless
  FROM `_AllLogs`
  WHERE log_id IN ({_LOGS})
    AND timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL @hours HOUR)
    AND JSON_VALUE(json_payload.reporter) IN ("{OUTBOUND}", "{INBOUND}")
), told AS (
  SELECT *,
    IF(side = "{OUTBOUND}", src, dest) AS logged_by,
    CASE
      WHEN IF(side = "{OUTBOUND}", src_serverless, dest_serverless) THEN "{ASIDE}"
      WHEN IF(side = "{OUTBOUND}", src, dest) IS NULL THEN "{UNNAMED}"
      WHEN disposition = "DROPPED" OR IFNULL(protocol, 0) NOT IN (6, 17) THEN "{ASIDE}"
      WHEN (src_port >= {FIRST_CLIENT_PORT} AND dest_port < {FIRST_CLIENT_PORT})
        OR (src_port >= {FIRST_PORT_OF_ANY_CALLER} AND dest_port < {FIRST_OLD_CLIENT_PORT})
        THEN "{CALL}"
      WHEN (src_port < {FIRST_CLIENT_PORT} AND dest_port >= {FIRST_CLIENT_PORT})
        OR (src_port < {FIRST_OLD_CLIENT_PORT} AND dest_port >= {FIRST_PORT_OF_ANY_CALLER})
        THEN "{REPLY}"
      ELSE "{UNDECIDED}"
    END AS ports_say
  FROM flows
), kinds AS (
  SELECT *,
    IF(ports_say = "{CALL}" AND dest_port >= {FIRST_PORT_OF_ANY_CALLER}
        AND dest IS NULL AND NOT {_private("dest_ip")}, "{UNDECIDED}", ports_say) AS kind
  FROM told
)
SELECT
  IFNULL(logged_by, "") AS logged_by, kind, side,
  IF(kind = "{CALL}", IFNULL(src, ""), "") AS caller_instance,
  IF(kind = "{CALL}" AND {_private("src_ip")}, src_ip, "") AS caller,
  IF(kind = "{CALL}", IFNULL(dest, ""), "") AS called_instance,
  IF(kind = "{CALL}", dest_ip, "") AS called,
  CASE kind WHEN "{CALL}" THEN dest_port WHEN "{REPLY}" THEN src_port ELSE 0 END AS service_port,
  IF(kind IN ("{CALL}", "{REPLY}"), protocol, 0) AS transport,
  COUNT(*) AS observations,
  MIN(IF(kind = "{CALL}", src_port, 0)) AS lowest,
  MAX(IF(kind = "{CALL}", src_port, 0)) AS highest,
  TIMESTAMP_DIFF(CURRENT_TIMESTAMP(), MIN(timestamp), HOUR) AS hours
FROM kinds
WHERE NOT (kind = "{ASIDE}" AND logged_by IS NULL)
GROUP BY logged_by, kind, side, caller_instance, caller, called_instance, called,
  service_port, transport
ORDER BY observations DESC
LIMIT {MAX_PAIRS + 1}"""  # noqa: S608 - constants of this module alone

_TRANSPORTS = {"6": "TCP", "17": "UDP"}

REASON_NOTHING = "a dataset holds no VPC flow log record of an instance for the window"
REASON_NO_ACCEPTED = "the log holds no accepted traffic of it"
REASON_UNDECIDED = "some of its traffic does not say which end called"
REASON_UNNAMED = "some flow log records leave out the instance that logged them"
REASON_SEVERAL = "it is not known to have one network interface alone and the log is of a subnet"
REASON_TOO_LONG = "no answer came for a dataset in the time a query has"
REASON_SIGN_IN = "the platform could not sign in to BigQuery"
REASON_NO_ANSWER = "BigQuery gave no answer for a dataset"
REASON_DENIED = "permission to query a dataset is refused"
REASON_REFUSED = "BigQuery refused the query of a dataset"
_REASONS: Mapping[str, str] = {
    "400": "a dataset holds no flow log or refused the query",
    "401": REASON_DENIED,
    # A quota that is used up and an interface that is not enabled are refused so too.
    "403": REASON_REFUSED,
    "404": "a dataset was not found",
}
# The code of a query that would scan more than it may.
_TOO_MUCH = "bytesBilledLimitExceeded"
# The code of a query the reader has no grant for.
_DENIED = "accessDenied"
REASON_TOO_MUCH = "the window of a dataset holds more than a query may scan"

Row = Mapping[str, str]
_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def instance_path(full_name: object) -> str:
    """``project/zone/name`` of an instance by its full resource name, in lower
    case, as the query gives it; nothing for a name of any other form."""
    parts = full_name.lower().split("/") if isinstance(full_name, str) else []
    if len(parts) != 9 or (parts[3], parts[5], parts[7]) != ("projects", "zones", "instances"):
        return ""
    return f"{parts[4]}/{parts[6]}/{parts[8]}"


def interfaces_of(document: Mapping[str, Any]) -> List[List[str]]:
    """The addresses and alias ranges of each network interface that an
    instance's own document lists."""
    listed: object = document.get("networkInterfaces")
    found: List[List[str]] = []
    for interface in listed if is_json_array(listed) else ():
        held = interface if is_json_object(interface) else {}
        ranges: object = held.get("aliasIpRanges")
        values: List[object] = [held.get("networkIP"), held.get("ipv6Address")]
        for alias in ranges if is_json_array(ranges) else ():
            values.append(alias.get("ipCidrRange") if is_json_object(alias) else None)
        found.append([value for value in values if isinstance(value, str)])
    return found


class HeldAddresses:
    """The addresses the interfaces of a project hold, ranges among them."""

    def __init__(self, held: Iterable[str]) -> None:
        self._networks: Set[_Network] = set()
        for text in held:
            try:
                self._networks.add(ipaddress.ip_network(text, strict=False))
            except ValueError:
                continue
        # An address is looked up once a length of prefix, not once a range.
        self._lengths = {(network.version, network.prefixlen) for network in self._networks}

    def hold(self, address: str) -> bool:
        """Whether ``address``, in its canonical writing, is one of them."""
        try:
            version = ipaddress.ip_address(address).version
        except ValueError:
            return False
        return any(
            ipaddress.ip_network(f"{address}/{length}", strict=False) in self._networks
            for of, length in self._lengths
            if of == version
        )


def reason_of(error: BigQueryError) -> str:
    """Why a dataset was not read, in the platform's own words."""
    if isinstance(error, QueryTimedOut):
        return REASON_TOO_LONG
    if error.reason == _TOO_MUCH:
        return REASON_TOO_MUCH
    if isinstance(error, SignInFailed):
        return REASON_SIGN_IN
    if error.reason == _DENIED:
        return REASON_DENIED
    return _REASONS.get(error.status, REASON_NO_ANSWER)


def wait_of(left: float) -> int:
    """The seconds the service may spend on a query, so that the query, its
    repeat and what goes with them end inside the ``left`` seconds of the
    reading; below 1 where they could not."""
    each = (left - RETRY_AFTER_MAX_SECONDS) / (QUERY_RETRIES + 1)
    return min(QUERY_SECONDS, int(each) - CONNECT_TIMEOUT - ANSWER_SECONDS)


class GcpConnectionReader:
    """Reads what the named datasets show of the instances of a project."""

    def __init__(
        self,
        client: BigQueryClient,
        datasets: Sequence[Dataset],
        window_hours: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._client = client
        self._datasets = tuple(datasets)
        self._hours = window_hours
        self._clock = clock
        self._log = logging.getLogger(f"{__name__}.GcpConnectionReader")

    @classmethod
    def create(
        cls, project: str, credentials: Any, datasets: Sequence[Dataset], window_hours: int
    ) -> "GcpConnectionReader":
        session = create_session_with_retries(
            retries=QUERY_RETRIES, post_retry=PostRetry.IDEMPOTENT
        )
        return cls(BigQueryClient(project, credentials, session), datasets, window_hours)

    def close(self) -> None:
        self._client.close()

    def fields(
        self, instances: Mapping[str, str], interfaces: Mapping[str, Sequence[Sequence[str]]]
    ) -> Dict[str, Dict[str, Any]]:
        """The fields of each instance, by record ID; ``instances`` gives the
        record ID by ``instance_path`` and ``interfaces`` what ``interfaces_of``
        found of it. Nothing is asked for none."""
        if not instances:
            return {}
        reading = ObservedReading(self._hours)
        budget = ReadingTime(self._clock)
        # An instance may be logged in several datasets, so all are read before
        # any instance is judged.
        held: Dict[str, List[Row]] = {}
        for dataset in self._datasets if self._signed_in(reading) else ():
            for row in self._read(dataset, reading, budget):
                held.setdefault(row.get("logged_by", "").lower(), []).append(row)
        addresses = HeldAddresses(
            address for found in interfaces.values() for one in found for address in one
        )
        for path, rows in held.items():
            _note_instance(rows, instances.get(path, ""), instances, addresses, reading)
            if len(interfaces.get(path, ())) != 1:
                # A log is of a subnet, and no record names the interfaces it leaves
                # out. Of an instance no log holds, this would say it was read.
                reading.limited(instances.get(path, ""), REASON_SEVERAL)
        self._log.info(
            "Read the observed connections of %d Compute Engine instances; %d part(s) of the "
            "logs not read.",
            len(instances),
            len(reading.gaps),
        )
        return {record: reading.fields_of(record) for record in instances.values()}

    def _signed_in(self, reading: ObservedReading) -> bool:
        """Signs in once for every dataset, inside the time of the reading."""
        try:
            self._client.sign_in()
        except BigQueryError as error:
            reason = reason_of(error)
            self._log.warning("Observed connections: %s", reason)
            reading.missing(reason)
            return False
        return True

    def _read(
        self, dataset: Dataset, reading: ObservedReading, budget: ReadingTime
    ) -> Sequence[Row]:
        """The totals of one dataset, at most ``MAX_PAIRS``. What is missing is
        told to ``reading``."""
        wait = wait_of(budget.left())
        if wait < 1:
            reading.missing(REASON_NO_TIME)
            return ()
        try:
            answer = self._client.query(
                FLOWS_QUERY, dataset, {"hours": self._hours}, MAX_PAIRS + 1, wait
            )
        except BigQueryError as error:
            reason = reason_of(error)
            self._log.warning(
                "Observed connections: %s: %s", reason, sanitize_for_log(type(error).__name__)
            )
            reading.missing(reason)
            return ()
        named = [row for row in answer.rows if row.get("kind") != UNNAMED]
        if len(named) < len(answer.rows):
            reading.missing(REASON_UNNAMED)
        elif not named:
            reading.missing(REASON_NOTHING)
        if answer.more or len(answer.rows) > MAX_PAIRS:
            reading.missing(REASON_PAIRS_CUT)
        return named[:MAX_PAIRS]


def _note_instance(
    rows: Sequence[Row],
    record: str,
    instances: Mapping[str, str],
    addresses: HeldAddresses,
    reading: ObservedReading,
) -> None:
    """Tells ``reading`` what one instance logged. One the estate does not hold
    says nothing here, not even of those it called."""
    if not record:
        return
    accepted = [hours_of(row.get("hours")) for row in rows if row.get("kind") in ACCEPTED]
    if accepted or REASON_PAIRS_CUT in reading.gaps:
        reading.shown(record, max(accepted, default=0))
    else:
        reading.limited(record, REASON_NO_ACCEPTED)
    calls, undecided = decided([_total(row) for row in rows])
    for place in calls:
        row = rows[place]
        if row.get("side") != OUTBOUND:
            reading.mentioned(instances.get(row.get("caller_instance", "").lower(), ""))
            continue
        path = row.get("called_instance", "").lower()
        target, called = instances.get(path, ""), canonical_ip(row.get("called"))
        reading.called(
            record,
            Destination(
                target,
                called,
                unsettled=not target and (bool(path) or addresses.hold(called)),
            ),
            port_of(row.get("service_port")),
            _TRANSPORTS.get(row.get("transport", ""), ""),
            count_of(row.get("observations")),
            hours_of(row.get("hours")),
        )
    if undecided:
        reading.limited(record, REASON_UNDECIDED)


def _total(row: Row) -> Total:
    return Total(
        kind=row.get("kind", ""),
        # An address outside the private ranges is left out: the instance says who.
        caller=row.get("caller", "") or row.get("caller_instance", ""),
        called=row.get("called", ""),
        port=row.get("service_port", ""),
        transport=row.get("transport", ""),
        lowest=row.get("lowest", ""),
        highest=row.get("highest", ""),
    )
