"""What OCI's resource search leaves out of the network, read from the
Networking and DNS APIs (ADR 0060).

The search returns no additional field of a local peering gateway or a remote
peering connection, and no scope of a DNS zone, so a peering between two VCNs
and a zone's visibility cannot be read from it. For each of those three types
the tenancy holds, this module lists the type in each compartment that holds
one, with the read-only ``List`` operation of its API, and hands back the few
fields the network model reads, named as the search would name them. A
peering's advertised ranges and every other field are left where they are.

Every listing is bounded. One that is refused, fails or is cut at a bound is
said to be so and fails nothing: what it would have said stays ``Not
reported``. Nothing is written to OCI and no secret is read. A group that may
``inspect all-resources`` in the tenancy may make the three listings.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Sequence, Tuple, cast

from ardoq_sync.utils.security import sanitize_for_log

MAX_COMPARTMENTS = 50
MAX_PAGES = 20
PAGE_SIZE = 100

SERVICE_NETWORKING = "core"
SERVICE_DNS = "dns"
SERVICES: Tuple[str, ...] = (SERVICE_NETWORKING, SERVICE_DNS)

_PEERING_FIELDS: Mapping[str, str] = {
    "peerId": "peer_id",
    "peeringStatus": "peering_status",
    "isCrossTenancyPeering": "is_cross_tenancy_peering",
}


@dataclass(frozen=True)
class Listing:
    """One type read from its API: the search type it completes, the client and
    the operation that lists it, what it is called when it is not read, the
    fields kept (as the search names them, by the SDK attribute that holds
    each) and the arguments of each call a compartment needs."""

    kind: str
    service: str
    operation: str
    label: str
    fields: Mapping[str, str]
    calls: Tuple[Mapping[str, str], ...] = field(default=({},))


LISTINGS: Tuple[Listing, ...] = (
    Listing(
        "localpeeringgateway",
        SERVICE_NETWORKING,
        "list_local_peering_gateways",
        "details of local peering gateways",
        {"vcnId": "vcn_id", **_PEERING_FIELDS},
    ),
    Listing(
        "remotepeeringconnection",
        SERVICE_NETWORKING,
        "list_remote_peering_connections",
        "details of remote peering connections",
        {"drgId": "drg_id", **_PEERING_FIELDS},
    ),
    Listing(
        "customerdnszone",
        SERVICE_DNS,
        "list_zones",
        "scope of DNS zones",
        {"scope": "scope"},
        # A listing answers for one scope, and for the global one unless told.
        ({"scope": "GLOBAL"}, {"scope": "PRIVATE"}),
    ),
)
API_KINDS: Tuple[str, ...] = tuple(listing.kind for listing in LISTINGS)


@dataclass
class Gaps:
    """What was not read, and what was cut at a bound."""

    unread: List[str]
    truncated: List[str]


def _reason(error: BaseException) -> str:
    """An SDK error by its status and code, never its message."""
    status: object = getattr(error, "status", None)
    code: object = getattr(error, "code", None)
    if isinstance(status, int) and isinstance(code, str):
        return f"{status} {code}"
    return type(error).__name__


def _items(data: object) -> List[object]:
    return list(cast(List[object], data)) if isinstance(data, list) else []


def _kept(item: object, fields: Mapping[str, str]) -> Dict[str, Any]:
    kept: Dict[str, Any] = {}
    for name, attribute in fields.items():
        value: object = getattr(item, attribute, None)
        if isinstance(value, (str, bool)):
            kept[name] = value
    return kept


class NetworkingReader:
    """Reads the listings through ``clients``, a service of ``SERVICES`` to its
    SDK client, and logs through the connector's logger."""

    def __init__(self, clients: Mapping[str, Any], log: logging.Logger) -> None:
        self._clients = clients
        self._log = log

    def read(
        self, compartments: Mapping[str, Sequence[str]]
    ) -> Tuple[Dict[str, Dict[str, Any]], Gaps]:
        """OCID to kept fields for every resource of each listed type, read in
        the compartments ``compartments`` gives its kind, and what was not read."""
        found: Dict[str, Dict[str, Any]] = {}
        gaps = Gaps([], [])
        for listing in LISTINGS:
            places = sorted(set(compartments.get(listing.kind, ())))
            if not places:
                continue
            client = self._clients.get(listing.service)
            if client is None:
                gaps.unread.append(listing.label)
                continue
            if len(places) > MAX_COMPARTMENTS:
                places = places[:MAX_COMPARTMENTS]
                gaps.truncated.append(listing.label)
            try:
                cut = self._list(client, listing, places, found)
            except Exception as e:
                self._log.warning(
                    "Network model: OCI %s are not reported: %s",
                    listing.label,
                    sanitize_for_log(_reason(e)),
                )
                gaps.unread.append(listing.label)
                continue
            if cut and listing.label not in gaps.truncated:
                gaps.truncated.append(listing.label)
        for label in gaps.truncated:
            self._log.warning("Network model: OCI %s were truncated at a bound.", label)
        return found, gaps

    def _list(
        self,
        client: Any,
        listing: Listing,
        places: Sequence[str],
        found: Dict[str, Dict[str, Any]],
    ) -> bool:
        """Adds what one listing returns to ``found``; whether a compartment held
        more pages than are read."""
        operation = getattr(client, listing.operation)
        cut = False
        for place in places:
            for arguments in listing.calls:
                page: object = None
                for _ in range(MAX_PAGES):
                    paging = {"page": page} if isinstance(page, str) and page else {}
                    response = operation(place, limit=PAGE_SIZE, **arguments, **paging)
                    for item in _items(getattr(response, "data", None)):
                        identifier: object = getattr(item, "id", None)
                        if isinstance(identifier, str) and identifier:
                            found[identifier] = _kept(item, listing.fields)
                    more = getattr(response, "has_next_page", False) is True
                    page = getattr(response, "next_page", None) if more else None
                    if not page:
                        break
                else:
                    cut = True
        return cut
