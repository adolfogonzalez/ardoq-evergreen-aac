"""What the flow logs of network interfaces show of the instances that hold
them, for the clouds whose records name an interface and no instance (ADR 0080,
ADR 0087).

AWS and Oracle Cloud write a record for the interface that saw a flow, with an
address at each end. Their readers ask for totals and hand them here as one
kind of row, with the interfaces the cloud lists now:

- a call is taken from the interface of the instance that made it. The same
  call seen on the interface of a gateway, or at the other end, is none again;
- an address is an instance's only where the interface holds it for good and
  was attached before the window began, in the same network. Any other address
  an interface of the region holds is kept as one that ties to nothing;
- an instance is shown by the accepted traffic of its own interfaces alone.

A row names its interface (``interfaceId``), what it is a total of (``kind``),
for a call its two addresses (``caller``, ``called``), the port of the service
(``servicePort``), the number of the protocol (``transport``), how often it was
seen (``observations``), how many hours ago first (``hours``) and the ports it
was called from (``lowest``, ``highest``). Every value is text.
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.data_flows.observed import (
    REASON_PAIRS_CUT,
    Destination,
    ObservedReading,
    count_of,
    hours_of,
    port_of,
)
from ardoq_sync.data_flows.port_rule import ACCEPTED, Total, decided
from ardoq_sync.utils.ip_addresses import canonical_ip

# What a total is of, beside the kinds of the port rule.
SKIPPED, IDLE, ASIDE = "skipped", "idle", "aside"
# In place of the address of a caller no private range holds.
OUTSIDE, IPV6 = "outside", "ipv6"
_TRANSPORTS = {"6": "TCP", "17": "UDP"}

REASON_NO_ACCEPTED = "the log holds no accepted traffic of it"
REASON_UNDECIDED = "some of its traffic does not say which end called"
REASON_SKIPPED = "the flow log skipped some of its records"
REASON_IPV6 = "its calls over IPv6 are not read"
REASON_PUBLIC_RANGE = "its calls from an address outside the private ranges are not read"
REASON_OTHER_ADDRESS = "some of its traffic is of addresses it does not hold now"
REASON_ATTACHED = "a network interface was attached to it within the window"
REASON_NOT_LOGGED = "one of its network interfaces has no record in the logs"

Row = Mapping[str, str]


@dataclass(frozen=True)
class Interface:
    """A network interface as its cloud lists it now: its network, its addresses
    and the instance it is attached to, if it is one's. ``own`` says that it was that
    instance's through the whole window, and ``fixed`` which of its addresses
    were: a secondary address can be moved to another interface at any time."""

    network: str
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
            (interface.network, address): interface.instance
            for interface in self._held.values()
            for address in interface.fixed
        }

    def get(self, interface_id: str) -> Optional[Interface]:
        return self._held.get(interface_id)

    def instance_at(self, network: str, address: str) -> str:
        """The instance that held ``address`` in ``network`` through the window."""
        return self._fixed.get((network, address), "")

    def hold(self, address: str) -> bool:
        """Whether an interface of the region, in any network, holds ``address``."""
        return address in self._addresses

    def of_instances(self) -> Iterable[Tuple[str, str]]:
        """Each interface of an instance, with the instance."""
        return ((name, held.instance) for name, held in self._held.items() if held.instance)


def note(
    rows: Sequence[Row],
    interfaces: Interfaces,
    instances: Mapping[str, str],
    reading: ObservedReading,
) -> None:
    """Tells ``reading`` the totals of all the logs, an interface at a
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
    accepted = [hours_of(row.get("hours")) for row in rows if row.get("kind") in ACCEPTED]
    if accepted or REASON_PAIRS_CUT in reading.gaps:
        # Refused traffic, or none, does not say how long the accepted is logged.
        reading.shown(record, max(accepted, default=0))
    else:
        reading.limited(record, REASON_NO_ACCEPTED)
    calls, undecided = decided([_total(row) for row in rows])
    for place in calls:
        _note_call(rows[place], record, interface, interfaces, instances, reading)
    if undecided:
        reading.limited(record, REASON_UNDECIDED)
    if any(row.get("kind") == SKIPPED for row in rows):
        reading.limited(record, REASON_SKIPPED)


def _total(row: Row) -> Total:
    caller = row.get("caller", "")
    return Total(
        kind=row.get("kind", ""),
        caller="" if caller in (OUTSIDE, IPV6) else caller,
        called=row.get("called", ""),
        port=row.get("servicePort", ""),
        transport=row.get("transport", ""),
        lowest=row.get("lowest", ""),
        highest=row.get("highest", ""),
    )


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
            reading.mentioned(instances.get(interfaces.instance_at(interface.network, caller), ""))
        return
    if caller not in interface.addresses or not called:
        reasons = {OUTSIDE: REASON_PUBLIC_RANGE, IPV6: REASON_IPV6}
        reading.limited(record, reasons.get(who, REASON_OTHER_ADDRESS))
        return
    target = instances.get(interfaces.instance_at(interface.network, called), "")
    reading.called(
        record,
        Destination(target, called, unsettled=not target and interfaces.hold(called)),
        port_of(row.get("servicePort")),
        _TRANSPORTS.get(row.get("transport", ""), ""),
        count_of(row.get("observations")),
        hours_of(row.get("hours")),
    )
