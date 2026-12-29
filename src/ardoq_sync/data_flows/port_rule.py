"""Which end of a flow log record called, where its ports can say (ADR 0080).

A flow log says of a flow neither who opened it nor what it was for, and every
call has a record of its answer the other way. The readers of AWS, Google Cloud
and Oracle Cloud decide it by the same rule, each in the query it sends and,
for what only a set of totals can show, here:

- from a port of ``FIRST_CLIENT_PORT`` or above to one below it is a call, and
  so is one from any caller's port to one below ``FIRST_OLD_CLIENT_PORT``. The
  flow the other way is its reply. Everything else is undecided;
- a call from a port that ``_fixed`` shows to be a service's, or between two
  addresses that ``_crowded`` shows to be one end's answers, is undecided too;
- a reply is explained by a call that the same interface logged to its port.

What is undecided is counted and never shown as a connection.
"""

from dataclasses import dataclass
from typing import Dict, List, Sequence, Set, Tuple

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
# The kinds a call between two workloads leaves in a log that holds it.
ACCEPTED = frozenset({CALL, REPLY, UNDECIDED})


@dataclass(frozen=True)
class Total:
    """One total of an interface's log. ``caller`` is empty where the query left
    the address out, because it may be a person's; ``lowest`` and ``highest``
    are the ports the calls were made from. Ports are in one writing each."""

    kind: str
    caller: str = ""
    called: str = ""
    port: str = ""
    transport: str = ""
    lowest: str = ""
    highest: str = ""


def decided(totals: Sequence[Total]) -> Tuple[List[int], bool]:
    """The calls among ``totals``, all of one interface, by their place, and
    whether something of the rest does not say which end called."""
    calls = [place for place, total in enumerate(totals) if total.kind == CALL]
    fixed = _fixed([totals[place] for place in calls])
    crowded = _crowded([totals[place] for place in calls])
    stand = [
        place
        for place in calls
        if not _callers(totals[place]) <= fixed and _pair(totals[place]) not in crowded
    ]
    answered = {_service(totals[place]) for place in stand}
    undecided = len(stand) < len(calls) or any(
        total.kind == UNDECIDED or (total.kind == REPLY and _service(total) not in answered)
        for total in totals
    )
    return stand, undecided


def _service(total: Total) -> Tuple[str, str]:
    return total.port, total.transport


def _pair(total: Total) -> Tuple[str, str]:
    return total.caller, total.called


def _callers(total: Total) -> Set[Tuple[str, str, str]]:
    """The lowest and the highest port a call was made from, each with who made
    it and the transport."""
    return {(total.caller, total.transport, port) for port in (total.lowest, total.highest)}


def _fixed(calls: Sequence[Total]) -> Set[Tuple[str, str, str]]:
    """The ports that are a service's and no caller's: one address used the port,
    and no other, towards two ports or more. A service above
    ``FIRST_CLIENT_PORT`` answers callers below it so, a load balancer's many
    among them, and its answers read as calls."""
    towards: Dict[Tuple[str, str, str], Set[str]] = {}
    for call in calls:
        callers = _callers(call)
        if len(callers) == 1 and call.caller:
            towards.setdefault(callers.pop(), set()).add(call.port)
    return {port for port, services in towards.items() if len(services) > 1}


def _crowded(calls: Sequence[Total]) -> Set[Tuple[str, str]]:
    """The pairs of addresses with more ports called than services: two services
    above ``FIRST_CLIENT_PORT`` that answer one address share no port that
    ``_fixed`` could tell, and answer it on every port it called from. The
    callers from outside are many and no pair."""
    towards: Dict[Tuple[str, str], Set[str]] = {}
    for call in calls:
        if call.caller:
            towards.setdefault(_pair(call), set()).add(call.port)
    return {pair for pair, ports in towards.items() if len(ports) > MAX_PORTS_OF_A_PAIR}
