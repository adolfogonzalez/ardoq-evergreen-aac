"""Invented records of a small estate with flows of every grade (ADR 0074).

Three applications the CMDB holds: Payments, Orders and Ledger. Payments
receives data from Orders and depends on Ledger, as the CMDB records; a machine
of Payments was seen to call a machine of Orders, a CMDB server by its address,
two addresses nothing holds, and a name server; an identity may reach an API.
The records are the nodes a source hands the run, built by hand so that each
test says what it adds.
"""

from typing import Any, Dict, List, Optional, Sequence

from ardoq_sync import azure_migrate_fields as names
from ardoq_sync.data_flows.rules import (
    ACCESS_GRANTS_FIELD,
    CMDB_ADDRESS_FIELD,
    CMDB_CANONICAL_ADDRESS_FIELD,
    CMDB_FLOWS_FIELD,
    DECLARED_CONNECTIONS_FIELD,
    DECLARED_FLOWS_FIELD,
    FEEDS,
    FLOW_RELATIONSHIPS_FIELD,
    STATE_FOUND,
    STATE_NONE_FOUND,
)
from ardoq_sync.models import ResourceNode
from ardoq_sync.utils.ip_addresses import canonical_ip

PAYMENTS, ORDERS, LEDGER = "APM00771", "APM00772", "APM00773"
GATEWAY_ADDRESS = "203.0.113.7"
UNKNOWN_ADDRESS = "198.51.100.10"
NAME_SERVER_ADDRESS = "198.51.100.9"
SHARED_ADDRESS = "192.0.2.50"
BUSINESS_APPLICATION: Dict[str, Any] = {"csdm_class": "Business Application"}


def snow(
    sys_id: str, kind: str, name: str = "", canonical: bool = True, **extra: Any
) -> ResourceNode:
    """A ServiceNow record as the connector stages it: with its address in the
    one writing addresses are compared in, unless ``canonical`` is false, as a
    record staged by an earlier release is."""
    address = canonical_ip(extra.get(CMDB_ADDRESS_FIELD))
    if canonical and address:
        extra[CMDB_CANONICAL_ADDRESS_FIELD] = address
    return ResourceNode(
        id=f"servicenow-{sys_id}",
        name=name or f"ServiceNow {sys_id}",
        depth=2,
        source="ServiceNow",
        parent_id="servicenow-group",
        resource_type=kind,
        extra_fields=dict(extra),
    )


def application(sys_id: str, key: str, name: str = "", **extra: Any) -> ResourceNode:
    return snow(
        sys_id, "BusinessApplication", name, dog_tag_apm=key, **BUSINESS_APPLICATION, **extra
    )


def machine(record: str, name: str, **extra: Any) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source="VMware",
        resource_type="VMwareVirtualMachine",
        extra_fields=dict(extra),
    )


def call(
    address: str,
    ports: str,
    record: Optional[str] = None,
    name: Optional[str] = None,
    observations: int = 1,
) -> Dict[str, Any]:
    """One dependency of a machine, as the VMware source keeps it."""
    return {
        "destination_record_id": record,
        "destination_name": name,
        # The reader keeps an address in its canonical writing.
        "destination_address": canonical_ip(address) or address,
        "destination_ports": ports,
        "source_processes": "w3wp.exe",
        "destination_processes": "sqlservr.exe" if record else None,
        "observations": observations,
    }


def analysed(calls: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The fields of a machine the dependency analysis reported on."""
    return {
        names.DEPENDENCY_STATUS_FIELD: names.DEPENDENCIES_REPORTED,
        names.DEPENDENCIES_FIELD: list(calls),
    }


def not_analysed() -> Dict[str, Any]:
    return {names.DEPENDENCY_STATUS_FIELD: names.NOT_REPORTED}


def flows_read(found: bool) -> Dict[str, Any]:
    """What a ServiceNow record says when the CMDB's flow types were read."""
    return {CMDB_FLOWS_FIELD: STATE_FOUND if found else STATE_NONE_FOUND}


def cmdb() -> List[ResourceNode]:
    return [
        application(
            "pay",
            PAYMENTS,
            "Payments",
            cmdb_relationships=[
                ["servicenow-ord", "RECEIVES_DATA_FROM"],
                ["servicenow-led", "DEPENDS_ON"],
            ],
            **flows_read(True),
        ),
        application("ord", ORDERS, "Orders", **flows_read(False)),
        application("led", LEDGER, "Ledger", **flows_read(False)),
        snow("gw", "cmdb_ci_server", "edge-gateway", ip_address=GATEWAY_ADDRESS),
        # Two records hold one address: it names neither.
        snow("lb1", "cmdb_ci_server", "balancer-1", ip_address=SHARED_ADDRESS),
        snow("lb2", "cmdb_ci_server", "balancer-2", ip_address=SHARED_ADDRESS),
    ]


def machines() -> List[ResourceNode]:
    return [
        machine(
            "vm-web",
            "pay-web-01",
            dog_tag_apm=PAYMENTS,
            **analysed(
                [
                    call("10.0.0.9", "1433", "vm-ord", "ord-db-01", observations=3),
                    call(GATEWAY_ADDRESS, "443"),
                    call(SHARED_ADDRESS, "8443"),
                    call(UNKNOWN_ADDRESS, "8443", observations=2),
                    call(NAME_SERVER_ADDRESS, "53", observations=5),
                ]
            ),
        ),
        machine("vm-ord", "ord-db-01", dog_tag_apm=ORDERS, **not_analysed()),
    ]


def identities() -> List[ResourceNode]:
    """An application registration of Payments that is granted an API of
    Ledger: a permission."""
    api = ResourceNode(
        id="entra-api",
        name="Ledger API",
        depth=2,
        source="EntraID",
        resource_type="EntraApi",
        extra_fields={"dog_tag_apm": LEDGER},
    )
    client = ResourceNode(
        id="entra-client",
        name="payments-client",
        depth=2,
        source="EntraID",
        resource_type="EntraApplication",
        # The grant the source read, beside the connection Ardoq is sent.
        extra_fields={"dog_tag_apm": PAYMENTS, ACCESS_GRANTS_FIELD: [api.id]},
        connections=[api.id],
    )
    return [client, api]


def schema(record: str, name: str, feeds: Sequence[str] = (), **extra: Any) -> ResourceNode:
    """A lakehouse schema, connected to those its tables feed."""
    fields: Dict[str, Any] = dict(extra)
    if feeds:
        fields[FLOW_RELATIONSHIPS_FIELD] = [[target, FEEDS] for target in feeds]
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source="Databricks",
        resource_type="DatabricksSchema",
        extra_fields=fields,
        connections=list(feeds),
    )


def element(
    record: str,
    name: str,
    kind: str = "Service",
    level: str = "Container",
    parent: Optional[str] = None,
    relationships: Sequence[Sequence[str]] = (),
    flows: Sequence[Dict[str, str]] = (),
    **extra: Any,
) -> ResourceNode:
    """An architecture element, with the flows declared on its relationships."""
    fields: Dict[str, Any] = dict(extra)
    if flows:
        fields[DECLARED_FLOWS_FIELD] = [dict(flow) for flow in flows]
    return ResourceNode(
        id=record,
        name=name,
        depth=2 if parent else 1,
        source="ArchitectureAsCode",
        parent_id=parent,
        resource_type=kind,
        c4_level=level,
        extra_fields=fields,
        relationships=[(target, kind_of) for target, kind_of in relationships],
    )


DESIGNED_PROTOCOL = "Connect Direct"


def designed() -> List[ResourceNode]:
    """Two elements of a design and the flow a file declares between them, on a
    relationship of a type the rules grade a dependency, with a protocol the
    rules do not list and data that moves both ways."""
    return [
        element(
            "aac-flow-job",
            "Settlement job",
            relationships=[("aac-flow-store", "DEPENDS_ON")],
            flows=[
                {
                    "target": "aac-flow-store",
                    "type": "DEPENDS_ON",
                    "data": "Settlement files",
                    "sensitivity": "CONFIDENTIAL",
                    "style": "file",
                    "protocol": DESIGNED_PROTOCOL,
                    "authentication": "Certificate",
                    "purpose": "Nightly settlement",
                    "direction": "both",
                }
            ],
        ),
        element("aac-flow-store", "Settlement store", kind="Database"),
    ]


def connected() -> List[ResourceNode]:
    """A connection a design declares and none of its flows crosses, and a risk
    tied by a relationship of the same type, which is none (ADR 0083)."""
    declared: Dict[str, Any] = {
        DECLARED_CONNECTIONS_FIELD: [
            {"target": "aac-connect-cache", "type": "Uses", "protocol": "tcp"}
        ]
    }
    return [
        element(
            "aac-connect-api",
            "Session API",
            relationships=[("aac-connect-cache", "Uses")],
            **declared,
        ),
        element("aac-connect-cache", "Session cache"),
        element("aac-connect-risk", "R-77", "Risk", relationships=[("aac-connect-api", "Uses")]),
    ]


def estate() -> Dict[str, List[object]]:
    """The whole estate, by source."""
    return {
        "ServiceNow": [*cmdb()],
        "VMware": [*machines()],
        "EntraID": [*identities()],
    }
