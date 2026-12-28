"""Invented cloud workloads with the connections their logs show (ADR 0080).

Two applications the CMDB holds, Checkout and Stock. An EC2 instance and a
monitored web application of Checkout were seen to call those of Stock, an
address one CMDB record holds, an address and a host nothing is tied to and a
service known by its kind alone. The fields are written by the reading every
cloud's reader fills, so their shape is the shape a source stages.
"""

from typing import Any, Dict, List

from _flow_records import GATEWAY_ADDRESS, application

from ardoq_sync.data_flows.observed import Destination, ObservedReading, not_read
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD
from ardoq_sync.models import ResourceNode

CHECKOUT, STOCK = "APM00781", "APM00782"
CHECKOUT_INSTANCE, STOCK_INSTANCE = "aws-i-checkout", "aws-i-stock"
QUIET_INSTANCE = "aws-i-checkout-batch"
CHECKOUT_WEB, STOCK_API = "azure-ai-checkout", "azure-ai-stock"
STOCK_ADDRESS = "10.20.0.9"
PARTNER_ADDRESS = "203.0.113.40"
PARTNER_HOST = "api.partner.example.com"
STOCK_HOST = "stock.example.com"
KIOSK_WEB, DEPOT = "azure-ai-kiosk", "aws-rds-depot"
STATED_HOST = "depot.c1a2b3.eu-west-1.rds.example.com"
TWICE_STATED_HOST = "shared.example.com"
NO_GROUP = "no flow log group is named for the region"


def instance(record: str, name: str, key: str, fields: Dict[str, Any]) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source="AWS",
        resource_type="AWS-EC2-Instance",
        extra_fields={**({"dog_tag_apm": key} if key else {}), **fields},
    )


def component(record: str, name: str, key: str, fields: Dict[str, Any]) -> ResourceNode:
    return ResourceNode(
        id=record,
        name=name,
        depth=2,
        source="Azure",
        resource_type="microsoft.insights/components",
        extra_fields={**({"dog_tag_apm": key} if key else {}), **fields},
    )


def cmdb() -> List[ResourceNode]:
    return [application("checkout", CHECKOUT, "Checkout"), application("stock", STOCK, "Stock")]


def instances() -> List[ResourceNode]:
    """Two days of flow logs: one instance of Checkout is of a region without.
    Stock reached an address its reader knows a holder of and could not tie, two
    days ago, as the log of another shows: its own holds a day."""
    reading = ObservedReading(48)
    reading.shown(CHECKOUT_INSTANCE, 48)
    reading.shown(STOCK_INSTANCE, 23)
    reading.called(CHECKOUT_INSTANCE, Destination(STOCK_INSTANCE, STOCK_ADDRESS), 5432, "TCP", 9)
    reading.called(CHECKOUT_INSTANCE, Destination(address=GATEWAY_ADDRESS), 443, "TCP", 4)
    reading.called(CHECKOUT_INSTANCE, Destination(address=PARTNER_ADDRESS), 443, "TCP", 2)
    unsettled = Destination(address=GATEWAY_ADDRESS, unsettled=True)
    reading.called(STOCK_INSTANCE, unsettled, 443, "TCP", 1, 47)
    return [
        instance(CHECKOUT_INSTANCE, "checkout-01", CHECKOUT, reading.fields_of(CHECKOUT_INSTANCE)),
        instance(STOCK_INSTANCE, "stock-01", STOCK, reading.fields_of(STOCK_INSTANCE)),
        instance(QUIET_INSTANCE, "checkout-batch-01", CHECKOUT, not_read(48, NO_GROUP)),
    ]


def components() -> List[ResourceNode]:
    """A day of application telemetry."""
    reading = ObservedReading(24)
    for record in (CHECKOUT_WEB, STOCK_API):
        reading.shown(record, 24)
    reading.called(CHECKOUT_WEB, Destination(STOCK_API, name=STOCK_HOST), 443, "HTTP", 30)
    reading.called(CHECKOUT_WEB, Destination(name=PARTNER_HOST), 443, "HTTP", 6)
    reading.called(CHECKOUT_WEB, Destination(), None, "Azure Service Bus", 3)
    return [
        component(CHECKOUT_WEB, "checkout-web", CHECKOUT, reading.fields_of(CHECKOUT_WEB)),
        component(STOCK_API, "stock-api", STOCK, reading.fields_of(STOCK_API)),
    ]


def stated_host() -> Dict[str, List[ResourceNode]]:
    """A monitored application that called the name AWS states of one database,
    and a name the two clouds each state of one of theirs (ADR 0083)."""
    reading = ObservedReading(24)
    reading.shown(KIOSK_WEB, 24)
    reading.called(KIOSK_WEB, Destination(name=STATED_HOST), 5432, "SQL", 12)
    reading.called(KIOSK_WEB, Destination(name=TWICE_STATED_HOST), 443, "HTTP", 2)
    caller = component(KIOSK_WEB, "kiosk-web", "", reading.fields_of(KIOSK_WEB))
    twin = component(
        f"{KIOSK_WEB}-twin", "kiosk-twin", "", {STATED_HOSTS_FIELD: [TWICE_STATED_HOST]}
    )
    held = instance(DEPOT, "depot-db", "", {STATED_HOSTS_FIELD: [STATED_HOST, TWICE_STATED_HOST]})
    return {"Azure": [caller, twin], "AWS": [held]}


def estate() -> Dict[str, List[object]]:
    return {"ServiceNow": [*cmdb()], "AWS": [*instances()], "Azure": [*components()]}
