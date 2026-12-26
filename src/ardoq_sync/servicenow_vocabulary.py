"""What the platform and ServiceNow call the same things, beside the CSDM
classes of ``ardoq_sync.csdm``.

The ServiceNow connector reads records and the canonical model stores, checks
and costs them. Both need the same few facts: which CMDB relationship type is
which canonical relationship, the ID a record's node has, the cloud resource an
identifier names by its shape, what a fiscal period looks like and which cost
rows are derived. They are here, in a module that reads no configuration and
no network, so the canonical model takes them without loading a connector.
"""

import re
from typing import Mapping, Optional, Tuple

from ardoq_sync.utils.resource_ids import arn_tail

# The CMDB relationship types the model reads, by their cmdb_rel_type name, and the
# canonical relationship each becomes.
RELATIONSHIP_TYPES: Mapping[str, str] = {
    "Runs on::Runs": "RUNS_ON",
    "Depends on::Used by": "DEPENDS_ON",
    "Contains::Contained by": "CONTAINS",
    "Consumes::Consumed by": "CONSUMES",
    "Realizes::Realized by": "REALIZES",
}

# The types that say data moves or that one item connects to another, read only
# when asked for (ADR 0074). The first item of a row is the parent, so the parent
# of "Receives data from" is the receiver and the parent of "Connected by" the one
# that is connected to: ardoq_sync/data_flows/rules.json says which end of each
# the data leaves. They are never a reference in Ardoq.
FLOW_RELATIONSHIP_TYPES: Mapping[str, str] = {
    "Receives data from::Sends data to": "RECEIVES_DATA_FROM",
    "Exchanges data with::Exchanges data with": "EXCHANGES_DATA_WITH",
    "Connects to::Connected by": "CONNECTS_TO",
    "Connected by::Connects": "CONNECTED_BY",
}
FLOW_RELATIONSHIP_KINDS = frozenset(FLOW_RELATIONSHIP_TYPES.values())

# A record's node ID in the ServiceNow tree, and so its ID in the canonical model.
NODE_PREFIX = "servicenow-"


def record_node_id(sys_id: str) -> str:
    return f"{NODE_PREFIX}{sys_id}"


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_EC2_INSTANCE = re.compile(r"^i-[0-9a-f]{8,17}$", re.I)
_VCENTER_VM = re.compile(r"^vm-[0-9]+$")
_VCENTER_HOSTING = re.compile(r"^(?:host-|domain-c|datacenter-)[0-9]+$")


def runtime_binding(value: Optional[str], placement: bool = False) -> Optional[Tuple[str, str]]:
    """The runtime provider and resource ID a CI's identifier names, by its shape: an
    OCID, an Azure resource ID, a GCP full resource name, an AWS ARN or EC2
    instance ID, a VMware instance UUID or vCenter VM ID. None for any other. With
    ``placement`` a vCenter host, cluster or datacenter ID is one too."""
    if not value:
        return None
    lowered = value.lower()
    if lowered.startswith("ocid1."):
        return "oci", value
    if lowered.startswith("/subscriptions/"):
        return "azure", value
    if value.startswith("//"):
        return "gcp", value
    if lowered.startswith("arn:aws"):
        return "aws", arn_tail(value)
    if _EC2_INSTANCE.match(value):
        return "aws", value
    if _UUID.match(value) or _VCENTER_VM.match(value):
        return "vmware", value
    if placement and _VCENTER_HOSTING.match(value):
        return "vmware", value
    return None


FISCAL_PERIOD = re.compile(
    r"^(?:[0-9]{4}-(?:0[1-9]|1[0-2])|[0-9]{4}-Q[1-4]|FY[0-9]{4}-P(?:0[1-9]|1[0-3]))$"
)
# The derived cost rows' record IDs start with one of these; a TBM row's is a sys_id.
DERIVED_COST_PREFIXES: Tuple[str, ...] = ("ham-", "sam-")
