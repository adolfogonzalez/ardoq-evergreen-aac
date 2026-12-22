"""The cloud network model as a Gold view (ADR 0060).

One view over the cleansed tables of the four clouds: each resource the network
model said something of, with what it said. The fields mean the same whichever
cloud wrote them, so one query reads every cloud's networks, subnets, routes,
peerings and gateways, and where each workload sits in them.

A cleansed row outlives its record until retention removes it, so the view
reads each source's newest batch only: a network that went is in no later batch
and is not shown. A source whose read was held back stages nothing, so its
newest batch is its last whole read.

The view is refreshed with the other Gold views whatever the sync's feature
flags say; while the network model is off the sync stamps nothing, and the view
is empty. Statement text is built only from constants and validated names.
"""

from typing import List, Mapping, Tuple

from ardoq_sync.architecture import cloud_network_catalogue as network
from ardoq_sync.canonical import dog_tags
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.canonical.statements import validated_names
from ardoq_sync.source_descriptors import TRAIT_CLOUD, table_tokens_with
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

VIEW_CLOUD_NETWORK_CURRENT = "vw_cloud_network_current"
CLOUD_NETWORK_VIEWS: Tuple[str, ...] = (VIEW_CLOUD_NETWORK_CURRENT,)

# The clouds whose trees carry the model, by the token of their cleansed table.
NETWORK_SOURCE_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_CLOUD)

_TEXT = "STRING"
_COUNT = "BIGINT"
# Each field of the model, with the type it is read as: a count where the
# catalogue says the Ardoq field is a number, text for the rest.
_NETWORK_FIELDS: Mapping[str, str] = {
    name: _COUNT if network.NETWORK_FIELD_TYPES.get(field) == "Number" else _TEXT
    for name, field in network.NETWORK_FIELDS.items()
}
_RESOURCE_COLUMNS: Tuple[str, ...] = (
    "provider",
    "source_record_id",
    "resource_name",
    "resource_type",
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_FIELD,
)
VIEW_CLOUD_NETWORK_COLUMNS: Tuple[str, ...] = (*_RESOURCE_COLUMNS, *_NETWORK_FIELDS, "batch_id")

_COMMENTS: Mapping[str, str] = {
    "provider": "The cloud the resource is in: the source system of its record.",
    "source_record_id": (
        "The record ID of the resource in the cleansed table of its cloud; joins the "
        "entity through the cross-reference of source records."
    ),
    "resource_name": "The name of the resource as its cloud gives it.",
    "resource_type": "The type of the resource, case-folded as the cleansed table holds it.",
    DOG_TAG_APM_FIELD: "The application key (APMnnnnn) the resource is tagged with, or null.",
    DOG_TAG_TRMP_FIELD: "The product key (TRMPnnnnn) the resource is tagged with, or null.",
    "batch_id": "The run the row was read in: the newest batch of its source.",
    network.NETWORK_KIND: (
        "What the resource is in the network, in one vocabulary for every cloud: Network, "
        "Subnet, Route table, Route, Peering, Gateway, Transit hub, Firewall, Rule set, "
        "Load balancer, Private endpoint or DNS zone. Null for a workload that only sits "
        "in the network."
    ),
    network.ADDRESS_RANGES: (
        "The address ranges of a network or a subnet, as CIDR blocks. Holds addresses."
    ),
    network.NETWORK_NAME: "The name of the network the resource belongs to or sits in.",
    network.SUBNETS: "The names of the subnets the resource sits in.",
    network.SUBNET_COUNT: "On a network: how many of its subnets the read holds.",
    network.WORKLOAD_COUNT: (
        "On a network or a subnet: how many resources read this run sit in it. Zero means "
        "none that the inventory lists, not that nothing runs there."
    ),
    network.PEER_NETWORKS: "The networks a network is peered with, each with its state.",
    network.CONNECTION_STATE: (
        "Connected, Pending, Disconnected or Not reported; on a network the state "
        "furthest from connected among its peerings."
    ),
    network.PEERING_SCOPE: "Whether a peer is in the same account or in another.",
    network.ENVIRONMENT_CROSSING: (
        "Whether a network and a peer state a different environment in their own tags, "
        "state the same one, or do not say."
    ),
    network.CROSS_ENVIRONMENT_PEERS: "The peers that state another environment, with it.",
    network.ROUTE_TABLE: "On a subnet: the route table its traffic follows.",
    network.ROUTE_COUNT: "On a route table, a route or a network: how many routes it holds.",
    network.ROUTES: (
        "The first routes of a route table, each as destination and next hop. Holds addresses."
    ),
    network.DEFAULT_ROUTE: (
        "Where the default route (0.0.0.0/0) leads: a gateway type, a transit hub, a "
        "peering, an appliance, None, or Not reported when the cloud did not say."
    ),
    network.GATEWAY_TYPE: (
        "Internet gateway, NAT gateway, VPN gateway, Private connectivity gateway or "
        "Service gateway."
    ),
    network.RULE_SETS: "On a subnet: the rule sets that govern it.",
    network.INBOUND_RULE_COUNT: "On a rule set: how many inbound rules it holds.",
    network.OUTBOUND_RULE_COUNT: "On a rule set: how many outbound rules it holds.",
    network.LOAD_BALANCER_SCHEME: "Whether a load balancer faces the internet or is internal.",
    network.PRIVATE_SERVICE: (
        "On a private endpoint: the service it reaches. May hold a host name."
    ),
    network.DNS_ZONE_NAME: "On a DNS zone: its domain name. Holds a host name.",
    network.DNS_VISIBILITY: "Public, Private or Not reported.",
    network.DNS_RECORD_COUNT: "On a DNS zone: how many record sets it holds.",
    network.SHARING: "Whether a project shares its networks with others or uses a shared one.",
    network.READ_STATUS: (
        "On the root of a tree: Reported when every part of the network was read, Partly "
        "reported when some was not or a list was cut at its bound, Not reported when "
        "none was. Only Reported is a whole model."
    ),
    network.UNREAD: "On the root of a tree: what was not read, and what was cut short.",
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_CLOUD_NETWORK_CURRENT: semantics_for(
        "Each resource of Azure, AWS, Google Cloud and OCI the network model said "
        "something of in the newest batch of its cloud, once: the networks, subnets, route "
        "tables, peerings, gateways, rule sets, private endpoints and DNS zones, and the "
        "workloads with the subnet and network they sit in. One vocabulary for every "
        "cloud. A cloud is whole only where the root of its tree says Reported in "
        "network_read_status; a cloud with no row was not read, which is not the same as "
        "having no network. Metadata only: no rule, key or address of a single host.",
        VIEW_CLOUD_NETWORK_COLUMNS,
        _COMMENTS,
    ),
}


def _field(name: str, kind: str) -> str:
    """A field of a cleansed row, read from its extra fields as ``kind``."""
    text = f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"
    return text if kind == _TEXT else f"try_cast({text} AS {kind})"


def _network_of(token: str, table: str, latest: str) -> str:
    """A cloud's records of its newest batch that the model said something of."""
    fields = ", ".join(f"{_field(name, kind)} AS {name}" for name, kind in _NETWORK_FIELDS.items())
    stated = " OR ".join(f"r.{name} IS NOT NULL" for name in _NETWORK_FIELDS)
    own = (
        "SELECT source_system AS provider, source_record_id, "  # noqa: S608
        "natural_name AS resource_name, entity_type AS resource_type, "
        f"{dog_tags.primary_sql(token, dog_tags.APM)} AS {DOG_TAG_APM_FIELD}, "
        f"{dog_tags.primary_sql(token, dog_tags.TRMP)} AS {DOG_TAG_TRMP_FIELD}, "
        f"{fields}, _ingest_batch_id AS batch_id FROM {table} "
        f"WHERE _ingest_batch_id = {latest}"
    )
    columns = ", ".join(f"r.{name}" for name in VIEW_CLOUD_NETWORK_COLUMNS)
    return f"SELECT {columns} FROM ({own}) r WHERE {stated}"  # noqa: S608


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """The view's body: one SELECT for each cloud, as one set of rows."""
    catalog, schemas = validated_names(catalog, schemas)
    log = batch_log_table(catalog, schemas)
    parts: List[str] = []
    for token in NETWORK_SOURCE_TOKENS:
        table = clean_table(catalog, schemas, token)
        latest = latest_source_batch_sql(KIND_RECORDS, table, log, TOKEN_SOURCES[token])
        parts.append(_network_of(token, table, latest))
    return {VIEW_CLOUD_NETWORK_CURRENT: " UNION ALL ".join(parts)}


class CloudNetworkViews:
    """The view as a set of derived views the Gold refresh builds. It owns no
    table and records nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in CLOUD_NETWORK_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the view reads the cleansed tables as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the view says nothing of a batch that is audited."""
