"""The names the messaging internals use and what they need in Ardoq: the
fields, the component types, the sources whose components carry them and the
report, viewpoint, broadcasts and widgets that show them (ADR 0062).

Plain data. Of the package it imports only the source descriptions
(``ardoq_sync.source_descriptors``), which import the standard library alone,
so the registries and the use-case blueprint take it with one line each on
either side of the trust boundary. A row is the
positional arguments of the blueprint's record of the same name.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with

KIND_FIELD = "messaging_kind"
SERVICE_FIELD = "messaging_service"
PARENT_FIELD = "messaging_parent"
TIER_FIELD = "messaging_tier"
CAPACITY_FIELD = "messaging_capacity"
PARTITIONS_FIELD = "messaging_partitions"
RETENTION_FIELD = "messaging_retention_hours"
ZONE_REDUNDANT_FIELD = "messaging_zone_redundant"
NETWORK_ACCESS_FIELD = "messaging_network_access"
KAFKA_FIELD = "messaging_kafka_surface"
VERSION_FIELD = "messaging_engine_version"
ENCRYPTION_FIELD = "messaging_encryption"
AUTHENTICATION_FIELD = "messaging_authentication"
ACCESS_RULES_FIELD = "messaging_access_rules"
GEO_PAIRING_FIELD = "messaging_geo_pairing"
GEO_REPLICATION_FIELD = "messaging_geo_replication"
NETWORK_RULES_FIELD = "messaging_network_rules"
APPLICATION_GROUPS_FIELD = "messaging_application_groups"
SCHEMA_FIELD = "messaging_schema"
DELIVERY_KIND_FIELD = "messaging_delivery_kind"
SOURCE_FIELD = "messaging_source"
DELIVERY_TARGET_FIELD = "messaging_delivery_target"
DEAD_LETTER_TARGET_FIELD = "messaging_dead_letter_target"
DEAD_LETTER_FIELD = "messaging_dead_letter"
CONSUMER_COUNT_FIELD = "messaging_consumer_count"
ATTENTION_FIELD = "messaging_attention"
READ_STATUS_FIELD = "messaging_read_status"

# The attribute a node carries, and the Ardoq field it is written to.
MESSAGING_REGISTRY: Dict[str, str] = {
    KIND_FIELD: "Messaging_Kind",
    SERVICE_FIELD: "Messaging_Service",
    PARENT_FIELD: "Messaging_Parent",
    TIER_FIELD: "Messaging_Tier",
    CAPACITY_FIELD: "Messaging_Capacity",
    PARTITIONS_FIELD: "Messaging_Partitions",
    RETENTION_FIELD: "Messaging_Retention_Hours",
    ZONE_REDUNDANT_FIELD: "Messaging_Zone_Redundant",
    NETWORK_ACCESS_FIELD: "Messaging_Network_Access",
    KAFKA_FIELD: "Messaging_Kafka_Surface",
    VERSION_FIELD: "Messaging_Engine_Version",
    ENCRYPTION_FIELD: "Messaging_Encryption",
    AUTHENTICATION_FIELD: "Messaging_Authentication",
    ACCESS_RULES_FIELD: "Messaging_Access_Rules",
    GEO_PAIRING_FIELD: "Messaging_Geo_Pairing",
    GEO_REPLICATION_FIELD: "Messaging_Geo_Replication",
    NETWORK_RULES_FIELD: "Messaging_Network_Rules",
    APPLICATION_GROUPS_FIELD: "Messaging_Application_Groups",
    SCHEMA_FIELD: "Messaging_Schema",
    DELIVERY_KIND_FIELD: "Messaging_Delivery_Kind",
    SOURCE_FIELD: "Messaging_Source",
    DELIVERY_TARGET_FIELD: "Messaging_Delivery_Target",
    DEAD_LETTER_TARGET_FIELD: "Messaging_Dead_Letter_Target",
    DEAD_LETTER_FIELD: "Messaging_Dead_Letter",
    CONSUMER_COUNT_FIELD: "Messaging_Consumer_Count",
    ATTENTION_FIELD: "Messaging_Attention",
    READ_STATUS_FIELD: "Messaging_Read_Status",
}
MESSAGING_ATTRIBUTES: Tuple[str, ...] = tuple(MESSAGING_REGISTRY)
# The fields a rule of the rules file may fill from a resource's own document.
# The rest are worked out from the tree, or from the listings under a namespace.
DOCUMENT_FIELDS: Tuple[str, ...] = (
    TIER_FIELD,
    CAPACITY_FIELD,
    PARTITIONS_FIELD,
    RETENTION_FIELD,
    ZONE_REDUNDANT_FIELD,
    NETWORK_ACCESS_FIELD,
    KAFKA_FIELD,
    VERSION_FIELD,
    ENCRYPTION_FIELD,
    AUTHENTICATION_FIELD,
    GEO_REPLICATION_FIELD,
    SCHEMA_FIELD,
    DELIVERY_KIND_FIELD,
    DEAD_LETTER_FIELD,
)
SUMMARY_FIELDS: Tuple[str, ...] = (
    ACCESS_RULES_FIELD,
    GEO_PAIRING_FIELD,
    NETWORK_RULES_FIELD,
    APPLICATION_GROUPS_FIELD,
)
NUMBER_FIELDS: Tuple[str, ...] = (
    CAPACITY_FIELD,
    PARTITIONS_FIELD,
    RETENTION_FIELD,
    CONSUMER_COUNT_FIELD,
)

YES = "Yes"
NO = "No"
NOT_REPORTED = "Not reported"
READ = "Read"
PARTLY_READ = "Partly read"
PUBLIC = "Public"
PRIVATE = "Private"
CUSTOMER_KEY = "Customer-managed key"
PROVIDER_KEY = "Provider-managed key"
CONFIGURED = "Configured"
BUILT_IN = "Built in"
NOTHING = "None"
# Every consumer of the kind is a resource of the control plane, and none was read.
NO_CONSUMER = "No consumer"
# The control plane names some consumers of the kind and not all, and names none.
NO_CONSUMER_RECORDED = "No consumer recorded"
NO_DEAD_LETTER = "No dead-letter target"

# What part a kind plays: it holds channels, carries messages, takes them, or
# says their shape.
ROLE_BROKER = "broker"
ROLE_CHANNEL = "channel"
ROLE_CONSUMER = "consumer"
ROLE_SCHEMA = "schema"
ROLES: Tuple[str, ...] = (ROLE_BROKER, ROLE_CHANNEL, ROLE_CONSUMER, ROLE_SCHEMA)
BROKER_TYPE = "Message Broker"
CHANNEL_TYPE = "Message Channel"
CONSUMER_TYPE = "Message Consumer"
SCHEMA_TYPE = "Message Schema"
ROLE_COMPONENT_TYPES: Mapping[str, str] = {
    ROLE_BROKER: BROKER_TYPE,
    ROLE_CHANNEL: CHANNEL_TYPE,
    ROLE_CONSUMER: CONSUMER_TYPE,
    ROLE_SCHEMA: SCHEMA_TYPE,
}
MESSAGING_COMPONENT_TYPES: Tuple[str, ...] = tuple(ROLE_COMPONENT_TYPES.values())
# What a resource is called, in one vocabulary for every cloud. The rules file
# may call a kind by no other word.
MESSAGING_KINDS: Tuple[str, ...] = (
    "Namespace",
    "Kafka cluster",
    "Stream pool",
    "Connect harness",
    "Event hub",
    "Stream",
    "Topic",
    "Kafka topic",
    "Queue",
    "Delivery stream",
    "Consumer group",
    "Registered consumer",
    "Subscription",
    "Event source mapping",
    "Schema",
    "Schema group",
)

# What one node says of another, before the tree is linked: the keys in a
# node's fields that hold it, removed once the links are made.
KEYS_FIELD = "messaging_keys"
LINKS_FIELD = "messaging_links"
ROLE_FIELD = "messaging_role"
CONSUMERS_RECORDED_FIELD = "messaging_consumers_recorded"
DEFAULT_CONSUMER_FIELD = "messaging_default_consumer"
WORKING_FIELDS: Tuple[str, ...] = (
    KEYS_FIELD,
    LINKS_FIELD,
    ROLE_FIELD,
    CONSUMERS_RECORDED_FIELD,
    DEFAULT_CONSUMER_FIELD,
)
# What a link says of its target. The reference is drawn the way messages
# pass: from what holds or feeds a thing to the thing, and on to where it sends.
LINK_HELD_BY = "held_by"
LINK_CONSUMES = "consumes"
LINK_SOURCE = "source"
LINK_DELIVERS = "delivers"
LINK_DEAD_LETTER = "dead_letter"
LINK_SCHEMA = "schema"
LINK_ROLES: Tuple[str, ...] = (
    LINK_HELD_BY,
    LINK_CONSUMES,
    LINK_SOURCE,
    LINK_DELIVERS,
    LINK_DEAD_LETTER,
    LINK_SCHEMA,
)

# The sources whose inventories hold messaging services, with the workspace role
# of each and the name a report says it by.
MESSAGING_SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
_ROLES: Tuple[Tuple[str, str], ...] = (
    ("azure", "Azure"),
    ("aws", "AWS"),
    ("gcp", "Google Cloud"),
    ("oci", "OCI"),
)
MESSAGING_WORKSPACE_ROLES: Tuple[str, ...] = tuple(role for role, _ in _ROLES)
MESSAGING_ATTRIBUTE_SOURCES: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...]], ...] = (
    (MESSAGING_SOURCES, MESSAGING_ATTRIBUTES),
)

# (source, resource type, role): every type the rules file reads, as its source
# writes it on a node. The rules file names the same types; a test holds the two
# together. Each takes the component type of its role while the feature is on.
MESSAGING_TYPE_ROWS: Tuple[Tuple[str, str, str], ...] = (
    ("Azure", "microsoft.eventhub/namespaces", ROLE_BROKER),
    ("Azure", "microsoft.eventhub/namespaces/eventhubs", ROLE_CHANNEL),
    ("Azure", "microsoft.eventhub/namespaces/eventhubs/consumergroups", ROLE_CONSUMER),
    ("Azure", "microsoft.eventhub/namespaces/schemagroups", ROLE_SCHEMA),
    ("Azure", "microsoft.servicebus/namespaces", ROLE_BROKER),
    ("Azure", "microsoft.servicebus/namespaces/queues", ROLE_CHANNEL),
    ("Azure", "microsoft.servicebus/namespaces/topics", ROLE_CHANNEL),
    ("Azure", "microsoft.servicebus/namespaces/topics/subscriptions", ROLE_CONSUMER),
    ("AWS", "AWS-Kinesis-Stream", ROLE_CHANNEL),
    ("AWS", "AWS-Kinesis-StreamConsumer", ROLE_CONSUMER),
    ("AWS", "AWS-KinesisFirehose-DeliveryStream", ROLE_CHANNEL),
    ("AWS", "AWS-MSK-Cluster", ROLE_BROKER),
    ("AWS", "AWS-MSK-ServerlessCluster", ROLE_BROKER),
    ("AWS", "AWS-MSK-Topic", ROLE_CHANNEL),
    ("AWS", "AWS-Lambda-EventSourceMapping", ROLE_CONSUMER),
    ("AWS", "AWS-SNS-Topic", ROLE_CHANNEL),
    ("AWS", "AWS-SNS-Subscription", ROLE_CONSUMER),
    ("AWS", "AWS-SQS-Queue", ROLE_CHANNEL),
    ("GCP", "pubsub.googleapis.com/Topic", ROLE_CHANNEL),
    ("GCP", "pubsub.googleapis.com/Subscription", ROLE_CONSUMER),
    ("GCP", "pubsub.googleapis.com/Schema", ROLE_SCHEMA),
    ("GCP", "managedkafka.googleapis.com/Cluster", ROLE_BROKER),
    ("OCI", "Stream", ROLE_CHANNEL),
    ("OCI", "StreamPool", ROLE_BROKER),
    ("OCI", "ConnectHarness", ROLE_BROKER),
    ("OCI", "Queue", ROLE_CHANNEL),
    ("OCI", "OnsTopic", ROLE_CHANNEL),
    ("OCI", "OnsSubscription", ROLE_CONSUMER),
)
# Every cloud files a resource at this depth of its tree.
RESOURCE_DEPTH = 2
# The type registry's key of each type, and the component type it takes.
MESSAGING_TYPES: Dict[str, str] = {
    f"{source}_{resource_type}_{RESOURCE_DEPTH}": ROLE_COMPONENT_TYPES[role]
    for source, resource_type, role in MESSAGING_TYPE_ROWS
}

# Fields that are not Text.
MESSAGING_FIELD_TYPES: Mapping[str, str] = {
    "Messaging_Kind": "List",
    "Messaging_Service": "List",
    "Messaging_Zone_Redundant": "List",
    "Messaging_Network_Access": "List",
    "Messaging_Kafka_Surface": "List",
    "Messaging_Dead_Letter": "List",
    "Messaging_Attention": "List",
    "Messaging_Read_Status": "List",
    "Messaging_Capacity": "Number",
    "Messaging_Partitions": "Number",
    "Messaging_Retention_Hours": "Number",
    "Messaging_Consumer_Count": "Number",
}

# The internals are switched on like a ServiceNow product (ADR 0032): with the
# flag off the blueprint and the readiness check ask for none of what follows.
MESSAGING_PRODUCT = "messaging"
_GATED: Tuple[str, ...] = (MESSAGING_PRODUCT,)
# The use case of application integration, which gains the clouds' workspaces.
UC_MESSAGING = "UC-07"
_REPORT_COLUMNS: Tuple[str, ...] = (
    "Messaging_Kind",
    "Messaging_Service",
    "Messaging_Parent",
    "Messaging_Attention",
    "Messaging_Consumer_Count",
    "Messaging_Dead_Letter",
    "Messaging_Dead_Letter_Target",
    "Messaging_Source",
    "Messaging_Delivery_Kind",
    "Messaging_Delivery_Target",
    "Messaging_Partitions",
    "Messaging_Retention_Hours",
    "Messaging_Tier",
    "Messaging_Capacity",
    "Messaging_Encryption",
    "Messaging_Network_Access",
    "Messaging_Read_Status",
    "Dog_Tag_APM",
)


def flow_report(label: str) -> str:
    """The name of the messaging report of the workspace called ``label``."""
    return f"Messaging Flows and Gaps ({label})"


# (name, workspace role, columns, products): every namespace, stream, topic,
# queue, consumer and schema of a cloud, with what needs attention first.
MESSAGING_REPORT_ROWS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = tuple(
    (flow_report(label), role, _REPORT_COLUMNS, _GATED) for role, label in _ROLES
)

# The clouds with a kind of channel whose every consumer is listed under it: the
# only ones a topic says ``No consumer`` in. A test holds them to the rules file.
_WHOLE_CONSUMER_ROLES: Tuple[Tuple[str, str], ...] = (("azure", "Azure"),)
# The clouds with a kind that can say it has no dead-letter target. Service
# Bus keeps a dead-letter queue of its own for every entity, and Oracle Cloud's
# kinds say nothing of one.
_DEAD_LETTER_ROLES: Tuple[Tuple[str, str], ...] = (("aws", "AWS"), ("gcp", "Google Cloud"))

# (name, use case, workspace role, field, operator, value, cadence, products)
MESSAGING_BROADCAST_ROWS: Tuple[Tuple[str, str, str, str, str, str, str, Tuple[str, ...]], ...] = (
    *(
        (
            f"Topic with no consumer ({label})",
            UC_MESSAGING,
            role,
            "Messaging_Attention",
            "is",
            NO_CONSUMER,
            "weekly",
            _GATED,
        )
        for role, label in _WHOLE_CONSUMER_ROLES
    ),
    *(
        (
            f"Consumer with no dead-letter target ({label})",
            UC_MESSAGING,
            role,
            "Messaging_Attention",
            "is",
            NO_DEAD_LETTER,
            "weekly",
            _GATED,
        )
        for role, label in _DEAD_LETTER_ROLES
    ),
)

# (name, use case, component types, reference types, products): from the
# application through what holds its channels to each channel, what takes from
# it and where that sends.
MESSAGING_VIEWPOINT_ROWS: Tuple[
    Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]], ...
] = (
    (
        "Application Messaging Flows",
        UC_MESSAGING,
        (
            "Business Application",
            BROKER_TYPE,
            CHANNEL_TYPE,
            CONSUMER_TYPE,
            SCHEMA_TYPE,
            "Infrastructure CI",
        ),
        ("connects", "servicenowDogTagAppLink"),
        _GATED,
    ),
)

# (workspace role, field, chart), for the CTO's dashboard.
MESSAGING_WIDGET_ROWS: Tuple[Tuple[str, str, str], ...] = (
    *((role, "Messaging_Attention", "bar") for role, _ in _ROLES),
    *((role, "Messaging_Service", "pie") for role, _ in _ROLES),
)

# What the integration use case gains while the internals are on.
MESSAGING_USE_CASE_ROLES: Tuple[str, ...] = MESSAGING_WORKSPACE_ROLES
MESSAGING_USE_CASE_REPORTS: Tuple[str, ...] = tuple(row[0] for row in MESSAGING_REPORT_ROWS)
MESSAGING_USE_CASE_FIELDS: Tuple[str, ...] = tuple(MESSAGING_REGISTRY.values())
