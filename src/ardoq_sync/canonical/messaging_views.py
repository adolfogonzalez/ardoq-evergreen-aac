"""The clouds' messaging and streaming services as a Gold view (ADR 0062).

One view over the cleansed tables of the clouds: each namespace, cluster, stream,
topic, queue, consumer and schema the sync read, once, with the messaging fields
it was stamped with and the dog-tag keys it carries. The fields are the ones the
sync writes to Ardoq, under the same names, so a question asked of the view and
one asked of the report give the same answer.

A cleansed row outlives its record until retention removes it, so the view reads
each source's newest batch only. It is refreshed with the other Gold views
whatever the sync's feature flags say; while the internals are off the sync
stamps no field, and the view is empty. Metadata only: no message, key,
connection string or schema definition is ever staged. Statement text is built
only from constants and validated names.
"""

from typing import List, Mapping, Tuple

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
from ardoq_sync.messaging import model
from ardoq_sync.source_descriptors import TRAIT_CLOUD, table_tokens_with
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for
from ardoq_sync.utils.dog_tag import DOG_TAG_APM_FIELD, DOG_TAG_TRMP_FIELD

VIEW_MESSAGING_CURRENT = "vw_messaging_current"
MESSAGING_VIEWS: Tuple[str, ...] = (VIEW_MESSAGING_CURRENT,)

# The clouds whose trees carry messaging services, by the token of their
# cleansed table.
MESSAGING_SOURCE_TOKENS: Tuple[str, ...] = table_tokens_with(TRAIT_CLOUD)

_TEXT = "STRING"
_COUNT = "BIGINT"
# Hours may be a part of one: ten minutes of retention is not none.
_HOURS = "DOUBLE"


def _kind_of(name: str) -> str:
    if name == model.RETENTION_FIELD:
        return _HOURS
    return _COUNT if name in model.NUMBER_FIELDS else _TEXT


_FIELDS: Mapping[str, str] = {name: _kind_of(name) for name in model.MESSAGING_ATTRIBUTES}
_RESOURCE_COLUMNS: Tuple[str, ...] = (
    "provider",
    "source_record_id",
    "resource_name",
    "resource_type",
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_FIELD,
)
VIEW_MESSAGING_COLUMNS: Tuple[str, ...] = (*_RESOURCE_COLUMNS, *_FIELDS, "batch_id")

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
    model.KIND_FIELD: (
        "What the resource is, in one vocabulary for every cloud: one of "
        f"{', '.join(model.MESSAGING_KINDS)}."
    ),
    model.SERVICE_FIELD: "The service the resource belongs to, such as Azure Event Hubs.",
    model.PARENT_FIELD: "The name of the namespace, cluster, stream or topic that holds it.",
    model.TIER_FIELD: "The tier or mode: the SKU of a namespace, the capacity mode of a stream.",
    model.CAPACITY_FIELD: "Throughput or messaging units, shards in total, or brokers.",
    model.PARTITIONS_FIELD: "Partitions of an event hub or topic, or open shards of a stream.",
    model.RETENTION_FIELD: "How long a message is kept, in hours.",
    model.ZONE_REDUNDANT_FIELD: "Yes or No, where the cloud says.",
    model.NETWORK_ACCESS_FIELD: "Public or Private, where the cloud says; else Not reported.",
    model.KAFKA_FIELD: "Yes where the resource answers the Apache Kafka protocol.",
    model.VERSION_FIELD: "The version of the engine, where the service has one.",
    model.ENCRYPTION_FIELD: (
        "Whose key encrypts what is stored, and for a Kafka cluster how traffic is protected."
    ),
    model.AUTHENTICATION_FIELD: "The ways a client may sign in. Never a key or a secret.",
    model.ACCESS_RULES_FIELD: (
        "Each shared access rule by name with its rights. Never a key or a connection string."
    ),
    model.GEO_PAIRING_FIELD: "The paired namespace and the role of this one, when paired.",
    model.GEO_REPLICATION_FIELD: (
        "Each region a namespace is replicated in, with the role of the replica there."
    ),
    model.NETWORK_RULES_FIELD: (
        "The network rule set of a namespace: the default action, how many IP and virtual "
        "network rules it holds, public network access and whether trusted services pass. "
        "Never an address."
    ),
    model.APPLICATION_GROUPS_FIELD: (
        "Each application group of a namespace by name, with the names of its throttling "
        "policies. Never the identifier of a client or a key."
    ),
    model.SCHEMA_FIELD: (
        "On a schema or schema group, its type and compatibility; on a topic, the name of "
        "the schema it validates against. Never the definition of a schema."
    ),
    model.DELIVERY_KIND_FIELD: (
        "How a consumer or a delivery stream hands messages on: Pull, Push, BigQuery, "
        "Cloud Storage, Capture, or the protocol or destination kind its cloud names."
    ),
    model.SOURCE_FIELD: "The name of the stream, topic or queue the resource takes from.",
    model.DELIVERY_TARGET_FIELD: (
        "Where it sends: the name of a resource, or for a push endpoint the host alone."
    ),
    model.DEAD_LETTER_TARGET_FIELD: "The name of the queue or topic failed messages go to.",
    model.DEAD_LETTER_FIELD: (
        "Configured, Built in where the service keeps its own dead-letter queue, or None."
    ),
    model.CONSUMER_COUNT_FIELD: (
        "Consumers of the channel the control plane names, written only where the channel "
        "and every kind that could take from it were read whole; a client that only "
        "connects is in no count."
    ),
    model.ATTENTION_FIELD: (
        "No consumer where every consumer of the kind is a resource listed under it and "
        "none was read; No consumer recorded where the control plane names only some "
        "consumers, or one may be held in another project or account, and none was "
        "named; No dead-letter target; None; or Not reported where the resource, or a "
        "kind that could name it, was not read."
    ),
    model.READ_STATUS_FIELD: (
        "Read when the resource and everything under it were read; Partly read when a "
        "listing under it was refused; Not reported when its internals were not read. "
        "Only Read makes a count or a gap a full answer."
    ),
}

VIEW_SEMANTICS: Mapping[str, Semantics] = {
    VIEW_MESSAGING_CURRENT: semantics_for(
        "Each messaging and streaming resource of Azure, AWS, Google Cloud and Oracle Cloud "
        "in the newest batch of its cloud, once: the namespaces and clusters, the streams, "
        "topics and queues, what consumes them and the schemas, with where each sends and "
        "what needs attention. A gap is a full answer only where messaging_read_status is "
        "Read; a resource type the reader may not list has no row, which is not the same "
        "as no resource. Empty while the messaging internals are off. Metadata only.",
        VIEW_MESSAGING_COLUMNS,
        _COMMENTS,
    ),
}


def _field(name: str, kind: str) -> str:
    """A published field of a cleansed row, read from its extra fields as ``kind``."""
    text = f"nullif(trim(get_json_object(attributes_json, '$.extra_fields.{name}')), '')"
    return text if kind == _TEXT else f"try_cast({text} AS {kind})"


def _rows_of(token: str, table: str, latest: str) -> str:
    """A cloud's records of its newest batch that carry a messaging kind."""
    fields = ", ".join(f"{_field(name, kind)} AS {name}" for name, kind in _FIELDS.items())
    own = (
        "SELECT source_system AS provider, source_record_id, "  # noqa: S608
        "natural_name AS resource_name, entity_type AS resource_type, "
        f"{dog_tags.primary_sql(token, dog_tags.APM)} AS {DOG_TAG_APM_FIELD}, "
        f"{dog_tags.primary_sql(token, dog_tags.TRMP)} AS {DOG_TAG_TRMP_FIELD}, "
        f"{fields}, _ingest_batch_id AS batch_id FROM {table} "
        f"WHERE _ingest_batch_id = {latest}"
    )
    columns = ", ".join(VIEW_MESSAGING_COLUMNS)
    return f"SELECT {columns} FROM ({own}) m WHERE m.{model.KIND_FIELD} IS NOT NULL"  # noqa: S608


def view_bodies(catalog: str, schemas: CanonicalSchemas) -> Mapping[str, str]:
    """The view's body: one SELECT for each cloud, as one set of rows."""
    catalog, schemas = validated_names(catalog, schemas)
    log = batch_log_table(catalog, schemas)
    parts: List[str] = []
    for token in MESSAGING_SOURCE_TOKENS:
        table = clean_table(catalog, schemas, token)
        latest = latest_source_batch_sql(KIND_RECORDS, table, log, TOKEN_SOURCES[token])
        parts.append(_rows_of(token, table, latest))
    return {VIEW_MESSAGING_CURRENT: " UNION ALL ".join(parts)}


class MessagingViews:
    """The view as a set of derived views Task 5 refreshes. It owns no table and
    records nothing of a batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in MESSAGING_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the view reads the cleansed tables as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the view says nothing of a batch that is audited."""
