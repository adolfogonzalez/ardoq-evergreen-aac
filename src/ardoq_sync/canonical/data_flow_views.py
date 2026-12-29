"""Data flows and connections as Gold views, each with how it is known (ADR 0074).

Four views, built from the rules of ``ardoq_sync.data_flows.rules``:

- the detail: every flow, lineage, dependency and observed connection between
  two entities, one row for each, with its grade, the applications of
  its two ends and what is known of the data. An observed connection carries
  the address, ports and processes it was seen with, so the view is for the
  readers of the exposure views;
- the application summary: each pair of applications with what is recorded and
  what was observed between them, compared. It holds no address, host name or
  process and is for every consumer;
- the coverage: each application once, with how much is known of it and
  whether its machines were analysed at all, so that an application without a
  row in the summary is not taken for one that talks to nobody;
- the permitted access: what an identity may reach. A permission is never a
  flow and is in no other view.

The rows of an observed connection come from the VMware dependencies view and
from what the logs of a cloud showed of its records (ADR 0080), and those of
everything else from the current relationships, so nothing is read a second
time. A connection is lifted to the applications of its two ends: an
entity that is a Business Application, or one such an application is linked to
by the relationship types the rules name, at most one containment further. An
entity several applications are linked to gives a row for each, marked
ambiguous. An address the source that saw it ties to no record of its own is
the ServiceNow record that holds it when exactly one does, and an unidentified
address otherwise. A host name is the record whose provider states that very
name of it when exactly one record does (ADR 0083), and tied to nothing
otherwise, however much it looks like a name of the estate.

The caller of a connection is not taken for the sender of data: an observed
connection says which end opened it and nothing of the data or its direction.

The views are refreshed with the other Gold views whatever the sync's feature
flags say. Statement text is built only from constants, the checked rules and
validated names.
"""

from typing import Dict, List, Mapping, Sequence, Tuple

from ardoq_sync.canonical.gold_reconciliation import (
    VIEW_ENTITY_CURRENT,
    VIEW_RELATIONSHIPS_CURRENT,
)
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.layout import (
    ACTIVE,
    DEFAULT_POLICY,
    NONE,
    CanonicalSchemas,
)
from ardoq_sync.canonical.observed_connection_sql import (
    OBSERVED_COLUMNS,
    connections_sql,
    field_text,
    newest_batch,
    stated_hosts_sql,
    token_of,
    watched_sql,
)
from ardoq_sync.canonical.relationships import CONTAINS
from ardoq_sync.canonical.statements import quoted, validated_names
from ardoq_sync.canonical.survivorship import ROLLED_UP_RANK_PATH, ROLLED_UP_SOURCE
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.data_flows import rules as flow_rules
from ardoq_sync.data_flows.rules import (
    ACCESS_GRANTS_FIELD,
    CMDB_ADDRESS_FIELD,
    CMDB_CANONICAL_ADDRESS_FIELD,
    DATA_BOTH_WAYS,
    DATA_FROM_TO,
    DECLARED_CONNECTION,
    DECLARED_CONNECTIONS_FIELD,
    DECLARED_FLOWS_FIELD,
    DEPENDENCY,
    FLOW_BOTH,
    FLOW_DIRECTION_KEY,
    FLOW_DIRECTIONS,
    FLOW_PROTOCOL_KEY,
    FLOW_TARGET_KEY,
    FLOW_TO_FROM,
    FLOW_TYPE_KEY,
    FROM_TARGET,
    GRADE_BASIS,
    LINEAGE,
    NOT_REPORTED,
    OBSERVED_TYPE,
    OTHER_PROTOCOL,
    READ_STATES,
    RECORDED,
    STATE_NOT_READ,
    STATE_NOT_REPORTED,
    STATE_PARTLY_READ,
    STATE_REPORTED,
    FlowRules,
    SharedService,
    StatedSource,
)
from ardoq_sync.store.uc_semantics import Relation, Semantics, semantics_for

VIEW_DATA_FLOWS_CURRENT = "vw_data_flows_current"
VIEW_APPLICATION_DATA_FLOWS_CURRENT = "vw_application_data_flows_current"
VIEW_APPLICATION_FLOW_COVERAGE_CURRENT = "vw_application_flow_coverage_current"
VIEW_PERMITTED_ACCESS_CURRENT = "vw_permitted_access_current"
# The detail first: the summary and the coverage read it.
DATA_FLOW_VIEWS: Tuple[str, ...] = (
    VIEW_DATA_FLOWS_CURRENT,
    VIEW_APPLICATION_DATA_FLOWS_CURRENT,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
    VIEW_PERMITTED_ACCESS_CURRENT,
)
# The views that hold an address, a port or a process: for the exposure readers.
DATA_FLOW_DETAIL_VIEWS: Tuple[str, ...] = (VIEW_DATA_FLOWS_CURRENT,)
DATA_FLOW_SHARED_VIEWS: Tuple[str, ...] = tuple(
    name for name in DATA_FLOW_VIEWS if name not in DATA_FLOW_DETAIL_VIEWS
)

_ARCHITECTURE = "architectureascode"
_SERVICENOW = "servicenow"
_COLLIBRA = "collibra"
SERVICENOW_SOURCE = "ServiceNow"
_OTHER = f"'{OTHER_PROTOCOL}'"

DIRECTION_FROM_TO = "From to"
DIRECTION_BOTH_WAYS = "Both ways"
_DIRECTION_WORDS: Mapping[str, str] = {
    DATA_FROM_TO: DIRECTION_FROM_TO,
    DATA_BOTH_WAYS: DIRECTION_BOTH_WAYS,
}

ATTRIBUTED = "Attributed"
INHERITED = "Inherited from parent"
AMBIGUOUS = "Ambiguous"
MANY_APPLICATIONS = "Many applications"
NOT_ATTRIBUTED = "Not attributed"
# How an entity is tied to an application, nearest first: it is the
# application, a source links it to one, or its parent is linked to one.
_LIFT_OWN, _LIFT_LINKED, _LIFT_INHERITED = 0, 1, 2

BY_RECORD = "Source record"
BY_ADDRESS = "Address"
BY_STATED_HOST = "Stated host name"
UNIDENTIFIED = "Unidentified address"
# Application telemetry names what was called by a host name or by its kind
# alone: a kind ties it to nothing, and a name only where a provider states it.
UNIDENTIFIED_TARGET = "Unidentified target"

RECORDED_AND_OBSERVED = "RECORDED AND OBSERVED"
RECORDED_SHARED_ONLY = "RECORDED AND SHARED SERVICE OBSERVED"
RECORDED_ONLY = "RECORDED ONLY"
OBSERVED_ONLY = "OBSERVED ONLY"
CONNECTION_OBSERVED = "DECLARED CONNECTION OBSERVED"
CONNECTION_ONLY = "DECLARED CONNECTION ONLY"
DEPENDENCY_ONLY = "DEPENDENCY ONLY"
COMPARISONS: Tuple[str, ...] = (
    RECORDED_AND_OBSERVED,
    RECORDED_SHARED_ONLY,
    RECORDED_ONLY,
    CONNECTION_OBSERVED,
    CONNECTION_ONLY,
    OBSERVED_ONLY,
    DEPENDENCY_ONLY,
)

FOUND = "Found"
NONE_FOUND = "None found"
PARTLY_REPORTED = "Partly reported"
PARTLY_READ = STATE_PARTLY_READ
# Beside the name of a source that read only a part of an application's flows.
PARTLY = " (partly)"
NOT_READ = STATE_NOT_READ
# What the coverage says where no source that records flows was read for an application.
NO_SOURCE = "None"
YES, NO = "Yes", "No"

# The text of a flow an architecture file declares, by the column that shows it.
_DECLARED_COLUMNS: Mapping[str, str] = {
    "data_exchanged": "data",
    "flow_sensitivity": "sensitivity",
    "flow_style": "style",
    "flow_protocol": "protocol",
    "flow_protocol_declared": "protocol",
    "flow_authentication": "authentication",
    "flow_purpose": "purpose",
}
# The direction a declaration states, read beside its columns and shown in none.
_DECLARED_DIRECTION = "declared_direction"
_LIFTED_COLUMNS: Tuple[str, ...] = (
    "from_application_enterprise_entity_id",
    "to_application_enterprise_entity_id",
    "application_attribution",
)
_ENDS: Tuple[str, ...] = ("from_enterprise_entity_id", "to_enterprise_entity_id", *_LIFTED_COLUMNS)
_SEEN: Tuple[str, ...] = ("contributing_sources", "first_seen_at", "last_seen_batch_id")
DATA_FLOWS_COLUMNS: Tuple[str, ...] = (
    "evidence_grade",
    "basis",
    "relationship_type",
    *_ENDS,
    "to_identified_by",
    "data_direction",
    "data_exchanged",
    "flow_sensitivity",
    "suggested_sensitivity",
    "suggestion_basis",
    "flow_style",
    "flow_protocol",
    "flow_protocol_declared",
    "flow_authentication",
    "flow_purpose",
    *OBSERVED_COLUMNS,
    "observations",
    "shared_service",
    *_SEEN,
    "observed_window_days",
)
_COUNTS: Tuple[str, ...] = (
    "recorded_flows",
    "lineage_flows",
    "observed_connections",
    "recorded_dependencies",
)
APPLICATION_DATA_FLOWS_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "counterpart_enterprise_entity_id",
    "comparison",
    *_COUNTS,
    "shared_service_connections",
    "outbound_flows",
    "inbound_flows",
    "data_exchanged",
    "flow_sensitivity",
    "suggested_sensitivity",
    "ambiguous_attribution",
    "inherited_attribution",
    *_SEEN,
    "observed_window_days",
    "declared_connections",
)
APPLICATION_FLOW_COVERAGE_COLUMNS: Tuple[str, ...] = (
    "application_enterprise_entity_id",
    "recorded_status",
    "flow_sources_read",
    "observation_status",
    *_COUNTS,
    "shared_service_connections",
    "unidentified_addresses",
    "machines",
    "machines_reported",
    "hosts_not_observed",
    "observed_window_days",
    "declared_connections",
)
PERMITTED_ACCESS_COLUMNS: Tuple[str, ...] = (
    "evidence_grade",
    "basis",
    "relationship_type",
    *_ENDS,
    *_SEEN,
)
VIEW_COLUMNS: Mapping[str, Tuple[str, ...]] = {
    VIEW_DATA_FLOWS_CURRENT: DATA_FLOWS_COLUMNS,
    VIEW_APPLICATION_DATA_FLOWS_CURRENT: APPLICATION_DATA_FLOWS_COLUMNS,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT: APPLICATION_FLOW_COVERAGE_COLUMNS,
    VIEW_PERMITTED_ACCESS_CURRENT: PERMITTED_ACCESS_COLUMNS,
}


def _listed(values: Sequence[str]) -> str:
    return ", ".join(values)


def _comments(rules: FlowRules) -> Dict[str, str]:
    grades = "; ".join(
        f"{grade} for {_listed(rules.types_of(grade))}" for grade in (RECORDED, LINEAGE, DEPENDENCY)
    )
    services = _listed([service.category for service in rules.shared_services])
    recording = _listed([source.source for source in rules.recording_sources])
    observing = _listed([source.source for source in rules.observing_sources])
    limit = rules.max_applications_per_end
    return {
        "evidence_grade": (
            f"How the row is known: {grades}; {rules.declared_flow_grade} too for a "
            "relationship of any type an architecture file declares a flow on; "
            f"{rules.observed_grade} where a machine, a monitored application or a Kubernetes "
            "workload was seen to call another, which for a flow log says that the call was "
            "allowed on its way and not that the other end took it; "
            f"{DECLARED_CONNECTION} for a connection a CALM file declares that no flow of the "
            "file crosses, on a relationship of no type graded here; "
            f"{rules.permitted_grade} in the view of permitted access only. A dependency "
            "claims no data, and an observed connection says nothing of the data. A flow "
            "an architecture file declares on a relationship of a type graded otherwise is "
            f"{rules.declared_flow_grade} too: the declaration is the statement."
        ),
        "basis": (
            "What the grade rests on: declared, when a person or a catalogue said so; "
            "lineage, when a platform recorded data moving; observed, when traffic was seen; "
            "permission, when an identity source says one thing may reach another, which is "
            "no statement that data moves."
        ),
        "declared_connections": (
            f"Connections of grade {DECLARED_CONNECTION}, each once: a design declares that the "
            "two connect or interact, and none of its flows says what moves between them, so "
            "it is counted as no flow. Only a CALM file declares a connection as one; a "
            "relationship of another architecture file without a flow is not counted."
        ),
        "relationship_type": (
            "The type of the canonical relationship the row is, or "
            f"{OBSERVED_TYPE} for a connection that was seen."
        ),
        "from_enterprise_entity_id": (
            "The entity the row starts from: the sender of a recorded flow or of lineage, "
            "the end that needs the other of a dependency, the caller of an observed "
            "connection, the identity of a permission. A declared flow that states its "
            "direction starts at the end it says sends. Join to "
            "vw_canonical_entity_current on enterprise_entity_id."
        ),
        "to_enterprise_entity_id": (
            "The entity the row ends at: the receiver, the end that is needed, the end that "
            "was called, or the resource a permission reaches. Null for an address no "
            "record could be found for."
        ),
        "from_application_enterprise_entity_id": (
            "The Business Application of the entity the row starts from: the entity "
            "itself, or the application linked to it by one of "
            f"{_listed(rules.application_links)}, or the application its parent is linked "
            f"to. Null when no application is, and when more than {limit} are."
        ),
        "to_application_enterprise_entity_id": (
            "The Business Application of the entity the row ends at, found the same way."
        ),
        "application_attribution": (
            f"{ATTRIBUTED} when each end is its one application or a source links it to "
            f"one; {INHERITED} when an end has its application only because its parent is "
            "linked to one, which no source states of the end itself; "
            f"{AMBIGUOUS} when an end is linked to several applications, and then there is "
            f"a row for each and none of them is certain; {MANY_APPLICATIONS} (n) when an "
            f"end is linked to more than {limit}, and then the row is kept once, names no "
            f"application for that end and says how many there are; {NOT_ATTRIBUTED} when "
            "an end has none."
        ),
        "to_identified_by": (
            f"How the end was found: {BY_RECORD} for a record a source names; {BY_ADDRESS} "
            "for an address the source that saw it ties to no record, and that exactly one "
            "ServiceNow record holds; "
            f"{BY_STATED_HOST} for a host name the provider of exactly one record states as "
            "its own; "
            f"{UNIDENTIFIED} for an address no record, or more than one, holds, and for one "
            "whose cloud knows a holder the platform could not settle; "
            f"{UNIDENTIFIED_TARGET} where the source gives only a host name that "
            "no record or more than one states, or the kind of the call. A NAT gateway, a load "
            "balancer or another shared address is never looked behind: the row ends at "
            "its record where a log names it by ID and at the address otherwise. "
            "Addresses are compared in one writing: IPv4 without padding, "
            "IPv6 compressed and in lower case. A record that holds a list of "
            "addresses is matched by none."
        ),
        "data_direction": (
            f"Which way the data moves: {DIRECTION_FROM_TO}, {DIRECTION_BOTH_WAYS}, or "
            f"{NOT_REPORTED}. An observed or declared connection and a dependency say "
            f"{NOT_REPORTED}: the end that opens a connection may read or write. A declared "
            "flow runs the way its file states, or as the type of its relationship does, or "
            "the way the relationship points where neither says."
        ),
        "data_exchanged": (
            f"The data that moves, as an architecture file declares it; {NOT_REPORTED} "
            "where no source says."
        ),
        "flow_sensitivity": (
            f"The sensitivity of the data, one of {_listed(rules.sensitivities)}, as an "
            f"architecture file declares it for the flow; {NOT_REPORTED} where none does. "
            "Never worked out from the two ends. Two declarations of one relationship are "
            "two rows, each with its own."
        ),
        "suggested_sensitivity": (
            "A suggestion, not a finding: may carry <level> data, where no source states "
            "the sensitivity and the end reached holds data of a known classification. "
            "Null where there is nothing to suggest. Only a person or a recorded flow "
            "makes it the sensitivity of the flow."
        ),
        "suggestion_basis": (
            "Why the suggestion is made: the classification of the entity the row ends at, "
            "and the source that states it, or that the level was rolled up from the data "
            "the entity holds and is stated of none of it."
        ),
        "flow_style": (
            f"How the two ends exchange: one of {_listed(rules.styles)}, as an architecture "
            f"file declares it; {NOT_REPORTED} otherwise."
        ),
        "flow_protocol": (
            "The protocol an architecture file declares for the flow or the connection, one of "
            f"{_listed(rules.protocols)}, case ignored; {OTHER_PROTOCOL} for any other; "
            f"{NOT_REPORTED} where none is declared. An observed connection gives its "
            "ports instead."
        ),
        "flow_protocol_declared": (
            "The protocol as the architecture file wrote it, free text; null where none "
            "is declared."
        ),
        "flow_authentication": (
            f"How the two ends authenticate, as declared; {NOT_REPORTED} otherwise. "
            "Never a credential."
        ),
        "flow_purpose": f"What the flow is for, as declared; {NOT_REPORTED} otherwise.",
        "destination_address": (
            "The IP address an observed connection went to, when reported; null on any "
            "other row. Network metadata of the estate."
        ),
        "destination_name": (
            "The host name a monitored application called, as its telemetry gives it, "
            "without path, parameter or user, or the name of the service a Kubernetes "
            "workload called that no workload is tied to; null on any other row. It ties the "
            "row to a record only where the provider of that one record states this very name, "
            "never by how it is built. Network metadata of the estate."
        ),
        "destination_ports": (
            "The destination ports an observed connection was seen on. The flow logs of AWS "
            "do not say who opened a connection, so a service on a port of 32768 or above "
            "that was reached from one lower port, or several such services that one address "
            "reached from at most 20, can be read the wrong way round: the row then runs "
            "from the service to the port of its caller. So can a connection opened from a port "
            "below 512, as a server of FTP in active mode opens one from port 20: the end it "
            "called is then shown as the caller, on port 20."
        ),
        "observed_protocols": (
            "What the logs of a cloud say the connection was: TCP or UDP from a flow log, or the "
            "kind of call from application telemetry, of a closed list and Other for the "
            "rest; null on any other row, and where the traces of a service were read, which "
            "do not say."
        ),
        "source_processes": "The processes on the calling machine seen to open the connection.",
        "destination_processes": "The processes on the machine called seen to answer.",
        "observation_note": (
            "What has to be known to read an observed connection right, null where there is "
            "nothing: that the service that called, or the one called, is stated by several "
            "Kubernetes workloads of one application, and the traces do not say which of them "
            "it was, so that the connection is stated of each; or that the service called was "
            "not seen calling, so that it may be a store or a queue of that name."
        ),
        "observations": (
            "How many rows of the export or the log the connection was seen in; null unless "
            "observed, and for a connection from the traces of a Kubernetes workload, whose "
            "source says that a call was seen and not how often. It says that the connection was "
            "seen and how firmly, never how much was sent: telemetry is sampled and a flow log "
            "row stands for many packets. A row is an attempt that the side of the caller "
            "allowed: a call that failed counts too."
        ),
        "shared_service": (
            f"The shared service the row is a connection to, one of {services}, by the "
            "ports it was seen on or the application at either end; null for any other "
            "row. Such a row is kept here; in the application summary it is counted "
            "apart and is no observation of a flow."
        ),
        "contributing_sources": "The sources that assert the row.",
        "first_seen_at": (
            "When the relationship was first recorded; null for an observed connection, "
            "of which only the newest reading is kept."
        ),
        "last_seen_batch_id": "The newest run a source asserted the row in.",
        "observed_window_days": (
            "The days of traffic the observation covers, counted back from its reading, and "
            "no more than the log is known to hold. A connection that the log of the other end, "
            "or another log, shows for longer than that of its caller has the longer time, and so "
            "has one whose oldest record is a part of a day older than the whole days stated of "
            "its caller; "
            "null where nothing was observed. For a pair of applications the longest of its "
            "connections, and in the coverage the shortest of what was analysed, since only "
            "within it does no connection mean that none was seen. A job that runs less "
            "often may not be in it."
        ),
        "application_enterprise_entity_id": (
            "The Business Application the row is about. Join to "
            "vw_canonical_entity_current on enterprise_entity_id."
        ),
        "counterpart_enterprise_entity_id": (
            "The other Business Application. Each pair has two rows, one from each side."
        ),
        "comparison": (
            f"{RECORDED_AND_OBSERVED} when a flow is recorded or in lineage and a "
            f"connection was seen; {RECORDED_SHARED_ONLY} when the only connections seen "
            "between the two were on the ports of a shared service, which shows the two "
            f"talk and not that the flow runs; {RECORDED_ONLY} when no connection at all "
            "was seen, which may mean the flow is retired, the tools cannot see it or the "
            f"machines were not analysed (see the coverage); {CONNECTION_OBSERVED} when a design "
            f"declares a connection, says no flow of it, and one was seen; {CONNECTION_ONLY} when "
            f"none was; {OBSERVED_ONLY} when a "
            "connection was seen that nobody recorded, a candidate for the data "
            f"catalogue; {DEPENDENCY_ONLY} when a source says one needs the other and "
            "nothing more is known."
        ),
        "recorded_flows": (
            f"Flows of grade {RECORDED}, each declaration once. In the coverage, whoever "
            "the other end is, a shared service included."
        ),
        "lineage_flows": f"Flows of grade {LINEAGE}, each once.",
        "observed_connections": (
            f"Connections of grade {rules.observed_grade} that are to no shared service, "
            "each once: a connection of a machine several applications share is one "
            "connection for each of them."
        ),
        "recorded_dependencies": f"Dependencies of grade {DEPENDENCY}, each once.",
        "outbound_flows": (
            "Recorded flows and lineage in which the application sends: the direction of "
            "an observed connection or a dependency is not known and is in neither count."
        ),
        "inbound_flows": "Recorded flows and lineage in which the application receives.",
        "ambiguous_attribution": (
            f"{YES} when a row of the pair rests on an entity several applications are "
            f"linked to, so the pair may not be the right one; {NO} otherwise."
        ),
        "inherited_attribution": (
            f"{YES} when a row of the pair rests on an entity that has its application "
            f"only through its parent, which no source states of it; {NO} otherwise."
        ),
        "flow_sources_read": (
            f"The sources that record flows ({recording}) whose newest batch holds a "
            "record of the application or of its parts and read its flows or had none to "
            f"report, one that read a part of them marked{PARTLY}; {NO_SOURCE} when there "
            "is none."
        ),
        "hosts_not_observed": (
            f"Entities of the application of the classes {_listed(rules.host_classes)} "
            f"that no source that observes connections ({observing}) holds a record of: "
            "what they connect to is not known, whatever the other machines show."
        ),
        "recorded_status": (
            f"{FOUND} when a source records a flow or lineage of the application; "
            f"{NONE_FOUND} when a source that records flows read those of the application "
            f"or of its parts and recorded none; {PARTLY_READ} when the most any such "
            "source says is that it read a part of them, which is no finding that there "
            f"is none; {NOT_REPORTED} when such a source holds "
            f"the application and says it had nothing it could report; {NOT_READ} when no "
            "source that records flows read them for the application, which is no finding "
            "that it has none."
        ),
        "observation_status": (
            f"Whether connections of the application were looked for: {STATE_REPORTED} "
            "when every machine, monitored application or Kubernetes workload of it in a source "
            f"that observes connections ({observing}) was analysed whole and hosts_not_observed "
            "is 0, and only then does no observed connection mean none was seen in the window; "
            f"{PARTLY_REPORTED} when some were analysed, or were in part (one seen only "
            "from the other end of a call among them), and others, or "
            f"hosts no such source holds, were not; {NOT_REPORTED} when none was: a log "
            f"shows only what logging is on for; {NOT_READ} when none of it is in such a "
            "source, or what was asked did not answer."
        ),
        "shared_service_connections": (
            "Observed connections that are to a shared service, each once; they are in "
            "no other count and are no observation of a flow."
        ),
        "unidentified_addresses": (
            "Distinct addresses the application was seen to call that are tied to no "
            "record, and host names it was seen to call that are tied to none."
        ),
        "machines": (
            "Machines, monitored applications and Kubernetes workloads of the application "
            "in a source that "
            f"observes connections ({observing}) whose record says whether it was analysed."
        ),
        "machines_reported": "Those of them the analysis reported on whole.",
    }


def _quoted_list(values: Sequence[str]) -> str:
    """The values as SQL literals. Each is a word of the checked rules or a
    constant of this module: none holds a quote or a backslash."""
    return ", ".join(f"'{value}'" for value in values)


def _case(column: str, branches: Mapping[str, str], otherwise: str) -> str:
    whens = " ".join(f"WHEN '{value}' THEN '{result}'" for value, result in branches.items())
    return f"CASE {column} {whens} ELSE '{otherwise}' END"


def _common(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    """The common table expressions every view starts from: the current
    entities, the applications among them, the current relationships and the
    applications each entity is lifted to, with how and how many."""
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    relationship = quoted(catalog, schemas.gold, VIEW_RELATIONSHIPS_CURRENT)
    links = _quoted_list(rules.application_links)
    # An application is its own; what it is linked to is its part, unless that
    # is an application itself.
    direct = (
        f"SELECT r.target_id AS entity_id, r.source_id AS application_id, {_LIFT_LINKED} AS kind "  # noqa: S608
        "FROM relationships r JOIN applications a ON a.application_id = r.source_id "
        "LEFT JOIN applications own ON own.application_id = r.target_id "
        f"WHERE r.relationship_type IN ({links}) AND own.application_id IS NULL"
    )
    contained = (
        "SELECT c.target_id AS entity_id, r.source_id AS application_id, "  # noqa: S608
        f"{_LIFT_INHERITED} AS kind FROM relationships r "
        "JOIN applications a ON a.application_id = r.source_id "
        "JOIN relationships c ON c.source_id = r.target_id "
        f"AND c.relationship_type = '{CONTAINS}' "
        "LEFT JOIN applications mid ON mid.application_id = r.target_id "
        "LEFT JOIN applications own ON own.application_id = c.target_id "
        f"WHERE r.relationship_type IN ({links}) AND mid.application_id IS NULL "
        "AND own.application_id IS NULL"
    )
    return (
        "WITH entities AS (SELECT enterprise_entity_id, canonical_name, dog_tag_apm, "  # noqa: S608
        "csdm_class, data_sensitivity, "
        "try_element_at(_attr_provenance, 'data_sensitivity') AS sensitivity_source "
        f"FROM {entity} WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id FROM entities "
        f"WHERE csdm_class = '{BUSINESS_APPLICATION}'), "
        "relationships AS (SELECT relationship_type, source_enterprise_entity_id AS source_id, "
        "target_enterprise_entity_id AS target_id, contributing_sources, first_seen_at, "
        f"last_seen_batch_id FROM {relationship}), "
        # The nearest way an entity is tied to an application says how.
        "lifted AS (SELECT entity_id, application_id, min(kind) AS kind FROM ("
        f"SELECT application_id AS entity_id, application_id, {_LIFT_OWN} AS kind "
        f"FROM applications UNION ALL {direct} UNION ALL {contained}) "
        "GROUP BY entity_id, application_id), "
        "lift_count AS (SELECT entity_id, count(1) AS applications FROM lifted "
        "GROUP BY entity_id), "
        # Above the limit an end is not multiplied by its applications: its row
        # is kept once and says how many there are.
        "lift AS (SELECT l.entity_id, l.application_id, l.kind, n.applications FROM lifted l "
        "JOIN lift_count n ON n.entity_id = l.entity_id "
        f"WHERE n.applications <= {rules.max_applications_per_end})"
    )


def _attribution(rules: FlowRules) -> str:
    """How the two ends of a row joined to ``lift fa``, ``lift ta`` and their
    counts ``fn`` and ``tn`` were tied to their applications."""
    limit = rules.max_applications_per_end
    many = "greatest(coalesce(fn.applications, 0), coalesce(tn.applications, 0))"
    return (
        f"CASE WHEN {many} > {limit} "
        f"THEN concat('{MANY_APPLICATIONS} (', CAST({many} AS STRING), ')') "
        "WHEN coalesce(fa.applications, 0) > 1 OR coalesce(ta.applications, 0) > 1 "
        f"THEN '{AMBIGUOUS}' WHEN fa.application_id IS NULL OR ta.application_id IS NULL "
        f"THEN '{NOT_ATTRIBUTED}' WHEN fa.kind = {_LIFT_INHERITED} OR ta.kind = {_LIFT_INHERITED} "
        f"THEN '{INHERITED}' ELSE '{ATTRIBUTED}' END"
    )


_LIFT_JOINS = (
    "LEFT JOIN lift fa ON fa.entity_id = {start} "
    "LEFT JOIN lift ta ON ta.entity_id = {end} "
    "LEFT JOIN lift_count fn ON fn.entity_id = {start} "
    "LEFT JOIN lift_count tn ON tn.entity_id = {end} "
)


def _protocol(text: str, rules: FlowRules) -> str:
    """The declared protocol as the closed list writes it, case ignored, or
    that it is another; null where none is declared."""
    known = " ".join(f"WHEN '{name.lower()}' THEN '{name}'" for name in rules.protocols)
    listed = f"CASE lower({text}) {known} ELSE '{OTHER_PROTOCOL}' END" if known else ""
    return f"CASE WHEN {text} IS NOT NULL THEN {listed or _OTHER} END"


def _declared(catalog: str, schemas: CanonicalSchemas, rules: FlowRules, xref: str) -> str:
    """The flows the architecture files declare, between the entities of their
    two ends, by relationship type: a row for each distinct declaration. Two
    declarations of one relationship are two rows, and no field of one is ever
    shown beside a field of the other."""
    table, newest = newest_batch(catalog, schemas, _ARCHITECTURE)
    closed: Mapping[str, Sequence[str]] = {
        "sensitivity": rules.sensitivities,
        "style": rules.styles,
        FLOW_DIRECTION_KEY: FLOW_DIRECTIONS,
    }

    def read(key: str) -> str:
        text = f"nullif(trim(get_json_object(flow, '$.{key}')), '')"
        if key in closed:
            # A value outside the vocabulary is no value: it is never shown.
            return f"CASE WHEN {text} IN ({_quoted_list(closed[key])}) THEN {text} END"
        return text

    reads = {column: read(key) for column, key in _DECLARED_COLUMNS.items()}
    reads["flow_protocol"] = _protocol(read("protocol"), rules)
    reads[_DECLARED_DIRECTION] = read(FLOW_DIRECTION_KEY)
    fields = ", ".join(f"{text} AS {column}" for column, text in reads.items())
    names = ", ".join(f"f.{column}" for column in reads)
    flows = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{DECLARED_FLOWS_FIELD}'), 'ARRAY<STRING>')"
    )
    return (
        "SELECT DISTINCT a.enterprise_entity_id AS source_id, "  # noqa: S608
        f"b.enterprise_entity_id AS target_id, f.relationship_type, {names} "
        "FROM (SELECT source_system, source_record_id, "
        f"get_json_object(flow, '$.{FLOW_TARGET_KEY}') AS target_record_id, "
        f"get_json_object(flow, '$.{FLOW_TYPE_KEY}') AS relationship_type, {fields} "
        f"FROM (SELECT source_system, source_record_id, explode({flows}) AS flow "
        f"FROM {table} WHERE {newest})) f "
        f"JOIN {xref} a ON a.source_system = f.source_system "
        "AND a.source_record_id = f.source_record_id "
        f"JOIN {xref} b ON b.source_system = f.source_system "
        "AND b.source_record_id = f.target_record_id"
    )


def _connected(catalog: str, schemas: CanonicalSchemas, rules: FlowRules, xref: str) -> str:
    """The connections a design declares and no flow of it crosses, on a current
    relationship whose type has no grade of its own: nothing but that they
    connect, and the protocol where it is stated (ADR 0083). The same type ties
    risks, technologies and hosting, which their source never lists here."""
    table, newest = newest_batch(catalog, schemas, _ARCHITECTURE)
    listed = (
        "from_json(get_json_object(attributes_json, "
        f"'$.extra_fields.{DECLARED_CONNECTIONS_FIELD}'), 'ARRAY<STRING>')"
    )

    def read(key: str) -> str:
        return f"nullif(trim(get_json_object(connection, '$.{key}')), '')"

    protocols = {
        "flow_protocol": _protocol("c.protocol", rules),
        "flow_protocol_declared": "c.protocol",
    }
    declared = ", ".join(
        f"{protocols.get(column, 'CAST(NULL AS STRING)')} AS {column}"
        for column in _DECLARED_COLUMNS
    )
    unseen = ", ".join(f"CAST(NULL AS STRING) AS {column}" for column in OBSERVED_COLUMNS)
    return (
        f"SELECT r.source_id AS from_id, r.target_id AS to_id, '{BY_RECORD}' AS to_identified_by, "  # noqa: S608
        f"r.relationship_type, '{DECLARED_CONNECTION}' AS evidence_grade, "
        f"'{NOT_REPORTED}' AS data_direction, {declared}, {unseen}, "
        "CAST(NULL AS BIGINT) AS observations, r.contributing_sources, r.first_seen_at, "
        "r.last_seen_batch_id, CAST(NULL AS INT) AS observed_window_days "
        "FROM (SELECT DISTINCT a.enterprise_entity_id AS source_id, "
        "b.enterprise_entity_id AS target_id, l.relationship_type, l.protocol "
        "FROM (SELECT source_system, source_record_id, "
        f"{read(FLOW_TARGET_KEY)} AS target_record_id, "
        f"{read(FLOW_TYPE_KEY)} AS relationship_type, {read(FLOW_PROTOCOL_KEY)} AS protocol "
        f"FROM (SELECT source_system, source_record_id, explode({listed}) AS connection "
        f"FROM {table} WHERE {newest})) l "
        f"JOIN {xref} a ON a.source_system = l.source_system "
        "AND a.source_record_id = l.source_record_id "
        f"JOIN {xref} b ON b.source_system = l.source_system "
        "AND b.source_record_id = l.target_record_id) c "
        "JOIN relationships r ON r.source_id = c.source_id AND r.target_id = c.target_id "
        "AND r.relationship_type = c.relationship_type "
        f"WHERE r.relationship_type NOT IN ({_quoted_list(rules.graded_types)})"
    )


def _recorded(rules: FlowRules) -> str:
    """The current relationships that state a flow, lineage or a dependency,
    each from the end its type starts from, and a row for each flow an
    architecture file declares on one, which is a recorded flow whatever the
    type of the relationship."""
    reversed_types = [
        rule.relationship_type for rule in rules.types if rule.starts_from == FROM_TARGET
    ]
    by_type = (
        f"r.relationship_type IN ({_quoted_list(reversed_types)})" if reversed_types else "false"
    )
    is_declared = "d.source_id IS NOT NULL"
    stated = f"d.{_DECLARED_DIRECTION}"
    # A declaration that states its direction runs that way from the element
    # that declares it; one that does not starts where its type starts.
    starts_at_target = (
        f"CASE WHEN {stated} = '{FLOW_TO_FROM}' THEN true "
        f"WHEN {stated} IS NOT NULL THEN false ELSE {by_type} END"
    )
    graded = _case(
        "r.relationship_type",
        {rule.relationship_type: rule.grade for rule in rules.types},
        rules.declared_flow_grade,
    )
    grade = f"CASE WHEN {is_declared} THEN '{rules.declared_flow_grade}' ELSE {graded} END"
    of_type = _case(
        "r.relationship_type",
        {
            rule.relationship_type: _DIRECTION_WORDS.get(rule.data, NOT_REPORTED)
            for rule in rules.types
        },
        NOT_REPORTED,
    )
    # A declared flow on a type that states no direction runs the way it points.
    of_declared = _case(
        "r.relationship_type",
        {
            rule.relationship_type: _DIRECTION_WORDS[rule.data]
            for rule in rules.types
            if rule.data in _DIRECTION_WORDS
        },
        DIRECTION_FROM_TO,
    )
    direction = (
        f"CASE WHEN {stated} = '{FLOW_BOTH}' THEN '{DIRECTION_BOTH_WAYS}' "
        f"WHEN {stated} IS NOT NULL THEN '{DIRECTION_FROM_TO}' "
        f"WHEN {is_declared} THEN {of_declared} ELSE {of_type} END"
    )
    declared = ", ".join(f"d.{column}" for column in _DECLARED_COLUMNS)
    unseen = ", ".join(f"CAST(NULL AS STRING) AS {column}" for column in OBSERVED_COLUMNS)
    return (
        f"SELECT CASE WHEN {starts_at_target} THEN r.target_id ELSE r.source_id END AS from_id, "  # noqa: S608
        f"CASE WHEN {starts_at_target} THEN r.source_id ELSE r.target_id END AS to_id, "
        f"'{BY_RECORD}' AS to_identified_by, r.relationship_type, {grade} AS evidence_grade, "
        f"{direction} AS data_direction, {declared}, {unseen}, "
        "CAST(NULL AS BIGINT) AS observations, r.contributing_sources, r.first_seen_at, "
        "r.last_seen_batch_id, CAST(NULL AS INT) AS observed_window_days "
        "FROM relationships r LEFT JOIN declared d ON d.source_id = r.source_id "
        "AND d.target_id = r.target_id AND d.relationship_type = r.relationship_type "
        f"WHERE r.relationship_type IN ({_quoted_list(rules.graded_types)}) "
        f"OR {is_declared}"
    )


def _observed(catalog: str, schemas: CanonicalSchemas, rules: FlowRules, xref: str) -> str:
    """Each connection a source saw a record make, between the entities of the
    two records, or to the ServiceNow record that alone holds the address
    called, or to the record whose provider alone states the host name called,
    or to nothing that is known. An address the reader could not settle is not
    looked up: that one record holds it does not say it was called."""
    table, newest = newest_batch(catalog, schemas, _SERVICENOW)
    # The one writing the connector gives an address; a record staged before it
    # did is compared in lower case, as the address called is.
    address = (
        f"coalesce({field_text(CMDB_CANONICAL_ADDRESS_FIELD)}, "
        f"lower({field_text(CMDB_ADDRESS_FIELD)}))"
    )
    # An address two records hold names neither of them.
    holders = (
        "SELECT ip_address, min(source_record_id) AS source_record_id FROM ("  # noqa: S608
        f"SELECT source_record_id, {address} AS ip_address FROM {table} WHERE {newest}) "
        "WHERE ip_address IS NOT NULL GROUP BY ip_address HAVING count(1) = 1"
    )
    undeclared = ", ".join(f"CAST(NULL AS STRING) AS {column}" for column in _DECLARED_COLUMNS)
    seen = ", ".join(f"v.{column}" for column in OBSERVED_COLUMNS)
    return (
        "SELECT m.enterprise_entity_id AS from_id, "  # noqa: S608
        "coalesce(dm.enterprise_entity_id, sx.enterprise_entity_id, hx.enterprise_entity_id) "
        f"AS to_id, CASE WHEN dm.enterprise_entity_id IS NOT NULL THEN '{BY_RECORD}' "
        f"WHEN sx.enterprise_entity_id IS NOT NULL THEN '{BY_ADDRESS}' "
        f"WHEN hx.enterprise_entity_id IS NOT NULL THEN '{BY_STATED_HOST}' "
        f"WHEN v.destination_address IS NULL THEN '{UNIDENTIFIED_TARGET}' "
        f"ELSE '{UNIDENTIFIED}' END AS to_identified_by, "
        f"'{OBSERVED_TYPE}' AS relationship_type, '{rules.observed_grade}' AS evidence_grade, "
        f"'{NOT_REPORTED}' AS data_direction, {undeclared}, {seen}, v.observations, "
        "array(v.source_system) AS contributing_sources, "
        "CAST(NULL AS TIMESTAMP) AS first_seen_at, v.batch_id AS last_seen_batch_id, "
        "v.window_days AS observed_window_days "
        f"FROM ({connections_sql(catalog, schemas, rules)}) v "
        f"JOIN {xref} m ON m.source_system = v.source_system "
        "AND m.source_record_id = v.caller_record_id "
        f"LEFT JOIN {xref} dm ON dm.source_system = v.source_system "
        "AND dm.source_record_id = v.destination_record_id "
        f"LEFT JOIN ({holders}) s ON v.destination_record_id IS NULL AND NOT v.unsettled "
        "AND s.ip_address = lower(trim(v.destination_address)) "
        f"LEFT JOIN {xref} sx ON sx.source_system = '{SERVICENOW_SOURCE}' "
        "AND sx.source_record_id = s.source_record_id "
        f"LEFT JOIN ({stated_hosts_sql(catalog, schemas)}) n ON v.destination_record_id IS NULL "
        "AND v.destination_address IS NULL AND n.host_name = lower(v.destination_name) "
        f"LEFT JOIN {xref} hx ON hx.source_system = n.source_system "
        "AND hx.source_record_id = n.source_record_id"
    )


def _rolled_up(catalog: str, schemas: CanonicalSchemas, xref: str) -> str:
    """The entities with a record whose sensitivity its source took from the
    data the record holds, and did not state of the record."""
    table, newest = newest_batch(catalog, schemas, _COLLIBRA)
    return (
        "SELECT DISTINCT x.enterprise_entity_id AS entity_id "  # noqa: S608
        f"FROM {table} c JOIN {xref} x ON x.source_system = c.source_system "
        f"AND x.source_record_id = c.source_record_id WHERE c.{newest} "
        f"AND try_cast(get_json_object(c.attributes_json, '{ROLLED_UP_RANK_PATH}') AS INT) "
        "IS NOT NULL"
    )


def _ports_pattern(service: SharedService) -> str:
    """A pattern true for a list of ports every one of which is the service's."""
    ports = "|".join(str(port) for port in service.ports)
    return f"^({ports})(, ({ports}))*$"


def _shared_service(services: Sequence[SharedService]) -> str:
    """The first shared service a row is a connection to, or null."""
    branches: List[str] = []
    for service in services:
        conditions: List[str] = []
        if service.ports:
            conditions.append(
                f"coalesce(f.destination_ports RLIKE '{_ports_pattern(service)}', false)"
            )
        if service.applications:
            names = _quoted_list(service.applications)
            conditions.extend(
                f"coalesce(lower({alias}.{column}) IN ({names}), false)"
                for alias in ("fe", "te")
                for column in ("canonical_name", "dog_tag_apm")
            )
        if conditions:
            branches.append(f"WHEN {' OR '.join(conditions)} THEN '{service.category}'")
    if not branches:
        return "CAST(NULL AS STRING)"
    return f"CASE {' '.join(branches)} END"


def _detail(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    suggestible = (
        "f.flow_sensitivity IS NULL "
        f"AND re.csdm_class IN ({_quoted_list(rules.suggest_from_classes)}) "
        f"AND re.data_sensitivity IN ({_quoted_list(rules.sensitivities)}) "
        f"AND coalesce(re.sensitivity_source, '{NONE}') NOT IN ('{NONE}', '{DEFAULT_POLICY}')"
    )
    basis = _case("f.evidence_grade", GRADE_BASIS, flow_rules.BASIS_DECLARED)
    select: Mapping[str, str] = {
        "evidence_grade": "f.evidence_grade",
        "basis": basis,
        "relationship_type": "f.relationship_type",
        "from_enterprise_entity_id": "f.from_id",
        "to_enterprise_entity_id": "f.to_id",
        "from_application_enterprise_entity_id": "fa.application_id",
        "to_application_enterprise_entity_id": "ta.application_id",
        "application_attribution": _attribution(rules),
        "to_identified_by": "f.to_identified_by",
        "data_direction": "f.data_direction",
        "suggested_sensitivity": (
            f"CASE WHEN {suggestible} THEN concat('may carry ', re.data_sensitivity, ' data') END"
        ),
        "suggestion_basis": (
            # A level Collibra rolled up from a system's tables is no statement
            # about the system, and is never worded as one (ADR 0073).
            f"CASE WHEN {suggestible} AND re.sensitivity_source = '{ROLLED_UP_SOURCE}' "
            "AND ru.entity_id IS NOT NULL THEN concat('The entity the row ends at holds data "
            f"classified ', re.data_sensitivity, ': {ROLLED_UP_SOURCE} states the level of the "
            "tables it holds and none of the entity itself. No source states what the row "
            f"carries.') WHEN {suggestible} THEN concat('The entity the row ends at is "
            "classified ', re.data_sensitivity, ' by ', re.sensitivity_source, "
            "'; no source states what the row carries.') END"
        ),
        # The text as it was declared, beside the protocol of the closed list.
        "flow_protocol_declared": "f.flow_protocol_declared",
        **{column: f"f.{column}" for column in (*OBSERVED_COLUMNS, "observations")},
        "shared_service": _shared_service(rules.shared_services),
        **{column: f"f.{column}" for column in (*_SEEN, "observed_window_days")},
    }
    columns = ", ".join(
        f"{select[name]} AS {name}"
        if name in select
        else f"coalesce(f.{name}, '{NOT_REPORTED}') AS {name}"
        for name in DATA_FLOWS_COLUMNS
    )
    return (
        f"{_common(catalog, schemas, rules)}, "  # noqa: S608
        f"declared AS ({_declared(catalog, schemas, rules, xref)}), "
        f"rolled_up AS ({_rolled_up(catalog, schemas, xref)}), "
        f"flows AS ({_recorded(rules)} UNION ALL {_connected(catalog, schemas, rules, xref)} "
        f"UNION ALL {_observed(catalog, schemas, rules, xref)}) "
        f"SELECT {columns} FROM flows f "
        f"{_LIFT_JOINS.format(start='f.from_id', end='f.to_id')}"
        "LEFT JOIN entities re ON re.enterprise_entity_id = f.to_id "
        "LEFT JOIN rolled_up ru ON ru.entity_id = f.to_id "
        "LEFT JOIN entities fe ON fe.enterprise_entity_id = fa.application_id "
        "LEFT JOIN entities te ON te.enterprise_entity_id = ta.application_id "
        # After a merge the two ends may be one entity, which is no flow.
        "WHERE f.to_id IS NULL OR f.from_id <> f.to_id"
    )


def _stated(column: str) -> str:
    """The distinct values of a column that say something, in order, as one text."""
    values = f"collect_set(CASE WHEN {column} <> '{NOT_REPORTED}' THEN {column} END)"
    return f"nullif(array_join(array_sort({values}), '; '), '')"


# The two sides a row of the detail is read from, so that it is read once.
_SIDES = "(SELECT true AS starts_here UNION ALL SELECT false AS starts_here) side"
_APPLICATION_OF_SIDE = (
    "CASE WHEN side.starts_here THEN d.from_application_enterprise_entity_id "
    "ELSE d.to_application_enterprise_entity_id END"
)
_ENTITY_OF_SIDE = (
    "CASE WHEN side.starts_here THEN d.from_enterprise_entity_id ELSE d.to_enterprise_entity_id END"
)
_NOT_SHARED = "shared_service IS NULL"
_SHARED = "shared_service IS NOT NULL"


def _count_of(grade: str, extra: str = "") -> str:
    also = f" AND {extra}" if extra else ""
    return f"count(CASE WHEN evidence_grade = '{grade}'{also} THEN 1 END)"


def _any(value: str) -> str:
    return (
        f"max(CASE WHEN {_NOT_SHARED} AND application_attribution = '{value}' "
        f"THEN '{YES}' ELSE '{NO}' END)"
    )


def _summary(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    detail = quoted(catalog, schemas.gold, VIEW_DATA_FLOWS_CURRENT)
    kept = (
        "d.from_application_enterprise_entity_id IS NOT NULL "
        "AND d.to_application_enterprise_entity_id IS NOT NULL "
        "AND d.from_application_enterprise_entity_id <> d.to_application_enterprise_entity_id"
    )
    carried = (
        "d.evidence_grade, d.data_direction, d.data_exchanged, d.flow_sensitivity, "
        "d.suggested_sensitivity, d.application_attribution, d.shared_service, "
        "d.contributing_sources, d.first_seen_at, d.last_seen_batch_id, d.observed_window_days"
    )
    states_data = f"{_NOT_SHARED} AND evidence_grade IN ('{RECORDED}', '{LINEAGE}')"
    both = f"data_direction = '{DIRECTION_BOTH_WAYS}'"
    one_way = f"data_direction = '{DIRECTION_FROM_TO}'"
    observed = rules.observed_grade
    counted = (
        "SELECT application_id, counterpart_id, "  # noqa: S608
        f"{_count_of(RECORDED, _NOT_SHARED)} AS recorded_flows, "
        f"{_count_of(LINEAGE, _NOT_SHARED)} AS lineage_flows, "
        f"{_count_of(observed, _NOT_SHARED)} AS observed_connections, "
        f"{_count_of(DEPENDENCY, _NOT_SHARED)} AS recorded_dependencies, "
        f"{_count_of(observed, _SHARED)} AS shared_service_connections, "
        f"{_count_of(DECLARED_CONNECTION, _NOT_SHARED)} AS declared_connections, "
        f"count(CASE WHEN {states_data} AND ({both} OR (starts_here AND {one_way})) "
        "THEN 1 END) AS outbound_flows, "
        f"count(CASE WHEN {states_data} AND ({both} OR (NOT starts_here AND {one_way})) "
        "THEN 1 END) AS inbound_flows, "
        f"coalesce({_stated('data_exchanged')}, '{NOT_REPORTED}') AS data_exchanged, "
        f"coalesce({_stated('flow_sensitivity')}, '{NOT_REPORTED}') AS flow_sensitivity, "
        f"{_stated('suggested_sensitivity')} AS suggested_sensitivity, "
        f"{_any(AMBIGUOUS)} AS ambiguous_attribution, "
        f"{_any(INHERITED)} AS inherited_attribution, "
        "array_sort(array_distinct(flatten(collect_list(contributing_sources)))) "
        "AS contributing_sources, min(first_seen_at) AS first_seen_at, "
        "max(last_seen_batch_id) AS last_seen_batch_id, "
        "max(observed_window_days) AS observed_window_days FROM pairs "
        "GROUP BY application_id, counterpart_id "
        # A pair that only a shared service ties together is no pair of the summary.
        f"HAVING count(CASE WHEN {_NOT_SHARED} THEN 1 END) > 0"
    )
    recorded = "recorded_flows + lineage_flows > 0"
    comparison = (
        f"CASE WHEN {recorded} AND observed_connections > 0 THEN '{RECORDED_AND_OBSERVED}' "
        f"WHEN {recorded} AND shared_service_connections > 0 THEN '{RECORDED_SHARED_ONLY}' "
        f"WHEN {recorded} THEN '{RECORDED_ONLY}' "
        "WHEN declared_connections > 0 AND observed_connections > 0 "
        f"THEN '{CONNECTION_OBSERVED}' WHEN declared_connections > 0 THEN '{CONNECTION_ONLY}' "
        f"WHEN observed_connections > 0 THEN '{OBSERVED_ONLY}' ELSE '{DEPENDENCY_ONLY}' END"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "application_id",
        "counterpart_enterprise_entity_id": "counterpart_id",
        "comparison": comparison,
    }
    columns = ", ".join(
        f"{select[name]} AS {name}" if name in select else name
        for name in APPLICATION_DATA_FLOWS_COLUMNS
    )
    return (
        f"WITH pairs AS (SELECT {_APPLICATION_OF_SIDE} AS application_id, "  # noqa: S608
        "CASE WHEN side.starts_here THEN d.to_application_enterprise_entity_id "
        "ELSE d.from_application_enterprise_entity_id END AS counterpart_id, "
        f"side.starts_here, {carried} FROM {detail} d CROSS JOIN {_SIDES} WHERE {kept}) "
        f"SELECT {columns} FROM ({counted})"
    )


def _states(
    catalog: str, schemas: CanonicalSchemas, sources: Sequence[StatedSource], xref: str
) -> str:
    """What each record of ``sources`` says, at its source's newest batch, by
    the entity it is of: the value of the source's field, or that the record
    was read where the source has none."""
    selects: List[str] = []
    for stated in sources:
        table, newest = newest_batch(catalog, schemas, token_of(stated.source))
        value = field_text(stated.state_field, "c") if stated.state_field else f"'{STATE_REPORTED}'"
        selects.append(
            f"SELECT x.enterprise_entity_id AS entity_id, '{stated.source}' AS source, "  # noqa: S608
            f"{value} AS state FROM {table} c JOIN {xref} x "
            "ON x.source_system = c.source_system AND x.source_record_id = c.source_record_id "
            f"WHERE c.{newest}"
        )
    if not selects:
        return (
            "SELECT application_id AS entity_id, CAST(NULL AS STRING) AS source, "
            "CAST(NULL AS STRING) AS state FROM applications WHERE false"
        )
    return " UNION ALL ".join(selects)


# A state of a record, ranked: its flows were read, they were read in part,
# its source had nothing to report of it, or they were not read. The words
# are a closed list: a state that is none of them, a word a source adds later
# included, is not read, and never a finding that there is no flow.
_READ, _PARTLY, _UNREPORTED, _UNREAD = 3, 2, 1, 0
_RANK = (
    f"CASE WHEN s.state IN ({_quoted_list(READ_STATES)}) THEN {_READ} "
    f"WHEN s.state = '{STATE_PARTLY_READ}' THEN {_PARTLY} "
    f"WHEN s.state = '{STATE_NOT_REPORTED}' OR s.state LIKE '{STATE_NOT_REPORTED}:%' "
    f"THEN {_UNREPORTED} ELSE {_UNREAD} END"
)


def _coverage(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    detail = quoted(catalog, schemas.gold, VIEW_DATA_FLOWS_CURRENT)
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    # What makes two rows of the detail one connection: everything of the row
    # but the applications its ends were lifted to.
    parts = ", ".join(
        f"coalesce(CAST(d.{name} AS STRING), '')"
        for name in DATA_FLOWS_COLUMNS
        if name not in _LIFTED_COLUMNS and name not in _SEEN and name != "suggestion_basis"
    )
    # A row is its starting application's and its ending application's. One
    # inside a single application is that application's from both sides, and
    # is counted once because a connection is.
    # An end of more applications than the limit has no application in the
    # detail; here its row is each of those applications', so that none of
    # them is said to have no connection a machine of it was seen to make.
    beyond = (
        "SELECT l.entity_id, l.application_id FROM lifted l "  # noqa: S608
        "JOIN lift_count n ON n.entity_id = l.entity_id "
        f"WHERE n.applications > {rules.max_applications_per_end}"
    )
    application = f"coalesce({_APPLICATION_OF_SIDE}, b.application_id)"
    ends = (
        f"SELECT {application} AS application_id, side.starts_here, "  # noqa: S608
        "d.evidence_grade, d.shared_service, d.to_enterprise_entity_id, "
        "coalesce(d.destination_address, d.destination_name) AS called_at, "
        f"sha2(concat_ws('|', {parts}), 256) AS connection FROM {detail} d CROSS JOIN {_SIDES} "
        f"LEFT JOIN beyond b ON {_APPLICATION_OF_SIDE} IS NULL AND b.entity_id = {_ENTITY_OF_SIDE} "
        f"WHERE {application} IS NOT NULL"
    )

    def distinct(grade: str, extra: str = "") -> str:
        also = f" AND {extra}" if extra else ""
        return f"count(DISTINCT CASE WHEN evidence_grade = '{grade}'{also} THEN connection END)"

    observed = rules.observed_grade
    counted = (
        # What is recorded of an application is recorded of it whoever the other
        # end is; only what was observed is told apart by the shared services.
        f"SELECT application_id, {distinct(RECORDED)} AS recorded_flows, "  # noqa: S608
        f"{distinct(LINEAGE)} AS lineage_flows, "
        f"{distinct(observed, _NOT_SHARED)} AS observed_connections, "
        f"{distinct(DEPENDENCY)} AS recorded_dependencies, "
        f"{distinct(observed, _SHARED)} AS shared_service_connections, "
        f"{distinct(DECLARED_CONNECTION)} AS declared_connections, "
        # An address a shared service explains is not one that is unexplained.
        "count(DISTINCT CASE WHEN starts_here AND to_enterprise_entity_id IS NULL "
        "AND shared_service IS NULL THEN called_at END) "
        "AS unidentified_addresses FROM ends "
        "GROUP BY application_id"
    )
    recording = (
        f"SELECT l.application_id, max({_RANK}) AS best, "  # noqa: S608
        f"array_join(array_sort(collect_set(CASE WHEN {_RANK} = {_PARTLY} "
        f"THEN concat(s.source, '{PARTLY}') WHEN {_RANK} > {_UNREAD} THEN s.source END)), "
        "', ') AS sources "
        f"FROM ({_states(catalog, schemas, rules.recording_sources, xref)}) s "
        "JOIN lifted l ON l.entity_id = s.entity_id GROUP BY l.application_id"
    )
    reported = f"w.state = '{STATE_REPORTED}'"
    partly = f"(w.state = '{STATE_PARTLY_READ}' OR w.state LIKE '{STATE_PARTLY_READ}:%')"
    analysed = (
        "SELECT l.application_id, count(DISTINCT w.entity_id) AS machines, "  # noqa: S608
        f"count(DISTINCT CASE WHEN {reported} THEN w.entity_id END) AS reported, "
        f"count(DISTINCT CASE WHEN {partly} THEN w.entity_id END) AS partly, "
        f"count(DISTINCT CASE WHEN w.state = '{NOT_REPORTED}' THEN w.entity_id END) "
        "AS not_reported, "
        # What nobody saw is not there only as far back as every reading goes.
        f"min(CASE WHEN {reported} OR {partly} THEN w.days END) AS days "
        "FROM watched w JOIN lifted l ON l.entity_id = w.entity_id "
        "GROUP BY l.application_id"
    )
    unwatched = (
        "SELECT l.application_id, count(DISTINCT e.enterprise_entity_id) AS hosts "  # noqa: S608
        "FROM entities e JOIN lifted l ON l.entity_id = e.enterprise_entity_id "
        "LEFT JOIN watched w ON w.entity_id = e.enterprise_entity_id "
        f"WHERE e.csdm_class IN ({_quoted_list(rules.host_classes)}) AND w.entity_id IS NULL "
        "GROUP BY l.application_id"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "a.application_id",
        "recorded_status": (
            "CASE WHEN coalesce(c.recorded_flows, 0) + coalesce(c.lineage_flows, 0) > 0 "
            f"THEN '{FOUND}' WHEN r.best = {_READ} THEN '{NONE_FOUND}' "
            f"WHEN r.best = {_PARTLY} THEN '{PARTLY_READ}' "
            f"WHEN r.best = {_UNREPORTED} THEN '{NOT_REPORTED}' ELSE '{NOT_READ}' END"
        ),
        "flow_sources_read": f"coalesce(nullif(r.sources, ''), '{NO_SOURCE}')",
        "observation_status": (
            f"CASE WHEN m.machines IS NULL THEN '{NOT_READ}' "
            f"WHEN m.reported = m.machines AND coalesce(h.hosts, 0) = 0 THEN '{STATE_REPORTED}' "
            f"WHEN m.reported > 0 OR m.partly > 0 THEN '{PARTLY_REPORTED}' "
            f"WHEN m.not_reported > 0 THEN '{NOT_REPORTED}' ELSE '{NOT_READ}' END"
        ),
        **{name: f"coalesce(c.{name}, 0)" for name in _COUNTS},
        "shared_service_connections": "coalesce(c.shared_service_connections, 0)",
        "unidentified_addresses": "coalesce(c.unidentified_addresses, 0)",
        "machines": "coalesce(m.machines, 0)",
        "machines_reported": "coalesce(m.reported, 0)",
        "hosts_not_observed": "coalesce(h.hosts, 0)",
        "observed_window_days": "m.days",
        "declared_connections": "coalesce(c.declared_connections, 0)",
    }
    columns = ", ".join(f"{select[name]} AS {name}" for name in APPLICATION_FLOW_COVERAGE_COLUMNS)
    return (
        f"{_common(catalog, schemas, rules)}, beyond AS ({beyond}), "  # noqa: S608
        f"ends AS ({ends}), counted AS ({counted}), "
        f"recording AS ({recording}), "
        f"watched AS ({watched_sql(catalog, schemas, rules, xref)}), analysed AS ({analysed}), "
        f"unwatched AS ({unwatched}) SELECT {columns} FROM applications a "
        "LEFT JOIN counted c ON c.application_id = a.application_id "
        "LEFT JOIN recording r ON r.application_id = a.application_id "
        "LEFT JOIN analysed m ON m.application_id = a.application_id "
        "LEFT JOIN unwatched h ON h.application_id = a.application_id"
    )


def _grants(catalog: str, schemas: CanonicalSchemas, rules: FlowRules, xref: str) -> str:
    """The pairs of entities an identity source states a grant between: what a
    record lists as granted, at its source's newest batch. A connection the
    record does not list is none."""
    selects: List[str] = []
    for source in rules.permitted_sources:
        table, newest = newest_batch(catalog, schemas, token_of(source))
        listed = (
            "from_json(get_json_object(attributes_json, "
            f"'$.extra_fields.{ACCESS_GRANTS_FIELD}'), 'ARRAY<STRING>')"
        )
        selects.append(
            "SELECT a.enterprise_entity_id AS source_id, b.enterprise_entity_id AS target_id "  # noqa: S608
            "FROM (SELECT source_system, source_record_id, "
            f"explode({listed}) AS target_record_id FROM {table} WHERE {newest}) g "
            f"JOIN {xref} a ON a.source_system = g.source_system "
            "AND a.source_record_id = g.source_record_id "
            f"JOIN {xref} b ON b.source_system = g.source_system "
            "AND b.source_record_id = g.target_record_id"
        )
    if not selects:
        return (
            "SELECT application_id AS source_id, application_id AS target_id "
            "FROM applications WHERE false"
        )
    return f"SELECT DISTINCT source_id, target_id FROM ({' UNION ALL '.join(selects)})"  # noqa: S608


def _permitted(catalog: str, schemas: CanonicalSchemas, rules: FlowRules) -> str:
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    select: Mapping[str, str] = {
        "evidence_grade": f"'{rules.permitted_grade}'",
        "basis": f"'{GRADE_BASIS[rules.permitted_grade]}'",
        "relationship_type": "r.relationship_type",
        "from_enterprise_entity_id": "r.source_id",
        "to_enterprise_entity_id": "r.target_id",
        "from_application_enterprise_entity_id": "fa.application_id",
        "to_application_enterprise_entity_id": "ta.application_id",
        "application_attribution": _attribution(rules),
        **{column: f"r.{column}" for column in _SEEN},
    }
    columns = ", ".join(f"{select[name]} AS {name}" for name in PERMITTED_ACCESS_COLUMNS)
    return (
        f"{_common(catalog, schemas, rules)}, "  # noqa: S608
        f"grants AS ({_grants(catalog, schemas, rules, xref)}) "
        f"SELECT {columns} FROM relationships r "
        # Only what the source states as granted: a connection alone permits nothing.
        "JOIN grants g ON g.source_id = r.source_id AND g.target_id = r.target_id "
        f"{_LIFT_JOINS.format(start='r.source_id', end='r.target_id')}"
        f"WHERE r.relationship_type IN ({_quoted_list(rules.permitted_types)})"
    )


def view_semantics(rules: FlowRules) -> Mapping[str, Semantics]:
    """Each view's comment and those of its columns, from the rules."""
    comments = _comments(rules)
    return {
        VIEW_DATA_FLOWS_CURRENT: semantics_for(
            "Every known data flow and connection between two entities, once for each "
            "pair of applications its ends belong to (an end of more applications than "
            "the limit of the rules is not multiplied), with how it is known: recorded by a "
            "person or a catalogue, recorded as lineage by a platform, observed as traffic "
            "between two machines or applications, or stated as a dependency. An observed "
            "connection says which end called and on which ports, never what data moved or "
            "which way. A pair without a row is not a pair without a flow: "
            "vw_application_flow_coverage_current says what was looked for. A permission "
            "is no flow and is in vw_permitted_access_current. Addresses, ports and "
            "processes are network metadata of the estate, so the view is for the "
            "exposure readers.",
            DATA_FLOWS_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_DATA_FLOWS_CURRENT: semantics_for(
            "Each pair of Business Applications with a flow, lineage, an observed "
            "connection or a dependency between them, from each side, comparing what is "
            "recorded with what was observed. A connection to a shared service is no "
            "observation of a flow: it is counted apart, and a pair that only such "
            "connections tie together is left out, as is what stays inside one "
            "application and an end linked to more applications than the limit. OBSERVED "
            "ONLY rows are the candidates for the data catalogue; RECORDED ONLY may be a "
            "retired flow, one the tools cannot see or one whose machines were not "
            "analysed. A suggested sensitivity is a suggestion and never a finding. Holds "
            "no address, host name or process. The rows are counted from the stored rows "
            "of vw_data_flows_current: last_seen_batch_id names the run they are of.",
            APPLICATION_DATA_FLOWS_COLUMNS,
            comments,
        ),
        VIEW_APPLICATION_FLOW_COVERAGE_CURRENT: semantics_for(
            "Each Business Application once, with how many flows and connections are "
            "known of it, which sources that record flows read them and whether what it "
            "runs on was analysed for connections. Read it before taking an application "
            "without a row in vw_application_data_flows_current for one that exchanges "
            f"nothing: of the recorded flows {NONE_FOUND}, {PARTLY_READ}, {NOT_REPORTED} and "
            f"{NOT_READ} are four different answers, and so are {STATE_REPORTED}, "
            f"{PARTLY_REPORTED}, {NOT_REPORTED} and {NOT_READ} of the observed connections. "
            "The counts are of distinct flows and connections and include what stays "
            "inside the application and what rests on an entity tied to more applications "
            "than the limit of the rules, which is counted for each of them here and is "
            "in no pair of vw_application_data_flows_current.",
            APPLICATION_FLOW_COVERAGE_COLUMNS,
            comments,
        ),
        VIEW_PERMITTED_ACCESS_CURRENT: semantics_for(
            "What an identity may reach, as the identity sources state it "
            f"({_listed(rules.permitted_sources)}): only what a source read as granted, "
            "never what was asked for, what a policy is scoped to or a membership. A "
            "list of its own. A permission says "
            "that one thing may reach another, never that it does, so it is no data flow, "
            "is in no other view of flows and is never to be drawn as one.",
            PERMITTED_ACCESS_COLUMNS,
            comments,
        ),
    }


VIEW_SEMANTICS: Mapping[str, Semantics] = view_semantics(flow_rules.load_rules())


def view_bodies(
    catalog: str, schemas: CanonicalSchemas, rules: FlowRules | None = None
) -> Mapping[str, str]:
    """The four views' bodies, from ``rules`` or the rules that ship."""
    catalog, schemas = validated_names(catalog, schemas)
    known = rules or flow_rules.load_rules()
    return {
        VIEW_DATA_FLOWS_CURRENT: _detail(catalog, schemas, known),
        VIEW_APPLICATION_DATA_FLOWS_CURRENT: _summary(catalog, schemas, known),
        VIEW_APPLICATION_FLOW_COVERAGE_CURRENT: _coverage(catalog, schemas, known),
        VIEW_PERMITTED_ACCESS_CURRENT: _permitted(catalog, schemas, known),
    }


class DataFlowViews:
    """The views as a set of derived views the Gold task refreshes, after the
    VMware guest views they read. They own no table and record nothing of a
    batch."""

    def __init__(self, catalog: str, schemas: CanonicalSchemas) -> None:
        self._catalog, self._schemas = validated_names(catalog, schemas)

    def tables(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        return ()

    def views(self) -> Tuple[Tuple[Relation, str, Semantics], ...]:
        bodies = view_bodies(self._catalog, self._schemas)
        return tuple(
            (Relation(self._catalog, self._schemas.gold, name), bodies[name], VIEW_SEMANTICS[name])
            for name in DATA_FLOW_VIEWS
        )

    def materialise(self) -> None:
        """Nothing: the views read the current relationships and views as they are."""

    def evaluate(self, run_id: str) -> None:
        """Nothing: the views say nothing of a batch that is audited."""
