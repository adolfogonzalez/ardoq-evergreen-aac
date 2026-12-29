"""The statements of the impact and review coverage views (ADR 0077).

Each function gives the body of one view of
``ardoq_sync.canonical.impact_coverage_views``. Every fact is one a source
already staged or a Gold view already holds: the current entities and
relationships, the links the run stated between two sources, the batch log,
and the coverage the views of data flows, of the build and of hosting give.

The walk of what is affected is no statement of this module: Task 5 writes it
to a table a step at a time (``ardoq_sync.canonical.impact_walk``), and the
views here read what it wrote.

A source is read when its newest batch is of the newest run. A source the
rules name that gave a batch only before that run, or never gave one, is not
read: the views cannot see which connectors a deployment has switched on, so
they never take a source that is silent for one that is not in use.

Statement text is built only from constants, the checked rules and validated
names: a value of a record is never part of it.
"""

from typing import List, Mapping, Sequence, Tuple

from ardoq_sync.architecture_findings import ENGINE_DRIFT, ENGINE_POLICY
from ardoq_sync.canonical import architecture_decisions_sql as decisions_sql
from ardoq_sync.canonical import architecture_findings_sql as findings_sql
from ardoq_sync.canonical import scorecard_capability_sql as scorecard_sql
from ardoq_sync.canonical.application_build_sql import AREA_COMPONENTS, AREA_INTERFACES
from ardoq_sync.canonical.application_build_views import (
    VIEW_APPLICATION_BUILD_COVERAGE_CURRENT,
    VIEW_APPLICATION_COMPONENTS_CURRENT,
)
from ardoq_sync.canonical.cleanse_tables import (
    KIND_RECORDS,
    TOKEN_SOURCES,
    batch_log_table,
    clean_table,
    latest_source_batch_sql,
)
from ardoq_sync.canonical.data_flow_views import (
    PARTLY_REPORTED,
    VIEW_APPLICATION_FLOW_COVERAGE_CURRENT,
)
from ardoq_sync.canonical.finops import VIEW_FINOPS_CURRENT
from ardoq_sync.canonical.gold_reconciliation import (
    RECONCILIATION_LOG_TABLE,
    VIEW_ENTITY_CURRENT,
)
from ardoq_sync.canonical.hosting_exposure_views import (
    EXPOSED,
    VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT,
    VIEW_HOSTING_CURRENT,
)
from ardoq_sync.canonical.identity_resolution import XREF_TABLE
from ardoq_sync.canonical.identity_tables import CANONICAL_ENTITY_TABLE
from ardoq_sync.canonical.layout import (
    ACTIVE,
    DEFAULT_POLICY,
    SOURCE_TABLE_TOKENS,
    CanonicalSchemas,
)
from ardoq_sync.canonical.statements import quoted
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.impact_coverage.rules import (
    AREA_CAPABILITIES,
    AREA_COMPOSITION,
    AREA_COST,
    AREA_DATA_FLOWS,
    AREA_DECISIONS,
    AREA_DRIFT,
    AREA_EXPOSURE,
    AREA_INFRASTRUCTURE,
    AREA_OWNERSHIP,
    AREA_POLICY,
    AREA_RECOVERY,
    AREA_SCORECARD,
    AREA_TECHNOLOGY,
    BASIS_DECLARED,
    BASIS_OBSERVED,
    LINK_CARRIED,
    LINK_NOT_CARRIED,
    LINK_PARTLY,
    ImpactRules,
    ImpactRulesError,
)
from ardoq_sync.models import C4Level

NOT_REPORTED = "Not reported"
NOT_READ = "Not read"
NONE_FOUND = "None found"
FOUND = "Found"

# How sure a row of the walk is. Affected: every step of its path is a
# relationship whose type says the failure travels that way. Possibly
# affected: its last step is a relationship that states no direction.
AFFECTED = "Affected"
POSSIBLY_AFFECTED = "Possibly affected"
CERTAINTIES: Tuple[str, ...] = (AFFECTED, POSSIBLY_AFFECTED)

# What a walk says of itself. Complete: every relationship of a known direction
# was followed to its end and none of no known direction was met. Stopped: it
# met things that are possibly affected and followed nothing from them, so what
# lies past them is in no row and no count.
WALK_COMPLETE = "Complete"
WALK_STOPPED = "Stopped at possibly affected things"
# A walk that is not of the newest run, with the run it is of; one that no run
# wrote; and what is said of an application nothing reaches while a source
# that can state a dependency is not read.
WALK_OLDER = "Walk of an older run"
WALK_MISSING = "No walk written"
WALK_UNREAD = "Walked without a source of dependencies"
# The walk as readers are served it, and the one a run is writing; and the
# column of both that holds the run of the canonical model that wrote a row.
WALK_TABLE = "fact_impact_walk"
WALK_BUILD_TABLE = "fact_impact_walk_build"
RUN_COLUMN = "canonical_run_id"
# When the pass of the Gold task that wrote a row of the walk began.
RECONCILED_COLUMN = "gold_reconciled_at"

# The five answers of an area, from the most to the least that is known.
ANSWERED = "Answered"
PARTLY_ANSWERED = "Partly answered"
COVERAGE_STATUSES: Tuple[str, ...] = (ANSWERED, PARTLY_ANSWERED, NONE_FOUND, NOT_REPORTED, NOT_READ)
IMPACT_STATUSES: Tuple[str, ...] = (FOUND, NONE_FOUND, NOT_READ)

READ = "Read"
SOURCE_STATUSES: Tuple[str, ...] = (READ, NOT_READ)

PUBLISHES = "Publishes to Ardoq"
PUBLISHES_NOWHERE = "Publishes to no Ardoq environment"
PUBLISHING_WORDS: Tuple[str, ...] = (PUBLISHES, PUBLISHES_NOWHERE, NOT_REPORTED)

REQUIRED = "Required"
PROVIDED = "Provided"
ON_APPLICATION = "Application"
ON_PART = "Part"
ON_NODE = "What the application runs on"
ON_OTHER = "Part of another application that it runs on"
DECLARED_PLACES: Tuple[str, ...] = (ON_APPLICATION, ON_PART, ON_NODE, ON_OTHER)
# Whether what a file declares of recovery could be read as whole minutes.
UNREADABLE = "Declared and not read"
OBJECTIVE_READINGS: Tuple[str, ...] = (READ, UNREADABLE)
# The most of a declaration that could not be read that a row shows.
DECLARED_TEXT_LENGTH = 64
# The levels of a design that are where something runs: what such an element
# states of recovery is what it provides, and no target of an application.
NODE_LEVELS: Tuple[str, ...] = (C4Level.DEPLOYMENT_NODE.value, C4Level.INFRASTRUCTURE_NODE.value)

LINKED_WITHOUT_KEY = "Linked without a key"
NO_APPLICATION = "No application"
KEY_OF_NO_APPLICATION = "Key of no known application"
APPLICATION_LINKS: Tuple[str, ...] = (LINKED_WITHOUT_KEY, KEY_OF_NO_APPLICATION, NO_APPLICATION)

LINK_WORDS: Mapping[str, str] = {
    LINK_CARRIED: "Carried",
    LINK_PARTLY: "Partly carried",
    LINK_NOT_CARRIED: "Not carried",
}

ARCHITECTURE_SOURCE = "ArchitectureAsCode"
# Where a staged element keeps the recovery objectives declared for it.
RECOVERY_TIME_PATH = "$.nfr_requirements.rtoMinutes"
RECOVERY_POINT_PATH = "$.nfr_requirements.rpoMinutes"
SERVICE_TIER_PATH = "$.nfr_requirements.tier"
# A record at this depth of its source's tree or below is a resource; above it
# are the account and the region or group it is in.
RESOURCE_DEPTH = 2

# What the coverage of data flows calls a machine every connection was read of.
OBSERVATION_REPORTED = "Reported"
# What the hosting of an application says where it knows no resource and only
# some of the sources of running resources were read.
PARTLY_READ = "Partly read"
PART_RUNNING = "running resources"
PART_REACH = "reach from the internet"
PART_UNASSESSED = "resources not assessed"
PART_UNSTATED = "resources the source did not say of"
PART_RECORDED = "recorded flows"
PART_OBSERVED = "observed connections"
PART_OWNER = "owner"
PART_RECOVERY_TIME = "recovery time objective"
PART_RECOVERY_POINT = "recovery point objective"
PART_RECOVERY_TIME_UNREAD = "recovery time objective (declared, no whole number of minutes)"
PART_RECOVERY_POINT_UNREAD = "recovery point objective (declared, no whole number of minutes)"
PART_COST = "allocated cost"
# The parts of the two areas of findings (ADR 0079).
PART_VIOLATIONS = "policy violations"
PART_DRIFT = "drift findings"
PART_EVALUATION = "the evaluation of the engine"
PART_BEYOND_LIST = "findings beyond those listed"
PART_NOT_COMPARED = "elements not compared"
PART_NOT_OBSERVABLE = "properties not observable"
PART_NO_DESIGN = "a declared design"
PART_NO_RULE = "a rule of the policy that was applied"
PART_NO_BINDING = "an element bound to a running resource"
PART_UNBOUND_NODE = "the running resource of a node it is deployed on"
PART_UNBOUND_PART = "the running resource of a part of it that is deployed nowhere"
# The parts of the area of architecture decisions (ADR 0084). ServiceNow relates
# a decision to its own record of an application, so where it holds none, what it
# was asked has no answer.
PART_DECISIONS = "decisions"
PART_SERVICENOW_DECISIONS = "decisions in ServiceNow"
PART_SERVICENOW_RECORD = "a record of the application in ServiceNow"
# The parts of the areas of the scorecard and of the product capabilities (ADR
# 0092). An application is scored where a record the run read carries its key.
PART_SCORECARD = "scorecard"
PART_SCORED_RESOURCE = "a scored record that carries the key of the application"
PART_NOT_JUDGED = "pillars or objectives no rule could be judged for"
PART_CAPABILITIES = "product capabilities"
PART_NOT_LOOKED_FOR = "resources whose capabilities were not looked for"
# What an area names as not read when no source that can answer it was read.
NO_SOURCE_READ = "every source of the area"
# The areas of the build that say what an application is made of; the others
# say which technologies it uses.
COMPOSITION_BUILD_AREAS: Tuple[str, ...] = (AREA_COMPONENTS, AREA_INTERFACES, "repository")

_FOUND, _UNREPORTED, _UNREAD = "found", "unreported", "unread"
EMPTY_LIST = "CAST(array() AS ARRAY<STRING>)"
# One part of an area as it is asked of a view: the area, the part, the word
# and the condition under which the view says that word of it.
Asked = Tuple[str, str, str, str]


def literals(values: Sequence[str]) -> str:
    """The values as SQL literals. Each is a word of the checked rules or a
    constant of this module; one that holds a quote or a backslash is refused,
    since the two back ends do not read an escaped one alike."""
    for value in values:
        if "'" in value or "\\" in value:
            raise ImpactRulesError(f"{value!r} cannot be quoted in a statement.")
    return ", ".join(f"'{value}'" for value in values)


def among(column: str, values: Sequence[str]) -> str:
    """Whether ``column`` is one of ``values``; never, where there is none."""
    return f"{column} IN ({literals(values)})" if values else "1 = 0"


def checked(values: Sequence[str]) -> Sequence[str]:
    """``values``, each one a statement can hold."""
    literals(values)
    return values


def _log_name(source: str) -> str:
    """The name the batch log knows a source of the rules by."""
    token = SOURCE_TABLE_TOKENS.get(source)
    if token is None:
        raise ImpactRulesError(f"The impact rules name {source}, which is no source.")
    return TOKEN_SOURCES[token]


def entities(catalog: str, schemas: CanonicalSchemas) -> str:
    """The current entities and the applications among them."""
    entity = quoted(catalog, schemas.gold, VIEW_ENTITY_CURRENT)
    return (
        "entities AS (SELECT enterprise_entity_id, entity_type, csdm_class, dog_tag_apm, "  # noqa: S608
        "region, owner_email, application_criticality, "
        "try_element_at(_attr_provenance, 'owner_email') AS owner_source "
        f"FROM {entity} WHERE current_record_status = '{ACTIVE}' "
        "AND enterprise_entity_id = current_enterprise_entity_id), "
        "applications AS (SELECT enterprise_entity_id AS application_id, "
        "dog_tag_apm AS application_key, owner_email, owner_source "
        f"FROM entities WHERE csdm_class = '{BUSINESS_APPLICATION}')"
    )


def _batches(catalog: str, schemas: CanonicalSchemas) -> str:
    """The newest batch of each source and kind, and the batch each kind is
    held to: a source of records is read when its newest batch is the newest of
    any source of records, and costs are read when theirs is the newest batch
    of any kind, so that a run that reads no cost does not leave them read."""
    log = batch_log_table(catalog, schemas)
    return (
        "batches AS (SELECT kind, source_system, max(_ingest_batch_id) AS batch_id, "  # noqa: S608
        f"max(_ingested_at) AS read_at FROM {log} GROUP BY kind, source_system), "
        "newest AS (SELECT k.kind, CASE WHEN k.kind = '"
        f"{KIND_RECORDS}' THEN k.batch_id ELSE a.batch_id END AS batch_id "
        "FROM (SELECT kind, max(batch_id) AS batch_id FROM batches GROUP BY kind) k "
        "CROSS JOIN (SELECT max(batch_id) AS batch_id FROM batches) a)"
    )


def age_in_days(read_at: str) -> str:
    """How many days ago ``read_at`` was, both days taken in UTC: the session of
    a reader has a time zone of its own, and the day of a reading must not move
    with it. ``convert_timezone`` with two arguments reads its timestamp in the
    time zone of the session (Databricks SQL, Databricks Runtime 13.3 LTS and
    above)."""

    def day(moment: str) -> str:
        return f"CAST(convert_timezone('UTC', {moment}) AS DATE)"

    return f"datediff({day('current_timestamp()')}, {day(read_at)})"


def cut_at_steps(rules: ImpactRules) -> str:
    """What a walk says when a thing lies past its last step."""
    return f"Cut off at {rules.max_steps} steps"


def cut_at_bound(rules: ImpactRules) -> str:
    """What a walk says when a step found more things than it keeps."""
    return f"Cut off at {rules.max_entities_per_step} things a step"


def walk_run(catalog: str, schemas: CanonicalSchemas) -> str:
    """One row: the run the served walk is of, the newest run, and whether
    the walk is older than that run or of no run at all.

    The newest run is the later of the newest that loaded a batch and the
    newest the Gold task logged. The Gold task runs as of the newest batch,
    so a pass of it that loads nothing new (after a steward's exclusion, or
    under other rules) carries the run ID of the pass before: the two are
    told apart by when each began, which the task writes to its log before
    it writes the walk and which the walk carries. A walk of a run before the
    newest, or of a pass before the newest logged, is not of today. A run
    that reads costs alone, and one of a deployment that publishes nowhere,
    run the Gold task like any other, so their walk is their own. A pass
    that stops before it is logged leaves the walk before it called current,
    with every other view of that pass half made, and says that it failed.
    A run ID starts with the time the run began, so the later of two is the
    greater."""
    walk = quoted(catalog, schemas.gold, WALK_TABLE)
    log = batch_log_table(catalog, schemas)
    reconciled = quoted(catalog, schemas.gold, RECONCILIATION_LOG_TABLE)
    return (
        "SELECT w.run_id AS walk_run_id, n.run_id AS newest_run_id, "  # noqa: S608
        "coalesce(w.run_id < n.run_id, w.run_id IS NULL) "
        "OR coalesce(w.reconciled_at < g.reconciled_at, false) AS older "
        f"FROM (SELECT max({RUN_COLUMN}) AS run_id, max({RECONCILED_COLUMN}) AS reconciled_at "
        f"FROM {walk}) w "
        f"CROSS JOIN (SELECT max(reconciled_at) AS reconciled_at FROM {reconciled}) g "
        "CROSS JOIN (SELECT max(run_id) AS run_id FROM ("
        f"SELECT max(_ingest_batch_id) AS run_id FROM {log} "
        f"UNION ALL SELECT max(run_id) AS run_id FROM {reconciled}) _n) n"
    )


def older_walk(alias: str) -> str:
    """What is said of a walk that is not of the newest run: the run it is of,
    or that no run wrote one."""
    return (
        f"CASE WHEN {alias}.walk_run_id IS NULL THEN '{WALK_MISSING}' "
        f"ELSE concat('{WALK_OLDER}: ', {alias}.walk_run_id) END"
    )


def _named_sources(names: Sequence[str]) -> str:
    """The sources of the rules as rows: the name the batch log knows each by
    and the name it is shown under."""
    rows = ", ".join(f"('{_log_name(source)}', '{source}')" for source in checked(names))
    return f"SELECT * FROM VALUES {rows} AS _v(log_name, source_system)"  # noqa: S608


def _sources_read(names: Sequence[str]) -> str:
    """One row: which of the sources named were read in the newest run, and
    which were not: read only before it, or never."""
    read = "b.batch_id = n.batch_id"
    return (
        f"SELECT coalesce(array_sort(collect_set(CASE WHEN {read} "  # noqa: S608
        f"THEN v.source_system END)), {EMPTY_LIST}) AS sources_read, "
        f"coalesce(array_sort(collect_set(CASE WHEN {read} THEN NULL "
        f"ELSE v.source_system END)), {EMPTY_LIST}) AS sources_not_read "
        f"FROM ({_named_sources(names)}) v LEFT JOIN batches b "
        f"ON b.kind = '{KIND_RECORDS}' AND b.source_system = v.log_name "
        f"LEFT JOIN newest n ON n.kind = '{KIND_RECORDS}'"
    )


def application_impact(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: ImpactRules,
    columns: Sequence[str],
    impact_view: str,
) -> str:
    """Each application once, with how much its failure reaches."""
    detail = quoted(catalog, schemas.gold, impact_view)
    application = f"csdm_class = '{BUSINESS_APPLICATION}'"
    reached = (
        "SELECT failed_enterprise_entity_id AS application_id, "  # noqa: S608
        f"count(CASE WHEN impact_certainty = '{AFFECTED}' AND steps = 1 THEN 1 END) AS direct, "
        f"count(CASE WHEN impact_certainty = '{AFFECTED}' AND steps > 1 THEN 1 END) AS indirect, "
        f"count(CASE WHEN impact_certainty = '{POSSIBLY_AFFECTED}' THEN 1 END) AS possible, "
        f"count(CASE WHEN impact_certainty = '{AFFECTED}' AND {application} THEN 1 END) "
        "AS applications, "
        f"count(CASE WHEN impact_certainty = '{POSSIBLY_AFFECTED}' AND {application} "
        "THEN 1 END) AS possible_applications, "
        f"array_sort(collect_set(CASE WHEN impact_certainty = '{AFFECTED}' AND {application} "
        "THEN application_criticality END)) AS criticalities, "
        "max(walk_status) AS walk_status, array_join(array_sort(collect_set(basis)), ', ') "
        "AS basis, max(last_seen_batch_id) AS last_seen_batch_id "
        f"FROM {detail} GROUP BY failed_enterprise_entity_id"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "a.application_id",
        "application_key": "a.application_key",
        "impact_status": (
            # A walk of an older run says nothing of today, whatever it holds.
            f"CASE WHEN k.older THEN '{NOT_READ}' "
            f"WHEN i.application_id IS NOT NULL THEN '{FOUND}' "
            # Nothing is known to be affected: that is an answer only when every
            # source that states a dependency was read in the newest run.
            f"WHEN size(g.sources_not_read) > 0 THEN '{NOT_READ}' ELSE '{NONE_FOUND}' END"
        ),
        "directly_affected": "coalesce(i.direct, 0)",
        "indirectly_affected": "coalesce(i.indirect, 0)",
        "possibly_affected": "coalesce(i.possible, 0)",
        "applications_affected": "coalesce(i.applications, 0)",
        "applications_possibly_affected": "coalesce(i.possible_applications, 0)",
        "criticalities_affected": f"coalesce(i.criticalities, {EMPTY_LIST})",
        # Never complete beside an impact that is not read: the walk is of an
        # older run, or it went without a source that can state a dependency.
        "walk_status": (
            f"CASE WHEN k.older THEN {older_walk('k')} "
            "WHEN i.application_id IS NOT NULL THEN i.walk_status "
            f"WHEN size(g.sources_not_read) > 0 THEN '{WALK_UNREAD}' "
            f"ELSE '{WALK_COMPLETE}' END"
        ),
        "sources_read": "g.sources_read",
        "sources_not_read": "g.sources_not_read",
        "basis": f"coalesce(i.basis, '{NOT_REPORTED}')",
        "last_seen_batch_id": "i.last_seen_batch_id",
    }
    return (
        f"WITH {entities(catalog, schemas)}, {_batches(catalog, schemas)}, "  # noqa: S608
        f"reached AS ({reached}), stated AS ({_sources_read(rules.dependency_sources)}), "
        f"walked AS ({walk_run(catalog, schemas)}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM applications a CROSS JOIN stated g CROSS JOIN walked k "
        "LEFT JOIN reached i ON i.application_id = a.application_id"
    )


def _declared(path: str) -> str:
    """What a staged element declares at ``path``, as text; null where it
    declares nothing or only blanks."""
    return f"nullif(trim(get_json_object(c.attributes_json, '{path}')), '')"


def _whole(text: str) -> str:
    """``text`` as a whole number, or null: a value that is no plain run of
    digits is not read as one. The number is read inside the test of its
    form, so no order of two conditions decides whether it is read at all."""
    return f"CASE WHEN {text} RLIKE '^[0-9]{{1,9}}$' THEN CAST({text} AS INT) END"


def _unreadable(text: str) -> str:
    """The start of ``text`` where it declares something that is no whole
    number, and null otherwise."""
    return (
        f"CASE WHEN {text} IS NOT NULL AND NOT ({text} RLIKE '^[0-9]{{1,9}}$') "
        f"THEN substr({text}, 1, {DECLARED_TEXT_LENGTH}) END"
    )


def recovery(
    catalog: str, schemas: CanonicalSchemas, rules: ImpactRules, columns: Sequence[str]
) -> str:
    """The recovery objectives an architecture file declares: a row for each
    element that states one, with the application it is or is a part of.

    What an element states is a target of an application only where the
    element is the application or a part of it. An element an application is
    tied to because a part of it runs there states what it provides, whatever
    its level, and one that is a part of another application says so."""
    del rules
    token = SOURCE_TABLE_TOKENS[ARCHITECTURE_SOURCE]
    table = clean_table(catalog, schemas, token)
    newest = latest_source_batch_sql(
        KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
    )
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    components = quoted(catalog, schemas.gold, VIEW_APPLICATION_COMPONENTS_CURRENT)
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    time, point = _declared(RECOVERY_TIME_PATH), _declared(RECOVERY_POINT_PATH)
    declared = (
        "SELECT x.enterprise_entity_id AS element_id, "  # noqa: S608
        f"{_whole(time)} AS recovery_time, {_whole(point)} AS recovery_point, "
        f"{_unreadable(time)} AS time_text, {_unreadable(point)} AS point_text, "
        f"{_whole(_declared(SERVICE_TIER_PATH))} AS service_tier, "
        "get_json_object(c.attributes_json, '$.c4_level') AS c4_level, c.source_system, "
        f"c._ingest_batch_id AS batch_id FROM {table} c JOIN {xref} x "
        "ON x.source_system = c.source_system AND x.source_record_id = c.source_record_id "
        f"WHERE c._ingest_batch_id = {newest}"
    )
    parts = (
        "SELECT application_enterprise_entity_id AS application_id, "  # noqa: S608
        f"element_enterprise_entity_id AS element_id FROM {components} "
        "WHERE application_enterprise_entity_id IS NOT NULL "
        "AND element_enterprise_entity_id <> application_enterprise_entity_id "
        "GROUP BY application_enterprise_entity_id, element_enterprise_entity_id"
    )
    # What an application runs on, by any relation: the thing states what it
    # provides to the application. One that is a part of the same application
    # is its part and no more; one that is a part of another says so.
    tied = (
        "SELECT h.application_id, h.element_id, "  # noqa: S608
        f"CASE WHEN max(CASE WHEN p.application_id IS NOT NULL THEN 1 ELSE 0 END) = 1 "
        f"THEN '{ON_OTHER}' ELSE '{ON_NODE}' END AS place FROM ("
        "SELECT application_enterprise_entity_id AS application_id, "
        f"resource_enterprise_entity_id AS element_id FROM {hosting} "
        "WHERE application_enterprise_entity_id IS NOT NULL "
        "AND resource_enterprise_entity_id <> application_enterprise_entity_id "
        "GROUP BY application_enterprise_entity_id, resource_enterprise_entity_id) h "
        "LEFT JOIN parts p ON p.element_id = h.element_id "
        "AND p.application_id <> h.application_id "
        "LEFT JOIN parts own ON own.element_id = h.element_id "
        "AND own.application_id = h.application_id "
        "WHERE own.element_id IS NULL GROUP BY h.application_id, h.element_id"
    )
    owned = (
        f"SELECT application_id, element_id, '{ON_PART}' AS place FROM parts "  # noqa: S608
        f"UNION ALL SELECT application_id, application_id, '{ON_APPLICATION}' FROM applications "
        "UNION ALL SELECT application_id, element_id, place FROM tied"
    )
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "o.application_id",
        "element_enterprise_entity_id": "d.element_id",
        "declared_on": "o.place",
        "recovery_statement": (
            f"CASE WHEN {among('o.place', (ON_NODE, ON_OTHER))} "
            f"OR {among('d.c4_level', NODE_LEVELS)} THEN '{PROVIDED}' ELSE '{REQUIRED}' END"
        ),
        "recovery_time_minutes": "d.recovery_time",
        "recovery_point_minutes": "d.recovery_point",
        "objective_reading": (
            "CASE WHEN d.time_text IS NOT NULL OR d.point_text IS NOT NULL "
            f"THEN '{UNREADABLE}' ELSE '{READ}' END"
        ),
        "recovery_time_declared": "d.time_text",
        "recovery_point_declared": "d.point_text",
        "service_tier": "d.service_tier",
        "basis": f"'{BASIS_DECLARED}'",
        "source_system": "d.source_system",
        "batch_id": "d.batch_id",
    }
    return (
        f"WITH {entities(catalog, schemas)}, declared AS ({declared}), parts AS ({parts}), "  # noqa: S608
        f"tied AS ({tied}), owned AS ({owned}) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM declared d LEFT JOIN owned o ON o.element_id = d.element_id "
        "WHERE d.recovery_time IS NOT NULL OR d.recovery_point IS NOT NULL "
        "OR d.time_text IS NOT NULL OR d.point_text IS NOT NULL"
    )


def _tagged(catalog: str, schemas: CanonicalSchemas, rules: ImpactRules) -> str:
    """The resources of the sources whose records can carry an application
    key, of each one's newest batch."""
    selects: List[str] = []
    depth = _whole("nullif(trim(get_json_object(attributes_json, '$.depth')), '')")
    for source in checked(rules.tagged_sources):
        _log_name(source)
        token = SOURCE_TABLE_TOKENS[source]
        table = clean_table(catalog, schemas, token)
        newest = latest_source_batch_sql(
            KIND_RECORDS, table, batch_log_table(catalog, schemas), TOKEN_SOURCES[token]
        )
        selects.append(
            f"SELECT '{source}' AS provider, source_system, source_record_id, entity_type, "  # noqa: S608
            f"_ingest_batch_id AS batch_id FROM {table} WHERE _ingest_batch_id = {newest} "
            f"AND coalesce({depth}, 0) >= {RESOURCE_DEPTH}"
        )
    return " UNION ALL ".join(selects)


def _resources(catalog: str, schemas: CanonicalSchemas, rules: ImpactRules) -> str:
    """Each running resource once for each source that reports it, with the
    application key its entity carries."""
    xref = quoted(catalog, schemas.silver_canonical, XREF_TABLE)
    return (
        f"tagged AS ({_tagged(catalog, schemas, rules)}), "  # noqa: S608
        "resources AS (SELECT x.enterprise_entity_id AS resource_id, t.provider, "
        "min(t.entity_type) AS resource_type, max(t.batch_id) AS batch_id, "
        "max(t.source_system) AS source_system FROM tagged t "
        f"JOIN {xref} x ON x.source_system = t.source_system "
        "AND x.source_record_id = t.source_record_id "
        "GROUP BY x.enterprise_entity_id, t.provider)"
    )


def unattributed(
    catalog: str, schemas: CanonicalSchemas, rules: ImpactRules, columns: Sequence[str]
) -> str:
    """The running resources no application key says whose they are: those
    that carry none, and those whose key no application holds."""
    hosting = quoted(catalog, schemas.gold, VIEW_HOSTING_CURRENT)
    select: Mapping[str, str] = {
        "resource_enterprise_entity_id": "r.resource_id",
        "resource_type": f"coalesce(r.resource_type, '{NOT_REPORTED}')",
        "provider": "r.provider",
        "region": f"coalesce(e.region, '{NOT_REPORTED}')",
        "application_link": (
            f"CASE WHEN e.dog_tag_apm IS NOT NULL THEN '{KEY_OF_NO_APPLICATION}' "
            f"WHEN h.resource_id IS NOT NULL THEN '{LINKED_WITHOUT_KEY}' "
            f"ELSE '{NO_APPLICATION}' END"
        ),
        "basis": f"'{BASIS_OBSERVED}'",
        "source_system": "r.source_system",
        "batch_id": "r.batch_id",
    }
    return (
        f"WITH {entities(catalog, schemas)}, {_resources(catalog, schemas, rules)}, "  # noqa: S608
        "hosted AS (SELECT resource_enterprise_entity_id AS resource_id "
        f"FROM {hosting} WHERE application_enterprise_entity_id IS NOT NULL "
        "GROUP BY resource_enterprise_entity_id), "
        "keys AS (SELECT application_key FROM applications "
        "WHERE application_key IS NOT NULL GROUP BY application_key) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM resources r JOIN entities e ON e.enterprise_entity_id = r.resource_id "
        "LEFT JOIN hosted h ON h.resource_id = r.resource_id "
        "LEFT JOIN keys k ON k.application_key = e.dog_tag_apm "
        "WHERE e.dog_tag_apm IS NULL OR k.application_key IS NULL"
    )


def review_sources(rules: ImpactRules) -> Tuple[str, ...]:
    """Every source the rules name, once, in the order they first name it."""
    named: List[str] = []
    for source in (
        *rules.dependency_sources,
        *(source for area in rules.areas for source in area.sources),
        *rules.tagged_sources,
    ):
        if source not in named:
            named.append(source)
    return tuple(named)


def sources(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: ImpactRules,
    columns: Sequence[str],
) -> str:
    """Each source the rules name or that ever gave a batch of records, with
    whether the newest run read it, how old its newest reading is and, for a
    source of running resources, how many of them carry no application key.
    A source that never gave a batch has a row that says it was not read."""
    log = batch_log_table(catalog, schemas)
    shown = " ".join(
        f"WHEN '{TOKEN_SOURCES[token]}' THEN '{source}'"
        for source, token in SOURCE_TABLE_TOKENS.items()
        if TOKEN_SOURCES[token] != source
    )
    name = f"CASE b.source_system {shown} ELSE b.source_system END" if shown else "b.source_system"
    # The view shows no identifier, so it is served to every reader as its own
    # query, and the view of the entities answers a reader outside the unmasked
    # group with masked identifiers that match no crosswalk. The keys are read
    # from the table that view reads.
    canonical = quoted(catalog, schemas.silver_canonical, CANONICAL_ENTITY_TABLE)
    counted = (
        "SELECT r.provider, count(1) AS running, "  # noqa: S608
        "count(CASE WHEN e.dog_tag_apm IS NULL THEN 1 END) AS unkeyed FROM resources r "
        f"JOIN {canonical} e ON e.enterprise_entity_id = r.resource_id "
        f"WHERE e.record_status = '{ACTIVE}' GROUP BY r.provider"
    )
    select: Mapping[str, str] = {
        "source_system": "s.source_system",
        "read_status": (
            f"CASE WHEN s.batch_id IS NOT NULL AND s.batch_id = n.batch_id THEN '{READ}' "
            f"ELSE '{NOT_READ}' END"
        ),
        "last_read_batch_id": "s.batch_id",
        "last_read_at": "s.read_at",
        "data_age_days": age_in_days("s.read_at"),
        "records_read": "l.row_count",
        "running_resources": "c.running",
        "resources_without_application_key": "c.unkeyed",
    }
    return (
        f"WITH {_batches(catalog, schemas)}, "  # noqa: S608
        f"{_resources(catalog, schemas, rules)}, counted AS ({counted}), "
        f"logged AS (SELECT {name} AS source_system, b.source_system AS log_name, "
        f"b.batch_id, b.read_at FROM batches b WHERE b.kind = '{KIND_RECORDS}'), "
        "named AS (SELECT coalesce(g.source_system, v.source_system) AS source_system, "
        "coalesce(g.log_name, v.log_name) AS log_name, g.batch_id, g.read_at "
        f"FROM ({_named_sources(review_sources(rules))}) v "
        "FULL OUTER JOIN logged g ON g.log_name = v.log_name) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        f"FROM named s LEFT JOIN newest n ON n.kind = '{KIND_RECORDS}' "
        f"LEFT JOIN (SELECT source_system, _ingest_batch_id, max(row_count) AS row_count "
        f"FROM {log} WHERE kind = '{KIND_RECORDS}' GROUP BY source_system, _ingest_batch_id) l "
        "ON l.source_system = s.log_name AND l._ingest_batch_id = s.batch_id "
        "LEFT JOIN counted c ON c.provider = s.source_system"
    )


def _area_sources(rules: ImpactRules) -> str:
    """Each area with each source that can answer it, as the batch log names it."""
    rows: List[str] = []
    for area in rules.areas:
        literals([area.area, area.kind])
        if not area.sources:
            rows.append(f"('{area.area}', '{area.kind}', CAST(NULL AS STRING), 'any')")
        rows += [
            f"('{area.area}', '{area.kind}', '{_log_name(source)}', '{source}')"
            for source in checked(area.sources)
        ]
    return f"SELECT * FROM VALUES {', '.join(rows)} AS _a(area, kind, log_name, source_system)"  # noqa: S608


def _guard() -> str:
    """Each area once: the sources of it the newest run read, those it did not
    (read only before it, or never), and when the oldest reading it rests on
    was made. An area that any source of a kind answers names the ones that
    gave a batch of the kind."""
    source = "CASE WHEN s.log_name IS NULL THEN b.source_system ELSE s.source_system END"
    read = "b.batch_id = n.batch_id"
    return (
        "SELECT s.area, "  # noqa: S608
        f"coalesce(array_sort(collect_set(CASE WHEN {read} THEN {source} END)), "
        f"{EMPTY_LIST}) AS sources_read, "
        f"coalesce(array_sort(collect_set(CASE WHEN {read} THEN NULL ELSE {source} END)), "
        f"{EMPTY_LIST}) AS sources_not_read, min(b.read_at) AS oldest_read_at "
        "FROM area_sources s LEFT JOIN batches b ON b.kind = s.kind "
        "AND (s.log_name IS NULL OR b.source_system = s.log_name) "
        "LEFT JOIN newest n ON n.kind = s.kind GROUP BY s.area"
    )


def _asked(source: str, cases: Sequence[Asked]) -> str:
    """What ``source`` answers of each application, read once: a row for each
    case whose condition holds of an application's row."""
    rows = ", ".join(
        f"({place}, '{area}', '{part}', '{word}')"
        for place, (area, part, word, _) in enumerate(cases)
    )
    literals([text for area, part, word, _ in cases for text in (area, part, word)])
    conditions = " ".join(
        f"WHEN {place} THEN ({condition})" for place, (_, _, _, condition) in enumerate(cases)
    )
    return (
        "SELECT s.application_id, c.area, c.part, c.word "  # noqa: S608
        f"FROM {source} s CROSS JOIN (SELECT * FROM VALUES {rows} "
        f"AS _v(place, area, part, word)) c WHERE CASE c.place {conditions} END"
    )


def _parts(catalog: str, schemas: CanonicalSchemas) -> str:
    """What each area was asked of each application and what came back: found,
    read and not said, or not read. What was read and holds nothing gives no
    row: an area with none is one where nothing was found. Each view that
    answers is read once, and what it says was not read is carried, never
    left out."""
    build = quoted(catalog, schemas.gold, VIEW_APPLICATION_BUILD_COVERAGE_CURRENT)
    flows = quoted(catalog, schemas.gold, VIEW_APPLICATION_FLOW_COVERAGE_CURRENT)
    hosting = quoted(catalog, schemas.gold, VIEW_APPLICATION_HOSTING_EXPOSURE_CURRENT)
    cost = quoted(catalog, schemas.gold, VIEW_FINOPS_CURRENT)

    def said(status: str) -> str:
        return f"max(CASE WHEN build_status = '{status}' THEN 1 ELSE 0 END)"

    # An area of the build that one source answers is answered: another that
    # holds the application and is silent on it takes nothing away. One that
    # was not read may hold more, and says so beside what was found.
    built = (
        "(SELECT application_enterprise_entity_id AS application_id, "  # noqa: S608
        f"CASE WHEN {among('build_area', COMPOSITION_BUILD_AREAS)} THEN '{AREA_COMPOSITION}' "
        f"ELSE '{AREA_TECHNOLOGY}' END AS build_review_area, build_area, "
        f"{said(FOUND)} AS has_found, max(CASE WHEN build_status = '{NOT_READ}' "
        "OR things_not_read > 0 THEN 1 ELSE 0 END) AS has_unread, "
        f"{said(NOT_REPORTED)} AS has_unreported FROM {build} "
        "GROUP BY application_enterprise_entity_id, build_area)"
    )
    building = (
        "SELECT s.application_id, s.build_review_area AS area, s.build_area AS part, c.word "  # noqa: S608
        f"FROM {built} s CROSS JOIN (SELECT * FROM VALUES ('{_FOUND}'), ('{_UNREAD}'), "
        f"('{_UNREPORTED}') AS _w(word)) c WHERE CASE c.word "
        f"WHEN '{_FOUND}' THEN s.has_found = 1 WHEN '{_UNREAD}' THEN s.has_unread = 1 "
        "ELSE s.has_found = 0 AND s.has_unreported = 1 END"
    )
    hosted = (
        "(SELECT application_enterprise_entity_id AS application_id, hosting_status, "  # noqa: S608
        f"exposure_status, not_read_resources, not_reported_resources FROM {hosting})"
    )
    flowing = (
        "(SELECT application_enterprise_entity_id AS application_id, recorded_status, "  # noqa: S608
        f"observation_status, observed_connections FROM {flows})"
    )
    required = (
        "(SELECT application_id, max(CASE WHEN recovery_time IS NOT NULL THEN 1 ELSE 0 END) "  # noqa: S608
        "AS has_time, max(CASE WHEN recovery_point IS NOT NULL THEN 1 ELSE 0 END) AS has_point, "
        "max(CASE WHEN time_text IS NOT NULL THEN 1 ELSE 0 END) AS bad_time, "
        "max(CASE WHEN point_text IS NOT NULL THEN 1 ELSE 0 END) AS bad_point "
        "FROM objectives GROUP BY application_id)"
    )
    silent = (
        "SELECT a.application_id, "  # noqa: S608
        f"'{AREA_RECOVERY}' AS area, '{PART_RECOVERY_TIME}' AS part, '{_UNREPORTED}' AS word "
        "FROM applications a JOIN designed d ON d.application_id = a.application_id "
        "LEFT JOIN objectives o ON o.application_id = a.application_id "
        "WHERE o.application_id IS NULL GROUP BY a.application_id"
    )
    # Cost is tied to an application by its entity or by its key: two joins on
    # an equality each, where one join on either would compare every pair.
    costed = (
        f"SELECT application_id, '{AREA_COST}' AS area, '{PART_COST}' AS part, "  # noqa: S608
        f"'{_FOUND}' AS word FROM (SELECT a.application_id FROM applications a "
        f"JOIN {cost} c ON c.enterprise_entity_id = a.application_id "
        "UNION ALL SELECT a.application_id FROM applications a "
        f"JOIN {cost} c ON c.dog_tag_apm = a.application_key) _c GROUP BY application_id"
    )
    # An owner the survivorship default supplies is one no source reported.
    owned = f"owner_email IS NOT NULL AND coalesce(owner_source, '') <> '{DEFAULT_POLICY}'"
    unread_hosting = f"hosting_status IN ('{NOT_READ}', '{PARTLY_READ}')"
    selects = [
        building,
        _asked(
            hosted,
            (
                (AREA_INFRASTRUCTURE, PART_RUNNING, _FOUND, f"hosting_status = '{FOUND}'"),
                # No resource is known and a source of running resources was not read.
                (AREA_INFRASTRUCTURE, PART_RUNNING, _UNREAD, unread_hosting),
                (AREA_EXPOSURE, PART_REACH, _FOUND, f"exposure_status = '{EXPOSED}'"),
                (
                    AREA_EXPOSURE,
                    PART_UNASSESSED,
                    _UNREAD,
                    f"exposure_status = '{NOT_READ}' OR not_read_resources > 0",
                ),
                (
                    AREA_EXPOSURE,
                    PART_UNSTATED,
                    _UNREPORTED,
                    f"exposure_status = '{NOT_REPORTED}' OR not_reported_resources > 0",
                ),
            ),
        ),
        _asked(
            flowing,
            (
                (AREA_DATA_FLOWS, PART_RECORDED, _FOUND, f"recorded_status = '{FOUND}'"),
                (
                    AREA_DATA_FLOWS,
                    PART_RECORDED,
                    _UNREAD,
                    f"recorded_status IN ('{NOT_READ}', '{PARTLY_READ}')",
                ),
                (
                    AREA_DATA_FLOWS,
                    PART_RECORDED,
                    _UNREPORTED,
                    f"recorded_status = '{NOT_REPORTED}'",
                ),
                (
                    AREA_DATA_FLOWS,
                    PART_OBSERVED,
                    _FOUND,
                    f"observation_status = '{OBSERVATION_REPORTED}' AND observed_connections > 0",
                ),
                (AREA_DATA_FLOWS, PART_OBSERVED, _UNREAD, f"observation_status = '{NOT_READ}'"),
                (
                    AREA_DATA_FLOWS,
                    PART_OBSERVED,
                    _UNREPORTED,
                    f"observation_status IN ('{PARTLY_REPORTED}', '{NOT_REPORTED}')",
                ),
            ),
        ),
        _asked(
            "applications",
            (
                (AREA_OWNERSHIP, PART_OWNER, _FOUND, owned),
                (AREA_OWNERSHIP, PART_OWNER, _UNREPORTED, f"NOT ({owned})"),
            ),
        ),
        _asked(
            required,
            (
                (AREA_RECOVERY, PART_RECOVERY_TIME, _FOUND, "has_time = 1"),
                (
                    AREA_RECOVERY,
                    PART_RECOVERY_TIME_UNREAD,
                    _UNREPORTED,
                    "has_time = 0 AND bad_time = 1",
                ),
                (
                    AREA_RECOVERY,
                    PART_RECOVERY_TIME,
                    _UNREPORTED,
                    "has_time = 0 AND bad_time = 0",
                ),
                (AREA_RECOVERY, PART_RECOVERY_POINT, _FOUND, "has_point = 1"),
                (
                    AREA_RECOVERY,
                    PART_RECOVERY_POINT_UNREAD,
                    _UNREPORTED,
                    "has_point = 0 AND bad_point = 1",
                ),
                (
                    AREA_RECOVERY,
                    PART_RECOVERY_POINT,
                    _UNREPORTED,
                    "has_point = 0 AND bad_point = 0",
                ),
            ),
        ),
        silent,
        costed,
        _findings(catalog, schemas),
        _asked(
            f"({decisions_sql.asked_of_applications(catalog, schemas)})",
            (
                (AREA_DECISIONS, PART_DECISIONS, _FOUND, "has_decision = 1"),
                (AREA_DECISIONS, PART_SERVICENOW_DECISIONS, _UNREAD, "was_read = 0"),
                (
                    AREA_DECISIONS,
                    PART_SERVICENOW_RECORD,
                    _UNREPORTED,
                    "was_read = 1 AND is_recorded = 0",
                ),
            ),
        ),
        _asked(
            f"({scorecard_sql.scored_applications(catalog, schemas)})",
            (
                (AREA_SCORECARD, PART_SCORECARD, _FOUND, "has_judged = 1"),
                (
                    AREA_SCORECARD,
                    PART_SCORED_RESOURCE,
                    _UNREPORTED,
                    "was_scored > 0 AND has_scorecard = 0",
                ),
                (AREA_SCORECARD, PART_NOT_JUDGED, _UNREPORTED, "has_unassessed = 1"),
            ),
        ),
        _asked(
            f"({scorecard_sql.capable_applications(catalog, schemas)})",
            (
                (AREA_CAPABILITIES, PART_CAPABILITIES, _FOUND, "was_looked_at = 1"),
                (AREA_CAPABILITIES, PART_NOT_LOOKED_FOR, _UNREPORTED, "was_left_out = 1"),
            ),
        ),
    ]
    return " UNION ALL ".join(selects)


# What each word the findings views answer of an application is, in an area's
# terms: the part it names and whether it is found, not read or not reported.
_FINDING_WORDS: Mapping[str, Tuple[str, str]] = {
    findings_sql.FOUND_FINDINGS: ("", _FOUND),
    findings_sql.UNREAD_EVALUATION: (PART_EVALUATION, _UNREAD),
    findings_sql.UNREAD_BEYOND_LIST: (PART_BEYOND_LIST, _UNREAD),
    findings_sql.UNREAD_NOT_COMPARED: (PART_NOT_COMPARED, _UNREAD),
    findings_sql.UNREPORTED_NOT_OBSERVABLE: (PART_NOT_OBSERVABLE, _UNREPORTED),
    findings_sql.UNREPORTED_NO_DESIGN: (PART_NO_DESIGN, _UNREPORTED),
    findings_sql.UNREPORTED_NO_RULE: (PART_NO_RULE, _UNREPORTED),
    findings_sql.UNREPORTED_NO_BINDING: (PART_NO_BINDING, _UNREPORTED),
    findings_sql.UNREPORTED_UNBOUND_NODE: (PART_UNBOUND_NODE, _UNREPORTED),
    findings_sql.UNREPORTED_UNBOUND_PART: (PART_UNBOUND_PART, _UNREPORTED),
}
_FINDING_AREAS: Mapping[str, Tuple[str, str]] = {
    ENGINE_POLICY: (AREA_POLICY, PART_VIOLATIONS),
    ENGINE_DRIFT: (AREA_DRIFT, PART_DRIFT),
}


def _findings(catalog: str, schemas: CanonicalSchemas) -> str:
    """What the policy engine and the drift comparison answer of each
    application: an engine whose results are not in the batch is not read, and
    one that evaluated a design and found nothing gives no row."""
    rows = ", ".join(
        f"('{engine}', '{word}', '{area}', '{part or found}', '{answer}')"
        for engine, (area, found) in _FINDING_AREAS.items()
        for word, (part, answer) in _FINDING_WORDS.items()
    )
    return (
        "SELECT f.application_id, w.area, w.part, w.word "  # noqa: S608
        f"FROM ({findings_sql.asked_of_applications(catalog, schemas)}) f "
        f"JOIN (SELECT * FROM VALUES {rows} AS _f(engine, said, area, part, word)) w "
        "ON w.engine = f.engine AND w.said = f.word"
    )


def _publishing(publishes: object) -> str:
    if publishes is None:
        return NOT_REPORTED
    return PUBLISHES if publishes is True else PUBLISHES_NOWHERE


def coverage(
    catalog: str,
    schemas: CanonicalSchemas,
    rules: ImpactRules,
    columns: Sequence[str],
    recovery_view: str,
    publishes: object = None,
) -> str:
    """Each application once for each area of a review, with one of five
    answers. ``publishes`` is whether the deployment publishes to Ardoq, where
    the settings of the job that builds the view say."""
    objectives = quoted(catalog, schemas.gold, recovery_view)
    components = quoted(catalog, schemas.gold, VIEW_APPLICATION_COMPONENTS_CURRENT)

    def listed(word: str) -> str:
        parts = f"array_sort(collect_set(CASE WHEN word = '{word}' THEN part END))"
        return f"coalesce({parts}, {EMPTY_LIST})"

    def any_of(word: str) -> str:
        return f"max(CASE WHEN word = '{word}' THEN 1 ELSE 0 END)"

    # Not an answer of today: a view the area reads says a part was not read, a
    # source of the area was not read in the newest run, or none was read.
    unread = (
        "(coalesce(p.unread, 0) = 1 OR size(g.sources_not_read) > 0 OR size(g.sources_read) = 0)"
    )
    unreported = "coalesce(p.unreported, 0) = 1"
    select: Mapping[str, str] = {
        "application_enterprise_entity_id": "a.application_id",
        "application_key": "a.application_key",
        "review_area": "g.area",
        "coverage_status": (
            f"CASE WHEN coalesce(p.found, 0) = 1 AND ({unread} OR {unreported}) "
            f"THEN '{PARTLY_ANSWERED}' WHEN coalesce(p.found, 0) = 1 THEN '{ANSWERED}' "
            f"WHEN {unread} THEN '{NOT_READ}' WHEN {unreported} THEN '{NOT_REPORTED}' "
            f"ELSE '{NONE_FOUND}' END"
        ),
        "answered_by": f"coalesce(p.answered_by, {EMPTY_LIST})",
        "not_reported": f"coalesce(p.not_reported, {EMPTY_LIST})",
        # What was not read: the parts that say so, the sources the newest run
        # did not read, and the whole area where it read no source of it.
        "not_read": (
            f"array_sort(array_distinct(concat(coalesce(p.not_read, {EMPTY_LIST}), "
            "g.sources_not_read, CASE WHEN size(g.sources_read) = 0 "
            f"THEN array('{NO_SOURCE_READ}') ELSE {EMPTY_LIST} END)))"
        ),
        "sources_read": "g.sources_read",
        "sources_not_read": "g.sources_not_read",
        "oldest_read_at": "g.oldest_read_at",
        "data_age_days": age_in_days("g.oldest_read_at"),
        "ardoq_publishing": f"'{_publishing(publishes)}'",
    }
    return (
        f"WITH {entities(catalog, schemas)}, {_batches(catalog, schemas)}, "  # noqa: S608
        f"area_sources AS ({_area_sources(rules)}), guard AS ({_guard()}), "
        "objectives AS (SELECT application_enterprise_entity_id AS application_id, "
        "recovery_time_minutes AS recovery_time, recovery_point_minutes AS recovery_point, "
        "recovery_time_declared AS time_text, recovery_point_declared AS point_text "
        f"FROM {objectives} WHERE recovery_statement = '{REQUIRED}' "
        "AND application_enterprise_entity_id IS NOT NULL), "
        "designed AS (SELECT application_enterprise_entity_id AS application_id "
        f"FROM {components} WHERE application_enterprise_entity_id IS NOT NULL "
        "GROUP BY application_enterprise_entity_id), "
        f"parts AS ({_parts(catalog, schemas)}), "
        f"answers AS (SELECT application_id, area, {any_of(_FOUND)} AS found, "
        f"{any_of(_UNREAD)} AS unread, {any_of(_UNREPORTED)} AS unreported, "
        f"{listed(_FOUND)} AS answered_by, {listed(_UNREPORTED)} AS not_reported, "
        f"{listed(_UNREAD)} AS not_read FROM parts GROUP BY application_id, area) "
        f"SELECT {', '.join(f'{select[name]} AS {name}' for name in columns)} "
        "FROM applications a CROSS JOIN guard g "
        "LEFT JOIN answers p ON p.application_id = a.application_id AND p.area = g.area"
    )


def cross_source_links(rules: ImpactRules, columns: Sequence[str]) -> str:
    """Each kind of link the sync makes between two sources after it has
    published them, with whether the curated data holds it."""

    def text(value: str) -> str:
        return f"'{value}'" if value else "CAST(NULL AS STRING)"

    rows: List[str] = []
    for place, link in enumerate(rules.links, 1):
        literals([link.link, link.links, link.held_in, link.gap])
        rows.append(
            f"({place}, '{link.link}', '{link.links}', '{LINK_WORDS[link.status]}', "
            f"{text(link.held_in)}, {text(link.gap)})"
        )
    names = ("link_order", "link_kind", "link_between", "curated_status", "held_in", "gap")
    if tuple(columns) != names:
        raise ImpactRulesError("The view of links holds its six columns and no other.")
    return f"SELECT * FROM VALUES {', '.join(rows)} AS _l({', '.join(names)})"  # noqa: S608
