"""Where a workload is active, and how often it must move, in the canonical model
(ADR 0033).

The five attributes an entity gains: whether it is active and the site and unit it
runs in, from the sources that discover it, and the rotation interval and soak its
declared architecture asks for. This module holds how a cleansed record supplies
each, the expectations that quarantine an entity holding a value outside their
range, and what each column means. Statement text is built only from constants.
"""

from typing import Callable, Dict, Mapping, Sequence, Tuple

from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.csdm import ACTIVE_STATES as ACTIVE_STATES
from ardoq_sync.csdm import BUSINESS_APPLICATION
from ardoq_sync.source_descriptors import (
    ARCHITECTURE_SOURCE,
    SERVICENOW_SOURCE,
    TRAIT_CLOUD,
    sources_with,
)

ACTIVE_STATE = "active_state"
HOSTING_SITE = "hosting_site"
HOSTING_UNIT = "hosting_unit"
ROTATION_MAX_INTERVAL_DAYS = "rotation_max_interval_days"
ROTATION_MIN_SOAK_HOURS = "rotation_min_soak_hours"

# What a discovering source reads. It moves with the estate, so the entity
# dimension keeps no history of it: the placement ledger does.
PLACEMENT_ATTRIBUTES: Tuple[str, ...] = (ACTIVE_STATE, HOSTING_SITE, HOSTING_UNIT)
# What the declared architecture asks of a workload.
DECLARED_ATTRIBUTES: Tuple[str, ...] = (ROTATION_MAX_INTERVAL_DAYS, ROTATION_MIN_SOAK_HOURS)
ROTATION_ATTRIBUTES: Tuple[str, ...] = (*PLACEMENT_ATTRIBUTES, *DECLARED_ATTRIBUTES)
ATTRIBUTE_TYPES: Mapping[str, str] = {name: "BIGINT" for name in DECLARED_ATTRIBUTES}

# The sources that may say where a workload is active, most trusted first. The
# declared architecture is never one: it states what should be, not what is.
_DISCOVERY = ("Azure", "AWS", "GCP", "OCI", "VMware", "Kubernetes", "Ansible", "IBM_ACE")
PLACEMENT_SOURCES: Tuple[str, ...] = (*_DISCOVERY, SERVICENOW_SOURCE)
DECLARED_SOURCES: Tuple[str, ...] = (ARCHITECTURE_SOURCE,)
ARCHITECTURE_SOURCE_TABLE = "architectureascode"
SERVICENOW_SOURCE_TABLE = "servicenow"

MAX_TEXT_LENGTH = 256
MIN_INTERVAL_DAYS, MAX_INTERVAL_DAYS = 1, 3650
MIN_SOAK_HOURS, MAX_SOAK_HOURS = 0, 8760
_NO_VALUE = "CAST(NULL AS STRING)"


def extractions(field_sql: Callable[[str], str]) -> Dict[str, str]:
    """How a cleansed row supplies each attribute. ``field_sql`` gives the trimmed,
    non-blank text a record holds under a name at its top level or in its extra
    fields."""
    out: Dict[str, str] = {ACTIVE_STATE: f"upper({field_sql(ACTIVE_STATE)})"}
    for name in (HOSTING_SITE, HOSTING_UNIT):
        out[name] = f"substr({field_sql(name)}, 1, {MAX_TEXT_LENGTH})"
    for name in DECLARED_ATTRIBUTES:
        out[name] = f"try_cast({field_sql(name)} AS BIGINT)"
    return out


def source_extractions() -> Dict[Tuple[str, str], str]:
    """A declared element bound to a resource is given that resource's placement
    for Ardoq; the model takes placement from the resource alone."""
    return {(ARCHITECTURE_SOURCE_TABLE, name): _NO_VALUE for name in PLACEMENT_ATTRIBUTES}


def survived_region(field_sql: Callable[[str], str]) -> Dict[Tuple[str, str], str]:
    """A ServiceNow record's region in survivorship: its site, written as a region
    is, lower case and without spaces. Data quality compares the region it reports."""
    site = f"replace(lower({field_sql(HOSTING_SITE)}), ' ', '')"
    return {(SERVICENOW_SOURCE_TABLE, "region"): f"nullif({site}, '')"}


def versioned_provenance_sql() -> str:
    """The provenance the entity dimension versions: every attribute's but the
    placement's, whose source may change as often as its value. Sorted, as a map's
    entries have no order."""
    return (
        "filter(array_sort(map_entries(_attr_provenance)), "
        f"e -> e.key NOT IN ({sql_list(PLACEMENT_ATTRIBUTES)}))"
    )


def _in_range(name: str, low: int, high: int) -> str:
    return f"coalesce({name} IS NULL OR {name} BETWEEN {int(low)} AND {int(high)}, false)"


# Expectations on every survivorship row, false and never null when they fail.
ROTATION_RULES: Mapping[str, str] = {
    "known_active_state": (
        f"coalesce({ACTIVE_STATE} IS NULL OR {ACTIVE_STATE} IN ({sql_list(ACTIVE_STATES)}), false)"
    ),
    "rotation_interval_in_range": _in_range(
        ROTATION_MAX_INTERVAL_DAYS, MIN_INTERVAL_DAYS, MAX_INTERVAL_DAYS
    ),
    "rotation_soak_in_range": _in_range(ROTATION_MIN_SOAK_HOURS, MIN_SOAK_HOURS, MAX_SOAK_HOURS),
}

ATTRIBUTE_COMMENTS: Mapping[str, str] = {
    ACTIVE_STATE: (
        "Whether the entity serves now: ACTIVE, STANDBY (a replica or a passive member of a "
        "pair), STOPPED or UNKNOWN, as its discovering source last read it."
    ),
    HOSTING_SITE: (
        "The region or datacenter the entity runs in, as its discovering source names it."
    ),
    HOSTING_UNIT: (
        "The zone, the cluster and ESXi host, or the rack the entity runs in, within its site."
    ),
    ROTATION_MAX_INTERVAL_DAYS: (
        "Days within which the declared architecture requires the workload to move to "
        "another site or host, 1 to 3650. Empty when it declares none."
    ),
    ROTATION_MIN_SOAK_HOURS: (
        "Hours the declared architecture requires the workload to stay at its destination "
        "for a move to count, 0 to 8760. Empty when it declares none."
    ),
}

# --- The ledgers ----------------------------------------------------------

PLACEMENT_TABLE = "fact_app_active_placement"
ROTATIONS_TABLE = "fact_app_site_rotations"
REGION, DATACENTER = "REGION", "DATACENTER"
REGION_FAILOVER = "REGION_FAILOVER"
DATACENTER_SWITCHOVER = "DATACENTER_SWITCHOVER"
ZONE_ROTATION = "ZONE_ROTATION"
ESXI_HOST_ROTATION = "ESXI_HOST_ROTATION"
# The level each kind of rotation is of: the site, the zone, the host.
ROTATION_LEVELS: Mapping[str, int] = {
    REGION_FAILOVER: 0,
    DATACENTER_SWITCHOVER: 0,
    ZONE_ROTATION: 1,
    ESXI_HOST_ROTATION: 2,
}
SITE_ROTATIONS: Tuple[str, ...] = (REGION_FAILOVER, DATACENTER_SWITCHOVER)
# A state these sources supply is of a region; any other source's, of a datacenter.
REGION_SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
HOST_SOURCE = "VMware"
CMDB_SOURCE = SERVICENOW_SOURCE

# --- The views ------------------------------------------------------------

VIEW_PLACEMENT_CURRENT = "vw_fact_app_active_placement_current"
VIEW_ROTATIONS_CURRENT = "vw_fact_app_site_rotations_current"
VIEW_COMPLIANCE = "vw_app_site_rotation_compliance"
ROTATION_VIEWS: Tuple[str, ...] = (VIEW_PLACEMENT_CURRENT, VIEW_ROTATIONS_CURRENT, VIEW_COMPLIANCE)
NO_ACTIVE_WORKLOAD, OVERDUE, NEVER_ROTATED = "NO_ACTIVE_WORKLOAD", "OVERDUE", "NEVER_ROTATED"
SOAK_INSUFFICIENT, DUE_SOON, COMPLIANT = "SOAK_INSUFFICIENT", "DUE_SOON", "COMPLIANT"
# The first that holds is the status of an application.
COMPLIANCE_STATUSES: Tuple[str, ...] = (
    NO_ACTIVE_WORKLOAD,
    OVERDUE,
    NEVER_ROTATED,
    SOAK_INSUFFICIENT,
    DUE_SOON,
    COMPLIANT,
)
DUE_SOON_DAYS = 30
MAX_LISTED = 20  # sites, and hosts, a row names: the first, sorted
OVERDUE_APP_SITE_ROTATION = "OVERDUE_APP_SITE_ROTATION"
OVERDUE_ESXI_HOST_ROTATION = "OVERDUE_ESXI_HOST_ROTATION"
UNCONFIRMED_SHORT_SOAK_ROTATION = "UNCONFIRMED_SHORT_SOAK_ROTATION"
ROTATION_ANOMALY_CODES: Tuple[str, ...] = (
    OVERDUE_APP_SITE_ROTATION,
    OVERDUE_ESXI_HOST_ROTATION,
    UNCONFIRMED_SHORT_SOAK_ROTATION,
)
# When each is reported: over a row ``c`` of the compliance view, or ``r`` of the
# rotation view.
OVERDUE_SITE_SQL = f"c.in_rotation_scope AND c.rotation_compliance_status = '{OVERDUE}'"
OVERDUE_HOST_SQL = (
    "c.in_rotation_scope AND c.has_esxi_workload AND c.days_since_last_host_rotation > c.sla_days"
)
SHORT_SOAK_SQL = "NOT r.soak_open AND NOT r.soak_met"
MIXED = "MIXED"
TIER_ONE: Tuple[str, ...] = ("TIER_1", "CRITICAL")
TIER_TWO: Tuple[str, ...] = ("TIER_2", "HIGH")

# What the views add to the columns of the ledgers.
VIEW_COLUMN_COMMENTS: Mapping[str, str] = {
    "soak_met": "Whether the soak reached the minimum that applied when the move was recorded.",
    "soak_open": "Whether the soak may still grow: no later run has frozen it.",
    "enterprise_entity_id": "The Business Application entity of the application.",
    "canonical_name": "The name of the application.",
    "owner_email": "Who owns the application.",
    "application_criticality": "The business criticality of the application.",
    "active_sites": "The first 20 sites its workloads are active in, in the latest run held.",
    "active_hosts": "The first 20 ESXi hosts its workloads are active on then. Empty without one.",
    "active_site_kind": "REGION, DATACENTER, or MIXED when its active sites are of both kinds.",
    "first_observed_at": "The first run that found a workload of the application active.",
    "last_rotation_at": "Its last move between sites. Empty when it has never made one.",
    "last_rotation_type": "The kind of that move: REGION_FAILOVER or DATACENTER_SWITCHOVER.",
    "last_rotation_soak_hours": "The longest soak of a move between sites within the interval.",
    "days_since_last_rotation": (
        "Days since its last move between sites, or since it was first observed."
    ),
    "last_host_rotation_at": "Its last move of any kind: between sites, zones or ESXi hosts.",
    "days_since_last_host_rotation": (
        "Days since its last move of any kind, or since it was first observed."
    ),
    "has_esxi_workload": "Whether an active workload of the application runs on an ESXi host.",
    "sla_days": (
        "Days within which it must move between sites: the interval its architecture "
        "declares, else the tier 1 setting for a tier 1 or critical application, else the "
        "general setting."
    ),
    "in_rotation_scope": (
        "Whether a finding is reported for it: a tier 1 or tier 2 application, or one whose "
        "architecture declares an interval."
    ),
    "rotation_compliance_status": (
        "The first that holds of NO_ACTIVE_WORKLOAD, OVERDUE, NEVER_ROTATED, "
        "SOAK_INSUFFICIENT, DUE_SOON and COMPLIANT."
    ),
}
COMPLIANCE_COLUMNS: Tuple[str, ...] = (
    "enterprise_entity_id",
    "canonical_name",
    "dog_tag_apm",
    "owner_email",
    "application_criticality",
    "active_sites",
    "active_hosts",
    "active_site_kind",
    "active_workload_count",
    "first_observed_at",
    "last_rotation_at",
    "last_rotation_type",
    "last_rotation_soak_hours",
    "days_since_last_rotation",
    "last_host_rotation_at",
    "days_since_last_host_rotation",
    "has_esxi_workload",
    "sla_days",
    "min_soak_hours",
    "in_rotation_scope",
    "rotation_compliance_status",
)
VIEW_COMMENTS: Mapping[str, str] = {
    VIEW_PLACEMENT_CURRENT: (
        "Where the active workloads of each application run: the placement of the latest "
        "sync run that found any, with each entity as it is after merges."
    ),
    VIEW_ROTATIONS_CURRENT: (
        "Every move of an application between sites, zones or ESXi hosts within the "
        "retention, with whether its soak met the minimum and whether it may still grow."
    ),
    VIEW_COMPLIANCE: (
        "One row per Business Application with an APMnnnnn that has ever had an active "
        "workload: where it runs, when it last moved between sites and whether that is "
        "within the interval that applies to it."
    ),
}


def applications(canonical: str) -> str:
    """One entity for each APMnnnnn: the Business Application of the CMDB where there
    is one, else the declared system, with the interval and the soak whichever of
    them declares. ``canonical`` is a quoted name or an ``IDENTIFIER`` marker."""
    cmdb = f"array_contains(contributing_sources, '{CMDB_SOURCE}')"
    return (
        f"SELECT dog_tag_apm, coalesce(min(CASE WHEN {cmdb} THEN enterprise_entity_id END), "  # noqa: S608
        "min(enterprise_entity_id)) AS app_enterprise_entity_id, "
        f"min({ROTATION_MAX_INTERVAL_DAYS}) AS declared_interval_days, "
        f"min({ROTATION_MIN_SOAK_HOURS}) AS min_soak_hours FROM {canonical} "
        f"WHERE record_status = 'ACTIVE' AND csdm_class = '{BUSINESS_APPLICATION}' "
        "AND dog_tag_apm IS NOT NULL GROUP BY dog_tag_apm"
    )


def _resolved(alias: str, column: str) -> str:
    return f"coalesce({alias}.surviving_enterprise_id, f.{column}) AS {column}"


def placement_current_body(placement: str, redirects: str, columns: Sequence[str]) -> str:
    """``columns`` of the rows of the latest batch that holds each application."""
    resolved = {
        "app_enterprise_entity_id": _resolved("ma", "app_enterprise_entity_id"),
        "workload_enterprise_entity_id": _resolved("mw", "workload_enterprise_entity_id"),
    }
    return (
        "SELECT "  # noqa: S608
        + ", ".join(resolved.get(name, f"f.{name}") for name in columns)
        + f" FROM {placement} f JOIN (SELECT dog_tag_apm, max(observed_at) AS observed_at "  # noqa: S608
        f"FROM {placement} GROUP BY dog_tag_apm) l ON l.dog_tag_apm = f.dog_tag_apm "
        "AND l.observed_at = f.observed_at "
        f"LEFT JOIN ({redirects}) ma ON ma.retired_enterprise_id = f.app_enterprise_entity_id "
        f"LEFT JOIN ({redirects}) mw "
        "ON mw.retired_enterprise_id = f.workload_enterprise_entity_id"
    )


def rotations_current_body(rotations: str, redirects: str, columns: Sequence[str]) -> str:
    """``columns`` of every rotation row, ``soak_met`` and ``soak_open`` among them."""
    derived = {
        "app_enterprise_entity_id": _resolved("m", "app_enterprise_entity_id"),
        "soak_met": "coalesce(f.soak_duration_hours >= f.min_soak_hours, false) AS soak_met",
        "soak_open": "f.soak_frozen_at IS NULL AS soak_open",
    }
    return (
        "SELECT "  # noqa: S608
        + ", ".join(derived.get(name, f"f.{name}") for name in columns)
        + f" FROM {rotations} f LEFT JOIN ({redirects}) m "
        "ON m.retired_enterprise_id = f.app_enterprise_entity_id"
    )


def _days_since(expression: str) -> str:
    return f"datediff(current_date(), CAST({expression} AS DATE))"


def compliance_body(
    canonical: str,
    placement: str,
    rotations: str,
    sla_days: int,
    tier1_sla_days: int,
    min_soak_hours: int,
) -> str:
    """One row per application with a placement row. The three settings are whole
    numbers written into the body: a view takes no parameter."""
    site = f"rotation_type IN ({sql_list(SITE_ROTATIONS)})"
    since = _days_since("coalesce(s.last_rotation_at, h.first_observed_at)")
    since_any = _days_since("coalesce(s.last_move_at, h.first_observed_at)")
    statuses = (
        (NO_ACTIVE_WORKLOAD, "n.dog_tag_apm IS NULL"),
        (OVERDUE, f"{since} > b.sla_days"),
        (NEVER_ROTATED, "s.last_rotation_at IS NULL"),
        (SOAK_INSUFFICIENT, "coalesce(k.soak_hours < b.min_soak_hours, true)"),
        (DUE_SOON, f"{since} >= b.sla_days - {DUE_SOON_DAYS}"),
    )
    status = " ".join(f"WHEN {condition} THEN '{name}'" for name, condition in statuses)
    select = {
        "enterprise_entity_id": "b.app_enterprise_entity_id",
        "canonical_name": "b.canonical_name",
        "dog_tag_apm": "b.dog_tag_apm",
        "owner_email": "b.owner_email",
        "application_criticality": "b.application_criticality",
        "active_sites": "n.active_sites",
        "active_hosts": "n.active_hosts",
        "active_site_kind": "n.active_site_kind",
        "active_workload_count": "coalesce(n.active_workload_count, 0)",
        "first_observed_at": "h.first_observed_at",
        "last_rotation_at": "s.last_rotation_at",
        "last_rotation_type": "s.last_rotation_type",
        "last_rotation_soak_hours": "k.soak_hours",
        "days_since_last_rotation": since,
        "last_host_rotation_at": "s.last_move_at",
        "days_since_last_host_rotation": since_any,
        "has_esxi_workload": "coalesce(n.has_esxi_workload, false)",
        "sla_days": "b.sla_days",
        "min_soak_hours": "b.min_soak_hours",
        "in_rotation_scope": "b.in_rotation_scope",
        "rotation_compliance_status": f"CASE {status} ELSE '{COMPLIANT}' END",
    }
    tier_one = f"coalesce(c.application_criticality IN ({sql_list(TIER_ONE)}), false)"
    in_scope = sql_list((*TIER_ONE, *TIER_TWO))
    return (
        "WITH bounds AS (SELECT a.dog_tag_apm, a.app_enterprise_entity_id, c.canonical_name, "  # noqa: S608
        "c.owner_email, c.application_criticality, coalesce(a.declared_interval_days, "
        f"CASE WHEN {tier_one} THEN {int(tier1_sla_days)} ELSE {int(sla_days)} END) AS sla_days, "
        f"coalesce(a.min_soak_hours, {int(min_soak_hours)}) AS min_soak_hours, "
        f"coalesce(c.application_criticality IN ({in_scope}), false) "
        "OR a.declared_interval_days IS NOT NULL AS in_rotation_scope "
        f"FROM ({applications(canonical)}) a "
        f"JOIN {canonical} c ON c.enterprise_entity_id = a.app_enterprise_entity_id), "
        "held AS (SELECT dog_tag_apm, min(observed_at) AS first_observed_at "
        f"FROM {placement} GROUP BY dog_tag_apm), "
        # The latest batch the ledger holds, whichever applications it placed.
        "placed AS (SELECT p.dog_tag_apm, "
        f"array_join(slice(array_sort(collect_set(p.site_id)), 1, {MAX_LISTED}), ', ') "
        "AS active_sites, nullif(array_join(slice(array_sort(collect_set(p.esxi_host_name)), "
        f"1, {MAX_LISTED}), ', '), '') AS active_hosts, "
        f"CASE count(DISTINCT CASE WHEN p.site_kind = '{REGION}' THEN p.site_id END) WHEN 0 "
        f"THEN '{DATACENTER}' WHEN count(DISTINCT p.site_id) THEN '{REGION}' ELSE '{MIXED}' END "
        "AS active_site_kind, count(DISTINCT p.workload_enterprise_entity_id) "
        "AS active_workload_count, count(p.esxi_host_id) > 0 AS has_esxi_workload "
        f"FROM {placement} p WHERE p.observed_at = (SELECT max(observed_at) FROM {placement}) "
        "GROUP BY p.dog_tag_apm), "
        # The newest site move's kind; of two at one time, the later named.
        f"moved AS (SELECT dog_tag_apm, max(CASE WHEN {site} THEN observed_at END) "
        f"AS last_rotation_at, max(CASE WHEN {site} THEN named_struct('at', observed_at, "
        "'kind', rotation_type) END).kind AS last_rotation_type, "
        f"max(observed_at) AS last_move_at FROM {rotations} GROUP BY dog_tag_apm), "
        "soaked AS (SELECT b.dog_tag_apm, max(r.soak_duration_hours) AS soak_hours "
        f"FROM bounds b JOIN {rotations} r ON r.dog_tag_apm = b.dog_tag_apm AND r.{site} "
        f"AND {_days_since('r.observed_at')} <= b.sla_days GROUP BY b.dog_tag_apm) "
        "SELECT "
        + ", ".join(f"{select[name]} AS {name}" for name in COMPLIANCE_COLUMNS)
        + " FROM bounds b JOIN held h ON h.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN placed n ON n.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN moved s ON s.dog_tag_apm = b.dog_tag_apm "
        "LEFT JOIN soaked k ON k.dog_tag_apm = b.dog_tag_apm"
    )
