"""IT asset life cycle and vulnerability exposure in the canonical model (ADR 0032).

The twelve attributes ServiceNow Hardware and Software Asset Management and
Vulnerability Response give an entity: how a cleansed record supplies each, the
expectations that quarantine an entity holding a value outside their vocabulary,
what each column means, the predicates of the six findings, and the Gold views
``vw_it_asset_lifecycle_current`` and ``vw_vr_exposure_current`` the two posture
metric views read. Statement text is built only from constants.
"""

from typing import Callable, Dict, Mapping, Tuple

from ardoq_sync.canonical.ai_governance import sql_list
from ardoq_sync.canonical.layout import ACTIVE
from ardoq_sync.csdm import COMPLIANCE_STATUSES as COMPLIANCE_STATUSES
from ardoq_sync.csdm import MAX_RISK_SCORE
from ardoq_sync.csdm import REMEDIATION_STATUSES as REMEDIATION_STATUSES
from ardoq_sync.intel.gti import EXPLOITATION_SEVERITY
from ardoq_sync.source_descriptors import TRAIT_MACHINE_DISCOVERY, bound_first
from ardoq_sync.store.uc_semantics import Semantics, semantics_for

ASSET_TAG = "asset_tag"
SERIAL_NUMBER = "serial_number"
ASSET_LIFECYCLE_STATE = "asset_lifecycle_state"
END_OF_LIFE_DATE = "end_of_life_date"
END_OF_SUPPORT_DATE = "end_of_support_date"
WARRANTY_EXPIRATION_DATE = "warranty_expiration_date"
LICENSE_COMPLIANCE_STATUS = "license_compliance_status"
VR_REMEDIATION_STATUS = "vr_remediation_status"
VR_OPEN_VIT_COUNT = "vr_open_vit_count"
VR_CRITICAL_VIT_COUNT = "vr_critical_vit_count"
VR_OVERDUE_SLA_COUNT = "vr_overdue_sla_count"
VR_MAX_RISK_SCORE = "vr_max_risk_score"

ASSET_ATTRIBUTES: Tuple[str, ...] = (
    ASSET_TAG,
    SERIAL_NUMBER,
    ASSET_LIFECYCLE_STATE,
    END_OF_LIFE_DATE,
    END_OF_SUPPORT_DATE,
    WARRANTY_EXPIRATION_DATE,
    LICENSE_COMPLIANCE_STATUS,
)
# What only a caller allowed to read threat intelligence may see.
VR_ATTRIBUTES: Tuple[str, ...] = (
    VR_REMEDIATION_STATUS,
    VR_OPEN_VIT_COUNT,
    VR_CRITICAL_VIT_COUNT,
    VR_OVERDUE_SLA_COUNT,
    VR_MAX_RISK_SCORE,
)
EXPOSURE_AND_ASSET_ATTRIBUTES: Tuple[str, ...] = (*ASSET_ATTRIBUTES, *VR_ATTRIBUTES)
COUNT_ATTRIBUTES: Tuple[str, ...] = (
    VR_OPEN_VIT_COUNT,
    VR_CRITICAL_VIT_COUNT,
    VR_OVERDUE_SLA_COUNT,
    VR_MAX_RISK_SCORE,
)
DATE_ATTRIBUTES: Tuple[str, ...] = (END_OF_LIFE_DATE, END_OF_SUPPORT_DATE, WARRANTY_EXPIRATION_DATE)
_UPPER_CASED: Tuple[str, ...] = (
    ASSET_LIFECYCLE_STATE,
    LICENSE_COMPLIANCE_STATUS,
    VR_REMEDIATION_STATUS,
)
ATTRIBUTE_TYPES: Mapping[str, str] = {name: "BIGINT" for name in COUNT_ATTRIBUTES}
MAX_VR_RISK_SCORE = MAX_RISK_SCORE
DISPOSED_STATES: Tuple[str, ...] = ("DISPOSED", "RETIRED")
NON_COMPLIANT = "NON_COMPLIANT"
EXPIRED_DEFERRAL = "EXPIRED_DEFERRAL"
_DATE_LENGTH = 10
# An ISO calendar date; the cast then refuses one that is no day, such as 2027-02-30.
_ISO_DATE = "^[0-9]{4}-[0-9]{2}-[0-9]{2}$"


def _date_sql(value: str) -> str:
    head = f"substr({value}, 1, {_DATE_LENGTH})"
    return (
        f"CASE WHEN {head} RLIKE '{_ISO_DATE}' "
        f"AND try_cast({head} AS DATE) IS NOT NULL THEN {head} END"
    )


def extractions(field_sql: Callable[[str], str]) -> Dict[str, str]:
    """How a cleansed row supplies each attribute. ``field_sql`` gives the trimmed,
    non-blank text a record holds under a name at its top level or in its extra
    fields; every source reads the attributes the same way."""
    out: Dict[str, str] = {}
    for name in EXPOSURE_AND_ASSET_ATTRIBUTES:
        value = field_sql(name)
        if name in COUNT_ATTRIBUTES:
            out[name] = f"try_cast({value} AS BIGINT)"
        elif name in DATE_ATTRIBUTES:
            out[name] = _date_sql(value)
        elif name in _UPPER_CASED:
            out[name] = f"upper({value})"
        else:
            out[name] = value
    return out


def _known(name: str, vocabulary: Tuple[str, ...]) -> str:
    return f"coalesce({name} IS NULL OR {name} IN ({sql_list(vocabulary)}), false)"


# Expectations on every survivorship row, false and never null when they fail.
EXPOSURE_AND_ASSET_RULES: Mapping[str, str] = {
    "known_license_compliance_status": _known(LICENSE_COMPLIANCE_STATUS, COMPLIANCE_STATUSES),
    "known_vr_remediation_status": _known(VR_REMEDIATION_STATUS, REMEDIATION_STATUSES),
    "vr_risk_score_in_range": (
        f"coalesce({VR_MAX_RISK_SCORE} IS NULL OR "
        f"{VR_MAX_RISK_SCORE} BETWEEN 0 AND {int(MAX_VR_RISK_SCORE)}, false)"
    ),
}

ATTRIBUTE_COMMENTS: Mapping[str, str] = {
    ASSET_TAG: "Asset tag of the hardware or software asset, from ServiceNow asset management.",
    SERIAL_NUMBER: (
        "Hardware serial number, from ServiceNow, else Ansible facts; also a match key of "
        "identity resolution unless it is a placeholder."
    ),
    ASSET_LIFECYCLE_STATE: (
        "Asset life cycle state, upper-cased, such as IN_USE, IN_STOCK, RETIRED or DISPOSED, "
        "from ServiceNow asset management."
    ),
    END_OF_LIFE_DATE: (
        "End of life date, YYYY-MM-DD: the earliest date of the hardware model and of the "
        "installed software, from ServiceNow, else the declared architecture."
    ),
    END_OF_SUPPORT_DATE: (
        "End of support date, YYYY-MM-DD: the earliest date of the hardware model and of the "
        "installed software, from ServiceNow, else the declared architecture."
    ),
    WARRANTY_EXPIRATION_DATE: "Warranty expiration date of the hardware asset, YYYY-MM-DD.",
    LICENSE_COMPLIANCE_STATUS: (
        "Software licence position of the product: COMPLIANT, NON_COMPLIANT or OVER_LICENSED, "
        "from ServiceNow software asset management."
    ),
    VR_REMEDIATION_STATUS: (
        "Vulnerability remediation status, the worst of the open vulnerable items: "
        "EXPIRED_DEFERRAL, PAST_DUE_TTR, APPROACHING_TTR, WITHIN_TTR, DEFERRED, or CLEAN."
    ),
    VR_OPEN_VIT_COUNT: "Open vulnerable items ServiceNow Vulnerability Response holds for it.",
    VR_CRITICAL_VIT_COUNT: "Open vulnerable items rated critical.",
    VR_OVERDUE_SLA_COUNT: "Open vulnerable items past their remediation target.",
    VR_MAX_RISK_SCORE: "Highest risk score, 0 to 100, of its open vulnerable items.",
}

ZOMBIE_DISPOSED_HARDWARE = "ZOMBIE_DISPOSED_HARDWARE"
HARDWARE_ASSET_WITHOUT_CI = "HARDWARE_ASSET_WITHOUT_CI"
UNLICENSED_SOFTWARE_EXPOSURE = "UNLICENSED_SOFTWARE_EXPOSURE"
EOL_ASSET_IN_PROD = "EOL_ASSET_IN_PROD"
OVERDUE_CRITICAL_VULNERABILITY = "OVERDUE_CRITICAL_VULNERABILITY"
EXPIRED_VULNERABILITY_DEFERRAL = "EXPIRED_VULNERABILITY_DEFERRAL"
ASSET_ANOMALY_CODES: Tuple[str, ...] = (
    ZOMBIE_DISPOSED_HARDWARE,
    HARDWARE_ASSET_WITHOUT_CI,
    UNLICENSED_SOFTWARE_EXPOSURE,
    EOL_ASSET_IN_PROD,
)
# The findings only a caller allowed to read threat intelligence may see.
VR_ANOMALY_CODES: Tuple[str, ...] = (
    OVERDUE_CRITICAL_VULNERABILITY,
    EXPIRED_VULNERABILITY_DEFERRAL,
)
EXPOSURE_AND_ASSET_ANOMALY_CODES: Tuple[str, ...] = (*ASSET_ANOMALY_CODES, *VR_ANOMALY_CODES)
# The sources that discover a running machine or manage its configuration.
DISCOVERY_SOURCES: Tuple[str, ...] = bound_first(TRAIT_MACHINE_DISCOVERY)
# Exploitation confirmed or widespread, the two most severe states.
ACTIVE_EXPLOITATION_STATES: Tuple[str, ...] = tuple(EXPLOITATION_SEVERITY[-2:])
TIER_ONE_CRITICALITIES: Tuple[str, ...] = ("TIER_1", "CRITICAL")


def disposed_sql(prefix: str = "") -> str:
    """A predicate, never null: the asset is disposed of or retired."""
    return f"coalesce({prefix}{ASSET_LIFECYCLE_STATE} IN ({sql_list(DISPOSED_STATES)}), false)"


def discovered_sql(prefix: str = "") -> str:
    """A predicate, never null: a discovery or configuration source contributes."""
    found = " OR ".join(
        f"array_contains({prefix}contributing_sources, '{source}')" for source in DISCOVERY_SOURCES
    )
    return f"coalesce({found}, false)"


def past_sql(column: str) -> str:
    """A predicate, never null: the date in ``column`` is before the current date."""
    return f"coalesce(to_date({column}) < current_date(), false)"


def past_support_sql(prefix: str = "") -> str:
    """A predicate, never null: past the end of life or the end of support."""
    return f"({past_sql(prefix + END_OF_LIFE_DATE)} OR {past_sql(prefix + END_OF_SUPPORT_DATE)})"


def overdue_critical_sql(prefix: str = "") -> str:
    """A predicate, never null: an open item is past its remediation target, and an
    open item is critical, or the entity is exploited or of the highest criticality."""
    critical = (
        f"coalesce({prefix}{VR_CRITICAL_VIT_COUNT} > 0, false) "
        f"OR coalesce({prefix}exploitation_state IN ({sql_list(ACTIVE_EXPLOITATION_STATES)}), "
        "false) "
        f"OR coalesce({prefix}application_criticality IN ({sql_list(TIER_ONE_CRITICALITIES)}), "
        "false)"
    )
    return f"(coalesce({prefix}{VR_OVERDUE_SLA_COUNT} > 0, false) AND ({critical}))"


def unpatchable_sql(prefix: str = "") -> str:
    """A predicate, never null: a critical item is open on an entity past its end of
    life or end of support, so no vendor patch may come."""
    return f"(coalesce({prefix}{VR_CRITICAL_VIT_COUNT} > 0, false) AND {past_support_sql(prefix)})"


VIEW_IT_ASSET_LIFECYCLE_CURRENT = "vw_it_asset_lifecycle_current"
VIEW_VR_EXPOSURE_CURRENT = "vw_vr_exposure_current"
_ENTITY_COLUMNS: Tuple[str, ...] = (
    "enterprise_entity_id",
    "canonical_name",
    "entity_type",
    "csdm_class",
    "owner_email",
    "dog_tag_apm",
    "dog_tag_trmp",
)
_ASSET_FLAGS: Mapping[str, str] = {
    "is_past_end_of_life": past_sql(f"e.{END_OF_LIFE_DATE}"),
    "is_past_end_of_support": past_sql(f"e.{END_OF_SUPPORT_DATE}"),
    "is_warranty_expired": past_sql(f"e.{WARRANTY_EXPIRATION_DATE}"),
    "is_disposed_discovered": f"({disposed_sql('e.')} AND {discovered_sql('e.')})",
}
_VR_CONTEXT: Tuple[str, ...] = (END_OF_LIFE_DATE, END_OF_SUPPORT_DATE, "exploitation_state")
VIEW_IT_ASSET_LIFECYCLE_COLUMNS: Tuple[str, ...] = (
    *_ENTITY_COLUMNS,
    *ASSET_ATTRIBUTES,
    *_ASSET_FLAGS,
)
VIEW_VR_EXPOSURE_COLUMNS: Tuple[str, ...] = (
    *_ENTITY_COLUMNS,
    *VR_ATTRIBUTES,
    *_VR_CONTEXT,
    "is_unpatchable",
)
_VIEW_COLUMN_COMMENTS: Mapping[str, str] = {
    "is_past_end_of_life": "Whether the end of life date is before the current date.",
    "is_past_end_of_support": "Whether the end of support date is before the current date.",
    "is_warranty_expired": "Whether the warranty expiration date is before the current date.",
    "is_disposed_discovered": (
        "Whether the asset is DISPOSED or RETIRED while a cloud, VMware or Ansible source "
        "still reports it: what the ZOMBIE_DISPOSED_HARDWARE finding reports."
    ),
    "is_unpatchable": (
        "Whether a critical vulnerable item is open on an entity past its end of life or "
        "end of support."
    ),
}


def _current(entity_body: str) -> str:
    return (
        f"FROM ({entity_body}) e WHERE e.enterprise_entity_id = e.current_enterprise_entity_id "
        f"AND e.current_record_status = '{ACTIVE}'"
    )


def asset_lifecycle_view_body(entity_body: str) -> str:
    """``vw_it_asset_lifecycle_current``: each current active entity that holds an
    asset attribute other than a serial number, with its life cycle flags.
    ``entity_body`` is the body of the current-entity view, read as a subquery,
    so the view resolves merges itself. It holds no vulnerability column."""
    columns = ", ".join(f"e.{name}" for name in (*_ENTITY_COLUMNS, *ASSET_ATTRIBUTES))
    flags = ", ".join(f"{sql} AS {name}" for name, sql in _ASSET_FLAGS.items())
    # Not the serial number: the CMDB gives one to any discovered item.
    held = " OR ".join(
        f"e.{name} IS NOT NULL" for name in ASSET_ATTRIBUTES if name != SERIAL_NUMBER
    )
    return f"SELECT {columns}, {flags} {_current(entity_body)} AND ({held})"  # noqa: S608


def vr_exposure_view_body(entity_body: str) -> str:
    """``vw_vr_exposure_current``: each current active entity whose remediation
    status is set, with its counts, support dates and exploitation state."""
    columns = ", ".join(f"e.{name}" for name in (*_ENTITY_COLUMNS, *VR_ATTRIBUTES, *_VR_CONTEXT))
    return (
        f"SELECT {columns}, {unpatchable_sql('e.')} AS is_unpatchable "  # noqa: S608
        f"{_current(entity_body)} AND e.{VR_REMEDIATION_STATUS} IS NOT NULL"
    )


def asset_lifecycle_view_semantics(column_comments: Mapping[str, str]) -> Semantics:
    return semantics_for(
        "Each active entity that holds an asset attribute from ServiceNow asset management, "
        "once, with its life cycle and licence position. Count assets as rows.",
        VIEW_IT_ASSET_LIFECYCLE_COLUMNS,
        {**column_comments, **ATTRIBUTE_COMMENTS, **_VIEW_COLUMN_COMMENTS},
    )


def vr_exposure_view_semantics(column_comments: Mapping[str, str]) -> Semantics:
    return semantics_for(
        "Each active entity ServiceNow Vulnerability Response reports on, once, with its open "
        "vulnerable item counts, remediation status and support dates. Count entities as rows.",
        VIEW_VR_EXPOSURE_COLUMNS,
        {**column_comments, **ATTRIBUTE_COMMENTS, **_VIEW_COLUMN_COMMENTS},
    )
