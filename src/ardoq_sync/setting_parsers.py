"""The names, defaults and parsers of the sync engine's settings.

What a setting is called, what it may hold and how its text is read are here;
``EngineSettings`` (``engine_settings.py``) is the value built from them, and
``Config`` (``config.py``) the process-wide facade over one such value.
"""

from __future__ import annotations

import logging
import re
from typing import (
    TYPE_CHECKING,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Tuple,
    TypeVar,
    Union,
)

from ardoq_sync import source_descriptors
from ardoq_sync.architecture.c4 import REFERENCE_ID_PATTERN
from ardoq_sync.canonical.layout import (
    CANONICAL_EXECUTIONS,
    DEFAULT_BRONZE_SCHEMA,
    DEFAULT_GOLD_SCHEMA,
    DEFAULT_SILVER_CANONICAL_SCHEMA,
    DEFAULT_SILVER_CLEANSED_SCHEMA,
    DEFAULT_SILVER_IDENTITY_SCHEMA,
    EXECUTION_JOB,
    EXECUTION_SYNC,
    CanonicalSchemas,
)
from ardoq_sync.csdm import AI_APPLICATION_CLASS, AI_FUNCTION_CLASS, INFRASTRUCTURE_CLASSES
from ardoq_sync.data_flows.log_names import Dataset, OciLog, dataset_named, oci_log_named
from ardoq_sync.data_flows.observed import (
    DEFAULT_WINDOW_HOURS,
    HOURS_OF_A_DAY,
    MAX_WINDOW_HOURS,
)
from ardoq_sync.store.databricks_jobs import validate_pipeline_id
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.log_analytics import is_workspace_id
from ardoq_sync.utils.numbers import ascii_int
from ardoq_sync.utils.security import validate_id

if TYPE_CHECKING:
    from ardoq_sync.settings_sources import SecretsManager, SettingsSource

logger = logging.getLogger(__name__)

# Ardoq environments are keyed by priority: 4=PROD, 3=UAT, 2=QA, 1=DEV.
MAX_ARDOQ_ENVIRONMENTS: int = 10
DEFAULT_ARDOQ_ENVIRONMENT_ID: int = 4

# The workspace settings an environment may override as <setting>_<priority>, for an
# Ardoq organisation whose workspaces have IDs of their own.
WORKSPACE_ID_SETTINGS: Tuple[str, ...] = source_descriptors.WORKSPACE_SETTINGS
# The sources that push to the workspace each setting names. Entrio always uses the
# default workspace; the sources in DEFAULT_WORKSPACE_SOURCES use it when their own
# setting is empty. Both come from the source descriptors (ADR 0040).
WORKSPACE_SETTING_SOURCES: Dict[str, Tuple[str, ...]] = source_descriptors.setting_sources()
DEFAULT_WORKSPACE_SOURCES = source_descriptors.default_workspace_sources()
DEFAULT_LUCIDCHART_BASE_URL = "https://api.lucid.co"
# An HMAC key shorter than this is guessable enough to forge evidence with.
MIN_SIGNING_KEY_LENGTH = 32


def signing_key(value: Optional[str], name: str) -> Optional[str]:
    """An evidence signing key: None when unset or empty, so nothing claims a
    signature; refused when shorter than MIN_SIGNING_KEY_LENGTH."""
    if not value:
        return None
    if len(value) < MIN_SIGNING_KEY_LENGTH:
        raise ConfigurationError(
            f"{name} must be at least {MIN_SIGNING_KEY_LENGTH} characters long."
        )
    return value


# As scripts/_bootstrap_validators.py accepts them; an override is placed in request URLs.
WORKSPACE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
MAX_GTI_REQUEST_BUDGET: int = 5000
CRIBL_LOG_LEVELS: Dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
}

ReferenceType = Union[int, str]

# Named value, default schema name, for each medallion layer (ADR 0015).
CANONICAL_SCHEMA_NAMED_VALUES: Tuple[Tuple[str, str], ...] = (
    ("CANONICAL_SCHEMA_BRONZE", DEFAULT_BRONZE_SCHEMA),
    ("CANONICAL_SCHEMA_SILVER_CLEANSED", DEFAULT_SILVER_CLEANSED_SCHEMA),
    ("CANONICAL_SCHEMA_SILVER_IDENTITY", DEFAULT_SILVER_IDENTITY_SCHEMA),
    ("CANONICAL_SCHEMA_SILVER_CANONICAL", DEFAULT_SILVER_CANONICAL_SCHEMA),
    ("CANONICAL_SCHEMA_GOLD", DEFAULT_GOLD_SCHEMA),
)

# The sync's state file, in DBFS_BASE_PATH.
STATE_FILENAME = "sync_state.json"

# ServiceNow tables are named by settings; a name reaches request URLs, so only
# lowercase letters, digits and underscores are accepted (ADR 0022). The CSDM
# service classes and the discovered infrastructure are each read from their own
# table, so a class's own fields come back with its records.
_SERVICENOW_TABLE = re.compile(r"^[a-z][a-z0-9_]{0,79}$")
MAX_SERVICENOW_CI_CLASSES = 50
DEFAULT_SERVICENOW_CI_CLASSES: Tuple[str, ...] = (
    "cmdb_ci_service_business",
    "cmdb_ci_service_technical",
    "service_offering",
    "cmdb_ci_service_discovered",
    "cmdb_ci_service_auto",
    "cmdb_ci_sdlc_component",
    "cmdb_ci_information_object",
    "cmdb_ci_business_capability",
    *INFRASTRUCTURE_CLASSES,
)


# AI Control Tower tables (ADR 0030), read only with their feature flag on. The
# defaults are the names a live instance holds; an instance may lack a product or
# extend a table, so each layer is a setting.
MAX_SERVICENOW_AI_TABLES = 20
SERVICENOW_LAYER_OFF = "none"
DEFAULT_SERVICENOW_AI_PRODUCT_MODEL_TABLES: Tuple[str, ...] = (
    "cmdb_ai_system_component_product_model",
    "cmdb_ai_content_product_model",
)
DEFAULT_SERVICENOW_AI_DIGITAL_ASSET_TABLES: Tuple[str, ...] = (
    "alm_ai_system_digital_asset",
    "alm_ai_model_digital_asset",
    "alm_ai_dataset_digital_asset",
    "alm_ai_prompt_digital_asset",
)
DEFAULT_SERVICENOW_AI_CI_CLASSES: Tuple[str, ...] = (AI_FUNCTION_CLASS, AI_APPLICATION_CLASS)


# Hardware Asset Management, Software Asset Management and Vulnerability Response
# (ADR 0032), each read only with its feature flag on. A table whose name the
# product documentation did not confirm has no default.
MAX_SERVICENOW_AI_KEYWORDS = 50
_SERVICENOW_AI_KEYWORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 -]{1,39}$")
_CURRENCY_CODE = re.compile(r"^[A-Z]{3}$")
# What one threat-intelligence enrichment looks up, at most.
DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES = 50
MAX_THREAT_INTEL_MAX_TECHNOLOGIES = 2000
DEFAULT_THREAT_INTEL_MAX_CVES = 200
MAX_THREAT_INTEL_MAX_CVES = 5000


class ServiceNowHamTables(NamedTuple):
    """Hardware assets, their models, the models' life cycle and contracts. The
    table linking a contract to the assets it covers is optional."""

    assets: Tuple[str, ...] = ("alm_hardware",)
    models: Tuple[str, ...] = ("cmdb_hardware_product_model",)
    lifecycles: Tuple[str, ...] = ("cmdb_hardware_model_lifecycle",)
    contracts: Tuple[str, ...] = ("ast_contract",)
    ci_classes: Tuple[str, ...] = (
        "cmdb_ci_esx_server",
        "cmdb_ci_rack",
        "cmdb_ci_chassis_server",
    )
    contract_assets: Optional[str] = None


class ServiceNowSamTables(NamedTuple):
    """Software models, their life cycle, installs, entitlements, compliance
    results, reclamation candidates and subscriptions; and the operator's words
    that mark a subscribed product as an AI product (none by default)."""

    models: Tuple[str, ...] = ("cmdb_software_product_model",)
    lifecycles: Tuple[str, ...] = ("sam_sw_product_lifecycle",)
    installs: Optional[str] = "cmdb_sam_sw_install"
    entitlements: Tuple[str, ...] = ("alm_license",)
    results: Tuple[str, ...] = ("samp_product_result",)
    reclamation: Optional[str] = "samp_sw_reclamation_candidate"
    subscriptions: Tuple[str, ...] = ("samp_sw_subscription",)
    ai_keywords: Tuple[str, ...] = ()


class ServiceNowVrTables(NamedTuple):
    """Vulnerable items, and by choice remediation tasks, application vulnerable
    items and deferral requests."""

    vulnerable_items: Tuple[str, ...] = ("sn_vul_vulnerable_item",)
    tasks: Tuple[str, ...] = ()
    app_vulnerable_items: Tuple[str, ...] = ()
    exceptions: Tuple[str, ...] = ()


class ServiceNowBusinessTables(NamedTuple):
    """The business architecture tables and columns (ADR 0046). ServiceNow ships
    the capability table; value streams, their stages and the columns that say how
    a capability is delivered are an instance's own, so each name is a setting and
    these defaults are one instance's. A table set to ``none`` is not read."""

    capabilities: Optional[str] = "cmdb_ci_business_capability"
    value_streams: Optional[str] = "u_cmdb_ci_value_stream"
    stages: Optional[str] = "u_cmdb_ci_value_stream_stage"
    # The cmdb_rel_type name from a stage (parent) to a capability (child).
    enables: str = "Enabled by::Enables"
    capability_id: str = "correlation_id"
    capability_parent: str = "parent"
    delivery_model: str = "u_delivery_model"
    executing_entities: str = "u_executing_entities"
    value_stream_id: str = "correlation_id"
    trigger_event: str = "u_trigger_event"
    value_delivered: str = "u_value_delivered"
    client_segment: str = "u_client_segment"
    # What starts a stream: a client or a regulator.
    stream_type: str = "u_stream_type"
    stage_id: str = "correlation_id"
    stage_value_stream: str = "u_value_stream"
    stage_sequence: str = "u_sequence"
    execution_type: str = "u_execution_type"
    participating_entities: str = "u_participating_entities"


# The fields of ServiceNowBusinessTables that name a column; SERVICENOW_BA_COLUMNS
# renames any of them as ``field=column``.
SERVICENOW_BUSINESS_COLUMNS: Tuple[str, ...] = tuple(
    name
    for name in ServiceNowBusinessTables._fields
    if name not in ("capabilities", "value_streams", "stages", "enables")
)
_SERVICENOW_COLUMN = re.compile(r"^[a-z][a-z0-9_]{0,79}$")
# Placed in a query, so it may hold letters and single spaces only around its "::".
_WORDS = r"[A-Za-z]+(?: [A-Za-z]+){0,5}"
_SERVICENOW_RELATIONSHIP_NAME = re.compile(rf"^{_WORDS}::{_WORDS}$")
MAX_SERVICENOW_RELATIONSHIP_NAME = 80


class ServiceNowDecisionMarker(NamedTuple):
    """What marks an architectural artifact as a decision (ADR 0084): a column of
    the artifact, or of one of its versions, and the value it has."""

    on_version: bool
    column: str
    value: str


class ServiceNowDecisionRead(NamedTuple):
    """How the architecture decisions of an instance are read (ADR 0084). Without
    a marker none is: nothing else tells one from a diagram. ``path`` opens a
    decision on the instance's own host."""

    marker: Optional[ServiceNowDecisionMarker] = None
    path: str = "/sn_apm_architectural_artifact.do?sys_id={sys_id}"


# The columns that hold what a decision says, or lead to it, and those a customer
# adds whose name ends like one of them. The column of the marker is asked for,
# so none of them can be it.
_SERVICENOW_DECISION_TEXT = (
    r"(?:[a-z0-9_]*_)?(?:descriptions?|comments?|notes?|discussions?|contents?|urls?"
    r"|attachments?|body(?:_(?:html|text|markdown|xml))?)"
)
# The column may follow one reference. It is asked for by name, so it can hold
# nothing that ends a list of columns.
_SERVICENOW_DECISION_MARKER = re.compile(
    rf"^(artifact|version):(?!(?:[a-z0-9_]+\.)?{_SERVICENOW_DECISION_TEXT}[.=])"
    r"([a-z][a-z0-9_]{0,79}(?:\.[a-z][a-z0-9_]{0,79})?)"
    r"=([^\x00-\x1f\x7f]{1,100})$"
)
# A path on the instance and never another host: it starts with one slash, holds
# no two together and steps to no folder above. Of the encoded characters it
# takes those that carry a path in another one alone: / ? = and &.
_SERVICENOW_DECISION_PATH = re.compile(
    r"^(?!.*(?:(?:/|%2[Ff]){2}|\.\.))/(?:[A-Za-z0-9/_.?=&~-]|%(?:26|2[Ff]|3[DdFf])){0,200}"
    r"\{sys_id\}(?:[A-Za-z0-9/_.?=&~-]|%(?:26|2[Ff]|3[DdFf])){0,90}$"
)


class ServiceNowTables(NamedTuple):
    """The ServiceNow tables the connector reads; the TBM cost table is optional,
    and so is the table linking an AI digital asset to its CIs. The currency is
    that of an asset or licence cost whose row names none."""

    business_apps: str = "cmdb_ci_business_app"
    tech_products: str = "sn_tech_product"
    ci_classes: Tuple[str, ...] = DEFAULT_SERVICENOW_CI_CLASSES
    key_values: str = "cmdb_key_value"
    relationships: str = "cmdb_rel_ci"
    tbm_costs: Optional[str] = None
    ai_product_models: Tuple[str, ...] = DEFAULT_SERVICENOW_AI_PRODUCT_MODEL_TABLES
    ai_digital_assets: Tuple[str, ...] = DEFAULT_SERVICENOW_AI_DIGITAL_ASSET_TABLES
    ai_ci_classes: Tuple[str, ...] = DEFAULT_SERVICENOW_AI_CI_CLASSES
    ai_asset_ci: Optional[str] = None
    ham: ServiceNowHamTables = ServiceNowHamTables()
    sam: ServiceNowSamTables = ServiceNowSamTables()
    vr: ServiceNowVrTables = ServiceNowVrTables()
    asset_cost_currency: Optional[str] = None
    business: ServiceNowBusinessTables = ServiceNowBusinessTables()
    decisions: ServiceNowDecisionRead = ServiceNowDecisionRead()


def _servicenow_table(raw: Optional[str], key: str) -> Optional[str]:
    if raw is None or not raw.strip():
        return None
    value = validate_id(raw.strip(), key, 80)
    if not _SERVICENOW_TABLE.fullmatch(value):
        raise ConfigurationError(f"{key} must be a ServiceNow table name.")
    return value


def _servicenow_layer_tables(
    source: SettingsSource, key: str, default: Tuple[str, ...]
) -> Tuple[str, ...]:
    """The tables ``key`` names: its default when unset, none when it says so."""
    raw = source.get_secret(key)
    if raw is None or not raw.strip():
        return default
    if raw.strip().lower() == SERVICENOW_LAYER_OFF:
        return ()
    tables = tuple(
        dict.fromkeys(str(_servicenow_table(item, key)) for item in raw.split(",") if item.strip())
    )
    if len(tables) > MAX_SERVICENOW_AI_TABLES:
        raise ConfigurationError(f"{key} may name at most {MAX_SERVICENOW_AI_TABLES} tables.")
    return tables


def _servicenow_ai_link_table(source: SettingsSource) -> Optional[str]:
    key = "SERVICENOW_AI_ASSET_CI_TABLE"
    raw = source.get_secret(key)
    if raw is not None and raw.strip().lower() == SERVICENOW_LAYER_OFF:
        return None
    return _servicenow_table(raw, key)


def _servicenow_layer_table(
    source: SettingsSource, key: str, default: Optional[str]
) -> Optional[str]:
    """The one table ``key`` names: its default when unset, none when it says so."""
    raw = source.get_secret(key)
    if raw is not None and raw.strip().lower() == SERVICENOW_LAYER_OFF:
        return None
    return _servicenow_table(raw, key) or default


def _servicenow_ai_keywords(source: SettingsSource) -> Tuple[str, ...]:
    key = "SERVICENOW_SAM_AI_PRODUCT_KEYWORDS"
    raw = source.get_secret(key)
    if raw is None or not raw.strip():
        return ()
    words = [item.strip() for item in raw.split(",") if item.strip()]
    if any(not _SERVICENOW_AI_KEYWORD.fullmatch(word) for word in words):
        raise ConfigurationError(
            f"{key} takes keywords of 2 to 40 letters, digits, spaces and hyphens."
        )
    keywords = tuple(dict.fromkeys(word.lower() for word in words))
    if len(keywords) > MAX_SERVICENOW_AI_KEYWORDS:
        raise ConfigurationError(f"{key} may name at most {MAX_SERVICENOW_AI_KEYWORDS} keywords.")
    return keywords


def _asset_cost_currency(source: SettingsSource) -> Optional[str]:
    key = "SERVICENOW_ASSET_COST_CURRENCY"
    raw = source.get_secret(key)
    if raw is None or not raw.strip():
        return None
    if not _CURRENCY_CODE.fullmatch(raw.strip()):
        raise ConfigurationError(f"{key} must be a three-letter currency code.")
    return raw.strip()


def _servicenow_ham_tables(source: SettingsSource) -> ServiceNowHamTables:
    defaults = ServiceNowHamTables()
    return ServiceNowHamTables(
        assets=_servicenow_layer_tables(source, "SERVICENOW_HAM_ASSET_TABLES", defaults.assets),
        models=_servicenow_layer_tables(source, "SERVICENOW_HAM_MODEL_TABLES", defaults.models),
        lifecycles=_servicenow_layer_tables(
            source, "SERVICENOW_HAM_LIFECYCLE_TABLES", defaults.lifecycles
        ),
        contracts=_servicenow_layer_tables(
            source, "SERVICENOW_HAM_CONTRACT_TABLES", defaults.contracts
        ),
        ci_classes=_servicenow_layer_tables(
            source, "SERVICENOW_HAM_CI_CLASSES", defaults.ci_classes
        ),
        contract_assets=_servicenow_layer_table(
            source, "SERVICENOW_HAM_CONTRACT_ASSET_TABLE", None
        ),
    )


def _servicenow_sam_tables(source: SettingsSource) -> ServiceNowSamTables:
    defaults = ServiceNowSamTables()
    return ServiceNowSamTables(
        models=_servicenow_layer_tables(source, "SERVICENOW_SAM_MODEL_TABLES", defaults.models),
        lifecycles=_servicenow_layer_tables(
            source, "SERVICENOW_SAM_LIFECYCLE_TABLES", defaults.lifecycles
        ),
        installs=_servicenow_layer_table(source, "SERVICENOW_SAM_INSTALL_TABLE", defaults.installs),
        entitlements=_servicenow_layer_tables(
            source, "SERVICENOW_SAM_ENTITLEMENT_TABLES", defaults.entitlements
        ),
        results=_servicenow_layer_tables(source, "SERVICENOW_SAM_RESULT_TABLES", defaults.results),
        reclamation=_servicenow_layer_table(
            source, "SERVICENOW_SAM_RECLAMATION_TABLE", defaults.reclamation
        ),
        subscriptions=_servicenow_layer_tables(
            source, "SERVICENOW_SAM_SAAS_TABLES", defaults.subscriptions
        ),
        ai_keywords=_servicenow_ai_keywords(source),
    )


def _servicenow_vr_tables(source: SettingsSource) -> ServiceNowVrTables:
    return ServiceNowVrTables(
        vulnerable_items=_servicenow_layer_tables(
            source, "SERVICENOW_VR_VIT_TABLES", ServiceNowVrTables().vulnerable_items
        ),
        tasks=_servicenow_layer_tables(source, "SERVICENOW_VR_TASK_TABLES", ()),
        app_vulnerable_items=_servicenow_layer_tables(source, "SERVICENOW_VR_APP_VIT_TABLES", ()),
        exceptions=_servicenow_layer_tables(source, "SERVICENOW_VR_EXCEPTION_TABLES", ()),
    )


def _servicenow_business_columns(source: SettingsSource) -> Dict[str, str]:
    """The columns SERVICENOW_BA_COLUMNS renames, as ``field=column`` pairs."""
    key = "SERVICENOW_BA_COLUMNS"
    raw = source.get_secret(key)
    columns: Dict[str, str] = {}
    for item in (raw or "").split(","):
        if not item.strip():
            continue
        name, _, column = item.strip().partition("=")
        if name not in SERVICENOW_BUSINESS_COLUMNS or name in columns:
            raise ConfigurationError(
                f"{key} takes field=column pairs, each field once, of: "
                f"{', '.join(SERVICENOW_BUSINESS_COLUMNS)}."
            )
        if not _SERVICENOW_COLUMN.fullmatch(column):
            raise ConfigurationError(f"{key} must name ServiceNow columns.")
        columns[name] = column
    return columns


def _servicenow_business_tables(source: SettingsSource) -> ServiceNowBusinessTables:
    defaults = ServiceNowBusinessTables()
    key = "SERVICENOW_BA_ENABLES_RELATIONSHIP"
    enables = (source.get_secret(key) or "").strip() or defaults.enables
    if len(enables) > MAX_SERVICENOW_RELATIONSHIP_NAME or not (
        _SERVICENOW_RELATIONSHIP_NAME.fullmatch(enables)
    ):
        raise ConfigurationError(
            f"{key} must be a relationship type name, such as {defaults.enables}."
        )
    return ServiceNowBusinessTables(
        capabilities=_servicenow_layer_table(
            source, "SERVICENOW_BA_CAPABILITY_TABLE", defaults.capabilities
        ),
        value_streams=_servicenow_layer_table(
            source, "SERVICENOW_BA_VALUE_STREAM_TABLE", defaults.value_streams
        ),
        stages=_servicenow_layer_table(source, "SERVICENOW_BA_STAGE_TABLE", defaults.stages),
        enables=enables,
        **_servicenow_business_columns(source),
    )


def _servicenow_decision_read(source: SettingsSource) -> ServiceNowDecisionRead:
    defaults = ServiceNowDecisionRead()
    key = "SERVICENOW_DECISION_MARKER"
    raw = (source.get_secret(key) or "").strip()
    marker: Optional[ServiceNowDecisionMarker] = None
    if raw:
        found = _SERVICENOW_DECISION_MARKER.fullmatch(raw)
        value = found.group(3).strip() if found else ""
        if found is None or not value:
            raise ConfigurationError(
                f"{key} must be artifact:<column>=<value> or version:<column>=<value>, such as "
                "artifact:architectural_category.name=Architecture Decision, and the column "
                "none that holds what a decision says."
            )
        marker = ServiceNowDecisionMarker(found.group(1) == "version", found.group(2), value)
    key = "SERVICENOW_DECISION_PATH"
    path = (source.get_secret(key) or "").strip() or defaults.path
    if not _SERVICENOW_DECISION_PATH.fullmatch(path):
        raise ConfigurationError(
            f"{key} must be a path on the instance that holds {{sys_id}} once, such as "
            f"{defaults.path}."
        )
    return ServiceNowDecisionRead(marker, path)


def servicenow_tables(source: SettingsSource) -> ServiceNowTables:
    """The ServiceNow tables ``source`` names, each defaulted when unset; an unsafe
    name raises ConfigurationError."""
    defaults = ServiceNowTables()
    named = {
        field: _servicenow_table(source.get_secret(key), key) or getattr(defaults, field)
        for field, key in (
            ("business_apps", "SERVICENOW_BUSINESS_APP_TABLE"),
            ("tech_products", "SERVICENOW_TECH_PRODUCT_TABLE"),
            ("key_values", "SERVICENOW_KEY_VALUE_TABLE"),
            ("relationships", "SERVICENOW_RELATIONSHIP_TABLE"),
        )
    }
    raw_classes = source.get_secret("SERVICENOW_CI_CLASSES")
    classes = (
        tuple(
            dict.fromkeys(
                str(_servicenow_table(item, "SERVICENOW_CI_CLASSES"))
                for item in raw_classes.split(",")
                if item.strip()
            )
        )
        if raw_classes and raw_classes.strip()
        else DEFAULT_SERVICENOW_CI_CLASSES
    )
    if len(classes) > MAX_SERVICENOW_CI_CLASSES:
        raise ConfigurationError(
            f"SERVICENOW_CI_CLASSES may name at most {MAX_SERVICENOW_CI_CLASSES} classes."
        )
    costs = _servicenow_table(
        source.get_secret("SERVICENOW_TBM_COST_TABLE"), "SERVICENOW_TBM_COST_TABLE"
    )
    return ServiceNowTables(
        ci_classes=classes,
        tbm_costs=costs,
        ai_product_models=_servicenow_layer_tables(
            source,
            "SERVICENOW_AI_PRODUCT_MODEL_TABLES",
            DEFAULT_SERVICENOW_AI_PRODUCT_MODEL_TABLES,
        ),
        ai_digital_assets=_servicenow_layer_tables(
            source,
            "SERVICENOW_AI_DIGITAL_ASSET_TABLES",
            DEFAULT_SERVICENOW_AI_DIGITAL_ASSET_TABLES,
        ),
        ai_ci_classes=_servicenow_layer_tables(
            source, "SERVICENOW_AI_CI_CLASSES", DEFAULT_SERVICENOW_AI_CI_CLASSES
        ),
        ai_asset_ci=_servicenow_ai_link_table(source),
        ham=_servicenow_ham_tables(source),
        sam=_servicenow_sam_tables(source),
        vr=_servicenow_vr_tables(source),
        business=_servicenow_business_tables(source),
        decisions=_servicenow_decision_read(source),
        asset_cost_currency=_asset_cost_currency(source),
        **named,
    )


# A ServiceNow Discovery CI not discovered for longer is stale data (ADR 0023).
DEFAULT_STALE_DISCOVERY_DAYS = 14
MAX_STALE_DISCOVERY_DAYS = 3650


class RotationBounds(NamedTuple):
    """The limits of the placement and rotation ledgers (ADR 0033): how long a row
    is kept, how often an application must change site, and how long a change
    must hold to count."""

    retention_days: int = 2555
    sla_days: int = 365
    tier1_sla_days: int = 180
    min_soak_hours: int = 4


# Setting, field, lowest and highest value. Seven years of rows by default; a
# year at least, so one yearly cycle is always kept.
ROTATION_BOUND_SETTINGS: Tuple[Tuple[str, str, int, int], ...] = (
    ("CANONICAL_ROTATION_RETENTION_DAYS", "retention_days", 365, 3650),
    ("CANONICAL_ROTATION_SLA_DAYS", "sla_days", 30, 730),
    ("CANONICAL_ROTATION_TIER1_SLA_DAYS", "tier1_sla_days", 30, 730),
    ("CANONICAL_ROTATION_MIN_SOAK_HOURS", "min_soak_hours", 0, 720),
)


def rotation_bounds(source: SettingsSource) -> RotationBounds:
    """The four ledger limits ``source`` holds; one outside its range raises."""
    defaults = RotationBounds()
    return RotationBounds(
        **{
            name: parse_bounded_int(source.get_secret(key), getattr(defaults, name), key, low, high)
            for key, name, low, high in ROTATION_BOUND_SETTINGS
        }
    )


MAX_AWS_ADDITIONAL_REGIONS = 10
_AWS_REGION_NAME = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]")


def parse_aws_regions(raw: Optional[str], key: str) -> Tuple[str, ...]:
    """The AWS regions read beside the primary one: distinct, in the order given."""
    names = list(dict.fromkeys(part.strip() for part in (raw or "").split(",") if part.strip()))
    if len(names) > MAX_AWS_ADDITIONAL_REGIONS:
        raise ConfigurationError(f"{key} holds at most {MAX_AWS_ADDITIONAL_REGIONS} regions.")
    if not all(_AWS_REGION_NAME.fullmatch(name) for name in names):
        raise ConfigurationError(f"{key} must be a comma-separated list of AWS region names.")
    return tuple(names)


MAX_CONNECTION_WORKSPACES = 5
MAX_FLOW_LOG_GROUPS = 10
# The most flow logs of Google Cloud, and of Oracle Cloud, that are read.
MAX_NAMED_LOGS = 10
_Log = TypeVar("_Log")
# A log group's name as CloudWatch Logs allows it, after the region it is in.
FLOW_LOG_GROUP = re.compile(r"(?:([a-z]{2}(?:-[a-z]+)+-[0-9]):)?([.\-_/#A-Za-z0-9]{1,512})")


def parse_workspace_ids(raw: Optional[str], key: str) -> Tuple[str, ...]:
    """The Log Analytics workspaces a kind of connection is read from: distinct
    GUIDs in lower case, in the order given."""
    ids = list(dict.fromkeys(p.strip().lower() for p in (raw or "").split(",") if p.strip()))
    if len(ids) > MAX_CONNECTION_WORKSPACES:
        raise ConfigurationError(f"{key} holds at most {MAX_CONNECTION_WORKSPACES} workspaces.")
    if not all(is_workspace_id(workspace) for workspace in ids):
        raise ConfigurationError(f"{key} must be a comma-separated list of workspace GUIDs.")
    return tuple(ids)


class FlowLogGroup(NamedTuple):
    """A log group that holds VPC flow logs, and the region it is in: empty for
    the primary region."""

    region: str
    name: str


def parse_flow_log_groups(raw: Optional[str], key: str) -> Tuple[FlowLogGroup, ...]:
    """The log groups AWS connections are read from: ``name`` in the primary
    region or ``region:name``, distinct, in the order given."""
    parts = list(dict.fromkeys(p.strip() for p in (raw or "").split(",") if p.strip()))
    if len(parts) > MAX_FLOW_LOG_GROUPS:
        raise ConfigurationError(f"{key} holds at most {MAX_FLOW_LOG_GROUPS} log groups.")
    groups: List[FlowLogGroup] = []
    for part in parts:
        named = FLOW_LOG_GROUP.fullmatch(part)
        if named is None:
            raise ConfigurationError(
                f"{key} must be a comma-separated list of log group names, each alone or after "
                "its region and a colon."
            )
        groups.append(FlowLogGroup(named.group(1) or "", named.group(2)))
    return tuple(groups)


def _named_logs(
    raw: Optional[str], key: str, most: int, form: str, named: Callable[[str], Optional[_Log]]
) -> Tuple[_Log, ...]:
    """The logs ``raw`` lists, each read by ``named``: distinct, in the order given."""
    parts = list(dict.fromkeys(p.strip() for p in (raw or "").split(",") if p.strip()))
    if len(parts) > most:
        raise ConfigurationError(f"{key} holds at most {most} names.")
    logs = [log for part in parts if (log := named(part)) is not None]
    if len(logs) < len(parts):
        raise ConfigurationError(f"{key} must be a comma-separated list, each as {form}.")
    return tuple(logs)


def parse_gcp_flow_logs(raw: Optional[str], key: str) -> Tuple[Dataset, ...]:
    """The BigQuery datasets Google Cloud connections are read from, each linked
    to a log bucket that holds VPC Flow Logs."""
    return _named_logs(raw, key, MAX_NAMED_LOGS, "project.dataset", dataset_named)


def parse_oci_flow_logs(raw: Optional[str], key: str) -> Tuple[OciLog, ...]:
    """The logs Oracle Cloud connections are read from."""
    form = "compartment/log group/log with an OCID for each"
    return _named_logs(raw, key, MAX_NAMED_LOGS, form, oci_log_named)


def parse_window_hours(raw: Optional[str], key: str) -> int:
    """The window the logs are read over: whole days, so that the views can say
    the days it covers."""
    hours = parse_bounded_int(raw, DEFAULT_WINDOW_HOURS, key, HOURS_OF_A_DAY, MAX_WINDOW_HOURS)
    if hours % HOURS_OF_A_DAY:
        raise ConfigurationError(f"{key} must be a whole number of days, a multiple of 24.")
    return hours


class CanonicalLayout(NamedTuple):
    """The canonical data model's schemas, execution mode and pipeline, how old
    a Discovery CI may be before data quality calls it stale, and the limits of
    the rotation ledgers."""

    schemas: CanonicalSchemas
    execution: str
    pipeline_id: Optional[str]
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS
    rotation: RotationBounds = RotationBounds()


def canonical_layout(
    source: SettingsSource, unity_catalog_schema: Optional[str]
) -> CanonicalLayout:
    """The canonical settings ``source`` holds (ADR 0015).

    An invalid schema name, two layers sharing a schema, a layer that is
    ``unity_catalog_schema``, an unknown execution mode or a pipeline ID without
    ``job`` raises ConfigurationError, as any invalid setting does.
    """
    names = [
        (source.get_secret(key) or "").strip() or default
        for key, default in CANONICAL_SCHEMA_NAMED_VALUES
    ]
    schemas = CanonicalSchemas(*names).validated(unity_catalog_schema)
    execution = (source.get_secret("CANONICAL_EXECUTION") or "").strip().lower() or EXECUTION_SYNC
    if execution not in CANONICAL_EXECUTIONS:
        raise ConfigurationError(
            f"CANONICAL_EXECUTION must be {' or '.join(CANONICAL_EXECUTIONS)}."
        )
    raw_pipeline_id = source.get_secret("DATABRICKS_DLT_PIPELINE_ID")
    pipeline_id = (
        validate_pipeline_id(raw_pipeline_id)
        if raw_pipeline_id and raw_pipeline_id.strip()
        else None
    )
    # Only the canonical job runs the pipeline before Task 4 applies its snapshot;
    # inside the sync, Task 4 would apply a snapshot nothing refreshed.
    if pipeline_id and execution != EXECUTION_JOB:
        raise ConfigurationError(
            f"DATABRICKS_DLT_PIPELINE_ID needs CANONICAL_EXECUTION '{EXECUTION_JOB}'."
        )
    stale_days = parse_bounded_int(
        source.get_secret("CANONICAL_STALE_DISCOVERY_DAYS"),
        DEFAULT_STALE_DISCOVERY_DAYS,
        "CANONICAL_STALE_DISCOVERY_DAYS",
        1,
        MAX_STALE_DISCOVERY_DAYS,
    )
    return CanonicalLayout(schemas, execution, pipeline_id, stale_days, rotation_bounds(source))


def parse_bounded_int(raw: Optional[str], default: int, key: str, low: int, high: int) -> int:
    """Parses an optional integer setting, rejecting values outside [low, high]."""
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw.strip())
    except ValueError as e:
        raise ConfigurationError(f"{key} must be an integer.") from e
    if not low <= value <= high:
        raise ConfigurationError(f"{key} must be between {low} and {high}.")
    return value


def parse_link_reference_type(raw: Optional[str], key: str) -> Optional[int]:
    """A dedicated numeric reference type, or None to leave those links off."""
    if raw is None or not raw.strip():
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        logger.warning("%s must be a numeric reference type id; those links stay off.", key)
        return None
    return value if value >= 0 else None


MAX_IRIUSRISK_PROJECTS = 200
MAX_COLLIBRA_SENSITIVITY_TYPES = 20
_UUID_PATTERN = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")


def parse_attribute_type_ids(raw: Optional[str], key: str) -> List[str]:
    """Comma-separated Collibra attribute type IDs (UUIDs); invalid entries stop the run."""
    if raw is None or not raw.strip():
        return []
    values = [value.strip() for value in raw.split(",") if value.strip()]
    if len(values) > MAX_COLLIBRA_SENSITIVITY_TYPES or not all(
        _UUID_PATTERN.fullmatch(value) for value in values
    ):
        raise ConfigurationError(
            f"{key} must be up to {MAX_COLLIBRA_SENSITIVITY_TYPES} comma-separated "
            "attribute type IDs (UUIDs)."
        )
    return list(dict.fromkeys(value.lower() for value in values))


def parse_reference_ids(raw: Optional[str], key: str) -> List[str]:
    """A comma-separated list of IriusRisk referenceIds; invalid entries stop the run."""
    if raw is None or not raw.strip():
        return []
    values = [value.strip() for value in raw.split(",") if value.strip()]
    if len(values) > MAX_IRIUSRISK_PROJECTS or not all(
        REFERENCE_ID_PATTERN.fullmatch(value) for value in values
    ):
        raise ConfigurationError(
            f"{key} must be up to {MAX_IRIUSRISK_PROJECTS} comma-separated referenceIds."
        )
    return list(dict.fromkeys(values))


MAX_EXPECTED_REPORTS = 100
# A report name as a comma-separated setting can carry it: no comma, no control
# character, at most 255 characters.
_REPORT_NAME = re.compile(r"^[^,\x00-\x1f\x7f]{1,255}$")


def parse_report_names(raw: Optional[str], key: str) -> List[str]:
    """Comma-separated Ardoq report names; invalid entries stop the run."""
    if raw is None or not raw.strip():
        return []
    values = [value.strip() for value in raw.split(",") if value.strip()]
    if len(values) > MAX_EXPECTED_REPORTS or not all(
        _REPORT_NAME.fullmatch(value) for value in values
    ):
        raise ConfigurationError(
            f"{key} must be up to {MAX_EXPECTED_REPORTS} comma-separated report names of "
            "at most 255 characters each."
        )
    return list(dict.fromkeys(values))


def parse_reference_type(raw: Optional[str], default: ReferenceType, key: str) -> ReferenceType:
    """
    Ardoq reference types may be configured either as a numeric model id or as a
    named type label. A value of one to eighteen ASCII digits, with or without
    space about it, is the id; anything else is passed through verbatim so a
    label-based model keeps working. A sign, an underscore or a digit of another
    script makes a label, as it does of a type's key in Ardoq's model (ADR 0066).
    """
    if raw is None or raw == "":
        return default
    stripped = raw.strip()
    number = ascii_int(stripped)
    if number is None:
        logger.info("%s is not numeric - using it as a reference type label.", key)
        return stripped
    return number


def load_workspace_routes(
    s: SettingsSource,
    configured_ids: Mapping[str, Optional[str]],
    priorities: Iterable[int],
) -> Dict[int, Dict[str, str]]:
    """Per environment priority, each configured workspace ID that environment knows by
    another ID, mapped to that ID.

    For every workspace setting in ``configured_ids`` that is set, and every priority,
    ``<setting>_<priority>`` is read; unset or blank means the environment uses the
    configured ID. Settings that are not set are not read: their sources use the
    default workspace, whose own override applies. The sync keeps working with the
    configured IDs everywhere (state, backups, the API) and each environment's client
    resolves them at its boundary, so an override must keep resolution unambiguous:
    it is a valid workspace ID, one workspace has one ID per environment, no two
    workspaces share an ID in one environment, and no override is another configured
    workspace's ID, which makes resolving an ID twice give the same ID.
    """
    configured = {key: value for key, value in configured_ids.items() if value}
    logical = set(configured.values())
    routes: Dict[int, Dict[str, str]] = {}
    for priority in sorted(set(priorities), reverse=True):
        resolved: Dict[str, str] = {}
        named_by: Dict[str, str] = {}
        for key, workspace_id in configured.items():
            setting = f"{key}_{priority}"
            raw = s.get_secret(setting)
            if raw is None or not raw.strip():
                continue
            override = raw.strip()
            if not WORKSPACE_ID_PATTERN.fullmatch(override):
                raise ConfigurationError(f"{setting} must be 1-128 letters, digits, '-' or '_'.")
            if resolved.get(workspace_id, override) != override:
                raise ConfigurationError(
                    f"{setting} and {named_by[workspace_id]} give one workspace two IDs in "
                    f"Ardoq environment {priority}."
                )
            if override != workspace_id and override in logical:
                raise ConfigurationError(
                    f"{setting} is the ID another workspace setting configures; an override "
                    "must be the environment's own ID for that workspace."
                )
            resolved[workspace_id] = override
            named_by[workspace_id] = setting
        targets = [resolved.get(workspace_id, workspace_id) for workspace_id in logical]
        if len(set(targets)) != len(targets):
            raise ConfigurationError(
                f"Two configured workspaces resolve to one workspace ID in Ardoq environment "
                f"{priority}; each needs its own."
            )
        routes[priority] = {
            workspace_id: override
            for workspace_id, override in resolved.items()
            if override != workspace_id
        }
    return routes


# Who runs the follow-the-sun schedule. Terraform sets "databricks" once the
# sync job exists; every `--continuous` process then stops (ADR 0010).
SCHEDULE_OWNERS = ("continuous", "databricks")


def load_schedule_owner(secrets_manager: Optional[SecretsManager] = None) -> str:
    """SYNC_SCHEDULE_OWNER from APIM; "continuous" when it is not set.

    A lookup APIM could not answer raises, so an unreadable owner is never taken
    for "continuous".
    """
    if secrets_manager is None:
        from ardoq_sync.settings_sources import SecretsManager as DefaultSecretsManager

        source: SecretsManager = DefaultSecretsManager()
    else:
        source = secrets_manager
    raw = source.get_secret("SYNC_SCHEDULE_OWNER")
    owner = (raw or SCHEDULE_OWNERS[0]).strip().lower()
    if owner not in SCHEDULE_OWNERS:
        raise ConfigurationError(
            f"SYNC_SCHEDULE_OWNER must be one of {', '.join(SCHEDULE_OWNERS)}."
        )
    return owner
