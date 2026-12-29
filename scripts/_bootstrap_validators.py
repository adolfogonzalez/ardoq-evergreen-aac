"""Platform constants and parameter validators for scripts/bootstrap_platform.py.

The platform constants a parameter file may restate but not change, the
identifier patterns, the errors the bootstrap raises and the validators each
field checks its value with. Standard library only, like the script that
imports it: it runs before the ardoq_sync package is installed.
"""

import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TypeGuard,
    Union,
)
from urllib.parse import unquote, urlsplit, urlunsplit

PARAMETERS_SCHEMA_VERSION = 1
MAX_PARAMETER_FILE_BYTES = 1024 * 1024
MAX_REGISTRY_FILE_BYTES = 64 * 1024
# API Management rejects named values longer than this.
MAX_NAMED_VALUE_LENGTH = 4096
COMMENT_KEY = "$comment"
DEFAULT_ARCHITECTURE_REPOSITORY = "examples/architecture-repository"

# Priorities match ardoq_sync.architecture.ardoq_blueprint.ENVIRONMENT_NAMES: 4 is
# authoritative. This module imports the standard library only, so it keeps its
# own copy, which tests/test_bootstrap_outputs.py compares with that table.
ENVIRONMENT_PRIORITIES: Dict[str, int] = {"production": 4, "uat": 3, "qa": 2, "development": 1}

# Platform constants (ardoq_sync.sync.lifecycle, ardoq_sync.main, ardoq_sync.sync.client,
# ardoq_sync.sync.multi_client).
# They are code, not settings: changing one needs a specification change, so the
# parameter file may restate them but not alter them.
DELETION_CIRCUIT_BREAKER_PERCENT = 20
SOFT_DELETE_RETENTION_DAYS = 7
SYNC_SCHEDULE_UTC_HOURS = (0, 6, 12, 18)
BATCH_SIZE = 500
BATCH_PUSH_DELAY_SECONDS = 0.2
SECONDARY_SYNC_ATTEMPTS = 3

# The canonical layers: parameter key, Terraform canonical_schemas key and the
# default name (ardoq_sync.canonical.layout).
CANONICAL_SCHEMA_DEFAULTS: Tuple[Tuple[str, str, str], ...] = (
    ("bronze", "bronze", "01_bronze_raw"),
    ("silverCleansed", "silver_cleansed", "02_silver_cleansed"),
    ("silverIdentity", "silver_identity", "02b_silver_identity"),
    ("silverCanonical", "silver_canonical", "03_silver_canonical"),
    ("gold", "gold", "04_gold_architecture"),
)
VOLUMES_PREFIX = "/Volumes/"

# Bounds that ardoq_sync.config enforces at load time.
MAX_GTI_REQUEST_BUDGET = 5000
DEFAULT_GTI_REQUEST_BUDGET = 300
MAX_SENTINEL_LOOKBACK_DAYS = 3650
DEFAULT_SENTINEL_LOOKBACK_DAYS = 90
MAX_IRIUSRISK_PROJECTS = 200
MAX_SERVICENOW_AI_TABLES = 20
MAX_SERVICENOW_AI_KEYWORDS = 50
DEFAULT_THREAT_INTEL_MAX_TECHNOLOGIES = 50
MAX_THREAT_INTEL_MAX_TECHNOLOGIES = 2000
DEFAULT_THREAT_INTEL_MAX_CVES = 200
MAX_THREAT_INTEL_MAX_CVES = 5000
# As ardoq_sync.config.DEFAULT_LUCIDCHART_BASE_URL.
DEFAULT_LUCIDCHART_BASE_URL = "https://api.lucid.co"
CRIBL_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")

MAX_PRINTED_LENGTH = 300
# As ardoq_sync.utils.numbers.MAX_DIGITS: a number of that many digits fits in
# a signed 64-bit integer.
MAX_NUMBER_DIGITS = 18
_ASCII_DIGITS = frozenset("0123456789")

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")
_SAFE_ID = re.compile(r"^[a-zA-Z0-9_\-:.]{1,256}$")
_WORKSPACE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_ENVIRONMENT = re.compile(r"^[a-z][a-z0-9]{1,9}$")
_LOCATION = re.compile(r"^[a-z][a-z0-9]{1,39}$")
_RESOURCE_GROUP = re.compile(r"^[A-Za-z0-9._()-]{0,89}[A-Za-z0-9_()-]$")
_APIM_NAME = re.compile(r"^[A-Za-z](?:[A-Za-z0-9-]{0,48}[A-Za-z0-9])?$")
_AKS_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
_KUBE_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_KUBE_CONTEXT = re.compile(r"^[A-Za-z0-9._@:/-]{1,253}$")
_DNS_NAME = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_UC_IDENTIFIER = re.compile(r"^[a-z_][a-z0-9_]{0,254}$")
# As ardoq_sync.config accepts a ServiceNow table name; it reaches request URLs.
_SERVICENOW_TABLE = re.compile(r"^[a-z][a-z0-9_]{0,79}$")
# The words that mark a subscribed product as an AI product, and an ISO 4217 code.
_SERVICENOW_AI_KEYWORD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 -]{1,39}$")
_CURRENCY_CODE = re.compile(r"^[A-Z]{3}$")
# What marks an architectural artifact as a decision, and the path that opens
# one on the instance, as the engine reads both (ADR 0084).
_SERVICENOW_DECISION_TEXT = (
    r"(?:[a-z0-9_]*_)?(?:descriptions?|comments?|notes?|discussions?|contents?|urls?"
    r"|attachments?|body(?:_(?:html|text|markdown|xml))?)"
)
_SERVICENOW_DECISION_MARKER = re.compile(
    rf"^(artifact|version):(?!(?:[a-z0-9_]+\.)?{_SERVICENOW_DECISION_TEXT}[.=])"
    r"([a-z][a-z0-9_]{0,79}(?:\.[a-z][a-z0-9_]{0,79})?)"
    r"=(?=.*\S)([^\x00-\x1f\x7f]{1,100})$"
)
_SERVICENOW_DECISION_PATH = re.compile(
    r"^(?!.*(?:(?:/|%2[Ff]){2}|\.\.))/(?:[A-Za-z0-9/_.?=&~-]|%(?:26|2[Ff]|3[DdFf])){0,200}"
    r"\{sys_id\}(?:[A-Za-z0-9/_.?=&~-]|%(?:26|2[Ff]|3[DdFf])){0,90}$"
)
# A business architecture column renamed as field=column, and the name of the
# relationship type from a stage to a capability (ADR 0046), as the engine reads them.
_SERVICENOW_BA_COLUMN = re.compile(r"^[a-z][a-z_]{0,39}=[a-z][a-z0-9_]{0,79}$")
# The fields of the engine's ServiceNowBusinessTables that name a column. The
# engine refuses any other name, and a name given twice, when its settings load,
# which stops every source; so the bootstrap refuses them first.
SERVICENOW_BA_COLUMN_FIELDS: Tuple[str, ...] = (
    "capability_id",
    "capability_parent",
    "delivery_model",
    "executing_entities",
    "value_stream_id",
    "trigger_event",
    "value_delivered",
    "client_segment",
    "stream_type",
    "stage_id",
    "stage_value_stream",
    "stage_sequence",
    "execution_type",
    "participating_entities",
)
MAX_SERVICENOW_BA_COLUMNS = len(SERVICENOW_BA_COLUMN_FIELDS)
# A rule of COLLIBRA_RELATION_TYPES, as the engine reads it (ADR 0073): a relation
# type by public ID or resource ID, what a relation of it means, and the end named.
_COLLIBRA_RELATION_RULE = re.compile(
    r"^(?:[A-Za-z][A-Za-z0-9_]{0,99}|[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})"
    r"=(?:contains|element|flows)(?::(?:head|tail))?$"
)
MAX_COLLIBRA_RELATION_RULES = 40
# The one item that reads no relation at all.
COLLIBRA_NO_RELATIONS = "none"
_RELATIONSHIP_WORDS = r"[A-Za-z]+(?: [A-Za-z]+){0,5}"
_SERVICENOW_RELATIONSHIP_NAME = re.compile(
    rf"^(?=.{{1,80}}$){_RELATIONSHIP_WORDS}::{_RELATIONSHIP_WORDS}$"
)
# A canonical schema may start with a digit (01_bronze_raw), but not be only digits.
_CANONICAL_SCHEMA = re.compile(r"^(?![0-9]+$)[a-z0-9_]{1,255}$")
_WAREHOUSE_ID = re.compile(r"^[A-Za-z0-9]{1,64}$")
_REFERENCE_LABEL = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]{0,63}$")
_ORG_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_GITHUB_ORG = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REFERENCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$")
_PROFILE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_USER_NAME = re.compile(r"^[A-Za-z0-9._@\\-]{1,128}$")
_SECRET_SCOPE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_GROUP_NAME = re.compile(r"^[A-Za-z0-9 ._@-]{1,256}$")
_SPARK_VERSION = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_NODE_TYPE = re.compile(r"^[A-Za-z0-9_]{1,64}$")
_REDIS_SKU = re.compile(r"^[A-Za-z]+_[A-Za-z0-9]+$")
_API_IMAGE = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$")
_WHEEL_PATH = re.compile(r"^/Volumes/[^/]+/[^/]+/[^/]+/.+\.whl$")
_AUDIENCE = re.compile(r"^(?:api://[A-Za-z0-9._/-]{1,200}|[0-9a-fA-F-]{36})$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,63}$")
_TAG_KEY = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_TAG_VALUE = re.compile(r"^[A-Za-z0-9 _.:/@+-]{0,256}$")
_SUBNET_ID = re.compile(
    r"^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9._()-]{1,90}"
    r"/providers/Microsoft\.Network/virtualNetworks/[A-Za-z0-9._-]{1,80}"
    r"/subnets/[A-Za-z0-9._-]{1,80}$"
)
_DNS_ZONE_ID = re.compile(
    r"^/subscriptions/[0-9a-fA-F-]{36}/resourceGroups/[A-Za-z0-9._()-]{1,90}"
    r"/providers/Microsoft\.Network/privateDnsZones/privatelink\.redis\.azure\.net$"
)
# Vault names are 3-24 letters, digits and hyphens; secret names 1-127 letters,
# digits and hyphens; an optional 32-hex version pins the secret (no auto-rotation).
_KEY_VAULT_SECRET_ID = re.compile(
    r"^https://[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]"
    r"\.vault\.(?:azure\.net|azure\.cn|usgovcloudapi\.net)"
    r"/secrets/[A-Za-z0-9-]{1,127}(?:/[0-9a-f]{32})?$"
)
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104
_INTERNAL_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".svc", ".cluster")
# Azure's WireServer: a public address that answers only inside a virtual network.
_PLATFORM_SERVICE_ADDRESSES = frozenset({ipaddress.IPv4Address("168.63.129.16")})
_UNICODE_DOTS = frozenset({"\u3002", "\uff0e", "\uff61"})
MAX_UNQUOTE_PASSES = 3
AZURE_DATABRICKS_DOMAIN = ".azuredatabricks.net"

# Canonical registry vocabulary, matching ardoq_sync.canonical.layout and
# ardoq_sync.registry_validator.
CANONICAL_ATTRIBUTES: Tuple[str, ...] = (
    "canonical_name",
    "entity_type",
    "c4_level",
    "region",
    "owner_email",
    "application_criticality",
    "data_sensitivity",
    "pattern_id",
    "pattern_role",
    "pattern_conformance",
    "exploitation_state",
    "dog_tag_apm",
    "dog_tag_trmp",
    "csdm_class",
    "csdm_lifecycle_stage",
    "csdm_lifecycle_status",
    "tbm_cost_pool",
    "tbm_tower",
    "tbm_sub_tower",
    "cost_center",
    "ai_risk_tier",
    "ai_approval_status",
    "ai_model_family",
    "ai_hosting_type",
    "asset_tag",
    "serial_number",
    "asset_lifecycle_state",
    "end_of_life_date",
    "end_of_support_date",
    "warranty_expiration_date",
    "license_compliance_status",
    "vr_remediation_status",
    "vr_open_vit_count",
    "vr_critical_vit_count",
    "vr_overdue_sla_count",
    "vr_max_risk_score",
    "active_state",
    "hosting_site",
    "hosting_unit",
    "rotation_max_interval_days",
    "rotation_min_soak_hours",
)
SURVIVORSHIP_SOURCES: FrozenSet[str] = frozenset(
    {
        "Ansible",
        "ArchitectureAsCode",
        "ArchitectureScorecard",
        "AWS",
        "AwsIam",
        "Azure",
        "Collibra",
        "Databricks",
        "EntraID",
        "Entrio",
        "GCP",
        "GCPIdentity",
        "GitHub",
        "IBM_ACE",
        "IBM_B2BI",
        "IriusRisk",
        "IriusRiskLibrary",
        "Jira",
        "Kubernetes",
        "Lucidchart",
        "OCI",
        "OCIIdentity",
        "ServiceNow",
        "TerraformCloud",
        "VMware",
        "GTI",
        "Sentinel",
    }
)
SINGLETON_RULE = "SINGLETON"
MATCH_RULES: Tuple[str, ...] = (
    "EXACT_NATURAL_KEY",
    "EXACT_DOG_TAG",
    "EXACT_CPE",
    "EXACT_CLEANSED_NAME_TYPE",
    "CROSS_WORKSPACE_LINK",
    "FUZZY_NAME_REGION",
    SINGLETON_RULE,
)
MAX_PRECEDENCE_SOURCES = 32
MAX_MATCH_PRIORITY = 100
_MATCH_RULE_FIELDS = frozenset({"priority", "enabled"})


class ParameterError(ValueError):
    """A parameter is missing, malformed or outside the platform's limits."""


class ConnectivityError(RuntimeError):
    """An Ardoq environment could not be reached or lacks a configured reference type."""


# Typed narrowing for parsed JSON, as in ardoq_sync.utils.json_types; this script runs
# before the package is installed, so it keeps its own. Keys stay ``object`` because
# a parameter file's keys are validated here, not assumed.
def _is_mapping(value: object) -> TypeGuard[Mapping[object, Any]]:
    return isinstance(value, Mapping)


def _is_list(value: object) -> TypeGuard[List[Any]]:
    return isinstance(value, list)


def _is_array(value: object) -> TypeGuard[Union[List[Any], Tuple[Any, ...]]]:
    return isinstance(value, (list, tuple))


def ascii_int(text: str) -> Optional[int]:
    """``text`` as a whole number when it is one to eighteen ASCII digits, else
    None. The answers of ``ardoq_sync.utils.numbers.ascii_int``, which the
    bootstrap cannot import (ADR 0013): a test holds the two together."""
    if not 0 < len(text) <= MAX_NUMBER_DIGITS or not _ASCII_DIGITS.issuperset(text):
        return None
    return int(text)


def printable(value: Any, limit: int = MAX_PRINTED_LENGTH) -> str:
    """ASCII text for the terminal: control characters removed, length capped."""
    text = _CONTROL_CHARS.sub("", str(value)).encode("ascii", "replace").decode("ascii")
    return text if len(text) <= limit else text[:limit] + " [TRUNCATED]"


def compact_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


# --- Validators -------------------------------------------------------------
# Each takes the raw parameter value and its dotted path, and returns the
# normalised value or raises ParameterError naming the path.

Check = Callable[[Any, str], Any]


def _require_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ParameterError(f"{where} must be a non-empty string.")
    if _CONTROL_CHARS.search(value):
        raise ParameterError(f"{where} must not contain control characters.")
    return value.strip()


def pattern(regex: "re.Pattern[str]", description: str) -> Callable[[Any, str], str]:
    def check(value: Any, where: str) -> str:
        text = _require_str(value, where)
        if not regex.fullmatch(text):
            raise ParameterError(f"{where} must be {description}.")
        return text

    return check


def guid(value: Any, where: str) -> str:
    return pattern(_GUID, "a GUID")(value, where).lower()


def _is_internal_ip(address: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_internal_ip(address.ipv4_mapped)
        if address.sixtofour is not None:
            return _is_internal_ip(address.sixtofour)
        if address.teredo is not None:
            return _is_internal_ip(address.teredo[0]) or _is_internal_ip(address.teredo[1])
        if address.is_site_local:
            return True
    return (
        address in _PLATFORM_SERVICE_ADDRESSES
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or not address.is_global
    )


_ASCII_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _normalize_ascii_host(hostname: str, where: str) -> str:
    if (
        any(dot in hostname for dot in _UNICODE_DOTS)
        or "\\" in hostname
        or "%" in hostname
        or _CONTROL_CHARS.search(hostname)
        or any(ch.isspace() for ch in hostname)
    ):
        raise ParameterError(f"{where} has an invalid host name.")
    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname.strip("[]"))
        except ValueError as error:
            raise ParameterError(f"{where} has an invalid host name.") from error
        return hostname.strip("[]").lower()
    stripped = hostname.rstrip(".")
    if not stripped or ".." in stripped or hostname.endswith(".."):
        raise ParameterError(f"{where} has an invalid host name.")
    # IDNA 2003 and 2008 encode some names differently, and this script has only
    # the standard library's 2003 codec, so a platform host is written in ASCII
    # (its "xn--" form where it has one).
    if not stripped.isascii():
        raise ParameterError(f"{where} must write its host name in ASCII.")
    ascii_host = stripped.lower()
    if len(ascii_host) > 253:
        raise ParameterError(f"{where} has an invalid host name.")
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        if not all(_ASCII_HOST_LABEL.fullmatch(lbl) is not None for lbl in ascii_host.split(".")):
            try:
                socket.inet_aton(ascii_host)
            except (OSError, ValueError):
                raise ParameterError(f"{where} has an invalid host name.") from None
    return ascii_host + ("." if hostname.endswith(".") else "")


def _reject_internal_host(host: str, where: str) -> None:
    """Rejects loopback, private, link-local, internal-suffix and single-label hosts."""
    host = _normalize_ascii_host(host, where).rstrip(".")
    if host in _LOOPBACK_HOSTNAMES:
        raise ParameterError(f"{where} must not point at localhost.")
    if host.endswith(_INTERNAL_HOST_SUFFIXES):
        raise ParameterError(f"{where} must not point at an internal host name.")
    address: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = _legacy_ipv4(host, where)
    if address is None:
        if "." not in host:
            raise ParameterError(f"{where} must use a fully qualified host name.")
        return
    if _is_internal_ip(address):
        raise ParameterError(f"{where} must not point at a private or internal address.")


def _legacy_ipv4(host: str, where: str) -> Optional[ipaddress.IPv4Address]:
    """Integer, hex and short IPv4 forms ("2130706433", "127.1") are IP literals too."""
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    address = ipaddress.IPv4Address(packed)
    if str(address) != host:
        raise ParameterError(f"{where} must write an IP address in dotted-quad form.")
    return address


def _has_traversal(path: str) -> bool:
    for _ in range(MAX_UNQUOTE_PASSES + 1):
        if ".." in path:
            return True
        decoded = unquote(path)
        if decoded == path:
            return False
        path = decoded
    return ".." in path


def https_url(value: Any, where: str) -> str:
    """An https URL without credentials, query, fragment, traversal or internal host."""
    text = _require_str(value, where)
    if len(text) > 2048:
        raise ParameterError(f"{where} is longer than 2048 characters.")
    if "\\" in text or any(ch.isspace() for ch in text):
        raise ParameterError(f"{where} is not a valid URL.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as error:
        raise ParameterError(f"{where} is not a valid URL.") from error
    if parts.scheme != "https" or not parts.netloc or not parts.hostname:
        raise ParameterError(f"{where} must be an https:// URL with a host.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ParameterError(f"{where} must not contain credentials.")
    if parts.query or parts.fragment or "?" in text or "#" in text:
        raise ParameterError(f"{where} must not have a query string or fragment.")
    if _has_traversal(parts.path):
        raise ParameterError(f"{where} must not contain path traversal.")
    if port is not None and not 1 <= port <= 65535:
        raise ParameterError(f"{where} has an invalid port.")
    normalised_host = _normalize_ascii_host(parts.hostname, where)
    _reject_internal_host(normalised_host, where)
    bare_host = normalised_host.rstrip(".")
    host_netloc = f"[{bare_host}]" if ":" in bare_host else bare_host
    rebuilt_netloc = f"{host_netloc}:{port}" if port is not None else host_netloc
    rebuilt = urlunsplit(("https", rebuilt_netloc, parts.path, "", ""))
    return rebuilt.rstrip("/")


def databricks_host(value: Any, where: str) -> str:
    text = https_url(value, where)
    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    if not host.endswith(AZURE_DATABRICKS_DOMAIN) or parts.path or parts.port:
        raise ParameterError(
            f"{where} must be https://<workspace>{AZURE_DATABRICKS_DOMAIN} without a path."
        )
    return f"https://{host}"


# As ardoq_sync.utils.databricks_auth.DATABRICKS_DOMAINS: a workspace read as a source
# may be on any cloud (ADR 0035); the workspace the platform is deployed to is Azure's.
DATABRICKS_DOMAINS: Tuple[str, ...] = (
    AZURE_DATABRICKS_DOMAIN,
    ".cloud.databricks.com",
    ".gcp.databricks.com",
)


def databricks_source_host(value: Any, where: str) -> str:
    text = https_url(value, where)
    parts = urlsplit(text)
    host = (parts.hostname or "").lower()
    on_databricks = any(host.endswith(d) and host != d[1:] for d in DATABRICKS_DOMAINS)
    if not on_databricks or parts.path or parts.port:
        raise ParameterError(f"{where} must be the https:// URL of a Databricks workspace.")
    return f"https://{host}"


# As ardoq_sync.setting_parsers reads them (ADR 0033): the AWS regions read beside
# the primary one, and the four limits of the placement and rotation ledgers as
# (parameter key, named value, Terraform variable, lowest, highest, what it is).
AWS_REGION_NAME = re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]$")
MAX_AWS_ADDITIONAL_REGIONS = 10
# The logs observed connections are read from (ADR 0080, ADR 0087): how many may
# be named, the form of each name and the window in whole days. A log group
# stands alone or after its region, a dataset after its project, and a log of
# Oracle Cloud after its compartment and log group.
MAX_CONNECTION_WORKSPACES = 5
MAX_FLOW_LOG_GROUPS = 10
FLOW_LOG_GROUP = re.compile(r"(?:([a-z]{2}(?:-[a-z]+)+-[0-9]):)?([.\-_/#A-Za-z0-9]{1,512})")
MAX_NAMED_LOGS = 10
FLOW_LOG_DATASET = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]\.[A-Za-z0-9_]{1,1024}")
OCI_FLOW_LOG = re.compile(
    r"(ocid1\.(?:compartment|tenancy)(?:\.[a-z0-9_-]{0,64}){1,4})/"
    r"(ocid1\.(?:loggroup)(?:\.[a-z0-9_-]{0,64}){1,4})/"
    r"(ocid1\.(?:log)(?:\.[a-z0-9_-]{0,64}){1,4})"
)
CONNECTION_WINDOW_HOURS = (24, 720)
DEFAULT_CONNECTION_WINDOW_HOURS = 24
ROTATION_BOUNDS: Tuple[Tuple[str, str, str, int, int, str], ...] = (
    (
        "retentionDays",
        "CANONICAL_ROTATION_RETENTION_DAYS",
        "canonical_rotation_retention_days",
        365,
        3650,
        "Days a placement or rotation row is kept (blank: 2555)",
    ),
    (
        "slaDays",
        "CANONICAL_ROTATION_SLA_DAYS",
        "canonical_rotation_sla_days",
        30,
        730,
        "Days within which an application must change site (blank: 365)",
    ),
    (
        "tier1SlaDays",
        "CANONICAL_ROTATION_TIER1_SLA_DAYS",
        "canonical_rotation_tier1_sla_days",
        30,
        730,
        "Days within which a tier 1 application must change site (blank: 180)",
    ),
    (
        "minSoakHours",
        "CANONICAL_ROTATION_MIN_SOAK_HOURS",
        "canonical_rotation_min_soak_hours",
        0,
        720,
        "Hours a rotation must hold to count (blank: 4)",
    ),
)


def integer(low: int, high: int) -> Check:
    def check(value: Any, where: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ParameterError(f"{where} must be an integer.")
        if not low <= value <= high:
            raise ParameterError(f"{where} must be between {low} and {high}.")
        return value

    return check


def whole_days(low: int, high: int) -> Check:
    """Hours between two bounds that make whole days."""

    def check(value: Any, where: str) -> int:
        hours: int = integer(low, high)(value, where)
        if hours % 24:
            raise ParameterError(f"{where} must be a whole number of days, a multiple of 24.")
        return hours

    return check


def boolean(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise ParameterError(f"{where} must be true or false.")
    return value


# Where a deployment publishes its model (ADR 0072): the two words the engine's
# PUBLISH_TARGET takes. The script runs without the package installed, so it
# keeps its own copy of them.
PUBLISH_TARGET_ARDOQ = "ardoq"
PUBLISH_TARGET_NONE = "none"
PUBLISH_TARGETS = (PUBLISH_TARGET_ARDOQ, PUBLISH_TARGET_NONE)


def publish_target(value: Any, where: str) -> str:
    text = _require_str(value, where).lower()
    if text not in PUBLISH_TARGETS:
        raise ParameterError(f"{where} must be one of {', '.join(PUBLISH_TARGETS)}.")
    return text


def choice(options: Sequence[str]) -> Check:
    def check(value: Any, where: str) -> str:
        text = _require_str(value, where).upper()
        if text not in options:
            raise ParameterError(f"{where} must be one of {', '.join(options)}.")
        return text

    return check


def reference_type(value: Any, where: str) -> Any:
    """A numeric Ardoq reference type id, or a reference type name."""
    if isinstance(value, int) and not isinstance(value, bool):
        if value < 0:
            raise ParameterError(f"{where} must not be negative.")
        return value
    return pattern(_REFERENCE_LABEL, "a reference type id or name")(value, where)


def numeric_reference_type(value: Any, where: str) -> int:
    # The platform deletes undeclared links of these types, so a name is not accepted.
    return int(integer(0, 2**31 - 1)(value, where))


def key_vault_secret(value: Any, where: str) -> Dict[str, str]:
    if isinstance(value, str):
        raise ParameterError(
            f"{where} holds a literal value. Store the secret in Key Vault and give "
            '{"keyVaultSecretId": "https://<vault>.vault.azure.net/secrets/<name>"}.'
        )
    if not _is_mapping(value) or set(value) - {COMMENT_KEY} != {"keyVaultSecretId"}:
        raise ParameterError(f'{where} must be {{"keyVaultSecretId": "<secret identifier>"}}.')
    secret_id = _require_str(value["keyVaultSecretId"], f"{where}.keyVaultSecretId")
    if not _KEY_VAULT_SECRET_ID.fullmatch(secret_id):
        raise ParameterError(
            f"{where}.keyVaultSecretId must be "
            "https://<vault>.vault.azure.net/secrets/<name>[/<version>]."
        )
    return {"keyVaultSecretId": secret_id}


def registry(value: Any, where: str) -> Dict[str, str]:
    """A JSON object of string keys and string values that fits one named value."""
    if not _is_mapping(value):
        raise ParameterError(f"{where} must be a JSON object.")
    cleaned: Dict[str, str] = {}
    for key, item in value.items():
        if key == COMMENT_KEY:
            continue
        if not isinstance(key, str) or not key or _CONTROL_CHARS.search(key):
            raise ParameterError(f"{where} keys must be non-empty strings.")
        if not isinstance(item, str) or not item or _CONTROL_CHARS.search(item):
            raise ParameterError(f"{where}.{printable(key, 64)} must be a non-empty string.")
        cleaned[key] = item
    if len(compact_json(cleaned)) > MAX_NAMED_VALUE_LENGTH:
        raise ParameterError(
            f"{where} is longer than {MAX_NAMED_VALUE_LENGTH} characters as compact JSON, "
            "the API Management named value limit."
        )
    return cleaned


def _validate_survivorship_entry(key: str, item: List[Any], name: str) -> None:
    if key not in CANONICAL_ATTRIBUTES:
        raise ParameterError(f"{name} is not a canonical attribute.")
    if not 1 <= len(item) <= MAX_PRECEDENCE_SOURCES:
        raise ParameterError(f"{name} must name 1 to {MAX_PRECEDENCE_SOURCES} sources.")
    for entry in item:
        if not isinstance(entry, str) or not entry or _CONTROL_CHARS.search(entry):
            raise ParameterError(f"{name} must list non-empty strings.")
        if entry not in SURVIVORSHIP_SOURCES:
            raise ParameterError(f"{name} names unknown canonical source {printable(entry, 64)!r}.")
    if len(set(item)) != len(item):
        raise ParameterError(f"{name} names a source more than once.")


def _validate_match_rule_entry(
    key: str, item: Mapping[object, Any], name: str, enabled: Dict[str, int]
) -> None:
    if key not in MATCH_RULES:
        raise ParameterError(f"{name} is not a canonical match rule.")
    for setting in item:
        if not isinstance(setting, str) or not setting or setting == COMMENT_KEY:
            raise ParameterError(f"{name} keys must be non-empty strings.")
    if not set(item) <= _MATCH_RULE_FIELDS:
        raise ParameterError(f"{name} may hold only priority and enabled.")
    priority = item.get("priority")
    if "priority" in item and (
        type(priority) is not int or not 1 <= priority <= MAX_MATCH_PRIORITY
    ):
        raise ParameterError(f"{name}.priority must be an integer from 1 to {MAX_MATCH_PRIORITY}.")
    if "enabled" in item and type(item["enabled"]) is not bool:
        raise ParameterError(f"{name}.enabled must be true or false.")
    if key == SINGLETON_RULE and item.get("enabled") is False:
        raise ParameterError(f"{name} cannot be disabled: every record must belong to an entity.")
    if item.get("enabled") is True and type(priority) is int:
        enabled[key] = priority


def structured_registry(
    value: Any, where: str, expected_kind: Optional[str] = None
) -> Dict[str, Any]:
    """A canonical registry: a JSON object whose values are lists of source names
    (survivorship precedence) or objects of rule settings (match rules), enforcing
    the same schema rules as ardoq_sync.registry_validator.RegistryValidator."""
    if not _is_mapping(value):
        raise ParameterError(f"{where} must be a JSON object.")
    cleaned: Dict[str, Any] = {}
    enabled_priorities: Dict[str, int] = {}
    kinds_seen: set[str] = set()
    for key, item in value.items():
        if key == COMMENT_KEY:
            continue
        if not isinstance(key, str) or not key or _CONTROL_CHARS.search(key):
            raise ParameterError(f"{where} keys must be non-empty strings.")
        name = f"{where}.{printable(key, 64)}"
        if _is_list(item):
            kinds_seen.add("survivorship")
            _validate_survivorship_entry(key, item, name)
        elif _is_mapping(item):
            kinds_seen.add("match")
            _validate_match_rule_entry(key, item, name, enabled_priorities)
        else:
            raise ParameterError(f"{name} must be a list or an object.")
        cleaned[key] = item
    if len(kinds_seen) > 1 or (expected_kind is not None and kinds_seen - {expected_kind}):
        raise ParameterError(f"{where} mixes survivorship lists and match-rule settings.")
    if len(set(enabled_priorities.values())) != len(enabled_priorities):
        raise ParameterError(f"{where} gives two enabled match rules the same priority.")
    last = enabled_priorities.get(SINGLETON_RULE)
    if last is not None and any(
        p >= last for r, p in enabled_priorities.items() if r != SINGLETON_RULE
    ):
        raise ParameterError(f"{where} must apply {SINGLETON_RULE} after every other rule.")
    if len(compact_json(cleaned)) > MAX_NAMED_VALUE_LENGTH:
        raise ParameterError(
            f"{where} is longer than {MAX_NAMED_VALUE_LENGTH} characters as compact JSON, "
            "the API Management named value limit."
        )
    return cleaned


def survivorship_registry(value: Any, where: str) -> Dict[str, Any]:
    return structured_registry(value, where, expected_kind="survivorship")


def match_registry(value: Any, where: str) -> Dict[str, Any]:
    return structured_registry(value, where, expected_kind="match")


def id_list(regex: "re.Pattern[str]", description: str, maximum: int) -> Check:
    def check(value: Any, where: str) -> List[str]:
        if not _is_list(value) or len(value) > maximum:
            raise ParameterError(f"{where} must be a list of at most {maximum} items.")
        items = [pattern(regex, description)(item, f"{where}[{i}]") for i, item in enumerate(value)]
        return list(dict.fromkeys(items))

    return check


def collibra_relation_types(value: Any, where: str) -> List[str]:
    """``<relation type>=<meaning>[:<end>]`` rules, each type named once, or the
    one item ``none``, as the engine requires (ADR 0073)."""
    if value == [COLLIBRA_NO_RELATIONS]:
        return [COLLIBRA_NO_RELATIONS]
    items: List[str] = id_list(
        _COLLIBRA_RELATION_RULE,
        "a <relation type>=<meaning>[:<end>] rule",
        MAX_COLLIBRA_RELATION_RULES,
    )(value, where)
    named = [item.partition("=")[0] for item in items]
    named = [name.lower() if _GUID.match(name) else name for name in named]
    if len(set(named)) != len(named):
        raise ParameterError(f"{where} must name each relation type once.")
    return items


def servicenow_ba_columns(value: Any, where: str) -> List[str]:
    """``field=column`` pairs that rename a business architecture column: each
    field one of ``SERVICENOW_BA_COLUMN_FIELDS`` and named once, as the engine
    requires (ADR 0046)."""
    items: List[str] = id_list(
        _SERVICENOW_BA_COLUMN, "a field=column pair", MAX_SERVICENOW_BA_COLUMNS
    )(value, where)
    seen: List[str] = []
    for item in items:
        name = item.partition("=")[0]
        if name not in SERVICENOW_BA_COLUMN_FIELDS:
            raise ParameterError(
                f"{where} names the field {name}; it must be one of "
                f"{', '.join(SERVICENOW_BA_COLUMN_FIELDS)}."
            )
        if name in seen:
            raise ParameterError(f"{where} names the field {name} more than once.")
        seen.append(name)
    return items


def tags(value: Any, where: str) -> Dict[str, str]:
    if not _is_mapping(value) or len(value) > 50:
        raise ParameterError(f"{where} must be an object of at most 50 tags.")
    cleaned: Dict[str, str] = {}
    for key, item in value.items():
        if key == COMMENT_KEY:
            continue
        if not isinstance(key, str) or not _TAG_KEY.fullmatch(key):
            raise ParameterError(f"{where} tag names must be 1-128 letters, digits, '_.-'.")
        if not isinstance(item, str) or not _TAG_VALUE.fullmatch(item):
            raise ParameterError(f"{where}.{key} must be a tag value of at most 256 characters.")
        cleaned[key] = item
    return cleaned


def runtime_path(value: Any, where: str) -> str:
    """A path the sync reads at run time (it may be absolute on Databricks)."""
    text = _require_str(value, where)
    if len(text) > 512 or "\\" in text:
        raise ParameterError(f"{where} must be a POSIX path of at most 512 characters.")
    if ".." in Path(text).parts or "~" in text or any(c in text for c in "*?[]"):
        raise ParameterError(f"{where} must not contain '..', '~' or glob characters.")
    return text


def absolute_runtime_path(value: Any, where: str) -> str:
    text = runtime_path(value, where)
    if not text.startswith("/"):
        raise ParameterError(f"{where} must be an absolute path.")
    return text


def wheel_path(value: Any, where: str) -> str:
    text = absolute_runtime_path(value, where)
    if not _WHEEL_PATH.fullmatch(text):
        raise ParameterError(f"{where} must be a .whl file in a Unity Catalog volume.")
    return text


def relative_path(value: Any, where: str) -> str:
    """A path inside the target directory; containment is checked when it is resolved."""
    text = runtime_path(value, where)
    if text.startswith("/"):
        raise ParameterError(f"{where} must be relative to the target directory.")
    return text


def trusted_proxies(value: Any, where: str) -> str:
    text = _require_str(value, where)
    for item in (part.strip() for part in text.split(",")):
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as error:
            raise ParameterError(f"{where} must be comma-separated addresses or CIDRs.") from error
    return ",".join(part.strip() for part in text.split(","))


def fixed(expected: Any) -> Check:
    """A platform constant the file may restate but not change."""

    def check(value: Any, where: str) -> Any:
        normalised = list(value) if _is_array(value) else value
        wanted = list(expected) if _is_array(expected) else expected
        if isinstance(value, bool) or normalised != wanted:
            raise ParameterError(
                f"{where} is fixed at {wanted} by the platform code; changing it needs a "
                "specification change, not a parameter."
            )
        return expected

    return check
