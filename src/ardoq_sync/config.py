"""``Config``: the process-wide facade over one ``EngineSettings`` value.

The sync's entry point builds its settings and passes them to what it constructs
(ADR 0027). ``Config`` serves the code and the tests that are not handed any: its
upper-case attributes read the settings in force, and assigning one puts a new
value, with that one setting changed, in force. No setting is ever changed in
place, so a reader sees one whole set of settings or another, never a mixture.

Two values can be in force. ``bind`` (and ``load``) sets the one every thread
reads. ``use`` puts another in force for the calling context only, until its
block ends.
"""

import contextlib
import threading
from collections import abc
from contextvars import ContextVar
from dataclasses import replace
from functools import lru_cache
from types import UnionType
from typing import (
    Any,
    FrozenSet,
    Generator,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
    get_args,
    get_origin,
    get_type_hints,
)

from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.collibra_relation_rules import RelationRule
from ardoq_sync.data_flows.log_names import Dataset, OciLog
from ardoq_sync.engine_settings import SETTING_NAMES, EngineSettings
from ardoq_sync.entrio.settings import EntrioEnrichmentSettings
from ardoq_sync.masking.views import ViewMasking
from ardoq_sync.setting_parsers import (
    FlowLogGroup,
    ReferenceType,
    RotationBounds,
    ServiceNowTables,
)
from ardoq_sync.settings_sources import SecretsManager

_COLLECTIONS = (tuple, frozenset, set, list, abc.Sequence, abc.Set, abc.Collection)


@lru_cache(maxsize=1)
def _setting_types() -> Mapping[str, Any]:
    """Each setting's declared type, by its ``EngineSettings`` field name."""
    return get_type_hints(EngineSettings)


def _accepts(expected: Any, value: object) -> bool:
    """Whether ``value`` is of the kind ``expected`` declares: a scalar of its
    type (a bool is not a number), a mapping for a mapping and a collection
    that is not text for a tuple or a set, or None for Optional and str settings."""
    if expected is Any:
        return True
    if value is None:
        if expected is type(None) or expected is str:
            return True
        origin = get_origin(expected)
        if origin is Union or origin is UnionType:
            return type(None) in get_args(expected)
        return False
    origin = get_origin(expected)
    if origin is Union or origin is UnionType:
        return any(_accepts(option, value) for option in get_args(expected))
    kind = origin or expected
    if not isinstance(kind, type):
        return True
    if issubclass(kind, abc.Mapping):
        return isinstance(value, abc.Mapping)
    if kind in _COLLECTIONS:
        return isinstance(value, abc.Iterable) and not isinstance(value, (str, bytes, abc.Mapping))
    if kind in (int, float):
        return isinstance(value, kind) and not isinstance(value, bool)
    return isinstance(value, kind)


# The settings of the calling context, while a ``Config.use`` block is open in it.
_scoped: ContextVar[Optional[EngineSettings]] = ContextVar("ardoq_sync_settings", default=None)


class _SettingsFacade(type):
    """Reads and assigns ``Config.<SETTING>`` on the settings in force."""

    _bound: EngineSettings = EngineSettings()
    # One rebinding at a time; a reload in --continuous mode runs between two syncs.
    _bind_lock = threading.RLock()

    def current(cls) -> EngineSettings:
        """The settings in force here: those of an open ``use`` block in this
        context, else the ones bound for the process."""
        return _scoped.get() or cls._bound

    def bind(cls, settings: EngineSettings) -> None:
        """Puts ``settings`` in force for every thread, in one step."""
        with cls._bind_lock:
            type.__setattr__(cls, "_bound", settings)

    def __getattr__(cls, name: str) -> Any:
        if name in SETTING_NAMES:
            return getattr(cls.current(), name.lower())
        raise AttributeError(f"Config has no setting {name!r}.")

    def __setattr__(cls, name: str, value: Any) -> None:
        if name not in SETTING_NAMES:
            if name.isupper():
                raise AttributeError(f"Config has no setting {name!r}.")
            type.__setattr__(cls, name, value)
            return
        expected = _setting_types()[name.lower()]
        if not _accepts(expected, value):
            # The value is not named: a setting may be a credential.
            raise TypeError(
                f"Config.{name} cannot be set to a value of type {type(value).__name__}."
            )
        with cls._bind_lock:
            changed = replace(cls.current(), **{name.lower(): value})
            if _scoped.get() is not None:
                _scoped.set(changed)
            else:
                type.__setattr__(cls, "_bound", changed)


class Config(metaclass=_SettingsFacade):
    """The settings in force, by their upper-case names. Each is declared here for
    the type checkers; none is stored on the class. A list or dictionary assigned
    to one is kept as a tuple or a read-only view, as ``EngineSettings`` keeps it."""

    ENTRIO_API_KEY: str
    ENTRIO_BASE_URL: str

    PUBLISH_TARGET: str

    ARDOQ_BASE_URL: str
    ARDOQ_API_TOKEN: str
    ARDOQ_ORG_LABEL: Optional[str]
    ARDOQ_BATCH_SIZE: int
    ARDOQ_BATCH_DELAY_MS: int
    ARDOQ_ENVIRONMENTS: Mapping[int, Mapping[str, Optional[str]]]
    ARDOQ_WORKSPACE_ROUTES: Mapping[int, Mapping[str, str]]
    ARDOQ_MASKING_KEY: Optional[str]
    ARDOQ_MASKING_PUBLIC_DOMAINS: Sequence[str]
    ARDOQ_MASKING_PUBLIC_DOMAINS_FAULT: Optional[str]
    ARDOQ_EXPECTED_REPORTS: Sequence[str]
    ARDOQ_WORKSPACE_ID: str
    ARDOQ_COMPONENT_TYPE_ID: str
    ARDOQ_FALLBACK_COMPONENT_TYPE_ID: str
    ARDOQ_REFERENCE_TYPE_CONTAINS: ReferenceType
    ARDOQ_REFERENCE_TYPE_CONNECTS: ReferenceType
    ARDOQ_REFERENCE_TYPE_CONFORMS_TO: Optional[ReferenceType]
    CALM_REFERENCE_TYPE_USES: ReferenceType
    CALM_REFERENCE_TYPE_FLOWS_TO: ReferenceType
    CLOUD_NETWORK_REFERENCE_TYPE_LOCATED_IN: ReferenceType
    CLOUD_NETWORK_REFERENCE_TYPE_PEERS_WITH: ReferenceType
    CLOUD_NETWORK_REFERENCE_TYPE_ATTACHED_TO: ReferenceType
    CLOUD_NETWORK_REFERENCE_TYPE_ROUTES_THROUGH: ReferenceType
    CLOUD_NETWORK_REFERENCE_TYPE_GOVERNED_BY: ReferenceType
    VMWARE_DEPENDENCY_REFERENCE_TYPE: Optional[ReferenceType]
    SERVICENOW_DECISION_REFERENCE_TYPE: Optional[ReferenceType]

    DBFS_BASE_PATH: str
    STATE_FILE: str

    AZURE_ARDOQ_WORKSPACE_ID: Optional[str]
    AWS_ARDOQ_WORKSPACE_ID: Optional[str]
    AWS_ADDITIONAL_REGIONS: Sequence[str]
    AZURE_TELEMETRY_WORKSPACE_IDS: Sequence[str]
    AZURE_TRAFFIC_WORKSPACE_IDS: Sequence[str]
    AWS_FLOW_LOG_GROUPS: Sequence[FlowLogGroup]
    GCP_FLOW_LOG_DATASETS: Sequence[Dataset]
    OCI_FLOW_LOGS: Sequence[OciLog]
    CLOUD_CONNECTIONS_WINDOW_HOURS: int
    GCP_ARDOQ_WORKSPACE_ID: Optional[str]
    OCI_ARDOQ_WORKSPACE_ID: Optional[str]
    GITHUB_ARDOQ_WORKSPACE_ID: Optional[str]

    GITHUB_API_TOKEN: Optional[str]
    GITHUB_ORG_NAME: Optional[str]

    ARCHITECTURE_AS_CODE_MANIFEST_PATH: Optional[str]
    REFERENCE_PATTERNS_PATH: Optional[str]
    ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID: Optional[str]

    COLLIBRA_BASE_URL: Optional[str]
    COLLIBRA_API_KEY: Optional[str]
    COLLIBRA_ARDOQ_WORKSPACE_ID: Optional[str]
    COLLIBRA_SENSITIVITY_ATTRIBUTE_TYPE_IDS: Sequence[str]
    COLLIBRA_DOG_TAG_ATTRIBUTE_TYPE_IDS: Sequence[str]
    COLLIBRA_RELATION_TYPES: Sequence[RelationRule]

    ACE_BASE_URL: Optional[str]
    ACE_API_USER: Optional[str]
    ACE_API_PASSWORD: Optional[str]
    ACE_ARDOQ_WORKSPACE_ID: Optional[str]

    B2BI_DB_CONNECTION_STRING: Optional[str]
    B2BI_ARDOQ_WORKSPACE_ID: Optional[str]

    ANSIBLE_AWX_URL: Optional[str]
    ANSIBLE_AWX_TOKEN: Optional[str]
    ANSIBLE_ARDOQ_WORKSPACE_ID: Optional[str]

    VMWARE_VCENTER_URL: Optional[str]
    VMWARE_API_USER: Optional[str]
    VMWARE_API_PASSWORD: Optional[str]
    VMWARE_API_TOKEN: Optional[str]
    VMWARE_ARDOQ_WORKSPACE_ID: Optional[str]
    AZURE_MIGRATE_SUBSCRIPTION_ID: Optional[str]
    AZURE_MIGRATE_RESOURCE_GROUP: Optional[str]

    SERVICENOW_INSTANCE_URL: Optional[str]
    SERVICENOW_CLIENT_ID: Optional[str]
    SERVICENOW_CLIENT_SECRET: Optional[str]
    SERVICENOW_API_TOKEN: Optional[str]
    SERVICENOW_API_USER: Optional[str]
    SERVICENOW_API_PASSWORD: Optional[str]
    SERVICENOW_ARDOQ_WORKSPACE_ID: Optional[str]
    SERVICENOW_TABLES: ServiceNowTables

    LUCIDCHART_API_KEY: Optional[str]
    LUCIDCHART_BASE_URL: str
    LUCIDCHART_ARDOQ_WORKSPACE_ID: Optional[str]

    JIRA_BASE_URL: Optional[str]
    JIRA_USER_EMAIL: Optional[str]
    JIRA_API_TOKEN: Optional[str]
    JIRA_ARDOQ_WORKSPACE_ID: Optional[str]
    TERRAFORM_CLOUD_BASE_URL: Optional[str]
    TERRAFORM_CLOUD_API_TOKEN: Optional[str]
    TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID: Optional[str]

    DATABRICKS_SOURCE_HOST: Optional[str]
    DATABRICKS_SOURCE_CLIENT_ID: Optional[str]
    DATABRICKS_SOURCE_CLIENT_SECRET: Optional[str]
    DATABRICKS_ARDOQ_WORKSPACE_ID: Optional[str]

    KUBERNETES_CLUSTERS: Optional[str]
    KUBERNETES_ARDOQ_WORKSPACE_ID: Optional[str]
    DATADOG_ORGANISATIONS: Optional[str]
    RED_HAT_CLUSTER_MANAGER_CLIENT_ID: Optional[str]
    RED_HAT_CLUSTER_MANAGER_CLIENT_SECRET: Optional[str]
    ENTRA_GRAPH_BASE_URL: Optional[str]
    IDENTITY_ARDOQ_WORKSPACE_ID: Optional[str]

    PRODUCT_REFERENCE_PATH: Optional[str]
    PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID: Optional[str]

    ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID: Optional[str]

    HMAC_SALT_KEY: Optional[str]
    CANONICAL_EVIDENCE_SIGNING_KEY: Optional[str]

    IRIUSRISK_BASE_URL: Optional[str]
    IRIUSRISK_API_TOKEN: Optional[str]
    IRIUSRISK_ARDOQ_WORKSPACE_ID: Optional[str]
    IRIUSRISK_PROJECTS: Sequence[str]

    GTI_API_KEY: Optional[str]
    GTI_THREAT_PROFILE_ID: Optional[str]
    GTI_REQUEST_BUDGET: int
    THREAT_INTEL_MAX_TECHNOLOGIES: int
    THREAT_INTEL_MAX_CVES: int
    SENTINEL_LOG_ANALYTICS_WORKSPACE_ID: Optional[str]
    SENTINEL_LOOKBACK_DAYS: int
    THREAT_INTEL_REFERENCE_TYPE_AFFECTS: ReferenceType
    THREAT_INTEL_REFERENCE_TYPE_TARGETS: ReferenceType
    THREAT_INTEL_REFERENCE_TYPE_USES: ReferenceType
    ARCHITECTURE_REPOSITORY_REFERENCE_TYPE: Optional[int]
    ARCHITECTURE_THREAT_MODEL_REFERENCE_TYPE: Optional[int]
    ARCHITECTURE_RUNTIME_REFERENCE_TYPE: Optional[int]
    THREAT_ENGINE_REFERENCE_TYPE: Optional[int]
    SERVICENOW_DISCOVERY_RUNTIME_REFERENCE_TYPE: Optional[int]
    SERVICENOW_DOG_TAG_APP_REFERENCE_TYPE: Optional[int]
    SERVICENOW_DOG_TAG_TECH_PRODUCT_REFERENCE_TYPE: Optional[int]
    TERRAFORM_CLOUD_MANAGED_REFERENCE_TYPE: Optional[int]
    KUBERNETES_CLOUD_REFERENCE_TYPE: Optional[int]
    AWS_IAM_RESOURCE_REFERENCE_TYPE: Optional[int]
    GCP_IDENTITY_RESOURCE_REFERENCE_TYPE: Optional[int]
    OCI_IDENTITY_RESOURCE_REFERENCE_TYPE: Optional[int]
    LUCIDCHART_DESIGN_REFERENCE_TYPE: Optional[int]

    DATABRICKS_HOST: Optional[str]
    DATABRICKS_CLIENT_ID: Optional[str]
    DATABRICKS_CLIENT_SECRET: Optional[str]
    DATABRICKS_SQL_WAREHOUSE_ID: Optional[str]
    UNITY_CATALOG_CATALOG: Optional[str]
    UNITY_CATALOG_SCHEMA: Optional[str]

    CANONICAL_SCHEMAS: CanonicalSchemas
    CANONICAL_EXECUTION: str
    CANONICAL_STAGE_PATH: Optional[str]
    DATABRICKS_DLT_PIPELINE_ID: Optional[str]
    CANONICAL_STALE_DISCOVERY_DAYS: int
    CANONICAL_ROTATION: RotationBounds
    READ_MODEL_MASKING: Optional[ViewMasking]
    ENTRIO_ENRICHMENT: EntrioEnrichmentSettings
    CANONICAL_SURVIVORSHIP_REGISTRY: Mapping[str, Sequence[str]]
    CANONICAL_MATCH_REGISTRY: Mapping[str, Mapping[str, Any]]

    CRIBL_INGEST_URL: Optional[str]
    CRIBL_AUTH_TOKEN: Optional[str]
    CRIBL_LOG_LEVEL: int

    TYPE_REGISTRY: Mapping[str, Any]
    ATTRIBUTE_REGISTRY: Mapping[str, str]
    ATTRIBUTE_REGISTRY_DEFAULTS: FrozenSet[str]
    ATTRIBUTE_CARRIERS_WITHHELD: FrozenSet[Tuple[str, str]]
    THREAT_REGISTRY: Mapping[str, str]

    @classmethod
    @contextlib.contextmanager
    def use(cls, settings: EngineSettings) -> Generator[EngineSettings, None, None]:
        """Puts ``settings`` in force for the calling context until the block ends.
        Other threads, and what is bound for the process, are not touched."""
        token = _scoped.set(settings)
        try:
            yield settings
        finally:
            _scoped.reset(token)

    @classmethod
    def load(cls, secrets_manager: Optional[SecretsManager] = None) -> EngineSettings:
        """Reads every setting and binds the result. A load that fails, on a secret
        that cannot be read or a setting that is refused, binds nothing: the
        settings in force stay as they were."""
        settings = EngineSettings.from_sources(secrets_manager)
        cls.bind(settings)
        return settings
