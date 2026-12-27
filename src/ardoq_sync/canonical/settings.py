"""Where the canonical data model's tasks get their settings (ADR 0015).

Inside the sync, the tasks use the configuration the sync loaded from API
Management. The canonical job runs as an identity of its own that has no API
Management access, so Terraform hands each of its tasks the same settings as
environment variables, with ``SETTINGS_SOURCE_VARIABLE`` set to
``environment``. The job reads no feature flag: deploying it turns the model on
for it, while the flag still decides whether the sync stages any records.

Either way an invalid setting raises ConfigurationError, as it would for the sync.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, ClassVar, Dict, List, Mapping, Optional

from ardoq_sync.canonical.layout import CanonicalSchemas
from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings, thawed
from ardoq_sync.masking.views import MASKING_REMOVED_SETTING, ViewMasking, view_masking_from
from ardoq_sync.publish_target import PUBLISH_TARGET_SETTING, TARGET_NONE, parse_publish_target
from ardoq_sync.registries import RegistryManager, parse_registry
from ardoq_sync.registry_validator import MATCH_REGISTRY, SURVIVORSHIP_REGISTRY
from ardoq_sync.setting_parsers import (
    DEFAULT_STALE_DISCOVERY_DAYS,
    RotationBounds,
    canonical_layout,
    signing_key,
)
from ardoq_sync.settings_sources import EnvironmentSettings
from ardoq_sync.store.sql_warehouse import SqlWarehouseClient, validate_workspace_url
from ardoq_sync.utils.databricks_auth import workspace_credential
from ardoq_sync.utils.exceptions import ConfigurationError

# Set by Terraform on the canonical job's cluster.
SETTINGS_SOURCE_VARIABLE = "ARDOQ_SYNC_CANONICAL_SETTINGS"
SETTINGS_FROM_ENVIRONMENT = "environment"

# The key that signs the canonical model's own envelopes: a named value inside the
# sync, a secret of the job's own scope in the canonical job, never HMAC_SALT_KEY.
SIGNING_KEY_SETTING = "CANONICAL_EVIDENCE_SIGNING_KEY"
CLIENT_ID_SETTING = "DATABRICKS_CLIENT_ID"
CLIENT_SECRET_SETTING = "DATABRICKS_CLIENT_SECRET"  # noqa: S105 - a setting name

# Without these the tasks reach no warehouse, catalog or staged file.
REQUIRED_SETTINGS = (
    "DATABRICKS_HOST",
    "DATABRICKS_SQL_WAREHOUSE_ID",
    "UNITY_CATALOG_CATALOG",
    "DBFS_BASE_PATH",
)


def stated_publishing(settings: object) -> Optional[bool]:
    """Whether the deployment publishes to Ardoq, as ``settings`` say it (ADR
    0072). The sync's settings hold the answer. A job that runs on its own is
    given the publishing target in its environment, under the name of the
    sync's named value: None where it is not, since nothing is assumed of a
    deployment that does not state its target. A value that is neither target
    raises, as it does for the sync."""
    if isinstance(settings, EnvironmentSettings):
        named = (settings.get_secret(PUBLISH_TARGET_SETTING) or "").strip()
        return parse_publish_target(named) != TARGET_NONE if named else None
    stated: object = getattr(settings, "publishes_to_ardoq", None)
    return stated if isinstance(stated, bool) else None


@dataclass(frozen=True)
class CanonicalSettings:
    """What the five tasks need: the warehouse, the layout, the rules and the
    folder the sync stages its records in."""

    _log: ClassVar[logging.Logger] = logging.getLogger(f"{__name__}.CanonicalSettings")

    host: str
    warehouse_id: str
    catalog: str
    schemas: CanonicalSchemas
    execution: str
    pipeline_id: Optional[str]
    survivorship_registry: Dict[str, List[str]]
    match_registry: Dict[str, Dict[str, Any]]
    dbfs_base_path: str
    # Kept out of repr, so logging the settings never logs the key.
    signing_key: Optional[str] = field(default=None, repr=False)
    stale_discovery_days: int = DEFAULT_STALE_DISCOVERY_DAYS
    # The limits of the placement and rotation ledgers (ADR 0033).
    rotation: RotationBounds = RotationBounds()
    # The masking of the Gold views, where a secret is named for it (ADR 0061).
    view_masking: Optional[ViewMasking] = None
    # Set for a job that runs on its own, which checks its masking against the
    # sync's: the schema the sync records its masking in, and whether the
    # masking of this deployment was taken away on purpose.
    standalone: bool = False
    read_schema: Optional[str] = None
    masking_removed: bool = False
    # A workspace service principal's OAuth client, for a workspace outside Azure
    # (ADR 0035). Kept out of repr with the secret.
    client_id: Optional[str] = None
    client_secret: Optional[str] = field(default=None, repr=False)
    # Whether the deployment publishes to Ardoq (ADR 0072), where the settings
    # the tasks were given say so: the coverage views repeat it, and no task
    # builds an Ardoq client or reads an Ardoq setting by it.
    publishes_to_ardoq: Optional[bool] = None

    @classmethod
    def from_config(
        cls, settings: Optional[EngineSettings] = None
    ) -> Optional["CanonicalSettings"]:
        """The settings the sync loaded, or None, with a warning, when the
        warehouse or the catalog is not configured."""
        active = settings or Config.current()
        values = {
            "DATABRICKS_HOST": active.databricks_host,
            "DATABRICKS_SQL_WAREHOUSE_ID": active.databricks_sql_warehouse_id,
            "UNITY_CATALOG_CATALOG": active.unity_catalog_catalog,
        }
        missing = sorted(key for key, value in values.items() if not value)
        if missing:
            cls._log.warning(
                "The canonical data model is enabled but %s is not configured - skipping.",
                ", ".join(missing),
            )
            return None
        return cls(
            host=str(active.databricks_host),
            warehouse_id=str(active.databricks_sql_warehouse_id),
            catalog=str(active.unity_catalog_catalog),
            schemas=active.canonical_schemas,
            execution=active.canonical_execution,
            pipeline_id=active.databricks_dlt_pipeline_id,
            survivorship_registry=thawed(active.canonical_survivorship_registry),
            match_registry=thawed(active.canonical_match_registry),
            dbfs_base_path=active.canonical_stage_path or active.dbfs_base_path,
            signing_key=active.canonical_evidence_signing_key or None,
            stale_discovery_days=active.canonical_stale_discovery_days,
            rotation=active.canonical_rotation,
            view_masking=active.read_model_masking,
            client_id=active.databricks_client_id or None,
            client_secret=active.databricks_client_secret or None,
            publishes_to_ardoq=stated_publishing(active),
        )

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> "CanonicalSettings":
        """The settings the canonical job's environment holds, under the names of
        the sync's named values. A missing or invalid one raises."""
        source = EnvironmentSettings(environ)
        missing = [key for key in REQUIRED_SETTINGS if not source.get_secret(key)]
        if missing:
            raise ConfigurationError(f"The canonical job's environment lacks {', '.join(missing)}.")
        read_schema = (source.get_secret("UNITY_CATALOG_SCHEMA") or "").strip() or None
        layout = canonical_layout(source, read_schema)
        view_masking = view_masking_from(source)
        removed = (source.get_secret(MASKING_REMOVED_SETTING) or "").strip().lower()
        if removed not in ("", "true", "false"):
            raise ConfigurationError(f"{MASKING_REMOVED_SETTING} is true or false.")
        if removed == "true" and view_masking is not None:
            raise ConfigurationError(
                f"{MASKING_REMOVED_SETTING} says the masking was taken away, and the masking "
                "secret is still named: set one or the other."
            )
        return cls(
            host=validate_workspace_url(environ["DATABRICKS_HOST"]),
            warehouse_id=environ["DATABRICKS_SQL_WAREHOUSE_ID"],
            catalog=environ["UNITY_CATALOG_CATALOG"],
            schemas=layout.schemas,
            execution=layout.execution,
            pipeline_id=layout.pipeline_id,
            survivorship_registry=RegistryManager.merged_survivorship(
                parse_registry(SURVIVORSHIP_REGISTRY, source.get_secret(SURVIVORSHIP_REGISTRY))
            ),
            match_registry=RegistryManager.merged_match(
                parse_registry(MATCH_REGISTRY, source.get_secret(MATCH_REGISTRY))
            ),
            dbfs_base_path=environ["DBFS_BASE_PATH"],
            signing_key=signing_key(source.get_secret(SIGNING_KEY_SETTING), SIGNING_KEY_SETTING),
            stale_discovery_days=layout.stale_discovery_days,
            rotation=layout.rotation,
            view_masking=view_masking,
            standalone=True,
            read_schema=read_schema,
            masking_removed=removed == "true",
            client_id=source.get_secret(CLIENT_ID_SETTING) or None,
            client_secret=source.get_secret(CLIENT_SECRET_SETTING) or None,
            publishes_to_ardoq=stated_publishing(source),
        )

    def warehouse_client(self, credential: Optional[Any] = None) -> SqlWarehouseClient:
        """A client of the warehouse, as ``credential`` or, by default, the workspace
        service principal where one is configured and else the process's Azure
        identity: the sync's, or the canonical job's own."""
        if credential is None:
            credential = workspace_credential(self.host, self.client_id, self.client_secret)
        return SqlWarehouseClient(self.host, self.warehouse_id, credential)


def reads_environment(environ: Mapping[str, str]) -> bool:
    """Whether this process takes its canonical settings from ``environ``.

    Any value but ``environment`` raises, so a mistyped marker never sends the
    job to API Management, which its identity cannot read.
    """
    marker = (environ.get(SETTINGS_SOURCE_VARIABLE) or "").strip().lower()
    if not marker:
        return False
    if marker != SETTINGS_FROM_ENVIRONMENT:
        raise ConfigurationError(
            f"{SETTINGS_SOURCE_VARIABLE} must be '{SETTINGS_FROM_ENVIRONMENT}' or unset."
        )
    return True
