"""API settings, read from environment variables injected by the hosting platform."""

import os
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional, Tuple
from urllib.parse import urlsplit

from ardoq_sync.api.core.lakebase import LakebaseTarget
from ardoq_sync.publish_target import (
    API_PUBLISH_TARGET_SETTING,
    TARGET_ARDOQ,
    parse_publish_target,
)
from ardoq_sync.store.databricks_jobs import MAX_JOB_ID
from ardoq_sync.store.sql_warehouse import (
    validate_schema_name,
    validate_warehouse_id,
    validate_workspace_url,
)
from ardoq_sync.utils.databricks_auth import is_azure_workspace
from ardoq_sync.utils.exceptions import ConfigurationError
from ardoq_sync.utils.security import validate_url

API_VERSION = "v1"
MIN_CURSOR_SECRET_BYTES = 32
MAX_WORKSPACES = 100
# "password": any credentials are in ARDOQ_API_REDIS_URL. "entra": the API's
# Entra ID identity authenticates, as Azure Managed Redis expects.
REDIS_AUTH_MODES = ("password", "entra")
# Set together: the Databricks host turns production mode on and the rest are then required.
PRODUCTION_KEYS = (
    "ARDOQ_API_SYNC_JOB_ID",
    "ARDOQ_API_SQL_WAREHOUSE_ID",
    "ARDOQ_API_UNITY_CATALOG_SCHEMA",
)
# Where the API and the MCP server read from (ADR 0057). "warehouse": the SQL
# warehouse, the default. "lakebase": the copy of the same views in Lakebase
# Postgres, with the warehouse behind it whenever the copy cannot be served.
SERVING_STORE_WAREHOUSE = "warehouse"
SERVING_STORE_LAKEBASE = "lakebase"
SERVING_STORES = (SERVING_STORE_WAREHOUSE, SERVING_STORE_LAKEBASE)
LAKEBASE_KEYS = (
    "ARDOQ_API_LAKEBASE_HOST",
    "ARDOQ_API_LAKEBASE_ENDPOINT",
    "ARDOQ_API_LAKEBASE_ROLE",
    "ARDOQ_API_LAKEBASE_SCHEMA",
)
DEFAULT_LAKEBASE_DATABASE = "databricks_postgres"
# How old the copy may be and still be served: 26 hours, so three of the
# six-hourly scheduled refreshes in a row can be missed.
DEFAULT_LAKEBASE_MAX_AGE_SECONDS = 93_600
_WORKSPACE_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
# catalog.schema of the canonical Gold layer: its schema may start with digits, as
# 04_gold_architecture does (ardoq_sync.canonical.layout).
_GOLD_SCHEMA = re.compile(r"^[a-z_][a-z0-9_]{0,254}\.(?![0-9]+$)[a-z0-9_]{1,255}$")


def validate_gold_schema(name: str) -> str:
    """Returns a lowercase ``<catalog>.<schema>`` canonical Gold schema, or raises."""
    if not _GOLD_SCHEMA.fullmatch(name):
        raise ConfigurationError(
            "ARDOQ_API_CANONICAL_GOLD_SCHEMA must be <catalog>.<schema> in lowercase."
        )
    return name


def _int(env: Mapping[str, str], key: str, default: int, low: int, high: int) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as e:
        raise ConfigurationError(f"{key} must be an integer.") from e
    if not low <= value <= high:
        raise ConfigurationError(f"{key} must be between {low} and {high}.")
    return value


@dataclass(frozen=True)
class LakebaseServing:
    """The Lakebase copy the API reads when ``ARDOQ_API_SERVING_STORE=lakebase``:
    where it is, and how old it may be. Holds no credential: the API signs in
    with the Databricks identity it already has."""

    target: LakebaseTarget
    max_age_seconds: int = DEFAULT_LAKEBASE_MAX_AGE_SECONDS


def lakebase_serving_from_env(env: Mapping[str, str]) -> Optional[LakebaseServing]:
    """The Lakebase settings of ``env``, or None when the warehouse serves, which
    it does unless ``ARDOQ_API_SERVING_STORE`` says ``lakebase``. A setting that
    is missing or refused raises ConfigurationError."""
    store = (env.get("ARDOQ_API_SERVING_STORE") or "").strip().lower() or SERVING_STORE_WAREHOUSE
    if store not in SERVING_STORES:
        raise ConfigurationError(
            f"ARDOQ_API_SERVING_STORE must be one of {', '.join(SERVING_STORES)}."
        )
    if store == SERVING_STORE_WAREHOUSE:
        return None
    missing = [key for key in LAKEBASE_KEYS if not (env.get(key) or "").strip()]
    if missing:
        raise ConfigurationError(f"ARDOQ_API_SERVING_STORE=lakebase needs: {', '.join(missing)}")
    if env.get("ARDOQ_API_LAKEBASE_PASSWORD") or env.get("PGPASSWORD"):
        # The copy is read with a credential minted each hour; a stored password
        # would be a second, standing way in.
        raise ConfigurationError(
            "The Lakebase path takes no stored password: unset "
            "ARDOQ_API_LAKEBASE_PASSWORD and PGPASSWORD."
        )
    target = LakebaseTarget(
        host=env["ARDOQ_API_LAKEBASE_HOST"].strip(),
        endpoint=env["ARDOQ_API_LAKEBASE_ENDPOINT"].strip(),
        database=(env.get("ARDOQ_API_LAKEBASE_DATABASE") or DEFAULT_LAKEBASE_DATABASE).strip(),
        role=env["ARDOQ_API_LAKEBASE_ROLE"].strip(),
        synced_schema=env["ARDOQ_API_LAKEBASE_SCHEMA"].strip(),
    )
    return LakebaseServing(
        target,
        _int(
            env,
            "ARDOQ_API_LAKEBASE_MAX_AGE_SECONDS",
            DEFAULT_LAKEBASE_MAX_AGE_SECONDS,
            60,
            2_592_000,
        ),
    )


def _workspace_ids(env: Mapping[str, str], key: str) -> Tuple[str, ...]:
    ids = tuple(part.strip() for part in env.get(key, "").split(",") if part.strip())
    if len(ids) > MAX_WORKSPACES or not all(_WORKSPACE_ID.fullmatch(i) for i in ids):
        raise ConfigurationError(
            f"{key} must list at most {MAX_WORKSPACES} workspace IDs "
            "(letters, digits, '-' and '_')."
        )
    return ids


@dataclass(frozen=True)
class ApiSettings:
    jwt_issuer: str
    jwt_audience: str
    jwks_url: str
    cursor_secret: bytes = field(repr=False)
    redis_url: Optional[str] = field(default=None, repr=False)
    redis_auth: str = "password"
    idempotency_ttl_seconds: int = 86_400
    idempotency_lock_seconds: int = 60
    rate_limit_per_minute: int = 600
    enforce_rate_limit: bool = True
    max_body_bytes: int = 1_048_576
    expose_docs: bool = False
    # Serves the read-only MCP endpoint, POST /api/v1/mcp (ADR 0028). Off by default.
    expose_mcp: bool = False
    host: str = "127.0.0.1"
    port: int = 8080
    trusted_proxies: str = "127.0.0.1"
    databricks_host: Optional[str] = None
    # A workspace service principal's OAuth client, for a workspace outside Azure;
    # unset, an Azure workspace takes the pod's own identity (ADR 0035).
    databricks_client_id: Optional[str] = None
    databricks_client_secret: Optional[str] = field(default=None, repr=False)
    sync_job_id: Optional[int] = None
    sql_warehouse_id: Optional[str] = None
    unity_catalog_schema: Optional[str] = None
    # The canonical model's Gold schema, as catalog.schema; optional (ADR 0023).
    canonical_gold_schema: Optional[str] = None
    workspace_ids: Tuple[str, ...] = ()
    purgeable_workspace_ids: Tuple[str, ...] = ()
    job_poll_seconds: int = 15
    # How long the views are given to answer one review pack (ADR 0078).
    review_pack_seconds: int = 60
    # Development only: serve seeded data and stand-in jobs. Never with production.
    dev_seeded: bool = False
    # Reads come from the Lakebase copy when set; from the SQL warehouse when
    # None, which is the default (ADR 0057).
    lakebase: Optional[LakebaseServing] = None
    # Where the deployment publishes its model: "ardoq", or "none" for one that
    # has no Ardoq environment, which refuses what is done in Ardoq (ADR 0072).
    publish_target: str = TARGET_ARDOQ

    @property
    def production(self) -> bool:
        """True when jobs run in Databricks and reads come from Unity Catalog."""
        return self.databricks_host is not None

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "ApiSettings":
        source = env if env is not None else os.environ
        missing = [
            key
            for key in (
                "ARDOQ_API_JWT_ISSUER",
                "ARDOQ_API_JWT_AUDIENCE",
                "ARDOQ_API_JWKS_URL",
                "ARDOQ_API_CURSOR_SECRET",
            )
            if not source.get(key)
        ]
        if missing:
            raise ConfigurationError(f"Missing API configuration: {', '.join(missing)}")

        jwks_url = validate_url(source["ARDOQ_API_JWKS_URL"], "ARDOQ_API_JWKS_URL")
        cursor_secret = source["ARDOQ_API_CURSOR_SECRET"].encode("utf-8")
        if len(cursor_secret) < MIN_CURSOR_SECRET_BYTES:
            raise ConfigurationError(
                f"ARDOQ_API_CURSOR_SECRET must be at least {MIN_CURSOR_SECRET_BYTES} bytes."
            )
        redis_url = source.get("ARDOQ_API_REDIS_URL") or None
        if redis_url and not redis_url.startswith("rediss://"):
            raise ConfigurationError("ARDOQ_API_REDIS_URL must use TLS (rediss://).")
        redis_auth = (source.get("ARDOQ_API_REDIS_AUTH") or "password").strip().lower()
        if redis_auth not in REDIS_AUTH_MODES:
            raise ConfigurationError(
                f"ARDOQ_API_REDIS_AUTH must be one of {', '.join(REDIS_AUTH_MODES)}."
            )
        if redis_auth == "entra" and redis_url and urlsplit(redis_url).password:
            raise ConfigurationError(
                "ARDOQ_API_REDIS_URL must not carry a password with ARDOQ_API_REDIS_AUTH=entra."
            )
        if redis_auth == "password" and redis_url and not urlsplit(redis_url).password:
            raise ConfigurationError(
                "ARDOQ_API_REDIS_URL must carry a password with ARDOQ_API_REDIS_AUTH=password."
            )
        if redis_url and (urlsplit(redis_url).query or "?" in redis_url):
            # A query sets client options, such as one that stops the certificate check.
            raise ConfigurationError("ARDOQ_API_REDIS_URL must not carry a query string.")

        databricks_host = None
        client_id = (source.get("ARDOQ_API_DATABRICKS_CLIENT_ID") or "").strip() or None
        client_secret = source.get("ARDOQ_API_DATABRICKS_CLIENT_SECRET") or None
        sync_job_id = None
        warehouse_id = None
        schema = None
        gold_schema = None
        if source.get("ARDOQ_API_DATABRICKS_HOST"):
            missing_production = [key for key in PRODUCTION_KEYS if not source.get(key)]
            if not redis_url:
                missing_production.append("ARDOQ_API_REDIS_URL")
            if missing_production:
                raise ConfigurationError(f"Production mode needs: {', '.join(missing_production)}")
            databricks_host = validate_workspace_url(
                source["ARDOQ_API_DATABRICKS_HOST"], "ARDOQ_API_DATABRICKS_HOST"
            )
            sync_job_id = _int(source, "ARDOQ_API_SYNC_JOB_ID", 0, 1, MAX_JOB_ID)
            warehouse_id = validate_warehouse_id(
                source["ARDOQ_API_SQL_WAREHOUSE_ID"], "ARDOQ_API_SQL_WAREHOUSE_ID"
            )
            schema = validate_schema_name(
                source["ARDOQ_API_UNITY_CATALOG_SCHEMA"], "ARDOQ_API_UNITY_CATALOG_SCHEMA"
            )
            if source.get("ARDOQ_API_CANONICAL_GOLD_SCHEMA"):
                gold_schema = validate_gold_schema(source["ARDOQ_API_CANONICAL_GOLD_SCHEMA"])
            if bool(client_id) != bool(client_secret):
                raise ConfigurationError(
                    "ARDOQ_API_DATABRICKS_CLIENT_ID and ARDOQ_API_DATABRICKS_CLIENT_SECRET "
                    "are set together or not at all."
                )
            if not client_id and not is_azure_workspace(databricks_host):
                raise ConfigurationError(
                    "A Databricks workspace outside Azure needs "
                    "ARDOQ_API_DATABRICKS_CLIENT_ID and ARDOQ_API_DATABRICKS_CLIENT_SECRET."
                )
        else:
            stray = [key for key in PRODUCTION_KEYS if source.get(key)]
            if stray:
                raise ConfigurationError(
                    f"{', '.join(stray)} need ARDOQ_API_DATABRICKS_HOST; set all or none."
                )
        lakebase = lakebase_serving_from_env(source)
        if lakebase is not None and not databricks_host:
            raise ConfigurationError(
                "ARDOQ_API_SERVING_STORE=lakebase needs ARDOQ_API_DATABRICKS_HOST: the copy "
                "is read with the API's Databricks identity."
            )
        dev_seeded = source.get("ARDOQ_API_DEV_SEEDED", "false").strip().lower() == "true"
        if dev_seeded and databricks_host:
            raise ConfigurationError(
                "ARDOQ_API_DEV_SEEDED serves seeded data; it cannot be set with "
                "ARDOQ_API_DATABRICKS_HOST."
            )

        publish_target = parse_publish_target(
            source.get(API_PUBLISH_TARGET_SETTING), API_PUBLISH_TARGET_SETTING
        )

        return cls(
            publish_target=publish_target,
            jwt_issuer=source["ARDOQ_API_JWT_ISSUER"],
            jwt_audience=source["ARDOQ_API_JWT_AUDIENCE"],
            jwks_url=jwks_url,
            cursor_secret=cursor_secret,
            redis_url=redis_url,
            redis_auth=redis_auth,
            idempotency_ttl_seconds=_int(
                source, "ARDOQ_API_IDEMPOTENCY_TTL_SECONDS", 86_400, 3_600, 604_800
            ),
            idempotency_lock_seconds=_int(
                source, "ARDOQ_API_IDEMPOTENCY_LOCK_SECONDS", 60, 5, 3_600
            ),
            rate_limit_per_minute=_int(source, "ARDOQ_API_RATE_LIMIT_PER_MINUTE", 600, 1, 100_000),
            enforce_rate_limit=source.get("ARDOQ_API_ENFORCE_RATE_LIMIT", "true").lower()
            != "false",
            max_body_bytes=_int(source, "ARDOQ_API_MAX_BODY_BYTES", 1_048_576, 1_024, 10_485_760),
            expose_docs=source.get("ARDOQ_API_EXPOSE_DOCS", "false").lower() == "true",
            expose_mcp=source.get("ARDOQ_API_EXPOSE_MCP", "false").strip().lower() == "true",
            # Loopback by default; containers set ARDOQ_API_HOST explicitly.
            host=source.get("ARDOQ_API_HOST") or "127.0.0.1",
            port=_int(source, "ARDOQ_API_PORT", 8080, 1, 65_535),
            # X-Forwarded-* is trusted only from these addresses (the gateway).
            trusted_proxies=source.get("ARDOQ_API_TRUSTED_PROXIES") or "127.0.0.1",
            databricks_host=databricks_host,
            databricks_client_id=client_id if databricks_host else None,
            databricks_client_secret=client_secret if databricks_host else None,
            sync_job_id=sync_job_id,
            sql_warehouse_id=warehouse_id,
            unity_catalog_schema=schema,
            canonical_gold_schema=gold_schema,
            workspace_ids=_workspace_ids(source, "ARDOQ_API_WORKSPACE_IDS"),
            purgeable_workspace_ids=_workspace_ids(source, "ARDOQ_API_PURGEABLE_WORKSPACE_IDS"),
            job_poll_seconds=_int(source, "ARDOQ_API_JOB_POLL_SECONDS", 15, 5, 300),
            review_pack_seconds=_int(source, "ARDOQ_API_REVIEW_PACK_SECONDS", 60, 5, 300),
            dev_seeded=dev_seeded,
            lakebase=lakebase,
        )
