"""A Databricks workspace on any cloud, through its REST API (ADR 0035).

The connector reads what shows how a workspace is laid out: its Unity Catalog
catalogs and their schemas, with the tables and views each schema holds counted
from the catalog's table summaries, and its SQL warehouses, clusters, jobs,
pipelines and model serving endpoints. Every listing is read to its last page.

A read is whole or the source fails for the run (ADR 0016): a request that fails,
answers anything but 200, returns a body that is not the expected JSON, or needs
more pages than its bound raises ``APIError``. A listing that holds nothing
answers without its key, and that is an empty listing.

The tree is the workspace, then its catalogs and one group for each kind of
resource it holds, then the schemas and the resources. What Databricks itself
provides is left out: system catalogs, each catalog's ``information_schema``, the
clusters a job or a pipeline starts for a run, and the foundation model endpoints.
A state that changes by the hour, such as whether a warehouse is running, is not
read: it would change the tree on every run and says nothing of the layout.
"""

import logging
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import requests

from ardoq_sync.config import Config
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.data_architecture.lineage import stamp_lineage
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.store.sql_warehouse import AZURE_DATABRICKS_SCOPE, validate_workspace_url
from ardoq_sync.utils.azure_auth import EntraTokenCache, TokenCredential
from ardoq_sync.utils.databricks_auth import (
    workspace_cloud,
    workspace_credential,
    workspace_host,
)
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_DATABRICKS, FF_FEATURE_DATA_ARCHITECTURE
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log

SOURCE_NAME = "Databricks"
HTTP_TIMEOUT = 60
# Bound every listing, and guard against a server that never says it is done.
MAX_PAGES = 1000
MAX_TAGS = 100

DEPTH_WORKSPACE = 0
DEPTH_GROUP = 1
DEPTH_RESOURCE = 2

WORKSPACE_TYPE = "DatabricksWorkspace"
CATALOG_TYPE = "DatabricksCatalog"
GROUP_TYPE = "DatabricksResourceGroup"
SCHEMA_TYPE = "DatabricksSchema"
WAREHOUSE_TYPE = "DatabricksSqlWarehouse"
CLUSTER_TYPE = "DatabricksCluster"
JOB_TYPE = "DatabricksJob"
PIPELINE_TYPE = "DatabricksPipeline"
ENDPOINT_TYPE = "DatabricksServingEndpoint"

# What Databricks provides in every workspace, not what a team built in it.
SYSTEM_CATALOG_TYPE = "SYSTEM_CATALOG"
INFORMATION_SCHEMA = "information_schema"
FOUNDATION_MODEL_ENDPOINT = "FOUNDATION_MODEL_API"
# A cluster a person or an API call created; a job's or a pipeline's own is not kept.
KEPT_CLUSTER_SOURCES = frozenset({"UI", "API"})
VIEW_TABLE_TYPES = frozenset({"VIEW", "MATERIALIZED_VIEW", "METRIC_VIEW"})


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _object(container: object, key: str) -> Dict[str, Any]:
    held: object = container.get(key) if is_json_object(container) else None
    return held if is_json_object(held) else {}


def _number(value: object) -> Optional[int]:
    return value if type(value) is int else None


def _tag_map(value: object) -> Dict[str, str]:
    """Tags as a name-to-value map, from a map or a list of key and value pairs."""
    pairs: List[Tuple[object, object]] = []
    if is_json_object(value):
        pairs = list(value.items())
    elif is_json_array(value):
        pairs = [(item.get("key"), item.get("value")) for item in value if is_json_object(item)]
    tags = {
        name.strip(): text.strip()
        for name, text in pairs
        if isinstance(name, str) and name.strip() and isinstance(text, str)
    }
    return dict(sorted(tags.items())[:MAX_TAGS])


def _stamp(extra: Dict[str, Any], owner: object, tags: Mapping[str, str]) -> Dict[str, Any]:
    """Adds the owner, where it is an address and not a group or an application
    ID, and the tags with the dog-tag they carry."""
    address = _text(owner)
    if "@" in address:
        extra["owner_email"] = address
    elif address:
        extra["owner_name"] = address
    if tags:
        extra["tags"] = dict(tags)
    stamp_dog_tag_fields(extra, tags)
    return {key: value for key, value in extra.items() if value not in ("", None)}


class DatabricksConnector(SourceConnector):
    """Connector for the layout of one Databricks workspace."""

    def __init__(
        self,
        session: requests.Session,
        workspace_url: str,
        credential: TokenCredential,
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name=SOURCE_NAME, flags=flags, session=session, settings=settings)
        self.base_url = validate_workspace_url(workspace_url, "DATABRICKS_SOURCE_HOST")
        self.host = workspace_host(self.base_url)
        self._tokens = EntraTokenCache(credential, AZURE_DATABRICKS_SCOPE, "Databricks")

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_DATABRICKS, default=False):
            return None
        if not active.databricks_ardoq_workspace_id:
            return None
        if not active.databricks_source_host:
            logging.getLogger(f"{__name__}.DatabricksConnector").warning(
                "DATABRICKS_SOURCE_HOST is not configured - skipping."
            )
            return None
        workspace_url = validate_workspace_url(
            active.databricks_source_host, "DATABRICKS_SOURCE_HOST"
        )
        credential = workspace_credential(
            workspace_url,
            active.databricks_source_client_id,
            active.databricks_source_client_secret,
        )
        http_session = session or create_session_with_retries()
        return cls(http_session, workspace_url, credential, flags=flags, settings=settings)

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.databricks_ardoq_workspace_id or ""

    def close(self) -> None:
        try:
            self._tokens.close()
        finally:
            super().close()

    # --- Reading -----------------------------------------------------------

    def _get(self, path: str, params: Mapping[str, Any], what: str) -> Dict[str, Any]:
        """The JSON object of a 200 answer; anything else fails the source."""
        try:
            response = self.session.get(
                f"{self.base_url}{path}",
                params=dict(params),
                headers={
                    "Authorization": f"Bearer {self._tokens.bearer_token()}",
                    "Accept": "application/json",
                },
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except requests.RequestException as e:
            self._log.error("Databricks %s failed: %s", what, sanitize_for_log(e))
            raise APIError(f"Databricks {what} failed: {sanitize_for_log(e)}") from e
        if response.status_code != 200:
            self._log.error("Databricks %s answered status %s.", what, response.status_code)
            raise APIError(f"Databricks {what} failed: status {response.status_code}.")
        try:
            payload: object = response.json()
        except ValueError as e:
            self._log.error("Databricks %s is not JSON: %s", what, sanitize_for_log(e))
            raise APIError(f"Databricks returned a malformed {what}.") from e
        if not is_json_object(payload):
            raise APIError(f"Databricks returned a malformed {what}.")
        return payload

    def _list(
        self, path: str, key: str, what: str, params: Optional[Mapping[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """Every row of a listing, following ``next_page_token`` to the last page. A
        page may hold no row and still name a next page."""
        rows: List[Dict[str, Any]] = []
        query: Dict[str, Any] = dict(params or {})
        for _ in range(MAX_PAGES):
            payload = self._get(path, query, what)
            page: object = payload.get(key, [])
            if not is_json_array(page) or not all(is_json_object(row) for row in page):
                raise APIError(f"Databricks returned a malformed {what}.")
            rows.extend(row for row in page if is_json_object(row))
            token = _text(payload.get("next_page_token"))
            if not token:
                return rows
            query["page_token"] = token
        raise APIError(f"Databricks {what} needs more than {MAX_PAGES} pages.")

    def read_catalogs(self) -> List[Dict[str, Any]]:
        rows = self._list(
            "/api/2.1/unity-catalog/catalogs", "catalogs", "catalog listing", {"max_results": 0}
        )
        return [row for row in rows if _text(row.get("catalog_type")) != SYSTEM_CATALOG_TYPE]

    def read_schemas(self, catalog: str) -> List[Dict[str, Any]]:
        rows = self._list(
            "/api/2.1/unity-catalog/schemas",
            "schemas",
            "schema listing",
            {"catalog_name": catalog, "max_results": 0},
        )
        return [row for row in rows if _text(row.get("name")) != INFORMATION_SCHEMA]

    def read_table_counts(self, catalog: str) -> Dict[str, Tuple[int, int]]:
        """For each schema of ``catalog``, how many tables and how many views it holds."""
        counts: Dict[str, List[int]] = {}
        for row in self._list(
            "/api/2.1/unity-catalog/table-summaries",
            "tables",
            "table summaries",
            {"catalog_name": catalog, "max_results": 0},
        ):
            parts = _text(row.get("full_name")).split(".")
            if len(parts) != 3:
                raise APIError("Databricks returned a table summary without a full name.")
            tally = counts.setdefault(parts[1], [0, 0])
            tally[1 if _text(row.get("table_type")) in VIEW_TABLE_TYPES else 0] += 1
        return {schema: (tally[0], tally[1]) for schema, tally in counts.items()}

    def read_table_names(self, catalog: str) -> List[str]:
        """The full name of every table and view of ``catalog``."""
        rows = self._list(
            "/api/2.1/unity-catalog/table-summaries",
            "tables",
            "table summaries",
            {"catalog_name": catalog, "max_results": 0},
        )
        return [_text(row.get("full_name")) for row in rows]

    def read_table_lineage(self, table: str) -> Dict[str, Any]:
        """The tables ``table`` was written from and those written from it."""
        return self._get(
            "/api/2.0/lineage-tracking/table-lineage",
            {"table_name": table, "include_entity_lineage": "false"},
            "table lineage",
        )

    def read_warehouses(self) -> List[Dict[str, Any]]:
        return self._list("/api/2.0/sql/warehouses", "warehouses", "warehouse listing")

    def read_clusters(self) -> List[Dict[str, Any]]:
        rows = self._list(
            "/api/2.1/clusters/list", "clusters", "cluster listing", {"page_size": 100}
        )
        return [row for row in rows if _text(row.get("cluster_source")) in KEPT_CLUSTER_SOURCES]

    def read_jobs(self) -> List[Dict[str, Any]]:
        return self._list("/api/2.2/jobs/list", "jobs", "job listing", {"limit": 100})

    def read_pipelines(self) -> List[Dict[str, Any]]:
        return self._list(
            "/api/2.0/pipelines", "statuses", "pipeline listing", {"max_results": 100}
        )

    def read_serving_endpoints(self) -> List[Dict[str, Any]]:
        rows = self._list("/api/2.0/serving-endpoints", "endpoints", "serving endpoint listing")
        return [row for row in rows if _text(row.get("endpoint_type")) != FOUNDATION_MODEL_ENDPOINT]

    def fetch_data(self) -> List[Dict[str, Any]]:
        """Databricks is synced as a model tree; the flat catalog path is unused."""
        return []

    # --- The tree ----------------------------------------------------------

    def _node(
        self,
        node_id: str,
        name: str,
        depth: int,
        resource_type: str,
        parent_id: Optional[str],
        extra: Dict[str, Any],
        description: str = "",
    ) -> ResourceNode:
        return ResourceNode(
            id=node_id,
            name=name,
            depth=depth,
            source=self.source_name,
            parent_id=parent_id,
            description=description,
            resource_type=resource_type,
            extra_fields=extra,
        )

    def _catalog_nodes(self, root: str) -> List[ResourceNode]:
        nodes: List[ResourceNode] = []
        seen: Dict[str, None] = {}
        for catalog in sorted(self.read_catalogs(), key=lambda row: _text(row.get("name"))):
            name = _text(catalog.get("name"))
            if not name:
                raise APIError("Databricks returned a catalog without a name.")
            if name in seen:
                continue
            seen[name] = None
            schemas = self._schema_rows(name)
            counts = self.read_table_counts(name)
            catalog_id = f"{root}-catalog-{name}"
            extra = _stamp(
                {
                    "catalog_type": _text(catalog.get("catalog_type")),
                    "isolation_mode": _text(catalog.get("isolation_mode")),
                    "schema_count": len(schemas),
                    "table_count": sum(counts.get(schema, (0, 0))[0] for schema in schemas),
                    "view_count": sum(counts.get(schema, (0, 0))[1] for schema in schemas),
                },
                catalog.get("owner"),
                _tag_map(catalog.get("properties")),
            )
            nodes.append(
                self._node(
                    catalog_id,
                    name,
                    DEPTH_GROUP,
                    CATALOG_TYPE,
                    root,
                    extra,
                    _text(catalog.get("comment")),
                )
            )
            for schema, row in schemas.items():
                tables, views = counts.get(schema, (0, 0))
                nodes.append(
                    self._node(
                        f"{root}-schema-{name}.{schema}",
                        f"{name}.{schema}",
                        DEPTH_RESOURCE,
                        SCHEMA_TYPE,
                        catalog_id,
                        _stamp(
                            {"catalog_name": name, "table_count": tables, "view_count": views},
                            row.get("owner"),
                            _tag_map(row.get("properties")),
                        ),
                        _text(row.get("comment")),
                    )
                )
        return nodes

    def _schema_rows(self, catalog: str) -> Dict[str, Dict[str, Any]]:
        rows: Dict[str, Dict[str, Any]] = {}
        for row in sorted(self.read_schemas(catalog), key=lambda item: _text(item.get("name"))):
            name = _text(row.get("name"))
            if not name:
                raise APIError("Databricks returned a schema without a name.")
            rows.setdefault(name, row)
        return rows

    def _group(
        self,
        root: str,
        slug: str,
        label: str,
        resource_type: str,
        rows: Iterable[Tuple[str, str, Dict[str, Any]]],
    ) -> List[ResourceNode]:
        """A group and its resources, in identifier order; no group for none."""
        group_id = f"{root}-group-{slug}"
        children: Dict[str, ResourceNode] = {}
        for identifier, name, extra in rows:
            if not identifier:
                raise APIError(f"Databricks returned one of its {label.lower()} without an ID.")
            children.setdefault(
                identifier,
                self._node(
                    f"{root}-{slug}-{identifier}",
                    name or identifier,
                    DEPTH_RESOURCE,
                    resource_type,
                    group_id,
                    extra,
                ),
            )
        if not children:
            return []
        group = self._node(
            group_id, label, DEPTH_GROUP, GROUP_TYPE, root, {"resource_count": len(children)}
        )
        return [group, *(children[identifier] for identifier in sorted(children))]

    def _warehouse_rows(self) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
        for row in self.read_warehouses():
            extra = {
                "warehouse_id": _text(row.get("id")),
                "cluster_size": _text(row.get("cluster_size")),
                "warehouse_type": _text(row.get("warehouse_type")),
                "serverless": row.get("enable_serverless_compute") is True,
                "min_num_clusters": _number(row.get("min_num_clusters")),
                "max_num_clusters": _number(row.get("max_num_clusters")),
                "auto_stop_minutes": _number(row.get("auto_stop_mins")),
            }
            tags = _tag_map(_object(row, "tags").get("custom_tags"))
            yield (
                _text(row.get("id")),
                _text(row.get("name")),
                _stamp(extra, row.get("creator_name"), tags),
            )

    def _cluster_rows(self) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
        for row in self.read_clusters():
            autoscale = _object(row, "autoscale")
            extra = {
                "cluster_id": _text(row.get("cluster_id")),
                "spark_version": _text(row.get("spark_version")),
                "node_type": _text(row.get("node_type_id")),
                "num_workers": _number(row.get("num_workers")),
                "min_workers": _number(autoscale.get("min_workers")),
                "max_workers": _number(autoscale.get("max_workers")),
                "data_security_mode": _text(row.get("data_security_mode")),
                "auto_termination_minutes": _number(row.get("autotermination_minutes")),
            }
            yield (
                _text(row.get("cluster_id")),
                _text(row.get("cluster_name")),
                _stamp(extra, row.get("creator_user_name"), _tag_map(row.get("custom_tags"))),
            )

    def _job_rows(self) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
        for row in self.read_jobs():
            identifier = _number(row.get("job_id"))
            job = _object(row, "settings")
            schedule = _object(job, "schedule")
            extra = {
                "job_id": identifier,
                "schedule": _text(schedule.get("quartz_cron_expression")),
                "schedule_timezone": _text(schedule.get("timezone_id")),
                "paused": _text(schedule.get("pause_status")) == "PAUSED" if schedule else None,
            }
            yield (
                "" if identifier is None else str(identifier),
                _text(job.get("name")),
                _stamp(extra, row.get("creator_user_name"), _tag_map(job.get("tags"))),
            )

    def _pipeline_rows(self) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
        for row in self.read_pipelines():
            extra = {"pipeline_id": _text(row.get("pipeline_id"))}
            yield (
                _text(row.get("pipeline_id")),
                _text(row.get("name")),
                _stamp(extra, row.get("creator_user_name"), {}),
            )

    def _endpoint_rows(self) -> Iterable[Tuple[str, str, Dict[str, Any]]]:
        for row in self.read_serving_endpoints():
            served: object = _object(row, "config").get("served_entities")
            entities = sorted(
                {
                    _text(item.get("entity_name"))
                    for item in (served if is_json_array(served) else [])
                    if is_json_object(item) and _text(item.get("entity_name"))
                }
            )
            extra = {
                "task": _text(row.get("task")),
                "endpoint_type": _text(row.get("endpoint_type")),
                "served_entities": entities or None,
            }
            yield (
                _text(row.get("name")),
                _text(row.get("name")),
                _stamp(extra, row.get("creator"), _tag_map(row.get("tags"))),
            )

    def fetch_resource_tree(self) -> List[ResourceNode]:
        root = f"databricks-{self.host}"
        nodes = [
            self._node(
                root,
                self.host,
                DEPTH_WORKSPACE,
                WORKSPACE_TYPE,
                None,
                {"url": self.base_url, "cloud": workspace_cloud(self.base_url)},
                "Databricks workspace",
            )
        ]
        nodes.extend(self._catalog_nodes(root))
        groups = (
            ("warehouse", "SQL warehouses", WAREHOUSE_TYPE, self._warehouse_rows()),
            ("cluster", "Clusters", CLUSTER_TYPE, self._cluster_rows()),
            ("job", "Jobs", JOB_TYPE, self._job_rows()),
            ("pipeline", "Pipelines", PIPELINE_TYPE, self._pipeline_rows()),
            ("endpoint", "Serving endpoints", ENDPOINT_TYPE, self._endpoint_rows()),
        )
        for slug, label, resource_type, rows in groups:
            nodes.extend(self._group(root, slug, label, resource_type, rows))
        self._add_lineage(nodes)
        self._log.info("Databricks: read %d nodes from %s.", len(nodes), self.host)
        return nodes

    def _add_lineage(self, nodes: Sequence[ResourceNode]) -> None:
        """Connects each schema to the schemas its tables feed (ADR 0051)."""
        if self._flags is None or not self._flags.is_enabled(
            FF_FEATURE_DATA_ARCHITECTURE, default=False
        ):
            return
        schemas = {node.name: node for node in nodes if node.resource_type == SCHEMA_TYPE}
        catalogs = [node.name for node in nodes if node.resource_type == CATALOG_TYPE]
        stamp_lineage(schemas, catalogs, self, self._log)
