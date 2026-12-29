import dataclasses
import hashlib
import logging
import re
import time
from typing import (
    Any,
    Collection,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    cast,
)
from urllib.parse import urljoin, urlsplit

import requests

from ardoq_sync.config import Config
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.field_model import WorkspaceFields, workspace_fields
from ardoq_sync.models import ResourceNode, qualify_duplicate_names
from ardoq_sync.security_findings.catalog import FINDING_TYPE, findings_owner
from ardoq_sync.setting_parsers import ReferenceType
from ardoq_sync.source_descriptors import apart_owner
from ardoq_sync.sync.batch_ops import (
    COLLECTIONS,
    QUICK_BATCH_SIZE,
    ReadRecord,
    WorkspaceReads,
    chunk_operations,
    component_depths,
    description_operations,
    link_operations,
    to_batch_request,
)
from ardoq_sync.sync.batch_ops import DEFAULT_BATCH_SIZE as DEFAULT_BATCH_SIZE
from ardoq_sync.sync.calm_identity import (
    Rename,
    node_unique_id,
    rename_in_place,
    renames_planned,
)
from ardoq_sync.sync.cut_name_rename import (
    BegunRenames,
    Remark,
    RenameJournal,
    begin_renames_in_place,
    carries_former_names,
    settle_renames_begun,
)
from ardoq_sync.sync.identity_rename import (
    carries_identities,
    plan_identity_renames,
    rename_identities_in_place,
)
from ardoq_sync.sync.link_authorship import StoodFor, linked_by_others, maker_of, sync_texts
from ardoq_sync.sync.link_sets import (
    CrossWorkspaceLink,
    LinkEnd,
    LinkReconciliation,
    LinkSet,
    LinkTarget,
    component_index,
    keep_unread,
    resolve_links,
)
from ardoq_sync.sync.mapper import ArdoqModelMapper
from ardoq_sync.sync.tree_references import TreeReferences, plan_unstated
from ardoq_sync.sync.unread_kinds import folded_kinds, kind_among, marked_description
from ardoq_sync.utils.exceptions import APIError, ConfigurationError
from ardoq_sync.utils.json_types import EMPTY_OBJECT, is_json_array, is_json_object
from ardoq_sync.utils.logging import AuditLogger
from ardoq_sync.utils.security import (
    create_session_with_retries,
    is_same_host,
    quote_path_segment,
    sanitize_for_log,
)

HTTP_TIMEOUT_SHORT = 10
HTTP_TIMEOUT_LONG = 30
# One request holding a whole restore, which Ardoq applies as a single transaction.
HTTP_TIMEOUT_ATOMIC = 300

PAGE_SIZE = 1000
# Hard stop for paginated reads, so a server that ignores `offset` cannot spin forever.
MAX_PAGES = 1000


# The provenance line the mapper writes on every model-tree component.
_PROVENANCE = re.compile(r"(?:^|\n)Source: ([^|\n]+?) \| Type:[ \t]*([^\n]*)")
# What an environment that holds pseudonyms (ADR 0061) adds to a component it
# serves under the name the model gives it: the name it is held under there.
# It is read by the run that compares, and never sent.
HELD_NAME = "heldName"


def owner_of(description: Any) -> Optional[str]:
    """The source a model-tree component was pushed by: its last provenance line.

    Knowledge-base components the IriusRisk library migration published before it
    had a source of its own carry the threat-model source with a library type; they
    are the library's, so the threat-model tree never counts them as its orphans.
    """
    lines = _PROVENANCE.findall(description) if isinstance(description, str) else []
    if not lines:
        return None
    source, resource_type = (part.strip() for part in lines[-1])
    return node_owner(source, resource_type)


def provenance_of(description: Any) -> Optional[Tuple[str, str]]:
    """(source, resource type) of a model-tree component's last provenance line;
    None for a component that has none."""
    lines = _PROVENANCE.findall(description) if isinstance(description, str) else []
    if not lines:
        return None
    source, resource_type = (part.strip() for part in lines[-1])
    return source, resource_type


def resource_type_of(description: Any) -> Optional[str]:
    """The resource type a model-tree component was pushed as: that of its last
    provenance line; None for a component that has none."""
    lines = _PROVENANCE.findall(description) if isinstance(description, str) else []
    return lines[-1][1].strip() if lines else None


def kept_targets(
    components: Sequence[Dict[str, Any]],
    kept_types: Mapping[str, Collection[str]],
    case_folded_owners: Collection[str] = (),
) -> Set[str]:
    """The ids of ``components`` an owner ``kept_types`` names pushed as one of
    the resource types it names for that owner: whatever the case of either
    for an owner ``case_folded_owners`` names, as named for any other."""
    kinds_of_owner = {
        owner: folded_kinds(kinds, owner in case_folded_owners)
        for owner, kinds in kept_types.items()
    }
    found: Set[str] = set()
    for component in components if kinds_of_owner else ():
        description = component.get("description")
        owner, kind = owner_of(description), resource_type_of(description)
        if not component.get("_id") or owner is None or kind is None:
            continue
        fold = owner in case_folded_owners
        if kind_among(kinds_of_owner.get(owner, {}), kind, fold) is not None:
            found.add(str(component["_id"]))
    return found


def node_owner(source: str, resource_type: Optional[str]) -> str:
    """The owner of what ``source`` pushes as ``resource_type`` (ADR 0048)."""
    # A type the source's description says it pushes for another owner.
    apart = apart_owner(source, resource_type)
    if apart is not None:
        return apart
    if resource_type == FINDING_TYPE:
        return findings_owner(source)
    return str(source)


def under_their_owners(nodes: Sequence[ResourceNode]) -> List[ResourceNode]:
    """``nodes``, each of a type its source pushes for another owner as a copy
    whose source is that owner. The rename of a name cut inside a word finds a
    component by the owner its description names (``cut_name_rename.py``)."""
    return [
        node
        if (owner := node_owner(node.source, node.resource_type)) == node.source
        else dataclasses.replace(node, source=owner)
        for node in nodes
    ]


# Why the platform deleted something, and whether an operator asked for it.
DELETION_REASONS = frozenset(
    {
        "sync",
        "orphan",
        "catalog_gc",
        "stale_link",
        "purge",
        "restore",
        "workspace_delete",
    }
)
TRIGGERS = frozenset({"automatic", "operator"})


class ArdoqTarget(Protocol):
    """
    What a push destination must offer. ArdoqMultiClient is not a subclass of
    ArdoqClient, so consumers that accept either are typed against this instead.
    """

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]: ...

    def push_model_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None: ...

    def delete_owned_components(
        self,
        workspace_id: str,
        names: Sequence[str],
        sources: Sequence[str],
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> Dict[str, List[str]]: ...

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
        journal: Optional[RenameJournal] = None,
    ) -> List[Rename]: ...

    def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None: ...

    def record_places(self) -> Sequence[str]: ...

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]: ...

    def stored_forms(
        self, names: Sequence[str], workspace_id: Optional[str] = None
    ) -> Mapping[str, Collection[str]]: ...

    def mark_unread_components(
        self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
    ) -> int: ...

    def reconcile_carried_orphans(
        self,
        workspace_id: str,
        keep_names: Collection[str],
        sources: Sequence[str],
        dependants: Sequence[str] = (),
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> None: ...


def _segment(value: object, what: str) -> str:
    """An ID as one path segment of an Ardoq URL. A workspace ID is configured and a
    model ID is one Ardoq returned; neither may add a segment or a query to the path."""
    return quote_path_segment(str(value), f"Ardoq {what}")


class ArdoqClient:
    """Client for the Ardoq Batch API, scoped to a single Ardoq environment."""

    def __init__(
        self,
        base_url_override: Optional[str] = None,
        token_override: Optional[str] = None,
        org_override: Optional[str] = None,
        session: Optional[requests.Session] = None,
        workspace_routes: Optional[Mapping[str, str]] = None,
        clear_unsourced_fields: bool = True,
        delete_stale_links: bool = True,
        settings: Optional[EngineSettings] = None,
        cache_reads: bool = False,
    ) -> None:
        """``workspace_routes`` maps a configured workspace ID to the ID this
        environment knows it by (``EngineSettings.workspace_routes``); without a base
        URL the client serves the highest-priority environment and takes its routes.
        ``clear_unsourced_fields`` empties the sync's own fields a source no longer
        supplies, where the workspace's fields are known (ADR 0024).
        ``delete_stale_links`` removes a link between trees that is no longer
        stated; without it such a link is kept (ADR 0088). ``settings`` are the
        run's; without them the client reads the ones in force."""
        self._log = logging.getLogger(f"{__name__}.ArdoqClient")
        self._audit = AuditLogger("ArdoqClient")
        self._settings = settings

        token: Optional[str]
        org_label: Optional[str]

        if base_url_override:
            self.base_url = base_url_override.rstrip("/")
            token = token_override or self.settings.ardoq_api_token
            org_label = org_override or self.settings.ardoq_org_label
        else:
            if not self.settings.ardoq_environments:
                raise ConfigurationError(
                    "No Ardoq environments configured - load the settings first."
                )
            highest_env_id = max(self.settings.ardoq_environments)
            env_config = self.settings.ardoq_environments[highest_env_id]
            self.base_url = str(env_config["url"] or "").rstrip("/")
            token = env_config["token"]
            org_label = env_config["org_label"]
            if workspace_routes is None:
                workspace_routes = self.settings.workspace_routes(highest_env_id)

        if not token:
            raise ConfigurationError("Missing Ardoq API token.")

        self._owns_session = session is None
        self.session = session or create_session_with_retries()
        self.headers: Dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        if org_label:
            self.headers["X-org"] = org_label
        self._org_label = org_label
        self._metamodel_cache: Dict[str, Dict[str, Any]] = {}
        self._fields_cache: Dict[str, Optional[WorkspaceFields]] = {}
        # Link reconciliation reads the same target workspaces again and again in a
        # run; those reads are kept until this client writes to the workspace.
        self._reads = WorkspaceReads()
        self._cache_reads = cache_reads
        self._clear_unsourced_fields = clear_unsourced_fields
        self._delete_stale_links = delete_stale_links
        self._workspace_routes: Dict[str, str] = dict(workspace_routes or {})
        self._configured_ids = {
            own: configured for configured, own in self._workspace_routes.items()
        }

    @property
    def settings(self) -> EngineSettings:
        """The settings this object was built with, or the ones in force when it
        was built with none."""
        return self._settings if self._settings is not None else Config.current()

    def close(self) -> None:
        """Releases the connections of the session this client created; a session it
        was given is the caller's to close."""
        if self._owns_session:
            self.session.close()

    def resolve_workspace(self, workspace_id: str) -> str:
        """The ID this environment knows ``workspace_id`` by: its per-environment
        override, or the ID itself. Config refuses an override that is another
        configured workspace's ID, so resolving an ID twice gives the same ID and every
        public method resolves what it is given."""
        return self._workspace_routes.get(workspace_id, workspace_id)

    def configured_workspace(self, workspace_id: str) -> str:
        """The configured ID of a workspace this environment knows as ``workspace_id``,
        or the ID itself: the inverse of ``resolve_workspace``, so a workspace listed
        from this environment is filed under the ID the rest of the sync uses."""
        return self._configured_ids.get(workspace_id, workspace_id)

    def _resolve_operations(self, operations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """``operations`` with each ``rootWorkspace`` resolved for this environment.

        Changed operations are copies: the environments push one list concurrently.
        """
        if not self._workspace_routes:
            return operations
        return [self._resolve_operation(operation) for operation in operations]

    def _resolve_operation(self, operation: Dict[str, Any]) -> Dict[str, Any]:
        resolved = operation
        data: object = operation.get("data")
        if is_json_object(data):
            workspace = data.get("rootWorkspace")
            if isinstance(workspace, str) and workspace in self._workspace_routes:
                resolved = {
                    **resolved,
                    "data": {**data, "rootWorkspace": self.resolve_workspace(workspace)},
                }
        match: object = operation.get("match")
        where: object = match.get("where") if is_json_object(match) else None
        if is_json_object(match) and is_json_object(where):
            workspace = where.get("rootWorkspace")
            if isinstance(workspace, str) and workspace in self._workspace_routes:
                resolved = {
                    **resolved,
                    "match": {
                        **match,
                        "where": {**where, "rootWorkspace": self.resolve_workspace(workspace)},
                    },
                }
        return resolved

    def fetch_metamodel(self, workspace_id: str) -> Dict[str, Any]:
        """Fetches the component/reference type metamodel for a workspace."""
        workspace_id = self.resolve_workspace(workspace_id)
        cached = self._metamodel_cache.get(workspace_id)
        if cached is not None:
            return cached

        try:
            ws_url = f"{self.base_url}/api/v2/workspaces/{_segment(workspace_id, 'workspace ID')}"
            resp = self.session.get(ws_url, headers=self.headers, timeout=HTTP_TIMEOUT_LONG)
            resp.raise_for_status()
            model_id = resp.json().get("componentModel")

            if not model_id:
                raise APIError(f"Workspace {workspace_id} has no componentModel.")

            # Older Ardoq instances expose /api/model instead of /api/v2/models.
            model_url = f"{self.base_url}/api/v2/models/{_segment(model_id, 'model ID')}"
            model_resp = self.session.get(
                model_url, headers=self.headers, timeout=HTTP_TIMEOUT_LONG
            )
            if model_resp.status_code == 404:
                model_url = f"{self.base_url}/api/model/{_segment(model_id, 'model ID')}"
                model_resp = self.session.get(
                    model_url, headers=self.headers, timeout=HTTP_TIMEOUT_LONG
                )
            model_resp.raise_for_status()

            metamodel = model_resp.json()
        except requests.RequestException as e:
            self._log.error(
                "Failed to fetch metamodel for workspace %s: %s",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(e),
            )
            raise APIError(f"Ardoq Metamodel Fetch Failed: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(
                f"Ardoq returned a malformed metamodel response: {sanitize_for_log(e)}"
            ) from e

        self._metamodel_cache[workspace_id] = metamodel
        self._log.info("Cached metamodel for workspace '%s'.", sanitize_for_log(workspace_id, 64))
        return cast(Dict[str, Any], metamodel)

    def fetch_workspace_fields(self, workspace_id: str) -> Optional[WorkspaceFields]:
        """The custom fields each component type of the workspace may carry, from
        its context, or None when they cannot be read: a failed request, an Ardoq
        without the context resource, or a response without the documented lists.
        A push then checks no field and holds back the default mappings."""
        workspace_id = self.resolve_workspace(workspace_id)
        if workspace_id in self._fields_cache:
            return self._fields_cache[workspace_id]
        url = f"{self.base_url}/api/v2/workspaces/{_segment(workspace_id, 'workspace ID')}/context"
        fields: Optional[WorkspaceFields] = None
        try:
            resp = self.session.get(url, headers=self.headers, timeout=HTTP_TIMEOUT_LONG)
            resp.raise_for_status()
            fields = workspace_fields(resp.json())
        except (requests.RequestException, ValueError) as e:
            self._log.warning(
                "Could not read the fields of workspace '%s'; its fields are not checked "
                "this run: %s",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(e),
            )
        else:
            if fields is None:
                self._log.warning(
                    "The context of workspace '%s' lists no fields; its fields are not "
                    "checked this run.",
                    sanitize_for_log(workspace_id, 64),
                )
        self._fields_cache[workspace_id] = fields
        return fields

    def push_batch(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str] = None,
        deletion_reason: str = "sync",
        trigger: str = "automatic",
        atomic: bool = False,
    ) -> None:
        """Pushes operations to the Ardoq batch endpoint as self-contained chunks.

        With ``atomic`` they go in one request, which Ardoq applies as a single
        transaction: all of them, or none. It is also the only way to send a create
        with what refers to it, because a create repeated in a later chunk, as the
        chunker repeats upserts, would make a second record.

        Every delete operation in a chunk that succeeds is audited once, naming this
        environment, the workspace, the item, ``deletion_reason`` and ``trigger``.
        """
        if not operations:
            return
        if deletion_reason not in DELETION_REASONS or trigger not in TRIGGERS:
            raise ValueError("Unknown deletion reason or trigger.")
        operations = self._resolve_operations(operations)
        if workspace_id:
            workspace_id = self.resolve_workspace(workspace_id)

        url = f"{self.base_url}/api/v2/batch"
        target = workspace_id or "default workspace"
        size = self.settings.ardoq_batch_size
        batches = [operations] if atomic else chunk_operations(operations, size)
        large = atomic or max(len(batch) for batch in batches) > QUICK_BATCH_SIZE
        timeout = HTTP_TIMEOUT_ATOMIC if large else HTTP_TIMEOUT_LONG
        # Whatever reached Ardoq, all of it or some, makes earlier reads stale.
        written = {workspace_id, *self._operation_workspaces(operations)}
        try:
            self._push_chunks(url, target, batches, timeout, workspace_id, deletion_reason, trigger)
        finally:
            only_references = all(op.get("type") == "reference" for op in operations)
            self._reads.forget(written, ("references",) if only_references else COLLECTIONS)

    @staticmethod
    def _operation_workspaces(operations: Sequence[Dict[str, Any]]) -> Set[Optional[str]]:
        found: Set[Optional[str]] = set()
        for op in operations:
            data = op.get("data")
            workspace = data.get("rootWorkspace") if is_json_object(data) else None
            if isinstance(workspace, str) and workspace:
                found.add(workspace)
        return found

    def _push_chunks(
        self,
        url: str,
        target: str,
        batches: List[List[Dict[str, Any]]],
        timeout: int,
        workspace_id: Optional[str],
        deletion_reason: str,
        trigger: str,
    ) -> None:
        total_batches = len(batches)
        for index, chunk in enumerate(batches, start=1):
            resp: Optional[requests.Response] = None
            try:
                self._log.info(
                    "Pushing batch %d/%d (%d ops) to Ardoq for %s...",
                    index,
                    total_batches,
                    len(chunk),
                    target,
                )
                resp = self.session.post(
                    url,
                    headers=self.headers,
                    json=to_batch_request(chunk),
                    timeout=timeout,
                )
                resp.raise_for_status()
            except requests.RequestException as e:
                status = resp.status_code if resp is not None else "N/A"
                self._log.error("Ardoq push failed (status %s): %s", status, sanitize_for_log(e))
                raise APIError(f"Ardoq Error: {sanitize_for_log(e)}") from e
            self._audit_deletions(chunk, workspace_id, deletion_reason, trigger)

            if index < total_batches:
                # A courtesy pause, ARDOQ_BATCH_DELAY_MS, to stay clear of rate limits.
                time.sleep(self.settings.ardoq_batch_delay_ms / 1000)

    @property
    def host(self) -> str:
        return (urlsplit(self.base_url).hostname or "").lower()

    @property
    def place(self) -> str:
        """What tells this environment from every other of a deployment, for
        what the sync state keeps of one: the host of its address, with the
        port and the path where the address has them, and a digest of its
        organisation's label where it has one. Never the label itself, a
        user or anything of the token. It is the host alone for an address
        with neither port nor path and no label."""
        parts = urlsplit(self.base_url)
        try:
            port = parts.port
        except ValueError:
            port = None
        place = self.host + (f":{port}" if port is not None else "") + parts.path.rstrip("/")
        if self._org_label:
            digest = hashlib.sha256(self._org_label.encode("utf-8")).hexdigest()[:12]
            place = f"{place}#{digest}"
        return place

    def _audit_deletions(
        self,
        operations: List[Dict[str, Any]],
        workspace_id: Optional[str],
        reason: str,
        trigger: str,
    ) -> None:
        for operation in operations:
            if operation.get("op") != "delete":
                continue
            where: Mapping[str, Any] = (operation.get("match") or EMPTY_OBJECT).get("where") or {}
            fields = {
                "environment": self.host,
                "workspace_id": workspace_id or "default",
                "item": where.get("_id") or where.get("name") or "unknown",
                "reason": reason,
                "trigger": trigger,
            }
            if operation.get("type") == "reference":
                self._audit.log("ardoq.reference.deleted", **fields)
            else:
                self._audit.log("ardoq.component.deleted", **fields)

    def push_model_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None:
        """Maps ``nodes`` against this environment's metamodel and pushes them. Nodes
        that share a name are renamed in place first (``qualify_duplicate_names``)."""
        qualify_duplicate_names(nodes)
        self.push_qualified_tree(nodes, workspace_id)

    def push_qualified_tree(self, nodes: List[ResourceNode], workspace_id: str) -> None:
        """``push_model_tree`` for nodes whose names are already their own. It reads
        ``nodes`` and never changes them, so several environments can push one list
        at once.

        The mapper is built per call: it holds one environment's metamodel, and the
        lower-priority environments push the same tree in parallel.
        """
        ops = self.tree_operations(nodes, workspace_id)
        if ops:
            self.push_batch(ops, workspace_id=workspace_id)

    def tree_operations(self, nodes: List[ResourceNode], workspace_id: str) -> List[Dict[str, Any]]:
        """The operations that push ``nodes`` to this environment's workspace,
        mapped against its metamodel and fields; none for no nodes."""
        if not nodes:
            return []
        workspace_id = self.resolve_workspace(workspace_id)
        active_mapper = ArdoqModelMapper(self.settings)

        try:
            active_mapper.set_metamodel(self.fetch_metamodel(workspace_id))
        except APIError as e:
            self._log.warning(
                "Could not perform pre-flight metamodel validation: %s",
                sanitize_for_log(e),
            )

        active_mapper.set_workspace_fields(
            self.fetch_workspace_fields(workspace_id), self._clear_unsourced_fields
        )

        ops = active_mapper.build_ops(nodes, workspace_id)
        self._log.info(
            "Pushing model tree - %d nodes, %d ops to workspace '%s'.",
            len(nodes),
            len(ops),
            sanitize_for_log(workspace_id, 64),
        )
        return ops

    def _fetch_paginated(
        self, endpoint: str, workspace_id: str, collection: str, scope: str = "rootWorkspace"
    ) -> List[Dict[str, Any]]:
        """Reads every page of a v2 collection endpoint, of the workspace that its
        filter ``scope`` names."""
        workspace_id = self.resolve_workspace(workspace_id)
        url = f"{self.base_url}/api/v2/{endpoint}"
        results: List[Dict[str, Any]] = []

        for page in range(MAX_PAGES):
            params: Dict[str, Any] = {
                scope: workspace_id,
                "limit": PAGE_SIZE,
                "offset": page * PAGE_SIZE,
            }
            resp: Optional[requests.Response] = None
            try:
                resp = self.session.get(
                    url, headers=self.headers, params=params, timeout=HTTP_TIMEOUT_LONG
                )
                resp.raise_for_status()
                data = resp.json()
            except requests.RequestException as e:
                status = resp.status_code if resp is not None else "N/A"
                self._log.error(
                    "Failed to fetch %s (status %s): %s",
                    collection,
                    status,
                    sanitize_for_log(e),
                )
                raise APIError(f"Ardoq {collection} fetch failed: {sanitize_for_log(e)}") from e
            except ValueError as e:
                raise APIError(
                    f"Ardoq returned a malformed {collection} response: {sanitize_for_log(e)}"
                ) from e

            items = self._extract_collection(data, collection)
            results.extend(items)
            if len(items) < PAGE_SIZE:
                break
        else:
            # The pages read are not the workspace: a diff against them would delete
            # the rest.
            self._log.error(
                "Reached the %d page limit fetching %s for workspace '%s'.",
                MAX_PAGES,
                collection,
                sanitize_for_log(workspace_id, 64),
            )
            raise APIError(
                f"Pagination limit ({MAX_PAGES} pages) reached fetching {collection} for "
                f"workspace '{sanitize_for_log(workspace_id, 64)}'; refusing to return a "
                "truncated workspace snapshot."
            )

        self._log.info(
            "Fetched %d existing %s from workspace '%s'.",
            len(results),
            collection,
            sanitize_for_log(workspace_id, 64),
        )
        return results

    @staticmethod
    def _extract_collection(data: Any, collection: str) -> List[Dict[str, Any]]:
        """Normalises the v2 ('values') and embedded HAL response shapes to a list."""
        if is_json_array(data):
            return cast(List[Dict[str, Any]], data)
        if not is_json_object(data):
            raise APIError(f"Unexpected Ardoq {collection} response shape: {type(data).__name__}")
        values = data.get("values")
        if is_json_array(values):
            return cast(List[Dict[str, Any]], values)
        embedded = data.get("_embedded")
        if is_json_object(embedded) and isinstance(embedded.get(collection), list):
            return cast(List[Dict[str, Any]], embedded[collection])
        return []

    def fetch_components(self, workspace_id: str) -> List[Dict[str, Any]]:
        if self._cache_reads:
            return self._cached_read("components", workspace_id)
        # The same read-only records as a kept read, so a caller that changes one
        # fails with or without the cache.
        return [
            ReadRecord(record)
            for record in self._fetch_paginated("components", workspace_id, "components")
        ]

    def rename_calm_components(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
        journal: Optional[RenameJournal] = None,
        remark: Optional[Remark] = None,
    ) -> List[Rename]:
        """Renames in place this environment's renamed CALM elements (calm_identity.py),
        the people whose name changed (identity_rename.py) and the components an
        earlier release named with a cut inside a word, or that a namesake's
        coming or going names otherwise (cut_name_rename.py);
        ``components`` are this environment's, when the caller has just read them.
        A person whose name was also cut inside a word is in two plans: the one
        by key renames the component, and the one by former name passes over
        what a plan by key renamed. ``journal`` is where the last of them writes
        down what it is about to do, and ``remark`` the description a component
        it renames takes with its name."""
        by_key = self.rename_elements_and_people(workspace_id, nodes, components)
        moved = {rename.component_id for rename in by_key}
        begun = self.begin_name_renames(workspace_id, nodes, components, journal, remark, moved)
        return [*by_key, *begun.send()]

    def rename_elements_and_people(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> List[Rename]:
        """The renames of ``rename_calm_components`` that no journal is kept
        of, each found by its key: renamed CALM elements and people whose name
        changed."""
        return [
            *rename_in_place(self, workspace_id, nodes, owner_of, components),
            *rename_identities_in_place(
                self, workspace_id, nodes, owner_of, components, resource_type_of
            ),
        ]

    def begin_name_renames(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]] = None,
        journal: Optional[RenameJournal] = None,
        remark: Optional[Remark] = None,
        moved: Optional[Collection[str]] = None,
    ) -> BegunRenames:
        """Plans the renames from a name cut inside a word, or that a
        namesake's coming or going changed, and writes them down in
        ``journal``; ``BegunRenames.send`` sends them. ``moved`` holds the
        ``_id`` of each component a plan by key renamed already; where the
        caller sends those renames after this plan is made, it gives none and
        they are worked out here, with nothing sent."""
        if moved is None:
            moved, components = self._renamed_by_key(workspace_id, nodes, components)
        return begin_renames_in_place(
            self,
            workspace_id,
            under_their_owners(nodes),
            owner_of,
            components,
            moved,
            journal,
            remark,
        )

    def _renamed_by_key(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        components: Optional[Sequence[Dict[str, Any]]],
    ) -> Tuple[Set[str], Optional[Sequence[Dict[str, Any]]]]:
        """The ``_id`` of each component ``rename_elements_and_people`` would
        rename, and the components read for it, or those given. Nothing is
        read where no plan by former name could meet one by key."""
        by_key = any(node_unique_id(node) for node in nodes) or carries_identities(nodes)
        if not by_key or not carries_former_names(nodes):
            return set(), components
        read = self.fetch_components(workspace_id) if components is None else components
        planned = [
            *renames_planned(self, workspace_id, nodes, owner_of, read),
            *plan_identity_renames(nodes, read, owner_of, resource_type_of),
        ]
        return {rename.component_id for rename in planned}, read

    def record_places(self) -> Sequence[str]:
        """The places a record of pushed names is kept for: this one."""
        return (self.place,)

    def settle_renames(self, workspace_id: str, journal: RenameJournal) -> None:
        """Says in ``journal`` what this environment holds of the renames a
        run that was stopped wrote down (``settle_renames_begun``)."""
        settle_renames_begun(self, workspace_id, owner_of, journal)

    def _cached_read(self, collection: str, workspace_id: str) -> List[Dict[str, Any]]:
        """``collection`` of the workspace for link reconciliation: read once per run
        and again only after this client wrote to the workspace (WorkspaceReads)."""
        workspace = self.resolve_workspace(workspace_id)
        return self._reads.read(
            collection, workspace, lambda: self._fetch_paginated(collection, workspace, collection)
        )

    def _workspace_mapper(self, workspace_id: str) -> ArdoqModelMapper:
        mapper = ArdoqModelMapper(self.settings)
        mapper.set_metamodel(self.fetch_metamodel(workspace_id))
        return mapper

    def reconcile_cross_workspace_links(
        self,
        links: List[CrossWorkspaceLink],
        source_workspace: str,
        target_workspace: str,
        reference_type: int,
        target_template: Optional[ResourceNode],
        description: str = "Implemented by repository",
        known_unresolved: Sequence[str] = (),
        target_owners: Optional[Sequence[str]] = None,
    ) -> LinkReconciliation:
        """
        Makes the references of ``reference_type`` from ``source_workspace`` to
        components of ``target_template``'s type in ``target_workspace`` (any type
        when ``target_template`` is None) equal ``links``, using this environment's
        own component ids.

        With ``target_owners`` only references to components those sources pushed are
        reconciled. ``links`` then speaks for those sources alone, so references to
        what another source pushed into the same workspace are neither stale nor
        touched.

        A link whose end matches no component, or more than one, is skipped and
        reported. Stale references are deleted only when every link resolved, so a
        metamodel or naming problem never removes links that are still declared.
        ``known_unresolved`` names declarations the caller could not even turn into
        links; they block deletion the same way.
        """
        link_set = LinkSet(
            links, reference_type, description, target_template, known_unresolved, target_owners
        )
        return self.reconcile_link_sets([link_set], source_workspace, target_workspace)[0]

    def reconcile_link_sets(
        self, sets: Sequence[LinkSet], source_workspace: str, target_workspace: str
    ) -> List[LinkReconciliation]:
        """``reconcile_cross_workspace_links`` for several reference types between the
        same two workspaces; each set's result is returned in its place."""
        return self.reconcile_link_targets(source_workspace, [(target_workspace, sets)])[0]

    def reconcile_link_targets(
        self, source_workspace: str, targets: Sequence[LinkTarget]
    ) -> List[List[LinkReconciliation]]:
        """Every link set ``source_workspace`` holds, to all of its target workspaces,
        in one pass: the source workspace is read and indexed once and every set's
        changes go in one batch, each set reconciled as on its own. A target that
        cannot be read is logged and left out, and its error is raised once the
        rest are written: the caller must not take the pass for a whole one."""
        source_workspace = self.resolve_workspace(source_workspace)
        source_mapper = self._workspace_mapper(source_workspace)
        source_index = component_index(self._cached_read("components", source_workspace))
        references: Dict[Any, List[Dict[str, Any]]] = {}
        for reference in self._cached_read("references", source_workspace):
            references.setdefault(reference.get("type"), []).append(reference)
        planned: List[Tuple[LinkSet, LinkReconciliation]] = []
        results: List[List[LinkReconciliation]] = []
        operations: List[Dict[str, Any]] = []
        unread: Optional[Exception] = None
        for workspace, sets in targets:
            found = [LinkReconciliation(unresolved=list(s.known_unresolved)) for s in sets]
            results.append(found)
            try:
                target_components = self._cached_read("components", workspace)
                target_mapper = self._workspace_mapper(workspace)
            except Exception as e:
                unread = e
                self._log.error(
                    "Cross-workspace links to '%s' were not reconciled: %s",
                    sanitize_for_log(workspace, 64),
                    sanitize_for_log(e),
                )
                continue
            target_index = component_index(target_components)
            target_meta: Dict[str, Tuple[str, Optional[str]]] = {
                str(c["_id"]): (str(c.get("typeId")), owner_of(c.get("description")))
                for c in target_components
                if c.get("_id")
            }
            for link_set, result in zip(sets, found, strict=True):
                desired = resolve_links(
                    link_set.links,
                    (source_mapper, source_index),
                    (target_mapper, target_index),
                    result.unresolved,
                )
                # Without a template every target component is managed: threat-engine
                # links reach many types, and their reference type is used for nothing else.
                template = link_set.target_template
                managed_type = target_mapper.type_id_for(template) if template is not None else None
                existing = self._managed_references(
                    references.get(link_set.reference_type, ()),
                    target_meta,
                    managed_type,
                    link_set.target_owners,
                )
                # What the set speaks for: another reference between the same two
                # components is never the one that goes.
                own = self._managed_references(
                    [
                        reference
                        for reference in references.get(link_set.reference_type, ())
                        if link_set.speaks_for(reference.get("description"))
                    ],
                    target_meta,
                    managed_type,
                    link_set.target_owners,
                )
                kept = kept_targets(
                    target_components, link_set.kept_target_types, link_set.case_folded_owners
                )
                stale = (
                    set[Tuple[str, str]]()
                    if result.unresolved or link_set.kept_records
                    else {pair for pair in set(own) - desired if pair[1] not in kept}
                )
                described: List[Tuple[str, str]] = []
                if link_set.unread is not None:
                    stale, spared, described = keep_unread(
                        own,
                        desired,
                        stale,
                        {
                            str(reference["_id"]): reference.get("description")
                            for reference in references.get(link_set.reference_type, ())
                            if reference.get("_id")
                        },
                        self._link_ends(target_components),
                        link_set.unread,
                    )
                    result.spared = len(spared)
                if stale and not self._delete_stale_links:
                    self._log.info(
                        "Cross-workspace links of type %s in '%s': %d no longer stated and "
                        "kept, for deletion is switched off (Runbook 17).",
                        link_set.reference_type,
                        sanitize_for_log(source_workspace, 64),
                        len(stale),
                    )
                    stale = set[Tuple[str, str]]()
                operations.extend(
                    link_operations(
                        sorted(desired - set(existing)),
                        [own[pair] for pair in sorted(stale)],
                        link_set.reference_type,
                        link_set.description,
                    )
                )
                operations.extend(description_operations(described))
                result.created = len(desired - set(existing))
                result.kept = len(desired & set(existing))
                result.deleted = len(stale)
                planned.append((link_set, result))

        self.push_batch(operations, workspace_id=source_workspace, deletion_reason="stale_link")
        for link_set, result in planned:
            self._log.info(
                "Cross-workspace links of type %s in '%s': %d created, %d kept, %d deleted, "
                "%d unresolved.",
                link_set.reference_type,
                sanitize_for_log(source_workspace, 64),
                result.created,
                result.kept,
                result.deleted,
                len(result.unresolved),
            )
            if result.unresolved:
                self._log.warning(
                    "Unresolved cross-workspace links (stale links were not deleted): %s",
                    [sanitize_for_log(u, 120) for u in result.unresolved[:10]],
                )
            if link_set.kept_records:
                self._log.info(
                    "Cross-workspace links of type %s in '%s': no stale link was deleted, for "
                    "%d record(s) are kept that their source did not give this run.",
                    link_set.reference_type,
                    sanitize_for_log(source_workspace, 64),
                    link_set.kept_records,
                )
            if result.spared:
                self._log.warning(
                    "Cross-workspace links of type %s in '%s': %d kept to components of a "
                    "kind their source could not list this run, and say so.",
                    link_set.reference_type,
                    sanitize_for_log(source_workspace, 64),
                    result.spared,
                )
                self._audit.log(
                    "cross_workspace_links.spared",
                    workspace_id=source_workspace,
                    reference_type=link_set.reference_type,
                    count=result.spared,
                )
            self._audit.log(
                "cross_workspace_links.reconciled",
                workspace_id=source_workspace,
                reference_type=link_set.reference_type,
                created=result.created,
                deleted=result.deleted,
                unresolved=len(result.unresolved),
            )
        if unread is not None:
            raise unread
        return results

    def reconcile_tree_references(
        self,
        workspace_id: str,
        nodes: Sequence[ResourceNode],
        source: str,
        reference_types: Sequence[ReferenceType],
        limit: int,
        day: str,
    ) -> TreeReferences:
        """Removes this environment's references of ``reference_types`` that the
        sync wrote between two components ``source`` owns and that ``nodes`` no
        longer states. ``nodes`` is the source's tree as it was just pushed, and
        the caller vouches that it was read whole: with no gap that could hide
        a reference of those types (``tree_references.plan_unstated`` says which
        are looked at, and which are left).

        A reference found unstated for the first time is made to say so, with
        ``day``, and stays; one that already says so is deleted, by ID and as
        ``stale_link``, at most ``limit`` in this call. One the sync did not
        write is left and counted."""
        workspace = self.resolve_workspace(workspace_id)
        own = [
            component
            for component in self._cached_read("components", workspace)
            if owner_of(component.get("description")) == source
        ]
        plan = plan_unstated(
            nodes,
            source,
            own,
            self._cached_read("references", workspace),
            self._workspace_mapper(workspace),
            reference_types,
            day,
            limit,
        )
        result = plan.result
        operations = description_operations(plan.mark)
        operations.extend(link_operations([], plan.delete, 0, ""))
        if operations:
            self.push_batch(operations, workspace_id=workspace, deletion_reason="stale_link")
        if operations or result.left or result.unresolved:
            self._log.info(
                "References between %s components of '%s' that its tree no longer states: "
                "%d deleted, %d first found unstated and kept, %d left for a later run, "
                "%d not written by the sync and left; %d node(s) unresolved.",
                sanitize_for_log(source, 64),
                sanitize_for_log(workspace, 64),
                result.deleted,
                result.marked,
                result.left,
                result.by_hand,
                result.unresolved,
            )
        if operations or result.left:
            self._audit.log(
                "tree_references.reconciled",
                workspace_id=workspace,
                source=source,
                deleted=result.deleted,
                marked=result.marked,
                left=result.left,
                by_hand=result.by_hand,
            )
        return result

    @staticmethod
    def _link_ends(components: Sequence[Dict[str, Any]]) -> Dict[str, LinkEnd]:
        """Each component's owner, resource type and name, by its ID."""
        ends: Dict[str, LinkEnd] = {}
        for component in components:
            if not component.get("_id"):
                continue
            description, name = component.get("description"), component.get("name")
            ends[str(component["_id"])] = (
                owner_of(description),
                resource_type_of(description),
                name if isinstance(name, str) else None,
            )
        return ends

    @staticmethod
    def _managed_references(
        references: Sequence[Dict[str, Any]],
        target_meta: Mapping[str, Tuple[str, Optional[str]]],
        managed_type: Optional[str],
        owners: Optional[Sequence[str]] = None,
    ) -> Dict[Tuple[str, str], str]:
        """Reference ID by ``(source id, target id)`` for those of ``references``, the
        source workspace's of one type, whose target is a managed component: of
        ``managed_type`` (any type when it is None) and pushed by one of ``owners``
        (any source when it is None)."""
        wanted_type = str(managed_type) if managed_type is not None else None
        owner_set = set(owners) if owners is not None else None
        managed_targets = {
            comp_id
            for comp_id, (type_id, owner) in target_meta.items()
            if (wanted_type is None or type_id == wanted_type)
            and (owner_set is None or owner in owner_set)
        }
        return {
            (str(reference.get("source")), str(reference.get("target"))): str(reference["_id"])
            for reference in references
            if str(reference.get("target")) in managed_targets and reference.get("_id")
        }

    def fetch_references(self, workspace_id: str) -> List[Dict[str, Any]]:
        return self._fetch_paginated("references", workspace_id, "references")

    @staticmethod
    def _children_first_ids(
        components: Sequence[Dict[str, Any]],
        selected_ids: Optional[Set[str]] = None,
    ) -> List[str]:
        """Returns component IDs sorted deepest-first so multi-chunk deletes remove
        children before their parents."""
        depths = component_depths(c for c in components if c.get("_id"))
        ids = [cid for cid in depths if selected_ids is None or cid in selected_ids]
        return sorted(ids, key=lambda cid: (-depths[cid], cid))

    def delete_owned_components(
        self,
        workspace_id: str,
        names: Sequence[str],
        sources: Sequence[str],
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> Dict[str, List[str]]:
        """Deletes, by ID, this environment's components named in ``names`` whose
        provenance line names one of ``sources``; nothing else is touched. Returns
        the names of which such a component is left, as one that holds a component
        this call leaves, each with this environment's host: each component is
        judged by itself, so of two that share a name the one that holds nothing
        that stays is deleted. One named in ``stood_for`` is left too while a
        reference the sync did not make reaches or leaves it, and while this
        environment lacks the component that stands for it."""
        wanted, owners = set(names), set(sources)
        components = self.fetch_components(workspace_id)
        matched_ids = {
            str(component["_id"])
            for component in components
            if component.get("_id")
            and component.get("name") in wanted
            and owner_of(component.get("description")) in owners
        }
        asked = set(matched_ids)
        guarded = [
            component
            for component in (components if stood_for else ())
            if str(component.get("_id")) in matched_ids and component["name"] in (stood_for or {})
        ]
        if guarded and stood_for:
            makers = {str(component["_id"]): maker_of(component) for component in guarded}
            matched_ids -= linked_by_others(
                makers, self._references_at(workspace_id), sync_texts(self.settings)
            )
            matched_ids -= self._without_home(guarded, stood_for)
        # A matched component that holds one this call leaves is left too, or the
        # delete would take that one with it. Deepest first, each component's own
        # answer is final before its parent's is settled: one pass, where settling
        # a level a pass read every component once for each level of the tree.
        depths = component_depths(c for c in components if c.get("_id"))
        parents = {str(c["_id"]): c.get("parent") for c in components if c.get("_id")}
        for component_id in sorted(depths, key=lambda cid: -depths[cid]):
            parent = parents.get(component_id)
            if component_id not in matched_ids and isinstance(parent, str):
                matched_ids.discard(parent)
        operations = [
            {
                "op": "delete",
                "type": "component",
                "match": {"type": "component", "where": {"_id": comp_id}},
            }
            # Children before their parents, so a delete split over chunks holds.
            for comp_id in sorted(matched_ids, key=lambda cid: (-depths.get(cid, 0), cid))
        ]
        if operations:
            self.push_batch(operations, workspace_id, deletion_reason="orphan")
        left = {
            str(component["name"])
            for component in components
            if component.get("_id") and str(component["_id"]) in asked - matched_ids
        }
        return {name: [self.host] for name in sorted(left)}

    def _without_home(
        self, guarded: Sequence[Dict[str, Any]], stood_for: Mapping[str, StoodFor]
    ) -> Set[str]:
        """The IDs of those ``guarded`` components whose home this environment lacks."""
        held: Dict[str, Set[Tuple[object, Optional[str]]]] = {}
        without: Set[str] = set()
        for component in guarded:
            home = stood_for[component["name"]].home
            if home is None:
                continue
            if home.names and home.workspace_id not in held:
                held[home.workspace_id] = {
                    (other.get("name"), owner_of(other.get("description")))
                    for other in self.fetch_components(home.workspace_id)
                }
            there = held.get(home.workspace_id, set[Tuple[object, Optional[str]]]())
            if not any((name, home.source) in there for name in home.names):
                without.add(str(component["_id"]))
        return without

    def _references_at(self, workspace_id: str) -> List[Dict[str, Any]]:
        """Every reference that leaves or reaches a component of the workspace. One
        inside it is read twice."""
        return [
            *self._fetch_paginated("references", workspace_id, "references"),
            *self._fetch_paginated("references", workspace_id, "references", "targetWorkspace"),
        ]

    def held_as_modelled(
        self, workspace_id: str, nodes: Sequence[ResourceNode]
    ) -> List[Dict[str, Any]]:
        """What a run compares its model with. One environment that holds the
        names themselves holds each component under the name ``nodes`` give
        it, so this is what it holds."""
        return self.fetch_components(workspace_id)

    def stored_forms(
        self, names: Sequence[str], workspace_id: Optional[str] = None
    ) -> Dict[str, Set[str]]:
        """By each of ``names``, every name this environment may hold it under:
        itself, as it holds no pseudonym."""
        return {name: {name} for name in names}

    def reconcile_carried_orphans(
        self,
        workspace_id: str,
        keep_names: Collection[str],
        sources: Sequence[str],
        dependants: Sequence[str] = (),
        stood_for: Optional[Mapping[str, StoodFor]] = None,
    ) -> None:
        """One environment has no other that missed a delete: nothing to do."""

    def mark_unread_components(
        self, workspace_id: str, names: Sequence[str], source: str, lines: Mapping[str, str]
    ) -> int:
        """Has each of this environment's components named in ``names`` that
        ``source`` owns, of a resource type ``lines`` has a line for, say that line
        in its description (sync/unread_kinds.py): its kind was not read, and it
        must not pass for current. Updated by ID, the description alone; one that
        says it already is left. Returns how many were changed."""
        wanted = set(names)
        operations: List[Dict[str, Any]] = []
        for component in self.fetch_components(workspace_id):
            description = component.get("description")
            if not component.get("_id") or component.get("name") not in wanted:
                continue
            if owner_of(description) != source:
                continue
            line = lines.get(resource_type_of(description) or "")
            if not line:
                continue
            marked = marked_description(description, line)
            if marked != description:
                operations.append(
                    {
                        "op": "update",
                        "type": "component",
                        "match": {"type": "component", "where": {"_id": str(component["_id"])}},
                        "data": {"description": marked},
                    }
                )
        if operations:
            self.push_batch(operations, workspace_id)
        return len(operations)

    def fetch_workspaces(self) -> List[Dict[str, Any]]:
        """Every workspace. A page that names a next page in ``_links.next.href`` is
        followed on this host only, up to MAX_PAGES pages; more raises rather than
        return some of the workspaces, as a backup or a migration would miss the rest."""
        url = f"{self.base_url}/api/v2/workspaces"
        workspaces: List[Dict[str, Any]] = []
        for _ in range(MAX_PAGES):
            data = self._get_workspace_page(url)
            workspaces.extend(self._extract_collection(data, "workspaces"))
            next_url = self._next_page_url(data)
            if next_url is None:
                break
            if not is_same_host(self.base_url, next_url):
                self._log.error("Refusing to follow workspace pagination to another host.")
                raise APIError("Ardoq workspace pagination links to another host.")
            url = next_url
        else:
            self._log.error("Reached the %d page limit listing workspaces.", MAX_PAGES)
            raise APIError(f"Pagination limit ({MAX_PAGES} pages) reached listing workspaces.")
        self._log.info("Fetched %d workspaces.", len(workspaces))
        return workspaces

    def _get_workspace_page(self, url: str) -> Any:
        resp: Optional[requests.Response] = None
        try:
            resp = self.session.get(url, headers=self.headers, timeout=HTTP_TIMEOUT_LONG)
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as e:
            status = resp.status_code if resp is not None else "N/A"
            self._log.error(
                "Failed to fetch workspaces (status %s): %s",
                status,
                sanitize_for_log(e),
            )
            raise APIError(f"Ardoq workspace fetch failed: {sanitize_for_log(e)}") from e
        except ValueError as e:
            raise APIError(
                f"Ardoq returned a malformed workspace response: {sanitize_for_log(e)}"
            ) from e

    def _next_page_url(self, data: Any) -> Optional[str]:
        """The next page a v2 list names, resolved against this host, or None."""
        links: object = data.get("_links") if is_json_object(data) else None
        link: object = links.get("next") if is_json_object(links) else None
        href: object = link.get("href") if is_json_object(link) else link
        if not isinstance(href, str) or not href:
            return None
        return urljoin(f"{self.base_url}/", href)

    def delete_workspace(self, workspace_id: str) -> None:
        """Deletes an entire workspace, including its metamodel."""
        workspace_id = self.resolve_workspace(workspace_id)
        self._reads.forget([workspace_id])
        url = f"{self.base_url}/api/v2/workspaces/{_segment(workspace_id, 'workspace ID')}"
        try:
            resp = self.session.delete(url, headers=self.headers, timeout=HTTP_TIMEOUT_SHORT)
            if resp.status_code not in (200, 202, 204):
                self._log.error(
                    "Failed to delete workspace %s (status %s).",
                    sanitize_for_log(workspace_id, 64),
                    resp.status_code,
                )
                raise APIError(f"Workspace delete failed with status {resp.status_code}.")
        except requests.RequestException as e:
            self._log.error(
                "Network error while deleting workspace %s: %s",
                sanitize_for_log(workspace_id, 64),
                sanitize_for_log(e),
            )
            raise APIError(f"Network error: {sanitize_for_log(e)}") from e

        self._log.info("Workspace '%s' deleted successfully.", sanitize_for_log(workspace_id, 64))
        self._audit.log(
            "ardoq.workspace.deleted",
            environment=self.host,
            workspace_id=workspace_id,
            reason="workspace_delete",
            trigger="operator",
        )

    def purge_workspace(self, workspace_id: str) -> None:
        """Deletes all components in a workspace, preserving the workspace and metamodel."""
        workspace_id = self.resolve_workspace(workspace_id)
        self._log.info(
            "Purging workspace '%s' (fetching components to delete)...",
            sanitize_for_log(workspace_id, 64),
        )
        components = self.fetch_components(workspace_id)

        delete_ops = [
            {
                "op": "delete",
                "type": "component",
                "match": {"type": "component", "where": {"_id": comp_id}},
            }
            for comp_id in self._children_first_ids(components)
        ]

        if not delete_ops:
            self._log.info(
                "Workspace '%s' has no deletable components.", sanitize_for_log(workspace_id, 64)
            )
            return

        self._log.info("Sending %d delete operations to purge workspace...", len(delete_ops))
        self.push_batch(
            delete_ops, workspace_id=workspace_id, deletion_reason="purge", trigger="operator"
        )
