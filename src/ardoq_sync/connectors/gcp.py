import hashlib
import json
import logging
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.product_capabilities import CapabilityLibrary, stated_capabilities
from ardoq_sync.architecture.resiliency_evidence import RESILIENCY_SOURCE_FIELDS, select_fields
from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    active_placement,
    cloud_network,
    cloud_network_gcp,
    gcp_identity_facts,
    gcp_tags,
    network_exposure,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.estate_reads import CapabilityReads, CloudEstateReads
from ardoq_sync.connectors.gcp_connections import (
    INSTANCE_TYPE,
    GcpConnectionReader,
    instance_path,
    interfaces_of,
)
from ardoq_sync.connectors.managed_clusters import (
    CONTROL_PLANE_FIELD,
    GCP_CLUSTER_TYPE,
    gcp_control_plane,
    links_on,
)
from ardoq_sync.connectors.network_exposure_sources import GCP_FIELDS, gcp_key, gcp_leaves
from ardoq_sync.data_flows.log_names import PROJECT_ID
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD, stated_hosts, states_hosts
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import readers as findings_readers
from ardoq_sync.security_findings.attach import FindingsReader, findings_on, with_findings
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_GCP,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS,
    FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object, is_mapping, is_sequence
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import sanitize_for_log

asset_v1 = optional("google.cloud.asset_v1")
gcp_service_account = optional("google.oauth2.service_account")
field_mask_pb2 = optional("google.protobuf.field_mask_pb2")

# Cloud Asset Inventory's largest search page.
ASSET_PAGE_SIZE = 500
# For each page request of a search.
SEARCH_TIMEOUT_SECONDS = 60.0
# The default fields plus versioned_resources, which Cloud Asset returns only on
# request and which holds the resource document drift reads resiliency from. Each
# path is the field's name in the protocol buffer: the client sends the mask over
# gRPC, where Cloud Asset refuses the camel-case names of its JSON API.
SEARCH_READ_MASK = (
    "name",
    "asset_type",
    "display_name",
    "location",
    "labels",
    "versioned_resources",
)
MAX_STRUCT_DEPTH = 20
# GKE publishes what runs inside each cluster to the asset inventory, under asset
# types whose API group ends so: Pods, roles and the rest, as seen live. Where
# the Kubernetes source reads those clusters they are its to read, and a flag of
# their own leaves them out here (ADR 0052). The search has no way to leave a
# type out on the server (its ``assetTypes`` takes no negation and its query has
# no asset type field), so they are passed over as they are paged, and counted.
IN_CLUSTER_GROUP_SUFFIX = "k8s.io"


def in_cluster_asset(asset_type: object) -> bool:
    """Whether ``asset_type`` is an object inside a GKE cluster, not a resource of
    the project."""
    group = asset_type.partition("/")[0] if isinstance(asset_type, str) else ""
    return group == IN_CLUSTER_GROUP_SUFFIX or group.endswith("." + IN_CLUSTER_GROUP_SUFFIX)


# The key a fetched record keeps its Resource Manager tags under.
TAGS_RECORD = "resourceManagerTags"
# The key a fetched record keeps the service account it runs as under, and the
# field of a search result that names the project's number (ADR 0055).
RUNS_AS_RECORD = "runsAs"
# The key a fetched record keeps what a messaging resource's document says under
# (ADR 0062).
MESSAGING_RECORD = "messaging"
PROJECT_FIELD = "project"
# The key a fetched instance keeps the number of its network interfaces under
# (ADR 0087).
INTERFACES_RECORD = "networkInterfaceAddresses"
ASSET_ID_HASH_LENGTH = 12

DEPTH_PROJECT = 0
DEPTH_LOCATION = 1
DEPTH_ASSET = 2


class GCPConnector(CloudEstateReads, CapabilityReads, FindingsReader):
    """Connector for GCP resources via Cloud Asset Inventory."""

    # Bounds the search, which pages itself, against a project or a server that
    # never ends it.
    MAX_RESOURCES = 100_000

    def __init__(
        self,
        client: Any,
        project_id: Optional[str],
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name="GCP", flags=flags, settings=settings)
        self.client = client
        self.project_id = project_id
        # What asks the flow logs for connections, built only with its flag on and
        # a dataset named (ADR 0087).
        self.connection_reader: Optional[GcpConnectionReader] = None

    def close(self) -> None:
        transport = getattr(self.client, "transport", None)
        close_transport = getattr(transport, "close", None)
        close_client = getattr(self.client, "close", None)
        try:
            if callable(close_transport):
                close_transport()
            elif callable(close_client):
                close_client()
            if self.connection_reader is not None:
                self.connection_reader.close()
        finally:
            super().close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_GCP, default=False):
            return None
        if not active.gcp_ardoq_workspace_id:
            return None
        if asset_v1 is None or gcp_service_account is None:
            logging.getLogger(f"{__name__}.GCPConnector").warning(
                "The GCP connector is on but the Google Cloud SDK is not installed - skipping."
            )
            return None

        sa_json = active.get("GCP_SERVICE_ACCOUNT_JSON")
        if not sa_json:
            return None
        info = json.loads(sa_json)
        project_id = info.get("project_id") if is_json_object(info) else None
        if not isinstance(project_id, str) or not project_id:
            # Without it every fetch would read nothing and look like an empty estate.
            logging.getLogger(f"{__name__}.GCPConnector").error(
                "GCP_SERVICE_ACCOUNT_JSON names no project_id; the GCP source is off."
            )
            return None
        credentials = gcp_service_account.Credentials.from_service_account_info(info)
        client = asset_v1.AssetServiceClient(credentials=credentials)
        connector = cls(client, project_id, flags=flags, settings=settings)
        if findings_on(flags):
            # The same service account, asked for a token of its own (ADR 0048).
            connector.security_findings_client = credentials
        if connector.connections_on():
            if active.gcp_flow_log_datasets and PROJECT_ID.fullmatch(project_id):
                connector.connection_reader = GcpConnectionReader.create(
                    project_id,
                    credentials,
                    active.gcp_flow_log_datasets,
                    active.cloud_connections_window_hours,
                )
            else:
                connector._log.warning(
                    "Observed connections are on and no dataset of flow logs is named, or the "
                    "project has an ID of the old form: none is read for Google Cloud."
                )
        return connector

    def _stamp_connections(
        self,
        instances: Mapping[str, ResourceNode],
        interfaces: Mapping[str, Sequence[Sequence[str]]],
    ) -> None:
        """Gives each Compute Engine instance what the flow logs show it called
        (ADR 0087). ``interfaces`` holds the addresses of each one's."""
        if self.connection_reader is None:
            return
        fields = self.connection_reader.fields(
            {path: node.id for path, node in instances.items()}, interfaces
        )
        for node in instances.values():
            node.extra_fields.update(fields.get(node.id, {}))

    def resource_manager_tags_on(self) -> bool:
        """Whether this run reads each resource's Resource Manager tags (ADR 0038)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_GCP_RESOURCE_MANAGER_TAGS, default=False)
        )

    def identity_on(self) -> bool:
        """Whether this run says which service account each resource runs as
        (ADR 0055)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_CONNECTOR_GCP_IDENTITY, default=False)
        )

    def leaves_cluster_contents_out(self) -> bool:
        """Whether this run leaves what runs inside a GKE cluster to the Kubernetes
        source (ADR 0052)."""
        return self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_GKE_CLUSTER_CONTENTS_EXCLUDED, default=False)
        )

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.gcp_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        # No name an earlier read said a release cut inside a word (ADR 0068).
        self._state(former_names={})
        if self.client is None:
            self._log.warning("GCP Asset client not available - skipping GCP fetch.")
            return []
        if not self.project_id:
            self._log.warning("GCP project_id not resolved - skipping GCP fetch.")
            return []

        try:
            request: Dict[str, Any] = {
                "scope": f"projects/{self.project_id}",
                "query": "",
                "page_size": ASSET_PAGE_SIZE,
            }
            placement = self.placement_on()
            tags = self.resource_manager_tags_on()
            outside_only = self.leaves_cluster_contents_out()
            clusters = links_on(self._flags)
            left_out = 0
            exposure = self.exposure_on()
            network = self.network_on()
            runs_as = self.identity_on()
            messaging = messaging_rules() if self.messaging_on() else None
            library = self.capability_library()
            if field_mask_pb2 is not None:
                # The result's own state costs no request: it is one more field of
                # the page already asked for (ADR 0033).
                mask: Tuple[str, ...] = SEARCH_READ_MASK
                if placement:
                    mask = (*mask, "state")
                if tags:
                    # Two more fields of the same page (ADR 0038).
                    mask = (*mask, *gcp_tags.SEARCH_FIELDS)
                if runs_as:
                    # One more field of the same page: the project's number, which
                    # names its default service account (ADR 0055).
                    mask = (*mask, PROJECT_FIELD)
                request["read_mask"] = field_mask_pb2.FieldMask(paths=list(mask))
            # Each page request is bounded; without a timeout a stalled call held
            # the source's worker for the whole run.
            response = self.client.search_all_resources(
                request=request, timeout=SEARCH_TIMEOUT_SECONDS
            )
            results: List[Dict[str, Any]] = []
            for resource in response:
                if outside_only and in_cluster_asset(resource.asset_type):
                    # Bounded like the resources kept, so the paging always ends.
                    if left_out >= self.MAX_RESOURCES:
                        self._log.error(
                            "GCP Asset Search returned more than %d objects inside GKE clusters.",
                            self.MAX_RESOURCES,
                        )
                        raise APIError(
                            f"GCP Fetch Failed: more than {self.MAX_RESOURCES} objects "
                            "inside GKE clusters."
                        )
                    left_out += 1
                    continue
                if len(results) >= self.MAX_RESOURCES:
                    self._log.error(
                        "GCP Asset Search returned more than %d resources.", self.MAX_RESOURCES
                    )
                    raise APIError(f"GCP Fetch Failed: more than {self.MAX_RESOURCES} resources.")
                result: Dict[str, Any] = {
                    "name": resource.name,
                    "assetType": resource.asset_type,
                    "displayName": resource.display_name,
                    "location": resource.location,
                    "labels": dict(resource.labels),
                    "resiliency": self._resiliency_fields(resource),
                }
                if clusters and resource.asset_type == GCP_CLUSTER_TYPE:
                    # The cluster's own document, in the page already read (ADR 0052).
                    result[CONTROL_PLANE_FIELD] = self._document_fields(
                        resource, (), lambda document, _: gcp_control_plane(document)
                    )
                # From the document the page already holds: no request (ADR 0083).
                hosts = self._stated_hosts(resource)
                if hosts:
                    result[STATED_HOSTS_FIELD] = hosts
                # From the document the page already holds: no request (ADR 0090).
                result.update(self._capabilities(library, resource))
                if tags:
                    result[TAGS_RECORD] = gcp_tags.as_record(gcp_tags.resource_tags(resource))
                if runs_as:
                    # From the document the page already holds: no request (ADR 0055).
                    result[RUNS_AS_RECORD] = self._runs_as(resource)
                kind = (
                    messaging.kind(self.source_name, resource.asset_type)
                    if messaging is not None
                    else None
                )
                if messaging is not None and kind is not None:
                    # From the document the page already holds: no request (ADR 0062).
                    documents = self._document_fields(
                        resource, (), lambda document, _: {MESSAGING_RECORD: dict(document)}
                    )
                    result[MESSAGING_RECORD] = messaging.facts(
                        kind, documents.get(MESSAGING_RECORD)
                    )
                if exposure:
                    # From the document the page already holds: no request (ADR 0049).
                    result[network_exposure.LEAVES] = gcp_leaves(
                        resource.asset_type,
                        self._document_fields(resource, (), _fields),
                        resource.name,
                    )
                if (
                    self.connection_reader is not None
                    and str(resource.asset_type).lower() == INSTANCE_TYPE
                ):
                    # From the document the page already holds: no request (ADR 0087).
                    result.update(
                        self._document_fields(
                            resource,
                            (),
                            lambda document, _: {INTERFACES_RECORD: interfaces_of(document)},
                        )
                    )
                if network:
                    # From the document the page already holds: no request (ADR 0060).
                    result[cloud_network.LEAVES] = cloud_network_gcp.gcp_network_leaves(
                        resource.asset_type,
                        self._document_fields(resource, (), _network_fields),
                        resource.name,
                    )
                if placement:
                    result["state"] = getattr(resource, "state", None)
                    result[active_placement.LEAVES] = self._document_fields(
                        resource, active_placement.GCP_PATHS, active_placement.leaves
                    )
                results.append(result)
        except APIError:
            raise
        except Exception as e:
            self._log.error("GCP Asset Search failed: %s", sanitize_for_log(e))
            raise APIError(f"GCP Fetch Failed: {sanitize_for_log(e)}") from e

        if left_out:
            self._log.info(
                "Left %d objects inside GKE clusters to the Kubernetes source.", left_out
            )
        self._log.info("Fetched %d GCP assets.", len(results))
        return results

    @staticmethod
    def _document_fields(
        resource: Any,
        paths: Sequence[Tuple[str, ...]],
        select: Callable[[Mapping[str, Any], Sequence[Tuple[str, ...]]], Dict[str, Any]],
    ) -> Dict[str, Any]:
        """The bounded fields at ``paths`` of the first versioned resource document."""
        for versioned in list(getattr(resource, "versioned_resources", None) or [])[:1]:
            document = _plain(getattr(versioned, "resource", None), MAX_STRUCT_DEPTH)
            if is_json_object(document):
                return select(document, paths)
        return {}

    @classmethod
    def _runs_as(cls, resource: Any) -> Dict[str, Any]:
        """The service account ``resource`` runs as, and a cluster's workload
        identity pool, where its own document names them."""
        asset_type = str(resource.asset_type)
        number = gcp_identity_facts.project_number(getattr(resource, PROJECT_FIELD, None))
        return cls._document_fields(
            resource,
            (),
            lambda document, _: gcp_identity_facts.runs_as(asset_type, document, number),
        )

    def _stated_hosts(self, resource: Any) -> List[str]:
        """The host names its provider gives ``resource``, where it states one."""
        kind = resource.asset_type
        if not states_hosts(self.source_name, kind):
            return []
        document = self._document_fields(resource, (), lambda held, _: dict(held))
        return stated_hosts(self.source_name, kind, document)

    def _capabilities(self, library: CapabilityLibrary, resource: Any) -> Dict[str, Any]:
        """The capabilities the resource's own document shows in use and those
        looked for; nothing where the library does not describe its product."""
        kind = str(resource.asset_type)
        if library.defined(self.source_name, kind) is None:
            return {}
        return self._document_fields(
            resource,
            (),
            lambda document, _: dict(library.stated(self.source_name, kind, document)),
        )

    @classmethod
    def _resiliency_fields(cls, resource: Any) -> Dict[str, Any]:
        return cls._document_fields(resource, RESILIENCY_SOURCE_FIELDS["gcp"], select_fields)

    @staticmethod
    def _extra_fields(asset: Dict[str, Any], asset_name: str) -> Dict[str, Any]:
        extra: Dict[str, Any] = {"labels": asset.get("labels") or {}, "full_name": asset_name}
        location = asset.get("location")
        if isinstance(location, str) and location:
            extra["location"] = location
        tags = gcp_tags.from_record(asset.get(TAGS_RECORD))
        extra.update(tags.fields())
        # GCP labels are lower case and hold no comma: "apm12345__trmp67890". A tag
        # bound to the resource is as much its own statement as a label is.
        stated = stamp_dog_tag_fields(extra, extra["labels"], tags.own)
        if not stated.raw and tags.inherited:
            # An inherited tag fills in only where the resource states nothing.
            stamp_dog_tag_fields(extra, tags.inherited)
        resiliency = asset.get("resiliency")
        if is_json_object(resiliency) and resiliency:
            extra["resiliency"] = resiliency
        runs_as = asset.get(RUNS_AS_RECORD)
        if is_json_object(runs_as):
            extra.update(runs_as)
        held = asset.get(CONTROL_PLANE_FIELD)
        if is_json_object(held) and held:
            extra[CONTROL_PLANE_FIELD] = held
        hosts = asset.get(STATED_HOSTS_FIELD)
        if is_json_array(hosts) and hosts:
            extra[STATED_HOSTS_FIELD] = list(hosts)
        extra.update(stated_capabilities(asset))
        said = asset.get(MESSAGING_RECORD)
        if is_json_object(said):
            extra.update(said)
        return extra

    @staticmethod
    def _display_name(asset: Mapping[str, Any], asset_name: str) -> str:
        """The asset's display name, else the last segment of its full name. Cloud
        Asset gives a topic and an image repository their own resource path as the
        display name ("projects/p/topics/events"); such a name is its last segment."""
        last = asset_name.rsplit("/", 1)[-1]
        display = asset.get("displayName")
        if not isinstance(display, str) or not display:
            return last
        if "/" in display and asset_name.endswith(f"/{display}"):
            return last
        return display

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """Builds a Project -> location -> asset tree from Cloud Asset Inventory."""
        if not data:
            # Nothing is asked of the findings service for an empty tree.
            self.findings_read_failed = False
            return []

        project_id = self.project_id or "gcp-project"
        placement = self.placement_on()
        exposure = network_exposure.Assessment(self.exposure_on())
        network = self.network_model()
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=project_id,
                name=f"GCP Project ({project_id})",
                depth=DEPTH_PROJECT,
                source=self.source_name,
                description="GCP Project (root)",
                resource_type="GCPProject",
            )
        ]
        seen_locations: Dict[str, str] = {}
        instances: Dict[str, ResourceNode] = {}
        interfaces: Dict[str, List[List[str]]] = {}
        skipped = 0

        for asset in data:
            asset_name = asset.get("name")
            if not isinstance(asset_name, str) or not asset_name:
                skipped += 1
                continue
            location = str(asset.get("location") or "global").lower().replace(" ", "-")
            if location not in seen_locations:
                loc_id = f"{project_id}#{location}"
                seen_locations[location] = loc_id
                nodes.append(
                    ResourceNode(
                        id=loc_id,
                        name=location,
                        depth=DEPTH_LOCATION,
                        source=self.source_name,
                        parent_id=project_id,
                        description=f"GCP location: {location}",
                        resource_type="GCPLocation",
                    )
                )

            # Asset resource names are long and contain '/', so the node id uses a digest.
            asset_digest = hashlib.sha256(asset_name.encode("utf-8")).hexdigest()[
                :ASSET_ID_HASH_LENGTH
            ]

            exposure.note(
                f"{project_id}#{location}#{asset_digest}",
                asset.get(network_exposure.LEAVES),
                gcp_key(asset_name),
            )
            network.note(
                f"{project_id}#{location}#{asset_digest}",
                asset.get(cloud_network.LEAVES),
                cloud_network_gcp.gcp_key(asset_name),
            )
            nodes.append(
                ResourceNode(
                    id=f"{project_id}#{location}#{asset_digest}",
                    name=self._display_name(asset, asset_name),
                    depth=DEPTH_ASSET,
                    source=self.source_name,
                    parent_id=seen_locations[location],
                    description=f"GCP Asset - type: {asset.get('assetType', 'N/A')}",
                    resource_type=str(asset.get("assetType", "")),
                    extra_fields={
                        **self._extra_fields(asset, asset_name),
                        **(active_placement.gcp(asset) if placement else {}),
                    },
                )
            )

            path = instance_path(asset_name)
            if path and nodes[-1].resource_type.lower() == INSTANCE_TYPE:
                instances[path] = nodes[-1]
                interfaces[path] = asset.get(INTERFACES_RECORD) or []

        if skipped:
            self._log.warning("Skipped %d GCP assets without a name.", skipped)
        self._stamp_connections(instances, interfaces)
        if exposure.on:
            reached = exposure.finish(nodes, project_id, self.source_name)
            self._log.info("The internet reaches %d GCP resources.", reached)
        if network.on:
            parts = network.finish(nodes, project_id)
            self.own_network_references()
            self._log.info("The GCP network model holds %d components.", parts)
        self._log.info(
            "Built resource tree: %d nodes (%d locations).", len(nodes), len(seen_locations)
        )
        return with_findings(
            "gcp",
            nodes,
            self._flags,
            self._log,
            lambda mapping: findings_readers.gcp_records(
                self.security_findings_client, self.project_id, mapping
            ),
            reader=self,
            state_former_names=self._state_more_former_names,
            resources_before=self.read_report().former_names,
        )


def _fields(document: Mapping[str, Any], _: Sequence[Tuple[str, ...]]) -> Dict[str, Any]:
    """The top-level fields of ``document`` that say something of exposure."""
    return {name: document[name] for name in GCP_FIELDS if name in document}


def _network_fields(document: Mapping[str, Any], _: Sequence[Tuple[str, ...]]) -> Dict[str, Any]:
    """The top-level fields of ``document`` that say something of the network."""
    return cloud_network_gcp.gcp_network_fields(document)


def _plain(value: Any, depth: int) -> Any:
    """Converts proto-plus Struct values (mappings and sequences) to plain Python,
    dropping anything nested deeper than ``depth``."""
    if depth <= 0:
        return None
    if is_mapping(value):
        return {str(key): _plain(item, depth - 1) for key, item in value.items()}
    if isinstance(value, (str, bytes)):
        return value
    # proto-plus repeated fields and ListValue are MutableSequences.
    if is_sequence(value):
        return [_plain(item, depth - 1) for item in value]
    return value
