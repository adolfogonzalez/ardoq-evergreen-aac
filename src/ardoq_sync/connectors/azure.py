import hashlib
import logging
from typing import Any, Collection, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

from ardoq_sync.application_build.rules import SERVICE_VERSION_FIELD, kept_version
from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    EMPTY_LIBRARY,
    CapabilityLibrary,
)
from ardoq_sync.architecture.resiliency_evidence import RESILIENCY_SOURCE_FIELDS, select_fields
from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    active_placement,
    cloud_network,
    network_exposure,
    network_exposure_azure,
)
from ardoq_sync.connectors.aro_clusters import (
    ARO_CLUSTER_TYPES,
    ARO_NODE_POOL_TYPE,
    NODE_POOL_FIELD,
    cluster_control_plane,
    cluster_fields,
    node_pool_facts,
    with_node_pools,
)
from ardoq_sync.connectors.azure_connections import AzureConnectionReader
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.cloud_network_azure import azure_network_leaves
from ardoq_sync.connectors.estate_reads import CapabilityReads, CloudEstateReads
from ardoq_sync.connectors.managed_clusters import (
    AZURE_CLUSTER_TYPE,
    CONTROL_PLANE_FIELD,
    azure_control_plane,
    links_on,
)
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD, stated_hosts
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging.azure_reader import (
    MESSAGING_RECORD,
    AzureMessagingReader,
    listed_types,
)
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.models import ResourceNode
from ardoq_sync.openshift_attributes import PLATFORM_FIELD
from ardoq_sync.security_findings import readers as findings_readers
from ardoq_sync.security_findings.attach import FindingsReader, with_findings
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_AZURE,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
)
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.microsoft_paging import PagedReader
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import create_session_with_retries, sanitize_for_log

ResourceGraphClient = optional("azure.mgmt.resourcegraph", "ResourceGraphClient")
QueryRequest = optional("azure.mgmt.resourcegraph.models", "QueryRequest")
QueryRequestOptions = optional("azure.mgmt.resourcegraph.models", "QueryRequestOptions")

RESOURCE_GRAPH_QUERY = (
    "Resources | project id, name, type, kind, location, resourceGroup, tags, properties, zones"
)

# The parts of a resource's properties document anything reads: the resiliency
# fields. The rest can be megabytes per resource and is dropped as each page arrives.
_KEPT_PROPERTIES = frozenset(
    path[1] for path in RESILIENCY_SOURCE_FIELDS["azure"] if path[0] == "properties"
)

# Where a geo-redundant storage account keeps its copy: a region name in the
# properties document Resource Graph already answers with, set only on an account
# whose redundancy is geographic. Kept, as SECONDARY_LOCATION_FIELD, only while the
# data store stamps are on (ADR 0051).
SECONDARY_LOCATION_PROPERTY = "secondaryLocation"
SECONDARY_LOCATION_FIELD = "secondary_location"
MAX_LOCATION_CHARS = 128

DEPTH_SUBSCRIPTION = 0
DEPTH_REGION = 1
DEPTH_RESOURCE = 2

SUBSCRIPTION_LABEL_CHARS = 8
# At most this many types the warning on resources listed without an ID names,
# each cut to this many characters.
MAX_NAMED_TYPES = 20
MAX_TYPE_LOG_CHARS = 120
# Resource Graph returns at most 1,000 records per response; larger results page
# by skip token.
RESOURCE_GRAPH_PAGE_SIZE = 1000
MAX_RESOURCE_GRAPH_PAGES = 1000
# ARM IDs exceed the 128-character batch ID limit; node IDs use a digest instead.
RESOURCE_ID_HASH_LENGTH = 12
# Where the listings under a messaging namespace are read from (ADR 0062).
ARM_BASE_URL = "https://management.azure.com"


def unnamed_resources(results: Sequence[object]) -> Tuple[FrozenSet[str], int]:
    """The types of the resources Resource Graph listed without an ID, and how
    many it listed with no type either: each is no node, and is not gone."""
    nameless: Set[str] = set()
    typeless = 0
    for resource in results:
        if not is_json_object(resource):
            continue
        resource_id: object = resource.get("id")
        if isinstance(resource_id, str) and resource_id:
            continue
        kind: object = resource.get("type")
        if isinstance(kind, str) and kind.strip():
            nameless.add(kind)
        else:
            typeless += 1
    return frozenset(nameless), typeless


def nameless_types(listed: Collection[str], nodes: Sequence[ResourceNode]) -> FrozenSet[str]:
    """The types to hold unread for the resources Resource Graph listed without
    an ID: each type so listed, in every case this read's nodes give it, since
    Resource Graph does not promise the case of a type. One of no type at all
    is counted in ``untyped_resources`` instead: the tree stage then holds
    every type the source holds."""
    read = {node.resource_type for node in nodes if node.resource_type}
    folded = {kind.casefold() for kind in listed}
    return frozenset({*listed, *(kind for kind in read if kind.casefold() in folded)})


class AzureConnector(CloudEstateReads, CapabilityReads, FindingsReader):
    """Connector for Azure resources via Azure Resource Graph."""

    def __init__(
        self,
        client: Any,
        subscription_id: Optional[str],
        flags: Any = None,
        settings: Optional[EngineSettings] = None,
        credential: Any = None,
    ) -> None:
        super().__init__(source_name="Azure", flags=flags, settings=settings)
        # Resource Graph does not promise the case of a type: two that differ
        # in case alone are one type.
        self._state(case_insensitive_types=True)
        self.client = client
        self.subscription_id = subscription_id
        self._credential = credential
        # By the ID of a virtual network, the subnets its last read held, until
        # the tree is built from that read; and whether it was.
        self._subnets: Dict[str, List[Any]] = {}
        self._subnets_spent = False
        # The messaging kinds the last read could not list (ADR 0062), which
        # the tree names unread beside what the network model cut.
        self._messaging_unread: FrozenSet[str] = frozenset()
        # By the ID of a resource inside a namespace, the name a release that
        # cut inside a word gave it (ADR 0068), until a tree says it by node.
        self._messaging_names_before: Dict[str, str] = {}
        # What asks the logs for connections, built only with its flag on and
        # a workspace named (ADR 0080).
        self.connection_reader: Optional[AzureConnectionReader] = None

    def close(self) -> None:
        first_error: Optional[BaseException] = None
        for resource in (self.connection_reader, self.client, self._credential):
            close_fn = getattr(resource, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except BaseException as exc:
                    if first_error is None:
                        first_error = exc
        super().close()
        if first_error is not None:
            raise first_error

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_AZURE, default=True):
            return None
        if not active.azure_ardoq_workspace_id:
            return None
        log = logging.getLogger(f"{__name__}.AzureConnector")
        if ResourceGraphClient is None:
            # Without the SDK every run would read nothing, which is not an empty estate.
            log.error("azure-mgmt-resourcegraph is not installed - the Azure connector is off.")
            return None
        from azure.identity import DefaultAzureCredential

        credential = DefaultAzureCredential()
        client = ResourceGraphClient(credential)
        connector = cls(
            client,
            active.get("AZURE_SUBSCRIPTION_ID"),
            flags=flags,
            settings=settings,
            credential=credential,
        )
        if connector.connections_on():
            telemetry = active.azure_telemetry_workspace_ids
            traffic = active.azure_traffic_workspace_ids
            if telemetry or traffic:
                connector.connection_reader = AzureConnectionReader.create(
                    credential, telemetry, traffic, active.cloud_connections_window_hours
                )
            else:
                log.warning(
                    "Observed connections are on and no Log Analytics workspace is named: "
                    "none is read for Azure."
                )
        return connector

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.azure_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        # No name an earlier read said a release cut inside a word (ADR 0068).
        self._state(former_names={})
        if self.client is None or QueryRequest is None or QueryRequestOptions is None:
            self._log.warning("ResourceGraphClient not available - skipping Azure fetch.")
            return []

        results: List[Dict[str, Any]] = []
        self._subnets, self._subnets_spent = {}, False
        self._messaging_unread = frozenset()
        self._messaging_names_before = {}
        skip_token: Optional[str] = None
        placement = self.placement_on()
        exposure = self.exposure_on()
        network = self.network_on()
        secondary = self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_DATA_ARCHITECTURE, default=False)
        )
        library = self.capability_library()
        clusters = links_on(self._flags)
        openshift = self._flags is not None and bool(
            self._flags.is_enabled(FF_FEATURE_KUBERNETES_OPENSHIFT, default=False)
        )
        for _ in range(MAX_RESOURCE_GRAPH_PAGES):
            request = QueryRequest(
                query=RESOURCE_GRAPH_QUERY,
                # None queries every subscription the identity can read.
                subscriptions=[self.subscription_id] if self.subscription_id else None,
                options=QueryRequestOptions(
                    top=RESOURCE_GRAPH_PAGE_SIZE,
                    skip_token=skip_token,
                    result_format="objectArray",
                ),
            )
            try:
                response = self.client.resources(request)
            except Exception as e:
                self._log.error("Resource Graph query failed: %s", sanitize_for_log(e))
                raise APIError(f"Azure Fetch Failed: {sanitize_for_log(e)}") from e

            page: object = response.data or []
            if not is_json_array(page):
                raise APIError("Resource Graph returned an unexpected result format.")
            results.extend(
                self._without_subnets(
                    _pruned(
                        resource,
                        placement,
                        library,
                        exposure,
                        secondary,
                        clusters,
                        network,
                        openshift,
                    )
                )
                if is_json_object(resource)
                else resource
                for resource in page
            )
            skip_token = response.skip_token
            if not skip_token:
                break
        else:
            # The pages read are not the whole estate; syncing them would read the
            # rest as deleted.
            raise APIError(
                f"Azure Fetch Failed: Resource Graph returned more than "
                f"{MAX_RESOURCE_GRAPH_PAGES} pages."
            )

        if openshift:
            # A hosted OpenShift cluster's node pools are records of their own
            # in the same answer (ADR 0063).
            with_node_pools(results)
        if self.messaging_on():
            results.extend(self._messaging_children(results))
        self._state_unnamed(results)
        self._log.info("Fetched %d Azure resources.", len(results))
        return results

    def _state_unnamed(self, results: Sequence[object]) -> None:
        """States what this read could not name, before the tree is built: the
        stored catalogue is compared with the records first."""
        nameless, typeless = unnamed_resources(results)
        self._state(
            unread_resource_types=self._messaging_unread | nameless, untyped_resources=typeless
        )

    def _messaging_children(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """What each Event Hubs and Service Bus namespace of ``results`` holds, as
        records of the same shape; each namespace is told what its own document
        says (ADR 0062). Read with GET requests to Resource Manager, as the
        identity the inventory is read with. Without that identity, or when it
        cannot sign in, nothing inside a namespace is reported and the inventory
        is as it was."""
        rules = messaging_rules()
        if self._credential is None:
            self._log.warning(
                "Messaging: no credential to read Resource Manager with; what the "
                "namespaces hold is not reported."
            )
            # What was not listed is not gone: its components are kept.
            self._messaging_unread = frozenset(listed_types(rules))
            self._state(unread_resource_types=self._messaging_unread)
            return []
        credential = self._credential
        session = self.session or create_session_with_retries()
        self.session = session
        reader = AzureMessagingReader(
            PagedReader(
                session,
                ARM_BASE_URL,
                lambda: str(credential.get_token(f"{ARM_BASE_URL}/.default").token),
                self._log,
                source=self.source_name,
                required=False,
            ),
            rules,
            self._log,
        )
        read = reader.read(results)
        # A kind that was not listed is not gone: its components are kept.
        self._messaging_unread = frozenset(read.unread_types)
        self._state(unread_resource_types=self._messaging_unread)
        self._messaging_names_before = read.former_names
        self._log.info("Messaging: %d resources inside Azure namespaces.", len(read.records))
        return read.records

    @staticmethod
    def _extra_fields(resource: Dict[str, Any], resource_id: str) -> Dict[str, Any]:
        extra: Dict[str, Any] = {
            "azure_id": resource_id,
            "resource_group": str(resource.get("resourceGroup") or ""),
            "tags": resource.get("tags") or {},
        }
        stamp_dog_tag_fields(extra, extra["tags"])
        location = resource.get("location")
        if isinstance(location, str) and location:
            extra["location"] = location
        properties = resource.get("properties")
        secondary = (
            properties.get(SECONDARY_LOCATION_PROPERTY) if is_json_object(properties) else None
        )
        if isinstance(secondary, str) and secondary.strip():
            extra[SECONDARY_LOCATION_FIELD] = secondary.strip()[:MAX_LOCATION_CHARS]
        # Tells a Function App (kind "functionapp,linux") from a web app on microsoft.web/sites.
        kind = resource.get("kind")
        if isinstance(kind, str) and kind:
            extra["kind"] = kind
        capabilities = resource.get(CAPABILITIES_FIELD)
        if is_json_array(capabilities):
            extra[CAPABILITIES_FIELD] = list(capabilities)
        held = resource.get(CONTROL_PLANE_FIELD)
        if is_json_object(held) and held:
            extra[CONTROL_PLANE_FIELD] = held
        platform = resource.get(PLATFORM_FIELD)
        if is_json_object(platform) and platform:
            extra[PLATFORM_FIELD] = platform
        version = resource.get(SERVICE_VERSION_FIELD)
        if isinstance(version, str) and version:
            extra[SERVICE_VERSION_FIELD] = version
        hosts = resource.get(STATED_HOSTS_FIELD)
        if is_json_array(hosts) and hosts:
            extra[STATED_HOSTS_FIELD] = list(hosts)
        said = resource.get(MESSAGING_RECORD)
        if is_json_object(said):
            extra.update(said)
        # Only the bounded fields drift reads, not the whole properties document.
        resiliency = select_fields(resource, RESILIENCY_SOURCE_FIELDS["azure"])
        if resiliency:
            extra["resiliency"] = resiliency
        return extra

    def _without_subnets(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """``record`` with the subnets of a virtual network taken out of what it
        keeps of the network and held here for the tree, where each becomes a
        node of its own (ADR 0060). A network of some 1,200 subnets would
        otherwise make a record longer than a catalogue line may be, and the
        catalogue would hold a marker in its place."""
        leaves: object = record.get(cloud_network.LEAVES)
        resource_id: object = record.get("id")
        if not is_json_object(leaves) or not isinstance(resource_id, str):
            return record
        subnets: object = leaves.get("children")
        if not is_json_array(subnets) or not subnets:
            return record
        self._subnets[resource_id] = list(subnets)
        kept = {key: value for key, value in leaves.items() if key != "children"}
        return {**record, cloud_network.LEAVES: kept}

    def _with_subnets(self, resource_id: str, leaves: object) -> object:
        """What a record keeps of the network, with the subnets this run's
        read held out of it; as it is when it holds its own or none is held."""
        held = self._subnets.get(resource_id)
        if held is None or not is_json_object(leaves) or "children" in leaves:
            return leaves
        return {**leaves, "children": held}

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def _warn_nameless(self, typed: int, nameless: Collection[str], typeless: int) -> None:
        """Says how many resources Resource Graph listed without an ID, and names
        their types, the first ``MAX_NAMED_TYPES`` of them; and apart, how many
        it listed with no type either."""
        shown = sorted(nameless)
        named = ", ".join(
            sanitize_for_log(kind, MAX_TYPE_LOG_CHARS) for kind in shown[:MAX_NAMED_TYPES]
        )
        if len(shown) > MAX_NAMED_TYPES:
            named = f"{named} and {len(shown) - MAX_NAMED_TYPES} more"
        if typed:
            self._log.warning(
                "Skipped %d Azure resources without an ID; %d resource types are not "
                "reported as read whole: %s.",
                typed,
                len(shown),
                named,
            )
        if typeless:
            self._log.warning(
                "Skipped %d Azure resources with neither an ID nor a type: what they are "
                "cannot be told, so every type the source holds is taken for unread, and "
                "none of its deletions is made, until a read names a type for every "
                "resource.",
                typeless,
            )

    def _stamp_connections(self, nodes: Sequence[ResourceNode]) -> None:
        """Gives each monitored application and virtual machine what the logs
        show it called (ADR 0080). Resource IDs are compared in lower case: no
        Azure service promises the case it writes one in."""
        if self.connection_reader is None:
            return
        held: Dict[str, ResourceNode] = {}
        for node in nodes:
            resource_id: object = node.extra_fields.get("azure_id")
            if isinstance(resource_id, str) and resource_id:
                held[resource_id.lower()] = node
        fields = self.connection_reader.fields(
            {resource: (node.resource_type or "").lower() for resource, node in held.items()},
            {resource: node.id for resource, node in held.items()},
        )
        for node in held.values():
            node.extra_fields.update(fields.get(node.id, {}))

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """
        Builds a three-tier tree from Resource Graph data:
        Subscription (root) -> Azure region -> resource.
        """
        if self._subnets_spent:
            # A tree built again from those records would lack every subnet,
            # and Ardoq would take them for gone.
            raise APIError(
                "Azure: the subnets held out of this read's records went with the tree "
                "built from it; read again to build another."
            )
        if not data:
            self._state(untyped_resources=0)
            # Nothing is asked of the findings service for an empty tree.
            self.findings_read_failed = False
            return []

        sub_id = self.subscription_id or "azure-subscription"
        placement = self.placement_on()
        exposure = network_exposure.Assessment(self.exposure_on())
        network = self.network_model()
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=sub_id,
                name=f"Azure Subscription ({sub_id[-SUBSCRIPTION_LABEL_CHARS:]})",
                depth=DEPTH_SUBSCRIPTION,
                source=self.source_name,
                description="Azure Subscription (root)",
                resource_type="Subscription",
            )
        ]
        seen_regions: Dict[str, str] = {}
        skipped = 0
        nameless, typeless = unnamed_resources(data)

        former: Dict[str, str] = {}
        for resource in data:
            resource_id = resource.get("id")
            if not isinstance(resource_id, str) or not resource_id:
                skipped += 1
                continue
            location = str(resource.get("location") or "global").lower().replace(" ", "-")
            if location not in seen_regions:
                region_id = f"{sub_id}#{location}"
                seen_regions[location] = region_id
                nodes.append(
                    ResourceNode(
                        id=region_id,
                        name=location,
                        depth=DEPTH_REGION,
                        source=self.source_name,
                        parent_id=sub_id,
                        description=f"Azure region: {location}",
                        resource_type="Region",
                    )
                )

            resource_digest = hashlib.sha256(resource_id.encode("utf-8")).hexdigest()[
                :RESOURCE_ID_HASH_LENGTH
            ]
            exposure.note(
                f"{sub_id}#{location}#{resource_digest}",
                resource.get(network_exposure.LEAVES),
                resource_id,
            )
            network.note(
                f"{sub_id}#{location}#{resource_digest}",
                self._with_subnets(resource_id, resource.get(cloud_network.LEAVES)),
                resource_id,
            )
            if resource_id in self._messaging_names_before:
                former[f"{sub_id}#{location}#{resource_digest}"] = self._messaging_names_before[
                    resource_id
                ]
            nodes.append(
                ResourceNode(
                    id=f"{sub_id}#{location}#{resource_digest}",
                    name=str(resource.get("name") or resource_id),
                    depth=DEPTH_RESOURCE,
                    source=self.source_name,
                    parent_id=seen_regions[location],
                    description=f"Azure Resource - type: {resource.get('type', 'N/A')}",
                    resource_type=str(resource.get("type", "")),
                    # The resource group is a field, not a tree level: inserting a level
                    # would change every node ID and trip the deletion circuit breaker.
                    extra_fields={
                        **self._extra_fields(resource, resource_id),
                        **(active_placement.azure(resource) if placement else {}),
                    },
                )
            )

        if skipped:
            self._warn_nameless(skipped - typeless, nameless, typeless)
        if exposure.on:
            reached = exposure.finish(nodes, sub_id, self.source_name)
            self._log.info("The internet reaches %d Azure resources.", reached)
        cut_types: FrozenSet[str] = frozenset()
        if network.on:
            parts = network.finish(nodes, sub_id)
            self.own_network_references()
            # A subnet past the bound of a network's own list is no node of the
            # tree and is not gone: the aligner spares what Ardoq holds of it,
            # as it does a messaging kind the read could not list.
            cut_types = network.cut_types
            self._log.info("The Azure network model holds %d components.", parts)
        self._state(
            unread_resource_types=cut_types
            | self._messaging_unread
            | nameless_types(nameless, nodes),
        )
        # What a resource of no type was cannot be told: the tree stage holds
        # every type the source holds, in this tree, Ardoq or Bronze.
        self._state(untyped_resources=typeless)
        self._state_more_former_names(former)
        if self._subnets:
            # Each network's subnets are nodes of the tree now: the read lets them go.
            self._subnets, self._subnets_spent = {}, True
        self._stamp_connections(nodes)
        self._log.info("Built resource tree: %d nodes (%d regions).", len(nodes), len(seen_regions))
        return with_findings(
            "azure",
            nodes,
            self._flags,
            self._log,
            lambda mapping: findings_readers.azure_records(
                self.client, self.subscription_id, mapping
            ),
            # A secure score is one subscription's: with none named, the tree
            # holds several and its root can say no one score.
            read_score=(
                (
                    lambda mapping: findings_readers.azure_score(
                        self.client, self.subscription_id, mapping
                    )
                )
                if self.subscription_id
                else None
            ),
            read_heard=lambda mapping: findings_readers.azure_heard(
                self.client, self.subscription_id, mapping
            ),
            reader=self,
            state_former_names=self._state_more_former_names,
            resources_before=self.read_report().former_names,
        )


def _pruned(
    resource: Dict[str, Any],
    placement: bool = False,
    library: CapabilityLibrary = EMPTY_LIBRARY,
    exposure: bool = False,
    secondary: bool = False,
    clusters: bool = False,
    network: bool = False,
    openshift: bool = False,
) -> Dict[str, Any]:
    """``resource`` with only the properties anything reads (_KEPT_PROPERTIES), with
    ``placement`` the few leaves that say whether it is serving (ADR 0033), for
    a product ``library`` describes the capabilities in use (ADR 0037), with
    ``exposure`` the leaves that say whether the internet reaches it (ADR 0049),
    with ``secondary`` where a geo-redundant account keeps its copy (ADR 0051)
    and, with ``network``, its place in the network (ADR 0060). With
    ``openshift`` an Azure Red Hat OpenShift cluster keeps what Azure says of
    it, and with ``clusters`` too its API server (ADR 0063)."""
    properties = resource.get("properties")
    if not is_json_object(properties):
        # A virtual network without its document still says that the
        # subnets it holds are not in the tree.
        leaves = (
            azure_network_leaves(resource.get("type"), resource.get("id"), None) if network else {}
        )
        return {**resource, cloud_network.LEAVES: leaves} if leaves else resource
    kept = _KEPT_PROPERTIES | {SECONDARY_LOCATION_PROPERTY} if secondary else _KEPT_PROPERTIES
    pruned = {
        **resource,
        "properties": {k: v for k, v in properties.items() if k in kept},
    }
    kind = resource.get("kind")
    capabilities = library.observe(
        "Azure",
        str(resource.get("type") or ""),
        properties,
        kind if isinstance(kind, str) else None,
    )
    if capabilities is not None:
        pruned[CAPABILITIES_FIELD] = capabilities
    # The version of the engine or platform a service runs, kept before the
    # properties are dropped (ADR 0075).
    version = kept_version("Azure", resource.get("type"), properties)
    if version is not None:
        pruned[SERVICE_VERSION_FIELD] = version
    # The host name Azure itself gives the resource, for the calls telemetry
    # names by host (ADR 0083).
    hosts = stated_hosts("Azure", resource.get("type"), properties)
    if hosts:
        pruned[STATED_HOSTS_FIELD] = hosts
    if placement:
        pruned[active_placement.LEAVES] = active_placement.azure_leaves(properties)
    if clusters and str(resource.get("type") or "").lower() == AZURE_CLUSTER_TYPE:
        # Read here, before the properties are dropped (ADR 0052).
        pruned[CONTROL_PLANE_FIELD] = azure_control_plane(properties)
    kind = str(resource.get("type") or "").lower()
    if openshift and kind in ARO_CLUSTER_TYPES:
        pruned[PLATFORM_FIELD] = cluster_fields(kind, properties)
        if clusters:
            pruned[CONTROL_PLANE_FIELD] = cluster_control_plane(kind, properties)
    if openshift and kind == ARO_NODE_POOL_TYPE:
        pruned[NODE_POOL_FIELD] = node_pool_facts(properties)
    if exposure:
        pruned[network_exposure.LEAVES] = network_exposure_azure.azure_leaves(
            resource.get("type"), properties
        )
    if network:
        pruned[cloud_network.LEAVES] = azure_network_leaves(
            resource.get("type"), resource.get("id"), properties
        )
    return pruned
