import hashlib
import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from ardoq_sync.architecture.product_capabilities import CAPABILITIES_FIELD, stated_capabilities
from ardoq_sync.config import Config
from ardoq_sync.connectors import (
    active_placement,
    cloud_network,
    cloud_network_oci_api,
    network_exposure,
    oci_details,
    oci_tags,
)
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.cloud_network_oci import (
    OCI_NETWORK_TYPES,
    oci_interface_owners,
    oci_network_leaves,
)
from ardoq_sync.connectors.estate_reads import CapabilityReads, CloudEstateReads
from ardoq_sync.connectors.managed_clusters import (
    CONTROL_PLANE_FIELD,
    SYSTEM_TAGS_FIELD,
    links_on,
    oci_cluster_tag,
)
from ardoq_sync.connectors.network_exposure_sources import (
    OCI_DETAIL_TYPES,
    OCI_NETWORK_SECURITY_GROUP,
    OCI_QUERY,
    oci_leaves,
    oci_owner,
    oci_owners,
)
from ardoq_sync.connectors.oci_buckets import OciBuckets
from ardoq_sync.connectors.oci_connections import (
    ANSWER_SECONDS,
    CONNECT_SECONDS,
    INSTANCE_TYPE,
    OciFlowLogReader,
)
from ardoq_sync.data_flows.stated_hosts import STATED_HOSTS_FIELD
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.messaging.oci_reader import MESSAGING_RECORD, POOL_TYPE, OciMessagingReader
from ardoq_sync.messaging.rules import default_rules as messaging_rules
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import readers as findings_readers
from ardoq_sync.security_findings.attach import FindingsReader, findings_on, with_findings
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.flag_keys import FF_CONNECTOR_OCI
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import sanitize_for_log

oci = optional("oci")
# Importing the submodules also makes oci.resource_search available on the package.
StructuredSearchDetails = optional("oci.resource_search.models", "StructuredSearchDetails")
OciSigner = optional("oci.signer", "Signer")

RESOURCE_SEARCH_QUERY = "query all resources"
# Resource Search goes on listing a resource after it is gone (ADR 0087).
GONE_STATES = frozenset({"terminated", "deleted"})
TENANCY_LABEL_CHARS = 8
RESOURCE_ID_SUFFIX_CHARS = 12

DEPTH_TENANCY = 0
DEPTH_DOMAIN = 1
DEPTH_RESOURCE = 2
# Hard stop for paging, as the other connectors have.
MAX_PAGES = 1000


class OCIConnector(CloudEstateReads, CapabilityReads, FindingsReader):
    """Connector for Oracle Cloud Infrastructure via the Resource Search API."""

    def __init__(
        self,
        client: Any,
        tenancy_id: Optional[str],
        flags: Any = None,
        region: Optional[str] = None,
        settings: Optional[EngineSettings] = None,
    ) -> None:
        super().__init__(source_name="OCI", flags=flags, settings=settings)
        self.client = client
        self.tenancy_id = tenancy_id
        # Resource search answers for the region its endpoint is in.
        self.region = region
        # One fetch's searches by type, so that two readers of a type's
        # additional fields ask for them once, and the types whose pages ran out.
        self._details: Dict[str, Dict[str, object]] = {}
        self._details_cut: Set[str] = set()
        # What the last fetch could not read of the network, for the tree.
        self._network_unread: List[str] = []
        self._network_cut: List[str] = []
        # The Networking and DNS clients that complete what the search leaves
        # out of the network, built only with the model's flag on (ADR 0060).
        self.network_clients: Dict[str, Any] = {}
        # Whether the last read left a resource the product reference library
        # describes unread for a reason that may pass (ADR 0050).
        self.capabilities_unread = False
        # The Database API, for what the search says nothing of (ADR 0087).
        self.database_client: Any = None
        # The Object Storage API, for the capabilities of a bucket, made while the
        # product reference library describes one (ADR 0090).
        self.bucket_client: Any = None
        # The Container Engine API, for the address of a Kubernetes cluster, made
        # while clusters are linked to the cloud (ADR 0052).
        self.cluster_client: Any = None
        # What asks the flow logs for connections, built only with its flag on and
        # a log named (ADR 0087).
        self.flow_log_reader: Optional[OciFlowLogReader] = None
        # The Streaming administration API, made while the messaging internals
        # are on (ADR 0062).
        self.messaging_client: Any = None

    def unloaded_inputs(self) -> Tuple[str, ...]:
        unread = (CAPABILITIES_FIELD,) if self.capabilities_unread else ()
        return (*super().unloaded_inputs(), *unread)

    def close(self) -> None:
        try:
            for client in (
                self.client,
                *self.network_clients.values(),
                self.messaging_client,
                self.database_client,
                self.bucket_client,
                self.cluster_client,
                *(self.flow_log_reader.clients if self.flow_log_reader is not None else ()),
            ):
                base_client = getattr(client, "base_client", None)
                oci_session = getattr(base_client, "session", None)
                close_session = getattr(oci_session, "close", None)
                close_client = getattr(client, "close", None)
                if callable(close_session):
                    close_session()
                elif callable(close_client):
                    close_client()
        finally:
            super().close()

    @classmethod
    def create(
        cls, flags: Any, session: Optional[Any] = None, settings: Optional[EngineSettings] = None
    ) -> Optional["SourceConnector"]:
        active = settings or Config.current()
        if not flags.is_enabled(FF_CONNECTOR_OCI, default=False):
            return None
        if not active.oci_ardoq_workspace_id:
            return None
        if oci is None or OciSigner is None:
            logging.getLogger(f"{__name__}.OCIConnector").warning(
                "The OCI connector is on but the OCI SDK is not installed - skipping."
            )
            return None

        tenancy = active.get("OCI_CONFIG_TENANCY")
        key_content = active.get("OCI_CONFIG_KEY_CONTENT")
        if not tenancy or not key_content:
            return None

        oci_config = {
            "user": active.get("OCI_CONFIG_USER"),
            "fingerprint": active.get("OCI_CONFIG_FINGERPRINT"),
            "tenancy": tenancy,
            "region": active.get("OCI_CONFIG_REGION"),
            # The SDK validates the configuration even when it is handed a signer,
            # and refuses one that names neither a key file nor a key.
            "key_content": key_content,
        }
        signer = OciSigner(
            tenancy=tenancy,
            user=oci_config["user"],
            fingerprint=oci_config["fingerprint"],
            # The SDK requires the argument; the key comes as content, never a file.
            private_key_file_location=None,
            private_key_content=key_content,
            pass_phrase=None,
        )
        client = oci.resource_search.ResourceSearchClient(config=oci_config, signer=signer)
        connector = cls(
            client, tenancy, flags=flags, region=oci_config["region"] or None, settings=settings
        )
        database = getattr(getattr(oci, "database", None), "DatabaseClient", None)
        if callable(database):
            connector.database_client = database(config=oci_config, signer=signer)
        storage = getattr(getattr(oci, "object_storage", None), "ObjectStorageClient", None)
        if OciBuckets.wanted(connector.capability_library()) and callable(storage):
            connector.bucket_client = storage(config=oci_config, signer=signer)
        engine = getattr(getattr(oci, "container_engine", None), "ContainerEngineClient", None)
        if links_on(flags) and callable(engine):
            connector.cluster_client = engine(config=oci_config, signer=signer)
        cloud_guard = getattr(oci, "cloud_guard", None)
        if findings_on(flags) and cloud_guard is not None:
            # Cloud Guard, signed as the resource search is (ADR 0048).
            connector.security_findings_client = cloud_guard.CloudGuardClient(
                config=oci_config, signer=signer
            )
        if connector.network_on():
            # Signed as the resource search is; a module the SDK lacks is said to
            # be unread when its type is met.
            makers = {
                cloud_network_oci_api.SERVICE_NETWORKING: ("core", "VirtualNetworkClient"),
                cloud_network_oci_api.SERVICE_DNS: ("dns", "DnsClient"),
            }
            for service, (module, name) in makers.items():
                maker = getattr(getattr(oci, module, None), name, None)
                if callable(maker):
                    connector.network_clients[service] = maker(config=oci_config, signer=signer)
        if connector.connections_on():
            connector.flow_log_reader = connector._connection_reader(oci_config, signer, active)
        streaming = getattr(oci, "streaming", None)
        if connector.messaging_on() and streaming is not None:
            # Streams and stream pools, signed as the resource search is (ADR 0062).
            connector.messaging_client = streaming.StreamAdminClient(
                config=oci_config, signer=signer
            )
        return connector

    def _connection_reader(
        self, config: Dict[str, Any], signer: Any, settings: EngineSettings
    ) -> Optional[OciFlowLogReader]:
        """What reads the flow logs named, signed as the resource search is."""
        search = getattr(oci, "loggingsearch", None)
        if not settings.oci_flow_logs or search is None:
            self._log.warning(
                "Observed connections are on and no flow log is named, or the OCI SDK cannot "
                "search one: none is read for OCI."
            )
            return None
        asked = {
            "config": config,
            "signer": signer,
            "timeout": (CONNECT_SECONDS, ANSWER_SECONDS),
        }
        return OciFlowLogReader(
            search.LogSearchClient(**asked),
            oci.core.ComputeClient(**asked),
            oci.core.VirtualNetworkClient(**asked),
            settings.oci_flow_logs,
            settings.cloud_connections_window_hours,
            search.models.SearchLogsDetails,
        )

    def _stamp_connections(
        self, nodes: List[ResourceNode], places: Mapping[str, Sequence[str]]
    ) -> None:
        """Gives each compute instance what the flow logs show it called (ADR 0087)."""
        if self.flow_log_reader is None:
            return
        instances = {
            str(node.extra_fields["oci_id"]): node
            for node in nodes
            if node.depth == DEPTH_RESOURCE and node.resource_type.lower() == INSTANCE_TYPE
        }
        fields = self.flow_log_reader.fields(
            {ocid: node.id for ocid, node in instances.items()}, places
        )
        for node in instances.values():
            node.extra_fields.update(fields.get(node.id, {}))

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.oci_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        # No name an earlier read said a release cut inside a word (ADR 0068).
        self._state(former_names={})
        self.capabilities_unread = False
        if self.client is None or StructuredSearchDetails is None:
            self._log.warning("OCI Search client not available - skipping OCI fetch.")
            return []
        if not self.tenancy_id:
            self._log.warning("OCI tenancy_id not resolved - skipping OCI fetch.")
            return []

        results: List[Dict[str, Any]] = []
        self._details = {}
        self._details_cut = set()
        self._network_unread = []
        self._network_cut = []
        try:
            search_details = StructuredSearchDetails(
                query=RESOURCE_SEARCH_QUERY, type="Structured", matching_context_type="NONE"
            )
            page: Optional[str] = None
            placement = self.placement_on()
            clusters = links_on(self._flags)
            for _ in range(MAX_PAGES):
                # The SDK's list pagination: pass the previous response's next_page.
                response = (
                    self.client.search_resources(search_details, page=page)
                    if page
                    else self.client.search_resources(search_details)
                )
                items: List[Any] = response.data.items if response.data else []
                results.extend(
                    {
                        "identifier": item.identifier,
                        "resource_type": item.resource_type,
                        "display_name": item.display_name,
                        "availability_domain": item.availability_domain,
                        "compartment_id": item.compartment_id,
                        "freeform_tags": item.freeform_tags,
                        # Namespace to its tags; a tag namespace may define a dog-tag.
                        "defined_tags": getattr(item, "defined_tags", None),
                        # Fields of the result already returned; none is requested (ADR 0033).
                        **(
                            {
                                active_placement.LEAVES: active_placement.oci_leaves(
                                    getattr(item, "lifecycle_state", None),
                                    getattr(item, "additional_details", None),
                                )
                            }
                            if placement
                            else {}
                        ),
                        **(
                            {SYSTEM_TAGS_FIELD: oci_cluster_tag(getattr(item, "system_tags", None))}
                            if clusters
                            else {}
                        ),
                    }
                    for item in items
                    if not _gone(item)
                )
                page = response.next_page if getattr(response, "has_next_page", False) else None
                if not page:
                    break
            else:
                raise APIError(
                    f"OCI Fetch Failed: Resource Search returned more than {MAX_PAGES} pages."
                )
        except APIError:
            raise
        except Exception as e:
            self._log.error("OCI Resource Search failed: %s", sanitize_for_log(e))
            raise APIError(f"OCI Fetch Failed: {sanitize_for_log(e)}") from e

        self._add_details(results)
        if self.exposure_on():
            self._add_exposure(results)
        if self.network_on():
            self._add_network(results)
        if self.messaging_on():
            self._add_messaging(results)
        self._log.info("Fetched %d OCI resources.", len(results))
        return results

    def _add_details(self, results: List[Dict[str, Any]]) -> None:
        """Adds to each record what OCI states of its resilience and its host
        name, for the types that state one (ADR 0087), and the capabilities the
        product reference library looks for (ADR 0090)."""
        library = self.capability_library()
        details = oci_details.OciDetails(
            self._additional_fields, self.database_client, self.cluster_client, self._log, library
        )
        found = details.read(_compartments(results))
        self.capabilities_unread = details.unread_for_now
        buckets: Dict[str, Dict[str, List[str]]] = {}
        if self.bucket_client is not None:
            reader = OciBuckets(self.bucket_client, library, self._log)
            buckets = reader.read(results)
            self.capabilities_unread = self.capabilities_unread or reader.unread_for_now
        for record in results:
            ocid = str(record.get("identifier"))
            record.update({**found.get(ocid, {}), **buckets.get(ocid, {})})

    def _add_messaging(self, results: List[Dict[str, Any]]) -> None:
        """Says on each stream what the Streaming service says of it, and adds
        the stream pools, which the search does not list (ADR 0062). Nothing
        here fails the source: what is not read says so."""
        if self.messaging_client is None:
            self._log.warning(
                "Messaging: no client of OCI Streaming; streams and stream pools are not read."
            )
            # A pool an earlier run read is not gone.
            self._state(unread_resource_types=frozenset({POOL_TYPE}))
            return
        reader = OciMessagingReader(self.messaging_client, messaging_rules(), self._log)
        read = reader.read(results, self.tenancy_id or "")
        listed = {record.get("identifier") for record in results}
        results.extend(r for r in read.records if r.get("identifier") not in listed)
        self._state(unread_resource_types=frozenset(read.unread_types))
        self._log.info("Messaging: %d OCI stream pools.", len(read.records))

    def _add_network(self, results: List[Dict[str, Any]]) -> None:
        """Adds to each record what its type's additional fields say of its place
        in the network: one more search for each network type the tenancy holds
        (ADR 0060), and for the types the search returns no detail of a listing
        through their own API. A type that cannot be read is said to be unread
        on the root of the tree; it never fails the source.
        """
        held = {_kind(record) for record in results}
        details: Dict[str, object] = {}
        for kind in OCI_NETWORK_TYPES:
            if kind not in held:
                continue
            try:
                details.update(self._additional_fields(kind))
            except Exception as e:
                self._log.warning(
                    "Network model: OCI %s resources are not reported: %s",
                    kind,
                    sanitize_for_log(e),
                )
                self._network_unread.append(kind)
                continue
            if kind in self._details_cut:
                self._log.warning(
                    "Network model: the list of OCI %s resources was truncated at %d pages.",
                    kind,
                    MAX_PAGES,
                )
                self._network_cut.append(kind)
        reader = cloud_network_oci_api.NetworkingReader(self.network_clients, self._log)
        completed, gaps = reader.read(_compartments(results))
        for ocid, stated in completed.items():
            known = details.get(ocid)
            details[ocid] = {**(known if is_json_object(known) else {}), **stated}
        self._network_unread.extend(gaps.unread)
        self._network_cut.extend(gaps.truncated)
        listed = [
            (identifier, _kind(record), record.get("compartment_id"), details.get(identifier))
            for record in results
            for identifier in [record.get("identifier")]
            if isinstance(identifier, str)
        ]
        owners = oci_interface_owners(
            [(name, place, fields) for name, kind, place, fields in listed if kind == "instance"],
            [(name, place, fields) for name, kind, place, fields in listed if kind == "vnic"],
        )
        for record in results:
            identifier = record.get("identifier")
            if not isinstance(identifier, str):
                continue
            leaves = oci_network_leaves(
                record.get("resource_type"),
                details.get(identifier),
                record.get("display_name"),
                owners.get(identifier, ""),
            )
            if leaves:
                record[cloud_network.LEAVES] = leaves

    def _add_exposure(self, results: List[Dict[str, Any]]) -> None:
        """Adds to each record what its type's additional fields say of exposure.

        The search of all resources returns no additional fields, and a query that
        returns them names one type, so this is one more search per type (ADR 0049).
        A type that cannot be read leaves its resources unjudged; it never fails
        the source.
        """
        # Search does not return the rules of a network security group, so a
        # tenancy holding one cannot be said to be closed.
        complete = not any(
            _kind(record) == OCI_NETWORK_SECURITY_GROUP.lower() for record in results
        )
        details: Dict[str, object] = {}
        for kind in OCI_DETAIL_TYPES:
            try:
                details.update(self._additional_fields(kind))
            except Exception as e:
                self._log.warning(
                    "Network exposure: OCI %s resources are not reported: %s",
                    kind,
                    sanitize_for_log(e),
                )
        # A VNIC names its instance by nothing but a private address; the two are
        # matched here, and only the instance's identifier is kept on the record.
        listed = [
            (identifier, _kind(record), record.get("compartment_id"), details.get(identifier))
            for record in results
            for identifier in [record.get("identifier")]
            if isinstance(identifier, str)
        ]
        owners = oci_owners(
            ((name, place, fields) for name, kind, place, fields in listed if kind == "instance"),
            ((place, fields) for _, kind, place, fields in listed if kind == "vnic"),
        )
        for record in results:
            identifier = record.get("identifier")
            if not isinstance(identifier, str):
                continue
            fields = details.get(identifier)
            leaves = oci_leaves(
                record.get("resource_type"),
                fields,
                complete,
                oci_owner(owners, record.get("compartment_id"), fields),
            )
            if leaves:
                record[network_exposure.LEAVES] = leaves

    def _additional_fields(self, kind: str) -> Dict[str, object]:
        """Identifier to additional fields of every resource of one type, asked
        for once in a fetch."""
        known = self._details.get(kind)
        if known is not None:
            return known
        search_details = StructuredSearchDetails(
            query=OCI_QUERY.format(type=kind), type="Structured", matching_context_type="NONE"
        )
        found: Dict[str, object] = {}
        page: Optional[str] = None
        for _ in range(MAX_PAGES):
            response = (
                self.client.search_resources(search_details, page=page)
                if page
                else self.client.search_resources(search_details)
            )
            items: List[Any] = response.data.items if response.data else []
            for item in items:
                if _gone(item):
                    continue
                found[str(item.identifier)] = getattr(item, "additional_details", None)
            page = response.next_page if getattr(response, "has_next_page", False) else None
            if not page:
                break
        else:
            self._details_cut.add(kind)
        self._details[kind] = found
        return found

    def fetch_resource_tree(self) -> List[ResourceNode]:
        return self.resource_tree_from(self.fetch_data())

    def resource_tree_from(self, data: List[Dict[str, Any]]) -> List[ResourceNode]:
        """Builds a Tenancy -> availability domain -> resource tree."""
        if not data:
            # Nothing is asked of the findings service for an empty tree.
            self.findings_read_failed = False
            return []

        tenancy = self.tenancy_id or "oci-tenancy"
        placement = self.placement_on()
        messaging = messaging_rules() if self.messaging_on() else None
        # Search returns compartments as resources, so names resolve without the
        # Identity API. A compartment outside the results keeps only its OCID.
        compartment_names = {
            str(r.get("identifier")): str(r.get("display_name") or "")
            for r in data
            if r.get("resource_type") == "Compartment" and r.get("identifier")
        }
        nodes: List[ResourceNode] = [
            ResourceNode(
                id=tenancy,
                name=f"OCI Tenancy ({tenancy[-TENANCY_LABEL_CHARS:]})",
                depth=DEPTH_TENANCY,
                source=self.source_name,
                description="OCI Tenancy (root)",
                resource_type="OCITenancy",
            )
        ]
        seen_domains: Dict[str, str] = {}
        skipped = 0
        exposure = network_exposure.Assessment(self.exposure_on())
        network = self.network_model()
        for kind in self._network_unread:
            network.unread(kind)
        for kind in self._network_cut:
            network.truncated(kind)

        for resource in data:
            res_id = resource.get("identifier")
            if not isinstance(res_id, str) or not res_id:
                skipped += 1
                continue
            domain = str(resource.get("availability_domain") or "global").lower()
            if domain not in seen_domains:
                domain_id = f"{tenancy}#{domain}"
                seen_domains[domain] = domain_id
                nodes.append(
                    ResourceNode(
                        id=domain_id,
                        name=domain,
                        depth=DEPTH_DOMAIN,
                        source=self.source_name,
                        parent_id=tenancy,
                        description=f"OCI Availability Domain: {domain}",
                        resource_type="AvailabilityDomain",
                    )
                )

            # A digest of the whole OCID: its tail alone could repeat across resources.
            res_digest = hashlib.sha256(res_id.encode("utf-8")).hexdigest()
            extra: Dict[str, Any] = {
                "oci_id": res_id,
                "compartment_id": str(resource.get("compartment_id") or ""),
                "compartment": compartment_names.get(str(resource.get("compartment_id") or ""), ""),
                "tags": resource.get("freeform_tags") or {},
            }
            defined: object = resource.get("defined_tags")
            namespaces = list(defined.values()) if is_json_object(defined) else []
            if namespaces:
                extra["defined_tags"] = defined
            # A defined tag is governed and a free-form one is not: where both
            # name an owner or a dog-tag, the defined one is read (ADR 0056).
            owner = oci_tags.defined_owner(defined)
            if owner:
                extra["owner_email"] = owner
                extra["tags"] = oci_tags.without_owner(extra["tags"])
            if self.region:
                extra["region"] = self.region
            for name in (
                oci_details.RESILIENCY_FIELD,
                STATED_HOSTS_FIELD,
                CONTROL_PLANE_FIELD,
                SYSTEM_TAGS_FIELD,
            ):
                if resource.get(name):
                    extra[name] = resource[name]
            extra.update(stated_capabilities(resource))
            stamp_dog_tag_fields(extra, *oci_tags.dog_tag_sources(extra["tags"], defined))
            if placement:
                extra.update(active_placement.oci(resource, self.region))
                if self.region:
                    # The region reaches the field a location does, as an AWS one does.
                    extra["location"] = self.region
            if messaging is not None:
                # What the resource is, and what the Streaming service said of
                # it; the search says nothing of its internals (ADR 0062).
                rule = messaging.kind(self.source_name, resource.get("resource_type"))
                read: object = resource.get(MESSAGING_RECORD)
                if rule is not None:
                    extra.update(read if is_json_object(read) else messaging.facts(rule, None))
            exposure.note(
                f"{tenancy}#{domain}#{res_digest[:RESOURCE_ID_SUFFIX_CHARS]}",
                resource.get(network_exposure.LEAVES),
                res_id,
            )
            network.note(
                f"{tenancy}#{domain}#{res_digest[:RESOURCE_ID_SUFFIX_CHARS]}",
                resource.get(cloud_network.LEAVES),
                res_id,
            )
            nodes.append(
                ResourceNode(
                    id=f"{tenancy}#{domain}#{res_digest[:RESOURCE_ID_SUFFIX_CHARS]}",
                    name=str(resource.get("display_name") or res_id.split(".")[-1]),
                    depth=DEPTH_RESOURCE,
                    source=self.source_name,
                    parent_id=seen_domains[domain],
                    description=f"OCI Resource - type: {resource.get('resource_type', 'N/A')}",
                    resource_type=str(resource.get("resource_type", "")),
                    # A field, not a tree level, so existing node IDs stay stable.
                    extra_fields=extra,
                )
            )

        if skipped:
            self._log.warning("Skipped %d OCI resources without an identifier.", skipped)
        self._stamp_connections(nodes, _compartments(data))
        if exposure.on:
            reached = exposure.finish(nodes, tenancy, self.source_name)
            self._log.info("The internet reaches %d OCI resources.", reached)
        if network.on:
            parts = network.finish(nodes, tenancy)
            self.own_network_references()
            self._log.info("The OCI network model holds %d components.", parts)
        self._log.info(
            "Built resource tree: %d nodes (%d availability domains).",
            len(nodes),
            len(seen_domains),
        )
        return with_findings(
            "oci",
            nodes,
            self._flags,
            self._log,
            lambda _: findings_readers.oci_records(self.security_findings_client, self.tenancy_id),
            reader=self,
            state_former_names=self._state_more_former_names,
            resources_before=self.read_report().former_names,
        )


def _gone(item: object) -> bool:
    """Whether a search result is of a resource that no longer exists. One
    being deleted, or whose deletion is scheduled, still does."""
    return str(getattr(item, "lifecycle_state", None)).lower() in GONE_STATES


def _kind(record: Mapping[str, Any]) -> str:
    return str(record.get("resource_type") or "").lower()


def _compartments(records: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """The compartments that hold a resource of each type."""
    held: Dict[str, List[str]] = {}
    for record in records:
        compartment = record.get("compartment_id")
        if isinstance(compartment, str) and compartment:
            held.setdefault(_kind(record), []).append(compartment)
    return held
