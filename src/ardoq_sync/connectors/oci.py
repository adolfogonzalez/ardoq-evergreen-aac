import hashlib
import logging
from typing import Any, Dict, List, Mapping, Optional

from ardoq_sync.config import Config
from ardoq_sync.connectors import active_placement, network_exposure
from ardoq_sync.connectors.base import SourceConnector
from ardoq_sync.connectors.network_exposure_sources import (
    OCI_DETAIL_TYPES,
    OCI_NETWORK_SECURITY_GROUP,
    OCI_QUERY,
    oci_leaves,
    oci_owner,
    oci_owners,
)
from ardoq_sync.engine_settings import EngineSettings
from ardoq_sync.models import ResourceNode
from ardoq_sync.security_findings import readers as findings_readers
from ardoq_sync.security_findings.attach import FindingsReader, findings_on, with_findings
from ardoq_sync.utils.dog_tag import stamp_dog_tag_fields
from ardoq_sync.utils.exceptions import APIError
from ardoq_sync.utils.feature_flags import FF_CONNECTOR_OCI
from ardoq_sync.utils.json_types import is_json_object
from ardoq_sync.utils.optional_imports import optional
from ardoq_sync.utils.security import sanitize_for_log

oci = optional("oci")
# Importing the submodules also makes oci.resource_search available on the package.
StructuredSearchDetails = optional("oci.resource_search.models", "StructuredSearchDetails")
OciSigner = optional("oci.signer", "Signer")

RESOURCE_SEARCH_QUERY = "query all resources"
TENANCY_LABEL_CHARS = 8
RESOURCE_ID_SUFFIX_CHARS = 12

DEPTH_TENANCY = 0
DEPTH_DOMAIN = 1
DEPTH_RESOURCE = 2
# Hard stop for paging, as the other connectors have.
MAX_PAGES = 1000
# The tags an owner is read from (OWNER_EMAIL_KEYS reads them among the free-form tags).
OWNER_TAGS = ("Owner", "owner_email")


def defined_owner(freeform: Mapping[str, Any], defined: object) -> str:
    """The owner a defined tag names when no free-form tag does. A tag a
    compartment requires is a defined one, and the owner is otherwise read from
    the free-form tags alone. Namespaces are taken in name order."""
    if any(freeform.get(name) for name in OWNER_TAGS) or not is_json_object(defined):
        return ""
    for _, namespace in sorted(defined.items()):
        if not is_json_object(namespace):
            continue
        for name in OWNER_TAGS:
            value: object = namespace.get(name)
            if isinstance(value, str) and value.strip():
                return value.strip()
    return ""


class OCIConnector(SourceConnector, FindingsReader):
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

    def close(self) -> None:
        base_client = getattr(self.client, "base_client", None)
        oci_session = getattr(base_client, "session", None)
        close_session = getattr(oci_session, "close", None)
        close_client = getattr(self.client, "close", None)
        try:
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
        cloud_guard = getattr(oci, "cloud_guard", None)
        if findings_on(flags) and cloud_guard is not None:
            # Cloud Guard, signed as the resource search is (ADR 0048).
            connector.security_findings_client = cloud_guard.CloudGuardClient(
                config=oci_config, signer=signer
            )
        return connector

    def get_ardoq_workspace_id(self) -> str:
        # Never empty: create() builds no connector without it.
        return self.settings.oci_ardoq_workspace_id or ""

    def fetch_data(self) -> List[Dict[str, Any]]:
        if self.client is None or StructuredSearchDetails is None:
            self._log.warning("OCI Search client not available - skipping OCI fetch.")
            return []
        if not self.tenancy_id:
            self._log.warning("OCI tenancy_id not resolved - skipping OCI fetch.")
            return []

        results: List[Dict[str, Any]] = []
        try:
            search_details = StructuredSearchDetails(
                query=RESOURCE_SEARCH_QUERY, type="Structured", matching_context_type="NONE"
            )
            page: Optional[str] = None
            placement = self.placement_on()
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
                    }
                    for item in items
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

        if self.exposure_on():
            self._add_exposure(results)
        self._log.info("Fetched %d OCI resources.", len(results))
        return results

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
        """Identifier to additional fields of every resource of one type."""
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
                found[str(item.identifier)] = getattr(item, "additional_details", None)
            page = response.next_page if getattr(response, "has_next_page", False) else None
            if not page:
                break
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
            owner = defined_owner(extra["tags"], defined)
            if owner:
                extra["owner_email"] = owner
            if self.region:
                extra["region"] = self.region
            stamp_dog_tag_fields(extra, extra["tags"], *namespaces)
            if placement:
                extra.update(active_placement.oci(resource, self.region))
            exposure.note(
                f"{tenancy}#{domain}#{res_digest[:RESOURCE_ID_SUFFIX_CHARS]}",
                resource.get(network_exposure.LEAVES),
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
        if exposure.on:
            reached = exposure.finish(nodes, tenancy, self.source_name)
            self._log.info("The internet reaches %d OCI resources.", reached)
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
        )


def _kind(record: Mapping[str, Any]) -> str:
    return str(record.get("resource_type") or "").lower()
