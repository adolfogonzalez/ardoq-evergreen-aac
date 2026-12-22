"""This run's discovered cloud and VMware resources, by the IDs runtime bindings name.

A deployment or infrastructure node of the architecture model declares the
resource it is with ``runtime: {provider, resourceId}``. As the sync pushes the
AWS, Azure, GCP, OCI and VMware trees, each is indexed here under the identifier
its connector records, lower-cased as the drift engine compares them. The
architecture tree is pushed after them, so its bound nodes can be hydrated with
what the inventory says about their resources, and the runtime links reconciled
to the components those trees pushed.

A resource is indexed under every ID another system may know it by: VMware
machines by their instance UUID too, AWS resources by their ARN and its resource
part, and Ansible hosts by their address, FQDN and name. ServiceNow Discovery CIs
name resources those ways (ADR 0022).

The ServiceNow tree is pushed first. What its configuration items say is
installed on a resource, and the CVE IDs its vulnerable items name, are kept
here by the resource each item names, so the node another source reads of that
resource is given them before threat intelligence looks them up (ADR 0032).
"""

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Tuple

from ardoq_sync.architecture.c4 import RuntimeBinding
from ardoq_sync.architecture.drift import arn_tail, gcp_alias_keys, resource_key
from ardoq_sync.architecture.technology_products import TECHNOLOGY_FIELDS, declared_region
from ardoq_sync.default_registries import PLACEMENT_ATTRIBUTES
from ardoq_sync.models import ResourceNode
from ardoq_sync.source_descriptors import ANSIBLE_SOURCE as ANSIBLE_SOURCE
from ardoq_sync.source_descriptors import SOURCES_BY_NAME, provider_sources
from ardoq_sync.utils.json_types import is_json_array, is_json_object
from ardoq_sync.utils.serial_numbers import serial_key

# Runtime provider -> the source name of the connector that discovers it.
PROVIDER_SOURCES: Mapping[str, str] = provider_sources()
# The same the other way about: the provider of each such source.
SOURCE_PROVIDERS: Mapping[str, str] = {
    source: provider for provider, source in PROVIDER_SOURCES.items()
}
# The configuration management source ServiceNow Discovery CIs name hosts of; not a
# runtime provider a manifest binds to.
ANSIBLE_PROVIDER = SOURCES_BY_NAME[ANSIBLE_SOURCE].provider
_HOST_FIELDS = ("ansible_host", "fqdn")
# The most technologies and CVE IDs a node holds once it is hydrated.
MAX_NODE_TECHNOLOGIES = 50
MAX_NODE_VULNERABILITIES = 200
_RUNTIME_BINDINGS_FIELD = "runtime_bindings"
_SERIAL_FIELD = "serial_number"


def resource_keys(provider: str, node: ResourceNode) -> Tuple[str, ...]:
    """Every lower-cased ID ``node`` is known by: its provider ID first, then a VMware
    instance UUID, an AWS ARN and its resource part, or a Google Cloud asset name
    without its service."""
    primary = resource_key(provider, node.extra_fields)
    if primary is None:
        return ()
    keys = [primary]
    fields = node.extra_fields
    if provider == "vmware" and isinstance(fields.get("instance_uuid"), str):
        keys.append(str(fields["instance_uuid"]).lower())
    properties: object = fields.get("properties")
    arn = properties.get("Arn") if is_json_object(properties) else None
    if provider == "aws" and isinstance(arn, str) and arn.lower().startswith("arn:aws"):
        keys += [arn.lower(), arn_tail(arn).lower()]
    if provider == "gcp":
        keys += gcp_alias_keys(fields.get("full_name"))
    return tuple(dict.fromkeys(keys))


RuntimeLink = Tuple[ResourceNode, RuntimeBinding]


@dataclass(frozen=True)
class SoftwareInputs:
    """What a ServiceNow configuration item says of the resource it names: the
    technologies installed on it and the CVE IDs of its open vulnerable items."""

    technologies: Tuple[Mapping[str, str], ...]
    known_vulnerabilities: Tuple[str, ...]


class RuntimeResourceIndex:
    """The pushed trees of the runtime providers, each indexed by resource key."""

    def __init__(self) -> None:
        self._resources: Dict[str, Dict[str, ResourceNode]] = {}
        self._hosts: Optional[Dict[str, ResourceNode]] = None
        self._hosts_by_serial: Dict[str, ResourceNode] = {}
        self._inputs: Dict[str, SoftwareInputs] = {}
        self._inputs_by_serial: Dict[str, SoftwareInputs] = {}
        # Whether a ServiceNow tree of this run was kept: none says nothing of what
        # is installed, which is not the same as saying nothing is.
        self.has_inventory = False

    def add_tree(self, source: str, nodes: Iterable[ResourceNode]) -> None:
        """Indexes a source's pushed tree: a runtime provider's resources, or Ansible's
        hosts; any other source is ignored. A later tree of the same source replaces
        the earlier one."""
        if source == ANSIBLE_SOURCE:
            self._hosts, self._hosts_by_serial = _host_index(nodes)
            return
        provider = SOURCE_PROVIDERS.get(source)
        if provider is None:
            return
        index: Dict[str, ResourceNode] = {}
        for node in nodes:
            for key in resource_keys(provider, node):
                index.setdefault(key, node)
        self._resources[provider] = index

    def add_inventory(self, nodes: Iterable[ResourceNode]) -> None:
        """Keeps what each ServiceNow configuration item of a pushed tree says is
        installed on, and open against, the resources it names. Where two items
        name one resource, the first in the tree is kept. A later tree replaces
        the earlier one."""
        self._inputs = {}
        self._inputs_by_serial = {}
        self.has_inventory = True
        for node in nodes:
            if not (node.technologies or node.known_vulnerabilities):
                continue
            inputs = SoftwareInputs(
                tuple(dict(technology) for technology in node.technologies),
                tuple(node.known_vulnerabilities),
            )
            bindings: object = node.extra_fields.get(_RUNTIME_BINDINGS_FIELD)
            for binding in bindings if is_json_array(bindings) else ():
                self._inputs.setdefault(str(binding).lower(), inputs)
            serial = serial_key(node.extra_fields.get(_SERIAL_FIELD))
            if serial is not None:
                self._inputs_by_serial.setdefault(serial, inputs)

    def software_inputs(
        self, provider: str, keys: Iterable[str], serial: Optional[str] = None
    ) -> Optional[SoftwareInputs]:
        """What a ServiceNow item says of the resource known to ``provider`` by one
        of ``keys``, or to anyone by ``serial``; None when no item names it."""
        for key in keys:
            found = self._inputs.get(f"{provider}|{key.lower()}")
            if found is not None:
                return found
        return self._inputs_by_serial.get(serial) if serial is not None else None

    def host_by_serial(self, serial: object) -> Optional[ResourceNode]:
        """The Ansible host whose hardware has the serial number ``serial``."""
        key = serial_key(serial)
        return self._hosts_by_serial.get(key) if key is not None else None

    @property
    def discovered_providers(self) -> FrozenSet[str]:
        """The runtime providers, and Ansible, whose tree was pushed this run."""
        ansible = frozenset({ANSIBLE_PROVIDER}) if self._hosts is not None else frozenset[str]()
        return self.providers | ansible

    def discovered(self, provider: str, resource_id: str) -> Optional[ResourceNode]:
        """The node a provider's tree, or Ansible's, holds under ``resource_id``."""
        if provider == ANSIBLE_PROVIDER:
            return (self._hosts or {}).get(resource_id.lower())
        return self._resources.get(provider, {}).get(resource_id.lower())

    def resources(self, provider: str) -> Tuple[ResourceNode, ...]:
        """Each node of a provider's pushed tree that has a key, once."""
        held = self._resources.get(provider, {})
        return tuple({node.id: node for node in held.values()}.values())

    @property
    def providers(self) -> FrozenSet[str]:
        """The providers whose tree was pushed this run."""
        return frozenset(self._resources)

    def resolve(self, binding: RuntimeBinding) -> Optional[ResourceNode]:
        """The discovered node ``binding`` names, or None, also when its provider's tree
        was not pushed this run."""
        return self._resources.get(binding.provider, {}).get(binding.key[1])


def _host_names(node: ResourceNode) -> List[str]:
    names = [node.extra_fields.get(name) for name in _HOST_FIELDS] + [node.name]
    return [name.strip().lower() for name in names if isinstance(name, str) and name.strip()]


def _host_index(
    nodes: Iterable[ResourceNode],
) -> Tuple[Dict[str, ResourceNode], Dict[str, ResourceNode]]:
    """Ansible hosts by their lower-cased address, FQDN and name, and by the
    serial number of their hardware."""
    hosts: Dict[str, ResourceNode] = {}
    by_serial: Dict[str, ResourceNode] = {}
    for node in nodes:
        if node.resource_type != "AWXHost":
            continue
        for name in _host_names(node):
            hosts.setdefault(name, node)
        serial = serial_key(node.extra_fields.get(_SERIAL_FIELD))
        if serial is not None:
            by_serial.setdefault(serial, node)
    return hosts, by_serial


def binding_names(source: str, node: ResourceNode) -> Tuple[Tuple[str, ...], Optional[str]]:
    """The ``provider|id`` names a ServiceNow configuration item may know ``node``
    by, as its runtime bindings spell them, and the serial number of its hardware:
    a runtime provider's resource by its IDs, an Ansible host by its address, FQDN
    and name. Neither for a node that is no resource, such as a region, and for a
    node of any other source."""
    provider = SOURCE_PROVIDERS.get(source)
    if provider is not None:
        return tuple(f"{provider}|{key}" for key in resource_keys(provider, node)), None
    if source == ANSIBLE_SOURCE and node.resource_type == "AWXHost":
        names = tuple(f"{ANSIBLE_PROVIDER}|{name}" for name in _host_names(node))
        return names, serial_key(node.extra_fields.get(_SERIAL_FIELD))
    return (), None


def hydrate_runtime_nodes(bindings: Sequence[RuntimeLink], index: RuntimeResourceIndex) -> int:
    """Stamps each bound node with its runtime provider and resource ID and, when this
    run discovered the resource, its name, region and technology product. A field the
    node already has, such as one its declaration sets, is never replaced. Returns how
    many bindings matched a discovered resource."""
    matched = 0
    for node, binding in bindings:
        fields = node.extra_fields
        fields.setdefault("runtime_provider", binding.provider)
        fields.setdefault("runtime_resource_id", binding.resource_id)
        resource = index.resolve(binding)
        if resource is None:
            continue
        matched += 1
        fields.setdefault("runtime_resource_name", resource.name)
        region = declared_region({"extra_fields": resource.extra_fields})
        if region is not None:
            fields.setdefault("runtime_region", region)
        # Where the resource is active, when its connector read it (ADR 0033).
        for name in (*TECHNOLOGY_FIELDS, *PLACEMENT_ATTRIBUTES):
            value = resource.extra_fields.get(name)
            if value is not None:
                fields.setdefault(name, value)
    return matched


def _technology_key(technology: Mapping[str, str]) -> Tuple[str, str]:
    return str(technology.get("name", "")).lower(), str(technology.get("version", "")).lower()


def _take(node: ResourceNode, inputs: SoftwareInputs) -> bool:
    """Adds to ``node`` the technologies and CVE IDs of ``inputs`` it lacks, up to
    the most a node holds. What the node has is kept, and its lists are replaced,
    never changed in place. Returns whether anything was added."""
    held = {_technology_key(technology) for technology in node.technologies}
    technologies = list(node.technologies)
    for technology in inputs.technologies:
        if len(technologies) >= MAX_NODE_TECHNOLOGIES:
            break
        key = _technology_key(technology)
        if key not in held:
            held.add(key)
            technologies.append(dict(technology))
    known = set(node.known_vulnerabilities)
    vulnerabilities = list(node.known_vulnerabilities)
    for cve_id in inputs.known_vulnerabilities:
        if len(vulnerabilities) >= MAX_NODE_VULNERABILITIES:
            break
        if cve_id not in known:
            known.add(cve_id)
            vulnerabilities.append(cve_id)
    added = len(technologies) > len(node.technologies) or len(vulnerabilities) > len(
        node.known_vulnerabilities
    )
    if added:
        node.technologies = technologies
        node.known_vulnerabilities = vulnerabilities
    return added


def takes_software_inputs(source: str, bindings: Sequence[RuntimeLink] = ()) -> bool:
    """Whether ``hydrate_software_inputs`` may give this tree anything: it is a
    runtime provider's, Ansible's, or has nodes bound to a runtime resource."""
    return source in SOURCE_PROVIDERS or source == ANSIBLE_SOURCE or bool(bindings)


def hydrate_software_inputs(
    source: str,
    nodes: Sequence[ResourceNode],
    index: RuntimeResourceIndex,
    bindings: Sequence[RuntimeLink] = (),
) -> int:
    """Gives each node of a runtime provider's tree, or of Ansible's, the
    technologies and CVE IDs a ServiceNow configuration item of this run holds
    for the resource the node is; and each bound node of ``bindings`` those of
    the resource it is bound to. No other field is copied: an item's counts and
    status stay on the item. Returns how many nodes were given something."""
    hydrated = 0
    provider = SOURCE_PROVIDERS.get(source)
    if provider is not None or source == ANSIBLE_SOURCE:
        for node in nodes:
            if provider is not None:
                inputs = index.software_inputs(provider, resource_keys(provider, node))
            elif node.resource_type == "AWXHost":
                inputs = index.software_inputs(
                    ANSIBLE_PROVIDER,
                    _host_names(node),
                    serial_key(node.extra_fields.get(_SERIAL_FIELD)),
                )
            else:
                inputs = None
            if inputs is not None and _take(node, inputs):
                hydrated += 1
    for node, binding in bindings:
        inputs = index.software_inputs(binding.provider, (binding.key[1],))
        if inputs is not None and _take(node, inputs):
            hydrated += 1
    return hydrated
