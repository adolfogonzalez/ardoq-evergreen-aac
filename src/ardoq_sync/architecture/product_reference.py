"""The reference architecture of each technology product an estate holds.

Every tree the sync pushes is folded into one model: for each technology product
its instances were stamped with, how many there are, where they run, which
applications and technology products of the CMDB their dog-tags name, the
products they connect to and, where a product reference library describes the
product, how many instances use each of its capabilities. The model is drawn at
two C4 levels and no deeper: a product and what surrounds it (level 1), and for
a product the library describes, its capabilities (level 2). A hardware model
of the CMDB is a product at level 1 only (ADR 0037).

Nothing here is written by hand or read from a vendor: a product no instance was
read for is not in the model, and a capability no property shows is not in use.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from ardoq_sync.architecture.product_capabilities import (
    CAPABILITIES_FIELD,
    CapabilityLibrary,
    ProductReference,
)
from ardoq_sync.architecture.technology_products import declared_region, slug
from ardoq_sync.csdm import HARDWARE_PRODUCT_MODEL_TYPE
from ardoq_sync.models import C4Level, ResourceNode
from ardoq_sync.source_descriptors import SERVICENOW_SOURCE
from ardoq_sync.utils.dog_tag import (
    DOG_TAG_APM_ALL_FIELD,
    DOG_TAG_APM_FIELD,
    DOG_TAG_TRMP_ALL_FIELD,
    DOG_TAG_TRMP_FIELD,
    DogTag,
)
from ardoq_sync.utils.json_types import is_json_array

SOURCE_NAME = "ProductReference"

VENDOR_TYPE = "ProductVendor"
PRODUCT_TYPE = "ReferenceProduct"
CAPABILITY_TYPE = "ProductCapability"

DEPTH_VENDOR = 0
DEPTH_PRODUCT = 1
DEPTH_CAPABILITY = 2

LEVEL_CONTEXT = 1
LEVEL_CAPABILITIES = 2

HARDWARE_CATEGORY = "Hardware"
UNKNOWN_VENDOR = "Unknown vendor"

MAX_PRODUCTS = 2000
MAX_SAMPLE_INSTANCES = 5
MAX_REGIONS = 100
MAX_APPLICATIONS = 200
MAX_RELATED = 100


class ProductReferenceLimitError(ValueError):
    """More products than one reference model holds."""


@dataclass
class _Product:
    product_id: str
    name: str
    vendor: str
    category: str
    hardware: bool = False
    model_number: Optional[str] = None
    instances: int = 0
    sample: List[str] = field(default_factory=list[str])
    regions: Set[str] = field(default_factory=set[str])
    applications: Set[str] = field(default_factory=set[str])
    technology_products: Set[str] = field(default_factory=set[str])
    related: Set[str] = field(default_factory=set[str])
    # Instances a connector read capabilities for, and how many use each.
    observed: int = 0
    in_use: Dict[str, int] = field(default_factory=dict[str, int])

    def add_name(self, name: str) -> None:
        if name and name not in self.sample:
            self.sample = sorted([*self.sample, name])[:MAX_SAMPLE_INSTANCES]


def _keys(extra: Dict[str, Any], one: str, every: str) -> List[str]:
    listed: object = extra.get(every)
    found = [key for key in listed if isinstance(key, str) and key] if is_json_array(listed) else []
    first: object = extra.get(one)
    if isinstance(first, str) and first and first not in found:
        found.append(first)
    return found


def _text(extra: Dict[str, Any], name: str) -> Optional[str]:
    value: object = extra.get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _targets(node: ResourceNode) -> Iterable[str]:
    yield from node.connections
    for target, _ in node.relationships:
        yield target


def vendor_id(vendor: str) -> str:
    return f"product-vendor-{slug(vendor) or 'unknown'}"


def capability_node_id(product_id: str, capability_id: str) -> str:
    return f"{product_id}-capability-{capability_id}"


class ProductReferenceModel:
    """One run's products, folded from each tree as it is pushed."""

    def __init__(self, library: CapabilityLibrary) -> None:
        self._library = library
        self._products: Dict[str, _Product] = {}

    def __len__(self) -> int:
        return len(self._products)

    def _product(self, product_id: str, name: str, vendor: str, category: str) -> _Product:
        product = self._products.get(product_id)
        if product is None:
            if len(self._products) >= MAX_PRODUCTS:
                raise ProductReferenceLimitError(
                    f"The inventory holds more than {MAX_PRODUCTS} technology products."
                )
            product = self._products[product_id] = _Product(product_id, name, vendor, category)
        return product

    def _hardware(self, node: ResourceNode) -> _Product:
        """A hardware model of the CMDB as a product, known by its maker and model."""
        extra = node.extra_fields
        vendor = _text(extra, "vendor") or UNKNOWN_VENDOR
        model_number = _text(extra, "model_number")
        product = self._product(
            f"product-hardware-{slug(f'{vendor} {model_number or node.name}')}",
            node.name,
            vendor,
            HARDWARE_CATEGORY,
        )
        product.hardware = True
        product.model_number = product.model_number or model_number
        product.technology_products.update(_keys(extra, DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD))
        return product

    def _instance(self, node: ResourceNode, product_id: str) -> _Product:
        extra = node.extra_fields
        product = self._product(
            product_id,
            _text(extra, "technology_product") or product_id,
            _text(extra, "technology_vendor") or UNKNOWN_VENDOR,
            _text(extra, "technology_category") or "",
        )
        product.instances += 1
        product.add_name(node.name)
        region = declared_region({"extra_fields": extra})
        if region and len(product.regions) < MAX_REGIONS:
            product.regions.add(region)
        product.applications.update(_keys(extra, DOG_TAG_APM_FIELD, DOG_TAG_APM_ALL_FIELD))
        product.technology_products.update(_keys(extra, DOG_TAG_TRMP_FIELD, DOG_TAG_TRMP_ALL_FIELD))
        capabilities: object = extra.get(CAPABILITIES_FIELD)
        if is_json_array(capabilities):
            product.observed += 1
            for capability in capabilities:
                if isinstance(capability, str):
                    product.in_use[capability] = product.in_use.get(capability, 0) + 1
        return product

    def add_tree(self, source: str, nodes: Sequence[ResourceNode]) -> None:
        """Folds one source's tree, as it was pushed with its products stamped, into
        the model. The CMDB's own records are no instances: of them only a hardware
        model is a product, counted by the records that name it."""
        if source == SOURCE_NAME:
            return
        by_node: Dict[str, _Product] = {}
        for node in nodes:
            if source == SERVICENOW_SOURCE:
                if node.resource_type == HARDWARE_PRODUCT_MODEL_TYPE:
                    by_node[node.id] = self._hardware(node)
                continue
            product_id = _text(node.extra_fields, "technology_product_id")
            if product_id:
                by_node[node.id] = self._instance(node, product_id)
        for node in nodes:
            own = by_node.get(node.id)
            for target in _targets(node):
                other = by_node.get(target)
                if other is None or other is own:
                    continue
                if own is not None:
                    own.related.add(other.product_id)
                elif other.hardware:
                    # A record of the CMDB that names its hardware model.
                    other.instances += 1
                    other.add_name(node.name)

    def _product_node(
        self, product: _Product, reference: Optional[ProductReference]
    ) -> ResourceNode:
        applications = sorted(product.applications)
        extra: Dict[str, Any] = {
            "technology_product": product.name,
            "technology_product_id": product.product_id,
            "technology_vendor": product.vendor,
            "reference_level": LEVEL_CAPABILITIES if reference else LEVEL_CONTEXT,
            "instance_count": product.instances,
            "sample_instances": list(product.sample),
            "instance_regions": sorted(product.regions),
            "application_count": len(applications),
        }
        if product.category:
            extra["technology_category"] = product.category
        if product.model_number:
            extra["model_number"] = product.model_number
        if reference:
            extra["reference_documents"] = list(reference.documents)
            extra["capabilities_observed_instances"] = product.observed
        known = [other for other in sorted(product.related) if other in self._products]
        return ResourceNode(
            id=product.product_id,
            name=product.name,
            depth=DEPTH_PRODUCT,
            source=SOURCE_NAME,
            parent_id=vendor_id(product.vendor),
            description=(
                f"{product.name}: {product.instances} instances in the inventory."
                if product.instances
                else f"{product.name}: no instance in the inventory."
            ),
            resource_type=PRODUCT_TYPE,
            c4_level=C4Level.CONTEXT.value,
            extra_fields=extra,
            connections=known[:MAX_RELATED],
        )

    @staticmethod
    def _capability_nodes(product: _Product, reference: ProductReference) -> List[ResourceNode]:
        return [
            ResourceNode(
                id=capability_node_id(product.product_id, capability.capability_id),
                name=capability.name,
                depth=DEPTH_CAPABILITY,
                source=SOURCE_NAME,
                parent_id=product.product_id,
                description=capability.description,
                resource_type=CAPABILITY_TYPE,
                c4_level=C4Level.CONTAINER.value,
                extra_fields={
                    "technology_product_id": product.product_id,
                    "capability_in_use": product.in_use.get(capability.capability_id, 0) > 0,
                    "instances_in_use": product.in_use.get(capability.capability_id, 0),
                    "instances_observed": product.observed,
                    "source_property": capability.source_property,
                },
            )
            for capability in reference.capabilities
        ]

    def dog_tags(self) -> Dict[str, DogTag]:
        """Each product's keys, by its ID: the applications that use it and the
        technology products of the CMDB it is, so the dog-tag links reach a product
        as they reach an instance. A product whose instances carry none has none."""
        tags: Dict[str, DogTag] = {}
        for product in self._products.values():
            applications = sorted(product.applications)[:MAX_APPLICATIONS]
            if applications or product.technology_products:
                tags[product.product_id] = DogTag(
                    apm=tuple(applications),
                    trmp=tuple(sorted(product.technology_products)),
                    raw=("instances",),
                )
        return tags

    def tree(self) -> List[ResourceNode]:
        """Each vendor, its products and their capabilities, in name order."""
        nodes: List[ResourceNode] = []
        products = sorted(self._products.values(), key=lambda p: (p.vendor, p.product_id))
        seen: Set[str] = set()
        for product in products:
            root = vendor_id(product.vendor)
            if root not in seen:
                seen.add(root)
                nodes.append(
                    ResourceNode(
                        id=root,
                        name=product.vendor,
                        depth=DEPTH_VENDOR,
                        source=SOURCE_NAME,
                        description=f"Technology products of {product.vendor}.",
                        resource_type=VENDOR_TYPE,
                    )
                )
            reference = None if product.hardware else self._library.get(product.product_id)
            nodes.append(self._product_node(product, reference))
            if reference:
                nodes.extend(self._capability_nodes(product, reference))
        return nodes
