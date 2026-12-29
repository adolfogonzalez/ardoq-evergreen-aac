"""Every feature behind a flag, described once (ADR 0066).

A feature that is read, written or wanted only while a flag is on is one
``Feature`` row here. The lists the engine needs are built from the rows, so
they cannot disagree:

- the flag each flag needs (``FLAG_NEEDS``), which ``in_effect`` reads;
- the attributes and type registry keys the sync leaves alone while a flag is
  off (``GATED_DEFAULTS``, ``GATED_TYPE_DEFAULTS``; ``ardoq_sync.sync.gated_defaults``);
- the products the Ardoq blueprint and the readiness check are switched on by
  (``PRODUCTS``, ``PRODUCT_FLAGS``; ``ardoq_sync.sync.ardoq_readiness``).

The rows are in the order the products have always been listed in: the order a
deployment names them and the blueprint reports them. A run asks the flag
service for the flags of ``GATED_DEFAULTS`` and ``PRODUCT_FLAGS`` in the order
of each, and names the first it could not read, so both keep the order they
always had (``read_order``). The use-case catalogue and the blueprint
(``ardoq_sync.architecture.ardoq_use_cases``, ``ardoq_sync.architecture.ardoq_blueprint``)
read their products and the sources each brings from here (``PRODUCTS``,
``PRODUCT_SOURCES``). One place still names the products itself, because it
cannot load this module: the bootstrap, which runs without the package
(ADR 0013); ``tests/test_feature_manifest.py`` holds its copy to the rows.

The keys of the flags are in ``ardoq_sync.utils.flag_keys``, which imports
nothing. This module imports no flag client: it is loaded wherever the rows are
read, with or without the client's libraries.
"""

import re
from dataclasses import dataclass
from typing import Dict, Mapping, Optional, Protocol, Sequence, Tuple

from ardoq_sync.architecture.cloud_network_catalogue import NETWORK_ATTRIBUTES
from ardoq_sync.architecture.network_exposure_catalogue import NETWORK_EXPOSURE_ATTRIBUTES
from ardoq_sync.architecture.scorecard_fields import ALL_ATTRIBUTES as SCORECARD_ATTRIBUTES
from ardoq_sync.architecture_decisions import GOVERNS_REFERENCE_SETTING, PRODUCT_DECISIONS
from ardoq_sync.aws_iam_attributes import (
    AWS_IAM_ATTRIBUTES,
    PRODUCT_AWS_IDENTITY,
)
from ardoq_sync.aws_iam_attributes import AWS_IAM_SOURCE_NAME as AWS_IAM_SOURCE
from ardoq_sync.azure_migrate_fields import (
    AZURE_MIGRATE_ATTRIBUTES,
    AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES,
    DEPENDENCY_REFERENCE_SETTING,
    PRODUCT_AZURE_MIGRATE,
    PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
)
from ardoq_sync.cmdb_first.attributes import CMDB_FIRST_ATTRIBUTES, PRODUCT_CMDB
from ardoq_sync.data_architecture.model import DATA_ARCHITECTURE_REGISTRY
from ardoq_sync.default_registries import (
    BUSINESS_ARCHITECTURE_ATTRIBUTES,
    DECISION_ATTRIBUTES,
    DEFAULT_ATTRIBUTE_REGISTRY,
    DEFAULT_TYPE_REGISTRY,
    MANAGED_BY_CODE_ATTRIBUTES,
    PLACEMENT_ATTRIBUTES,
    PRODUCT_BUSINESS,
    PRODUCT_DATA,
    PRODUCT_EXPOSURE,
    PRODUCT_FINDINGS,
    PRODUCT_HAM,
    PRODUCT_MESSAGING,
    PRODUCT_NETWORK,
    PRODUCT_ROTATION,
    PRODUCT_SAM,
    PRODUCT_SCORECARD,
    PRODUCT_VR,
    ROTATION_POSTURE,
    TERRAFORM_GOVERNANCE_ATTRIBUTES,
    TERRAFORM_LINK_ATTRIBUTES,
)
from ardoq_sync.entra_attributes import ENTRA_ATTRIBUTES
from ardoq_sync.entrio_attributes import NAME_ATTRIBUTES, PRODUCT_NAMES, VENDOR_ATTRIBUTES
from ardoq_sync.gcp_identity_attributes import GCP_IDENTITY_ATTRIBUTES, PRODUCT_GCP_IDENTITY
from ardoq_sync.gcp_identity_attributes import SOURCE as GCP_IDENTITY_SOURCE
from ardoq_sync.identity_attributes import PRODUCT_IDENTITY
from ardoq_sync.kubernetes_attributes import KUBERNETES_CLUSTER_ATTRIBUTES, PRODUCT_KUBERNETES
from ardoq_sync.lucid_design_attributes import DESIGN_ATTRIBUTES, PRODUCT_DESIGN
from ardoq_sync.merged_attributes import MERGED_RECORD_ATTRIBUTES, PRODUCT_MERGED
from ardoq_sync.messaging.model import MESSAGING_ATTRIBUTES, MESSAGING_TYPES
from ardoq_sync.oci_identity_attributes import OCI_IDENTITY_ATTRIBUTES, PRODUCT_OCI_IDENTITY
from ardoq_sync.oci_identity_attributes import SOURCE as OCI_IDENTITY_SOURCE
from ardoq_sync.openshift_attributes import (
    OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES,
    OPENSHIFT_PLATFORM_ATTRIBUTES,
    PRODUCT_CLUSTER_MANAGER,
    PRODUCT_OPENSHIFT,
)
from ardoq_sync.security_findings.catalog import ATTRIBUTES as SECURITY_FINDINGS_ATTRIBUTES
from ardoq_sync.utils.flag_keys import (
    FF_CONNECTOR_ARCHITECTURE_SCORECARD,
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_CONNECTOR_LUCIDCHART,
    FF_CONNECTOR_OCI_IDENTITY,
    FF_FEATURE_CANONICAL_DATA_MODEL,
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_KUBERNETES_OPENSHIFT,
    FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
    FF_FEATURE_MERGED_RECORD,
    FF_FEATURE_MESSAGING_INTERNALS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
    FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_TERRAFORM_GOVERNANCE,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
)
from ardoq_sync.vmware_property_fields import PRODUCT_VMWARE_PLATFORM, VMWARE_PROPERTY_ATTRIBUTES


class FlagReader(Protocol):
    """What the rows ask of a source of flags: one flag's answer. The flag
    client and its doubles give it; naming it here keeps this module free of
    the client's libraries."""

    def is_enabled(self, flag_key: str, default: bool = False) -> bool: ...


_FLAG = re.compile(r"^(?:connector|feature)\.[a-z][a-z0-9_]*\.enabled$")
# A product name as a deployment writes it in its parameter file.
PRODUCT_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class FeatureManifestError(ValueError):
    """The rows below contradict themselves; raised when the module loads."""


@dataclass(frozen=True)
class OwnedReference:
    """A reference type a feature's sources write between the components of
    their own tree and own there: one that two whole reads no longer state is
    removed. ``setting`` is the engine setting that holds the type, and
    ``sources`` the sources that may own it."""

    setting: str
    sources: Tuple[str, ...]


@dataclass(frozen=True)
class Feature:
    """A feature behind a flag.

    ``flag`` is off by default. ``needs`` is a flag that must be on too: the
    feature is read, written and wanted only with both. ``product`` is the
    name a deployment switches the feature's Ardoq fields and types on by, for
    a feature the blueprint asks a workspace for. ``attributes`` are the
    default attributes only this feature writes, and ``types`` the type
    registry keys only it gives a component type to: the sync leaves both
    alone while the flag is off. An attribute several features write is in
    each of their rows. ``owned_reference`` is a reference type the feature's
    sources own inside their tree: it is none of the sync's while the feature
    is off, and with it on no other setting may hold the same type.
    ``sources`` are the sources a workspace is asked for only while the
    feature's product is on: with the product off, the workspace's requirement
    is what it was without them. ``carriers`` names a source that writes a
    default attribute only while the flag is on, of an attribute other sources
    always write: with the flag off the sync does not own the field on that
    source's components, and no workspace is asked for it on their types.
    """

    flag: str
    needs: str = ""
    product: str = ""
    attributes: Tuple[str, ...] = ()
    types: Tuple[str, ...] = ()
    owned_reference: Optional[OwnedReference] = None
    sources: Tuple[str, ...] = ()
    carriers: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()


# In the order the products are listed in. A feature without a product stands
# beside the one it belongs with, or at the end.
FEATURES: Tuple[Feature, ...] = (
    # ServiceNow Hardware Asset Management, Software Asset Management and
    # Vulnerability Response (ADR 0032). Their fields are read from any
    # configuration item, so none is withheld while a flag is off.
    Feature(FF_FEATURE_SERVICENOW_HAM, product=PRODUCT_HAM),
    Feature(FF_FEATURE_SERVICENOW_SAM, product=PRODUCT_SAM),
    Feature(FF_FEATURE_SERVICENOW_VR, product=PRODUCT_VR),
    # Placement and rotation attestation (ADR 0033).
    Feature(
        FF_FEATURE_SITE_ROTATION_ATTESTATION,
        product=PRODUCT_ROTATION,
        attributes=(*PLACEMENT_ATTRIBUTES, *ROTATION_POSTURE),
        # The region of an AWS or OCI resource is its location only while placement is read.
        carriers=(("AWS", ("location",)), ("OCI", ("location",))),
    ),
    # The CMDB as the system of record (ADR 0045).
    Feature(FF_FEATURE_CMDB_FIRST, product=PRODUCT_CMDB, attributes=CMDB_FIRST_ATTRIBUTES),
    # The business architecture read (ADR 0046).
    Feature(
        FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
        product=PRODUCT_BUSINESS,
        attributes=BUSINESS_ARCHITECTURE_ATTRIBUTES,
    ),
    # Microsoft Entra ID, by its source's flag (ADR 0047).
    Feature(FF_CONNECTOR_ENTRA_ID, product=PRODUCT_IDENTITY, attributes=ENTRA_ATTRIBUTES),
    # The clouds' security findings (ADR 0048).
    Feature(
        FF_FEATURE_CLOUD_SECURITY_FINDINGS,
        product=PRODUCT_FINDINGS,
        attributes=SECURITY_FINDINGS_ATTRIBUTES,
    ),
    # Network exposure (ADR 0049).
    Feature(
        FF_FEATURE_NETWORK_EXPOSURE,
        product=PRODUCT_EXPOSURE,
        attributes=NETWORK_EXPOSURE_ATTRIBUTES,
    ),
    # The architecture scorecards, by their source's flag (ADR 0050).
    Feature(
        FF_CONNECTOR_ARCHITECTURE_SCORECARD,
        product=PRODUCT_SCORECARD,
        attributes=SCORECARD_ATTRIBUTES,
    ),
    # The data store stamps (ADR 0051).
    Feature(
        FF_FEATURE_DATA_ARCHITECTURE,
        product=PRODUCT_DATA,
        attributes=tuple(DATA_ARCHITECTURE_REGISTRY),
    ),
    # A cluster's flavour and cloud footing (ADR 0052).
    Feature(
        FF_FEATURE_KUBERNETES_CLOUD_LINKS,
        product=PRODUCT_KUBERNETES,
        attributes=KUBERNETES_CLUSTER_ATTRIBUTES,
    ),
    # vCenter's platform properties (ADR 0053).
    Feature(
        FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
        product=PRODUCT_VMWARE_PLATFORM,
        attributes=VMWARE_PROPERTY_ATTRIBUTES,
    ),
    # AWS IAM, Google Cloud IAM and Oracle Cloud identity, each by its source's
    # flag (ADR 0054, ADR 0055, ADR 0056). The fields the identity sources
    # share are in each of their rows.
    Feature(
        FF_CONNECTOR_AWS_IAM,
        product=PRODUCT_AWS_IDENTITY,
        attributes=AWS_IAM_ATTRIBUTES,
        sources=(AWS_IAM_SOURCE,),
    ),
    Feature(
        FF_CONNECTOR_GCP_IDENTITY,
        product=PRODUCT_GCP_IDENTITY,
        attributes=GCP_IDENTITY_ATTRIBUTES,
        sources=(GCP_IDENTITY_SOURCE,),
    ),
    Feature(
        FF_CONNECTOR_OCI_IDENTITY,
        product=PRODUCT_OCI_IDENTITY,
        attributes=OCI_IDENTITY_ATTRIBUTES,
        sources=(OCI_IDENTITY_SOURCE,),
    ),
    # The names with one flag, what is public about a vendor with another (ADR 0059).
    Feature(
        FF_FEATURE_ENTRIO_NAME_NORMALISATION,
        product=PRODUCT_NAMES,
        attributes=NAME_ATTRIBUTES,
    ),
    Feature(FF_FEATURE_ENTRIO_VENDOR_PROFILE, attributes=VENDOR_ATTRIBUTES),
    # The network model of the four clouds (ADR 0060).
    Feature(
        FF_FEATURE_CLOUD_NETWORK_MODEL,
        product=PRODUCT_NETWORK,
        attributes=NETWORK_ATTRIBUTES,
    ),
    # The internals of cloud messaging (ADR 0062). Its type keys give a
    # resource the inventory already lists a component type of its own.
    Feature(
        FF_FEATURE_MESSAGING_INTERNALS,
        product=PRODUCT_MESSAGING,
        attributes=MESSAGING_ATTRIBUTES,
        types=tuple(MESSAGING_TYPES),
    ),
    # What OpenShift adds to a cluster, and Red Hat's record of one, which is
    # read only where OpenShift is (ADR 0063).
    Feature(
        FF_FEATURE_KUBERNETES_OPENSHIFT,
        product=PRODUCT_OPENSHIFT,
        attributes=OPENSHIFT_PLATFORM_ATTRIBUTES,
    ),
    Feature(
        FF_FEATURE_OPENSHIFT_CLUSTER_MANAGER,
        needs=FF_FEATURE_KUBERNETES_OPENSHIFT,
        product=PRODUCT_CLUSTER_MANAGER,
        attributes=OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES,
    ),
    # Azure Migrate's discovery of a VMware estate, and the dependencies
    # between its servers (ADR 0064). Three of the first row's attributes are
    # in the row of vCenter's platform properties too.
    Feature(
        FF_FEATURE_VMWARE_AZURE_MIGRATE,
        product=PRODUCT_AZURE_MIGRATE,
        attributes=AZURE_MIGRATE_ATTRIBUTES,
    ),
    Feature(
        FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
        needs=FF_FEATURE_VMWARE_AZURE_MIGRATE,
        product=PRODUCT_AZURE_MIGRATE_DEPENDENCIES,
        attributes=AZURE_MIGRATE_DEPENDENCY_ATTRIBUTES,
        # The dependencies between VMware servers that Azure Migrate exports
        # are the VMware source's own (ADR 0064).
        owned_reference=OwnedReference(DEPENDENCY_REFERENCE_SETTING, ("VMware",)),
    ),
    # The architects' designs (ADR 0065). They are the Lucidchart connector's
    # reading: no connector, no designs.
    Feature(
        FF_FEATURE_LUCIDCHART_DESIGN_WORKSPACE,
        needs=FF_CONNECTOR_LUCIDCHART,
        product=PRODUCT_DESIGN,
        attributes=DESIGN_ATTRIBUTES,
    ),
    # What HCP Terraform says of the resources it manages (ADR 0042) and of a
    # workspace's drift and modules (ADR 0043). Neither is a product.
    Feature(
        FF_FEATURE_TERRAFORM_STATE_LINKS,
        attributes=(*MANAGED_BY_CODE_ATTRIBUTES, *TERRAFORM_LINK_ATTRIBUTES),
    ),
    Feature(FF_FEATURE_TERRAFORM_GOVERNANCE, attributes=TERRAFORM_GOVERNANCE_ATTRIBUTES),
    # The architecture decisions of ServiceNow (ADR 0084). What one governs is
    # a reference of the source's own.
    Feature(
        FF_FEATURE_SERVICENOW_ARCHITECTURE_DECISIONS,
        product=PRODUCT_DECISIONS,
        attributes=DECISION_ATTRIBUTES,
        owned_reference=OwnedReference(GOVERNS_REFERENCE_SETTING, ("ServiceNow",)),
    ),
    # One component for the records several sources hold of one thing (ADR 0086):
    # what says so is in the curated data, which the canonical data model fills.
    Feature(
        FF_FEATURE_MERGED_RECORD,
        needs=FF_FEATURE_CANONICAL_DATA_MODEL,
        product=PRODUCT_MERGED,
        attributes=MERGED_RECORD_ATTRIBUTES,
    ),
)


def _unique(values: Tuple[str, ...], what: str) -> None:
    repeated = sorted({value for value in values if values.count(value) > 1})
    if repeated:
        raise FeatureManifestError(f"{what} described more than once: {', '.join(repeated)}")


def _check(feature: Feature, needing: Mapping[str, str]) -> None:
    flag = feature.flag
    if not _FLAG.fullmatch(flag):
        raise FeatureManifestError(f"Feature flag {flag!r} is not a flag key.")
    if feature.product and not PRODUCT_NAME.fullmatch(feature.product):
        raise FeatureManifestError(f"Feature {flag}: {feature.product!r} is not a product name.")
    if not (feature.product or feature.attributes or feature.types):
        raise FeatureManifestError(
            f"Feature {flag} names no product, attribute or type, so the row says nothing."
        )
    if feature.sources and not feature.product:
        raise FeatureManifestError(f"Feature {flag} names sources and no product that brings them.")
    if feature.carriers and not feature.product:
        raise FeatureManifestError(f"Feature {flag} names carriers and no product they follow.")
    if feature.needs:
        # ``in_effect`` reads one flag and the one it needs, and no further.
        if not _FLAG.fullmatch(feature.needs) or feature.needs == flag:
            raise FeatureManifestError(f"Feature {flag} needs a flag other than its own.")
        if feature.needs in needing:
            raise FeatureManifestError(
                f"Feature {flag} needs {feature.needs}, which needs a flag itself."
            )
    for group, known, what in (
        (feature.attributes, DEFAULT_ATTRIBUTE_REGISTRY, "attribute"),
        (feature.types, DEFAULT_TYPE_REGISTRY, "type registry key"),
        *(
            (names, DEFAULT_ATTRIBUTE_REGISTRY, "carried attribute")
            for _, names in feature.carriers
        ),
    ):
        unknown = sorted(set(group) - set(known))
        if unknown or len(set(group)) != len(group):
            raise FeatureManifestError(
                f"Feature {flag}: each {what} is a known one, named once"
                + (f"; unknown: {', '.join(unknown)}." if unknown else ".")
            )


def validate(features: Tuple[Feature, ...]) -> None:
    """Refuse rows that contradict themselves or each other."""
    needing = {feature.flag: feature.needs for feature in features if feature.needs}
    for feature in features:
        _check(feature, needing)
    _unique(tuple(f.flag for f in features), "Feature flag")
    _unique(tuple(f.product for f in features if f.product), "Product")
    _unique(tuple(source for f in features for source in f.sources), "Source a product brings")


validate(FEATURES)

FEATURES_BY_FLAG: Mapping[str, Feature] = {feature.flag: feature for feature in FEATURES}
# A flag that does nothing unless another is on too: what it switches on is
# read, written and wanted only with both.
FLAG_NEEDS: Mapping[str, str] = {f.flag: f.needs for f in FEATURES if f.needs}
# The flags of each list are read in the order they were read in before the
# rows, so a run asks for its flags, and names the first it cannot read, as it
# always did. A row these do not name follows them in the rows' order: a new
# feature adds nothing here.
_GATES_READ_FIRST: Tuple[str, ...] = (
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_TERRAFORM_STATE_LINKS,
    FF_FEATURE_TERRAFORM_GOVERNANCE,
    FF_FEATURE_DATA_ARCHITECTURE,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_AWS_IAM,
    FF_CONNECTOR_GCP_IDENTITY,
    FF_FEATURE_CLOUD_SECURITY_FINDINGS,
    FF_FEATURE_NETWORK_EXPOSURE,
    FF_FEATURE_CLOUD_NETWORK_MODEL,
    FF_CONNECTOR_ARCHITECTURE_SCORECARD,
    FF_FEATURE_KUBERNETES_CLOUD_LINKS,
    FF_FEATURE_VMWARE_PLATFORM_PROPERTIES,
    FF_CONNECTOR_OCI_IDENTITY,
    FF_FEATURE_ENTRIO_NAME_NORMALISATION,
    FF_FEATURE_ENTRIO_VENDOR_PROFILE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE,
    FF_FEATURE_VMWARE_AZURE_MIGRATE_DEPENDENCIES,
)
_PRODUCTS_READ_FIRST: Tuple[str, ...] = (
    FF_FEATURE_SERVICENOW_HAM,
    FF_FEATURE_SERVICENOW_SAM,
    FF_FEATURE_SERVICENOW_VR,
    FF_FEATURE_SITE_ROTATION_ATTESTATION,
    FF_FEATURE_CMDB_FIRST,
    FF_FEATURE_SERVICENOW_BUSINESS_ARCHITECTURE,
    FF_CONNECTOR_ENTRA_ID,
    FF_CONNECTOR_AWS_IAM,
)


def read_order(features: Sequence[Feature], first: Sequence[str]) -> Tuple[Feature, ...]:
    """``features`` with the rows of the flags in ``first`` leading, in that
    order, and every other row after them in the order given."""
    by_flag = {feature.flag: feature for feature in features}
    unknown = [flag for flag in first if flag not in by_flag]
    if unknown or len(set(first)) != len(first):
        raise FeatureManifestError(
            "A read order names each flag once, and only a flag of the rows it orders"
            + (f"; unknown: {', '.join(unknown)}." if unknown else ".")
        )
    leading = set(first)
    rest = (feature for feature in features if feature.flag not in leading)
    return (*(by_flag[flag] for flag in first), *rest)


# Each row: a flag that is off by default, and the attributes it writes.
GATED_DEFAULTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = tuple(
    (f.flag, f.attributes)
    for f in read_order([f for f in FEATURES if f.attributes], _GATES_READ_FIRST)
)
# Each row: a flag that is off by default, and the type registry keys whose
# default gives a resource the inventory already lists a component type of the
# feature's own. While the flag is off such a resource keeps the type it had.
GATED_TYPE_DEFAULTS: Tuple[Tuple[str, Tuple[str, ...]], ...] = tuple(
    (f.flag, f.types) for f in FEATURES if f.types
)
# Each product and the flag that switches it on, in the order the flags are read.
PRODUCT_FLAGS: Tuple[Tuple[str, str], ...] = tuple(
    (f.product, f.flag)
    for f in read_order([f for f in FEATURES if f.product], _PRODUCTS_READ_FIRST)
)
# The products in the order a deployment names them and the blueprint reports them.
PRODUCTS: Tuple[str, ...] = tuple(f.product for f in FEATURES if f.product)
# Each source a workspace is asked for only while a product is on, with the product.
PRODUCT_SOURCES: Mapping[str, str] = {
    source: f.product for f in FEATURES if f.product for source in f.sources
}
# Each source that writes an attribute only while a flag is on: the flag, the
# product a deployment switches it on by, the source and its attributes.
GATED_CARRIERS: Tuple[Tuple[str, str, str, Tuple[str, ...]], ...] = tuple(
    (f.flag, f.product, source, names) for f in FEATURES for source, names in f.carriers
)
# Each reference type a feature's sources own, with the feature's flag.
OWNED_REFERENCES: Tuple[Tuple[str, OwnedReference], ...] = tuple(
    (f.flag, f.owned_reference) for f in FEATURES if f.owned_reference is not None
)


def product_needs(features: Sequence[Feature] = FEATURES) -> Dict[str, str]:
    """Each product that does nothing without another, and that other product.
    A feature that needs a flag which is no product, as a connector's, is not
    one of them: a deployment switches that flag on by itself."""
    by_flag = {feature.flag: feature for feature in features}
    return {
        feature.product: by_flag[feature.needs].product
        for feature in features
        if feature.product and feature.needs in by_flag and by_flag[feature.needs].product
    }


def in_effect(flags: FlagReader, flag_key: str) -> bool:
    """Whether ``flag_key`` is on together with the flag it needs, if any."""
    needed = FLAG_NEEDS.get(flag_key)
    return flags.is_enabled(flag_key, default=False) and (
        needed is None or flags.is_enabled(needed, default=False)
    )


def decided_or_read(
    flags: FlagReader, flag: str, decided: Optional[Mapping[str, bool]] = None
) -> bool:
    """Whether ``flag`` is on: the decision ``decided`` holds for it, as for a flag
    a run read once when it built the connector that reads it, or else the flag
    read now, off by default and with the flag it needs (``in_effect``)."""
    if decided is not None and flag in decided:
        return decided[flag]
    return in_effect(flags, flag)
