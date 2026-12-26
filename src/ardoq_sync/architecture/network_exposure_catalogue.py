"""The names of network exposure: its node fields, their Ardoq fields and the
reports, viewpoint, broadcasts and widgets built on them (ADR 0049).

Plain data. The registries, the blueprint and the use-case catalogue each take
their part with one line, and the bootstrap reads those modules without the
engine, so this module imports the standard library and, of the package, only
the source descriptions (``ardoq_sync.source_descriptors``), which import the
standard library alone.
"""

from typing import Dict, Mapping, Tuple

from ardoq_sync.source_descriptors import TRAIT_CLOUD, sources_with, workspaces_with

# Whether the internet can reach a resource: read, never assumed. A resource
# whose network settings no connector reads is UNKNOWN, not NOT_EXPOSED.
INTERNET_EXPOSURE = "internet_exposure"
EXPOSED = "Internet exposed"
NOT_EXPOSED = "Not exposed"
UNKNOWN = "Unknown"
EXPOSURE_VALUES: Tuple[str, ...] = (EXPOSED, NOT_EXPOSED, UNKNOWN)

# What part a resource plays on the way in from the internet.
EXPOSURE_ROLE = "exposure_role"
ROLE_RESOURCE = "Resource"
ROLE_ENTRY_POINT = "Entry point"
ROLE_PUBLIC_ADDRESS = "Public address"
ROLE_RULE_SET = "Rule set"
ROLE_ATTACHMENT = "Network attachment"
ROLE_INTERNET = "Internet"
EXPOSURE_ROLES: Tuple[str, ...] = (
    ROLE_RESOURCE,
    ROLE_ENTRY_POINT,
    ROLE_PUBLIC_ADDRESS,
    ROLE_RULE_SET,
    ROLE_ATTACHMENT,
    ROLE_INTERNET,
)

# How the internet reaches the resource, by name: "Internet -> entry -> resource".
EXPOSURE_PATH = "exposure_path"
# The entry points on that way, by name.
EXPOSURE_ENTRY_POINTS = "exposure_entry_points"
# The ports open to the whole internet: on a rule set its own, on a resource
# those of the rule sets that govern it.
EXPOSURE_OPEN_PORTS = "exposure_open_ports"
# The widest source those ports are open to: 0.0.0.0/0 or ::/0.
EXPOSURE_SOURCE_RANGE = "exposure_source_range"
# The worst exposure among the resources of this tree that carry the same
# application dog-tag.
APPLICATION_INTERNET_EXPOSURE = "application_internet_exposure"
# The business criticality of that application, as its ServiceNow Business
# Application states it in this run; absent when the run does not hold it.
EXPOSURE_APPLICATION_CRITICALITY = "exposure_application_criticality"

# The address of a public address resource, as its provider gives it. It is
# kept for the curated views alone (ADR 0076): it is no attribute of the
# registry, so no field of Ardoq holds it and nothing of it is pushed.
EXPOSURE_PUBLIC_ADDRESS = "exposure_public_address"

NETWORK_EXPOSURE_ATTRIBUTES: Tuple[str, ...] = (
    INTERNET_EXPOSURE,
    EXPOSURE_ROLE,
    EXPOSURE_PATH,
    EXPOSURE_ENTRY_POINTS,
    EXPOSURE_OPEN_PORTS,
    EXPOSURE_SOURCE_RANGE,
    APPLICATION_INTERNET_EXPOSURE,
    EXPOSURE_APPLICATION_CRITICALITY,
)
NETWORK_EXPOSURE_FIELDS: Dict[str, str] = {
    INTERNET_EXPOSURE: "Internet_Exposure",
    EXPOSURE_ROLE: "Exposure_Role",
    EXPOSURE_PATH: "Exposure_Path",
    EXPOSURE_ENTRY_POINTS: "Exposure_Entry_Points",
    EXPOSURE_OPEN_PORTS: "Exposure_Open_Ports",
    EXPOSURE_SOURCE_RANGE: "Exposure_Source_Range",
    APPLICATION_INTERNET_EXPOSURE: "Application_Internet_Exposure",
    EXPOSURE_APPLICATION_CRITICALITY: "Exposure_Application_Criticality",
}
NETWORK_EXPOSURE_FIELD_TYPES: Mapping[str, str] = {
    "Internet_Exposure": "List",
    "Exposure_Role": "List",
    "Application_Internet_Exposure": "List",
}

# The clouds whose inventories say enough of a resource's network to judge it.
NETWORK_EXPOSURE_SOURCES: Tuple[str, ...] = sources_with(TRAIT_CLOUD)
# Each cloud's workspace role, in the order of the sources above.
NETWORK_EXPOSURE_ROLES: Tuple[str, ...] = workspaces_with(TRAIT_CLOUD)
_LABELS: Tuple[str, ...] = ("Azure", "AWS", "Google Cloud", "OCI")

# One node for each tree stands for the internet, so a viewpoint can start there.
INTERNET_RESOURCE_TYPE = "InternetBoundary"
INTERNET_COMPONENT_TYPE = "Internet"
INTERNET_NODE_NAME = "Internet"
INTERNET_DEPTH = 1
NETWORK_EXPOSURE_TYPES: Dict[str, str] = {
    f"{source}_{INTERNET_RESOURCE_TYPE}_{INTERNET_DEPTH}": INTERNET_COMPONENT_TYPE
    for source in NETWORK_EXPOSURE_SOURCES
}

_REPORT_COLUMNS: Tuple[str, ...] = (
    "Internet_Exposure",
    "Exposure_Role",
    "Exposure_Path",
    "Exposure_Open_Ports",
    "Exposure_Source_Range",
    "Application_Internet_Exposure",
    "Exposure_Application_Criticality",
    "Dog_Tag_APM",
)
# Network exposure is switched on like a ServiceNow product (ADR 0032): with its
# flag off the blueprint and the readiness check ask for nothing of it.
EXPOSURE_PRODUCT = "exposure"
# (name, workspace role, columns, products): every resource of a cloud with
# whether the internet reaches it, through what, the application it belongs to
# and that application's business criticality, to rank by.
NETWORK_EXPOSURE_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = tuple(
    (f"Internet Exposure - {label}", role, _REPORT_COLUMNS, (EXPOSURE_PRODUCT,))
    for label, role in zip(_LABELS, NETWORK_EXPOSURE_ROLES, strict=True)
)

# The use case the exposure fields, reports, viewpoint and broadcasts belong to.
EXPOSURE_USE_CASE_NUMBER = 21
EXPOSURE_USE_CASE = f"UC-{EXPOSURE_USE_CASE_NUMBER:02d}"
EXPOSURE_USE_CASE_NAME = "Internet Exposure and Attack Surface"
EXPOSURE_USE_CASE_SOLUTION = "Application Risk and Compliance"

# (name, use case, component types, reference types).
NETWORK_EXPOSURE_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Internet Exposure Paths",
        EXPOSURE_USE_CASE,
        (INTERNET_COMPONENT_TYPE, "Infrastructure CI", "Business Application"),
        ("connects", "servicenowDiscoveryRuntimeLink", "servicenowDogTagAppLink"),
    ),
)

# (name, use case, workspace role, field, operator, value, cadence).
NETWORK_EXPOSURE_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = tuple(
    (
        f"Resource exposed to the internet - {label}",
        EXPOSURE_USE_CASE,
        role,
        "Internet_Exposure",
        "is",
        EXPOSED,
        "daily",
    )
    for label, role in zip(_LABELS, NETWORK_EXPOSURE_ROLES, strict=True)
)

# (workspace role, field, chart), for the security and the technology dashboards.
SECURITY_WIDGETS: Tuple[Tuple[str, str, str], ...] = tuple(
    (role, "Internet_Exposure", "pie") for role in NETWORK_EXPOSURE_ROLES
) + tuple(
    (role, field, "bar")
    for field in ("Application_Internet_Exposure", "Exposure_Application_Criticality")
    for role in NETWORK_EXPOSURE_ROLES
)
INFRASTRUCTURE_WIDGETS: Tuple[Tuple[str, str, str], ...] = tuple(
    (role, "Exposure_Role", "bar") for role in NETWORK_EXPOSURE_ROLES
)
