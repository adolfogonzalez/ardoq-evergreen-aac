"""The architects' C4 designs in Lucidchart, as the default registries, the
blueprint and the use cases take them (ADR 0065).

Kept in one module so the conventions an architect follows in Lucidchart, the
fields and types they become in Ardoq and the reports that show them are read,
and changed, together. All of it belongs to one feature, switched on like a
ServiceNow product: with it off no workspace needs the fields, the types or the
reports, and the sync writes none of them.
"""

from typing import Dict, FrozenSet, Mapping, Tuple

# The product the feature's flag switches on, as the blueprint names it.
PRODUCT_DESIGN = "design"
SOURCE = "Lucidchart"
# The role of the design workspace in the platform parameter file, and the
# setting that holds its ID.
WORKSPACE_ROLE = "lucidchart"
WORKSPACE_SETTING = "LUCIDCHART_ARDOQ_WORKSPACE_ID"

# --- What an architect writes in a shape's custom data ---------------------------
# Compared without regard to case, spaces, "_" or "-". The C4 level and the
# dog-tag are read by the connector as before; these are read only for a design.
DESIGN_KIND_KEY = "design_kind"
TECHNOLOGY_KEY = "technology"
PROVIDER_KEY = "provider"
RESOURCE_ID_KEY = "resource_id"
# What each page of the generated kit of ready-made shapes carries in its own
# custom data. A page's data does not travel with a shape copied from it, so it
# marks the kit document and nothing drawn from it.
DESIGN_KIT_MARKER_KEY = "ardoq_sync_design_kit"
DESIGN_KIT_MARKER_VALUE = "1"
# What a shape designs beyond its C4 level. The network and integration kinds let
# a design say what a deployment or infrastructure node is.
DESIGN_KINDS: Tuple[str, ...] = (
    "person",
    "system",
    "external_system",
    "application",
    "service",
    "database",
    "storage",
    "network",
    "subnet",
    "gateway",
    "firewall",
    "load_balancer",
    "dns",
    "private_link",
    "integration",
    "api",
    "queue",
    "topic",
    "event_stream",
    "container_platform",
    "compute",
)

# --- The records of a design ------------------------------------------------------
# A shape at a C4 level takes a type of its own, so the default registry gives it
# the level's component type only while the feature is on.
DESIGN_TYPE_PREFIX = "LucidDesign"
C4_LEVELS: Tuple[str, ...] = (
    "Context",
    "Container",
    "Component",
    "Code",
    "DeploymentNode",
    "InfrastructureNode",
)
DESIGN_RESOURCE_TYPES: Mapping[str, str] = {
    level: f"{DESIGN_TYPE_PREFIX}{level}" for level in C4_LEVELS
}
CONSISTENCY_TYPE = "LucidDesignConsistency"
FINDING_TYPE = "LucidDesignFinding"
# The record of the comparison and the differences under it have an owner of
# their own: they are replaced whole each run and are not the drawings' orphans.
CONSISTENCY_RESOURCE_TYPES: Tuple[str, ...] = (CONSISTENCY_TYPE, FINDING_TYPE)
CONSISTENCY_OWNER = f"{SOURCE} design consistency"
CONSISTENCY_COMPONENT_TYPE = "Design Consistency"
FINDING_COMPONENT_TYPE = "Design Finding"
DESIGN_TYPES: Dict[str, str] = {
    **{
        f"{SOURCE}_{resource_type}": level for level, resource_type in DESIGN_RESOURCE_TYPES.items()
    },
    f"{SOURCE}_{CONSISTENCY_TYPE}_0": CONSISTENCY_COMPONENT_TYPE,
    f"{SOURCE}_{FINDING_TYPE}_1": FINDING_COMPONENT_TYPE,
}
# The component types only the feature's records take.
DESIGN_TYPE_NAMES: Tuple[str, ...] = (CONSISTENCY_COMPONENT_TYPE, FINDING_COMPONENT_TYPE)
# The registry keys of the level types. Other sources use the same component
# type names, so with the feature off it is these keys, not the names, that no
# workspace is asked for.
DESIGN_LEVEL_TYPE_KEYS: FrozenSet[str] = frozenset(
    f"{SOURCE}_{resource_type}" for resource_type in DESIGN_RESOURCE_TYPES.values()
)
CONSISTENCY_NODE_ID = "lucidchart-design-consistency"
CONSISTENCY_NODE_NAME = "Design and running consistency"

# --- Fields -----------------------------------------------------------------------
KIND_FIELD = "design_kind"
TECHNOLOGY_FIELD = "design_technology"
RELATIONSHIPS_FIELD = "design_relationships"
ISSUES_FIELD = "design_convention_issues"
BINDING_PROVIDER_FIELD = "design_bound_provider"
BINDING_RESOURCE_FIELD = "design_bound_resource"
RUNNING_STATUS_FIELD = "design_running_status"
RUNNING_COUNT_FIELD = "design_running_components"
FINDING_KIND_FIELD = "design_finding_kind"
FINDING_SUBJECT_FIELD = "design_finding_subject"
FINDING_COUNTERPART_FIELD = "design_finding_counterpart"
FINDING_DETAIL_FIELD = "design_finding_detail"
COMPARISON_STATUS_FIELD = "design_comparison_status"

DESIGN_ATTRIBUTE_FIELDS: Dict[str, str] = {
    KIND_FIELD: "Design_Kind",
    TECHNOLOGY_FIELD: "Design_Technology",
    RELATIONSHIPS_FIELD: "Design_Relationships",
    ISSUES_FIELD: "Design_Convention_Issues",
    BINDING_PROVIDER_FIELD: "Design_Bound_Provider",
    BINDING_RESOURCE_FIELD: "Design_Bound_Resource",
    RUNNING_STATUS_FIELD: "Design_Running_Status",
    RUNNING_COUNT_FIELD: "Design_Running_Components",
    FINDING_KIND_FIELD: "Design_Finding_Kind",
    FINDING_SUBJECT_FIELD: "Design_Finding_Subject",
    FINDING_COUNTERPART_FIELD: "Design_Finding_Counterpart",
    FINDING_DETAIL_FIELD: "Design_Finding_Detail",
    COMPARISON_STATUS_FIELD: "Design_Comparison_Status",
}
DESIGN_ATTRIBUTES: Tuple[str, ...] = tuple(DESIGN_ATTRIBUTE_FIELDS)
DESIGN_FIELD_TYPES: Mapping[str, str] = {
    "Design_Kind": "List",
    "Design_Running_Status": "List",
    "Design_Running_Components": "Number",
    "Design_Finding_Kind": "List",
    "Design_Comparison_Status": "List",
}

# --- Values -----------------------------------------------------------------------
# What a design element says of the running estate.
RUNNING = "Running"
NOT_RUNNING = "Not running"
NOT_OBSERVABLE = "Not observable"
NO_KEY = "No dog-tag or binding"
RUNNING_STATUSES: Tuple[str, ...] = (RUNNING, NOT_RUNNING, NOT_OBSERVABLE, NO_KEY)
# The kinds of difference between the design and the running estate.
DESIGNED_NOT_RUNNING = "Designed, not running"
RUNNING_NOT_DESIGNED = "Running, not designed"
RELATIONSHIP_NOT_RUNNING = "Relationship designed, not running"
RELATIONSHIP_NOT_DESIGNED = "Relationship running, not designed"
FINDING_KINDS: Tuple[str, ...] = (
    DESIGNED_NOT_RUNNING,
    RUNNING_NOT_DESIGNED,
    RELATIONSHIP_NOT_RUNNING,
    RELATIONSHIP_NOT_DESIGNED,
)
# Whether the comparison read every running source of the run.
COMPARED_WHOLE = "Compared with every running source"
COMPARED_IN_PART = "Compared in part"
COMPARISON_FAILED = "Comparison failed"
COMPARISON_STATUSES: Tuple[str, ...] = (COMPARED_WHOLE, COMPARED_IN_PART, COMPARISON_FAILED)
# What the record of the comparison says in numbers, for the read model: how
# many design elements were compared and how many differences of each kind
# there are in all, listed or not. Ardoq is given them in the detail's text.
ELEMENTS_COMPARED_FIELD = "design_elements_compared"
TOTAL_FIELDS: Mapping[str, str] = {
    DESIGNED_NOT_RUNNING: "design_total_designed_not_running",
    RUNNING_NOT_DESIGNED: "design_total_running_not_designed",
    RELATIONSHIP_NOT_RUNNING: "design_total_relationships_not_running",
    RELATIONSHIP_NOT_DESIGNED: "design_total_relationships_not_designed",
}

# --- The link from a design element to what runs ----------------------------------
RESOURCE_LINK_KEY = "designRunningLink"
RESOURCE_LINK_NAME = "Designs"
RESOURCE_LINK_SETTING = "LUCIDCHART_DESIGN_REFERENCE_TYPE"

# --- Reports, use case and viewpoint ----------------------------------------------
# (name, workspace role, columns)
DESIGN_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "Design and Running Differences",
        WORKSPACE_ROLE,
        (
            "Design_Finding_Kind",
            "Design_Finding_Subject",
            "Design_Finding_Counterpart",
            "Design_Finding_Detail",
            "Design_Comparison_Status",
        ),
    ),
    (
        "Design Elements and What Runs",
        WORKSPACE_ROLE,
        (
            "C4_Level",
            "Design_Kind",
            "Design_Technology",
            "Design_Running_Status",
            "Design_Running_Components",
            "Design_Relationships",
            "Design_Convention_Issues",
        ),
    ),
)
DESIGN_USE_CASE_NUMBER = 26
DESIGN_USE_CASE = f"UC-{DESIGN_USE_CASE_NUMBER:02d}"
DESIGN_USE_CASE_NAME = "Design and Running Consistency"
# What a `Designs` reference reaches: the CMDB's application or product that
# owns a key an element names, and the resource of a cloud or VMware tree a
# binding names, in every type the default registry gives one. A security
# finding and the internet boundary are no resource a binding names. The types
# of the cloud network model are added while its product is on
# (``ardoq_use_cases``).
DESIGN_TARGET_TYPES: Tuple[str, ...] = (
    "Business Application",
    "Technology Product Model",
    "Account",
    "Subscription",
    "Project",
    "Tenancy",
    "Region",
    "Availability Domain",
    "Stack",
    "Resource Group",
    "Infrastructure CI",
    "AI Service",
    "AI Agent",
    "AI Guardrail",
    "AI Knowledge Base",
    "Datacenter",
    "Cluster",
    "Host",
    "Datastore",
)
# (name, use case, component types, reference types): from a designed system
# through its containers and their code to the application, the product and
# the resources that run it.
DESIGN_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "Design to Running",
        DESIGN_USE_CASE,
        (*C4_LEVELS, *DESIGN_TARGET_TYPES),
        ("contains", "connects", RESOURCE_LINK_KEY),
    ),
)
