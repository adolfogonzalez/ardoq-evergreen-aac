"""What an OpenShift cluster says of itself, what Azure says of an Azure Red
Hat OpenShift cluster and what Red Hat's cluster manager says of a Red Hat
OpenShift Service on AWS cluster, as the default registries, the blueprint and
the use cases take it (ADR 0063).

Kept in one module so the fields, their Ardoq types and the reports and
viewpoints that show them are read, and changed, together. All of it belongs to
one feature, switched on like a ServiceNow product: with it off no workspace
needs the fields, the reports or the viewpoints, and the sync writes none of
them.
"""

from typing import Dict, Mapping, Tuple

# The product the feature's flag switches on, as the blueprint names it.
PRODUCT_OPENSHIFT = "openshift"
# The product the cluster manager's own flag switches on: the fields and the
# report of Red Hat's record of a cluster are wanted only with that reading.
PRODUCT_CLUSTER_MANAGER = "openshift_cluster_manager"
# The use case that gains the reports, viewpoints and broadcasts: hybrid
# hosting, which every estate has, so that they need no other product.
HOSTING_USE_CASE = "UC-06"

# The one field of a node everything below is held in. Each attribute is
# addressed by its path in it, and the mapper takes such a path from this field
# alone, so a tag or a label on any resource, whatever it is called, is never
# taken for one.
PLATFORM_FIELD = "openshift_platform"
PLATFORM_PATH_PREFIX = PLATFORM_FIELD + "."

# What a field says when the cluster does not serve the API it is read from, or
# the reader may not read it.
NOT_REPORTED = "Not reported"
NONE = "None"

# The resource types the Kubernetes source gives a route and an installed
# operator, and the Ardoq component types they, and the nodes that carry the
# other fields, take.
ROUTE_TYPE = "OpenShiftRoute"
OPERATOR_TYPE = "OpenShiftOperator"
# A cluster Red Hat's cluster manager lists and the Kubernetes source did not
# read itself. A type of its own, so that a run in which the cluster manager
# was not read keeps what Ardoq holds of such clusters.
MANAGED_CLUSTER_TYPE = "OpenShiftManagedCluster"
ROSA_SERVICE = "Red Hat OpenShift Service on AWS"
# What a cluster says where only its instances' tags say so: evidence, and not
# Red Hat's record of the cluster.
ROSA_BY_TAGS = "Red Hat OpenShift Service on AWS (by instance tags)"
CLUSTER_COMPONENT = "Kubernetes Cluster"
NAMESPACE_COMPONENT = "Namespace"
ROUTE_COMPONENT = "Ingress"
OPERATOR_COMPONENT = "Installed Operator"
CLOUD_COMPONENT = "Infrastructure CI"
OPENSHIFT_TYPE_REGISTRY: Mapping[str, str] = {
    f"Kubernetes_{MANAGED_CLUSTER_TYPE}_0": CLUSTER_COMPONENT,
    f"Kubernetes_{OPERATOR_TYPE}_1": OPERATOR_COMPONENT,
    f"Kubernetes_{ROUTE_TYPE}_2": ROUTE_COMPONENT,
}
# The component types only this product's records take.
OPENSHIFT_TYPE_NAMES: Tuple[str, ...] = (OPERATOR_COMPONENT,)

# Leaf of the field, Ardoq field, Ardoq field type ("" for Text).
_Leaf = Tuple[str, str, str]

# What the cluster reports of itself (config.openshift.io, machine.openshift.io,
# machineconfiguration.openshift.io), and the managed service the cloud
# inventory shows it to be.
_CLUSTER: Tuple[_Leaf, ...] = (
    ("version", "OpenShift_Version", ""),
    ("channel", "OpenShift_Update_Channel", ""),
    ("update_available", "OpenShift_Update_Available", "List"),
    ("latest_update", "OpenShift_Latest_Available_Update", ""),
    ("update_history", "OpenShift_Update_History", ""),
    ("cluster_id", "OpenShift_Cluster_ID", ""),
    ("infrastructure_platform", "OpenShift_Infrastructure_Platform", "List"),
    ("infrastructure_name", "OpenShift_Infrastructure_Name", ""),
    ("control_plane_topology", "OpenShift_Control_Plane_Topology", "List"),
    ("infrastructure_topology", "OpenShift_Infrastructure_Topology", "List"),
    ("operator_health", "OpenShift_Operator_Health", "List"),
    ("operators_total", "OpenShift_Cluster_Operators", "Number"),
    ("operators_degraded", "OpenShift_Degraded_Operators", ""),
    ("operators_unavailable", "OpenShift_Unavailable_Operators", ""),
    ("machine_sets", "OpenShift_Machine_Sets", ""),
    ("machines_desired", "OpenShift_Machines_Desired", "Number"),
    ("machines_ready", "OpenShift_Machines_Ready", "Number"),
    ("machine_config_pools", "OpenShift_Machine_Config_Pools", ""),
    ("machine_config_pools_degraded", "OpenShift_Degraded_Machine_Config_Pools", ""),
    ("image_registry_state", "OpenShift_Image_Registry_State", "List"),
    ("registry_internal_hostname", "OpenShift_Registry_Internal_Hostname", ""),
    ("registry_external_hostnames", "OpenShift_Registry_External_Hostnames", ""),
    ("registries_allowed", "OpenShift_Registries_Allowed", ""),
    ("registries_blocked", "OpenShift_Registries_Blocked", ""),
    ("registries_insecure", "OpenShift_Registries_Insecure", ""),
    ("managed_service", "OpenShift_Managed_Service", "List"),
    ("installed_operators", "OpenShift_Installed_Operators", ""),
)
# What Red Hat's cluster manager holds of a Red Hat OpenShift Service on AWS
# cluster, and whether it lists the cluster at all.
CLUSTER_MANAGER_RECORD_LEAF = "cluster_manager_record"
_ROSA: Tuple[_Leaf, ...] = (
    (CLUSTER_MANAGER_RECORD_LEAF, "OpenShift_Cluster_Manager_Record", "List"),
    ("rosa_cluster_manager_id", "ROSA_Cluster_Manager_ID", ""),
    ("rosa_cluster_name", "ROSA_Cluster_Name", ""),
    ("rosa_state", "ROSA_State", "List"),
    ("rosa_version", "ROSA_Version", ""),
    ("rosa_channel_group", "ROSA_Channel_Group", "List"),
    ("rosa_available_upgrades", "ROSA_Available_Upgrades", ""),
    ("rosa_region", "ROSA_Region", ""),
    ("rosa_aws_account_id", "ROSA_AWS_Account_ID", ""),
    ("rosa_control_plane", "ROSA_Control_Plane", "List"),
    ("rosa_api_listening", "ROSA_API_Listening", "List"),
    ("rosa_ingress_listening", "ROSA_Ingress_Listening", "List"),
    ("rosa_private_link", "ROSA_Private_Link", "List"),
    ("rosa_multi_az", "ROSA_Multi_AZ", "List"),
    ("rosa_fips", "ROSA_FIPS", "List"),
    ("rosa_worker_pools", "ROSA_Worker_Pools", ""),
    ("rosa_worker_count", "ROSA_Worker_Count", "Number"),
    ("rosa_limited_support_reasons", "ROSA_Limited_Support_Reasons", "Number"),
)
# On a cluster of which Red Hat's cluster manager said nothing this run, the
# reading being unmade or unable to tell which record is the cluster's: its
# record says Not reported, and the fields the record fills keep in Ardoq what
# the last reading said rather than be emptied. A field of no Ardoq name, so it
# is not pushed.
RECORD_UNREAD_FIELD = "openshift_cluster_manager_unread"
# What a project adds to the namespace it is.
_NAMESPACE: Tuple[_Leaf, ...] = (
    ("project_display_name", "OpenShift_Project_Display_Name", ""),
    ("project_requester", "OpenShift_Project_Requester", ""),
)
# A route (route.openshift.io). The host is in a field of its own name: it is
# what an estate may want masked outside production.
_ROUTE: Tuple[_Leaf, ...] = (
    ("route_host", "OpenShift_Route_Host", ""),
    ("route_path", "OpenShift_Route_Path", ""),
    ("route_tls_termination", "OpenShift_Route_TLS_Termination", "List"),
    ("route_insecure_traffic", "OpenShift_Route_Insecure_Traffic", "List"),
    ("route_services", "OpenShift_Route_Target_Services", ""),
    ("route_admission", "OpenShift_Route_Admission", ""),
)
# An operator installed through Operator Lifecycle Manager (operators.coreos.com).
_OPERATOR: Tuple[_Leaf, ...] = (
    ("operator_package", "OpenShift_Operator_Package", ""),
    ("operator_display_name", "OpenShift_Operator_Display_Name", ""),
    ("operator_version", "OpenShift_Operator_Version", ""),
    ("operator_channel", "OpenShift_Operator_Channel", ""),
    ("operator_source", "OpenShift_Operator_Catalog_Source", ""),
    ("operator_approval", "OpenShift_Operator_Approval", "List"),
    ("operator_installed_csv", "OpenShift_Operator_Installed_CSV", ""),
    ("operator_phase", "OpenShift_Operator_Phase", "List"),
    ("operator_state", "OpenShift_Operator_Subscription_State", ""),
)
# What Azure Resource Graph holds of a Microsoft.RedHatOpenShift/openShiftClusters
# resource.
_ARO: Tuple[_Leaf, ...] = (
    ("aro_version", "ARO_Version", ""),
    ("aro_provisioning_state", "ARO_Provisioning_State", "List"),
    ("aro_api_visibility", "ARO_API_Server_Visibility", "List"),
    ("aro_ingress_visibility", "ARO_Ingress_Visibility", "List"),
    ("aro_master_vm_size", "ARO_Master_VM_Size", ""),
    ("aro_worker_profiles", "ARO_Worker_Profiles", ""),
    ("aro_worker_count", "ARO_Worker_Count", "Number"),
    ("aro_pod_cidr", "ARO_Pod_CIDR", ""),
    ("aro_service_cidr", "ARO_Service_CIDR", ""),
    ("aro_outbound_type", "ARO_Outbound_Type", "List"),
    ("aro_fips", "ARO_FIPS_Validated_Modules", "List"),
    ("aro_encryption_at_host", "ARO_Encryption_At_Host", "List"),
)

# The fields that hold a person's name and those that hold a hostname, named so
# that whatever masks sensitive values can find them by name: the requester is
# the user name of whoever asked for the project.
OPENSHIFT_PERSON_NAME_FIELDS: Tuple[str, ...] = ("OpenShift_Project_Requester",)
# The registry lists name registries by host, and a route's admission may
# repeat the host a router refused.
OPENSHIFT_HOSTNAME_FIELDS: Tuple[str, ...] = (
    "OpenShift_Route_Host",
    "OpenShift_Route_Admission",
    "OpenShift_Registry_Internal_Hostname",
    "OpenShift_Registry_External_Hostnames",
    "OpenShift_Registries_Allowed",
    "OpenShift_Registries_Blocked",
    "OpenShift_Registries_Insecure",
)
# The field that holds the name a cluster was created under, which an estate
# may name after a customer or a project.
OPENSHIFT_RESOURCE_NAME_FIELDS: Tuple[str, ...] = ("ROSA_Cluster_Name",)

# The field that holds a cloud account's ID, named for the same reason.
OPENSHIFT_ACCOUNT_ID_FIELDS: Tuple[str, ...] = ("ROSA_AWS_Account_ID",)

CLUSTER_LEAVES: Tuple[str, ...] = tuple(leaf for leaf, _, _ in _CLUSTER)
ROUTE_LEAVES: Tuple[str, ...] = tuple(leaf for leaf, _, _ in _ROUTE)
OPERATOR_LEAVES: Tuple[str, ...] = tuple(leaf for leaf, _, _ in _OPERATOR)
ARO_LEAVES: Tuple[str, ...] = tuple(leaf for leaf, _, _ in _ARO)
ROSA_LEAVES: Tuple[str, ...] = tuple(leaf for leaf, _, _ in _ROSA)


def _attributes(leaves: Tuple[_Leaf, ...]) -> Tuple[str, ...]:
    return tuple(PLATFORM_PATH_PREFIX + leaf for leaf, _, _ in leaves)


# What the Kubernetes source writes, and what the Azure source does.
OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES: Tuple[str, ...] = _attributes(_ROSA)
# What a cluster's record keeps in Ardoq while it says Not reported.
RECORD_KEPT_ATTRIBUTES: Tuple[str, ...] = tuple(
    name
    for name in OPENSHIFT_CLUSTER_MANAGER_ATTRIBUTES
    if name != PLATFORM_PATH_PREFIX + CLUSTER_MANAGER_RECORD_LEAF
)
# What the feature's own flag writes, on either source.
OPENSHIFT_PLATFORM_ATTRIBUTES: Tuple[str, ...] = _attributes(
    (*_CLUSTER, *_NAMESPACE, *_ROUTE, *_OPERATOR, *_ARO)
)
OPENSHIFT_KUBERNETES_ATTRIBUTES: Tuple[str, ...] = _attributes(
    (*_CLUSTER, *_ROSA, *_NAMESPACE, *_ROUTE, *_OPERATOR)
)
OPENSHIFT_AZURE_ATTRIBUTES: Tuple[str, ...] = _attributes(_ARO)
OPENSHIFT_ATTRIBUTES: Tuple[str, ...] = (
    *OPENSHIFT_KUBERNETES_ATTRIBUTES,
    *OPENSHIFT_AZURE_ATTRIBUTES,
)

_ALL: Tuple[_Leaf, ...] = (*_CLUSTER, *_ROSA, *_NAMESPACE, *_ROUTE, *_OPERATOR, *_ARO)
OPENSHIFT_ATTRIBUTE_FIELDS: Dict[str, str] = {
    PLATFORM_PATH_PREFIX + leaf: name for leaf, name, _ in _ALL
}
# The fields of the cluster manager's product, and those of the feature's own.
OPENSHIFT_CLUSTER_MANAGER_FIELDS: Tuple[str, ...] = tuple(name for _, name, _ in _ROSA)
OPENSHIFT_PRODUCT_FIELDS: Mapping[str, str] = {
    name: (
        PRODUCT_CLUSTER_MANAGER if name in OPENSHIFT_CLUSTER_MANAGER_FIELDS else PRODUCT_OPENSHIFT
    )
    for name in OPENSHIFT_ATTRIBUTE_FIELDS.values()
}
OPENSHIFT_FIELD_TYPES: Mapping[str, str] = {name: kind for _, name, kind in _ALL if kind}
# Each field is needed only on the component type that carries it.
OPENSHIFT_FIELD_COMPONENT_TYPES: Mapping[str, Tuple[str, ...]] = {
    name: (component,)
    for leaves, component in (
        (_CLUSTER, CLUSTER_COMPONENT),
        (_ROSA, CLUSTER_COMPONENT),
        (_NAMESPACE, NAMESPACE_COMPONENT),
        (_ROUTE, ROUTE_COMPONENT),
        (_OPERATOR, OPERATOR_COMPONENT),
        (_ARO, CLOUD_COMPONENT),
    )
    for _, name, _ in leaves
}

ROUTES_WITHOUT_TLS_REPORT = "OpenShift Routes Without TLS"
ROSA_REPORT = "Red Hat OpenShift Service on AWS Clusters"
# (name, workspace role, columns).
OPENSHIFT_REPORTS: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    (
        "OpenShift Cluster Updates and Operator Health",
        "kubernetes",
        (
            "OpenShift_Version",
            "OpenShift_Update_Channel",
            "OpenShift_Update_Available",
            "OpenShift_Latest_Available_Update",
            "OpenShift_Operator_Health",
            "OpenShift_Degraded_Operators",
            "OpenShift_Unavailable_Operators",
            "OpenShift_Degraded_Machine_Config_Pools",
            "OpenShift_Infrastructure_Platform",
            "OpenShift_Control_Plane_Topology",
            "OpenShift_Managed_Service",
        ),
    ),
    (
        ROUTES_WITHOUT_TLS_REPORT,
        "kubernetes",
        (
            "OpenShift_Route_Host",
            "OpenShift_Route_Path",
            "OpenShift_Route_TLS_Termination",
            "OpenShift_Route_Insecure_Traffic",
            "OpenShift_Route_Target_Services",
            "OpenShift_Route_Admission",
        ),
    ),
    (
        "OpenShift Installed Operators",
        "kubernetes",
        (
            "OpenShift_Operator_Package",
            "OpenShift_Operator_Version",
            "OpenShift_Operator_Channel",
            "OpenShift_Operator_Catalog_Source",
            "OpenShift_Operator_Approval",
            "OpenShift_Operator_Phase",
        ),
    ),
    (
        ROSA_REPORT,
        "kubernetes",
        (
            "OpenShift_Cluster_Manager_Record",
            "ROSA_Cluster_Name",
            "ROSA_State",
            "ROSA_Version",
            "ROSA_Available_Upgrades",
            "ROSA_Region",
            "ROSA_AWS_Account_ID",
            "ROSA_Control_Plane",
            "ROSA_API_Listening",
            "ROSA_Ingress_Listening",
            "ROSA_Worker_Pools",
            "ROSA_Limited_Support_Reasons",
        ),
    ),
    (
        "Azure Red Hat OpenShift Clusters",
        "azure",
        (
            "ARO_Version",
            "ARO_Provisioning_State",
            "ARO_API_Server_Visibility",
            "ARO_Ingress_Visibility",
            "ARO_Master_VM_Size",
            "ARO_Worker_Profiles",
            "ARO_Worker_Count",
            "ARO_Outbound_Type",
        ),
    ),
)
OPENSHIFT_REPORT_NAMES: Tuple[str, ...] = tuple(name for name, _, _ in OPENSHIFT_REPORTS)
# The product each report is wanted with.
OPENSHIFT_REPORT_PRODUCTS: Mapping[str, str] = {
    name: PRODUCT_CLUSTER_MANAGER if name == ROSA_REPORT else PRODUCT_OPENSHIFT
    for name in OPENSHIFT_REPORT_NAMES
}


def _gain(
    product: str, roles: Tuple[str, ...]
) -> Tuple[str, str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...]]:
    reports = tuple(
        row for row in OPENSHIFT_REPORTS if OPENSHIFT_REPORT_PRODUCTS[row[0]] == product
    )
    return (
        HOSTING_USE_CASE,
        product,
        roles,
        tuple(name for name, _, _ in reports),
        tuple(dict.fromkeys(column for _, _, columns in reports for column in columns)),
    )


# (field, operator, value) the components a report lists must meet. A cluster
# is Red Hat's while it holds a record's ID: the ID is emptied by a reading that
# does not give the cluster its record and kept through one that is unmade, so
# an outage takes no cluster off the report.
OPENSHIFT_REPORT_SCOPES: Mapping[str, Tuple[str, ...]] = {
    ROUTES_WITHOUT_TLS_REPORT: ("OpenShift_Route_TLS_Termination", "is", NONE),
    ROSA_REPORT: ("ROSA_Cluster_Manager_ID", "is not empty", ""),
}
# What the hosting use case gains while the product is on: (use case, product,
# workspace roles, reports, fields).
OPENSHIFT_GAIN = _gain(PRODUCT_OPENSHIFT, ("kubernetes", "azure"))
OPENSHIFT_CLUSTER_MANAGER_GAIN = _gain(PRODUCT_CLUSTER_MANAGER, ("kubernetes",))
# (name, use case, component types, reference types): from a route through the
# service it targets to the workloads behind it, a cluster's operators, and
# from an application to the namespaces it runs in and the clusters that hold them.
OPENSHIFT_VIEWPOINTS: Tuple[Tuple[str, str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    (
        "OpenShift Route to Workload",
        HOSTING_USE_CASE,
        (ROUTE_COMPONENT, "Service Endpoint", "Workload", NAMESPACE_COMPONENT, CLUSTER_COMPONENT),
        ("contains", "connects"),
    ),
    (
        "OpenShift Cluster Operators",
        HOSTING_USE_CASE,
        (CLUSTER_COMPONENT, OPERATOR_COMPONENT),
        ("contains",),
    ),
    # From the application a namespace's dog-tag names to the namespace and its
    # routes, the cluster that holds it with every operator of that cluster,
    # and, for Azure Red Hat OpenShift, the cloud resource the cluster is. An
    # operator carries no dog-tag: it hangs off the cluster, and the namespace
    # its subscription is in is often one many applications share.
    (
        "Application on OpenShift",
        HOSTING_USE_CASE,
        (
            "Business Application",
            NAMESPACE_COMPONENT,
            ROUTE_COMPONENT,
            OPERATOR_COMPONENT,
            CLUSTER_COMPONENT,
            CLOUD_COMPONENT,
        ),
        ("servicenowDogTagAppLink", "contains", "kubernetesCloudLink"),
    ),
)
# (name, use case, workspace role, field, operator, value, cadence).
OPENSHIFT_BROADCASTS: Tuple[Tuple[str, str, str, str, str, str, str], ...] = (
    (
        "OpenShift cluster operator degraded or unavailable",
        HOSTING_USE_CASE,
        "kubernetes",
        "OpenShift_Operator_Health",
        "is",
        "Degraded",
        "daily",
    ),
    (
        "OpenShift update available",
        HOSTING_USE_CASE,
        "kubernetes",
        "OpenShift_Update_Available",
        "is",
        "Yes",
        "weekly",
    ),
)
