"""The sources the API knows: API identifier, engine source name and display metadata.

``source_name`` is the name a connector publishes under (the Unity Catalog
``source_id`` and the value ``ardoq-sync --sources`` accepts); ``id`` is the
API's lowercase identifier for it.
"""

from typing import Dict, List, Optional

SOURCES: List[Dict[str, str]] = [
    {
        "id": "azure",
        "source_name": "Azure",
        "display_name": "Azure Resource Graph",
        "kind": "cloud",
        "sync_mode": "model_tree",
        "feature_flag": "connector.azure.enabled",
    },
    {
        "id": "aws",
        "source_name": "AWS",
        "display_name": "AWS Cloud Control",
        "kind": "cloud",
        "sync_mode": "model_tree",
        "feature_flag": "connector.aws.enabled",
    },
    {
        "id": "gcp",
        "source_name": "GCP",
        "display_name": "GCP Cloud Asset",
        "kind": "cloud",
        "sync_mode": "model_tree",
        "feature_flag": "connector.gcp.enabled",
    },
    {
        "id": "oci",
        "source_name": "OCI",
        "display_name": "OCI Resource Search",
        "kind": "cloud",
        "sync_mode": "model_tree",
        "feature_flag": "connector.oci.enabled",
    },
    {
        "id": "vmware",
        "source_name": "VMware",
        "display_name": "VMware vSphere",
        "kind": "cloud",
        "sync_mode": "model_tree",
        "feature_flag": "connector.vmware.enabled",
    },
    {
        "id": "github",
        "source_name": "GitHub",
        "display_name": "GitHub",
        "kind": "sdlc",
        "sync_mode": "model_tree",
        "feature_flag": "connector.github.enabled",
    },
    {
        "id": "entrio",
        "source_name": "Entrio",
        "display_name": "Entrio",
        "kind": "governance",
        "sync_mode": "native_delta",
        "feature_flag": "connector.entrio.enabled",
    },
    {
        "id": "collibra",
        "source_name": "Collibra",
        "display_name": "Collibra",
        "kind": "governance",
        "sync_mode": "model_tree",
        "feature_flag": "connector.collibra.enabled",
    },
    {
        "id": "iriusrisk",
        "source_name": "IriusRisk",
        "display_name": "IriusRisk",
        "kind": "security",
        "sync_mode": "model_tree",
        "feature_flag": "connector.iriusrisk.enabled",
    },
    {
        "id": "ansible",
        "source_name": "Ansible",
        "display_name": "Ansible AWX",
        "kind": "automation",
        "sync_mode": "model_tree",
        "feature_flag": "connector.ansible.enabled",
    },
    {
        "id": "ibm_ace",
        "source_name": "IBM_ACE",
        "display_name": "IBM App Connect Enterprise",
        "kind": "integration",
        "sync_mode": "model_tree",
        "feature_flag": "connector.ibm_ace.enabled",
    },
    {
        "id": "ibm_b2bi",
        "source_name": "IBM_B2BI",
        "display_name": "IBM Sterling B2Bi",
        "kind": "integration",
        "sync_mode": "model_tree",
        "feature_flag": "connector.b2bi.enabled",
    },
    {
        "id": "servicenow",
        "source_name": "ServiceNow",
        "display_name": "ServiceNow CMDB",
        "kind": "cmdb",
        "sync_mode": "model_tree",
        "feature_flag": "connector.servicenow.enabled",
    },
    {
        "id": "lucidchart",
        "source_name": "Lucidchart",
        "display_name": "Lucidchart",
        "kind": "diagramming",
        "sync_mode": "model_tree",
        "feature_flag": "connector.lucidchart.enabled",
    },
    {
        "id": "databricks",
        "source_name": "Databricks",
        "display_name": "Databricks",
        "kind": "data_platform",
        "sync_mode": "model_tree",
        "feature_flag": "connector.databricks.enabled",
    },
    {
        "id": "kubernetes",
        "source_name": "Kubernetes",
        "display_name": "Kubernetes",
        "kind": "container_platform",
        "sync_mode": "model_tree",
        "feature_flag": "connector.kubernetes.enabled",
    },
    {
        "id": "product_reference",
        "source_name": "ProductReference",
        "display_name": "Product Reference Architectures",
        "kind": "reference_architecture",
        "sync_mode": "model_tree",
        "feature_flag": "connector.product_reference.enabled",
    },
    {
        "id": "jira",
        "source_name": "Jira",
        "display_name": "Jira",
        "kind": "work_management",
        "sync_mode": "model_tree",
        "feature_flag": "connector.jira.enabled",
    },
    {
        "id": "architecture_as_code",
        "source_name": "ArchitectureAsCode",
        "display_name": "Architecture manifest",
        "kind": "manifest",
        "sync_mode": "model_tree",
        "feature_flag": "connector.architecture_as_code.enabled",
    },
]

_BY_ID = {source["id"]: source for source in SOURCES}
_BY_SOURCE_NAME = {source["source_name"]: source for source in SOURCES}


def by_id(source_id: str) -> Optional[Dict[str, str]]:
    return _BY_ID.get(source_id)


def by_source_name(source_name: str) -> Optional[Dict[str, str]]:
    return _BY_SOURCE_NAME.get(source_name)


def metadata(source: Dict[str, str]) -> Dict[str, str]:
    """The API representation's static fields (everything but the engine name)."""
    return {key: value for key, value in source.items() if key != "source_name"}
