"""Every source and every Ardoq workspace, described once (ADR 0040).

Adding a source starts here: one ``Source`` line and, when it has a workspace of
its own, one ``Workspace`` line. The lists the rest of the package needs are
derived from these two tables, so they cannot disagree:

- the API's source catalogue (``ardoq_sync.api.service.source_catalog``);
- the workspace settings and which sources push to each
  (``ardoq_sync.setting_parsers``);
- the workspace roles the Ardoq blueprint checks
  (``ardoq_sync.architecture.ardoq_blueprint``);
- the canonical model's table names (``ardoq_sync.canonical.layout``).

What stays written by hand, because it is a decision and not a list, is named in
``docs/adding_a_source.md``; ``tests/test_source_descriptors.py`` fails with the
missing place when a source is described here and not there.

Only the standard library is imported, so the engine, the canonical job and the
API can all read this module.
"""

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Mapping, Tuple

SYNC_MODE_MODEL_TREE = "model_tree"
SYNC_MODE_NATIVE_DELTA = "native_delta"
SYNC_MODES: FrozenSet[str] = frozenset({SYNC_MODE_MODEL_TREE, SYNC_MODE_NATIVE_DELTA})

DEFAULT_ROLE = "default"
# Threat intelligence is not a source of its own: it is added to the trees of the
# workspaces marked ``threat_intel`` and takes their types and links with it.
THREAT_INTEL_SOURCE = "ThreatIntel"

_SOURCE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_ROLE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_SETTING = re.compile(r"^(?:[A-Z][A-Z0-9_]*_)?ARDOQ_WORKSPACE_ID$")
_FLAG = re.compile(r"^connector\.[a-z][a-z0-9_]*\.enabled$")


class SourceDescriptorError(ValueError):
    """The two tables below contradict themselves; raised when the module loads."""


@dataclass(frozen=True)
class Workspace:
    """An Ardoq workspace the sync pushes to.

    ``role`` is the key of the workspace in the platform parameter file,
    ``setting`` the name of the setting that holds its ID, ``ardoq_name`` the name
    the blueprint recommends and discovery looks for, and ``label`` what the
    bootstrap calls it. ``falls_back_to_default`` sends its sources to the default
    workspace when the setting is empty; without it they have no workspace then.
    """

    role: str
    setting: str
    ardoq_name: str
    label: str
    falls_back_to_default: bool = False
    threat_intel: bool = False


@dataclass(frozen=True)
class Source:
    """A source of records.

    ``name`` is the name its connector publishes under and ``workspace`` the role
    of the workspace it pushes to. A source the API lists has an ``api_id``, a
    ``display_name``, a ``kind`` and a ``flag``; one that rides with another
    source's connector (``listed=False``) has none of them. ``canonical`` is off
    for a source the canonical model keeps no tables for.
    """

    name: str
    workspace: str
    api_id: str = ""
    display_name: str = ""
    kind: str = ""
    flag: str = ""
    sync_mode: str = SYNC_MODE_MODEL_TREE
    listed: bool = True
    canonical: bool = True

    @property
    def table_token(self) -> str:
        """The lower-case token the source's Bronze and cleansed tables are named after."""
        return self.name.lower()


WORKSPACES: Tuple[Workspace, ...] = (
    Workspace(DEFAULT_ROLE, "ARDOQ_WORKSPACE_ID", "Application Portfolio", "Default"),
    Workspace(
        "architecture",
        "ARCHITECTURE_AS_CODE_ARDOQ_WORKSPACE_ID",
        "Architecture",
        "Architecture",
        falls_back_to_default=True,
        threat_intel=True,
    ),
    Workspace("azure", "AZURE_ARDOQ_WORKSPACE_ID", "Azure", "Azure inventory"),
    Workspace("aws", "AWS_ARDOQ_WORKSPACE_ID", "AWS", "AWS inventory"),
    Workspace("gcp", "GCP_ARDOQ_WORKSPACE_ID", "GCP", "GCP inventory"),
    Workspace("oci", "OCI_ARDOQ_WORKSPACE_ID", "OCI", "OCI inventory"),
    Workspace("vmware", "VMWARE_ARDOQ_WORKSPACE_ID", "VMware", "VMware inventory"),
    Workspace("github", "GITHUB_ARDOQ_WORKSPACE_ID", "GitHub", "GitHub", threat_intel=True),
    Workspace("collibra", "COLLIBRA_ARDOQ_WORKSPACE_ID", "Data Governance", "Collibra"),
    Workspace("ace", "ACE_ARDOQ_WORKSPACE_ID", "Integration", "IBM ACE"),
    Workspace("b2bi", "B2BI_ARDOQ_WORKSPACE_ID", "B2B Integration", "IBM B2Bi"),
    Workspace("ansible", "ANSIBLE_ARDOQ_WORKSPACE_ID", "Automation", "Ansible"),
    Workspace(
        "iriusrisk",
        "IRIUSRISK_ARDOQ_WORKSPACE_ID",
        "Threat Models",
        "IriusRisk",
        falls_back_to_default=True,
    ),
    Workspace(
        "servicenow",
        "SERVICENOW_ARDOQ_WORKSPACE_ID",
        "ServiceNow CMDB",
        "ServiceNow",
        threat_intel=True,
    ),
    Workspace(
        "lucidchart",
        "LUCIDCHART_ARDOQ_WORKSPACE_ID",
        "Diagrams",
        "Lucidchart",
        falls_back_to_default=True,
    ),
    Workspace("jira", "JIRA_ARDOQ_WORKSPACE_ID", "Delivery", "Jira"),
    Workspace("databricks", "DATABRICKS_ARDOQ_WORKSPACE_ID", "Databricks", "Databricks"),
    Workspace("kubernetes", "KUBERNETES_ARDOQ_WORKSPACE_ID", "Kubernetes", "Kubernetes"),
    Workspace(
        "terraform_cloud",
        "TERRAFORM_CLOUD_ARDOQ_WORKSPACE_ID",
        "Infrastructure as Code",
        "HCP Terraform",
    ),
    Workspace("identity", "IDENTITY_ARDOQ_WORKSPACE_ID", "Identity and Access", "Identity"),
    Workspace(
        "product_reference",
        "PRODUCT_REFERENCE_ARDOQ_WORKSPACE_ID",
        "Product Reference Architectures",
        "Product reference",
    ),
    Workspace(
        "architecture_scorecard",
        "ARCHITECTURE_SCORECARD_ARDOQ_WORKSPACE_ID",
        "Architecture Scorecards",
        "Architecture scorecards",
    ),
)

# In the order the API lists them.
SOURCES: Tuple[Source, ...] = (
    Source("Azure", "azure", "azure", "Azure Resource Graph", "cloud", "connector.azure.enabled"),
    Source("AWS", "aws", "aws", "AWS Cloud Control", "cloud", "connector.aws.enabled"),
    Source("GCP", "gcp", "gcp", "GCP Cloud Asset", "cloud", "connector.gcp.enabled"),
    Source("OCI", "oci", "oci", "OCI Resource Search", "cloud", "connector.oci.enabled"),
    Source("VMware", "vmware", "vmware", "VMware vSphere", "cloud", "connector.vmware.enabled"),
    Source("GitHub", "github", "github", "GitHub", "sdlc", "connector.github.enabled"),
    Source(
        "Entrio",
        DEFAULT_ROLE,
        "entrio",
        "Entrio",
        "governance",
        "connector.entrio.enabled",
        sync_mode=SYNC_MODE_NATIVE_DELTA,
    ),
    Source(
        "Collibra",
        "collibra",
        "collibra",
        "Collibra",
        "governance",
        "connector.collibra.enabled",
    ),
    Source(
        "IriusRisk",
        "iriusrisk",
        "iriusrisk",
        "IriusRisk",
        "security",
        "connector.iriusrisk.enabled",
    ),
    # The threat library the IriusRisk connector publishes beside its models.
    Source("IriusRiskLibrary", "iriusrisk", listed=False),
    Source(
        "Ansible",
        "ansible",
        "ansible",
        "Ansible AWX",
        "automation",
        "connector.ansible.enabled",
    ),
    Source(
        "IBM_ACE",
        "ace",
        "ibm_ace",
        "IBM App Connect Enterprise",
        "integration",
        "connector.ibm_ace.enabled",
    ),
    Source(
        "IBM_B2BI",
        "b2bi",
        "ibm_b2bi",
        "IBM Sterling B2Bi",
        "integration",
        "connector.b2bi.enabled",
    ),
    Source(
        "ServiceNow",
        "servicenow",
        "servicenow",
        "ServiceNow CMDB",
        "cmdb",
        "connector.servicenow.enabled",
    ),
    Source(
        "Lucidchart",
        "lucidchart",
        "lucidchart",
        "Lucidchart",
        "diagramming",
        "connector.lucidchart.enabled",
    ),
    Source(
        "Databricks",
        "databricks",
        "databricks",
        "Databricks",
        "data_platform",
        "connector.databricks.enabled",
    ),
    Source(
        "Kubernetes",
        "kubernetes",
        "kubernetes",
        "Kubernetes",
        "container_platform",
        "connector.kubernetes.enabled",
    ),
    Source(
        "ProductReference",
        "product_reference",
        "product_reference",
        "Product Reference Architectures",
        "reference_architecture",
        "connector.product_reference.enabled",
        canonical=False,
    ),
    Source(
        "ArchitectureScorecard",
        "architecture_scorecard",
        "architecture_scorecard",
        "Architecture Scorecards",
        "architecture_scoring",
        "connector.architecture_scorecard.enabled",
        canonical=False,
    ),
    Source(
        "TerraformCloud",
        "terraform_cloud",
        "terraform_cloud",
        "HCP Terraform",
        "infrastructure_as_code",
        "connector.terraform_cloud.enabled",
    ),
    Source(
        "EntraID",
        "identity",
        "entra_id",
        "Microsoft Entra ID",
        "identity",
        "connector.entra_id.enabled",
    ),
    Source("AwsIam", "identity", "aws_iam", "AWS IAM", "identity", "connector.aws_iam.enabled"),
    Source(
        "GCPIdentity",
        "identity",
        "gcp_identity",
        "Google Cloud identity",
        "identity",
        "connector.gcp_identity.enabled",
    ),
    Source(
        "OCIIdentity",
        "identity",
        "oci_identity",
        "Oracle Cloud identity",
        "identity",
        "connector.oci_identity.enabled",
    ),
    Source("Jira", "jira", "jira", "Jira", "work_management", "connector.jira.enabled"),
    Source(
        "ArchitectureAsCode",
        "architecture",
        "architecture_as_code",
        "Architecture manifest",
        "manifest",
        "connector.architecture_as_code.enabled",
    ),
)


def _unique(values: Tuple[str, ...], what: str) -> None:
    repeated = sorted({value for value in values if values.count(value) > 1})
    if repeated:
        raise SourceDescriptorError(f"{what} described more than once: {', '.join(repeated)}")


def _check_workspace(workspace: Workspace) -> None:
    if not _ROLE.fullmatch(workspace.role):
        raise SourceDescriptorError(f"Workspace role {workspace.role!r} is not a lower-case key.")
    if not _SETTING.fullmatch(workspace.setting):
        raise SourceDescriptorError(
            f"Workspace {workspace.role}: setting {workspace.setting!r} must end "
            "in ARDOQ_WORKSPACE_ID."
        )
    if not workspace.ardoq_name or not workspace.label:
        raise SourceDescriptorError(f"Workspace {workspace.role} needs a name and a label.")
    if workspace.role == DEFAULT_ROLE and workspace.falls_back_to_default:
        raise SourceDescriptorError("The default workspace cannot fall back to itself.")


def _check_source(source: Source, roles: FrozenSet[str]) -> None:
    if not _SOURCE_NAME.fullmatch(source.name) or source.name == THREAT_INTEL_SOURCE:
        raise SourceDescriptorError(f"Source name {source.name!r} is not usable.")
    if source.workspace not in roles:
        raise SourceDescriptorError(
            f"Source {source.name} names the workspace {source.workspace!r}, "
            "which is not described."
        )
    if source.sync_mode not in SYNC_MODES:
        raise SourceDescriptorError(
            f"Source {source.name}: unknown sync mode {source.sync_mode!r}."
        )
    listing = (source.api_id, source.display_name, source.kind, source.flag)
    if source.listed:
        if not all(listing):
            raise SourceDescriptorError(
                f"Source {source.name} is listed, so it needs an API id, a display "
                "name, a kind and a flag."
            )
        if not _ROLE.fullmatch(source.api_id) or not _FLAG.fullmatch(source.flag):
            raise SourceDescriptorError(
                f"Source {source.name}: the API id is a lower-case key and the flag "
                "reads connector.<key>.enabled."
            )
    elif any(listing):
        raise SourceDescriptorError(
            f"Source {source.name} is not listed, so it has no API id, display name, kind or flag."
        )


def validate(workspaces: Tuple[Workspace, ...], sources: Tuple[Source, ...]) -> None:
    """Refuse two tables that contradict themselves or each other."""
    if not workspaces or workspaces[0].role != DEFAULT_ROLE:
        raise SourceDescriptorError("The default workspace is described first.")
    for workspace in workspaces:
        _check_workspace(workspace)
    _unique(tuple(w.role for w in workspaces), "Workspace role")
    _unique(tuple(w.setting for w in workspaces), "Workspace setting")
    roles = frozenset(w.role for w in workspaces)
    for source in sources:
        _check_source(source, roles)
    _unique(tuple(s.name for s in sources), "Source")
    _unique(tuple(s.table_token for s in sources), "Source table name")
    _unique(tuple(s.api_id for s in sources if s.listed), "API id")
    _unique(tuple(s.flag for s in sources if s.listed), "Connector flag")
    unused = sorted(roles - {s.workspace for s in sources})
    if unused:
        raise SourceDescriptorError(f"No source pushes to the workspace: {', '.join(unused)}")


validate(WORKSPACES, SOURCES)

SOURCES_BY_NAME: Mapping[str, Source] = {source.name: source for source in SOURCES}
WORKSPACES_BY_ROLE: Mapping[str, Workspace] = {w.role: w for w in WORKSPACES}
SOURCE_NAMES: Tuple[str, ...] = tuple(SOURCES_BY_NAME)
LISTED_SOURCES: Tuple[Source, ...] = tuple(source for source in SOURCES if source.listed)
CONNECTOR_FLAGS: FrozenSet[str] = frozenset(source.flag for source in LISTED_SOURCES)
WORKSPACE_SETTINGS: Tuple[str, ...] = tuple(w.setting for w in WORKSPACES)
DEFAULT_WORKSPACE_ROLES: Tuple[str, ...] = tuple(
    w.role for w in WORKSPACES if w.falls_back_to_default
)


def sources_of(role: str) -> Tuple[str, ...]:
    """The sources that push to the workspace of ``role``, in the order described."""
    return tuple(source.name for source in SOURCES if source.workspace == role)


def setting_sources() -> Dict[str, Tuple[str, ...]]:
    """Each workspace setting with the sources that push to the workspace it names."""
    return {w.setting: sources_of(w.role) for w in WORKSPACES}


def default_workspace_sources() -> FrozenSet[str]:
    """The sources that push to the default workspace when their own setting is empty."""
    return frozenset(
        source.name for source in SOURCES if source.workspace in DEFAULT_WORKSPACE_ROLES
    )


def table_tokens() -> Dict[str, str]:
    """Source name to table token, for every source the canonical model keeps
    tables for, in the order the model has always built its statements."""
    kept = sorted((s for s in SOURCES if s.canonical), key=lambda s: s.name.casefold())
    return {source.name: source.table_token for source in kept}
